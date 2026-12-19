//! Linux single-core activation with private state and identity-checked shutdown.
use crate::{
    cores::{CoreId, adapters, core_binary_path, managed_cores_path},
    database::{NodeDatabase, default_database_path},
};
use anyhow::{Context, ensure};

#[cfg(target_os = "linux")]
mod constants;
#[cfg(target_os = "linux")]
mod identity;
mod runtime_lock;
#[cfg(target_os = "linux")]
mod state;
#[cfg(target_os = "linux")]
mod system;
pub mod tun_handoff;
use runtime_lock::{ActivationRuntimeGuard, RuntimeLock};
#[cfg(target_os = "linux")]
mod tun_runtime;
#[cfg(target_os = "linux")]
use constants::PROCESS_NAME;
#[cfg(target_os = "linux")]
use identity::*;
#[cfg(target_os = "linux")]
use state::{ActiveProcess, core_from_session_name};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
#[cfg(test)]
use std::{thread, time::Instant};
#[cfg(target_os = "linux")]
#[cfg(test)]
use system::find_program;
#[cfg(target_os = "linux")]
use system::{configure_process_identity, paths, set_process_comm, write_atomic};
#[cfg(target_os = "linux")]
use tun_runtime::*;
#[cfg(test)]
const POLL: Duration = Duration::from_millis(100);

/// Return the node held by the current Proxyctl loopback session, if one is active.
/// Refuses pruning while a TUN session/handoff exists because its active node is not
/// represented by the loopback active.json record.
pub fn active_node_id() -> anyhow::Result<Option<u64>> {
    #[cfg(target_os = "linux")]
    {
        let (runtime, state_path) = paths()?;
        for marker in ["tun-session.json", "tun-previous.json"] {
            anyhow::ensure!(
                !runtime.join(marker).exists(),
                "refusing node pruning while a native TUN session or handoff is present"
            );
        }
        if !state_path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&state_path)
            .context("cannot read active Proxyctl session before node pruning")?;
        let active: ActiveProcess = serde_json::from_slice(&bytes)
            .context("active Proxyctl session record is invalid; refusing node pruning")?;
        Ok(Some(active.node_id))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(None)
    }
}

pub fn activate(
    node_id: u64,
    core: CoreId,
    tun_enabled: bool,
    port_override: Option<u16>,
    foreground: bool,
) -> anyhow::Result<()> {
    activate_with_policy(node_id, core, tun_enabled, port_override, foreground, false)
}

/// Activate only when the loopback slot is still idle; used to restore a prior session after TUN.
pub fn activate_if_idle(
    node_id: u64,
    core: CoreId,
    port_override: Option<u16>,
    foreground: bool,
) -> anyhow::Result<()> {
    activate_with_policy(node_id, core, false, port_override, foreground, true)
}

fn activate_with_policy(
    node_id: u64,
    core: CoreId,
    tun_enabled: bool,
    port_override: Option<u16>,
    foreground: bool,
    require_idle: bool,
) -> anyhow::Result<()> {
    ensure_tun_mode_disabled(tun_enabled)?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            node_id,
            core,
            tun_enabled,
            port_override,
            foreground,
            require_idle,
        );
        anyhow::bail!("activation currently requires Linux process-identity support");
    }
    #[cfg(target_os = "linux")]
    {
        let (foreground_child, state_path, port, foreground_identity) = {
            let (runtime, state_path) = paths()?;
            let _lock = RuntimeLock::acquire(&runtime)?;
            if require_idle {
                ensure!(
                    !state_path.exists(),
                    "another Proxyctl-managed session became active before loopback restoration"
                );
                ensure!(
                    !runtime.join("tun-session.json").exists(),
                    "privileged TUN recovery must finish before loopback restoration"
                );
            } else {
                ensure!(
                    !runtime.join("tun-session.json").exists(),
                    "a privileged TUN session or handoff is active; run 'proxyctl tun stop' first"
                );
                ensure!(
                    !runtime.join("tun-previous.json").exists(),
                    "a previous loopback session is awaiting TUN recovery/restoration; run 'proxyctl tun stop' first"
                );
            }
            let db = NodeDatabase::open(default_database_path()?)?;
            let record = db
                .get_node(node_id)?
                .with_context(|| format!("node #{node_id} not found"))?;
            ensure!(
                !record.is_deleted(),
                "node #{node_id} is deleted; restore it first"
            );
            let node = record.node;
            drop(db);

            let executable = core_binary_path(core)?;
            ensure!(
                executable.is_file(),
                "{core} is not installed by Proxyctl; run setup --core {core}"
            );
            let executable = fs::canonicalize(executable)?;
            let managed = fs::canonicalize(managed_cores_path()?)?;
            ensure!(
                executable.starts_with(&managed),
                "refusing to run a core outside Proxyctl's managed directory"
            );
            let adapter = adapters::adapter(core);
            let compatibility = adapter.compatibility(&node);
            ensure!(
                compatibility.is_supported(),
                "{core} does not support this node: {}",
                compatibility
                    .reason
                    .as_deref()
                    .unwrap_or("unsupported configuration")
            );

            let port = match port_override {
                Some(port) => port,
                None => crate::services::listener_config::listen_port()?,
            };
            validate_listen_port(port)?;
            ensure_port_available(port)?;
            let generated = adapter
                .generate_activation_config(&node, port)
                .with_context(|| {
                    format!("could not generate loopback-only mixed SOCKS5/HTTP {core} config")
                })?;
            adapters::validation::validate_generated_config(core, &generated, &executable)
                .with_context(|| format!("{core} rejected the activation config"))?;

            let config = runtime.join(format!("active-{node_id}-{}-{port}.json", core.as_str()));
            let mut command = Command::new(&executable);
            command.args(adapter.activation_args(&config));
            let child = launch_managed(
                &runtime,
                &state_path,
                &managed,
                &executable,
                &config,
                &generated.content,
                node_id,
                core.as_str(),
                port,
                command,
                WAIT,
                foreground,
            )?;
            let identity = if let Some(child) = &child {
                let state: ActiveProcess = serde_json::from_slice(&fs::read(&state_path)?)
                    .context("foreground activation state disappeared before handoff")?;
                ensure!(
                    state.pid == child.id()
                        && state.start_ticks > 0
                        && state.tun.is_none()
                        && state.executable == executable,
                    "foreground activation state does not match the launched core identity"
                );
                Some((state.start_ticks, state.executable))
            } else {
                None
            };
            (child, state_path, port, identity)
        };

        if let Some(mut child) = foreground_child {
            let pid = child.id();
            let (start_ticks, executable) =
                foreground_identity.context("foreground process identity was not retained")?;
            let status = child
                .wait()
                .context("could not wait for the foreground proxy core")?;
            finish_foreground(&state_path, pid, start_ticks, &executable, status.success())?;
            if !status.success() {
                anyhow::bail!("foreground {core} process exited with status {status}");
            }
            println!("Foreground {core} process exited successfully.");
            return Ok(());
        }
        println!("Activated node #{node_id} with {core}.");
        println!(
            "Shared SOCKS5/HTTP proxy: 127.0.0.1:{port} (loopback only; configure applications manually)."
        );
        println!("System proxy, DNS, routes, firewall, and TUN were not changed.");
        Ok(())
    }
}

/// Stop the selected core and commit its replacement under one activation lock.
///
/// Keeping the lock through the rename prevents a concurrent activation from starting
/// the old executable after it has been stopped but before the replacement is committed.
pub fn stop_if_active_core_then_replace(
    core: CoreId,
    replace: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = replace;
        anyhow::bail!("activation currently requires Linux process-identity support");
    }
    #[cfg(target_os = "linux")]
    {
        let (runtime, state_path) = paths()?;
        let _lock = RuntimeLock::acquire(&runtime)?;
        let managed = fs::canonicalize(managed_cores_path()?).context(
            "Proxyctl managed-core directory is unavailable; refusing to update a managed core",
        )?;
        if state_path.exists() {
            let state: ActiveProcess = serde_json::from_slice(&fs::read(&state_path)?)
                .context("activation state is corrupt; refusing to update a managed core")?;
            if state.core == core.as_str() {
                stop_locked(&runtime, &state_path, &managed)?;
            }
        }
        // A core can still be running after its active.json record was lost, or
        // alongside a different tracked core. Recover only the core being replaced.
        stop_orphaned_managed_core(&runtime, &managed, core)?;
        replace()
    }
}

/// Stop the selected core without replacing its executable.
pub fn stop_if_active_core(core: CoreId) -> anyhow::Result<()> {
    stop_if_active_core_then_replace(core, || Ok(()))
}

/// Display the currently tracked Proxyctl session without mutating runtime or host state.
pub fn status() -> anyhow::Result<()> {
    let (runtime, state_path) = paths()?;
    if !state_path.exists() {
        let manifest_path = runtime.join("tun-manifest.json");
        let journal_path = runtime.join("tun-transaction-journal.json");
        if manifest_path.exists() || journal_path.exists() {
            println!("Proxyctl session: TUN state requires recovery/inspection.");
            println!(
                "Manifest: {}; transaction journal: {}",
                if manifest_path.exists() {
                    "present"
                } else {
                    "absent"
                },
                if journal_path.exists() {
                    "present"
                } else {
                    "absent"
                }
            );
            println!("Run 'proxyctl tun status' for read-only host-network details.");
        } else if runtime.join("tun-session.json").exists() {
            println!("Proxyctl session: privileged TUN session is active or recovery is pending.");
            println!("Run 'proxyctl tun stop' to stop/recover it.");
        } else if runtime.join("tun-previous.json").exists() {
            println!("Proxyctl session: native TUN transition or loopback restoration is pending.");
            println!(
                "Previous loopback session metadata is saved; run 'proxyctl tun stop' to recover TUN state and restore it."
            );
        } else {
            #[cfg(target_os = "linux")]
            {
                let managed_path = managed_cores_path()?;
                match fs::canonicalize(&managed_path) {
                    Ok(managed) => {
                        if report_orphaned_managed_status(&runtime, &managed)? {
                            return Ok(());
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(error).context(
                            "cannot resolve Proxyctl managed-core directory for status",
                        );
                    }
                }
            }
            println!("No active Proxyctl-managed session.");
        }
        return Ok(());
    }

    let state: ActiveProcess = serde_json::from_slice(&fs::read(&state_path)?)
        .context("Proxyctl activation state is corrupt; refusing to infer session ownership")?;
    let mode = if state.tun.is_some() {
        "TUN"
    } else {
        "loopback proxy"
    };
    println!("Proxyctl session: {mode}");
    println!("Node: #{}", state.node_id);
    println!("Core: {}", state.core);
    println!("PID: {}", state.pid);
    println!("Listener: 127.0.0.1:{}", state.port);

    #[cfg(target_os = "linux")]
    {
        if state.pid == 0 || state.start_ticks == 0 {
            println!("Process identity: not yet committed (startup/recovery may be incomplete)");
        } else if matches_process(state.pid, &state.executable, state.start_ticks) {
            println!("Process identity: matches the recorded PID, start time, and executable");
        } else {
            println!("Process identity: no longer matches the recorded process");
        }
    }
    #[cfg(not(target_os = "linux"))]
    println!("Process identity: verification is available only on Linux");
    Ok(())
}

pub fn stop() -> anyhow::Result<()> {
    #[cfg(not(target_os = "linux"))]
    anyhow::bail!("activation currently requires Linux process-identity support");
    #[cfg(target_os = "linux")]
    {
        let (runtime, state) = paths()?;
        let _lock = RuntimeLock::acquire(&runtime)?;
        stop_activation_under_guard(&runtime, &state)
    }
}

/// Stop the current Proxyctl session while the caller already holds the activation lock.
///
/// The CLI uses this after checking for a native TUN handoff, keeping the check and ordinary
/// loopback stop in one critical section so a concurrent TUN start cannot race between them.
#[cfg(target_os = "linux")]
pub fn stop_with_guard(_guard: &ActivationRuntimeGuard) -> anyhow::Result<()> {
    let (runtime, state) = paths()?;
    stop_activation_under_guard(&runtime, &state)
}

#[cfg(target_os = "linux")]
fn stop_activation_under_guard(runtime: &Path, state: &Path) -> anyhow::Result<()> {
    let store = crate::tun::manifest_store::ManifestStore::open(runtime.to_path_buf())?;
    let current_manifest = store.load()?;
    let transaction_journal = store.load_transaction_journal()?;
    if current_manifest.is_some() || transaction_journal.is_some() {
        let helper = crate::tun::mutation_helper_launcher::MutationHelper::ensure_started(runtime)
            .context("cannot connect to the TUN mutation helper for safe stop")?;
        if current_manifest.is_some() {
            let coordinator = crate::tun::lifecycle_coordinator::LifecycleCoordinator::new(store)?;
            let orchestrator = crate::tun::activation_orchestrator::ActivationOrchestrator::new(
                &helper,
                &coordinator,
            );
            orchestrator
                .stop_current_xray()
                .context("cannot stop the active generation-bound TUN service")?;
        } else if let Some(journal) = transaction_journal {
            crate::tun::xray_launcher::stop_core_service_generation(
                &journal.activation_id,
                journal.generation,
                None,
            )
            .context("cannot stop the Xray service associated with the orphaned TUN journal")?;
            let recovery = helper.recover(journal.activation_id, journal.generation);
            if !matches!(recovery.as_ref(), Ok(response) if response.success) {
                let recovery_message = match &recovery {
                    Ok(response) => response.message.clone(),
                    Err(error) => format!("{error:#}"),
                };
                let remaining =
                    crate::tun::manifest_store::ManifestStore::open(runtime.to_path_buf())?;
                ensure!(
                    remaining.load()?.is_none() && remaining.load_transaction_journal()?.is_none(),
                    "orphaned TUN journal recovery is incomplete: {recovery_message}"
                );
            }
        }
        println!("Stopped or recovered the Proxyctl-managed Xray TUN generation.");
        return Ok(());
    }
    let managed = fs::canonicalize(managed_cores_path()?)
        .context("Proxyctl managed-core directory is unavailable; refusing to stop")?;
    stop_locked(runtime, state, &managed)
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn launch_managed(
    runtime: &Path,
    state_path: &Path,
    managed_root: &Path,
    executable: &Path,
    config: &Path,
    config_content: &[u8],
    node_id: u64,
    core: &str,
    port: u16,
    mut command: Command,
    timeout: Duration,
    foreground: bool,
) -> anyhow::Result<Option<std::process::Child>> {
    ensure!(
        executable.starts_with(managed_root),
        "refusing to run a core outside Proxyctl's managed directory"
    );
    let launch_executable =
        fs::canonicalize(executable).context("could not resolve the managed core executable")?;
    ensure!(
        launch_executable.starts_with(managed_root),
        "resolved core executable is outside Proxyctl's managed directory"
    );
    // Validate and prepare the replacement before stopping the current process.
    write_atomic(config, config_content)?;
    if let Err(error) = stop_locked(runtime, state_path, managed_root) {
        let _ = fs::remove_file(config);
        return Err(error);
    }
    configure_process_identity(&mut command);
    let output = if foreground {
        Stdio::inherit()
    } else {
        Stdio::null()
    };
    let mut child = match command
        .stdin(Stdio::null())
        .stdout(output)
        .stderr(if foreground {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            let _ = fs::remove_file(config);
            return Err(error).context("could not start managed core");
        }
    };
    let pid = child.id();
    // argv[0] is always unified; procfs comm renaming is best-effort because
    // some kernels/container policies prohibit writing another process's comm.
    let _ = set_process_comm(pid);
    let start_ticks = match await_identity(pid, &launch_executable, timeout) {
        Ok(ticks) => ticks,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(config);
            return Err(error);
        }
    };
    let state = ActiveProcess {
        pid,
        start_ticks,
        executable: launch_executable,
        config: config.to_path_buf(),
        node_id,
        core: core.to_owned(),
        port,
        tun: None,
    };
    if let Err(error) = write_atomic(state_path, &serde_json::to_vec(&state)?) {
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_file(config);
        return Err(error);
    }
    // Persist ownership before readiness checks so failure can safely stop this exact process.
    if let Err(error) = await_listener(pid, start_ticks, port, timeout) {
        let _ = stop_locked(runtime, state_path, managed_root);
        let _ = child.wait();
        return Err(error);
    }
    if foreground {
        Ok(Some(child))
    } else {
        drop(child);
        Ok(None)
    }
}

/// Legacy broker-backed Xray entry point. New TUN sessions must use the native supervisor CLI.
#[cfg(target_os = "linux")]
pub fn activate_tun_xray(
    node_id: u64,
    port_override: Option<u16>,
    probe_url: &str,
    expected_status: u16,
) -> anyhow::Result<()> {
    activate_tun_core(
        node_id,
        CoreId::Xray,
        port_override,
        probe_url,
        expected_status,
    )
}

/// Fail closed for the retired helper-managed activation API.
///
/// The current CLI starts new sessions through the single-executable native supervisor.
/// This compatibility entry point must never revive the old helper/systemd startup path.
fn ensure_tun_session_backend_ready() -> anyhow::Result<()> {
    anyhow::bail!(
        "the legacy helper-managed TUN activation API is disabled; use 'proxyctl use --tun' or 'proxyctl tun start' for native supervisor activation"
    )
}

/// Legacy helper-managed activation API; retained only as a fail-closed compatibility symbol.
pub fn activate_tun_core(
    node_id: u64,
    core: CoreId,
    port_override: Option<u16>,
    probe_url: &str,
    expected_status: u16,
) -> anyhow::Result<()> {
    ensure_tun_session_backend_ready()?;
    use std::net::ToSocketAddrs;

    let (runtime, state_path) = paths()?;
    let _lock = RuntimeLock::acquire(&runtime)?;
    ensure!(
        !state_path.exists(),
        "a Proxyctl-managed core state file already exists; stop it before starting TUN mode"
    );

    let store = crate::tun::manifest_store::ManifestStore::open(runtime.clone())?;
    ensure!(
        store.load()?.is_none(),
        "a TUN activation manifest already exists; stop or recover it before starting another generation"
    );
    ensure!(
        store.load_transaction_journal()?.is_none(),
        "an unresolved TUN transaction journal exists; recover it before starting another generation"
    );

    let db = NodeDatabase::open(default_database_path()?)?;
    let record = db
        .get_node(node_id)?
        .with_context(|| format!("node #{node_id} not found"))?;
    ensure!(
        !record.is_deleted(),
        "node #{node_id} is deleted; restore it first"
    );
    let node = record.node;
    drop(db);

    ensure!(
        matches!(core, CoreId::Xray | CoreId::SingBox | CoreId::Mihomo),
        "unsupported TUN core"
    );
    ensure!(
        core == CoreId::Xray,
        "sing-box and Mihomo native TUN activation remain disabled until persistent-device crash recovery identity is fully hardened"
    );
    let executable = core_binary_path(core)?;
    ensure!(
        executable.is_file(),
        "selected core is not installed by Proxyctl; run setup for the selected core"
    );
    let executable = fs::canonicalize(executable)?;
    let managed_root = fs::canonicalize(managed_cores_path()?)?;
    ensure!(
        executable.starts_with(&managed_root),
        "refusing to run the selected core outside Proxyctl's managed-core directory"
    );
    let adapter = adapters::adapter(core);
    let compatibility = adapter.compatibility(&node);
    ensure!(
        compatibility.is_supported(),
        "selected core does not support this node: {}",
        compatibility
            .reason
            .as_deref()
            .unwrap_or("unsupported configuration")
    );

    let listen_port = match port_override {
        Some(port) => port,
        None => crate::services::listener_config::listen_port()?,
    };
    validate_listen_port(listen_port)?;
    ensure_port_available(listen_port)?;

    let expected_peers = (node.server.as_str(), node.port)
        .to_socket_addrs()
        .context("cannot resolve the selected proxy node endpoint before TUN activation")?
        .filter(|peer| !peer.ip().is_unspecified() && !peer.ip().is_multicast())
        .take(8)
        .collect::<Vec<_>>();
    ensure!(
        !expected_peers.is_empty(),
        "selected node did not resolve to a usable endpoint"
    );

    let probe = url::Url::parse(probe_url).context("TUN readiness probe URL is invalid")?;
    ensure!(
        probe.scheme() == "http"
            && probe.username().is_empty()
            && probe.password().is_none()
            && probe.query().is_none()
            && probe.fragment().is_none(),
        "TUN readiness probe must be a plain HTTP URL without credentials, query, or fragment"
    );
    let probe_host = probe
        .host()
        .context("TUN readiness probe URL has no host")?;
    let probe_port = probe
        .port_or_known_default()
        .context("TUN readiness probe URL has no usable port")?;
    let probe_addresses = match probe_host {
        url::Host::Ipv4(address) => vec![std::net::SocketAddr::from((address, probe_port))],
        url::Host::Ipv6(address) => vec![std::net::SocketAddr::from((address, probe_port))],
        url::Host::Domain(domain) => (domain, probe_port)
            .to_socket_addrs()
            .context("cannot resolve TUN readiness probe endpoint before activation")?
            .collect::<Vec<_>>(),
    };
    let traffic_targets = build_dual_stack_probe_targets(&probe, probe_addresses, expected_status)?;

    let activation_id = fs::read_to_string("/proc/sys/kernel/random/uuid")
        .context("cannot obtain a kernel-generated activation UUID")?
        .trim()
        .to_ascii_lowercase();
    let generation = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos(),
    )
    .context("system clock produced an activation generation outside the supported range")?;
    let (table_id, bypass_priority, proxy_priority) =
        crate::tun::route_policy::allocate_policy_identifiers(
            &crate::tun::kernel_inventory::inspect()?,
        )?;
    let (core_mark, core_mark_mask) =
        crate::tun::route_policy::mark_for_activation_id(&activation_id)?;

    let interface_name = match core {
        CoreId::Xray => crate::cores::adapters::XRAY_TUN_INTERFACE_NAME,
        CoreId::SingBox | CoreId::Mihomo => "tun-proxyctl",
        CoreId::Concord => anyhow::bail!("Concord does not support TUN activation"),
    };
    let request = crate::tun::activation_orchestrator::ActivationRequest {
        activation_id,
        generation,
        interface_name: interface_name.to_owned(),
        owner_uid: unsafe { libc::getuid() },
        owner_gid: unsafe { libc::getgid() },
        table_id,
        bypass_priority,
        proxy_priority,
        core_mark,
        core_mark_mask,
    };
    let helper = crate::tun::mutation_helper_launcher::MutationHelper::ensure_started(&runtime)
        .context("cannot start or connect to the TUN mutation helper")?;
    let coordinator = crate::tun::lifecycle_coordinator::LifecycleCoordinator::new(store)?;
    let orchestrator =
        crate::tun::activation_orchestrator::ActivationOrchestrator::new(&helper, &coordinator);
    let activation = match core {
        CoreId::Xray => orchestrator
            .activate_xray_node_dual_stack_end_to_end(
                request,
                &node,
                listen_port,
                &executable,
                Duration::from_secs(5),
                expected_peers,
                traffic_targets,
                Duration::from_secs(10),
                64 * 1024,
            )
            .map(|activation| activation.managed),
        CoreId::SingBox | CoreId::Mihomo => orchestrator
            .activate_native_core_node_dual_stack_end_to_end(
                core,
                request,
                &node,
                listen_port,
                &executable,
                expected_peers,
                traffic_targets,
                Duration::from_secs(10),
                64 * 1024,
            ),
        CoreId::Concord => anyhow::bail!("Concord does not support TUN activation"),
    }
    .with_context(|| {
        format!("{core} TUN activation failed its broker transaction or end-to-end readiness gate")
    })?;

    println!(
        "Activated Proxyctl {core} TUN for node #{node_id} on 127.0.0.1:{listen_port} (generation {}).",
        activation.token.generation()
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn activate_tun_xray(
    _node_id: u64,
    _port_override: Option<u16>,
    _probe_url: &str,
    _expected_status: u16,
) -> anyhow::Result<()> {
    anyhow::bail!("managed Xray TUN activation is supported only on Linux");
}

#[cfg(not(target_os = "linux"))]
pub fn activate_tun_core(
    _node_id: u64,
    _core: CoreId,
    _port_override: Option<u16>,
    _probe_url: &str,
    _expected_status: u16,
) -> anyhow::Result<()> {
    anyhow::bail!("managed native TUN activation is supported only on Linux");
}

#[cfg(target_os = "linux")]
fn build_dual_stack_probe_targets(
    probe: &url::Url,
    addresses: impl IntoIterator<Item = std::net::SocketAddr>,
    expected_status: u16,
) -> anyhow::Result<Vec<crate::tun::readiness::HttpProbeTarget>> {
    let host_header = probe
        .host_str()
        .context("TUN readiness probe URL has no host")?
        .to_owned();
    let path = if probe.path().is_empty() {
        "/".to_owned()
    } else {
        probe.path().to_owned()
    };
    let mut ipv4 = None;
    let mut ipv6 = None;
    for address in addresses {
        let ip = address.ip();
        let is_link_local = match ip {
            std::net::IpAddr::V4(ip) => ip.is_link_local(),
            std::net::IpAddr::V6(ip) => ip.is_unicast_link_local(),
        };
        if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() || is_link_local {
            continue;
        }
        if address.is_ipv4() && ipv4.is_none() {
            ipv4 = Some(address);
        } else if address.is_ipv6() && ipv6.is_none() {
            ipv6 = Some(address);
        }
    }
    let targets = vec![
        crate::tun::readiness::HttpProbeTarget {
            destination: ipv4
                .context("TUN readiness endpoint must resolve to a usable IPv4 address")?,
            host_header: host_header.clone(),
            path: path.clone(),
            expected_status,
        },
        crate::tun::readiness::HttpProbeTarget {
            destination: ipv6
                .context("TUN readiness endpoint must resolve to a usable IPv6 address")?,
            host_header,
            path,
            expected_status,
        },
    ];
    crate::tun::readiness::validate_dual_stack_probe_targets(&targets)?;
    Ok(targets)
}

fn ensure_tun_mode_disabled(tun_enabled: bool) -> anyhow::Result<()> {
    ensure!(
        !tun_enabled,
        "TUN activation must use the dedicated generation-bound Xray broker lifecycle, which composes the broker-owned device, readiness, and recovery lifecycle; it is not the loopback activation path."
    );
    Ok(())
}

pub fn validate_listen_port(port: u16) -> anyhow::Result<()> {
    anyhow::ensure!(
        (1024..=u16::MAX).contains(&port),
        "listen port must be between 1024 and 65535"
    );
    Ok(())
}

/// Reject a port held by another process. The exact tracked Proxyctl process may
/// retain its current port while the replacement configuration is prepared.
pub fn ensure_port_available(port: u16) -> anyhow::Result<()> {
    validate_listen_port(port)?;
    #[cfg(target_os = "linux")]
    {
        if let Ok((_, state_path)) = paths()
            && let Ok(bytes) = fs::read(&state_path)
            && let Ok(state) = serde_json::from_slice::<ActiveProcess>(&bytes)
            && state.port == port
            && matches_process(state.pid, &state.executable, state.start_ticks)
        {
            return Ok(());
        }
    }
    let listener = TcpListener::bind(("127.0.0.1", port))
        .with_context(|| format!("127.0.0.1:{port} is already in use or cannot be bound"))?;
    drop(listener);
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn stop_locked(
    runtime: &Path,
    state_path: &Path,
    managed_root: &Path,
) -> anyhow::Result<()> {
    if !state_path.exists() {
        // A TUN generation has its own supervisor and recovery protocol. Never
        // infer loopback ownership from argv while that lifecycle is present.
        if [
            "tun-session.json",
            "tun-previous.json",
            "tun-manifest.json",
            "tun-transaction-journal.json",
        ]
        .iter()
        .any(|marker| runtime.join(marker).exists())
        {
            println!("No tracked loopback core is active; TUN lifecycle state is present.");
            return Ok(());
        }
        return stop_orphaned_managed_processes(runtime, managed_root);
    }
    let state: ActiveProcess = serde_json::from_slice(&fs::read(state_path)?)
        .context("activation state is corrupt; refusing to signal any process")?;
    ensure!(
        state.config.parent() == Some(runtime)
            && state
                .config
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("active-")),
        "activation config path is outside the private runtime directory; refusing cleanup"
    );
    ensure!(
        state.executable.starts_with(managed_root),
        "recorded executable is outside Proxyctl's managed-core directory; refusing to signal"
    );
    if state.tun.is_some() {
        return stop_tun_locked(runtime, state_path, &state);
    }
    match classify_process(state.pid, &state.executable, state.start_ticks) {
        ProcessIdentity::Exact => {
            signal_verified(
                state.pid,
                &state.executable,
                state.start_ticks,
                libc::SIGTERM,
            )?;
            wait_exit(state.pid, state.start_ticks, Duration::from_secs(5));
            if classify_process(state.pid, &state.executable, state.start_ticks)
                == ProcessIdentity::Exact
            {
                signal_verified(
                    state.pid,
                    &state.executable,
                    state.start_ticks,
                    libc::SIGKILL,
                )?;
                wait_exit(state.pid, state.start_ticks, Duration::from_secs(5));
            }
            ensure!(
                classify_process(state.pid, &state.executable, state.start_ticks)
                    != ProcessIdentity::Exact,
                "tracked core did not exit; state/config retained"
            );
            println!(
                "Stopped Proxyctl-managed {} for node #{}.",
                state.core, state.node_id
            );
        }
        ProcessIdentity::DifferentProcess => {
            println!(
                "Recorded process has exited or its PID has been reused; cleaning stale state."
            );
        }
        ProcessIdentity::Unverifiable => {
            anyhow::bail!(
                "recorded PID {} still exists but its process identity cannot be verified; no signal was sent and activation state/config were retained",
                state.pid
            );
        }
    }
    let _ = fs::remove_file(state.config);
    // Remove a launch alias left by older Proxyctl versions after its process has exited.
    if state
        .executable
        .file_name()
        .is_some_and(|name| name == PROCESS_NAME)
    {
        fs::remove_file(&state.executable)?;
    }
    fs::remove_file(state_path)?;
    Ok(())
}
#[cfg(target_os = "linux")]
fn report_orphaned_managed_status(runtime: &Path, managed_root: &Path) -> anyhow::Result<bool> {
    let orphans = discover_orphaned_managed_processes(runtime, managed_root)?;
    if orphans.is_empty() {
        return Ok(false);
    }
    println!("Proxyctl session: orphaned managed core process(es) detected.");
    println!("Activation state: missing; no process was signalled.");
    for process in orphans {
        println!(
            "Core: {} | PID: {} | Runtime config: {}",
            process.core,
            process.pid,
            process.config.display()
        );
    }
    println!("Run 'proxyctl stop' to recover these loopback processes.");
    Ok(true)
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct OrphanedManagedProcess {
    pid: u32,
    start_ticks: u64,
    executable: PathBuf,
    config: PathBuf,
    core: String,
}

#[cfg(target_os = "linux")]
fn process_config_argument(arguments: &[&[u8]], runtime: &Path) -> Option<PathBuf> {
    for pair in arguments.windows(2) {
        if pair[0] != b"-c" && pair[0] != b"-f" {
            continue;
        }
        let config = PathBuf::from(std::ffi::OsStr::from_bytes(pair[1]));
        if config.is_absolute()
            && config.parent() == Some(runtime)
            && config
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("active-"))
        {
            return Some(config);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn discover_orphaned_managed_processes(
    runtime: &Path,
    managed_root: &Path,
) -> anyhow::Result<Vec<OrphanedManagedProcess>> {
    let runtime = fs::canonicalize(runtime).context("cannot resolve Proxyctl runtime directory")?;
    let mut processes = Vec::new();
    for entry in fs::read_dir("/proc").context("cannot inspect Linux process table")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(command_line) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let arguments = command_line
            .split(|byte| *byte == 0)
            .filter(|argument| !argument.is_empty())
            .collect::<Vec<_>>();
        if arguments.first().copied() != Some(PROCESS_NAME.as_bytes()) {
            continue;
        }
        let Some(config) = process_config_argument(&arguments, &runtime) else {
            continue;
        };
        let Some(executable) = executable(pid) else {
            continue;
        };
        // Managed cores live exactly one directory below the managed root:
        // <cores>/<core-name>/<core-executable>. Do not adopt arbitrary tools
        // merely because they happen to be somewhere below the data directory.
        let Some(core_directory) = executable.parent() else {
            continue;
        };
        if core_directory.parent() != Some(managed_root) {
            continue;
        }
        let Some(core) = core_directory
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
        else {
            continue;
        };
        let Some(start_ticks) = start_ticks(pid) else {
            continue;
        };
        if classify_process(pid, &executable, start_ticks) != ProcessIdentity::Exact {
            continue;
        }
        processes.push(OrphanedManagedProcess {
            pid,
            start_ticks,
            executable,
            config,
            core,
        });
    }
    Ok(processes)
}

#[cfg(target_os = "linux")]
fn orphan_command_line_still_matches(process: &OrphanedManagedProcess, runtime: &Path) -> bool {
    let Ok(command_line) = fs::read(format!("/proc/{}/cmdline", process.pid)) else {
        return false;
    };
    let arguments = command_line
        .split(|byte| *byte == 0)
        .filter(|argument| !argument.is_empty())
        .collect::<Vec<_>>();
    arguments.first().copied() == Some(PROCESS_NAME.as_bytes())
        && process_config_argument(&arguments, runtime) == Some(process.config.clone())
        && executable(process.pid).as_deref() == Some(process.executable.as_path())
        && classify_process(process.pid, &process.executable, process.start_ticks)
            == ProcessIdentity::Exact
}

#[cfg(target_os = "linux")]
fn stop_orphaned_managed_processes(runtime: &Path, managed_root: &Path) -> anyhow::Result<()> {
    stop_orphaned_managed_processes_matching(runtime, managed_root, None)
}

#[cfg(target_os = "linux")]
fn stop_orphaned_managed_core(
    runtime: &Path,
    managed_root: &Path,
    core: CoreId,
) -> anyhow::Result<()> {
    ensure!(
        ![
            "tun-session.json",
            "tun-previous.json",
            "tun-manifest.json",
            "tun-transaction-journal.json",
        ]
        .iter()
        .any(|marker| runtime.join(marker).exists()),
        "TUN lifecycle state is present; recover it with 'proxyctl tun stop' before updating a managed core"
    );
    stop_orphaned_managed_processes_matching(runtime, managed_root, Some(core.as_str()))
}

#[cfg(target_os = "linux")]
fn stop_orphaned_managed_processes_matching(
    runtime: &Path,
    managed_root: &Path,
    selected_core: Option<&str>,
) -> anyhow::Result<()> {
    let runtime = fs::canonicalize(runtime).context("cannot resolve Proxyctl runtime directory")?;
    let processes = discover_orphaned_managed_processes(&runtime, managed_root)?
        .into_iter()
        .filter(|process| selected_core.is_none_or(|core| process.core == core))
        .collect::<Vec<_>>();
    if processes.is_empty() {
        if selected_core.is_none() {
            println!("No active Proxyctl-managed session.");
        }
        return Ok(());
    }

    // Stop every exact orphan before removing any referenced config. If one
    // process cannot be verified or terminated, preserve all remaining files.
    for process in &processes {
        match classify_process(process.pid, &process.executable, process.start_ticks) {
            ProcessIdentity::Exact => {
                ensure!(
                    orphan_command_line_still_matches(process, &runtime),
                    "orphan candidate PID {} changed its command line; no signal was sent",
                    process.pid
                );
                signal_verified(
                    process.pid,
                    &process.executable,
                    process.start_ticks,
                    libc::SIGTERM,
                )?;
                wait_exit(process.pid, process.start_ticks, Duration::from_secs(5));
                if classify_process(process.pid, &process.executable, process.start_ticks)
                    == ProcessIdentity::Exact
                {
                    ensure!(
                        orphan_command_line_still_matches(process, &runtime),
                        "orphan candidate PID {} changed identity; refusing forced termination",
                        process.pid
                    );
                    signal_verified(
                        process.pid,
                        &process.executable,
                        process.start_ticks,
                        libc::SIGKILL,
                    )?;
                    wait_exit(process.pid, process.start_ticks, Duration::from_secs(5));
                }
                ensure!(
                    classify_process(process.pid, &process.executable, process.start_ticks,)
                        != ProcessIdentity::Exact,
                    "orphaned {} process PID {} did not exit; runtime files retained",
                    process.core,
                    process.pid
                );
            }
            ProcessIdentity::DifferentProcess => {}
            ProcessIdentity::Unverifiable => anyhow::bail!(
                "orphan candidate PID {} became unverifiable; no further signal was sent and runtime files were retained",
                process.pid
            ),
        }
    }

    for process in &processes {
        if process.config.exists() {
            fs::remove_file(&process.config).with_context(|| {
                format!("could not remove orphaned {} runtime config", process.core)
            })?;
        }
        println!(
            "Recovered orphaned Proxyctl-managed {} process (PID {}).",
            process.core, process.pid
        );
    }
    Ok(())
}

/// Clear foreground state only when it still belongs to the exact process we waited for.
#[cfg(target_os = "linux")]
fn finish_foreground(
    state_path: &Path,
    pid: u32,
    start_ticks: u64,
    executable: &Path,
    exit_success: bool,
) -> anyhow::Result<()> {
    let (runtime, expected_state_path) = paths()?;
    ensure!(
        state_path == expected_state_path.as_path(),
        "foreground activation state path changed; refusing cleanup"
    );
    let _lock = RuntimeLock::acquire(&runtime)?;
    let bytes = match fs::read(state_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // The top-level stop command may already have removed this child's state.
            return Ok(());
        }
        Err(error) => return Err(error).context("cannot read foreground activation state"),
    };
    let state: ActiveProcess = serde_json::from_slice(&bytes)
        .context("foreground activation state is corrupt; refusing cleanup")?;
    if state.pid != pid
        || state.start_ticks != start_ticks
        || state.executable.as_path() != executable
    {
        // A newer activation or a reused PID owns the shared state path.
        return Ok(());
    }
    ensure!(
        state.tun.is_none() && state.start_ticks > 0,
        "foreground activation state has an invalid process identity; refusing cleanup"
    );
    ensure!(
        state.config.parent() == Some(runtime.as_path())
            && state
                .config
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("active-")),
        "foreground config path is outside the private runtime directory; refusing cleanup"
    );
    ensure!(
        !matches_process(state.pid, &state.executable, state.start_ticks),
        "foreground process still matches its recorded identity; refusing to remove its state"
    );
    fs::remove_file(&state.config).context("could not remove exited foreground core config")?;
    fs::remove_file(state_path).context("could not remove exited foreground activation state")?;
    if !exit_success {
        eprintln!("The foreground core exited unsuccessfully; its exact stale state was cleaned.");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
