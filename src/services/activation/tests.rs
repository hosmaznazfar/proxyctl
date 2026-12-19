#[cfg(target_os = "linux")]
use super::system::{configure_process_identity, set_process_comm};
use super::*;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
#[test]
fn tun_baseline_reports_exact_changed_categories() {
    let baseline = state::TunBaseline {
        interfaces: vec!["lo".into()],
        tun_interfaces: vec![],
        default_routes: vec!["IPv4 default via wlan0".into()],
        dns_servers: vec!["127.0.0.53".into()],
        resolv_conf_target: Some("/run/systemd/resolve/stub-resolv.conf".into()),
        ipv4_routes: vec!["main-route".into()],
        ipv6_routes: vec!["main-v6-route".into()],
        ipv4_rules: vec!["main-rule".into()],
        ipv6_rules: vec!["main-v6-rule".into()],
    };
    let mut current = baseline.clone();
    current.ipv4_routes.push("unexpected-route".into());
    current.dns_servers = vec!["1.1.1.1".into()];
    assert_eq!(
        baseline.differences(&current),
        vec!["DNS nameservers", "IPv4 routing tables"]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn loopback_session_core_mapping_supports_all_native_tun_cores() {
    assert_eq!(core_from_session_name("sing-box"), Some(CoreId::SingBox));
    assert_eq!(core_from_session_name("xray"), Some(CoreId::Xray));
    assert_eq!(core_from_session_name("mihomo"), Some(CoreId::Mihomo));
    assert_eq!(core_from_session_name("unknown"), None);
}

#[test]
fn legacy_tun_recovery_ignores_unrelated_interface_and_dns_changes() {
    let baseline = state::TunBaseline {
        interfaces: vec!["lo".into(), "docker0".into()],
        tun_interfaces: vec![],
        default_routes: vec!["IPv4 default via wlan0".into()],
        dns_servers: vec!["127.0.0.53".into()],
        resolv_conf_target: None,
        ipv4_routes: vec!["main-route".into(), "docker-route".into()],
        ipv6_routes: vec!["main-v6-route".into()],
        ipv4_rules: vec!["main-rule".into()],
        ipv6_rules: vec!["main-v6-rule".into()],
    };
    let mut current = baseline.clone();
    current.interfaces = vec!["lo".into(), "wlan0".into()];
    current.dns_servers = vec!["1.1.1.1".into()];
    current.ipv4_routes.retain(|route| route != "docker-route");
    assert!(legacy_tun_snapshot_is_safe_to_retire(&baseline, &current));
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_tun_recovery_refuses_tun_interfaces_and_new_routes_or_rules() {
    let baseline = state::TunBaseline {
        interfaces: vec!["lo".into()],
        tun_interfaces: vec![],
        default_routes: vec![],
        dns_servers: vec![],
        resolv_conf_target: None,
        ipv4_routes: vec!["main-route".into()],
        ipv6_routes: vec![],
        ipv4_rules: vec!["main-rule".into()],
        ipv6_rules: vec![],
    };
    let mut current = baseline.clone();
    current.tun_interfaces.push("tun-proxyctl".into());
    assert!(!legacy_tun_snapshot_is_safe_to_retire(&baseline, &current));

    current = baseline.clone();
    current.ipv4_routes.push("new-route".into());
    assert!(!legacy_tun_snapshot_is_safe_to_retire(&baseline, &current));

    current = baseline.clone();
    current.ipv6_rules.push("new-rule".into());
    assert!(!legacy_tun_snapshot_is_safe_to_retire(&baseline, &current));
}

#[cfg(target_os = "linux")]
#[cfg(target_os = "linux")]
#[test]
fn old_activation_state_without_tun_manifest_remains_readable() {
    let state = serde_json::json!({
        "pid": 10, "start_ticks": 20, "executable": "/managed/sing-box",
        "config": "/runtime/active-1-sing-box.json", "node_id": 1,
        "core": "sing-box", "port": 1080
    });
    let parsed: ActiveProcess = serde_json::from_value(state).unwrap();
    assert!(parsed.tun.is_none());
}

#[test]
fn listen_port_preflight_rejects_an_occupied_loopback_port() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    assert!(ensure_port_available(port).is_err());
}

#[test]
fn tun_activation_is_rejected_before_any_network_or_process_operation() {
    assert!(ensure_tun_mode_disabled(false).is_ok());
    let error = ensure_tun_mode_disabled(true).unwrap_err().to_string();
    assert!(error.contains("dedicated generation-bound Xray broker lifecycle"));
    assert!(error.contains("not the loopback activation path"));
}

#[test]
fn legacy_tun_activation_api_stays_fail_closed() {
    let error = ensure_tun_session_backend_ready().unwrap_err().to_string();
    assert!(error.contains("legacy helper-managed TUN activation API is disabled"));
    assert!(error.contains("proxyctl use --tun"));
    assert!(error.contains("proxyctl tun start"));
}

#[cfg(target_os = "linux")]
#[test]
fn managed_process_uses_unified_proxyctl_argv0_without_changing_executable() {
    // tail keeps its original argv storage intact, unlike some utilities that
    // rewrite or clear argv after startup.
    let tail = find_program("tail").unwrap();
    let executable_path = fs::canonicalize(&tail).unwrap();
    let mut command = Command::new(&executable_path);
    command.args(["-f", "/dev/null"]);
    configure_process_identity(&mut command);
    let mut child = command.spawn().unwrap();
    let pid = child.id();
    let _ = set_process_comm(pid);
    await_identity(pid, &executable_path, Duration::from_secs(2)).unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    let argv0 = loop {
        let command_line = fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        let argv0 = command_line
            .split(|byte| *byte == 0)
            .next()
            .unwrap_or_default();
        if argv0 == PROCESS_NAME.as_bytes() {
            break argv0.to_vec();
        }
        assert!(
            Instant::now() < deadline,
            "managed child did not retain the configured Proxyctl argv[0]"
        );
        thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(argv0, PROCESS_NAME.as_bytes());
    assert_eq!(executable(pid).as_deref(), Some(executable_path.as_path()));
    child.kill().unwrap();
    child.wait().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn process_identity_includes_start_ticks_and_executable() {
    let pid = std::process::id();
    let exe = executable(pid).unwrap();
    let ticks = start_ticks(pid).unwrap();
    assert!(matches_process(pid, &exe, ticks));
    assert!(!matches_process(pid, &exe, ticks + 1));
}
#[cfg(target_os = "linux")]
#[test]
fn process_identity_classification_distinguishes_reuse_from_uncertainty() {
    let pid = std::process::id();
    let exe = executable(pid).unwrap();
    let ticks = start_ticks(pid).unwrap();

    assert_eq!(classify_process(pid, &exe, ticks), ProcessIdentity::Exact);
    assert_eq!(
        classify_process(pid, &exe, ticks.saturating_add(1)),
        ProcessIdentity::DifferentProcess
    );
    assert_eq!(
        classify_process(
            pid,
            Path::new("/definitely/not/the/current/executable"),
            ticks
        ),
        ProcessIdentity::Unverifiable
    );
}

#[cfg(target_os = "linux")]
#[test]
fn stop_retains_state_and_config_when_live_pid_executable_identity_changes() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let state_path = runtime.join("active.json");
    let (managed, fake) = test_managed_root(dir.path());
    let managed = fs::canonicalize(managed).unwrap();
    let fake = fs::canonicalize(fake).unwrap();
    let config = runtime.join("active-77-sing-box.json");
    fs::write(&config, b"{}").unwrap();

    let state = ActiveProcess {
        pid: std::process::id(),
        start_ticks: start_ticks(std::process::id()).unwrap(),
        executable: fake,
        config: config.clone(),
        node_id: 77,
        core: "sing-box".into(),
        port: 10909,
        tun: None,
    };
    fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();

    let error = stop_locked(&runtime, &state_path, &managed).unwrap_err();
    assert!(error.to_string().contains("identity cannot be verified"));
    assert!(state_path.exists(), "ownership record must be retained");
    assert!(config.exists(), "runtime config must be retained");
    assert!(start_ticks(std::process::id()).is_some());
}

#[cfg(target_os = "linux")]
#[test]
fn stop_cleans_state_for_a_reused_pid_without_signalling_the_new_process() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let state_path = runtime.join("active.json");
    let (managed, fake) = test_managed_root(dir.path());
    let managed = fs::canonicalize(managed).unwrap();
    let fake = fs::canonicalize(fake).unwrap();
    let config = runtime.join("active-78-sing-box.json");
    fs::write(&config, b"{}").unwrap();

    let state = ActiveProcess {
        pid: std::process::id(),
        start_ticks: start_ticks(std::process::id()).unwrap().saturating_add(1),
        executable: fake,
        config: config.clone(),
        node_id: 78,
        core: "sing-box".into(),
        port: 10909,
        tun: None,
    };
    fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();

    stop_locked(&runtime, &state_path, &managed).unwrap();
    assert!(!state_path.exists());
    assert!(!config.exists());
    assert!(
        start_ticks(std::process::id()).is_some(),
        "the current process must not be signalled"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn pidfd_stop_signals_only_the_verified_fake_process_instance() {
    // Use a bounded-duration sleeper rather than tail -f /dev/null. Some
    // environments or test runners can terminate follow-mode tail processes,
    // which makes the identity assertion flaky before the test sends a signal.
    let sleep = find_program("sleep").unwrap();
    let exe = fs::canonicalize(sleep).unwrap();
    let mut child = Command::new(&exe)
        .arg("3600")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    // Resolve the expected binary independently of /proc so the test cannot
    // accidentally pin the short-lived pre-exec image returned by spawn().
    let ticks = await_identity(pid, &exe, Duration::from_secs(2)).unwrap();

    assert!(signal_verified(pid, &exe, ticks.saturating_add(1), libc::SIGTERM).is_err());
    assert!(
        matches_process(pid, &exe, ticks),
        "a rejected identity must leave the verified child running"
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match signal_verified(pid, &exe, ticks, libc::SIGTERM) {
            Ok(()) => break,
            Err(error) if matches_process(pid, &exe, ticks) && Instant::now() < deadline => {
                let _ = error;
                thread::sleep(POLL);
            }
            Err(error) => panic!("could not signal the still-verified fake child: {error:#}"),
        }
    }
    child.wait().unwrap();
    assert!(!matches_process(pid, &exe, ticks));
}

#[cfg(target_os = "linux")]
fn test_managed_root(directory: &Path) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let managed = directory.join("managed");
    fs::create_dir_all(&managed).unwrap();
    let source = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|path| path.join("sleep"))
        .find(|path| path.is_file())
        .expect("sleep utility is required for process lifecycle tests");
    let fake = managed.join("sleep");
    fs::copy(source, &fake).unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    (managed, fake)
}

#[cfg(target_os = "linux")]
#[test]
fn activation_switches_managed_process_and_stop_cleans_state_and_config() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let state_path = runtime.join("active.json");
    let (managed, fake) = test_managed_root(dir.path());
    let managed = fs::canonicalize(managed).unwrap();
    let fake = fs::canonicalize(fake).unwrap();
    let readiness = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = readiness.local_addr().unwrap().port();

    let mut previous_config: Option<PathBuf> = None;
    let mut previous_process: Option<(u32, PathBuf, u64)> = None;
    for (node_id, core) in [(1, "sing-box"), (2, "xray"), (3, "mihomo")] {
        let config = runtime.join(format!("active-{node_id}-{core}.json"));
        let mut command = Command::new(&fake);
        command.arg("3600");
        launch_managed(
            &runtime,
            &state_path,
            &managed,
            &fake,
            &config,
            b"{}",
            node_id,
            core,
            port,
            command,
            Duration::from_secs(2),
            false,
        )
        .unwrap();
        let state: ActiveProcess = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(state.node_id, node_id);
        assert_eq!(state.core, core);
        assert!(matches_process(
            state.pid,
            &state.executable,
            state.start_ticks
        ));
        if let Some((pid, executable, ticks)) = previous_process.take() {
            assert!(
                !matches_process(pid, &executable, ticks),
                "switching must stop the previously active process"
            );
        }
        previous_process = Some((state.pid, state.executable.clone(), state.start_ticks));
        if let Some(previous) = previous_config.take() {
            assert!(
                !previous.exists(),
                "previous activation config must be removed"
            );
        }
        previous_config = Some(config);
    }

    let final_state: ActiveProcess =
        serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    stop_locked(&runtime, &state_path, &managed).unwrap();
    assert!(!matches_process(
        final_state.pid,
        &final_state.executable,
        final_state.start_ticks
    ));
    assert!(!state_path.exists());
    assert!(!runtime.join("active-3-mihomo.json").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn readiness_failure_stops_fake_process_and_removes_runtime_files() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let state_path = runtime.join("active.json");
    let (managed, fake) = test_managed_root(dir.path());
    let managed = fs::canonicalize(managed).unwrap();
    let fake = fs::canonicalize(fake).unwrap();
    let unavailable = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = unavailable.local_addr().unwrap().port();
    drop(unavailable);
    let config = runtime.join("active-4-sing-box.json");
    let mut command = Command::new(fake.parent().unwrap().join(PROCESS_NAME));
    command.args(["-f", "/dev/null"]);

    assert!(
        launch_managed(
            &runtime,
            &state_path,
            &managed,
            &fake,
            &config,
            b"{}",
            4,
            "sing-box",
            port,
            command,
            Duration::from_millis(150),
            false,
        )
        .is_err()
    );
    assert!(!state_path.exists());
    assert!(!config.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn spawn_failure_removes_prepared_config_without_persisting_state() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    let managed = dir.path().join("managed");
    fs::create_dir_all(&runtime).unwrap();
    fs::create_dir_all(&managed).unwrap();
    let managed = fs::canonicalize(managed).unwrap();
    let state_path = runtime.join("active.json");
    let config = runtime.join("active-6-mihomo.json");
    let command = Command::new(dir.path().join("does-not-exist"));

    assert!(
        launch_managed(
            &runtime,
            &state_path,
            &managed,
            &managed.join("fake-core"),
            &config,
            b"{}",
            6,
            "mihomo",
            12347,
            command,
            Duration::from_millis(100),
            false,
        )
        .is_err()
    );
    assert!(!state_path.exists());
    assert!(!config.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn activation_refuses_fake_executable_outside_managed_directory() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let state_path = runtime.join("active.json");
    let (managed, fake) = test_managed_root(dir.path());
    let managed = fs::canonicalize(managed).unwrap();
    let fake = fs::canonicalize(fake).unwrap();
    let outside = dir.path().join("outside");
    fs::copy(&fake, &outside).unwrap();
    let config = runtime.join("active-5-xray.json");
    let command = Command::new(&outside);

    assert!(
        launch_managed(
            &runtime,
            &state_path,
            &managed,
            &outside,
            &config,
            b"{}",
            5,
            "xray",
            12345,
            command,
            Duration::from_millis(100),
            false,
        )
        .is_err()
    );
    assert!(!state_path.exists());
    assert!(!config.exists());
}

#[test]
fn persisted_state_contains_no_node_secret_fields() {
    let state = ActiveProcess {
        pid: 1,
        start_ticks: 2,
        executable: "/managed/xray".into(),
        config: "/runtime/active-1-xray.json".into(),
        node_id: 1,
        core: "xray".into(),
        port: 1234,
        tun: None,
    };
    let json = serde_json::to_string(&state).unwrap();
    assert!(!json.contains("uuid"));
    assert!(!json.contains("password"));
}
#[cfg(all(test, target_os = "linux"))]
mod tun_probe_target_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn readiness_targets_require_one_usable_address_per_family() {
        let probe = url::Url::parse("http://connectivity.example.test/generate_204").unwrap();
        let targets = build_dual_stack_probe_targets(
            &probe,
            [
                SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 80)),
                SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10), 80)),
                SocketAddr::from((Ipv4Addr::new(192, 0, 2, 11), 80)),
            ],
            204,
        )
        .unwrap();

        assert_eq!(targets.len(), 2);
        assert!(targets[0].destination.is_ipv4());
        assert!(targets[1].destination.is_ipv6());
        assert_eq!(targets[0].host_header, "connectivity.example.test");
        assert_eq!(targets[1].host_header, "connectivity.example.test");
        assert_eq!(targets[0].path, "/generate_204");
        assert_eq!(targets[1].path, "/generate_204");
    }

    #[test]
    fn readiness_targets_reject_missing_address_family() {
        let probe = url::Url::parse("http://connectivity.example.test/generate_204").unwrap();
        let result = build_dual_stack_probe_targets(
            &probe,
            [SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 80))],
            204,
        );
        assert!(result.is_err());
    }

    #[test]
    fn readiness_targets_ignore_unspecified_and_multicast_addresses() {
        let probe = url::Url::parse("http://connectivity.example.test/").unwrap();
        let result = build_dual_stack_probe_targets(
            &probe,
            [
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 80)),
                SocketAddr::from((Ipv4Addr::new(224, 0, 0, 1), 80)),
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 80)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 80)),
            ],
            204,
        );
        assert!(result.is_err());
    }
}

#[cfg(target_os = "linux")]
fn spawn_orphan_fixture(
    managed_root: &Path,
    core_name: &str,
    config: &Path,
    proxyctl_argv0: bool,
) -> (std::process::Child, PathBuf, u64) {
    use std::os::unix::fs::PermissionsExt;

    let core_directory = managed_root.join(core_name);
    fs::create_dir_all(&core_directory).unwrap();
    let executable = core_directory.join(core_name);
    if !executable.exists() {
        let source = find_program("tail").unwrap();
        let staging = core_directory.join(format!(".{core_name}.fixture"));
        fs::copy(source, &staging).unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).unwrap();
        match fs::rename(&staging, &executable) {
            Ok(()) => {}
            Err(error) if executable.exists() => {
                let _ = fs::remove_file(&staging);
                let _ = error;
            }
            Err(error) => panic!("failed to install orphan fixture executable: {error}"),
        }
    }

    let mut command = Command::new(&executable);
    command.args(["-f", config.to_str().unwrap(), "/dev/null"]);
    if proxyctl_argv0 {
        configure_process_identity(&mut command);
    }
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let _ = set_process_comm(pid);
    let ticks = await_identity(
        pid,
        &fs::canonicalize(&executable).unwrap(),
        Duration::from_secs(2),
    )
    .unwrap();
    (child, fs::canonicalize(executable).unwrap(), ticks)
}

#[cfg(target_os = "linux")]
#[test]
fn status_tolerates_missing_managed_core_directory() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let missing = dir.path().join("cores");
    assert_eq!(managed_root_for_status(&missing).unwrap(), None);
}

#[cfg(target_os = "linux")]
#[test]
fn status_reports_orphaned_managed_process_without_signalling_or_cleanup() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let managed_root = dir.path().join("cores");
    fs::create_dir_all(&managed_root).unwrap();
    let managed_root = fs::canonicalize(managed_root).unwrap();
    let config = runtime.join("active-90-sing-box-10909.json");
    fs::write(&config, b"{}").unwrap();

    let (mut child, executable, ticks) =
        spawn_orphan_fixture(&managed_root, "sing-box", &config, true);
    assert!(report_orphaned_managed_status(&runtime, &managed_root).unwrap());
    assert!(matches_process(child.id(), &executable, ticks));
    assert!(config.exists());

    child.kill().unwrap();
    child.wait().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn stop_recovers_orphaned_managed_process_when_active_state_is_missing() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let state_path = runtime.join("active.json");
    let managed_root = dir.path().join("cores");
    fs::create_dir_all(&managed_root).unwrap();
    let managed_root = fs::canonicalize(managed_root).unwrap();
    let config = runtime.join("active-91-sing-box-10909.json");
    fs::write(&config, b"{}").unwrap();

    let (mut child, executable, ticks) =
        spawn_orphan_fixture(&managed_root, "sing-box", &config, true);
    assert!(matches_process(child.id(), &executable, ticks));
    assert!(!state_path.exists());

    stop_locked(&runtime, &state_path, &managed_root).unwrap();

    assert!(!matches_process(child.id(), &executable, ticks));
    assert!(!config.exists());
    assert!(!state_path.exists());
    child.wait().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn stop_recovers_orphan_even_if_its_runtime_config_was_already_removed() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let state_path = runtime.join("active.json");
    let managed_root = dir.path().join("cores");
    fs::create_dir_all(&managed_root).unwrap();
    let managed_root = fs::canonicalize(managed_root).unwrap();
    let config = runtime.join("active-92-mihomo-10909.json");
    fs::write(&config, b"{}").unwrap();

    let (mut child, executable, ticks) =
        spawn_orphan_fixture(&managed_root, "mihomo", &config, true);
    fs::remove_file(&config).unwrap();

    stop_locked(&runtime, &state_path, &managed_root).unwrap();

    assert!(!matches_process(child.id(), &executable, ticks));
    assert!(!state_path.exists());
    child.wait().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn core_update_recovery_stops_only_orphans_for_the_selected_core() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let managed_root = dir.path().join("cores");
    fs::create_dir_all(&managed_root).unwrap();
    let managed_root = fs::canonicalize(managed_root).unwrap();

    let sing_box_config = runtime.join("active-101-sing-box-10909.json");
    let xray_config = runtime.join("active-102-xray-10909.json");
    fs::write(&sing_box_config, b"{}").unwrap();
    fs::write(&xray_config, b"{}").unwrap();

    let (mut sing_box, sing_box_exe, sing_box_ticks) =
        spawn_orphan_fixture(&managed_root, "sing-box", &sing_box_config, true);
    let (mut xray, xray_exe, xray_ticks) =
        spawn_orphan_fixture(&managed_root, "xray", &xray_config, true);

    stop_orphaned_managed_core(&runtime, &managed_root, CoreId::SingBox).unwrap();

    assert!(!matches_process(
        sing_box.id(),
        &sing_box_exe,
        sing_box_ticks
    ));
    assert!(matches_process(xray.id(), &xray_exe, xray_ticks));
    assert!(!sing_box_config.exists());
    assert!(xray_config.exists());

    xray.kill().unwrap();
    xray.wait().unwrap();
    sing_box.wait().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn core_update_orphan_recovery_defers_to_tun_lifecycle() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let managed_root = dir.path().join("cores");
    fs::create_dir_all(&managed_root).unwrap();
    let managed_root = fs::canonicalize(managed_root).unwrap();
    let config = runtime.join("active-103-sing-box-10909.json");
    fs::write(&config, b"{}").unwrap();
    fs::write(runtime.join("tun-session.json"), b"{}").unwrap();

    let (mut child, executable, ticks) =
        spawn_orphan_fixture(&managed_root, "sing-box", &config, true);
    assert!(stop_orphaned_managed_core(&runtime, &managed_root, CoreId::SingBox).is_err());

    assert!(matches_process(child.id(), &executable, ticks));
    assert!(config.exists());
    child.kill().unwrap();
    child.wait().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn orphan_recovery_ignores_processes_without_both_proxyctl_markers() {
    use tempfile::tempdir;
    let dir = tempdir().unwrap();
    let runtime = dir.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let state_path = runtime.join("active.json");
    let managed_root = dir.path().join("cores");
    fs::create_dir_all(&managed_root).unwrap();
    let managed_root = fs::canonicalize(managed_root).unwrap();

    let outside_config = dir.path().join("active-outside.json");
    fs::write(&outside_config, b"{}").unwrap();
    let (mut outside_child, outside_exe, outside_ticks) =
        spawn_orphan_fixture(&managed_root, "sing-box", &outside_config, true);

    let in_runtime_config = runtime.join("active-no-proxyctl-argv0.json");
    fs::write(&in_runtime_config, b"{}").unwrap();
    let (mut ordinary_child, ordinary_exe, ordinary_ticks) =
        spawn_orphan_fixture(&managed_root, "sing-box", &in_runtime_config, false);

    stop_locked(&runtime, &state_path, &managed_root).unwrap();

    assert!(matches_process(
        outside_child.id(),
        &outside_exe,
        outside_ticks
    ));
    assert!(matches_process(
        ordinary_child.id(),
        &ordinary_exe,
        ordinary_ticks
    ));
    outside_child.kill().unwrap();
    outside_child.wait().unwrap();
    ordinary_child.kill().unwrap();
    ordinary_child.wait().unwrap();
}
