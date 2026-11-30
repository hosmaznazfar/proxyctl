//! User-owned activation markers and atomic loopback/TUN handoff coordination.

use super::{CoreId, runtime_lock::ActivationRuntimeGuard};

#[cfg(target_os = "linux")]
use super::{
    ActiveProcess, activate_if_idle, core_from_session_name, ensure_port_available,
    managed_cores_path, matches_process, paths, runtime_lock::RuntimeLock, stop_locked,
    write_atomic,
};
#[cfg(target_os = "linux")]
use anyhow::{Context, ensure};
#[cfg(target_os = "linux")]
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
};
/// Identity of the currently tracked unprivileged loopback session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveLoopbackSession {
    pub node_id: u64,
    pub core: CoreId,
    pub port: u16,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviousLoopbackSession {
    node_id: u64,
    core: String,
    port: u16,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingTunSession {
    schema_version: u16,
    activation_id: String,
    generation: u64,
}

/// Atomically verify and stop the active loopback core for a TUN transition.
///
/// The activation lock covers both identity validation and stop, so a concurrent activation
/// cannot cause this operation to stop a different node/core than the one it returns.
#[cfg(target_os = "linux")]
pub fn stop_active_loopback_for_tun() -> anyhow::Result<ActiveLoopbackSession> {
    let (runtime, state_path) = paths()?;
    let _lock = RuntimeLock::acquire(&runtime)?;
    ensure!(
        !runtime.join("tun-session.json").exists(),
        "a privileged TUN session or handoff is already pending"
    );
    let state: ActiveProcess = serde_json::from_slice(
        &fs::read(&state_path).context("no Proxyctl-managed loopback session is active")?,
    )
    .context("Proxyctl activation state is corrupt; refusing to transition it to TUN")?;
    ensure!(
        state.tun.is_none(),
        "the tracked session is already a legacy TUN session; use 'proxyctl tun stop' to recover it"
    );
    ensure!(
        state.node_id != 0
            && state.port >= 1024
            && state.start_ticks > 0
            && matches_process(state.pid, &state.executable, state.start_ticks),
        "active loopback process identity does not match its recorded session"
    );
    let core = core_from_session_name(&state.core)
        .ok_or_else(|| anyhow::anyhow!("active loopback state names an unsupported core"))?;
    let active = ActiveLoopbackSession {
        node_id: state.node_id,
        core,
        port: state.port,
    };
    let previous_path = runtime.join("tun-previous.json");
    ensure!(
        !previous_path.exists(),
        "a previous loopback restoration is already pending; recover or restore it before another TUN transition"
    );
    let previous = PreviousLoopbackSession {
        node_id: active.node_id,
        core: active.core.as_str().to_owned(),
        port: active.port,
    };
    write_atomic(&previous_path, &serde_json::to_vec(&previous)?)?;
    if let Err(error) = stop_locked(&runtime, &state_path, &managed_cores_path()?) {
        // If the active state remains, the loopback process was not fully transitioned and
        // must not be restored over itself. If it disappeared, retain the marker for recovery.
        if state_path.exists() {
            let _ = fs::remove_file(&previous_path);
        }
        return Err(error).context("cannot stop the active loopback process for TUN transition");
    }
    Ok(active)
}

#[cfg(not(target_os = "linux"))]
pub fn stop_active_loopback_for_tun() -> anyhow::Result<ActiveLoopbackSession> {
    anyhow::bail!("managed TUN activation is supported only on Linux")
}

/// Guard held from the user-owned TUN marker through supervisor startup acknowledgement.
pub type TunHandoffGuard = ActivationRuntimeGuard;

/// Atomically persist the user-owned TUN hint and reserve the activation slot for handoff.
///
/// `require_previous_loopback` is true for `tun start`, which must retain the saved
/// loopback marker. Direct `use --tun` starts require no prior session marker.
#[cfg(target_os = "linux")]
pub fn begin_tun_session_handoff(
    activation_id: &str,
    generation: u64,
    require_previous_loopback: bool,
) -> anyhow::Result<TunHandoffGuard> {
    ensure!(
        activation_id.len() == 36
            && activation_id.bytes().enumerate().all(|(index, byte)| {
                if [8, 13, 18, 23].contains(&index) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()
                }
            }),
        "invalid TUN activation identity for user runtime marker"
    );
    ensure!(generation > 0, "TUN marker generation must be non-zero");
    let (runtime, state_path) = paths()?;
    let lock = RuntimeLock::acquire(&runtime)?;
    ensure!(
        !state_path.exists(),
        "a loopback session became active before the TUN handoff"
    );
    let marker_path = runtime.join("tun-session.json");
    ensure!(
        !marker_path.exists(),
        "a TUN session marker already exists; recover it before starting another session"
    );
    let previous_path = runtime.join("tun-previous.json");
    if require_previous_loopback {
        ensure!(
            previous_path.exists(),
            "the saved loopback session disappeared before TUN handoff"
        );
    } else {
        ensure!(
            !previous_path.exists(),
            "a previous loopback restoration is pending; run 'proxyctl tun stop' first"
        );
    }
    let marker = PendingTunSession {
        schema_version: 1,
        activation_id: activation_id.to_owned(),
        generation,
    };
    write_atomic(&marker_path, &serde_json::to_vec(&marker)?)?;
    Ok(TunHandoffGuard { _lock: lock })
}

#[cfg(not(target_os = "linux"))]
pub fn begin_tun_session_handoff(
    _activation_id: &str,
    _generation: u64,
    _require_previous_loopback: bool,
) -> anyhow::Result<TunHandoffGuard> {
    anyhow::bail!("managed TUN activation is supported only on Linux")
}

/// Wait for any in-progress TUN handoff to release the activation lock.
#[cfg(target_os = "linux")]
pub fn synchronize_tun_handoff() -> anyhow::Result<()> {
    let (runtime, _) = paths()?;
    let _lock = RuntimeLock::acquire(&runtime)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn synchronize_tun_handoff() -> anyhow::Result<()> {
    Ok(())
}

/// Acquire the activation reservation for a TUN stop/recovery transaction.
#[cfg(target_os = "linux")]
pub fn acquire_tun_stop_guard() -> anyhow::Result<ActivationRuntimeGuard> {
    let (runtime, _) = paths()?;
    Ok(ActivationRuntimeGuard {
        _lock: RuntimeLock::acquire(&runtime)?,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn acquire_tun_stop_guard() -> anyhow::Result<ActivationRuntimeGuard> {
    anyhow::bail!("managed TUN recovery is supported only on Linux")
}

/// Whether a TUN handoff or session is pending in the current user's runtime.
#[cfg(target_os = "linux")]
pub fn has_pending_tun_session() -> anyhow::Result<bool> {
    let (runtime, _) = paths()?;
    Ok(runtime.join("tun-session.json").exists())
}

#[cfg(not(target_os = "linux"))]
pub fn has_pending_tun_session() -> anyhow::Result<bool> {
    Ok(false)
}

/// Remove the user-owned TUN hint only after privileged recovery or session completion.
#[cfg(target_os = "linux")]
pub fn clear_tun_session_marker() -> anyhow::Result<bool> {
    let guard = acquire_tun_stop_guard()?;
    clear_tun_session_marker_with_guard(&guard)
}

#[cfg(target_os = "linux")]
pub fn clear_tun_session_marker_with_guard(
    _guard: &ActivationRuntimeGuard,
) -> anyhow::Result<bool> {
    let (runtime, _) = paths()?;
    let marker_path = runtime.join("tun-session.json");
    if !marker_path.exists() {
        return Ok(false);
    }
    let metadata =
        fs::symlink_metadata(&marker_path).context("cannot inspect pending TUN session marker")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == unsafe { libc::getuid() }
            && metadata.permissions().mode() & 0o7777 == 0o600
            && metadata.nlink() == 1,
        "pending TUN session marker has an unsafe identity or mode"
    );
    let marker: PendingTunSession = serde_json::from_slice(&fs::read(&marker_path)?)
        .context("pending TUN session marker is corrupt")?;
    ensure!(
        marker.schema_version == 1
            && marker.generation > 0
            && marker.activation_id.len() == 36
            && marker
                .activation_id
                .bytes()
                .enumerate()
                .all(|(index, byte)| {
                    if [8, 13, 18, 23].contains(&index) {
                        byte == b'-'
                    } else {
                        byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()
                    }
                }),
        "pending TUN session marker contains invalid identity data"
    );
    fs::remove_file(&marker_path).context("cannot remove completed TUN session marker")?;
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
pub fn clear_tun_session_marker() -> anyhow::Result<bool> {
    Ok(false)
}

#[cfg(not(target_os = "linux"))]
pub fn clear_tun_session_marker_with_guard(
    _guard: &ActivationRuntimeGuard,
) -> anyhow::Result<bool> {
    Ok(false)
}

/// Report whether a prior loopback session is awaiting restoration after TUN mode.
#[cfg(target_os = "linux")]
pub fn has_pending_previous_loopback() -> anyhow::Result<bool> {
    let (runtime, _) = paths()?;
    Ok(runtime.join("tun-previous.json").exists())
}

#[cfg(not(target_os = "linux"))]
pub fn has_pending_previous_loopback() -> anyhow::Result<bool> {
    Ok(false)
}

/// Discard a saved loopback restoration marker when the user requests a full stop.
#[cfg(target_os = "linux")]
pub fn discard_previous_loopback_marker() -> anyhow::Result<bool> {
    let guard = acquire_tun_stop_guard()?;
    discard_previous_loopback_marker_with_guard(&guard)
}

#[cfg(target_os = "linux")]
pub fn discard_previous_loopback_marker_with_guard(
    _guard: &ActivationRuntimeGuard,
) -> anyhow::Result<bool> {
    let (runtime, _) = paths()?;
    let previous_path = runtime.join("tun-previous.json");
    if !previous_path.exists() {
        return Ok(false);
    }
    let metadata = fs::symlink_metadata(&previous_path)
        .context("cannot inspect pending loopback restoration metadata")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == unsafe { libc::getuid() }
            && metadata.permissions().mode() & 0o7777 == 0o600
            && metadata.nlink() == 1,
        "pending loopback restoration metadata has an unsafe identity or mode"
    );
    let previous: PreviousLoopbackSession = serde_json::from_slice(&fs::read(&previous_path)?)
        .context("pending loopback restoration metadata is corrupt")?;
    ensure!(
        previous.node_id != 0
            && previous.port >= 1024
            && core_from_session_name(&previous.core).is_some(),
        "pending loopback restoration metadata contains invalid values"
    );
    fs::remove_file(&previous_path)
        .context("cannot discard previous loopback restoration metadata")?;
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
pub fn discard_previous_loopback_marker() -> anyhow::Result<bool> {
    Ok(false)
}

#[cfg(not(target_os = "linux"))]
pub fn discard_previous_loopback_marker_with_guard(
    _guard: &ActivationRuntimeGuard,
) -> anyhow::Result<bool> {
    Ok(false)
}

/// Restore the saved loopback session after a TUN session has been stopped or failed.
///
/// The marker is user-owned and is used only to re-resolve the node through the ordinary
/// activation path. The activation lock enforces an idle-only start so this cannot replace
/// a session created concurrently by another Proxyctl process.
#[cfg(target_os = "linux")]
pub fn restore_previous_loopback_if_any() -> anyhow::Result<bool> {
    let (runtime, state_path) = paths()?;
    let previous_path = runtime.join("tun-previous.json");
    let previous = {
        let _lock = RuntimeLock::acquire(&runtime)?;
        if !previous_path.exists() {
            return Ok(false);
        }
        let metadata = fs::symlink_metadata(&previous_path)
            .context("cannot inspect pending loopback restoration metadata")?;
        ensure!(
            metadata.file_type().is_file()
                && metadata.uid() == unsafe { libc::getuid() }
                && metadata.permissions().mode() & 0o7777 == 0o600
                && metadata.nlink() == 1,
            "pending loopback restoration metadata has an unsafe identity or mode"
        );
        let previous: PreviousLoopbackSession = serde_json::from_slice(&fs::read(&previous_path)?)
            .context("pending loopback restoration metadata is corrupt")?;
        ensure!(
            previous.node_id != 0 && previous.port >= 1024,
            "pending loopback restoration metadata contains invalid values"
        );
        ensure!(
            core_from_session_name(&previous.core).is_some(),
            "pending loopback restoration metadata names an unsupported core"
        );
        if state_path.exists() {
            let state: ActiveProcess = serde_json::from_slice(&fs::read(&state_path)?)
                .context("active Proxyctl session state is corrupt")?;
            ensure!(
                state.node_id == previous.node_id
                    && state.core == previous.core
                    && state.port == previous.port
                    && state.tun.is_none()
                    && matches_process(state.pid, &state.executable, state.start_ticks),
                "another Proxyctl-managed session is active; preserving the pending loopback restoration marker"
            );
            fs::remove_file(&previous_path)
                .context("cannot remove already-completed loopback restoration metadata")?;
            return Ok(true);
        }
        previous
    };

    let core = core_from_session_name(&previous.core)
        .ok_or_else(|| anyhow::anyhow!("pending loopback restoration core is unsupported"))?;
    if let Err(activation_error) =
        activate_if_idle(previous.node_id, core, Some(previous.port), false)
    {
        // Another concurrent TUN-stop path may have restored the same session after this
        // caller read the marker. Accept only that exact live node/core/port identity.
        let _lock = RuntimeLock::acquire(&runtime)?;
        if state_path.exists() {
            let state: ActiveProcess = serde_json::from_slice(&fs::read(&state_path)?)
                .context("active loopback state is corrupt during restoration reconciliation")?;
            ensure!(
                state.node_id == previous.node_id
                    && state.core == previous.core
                    && state.port == previous.port
                    && state.tun.is_none()
                    && matches_process(state.pid, &state.executable, state.start_ticks),
                "another session won the loopback slot; preserving restoration metadata"
            );
            fs::remove_file(&previous_path)
                .context("cannot remove concurrently completed loopback restoration metadata")?;
            return Ok(true);
        }
        return Err(activation_error).context("cannot restore the previous loopback session");
    }

    let _lock = RuntimeLock::acquire(&runtime)?;
    let state: ActiveProcess = serde_json::from_slice(&fs::read(&state_path)?)
        .context("restored loopback session state disappeared before marker cleanup")?;
    ensure!(
        state.node_id == previous.node_id
            && state.core == previous.core
            && state.port == previous.port
            && state.tun.is_none()
            && matches_process(state.pid, &state.executable, state.start_ticks),
        "restored loopback process does not match the saved session; preserving restoration marker"
    );
    fs::remove_file(&previous_path)
        .context("cannot remove completed loopback restoration metadata")?;
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
pub fn restore_previous_loopback_if_any() -> anyhow::Result<bool> {
    anyhow::bail!("managed TUN activation is supported only on Linux")
}

/// Require a clean unprivileged activation slot before handing a new TUN request to sudo.
#[cfg(target_os = "linux")]
pub fn ensure_tun_start_available(port: u16) -> anyhow::Result<()> {
    let (runtime, state_path) = paths()?;
    let _lock = RuntimeLock::acquire(&runtime)?;
    ensure!(
        !state_path.exists(),
        "a Proxyctl-managed core is already active; stop it before starting a separate TUN session"
    );
    ensure!(
        !runtime.join("tun-session.json").exists(),
        "a privileged TUN session or handoff is already pending"
    );
    ensure_port_available(port)
}

#[cfg(not(target_os = "linux"))]
pub fn ensure_tun_start_available(_port: u16) -> anyhow::Result<()> {
    anyhow::bail!("managed TUN activation is supported only on Linux")
}
