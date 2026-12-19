//! Exact managed-process identity checks and pidfd signaling.
use std::{
    fs,
    net::TcpStream,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use anyhow::ensure;

pub(super) const WAIT: Duration = Duration::from_secs(10);
const IDENTITY_POLL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcessSnapshot {
    state: char,
    start_ticks: u64,
}

fn parse_process_stat(stat: &str) -> Option<ProcessSnapshot> {
    let fields = stat.get(stat.rfind(')')? + 2..)?.split_whitespace();
    let mut fields = fields;
    let state = fields.next()?.chars().next()?;
    let start_ticks = fields.nth(18)?.parse().ok()?;
    Some(ProcessSnapshot { state, start_ticks })
}

#[cfg(target_os = "linux")]
fn process_snapshot(pid: u32) -> Option<ProcessSnapshot> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_process_stat(&stat)
}

#[cfg(target_os = "linux")]
pub(super) fn start_ticks(pid: u32) -> Option<u64> {
    process_snapshot(pid).map(|snapshot| snapshot.start_ticks)
}

fn snapshot_is_running(snapshot: ProcessSnapshot, ticks: u64) -> bool {
    snapshot.start_ticks == ticks && snapshot.state != 'Z' && snapshot.state != 'X'
}

#[cfg(target_os = "linux")]
fn process_is_running(pid: u32, ticks: u64) -> bool {
    process_snapshot(pid).is_some_and(|snapshot| snapshot_is_running(snapshot, ticks))
}
#[cfg(target_os = "linux")]
pub(super) fn executable(pid: u32) -> Option<PathBuf> {
    fs::canonicalize(format!("/proc/{pid}/exe")).ok()
}
#[cfg(target_os = "linux")]
pub(super) fn matches_process(pid: u32, expected: &Path, ticks: u64) -> bool {
    start_ticks(pid) == Some(ticks) && executable(pid).as_deref() == Some(expected)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProcessIdentity {
    Exact,
    DifferentProcess,
    Unverifiable,
}

/// Distinguish an exited/reused PID from a still-live process whose identity
/// no longer matches the persisted record. The latter must never be cleaned up
/// as stale because it may still be the core holding the listener.
#[cfg(target_os = "linux")]
pub(super) fn classify_process(pid: u32, expected: &Path, ticks: u64) -> ProcessIdentity {
    match start_ticks(pid) {
        Some(actual_ticks) if actual_ticks != ticks => ProcessIdentity::DifferentProcess,
        Some(_) if !process_is_running(pid, ticks) => ProcessIdentity::DifferentProcess,
        Some(_) => match executable(pid) {
            Some(actual) if actual == expected => ProcessIdentity::Exact,
            _ => ProcessIdentity::Unverifiable,
        },
        None if Path::new(&format!("/proc/{pid}")).exists() => ProcessIdentity::Unverifiable,
        None => ProcessIdentity::DifferentProcess,
    }
}
#[cfg(target_os = "linux")]
pub(super) fn await_identity(pid: u32, expected: &Path, timeout: Duration) -> anyhow::Result<u64> {
    let start = Instant::now();
    loop {
        if let (Some(ticks), Some(actual)) = (start_ticks(pid), executable(pid))
            && actual == expected
        {
            return Ok(ticks);
        }
        ensure!(
            start.elapsed() < timeout,
            "could not verify the managed process identity"
        );
        thread::sleep(IDENTITY_POLL);
    }
}
#[cfg(target_os = "linux")]
pub(super) fn await_listener(
    pid: u32,
    ticks: u64,
    port: u16,
    timeout: Duration,
) -> anyhow::Result<()> {
    let start = Instant::now();
    loop {
        ensure!(
            start_ticks(pid) == Some(ticks),
            "managed core exited before listener readiness"
        );
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Ok(());
        }
        ensure!(
            start.elapsed() < timeout,
            "managed core did not open its loopback listener"
        );
        thread::sleep(IDENTITY_POLL);
    }
}
#[cfg(target_os = "linux")]
pub(super) fn wait_exit(pid: u32, ticks: u64, timeout: Duration) {
    let start = Instant::now();
    while process_is_running(pid, ticks) && start.elapsed() < timeout {
        thread::sleep(IDENTITY_POLL);
    }
}
#[cfg(target_os = "linux")]
pub(super) fn signal_verified(
    pid: u32,
    expected: &Path,
    ticks: u64,
    signal: i32,
) -> anyhow::Result<()> {
    ensure!(
        matches_process(pid, expected, ticks),
        "process identity changed; refusing signal"
    );
    // pidfd pins the signal target to this process instance and prevents PID-reuse races.
    // SAFETY: scalar PID/flags; successful result is an owned descriptor.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) as i32 };
    ensure!(fd >= 0, "could not obtain pidfd; refusing to signal by PID");
    // The PID could have been reused between the first identity check and pidfd_open.
    // Recheck while holding the pidfd; after this, signalling the pidfd cannot target a
    // later process that reuses the numeric PID.
    if !matches_process(pid, expected, ticks) {
        // SAFETY: fd was opened above and is owned here.
        unsafe {
            libc::close(fd);
        }
        anyhow::bail!("process identity changed after pidfd acquisition; refusing signal");
    }
    // SAFETY: fd is a valid pidfd and siginfo is unused for this syscall.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    // SAFETY: fd was opened above and is owned here.
    unsafe {
        libc::close(fd);
    }
    ensure!(result == 0, "could not signal tracked process");
    Ok(())
}

#[cfg(test)]
mod stat_tests {
    use super::*;

    #[test]
    fn parses_linux_process_state_and_start_ticks() {
        let stat = "42 (proxyctl-core) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20";
        assert_eq!(
            parse_process_stat(stat),
            Some(ProcessSnapshot {
                state: 'S',
                start_ticks: 987654
            })
        );
        let zombie = stat.replacen(") S ", ") Z ", 1);
        let zombie = parse_process_stat(&zombie).unwrap();
        assert_eq!(zombie.state, 'Z');
        assert!(!snapshot_is_running(zombie, 987654));
        let dead = ProcessSnapshot {
            state: 'X',
            start_ticks: 987654,
        };
        assert!(!snapshot_is_running(dead, 987654));
        assert!(!snapshot_is_running(zombie, 987655));
        assert!(parse_process_stat("malformed stat").is_none());
    }
}

