//! Runtime paths, process launch identity, port preflight and private-file utilities.
//! Read-only host utility discovery and route snapshot helpers.
use anyhow::{Context, ensure};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::Command,
};

use crate::database::default_database_path;

use super::constants::PROCESS_NAME;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;

pub(super) fn ip_json_snapshot(arguments: &[&str]) -> anyhow::Result<Vec<String>> {
    let ip = find_program("ip")?;
    let output = Command::new(ip)
        .args(arguments)
        .output()
        .context("could not inspect Linux route tables")?;
    ensure!(
        output.status.success(),
        "could not capture the complete Linux route/rule baseline; TUN activation was not started"
    );
    let mut value: serde_json::Value = serde_json::from_slice(&output.stdout)
        .context("iproute2 returned an invalid JSON route/rule snapshot")?;
    let entries = value
        .as_array_mut()
        .context("iproute2 route/rule snapshot was not a JSON array")?;
    // IPv6 route lifetimes count down continuously; they are not route-ownership changes.
    for entry in entries.iter_mut() {
        if let Some(object) = entry.as_object_mut() {
            object.remove("expires");
        }
    }
    let mut snapshot = entries
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?;
    snapshot.sort();
    Ok(snapshot)
}

pub(super) fn find_program(name: &str) -> anyhow::Result<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return fs::canonicalize(candidate)
                .with_context(|| format!("could not resolve required utility {name}"));
        }
    }
    anyhow::bail!("required utility {name} was not found in PATH")
}

#[cfg(target_os = "linux")]
pub(super) fn configure_process_identity(command: &mut Command) {
    // argv[0] is a stable user-facing identity. The real executable path is unchanged.
    command.arg0(PROCESS_NAME);
}

#[cfg(target_os = "linux")]
pub(super) fn set_process_comm(pid: u32) -> anyhow::Result<()> {
    let path = format!("/proc/{pid}/comm");
    let mut file = OpenOptions::new()
        .write(true)
        .open(&path)
        .with_context(|| format!("could not set the Proxyctl process name for PID {pid}"))?;
    file.write_all(PROCESS_NAME.as_bytes())?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn paths() -> anyhow::Result<(PathBuf, PathBuf)> {
    let db = default_database_path()?;
    let data = db.parent().context("Proxyctl data directory unavailable")?;
    let runtime = data.join("runtime");
    Ok((runtime.clone(), runtime.join("active.json")))
}
pub(super) fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path.parent().context("runtime file has no parent")?;
    fs::create_dir_all(parent)?;
    private_dir(parent)?;
    let mut file = tempfile::Builder::new()
        .prefix(".proxyctl-runtime-")
        .tempfile_in(parent)?;
    private_fd(file.as_file().as_raw_fd())?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)
        .context("could not atomically publish private runtime file")?;
    Ok(())
}

#[cfg(unix)]
fn private_dir(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
#[cfg(not(unix))]
fn private_dir(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}
#[cfg(unix)]
fn private_fd(fd: i32) -> anyhow::Result<()> {
    ensure!(
        unsafe { libc::fchmod(fd, 0o600) } == 0,
        "could not secure private runtime file"
    );
    Ok(())
}
#[cfg(not(unix))]
fn private_fd(_fd: i32) -> anyhow::Result<()> {
    Ok(())
}
