//! Process-bound loopback listener evidence.
use anyhow::{Context, Result, ensure};
use std::{
    net::{IpAddr, SocketAddr, TcpStream},
    time::Duration,
};

pub(super) fn is_link_local_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_link_local(),
        IpAddr::V6(address) => address.is_unicast_link_local(),
    }
}

/// Actively verify a loopback listener while the exact managed core process remains alive.
///
/// A successful TCP connection is not by itself proof that the listener belongs to the core;
/// callers must use a dedicated, manifest-bound listener endpoint and retain the process
/// identity evidence. The identity is checked both before and after connecting to narrow PID
/// replacement races.
#[cfg(target_os = "linux")]
pub fn probe_core_listener(
    process: &super::super::process::ProcessIdentity,
    listener: SocketAddr,
    timeout: Duration,
) -> Result<SocketAddr> {
    ensure!(
        listener.ip().is_loopback() && listener.port() != 0,
        "core readiness listener must be a non-zero loopback socket"
    );
    ensure!(
        !timeout.is_zero() && timeout <= Duration::from_secs(5),
        "core listener probe timeout must be between zero and five seconds"
    );
    ensure!(
        process.verify()?,
        "managed core process identity is no longer present before listener probe"
    );
    verify_listener_process_ownership(process, listener)?;
    let stream = TcpStream::connect_timeout(&listener, timeout)
        .context("managed core local proxy listener did not accept a connection")?;
    ensure!(
        stream.peer_addr()? == listener,
        "connected local listener does not match the requested endpoint"
    );
    ensure!(
        process.verify()?,
        "managed core process identity changed during listener probe"
    );
    verify_listener_process_ownership(process, listener)?;
    Ok(listener)
}

#[cfg(target_os = "linux")]
pub(super) fn verify_listener_process_ownership(
    identity: &super::super::process::ProcessIdentity,
    listener: SocketAddr,
) -> Result<()> {
    use std::{collections::BTreeSet, fs};

    let handle = super::super::process::ProcessHandle::open(identity.clone())
        .context("cannot pin managed core while verifying listener ownership")?;
    let before = super::super::socket_ownership::inspect_process_sockets(&handle)?;
    let mut listener_inodes = BTreeSet::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let contents = fs::read_to_string(table)
            .with_context(|| format!("cannot inspect kernel listener table {table}"))?;
        for line in contents.lines().skip(1) {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 10 || fields[3] != "0A" {
                continue;
            }
            let Some((address, port)) = parse_proc_tcp_endpoint(fields[1], table.ends_with("tcp6"))
            else {
                continue;
            };
            if address == listener.ip()
                && port == listener.port()
                && let Ok(inode) = fields[9].parse::<u64>()
                && inode > 0
            {
                listener_inodes.insert(inode);
            }
        }
    }
    ensure!(
        !listener_inodes.is_disjoint(&before.socket_inodes),
        "loopback listener socket is not owned by the managed core process"
    );
    let after = super::super::socket_ownership::inspect_process_sockets(&handle)?;
    ensure!(
        !listener_inodes.is_disjoint(&after.socket_inodes)
            && identity.verify()?
            && !handle.is_exited()?,
        "managed core listener socket ownership changed during listener verification"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn parse_proc_tcp_endpoint(value: &str, ipv6: bool) -> Option<(std::net::IpAddr, u16)> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let (address, port) = value.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if ipv6 {
        if address.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for (index, chunk) in address.as_bytes().as_chunks::<8>().0.iter().enumerate() {
            let word = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
    } else {
        if address.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(address, 16).ok()?;
        Some((IpAddr::V4(Ipv4Addr::from(word.to_le_bytes())), port))
    }
}

#[cfg(not(target_os = "linux"))]
pub fn probe_core_listener(
    _process: &(),
    _listener: SocketAddr,
    _timeout: Duration,
) -> Result<SocketAddr> {
    anyhow::bail!("managed-core listener probing is supported only on Linux");
}
