//! Readiness evidence records and host DNS/firewall invariance checks.
use anyhow::{Result, ensure};
use std::net::SocketAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceEvidence {
    pub name: String,
    pub index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessEvidence {
    pub core_process_verified: bool,
    pub local_listener: Option<SocketAddr>,
    pub tun_interface: Option<InterfaceEvidence>,
    pub route_policy_verified: bool,
    pub core_outbound_socket_mark: Option<u32>,
    pub physical_egress_bypass_verified: bool,
    pub proxied_traffic_verified: bool,
    pub dns_unchanged: bool,
    pub firewall_unchanged: bool,
}

/// The expected resources are taken from the persisted activation manifest, never guessed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessExpectation<'a> {
    pub interface_name: &'a str,
    pub interface_index: u32,
    pub core_mark: u32,
    pub core_mark_mask: u32,
}

/// Compare pre-activation and current host DNS/firewall snapshots.
///
/// Route and interface fields are intentionally excluded because the activation owns those
/// changes. DNS configuration and the complete read-only firewall summary must remain equal.
/// Both snapshots must contain usable inspection evidence; unavailable DNS/firewall data is
/// never treated as proof that the host configuration stayed unchanged.
pub fn verify_host_network_unchanged(
    baseline: &super::super::NetworkStatus,
    current: &super::super::NetworkStatus,
) -> Result<()> {
    ensure!(
        baseline.dns_inspected && current.dns_inspected,
        "DNS state must be successfully inspected in both host snapshots"
    );
    ensure!(
        baseline.firewall.backend != "not available"
            && current.firewall.backend != "not available"
            && !baseline.firewall.detail.contains("failed")
            && !current.firewall.detail.contains("failed")
            && !baseline.firewall.detail.contains("unrecognized")
            && !current.firewall.detail.contains("unrecognized")
            && !baseline.firewall.detail.contains("not permitted")
            && !current.firewall.detail.contains("not permitted")
            && (baseline.firewall.backend != "iptables"
                || baseline
                    .firewall
                    .detail
                    .contains("2 address family commands"))
            && (current.firewall.backend != "iptables"
                || current
                    .firewall
                    .detail
                    .contains("2 address family commands")),
        "firewall state is unavailable or incomplete in a host snapshot"
    );
    ensure!(
        baseline.dns_servers == current.dns_servers
            && baseline.resolv_conf_target == current.resolv_conf_target
            && baseline.systemd_resolved_runtime == current.systemd_resolved_runtime
            && baseline.network_manager_runtime == current.network_manager_runtime,
        "host DNS configuration changed during TUN activation"
    );
    ensure!(
        baseline.firewall == current.firewall,
        "host firewall snapshot changed during TUN activation"
    );
    Ok(())
}
