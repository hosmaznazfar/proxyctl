//! Side-effect-limited preparation of a native TUN supervisor launch request.
//!
//! Resolves user-owned node state and validates/generates the config in the unprivileged
//! process. It deliberately does not acquire privileged runtime state or mutate networking.
use anyhow::{Context, ensure};
use std::net::ToSocketAddrs;

use crate::{
    cores::{CoreId, adapters, core_binary_path, managed_cores_path},
    database::{NodeDatabase, default_database_path},
    domain::{Protocol, ProxyNode},
    tun::{
        launch_spec::{CoreKind, GeneratedLaunchSpec, LaunchSpec, from_generated_config},
        privilege_broker::BrokerSocketTransport,
    },
};

/// Resolve a stored node and construct a bounded supervisor request, without launching it.
pub fn prepare_launch_spec(
    node_id: u64,
    core: CoreId,
    port: u16,
    probe_url: &str,
    expected_status: u16,
    foreground: bool,
    family_override: Option<crate::tun::address_family::TunAddressFamily>,
) -> anyhow::Result<LaunchSpec> {
    ensure!(node_id != 0, "node ID must be non-zero");
    ensure!(port >= 1024, "listener port must be between 1024 and 65535");
    ensure!(
        core != CoreId::Concord,
        "Concord does not support TUN activation"
    );
    crate::services::activation::tun_handoff::ensure_tun_start_available(port)?;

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
    let peer_transport = peer_transport_for_node(&node);

    ensure!(
        (200..=299).contains(&expected_status),
        "TUN readiness HTTP status must be within 200..=299"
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

    let managed_root = managed_cores_path()?;
    let executable = core_binary_path(core)?;
    ensure!(
        executable.is_file(),
        "selected core is not installed by Proxyctl; run setup for the selected core"
    );
    let executable = std::fs::canonicalize(executable)?;
    let canonical_managed_root = std::fs::canonicalize(&managed_root)?;
    ensure!(
        executable.starts_with(canonical_managed_root),
        "refusing to validate a core outside Proxyctl's managed-core directory"
    );

    let activation_id = std::fs::read_to_string("/proc/sys/kernel/random/uuid")
        .context("cannot obtain a kernel-generated activation UUID")?
        .trim()
        .to_ascii_lowercase();
    let (mark, mask) = crate::tun::route_policy::mark_for_activation_id(&activation_id)?;
    let outbound_mark = adapters::TunOutboundMark::new(mark, mask)?;
    ensure!(
        adapter.tun_attachment_mode() != adapters::TunAttachmentMode::Unsupported,
        "selected core does not expose a supported TUN attachment contract"
    );

    let mut unique_peers = std::collections::BTreeSet::new();
    let expected_peers = (node.server.as_str(), node.port)
        .to_socket_addrs()
        .context("cannot resolve the selected proxy node endpoint before privilege escalation")?
        .filter(|peer| {
            !peer.ip().is_unspecified() && !peer.ip().is_multicast() && unique_peers.insert(*peer)
        })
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
            .context("cannot resolve TUN readiness endpoint before privilege escalation")?
            .take(16)
            .collect::<Vec<_>>(),
    };
    let available_targets = build_probe_targets(&probe, probe_addresses, expected_status)?;
    let preference = match family_override {
        Some(value) => value,
        None => crate::services::tun_config::address_family()?,
    };
    let has_ipv4 = available_targets
        .iter()
        .any(|target| target.destination.is_ipv4());
    let has_ipv6 = available_targets
        .iter()
        .any(|target| target.destination.is_ipv6());
    let resolved_family = preference.resolve(has_ipv4, has_ipv6)?;
    let traffic_targets = available_targets
        .into_iter()
        .filter(|target| {
            (target.destination.is_ipv4() && resolved_family.includes_ipv4())
                || (target.destination.is_ipv6() && resolved_family.includes_ipv6())
        })
        .collect::<Vec<_>>();
    let generated = adapter
        .generate_tun_activation_config_for_family(&node, port, outbound_mark, resolved_family)
        .with_context(|| format!("could not generate {core} TUN configuration"))?;
    adapters::validation::validate_generated_config(core, &generated, &executable)
        .with_context(|| format!("{core} rejected the prepared TUN configuration"))?;
    let generation = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos(),
    )
    .context("system clock produced an unsupported TUN generation")?;

    let kind = match core {
        CoreId::SingBox => CoreKind::SingBox,
        CoreId::Xray => CoreKind::Xray,
        CoreId::Mihomo => CoreKind::Mihomo,
        CoreId::Concord => anyhow::bail!("Concord does not support TUN activation"),
    };
    from_generated_config(GeneratedLaunchSpec {
        node_id,
        core: kind,
        resolved_family,
        listen_port: port,
        foreground,
        peer_transport,
        activation_id,
        managed_core_root: managed_root,
        generated_config: generated.content,
        generation,
        expected_peers,
        traffic_targets,
    })
}

fn build_probe_targets(
    probe: &url::Url,
    addresses: impl IntoIterator<Item = std::net::SocketAddr>,
    expected_status: u16,
) -> anyhow::Result<Vec<crate::tun::readiness::HttpProbeTarget>> {
    let host_header = match probe.host().context("TUN readiness URL has no host")? {
        url::Host::Ipv6(address) => format!("[{address}]"),
        url::Host::Ipv4(address) => address.to_string(),
        url::Host::Domain(domain) => domain.to_owned(),
    };
    let host_header = if probe.port_or_known_default() == Some(80) {
        host_header
    } else {
        format!(
            "{host_header}:{}",
            probe
                .port_or_known_default()
                .context("TUN readiness URL has no usable port")?
        )
    };
    let path = if probe.path().is_empty() {
        "/".to_owned()
    } else {
        probe.path().to_owned()
    };
    let mut ipv4 = None;
    let mut ipv6 = None;
    for address in addresses {
        let ip = address.ip();
        let link_local = match ip {
            std::net::IpAddr::V4(ip) => ip.is_link_local(),
            std::net::IpAddr::V6(ip) => ip.is_unicast_link_local(),
        };
        if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() || link_local {
            continue;
        }
        if address.is_ipv4() && ipv4.is_none() {
            ipv4 = Some(address);
        } else if address.is_ipv6() && ipv6.is_none() {
            ipv6 = Some(address);
        }
    }
    let mut targets = Vec::with_capacity(2);
    if let Some(destination) = ipv4 {
        targets.push(crate::tun::readiness::HttpProbeTarget {
            destination,
            host_header: host_header.clone(),
            path: path.clone(),
            expected_status,
        });
    }
    if let Some(destination) = ipv6 {
        targets.push(crate::tun::readiness::HttpProbeTarget {
            destination,
            host_header,
            path,
            expected_status,
        });
    }
    anyhow::ensure!(
        !targets.is_empty(),
        "TUN readiness endpoint has no usable IPv4 or IPv6 address"
    );
    for target in &targets {
        target.validate()?;
    }
    Ok(targets)
}

fn peer_transport_for_node(node: &ProxyNode) -> BrokerSocketTransport {
    match node.protocol {
        Protocol::Hysteria2
        | Protocol::Hysteria
        | Protocol::Tuic
        | Protocol::Masque
        | Protocol::ShadowQuic => BrokerSocketTransport::Udp,
        Protocol::TrustTunnel
            if node.option("quic").and_then(serde_json::Value::as_bool) == Some(true)
                || node.option("quic").and_then(serde_json::Value::as_str) == Some("true") =>
        {
            BrokerSocketTransport::Udp
        }
        Protocol::Mieru
            if node
                .option("transport")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| value.eq_ignore_ascii_case("udp")) =>
        {
            BrokerSocketTransport::Udp
        }
        Protocol::WireGuard | Protocol::Juicity => BrokerSocketTransport::Udp,
        Protocol::OpenVpn
            if node
                .option("proto")
                .and_then(serde_json::Value::as_str)
                .is_none_or(|value| value.eq_ignore_ascii_case("udp")) =>
        {
            BrokerSocketTransport::Udp
        }
        Protocol::Vless
        | Protocol::Vmess
        | Protocol::Trojan
        | Protocol::Shadowsocks
        | Protocol::ShadowsocksR
        | Protocol::AnyTls
        | Protocol::Socks
        | Protocol::Http
        | Protocol::Naive
        | Protocol::Snell
        | Protocol::Ssh
        | Protocol::Mieru
        | Protocol::TrustTunnel
        | Protocol::Sudoku
        | Protocol::OpenVpn
        | Protocol::ShadowTls
        | Protocol::OpenConnect
        | Protocol::Dnstt
        | Protocol::VayDns
        | Protocol::MasterDns
        | Protocol::PingTunnel
        | Protocol::Chain => BrokerSocketTransport::Tcp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_target_discovery_supports_single_available_families() {
        let probe = url::Url::parse("http://probe.example/health").unwrap();
        let ipv4 = "198.51.100.10:80".parse().unwrap();
        let targets = build_probe_targets(&probe, [ipv4], 204).unwrap();
        assert_eq!(targets.len(), 1);
        assert!(targets[0].destination.is_ipv4());
        assert_eq!(
            crate::tun::address_family::TunAddressFamily::Auto
                .resolve(true, false)
                .unwrap(),
            crate::tun::address_family::ResolvedTunAddressFamily::Ipv4
        );
        assert!(
            crate::tun::address_family::TunAddressFamily::Ipv6
                .resolve(true, false)
                .is_err()
        );
    }

    #[test]
    fn selects_udp_for_datagram_protocols_and_honors_native_transport_options() {
        let node = |protocol, options| {
            ProxyNode::new(
                protocol,
                "fixture.invalid".into(),
                443,
                None,
                None,
                None,
                options,
                crate::domain::SecretString::new(""),
            )
        };
        assert_eq!(
            peer_transport_for_node(&node(Protocol::Hysteria2, Default::default())),
            BrokerSocketTransport::Udp
        );
        assert_eq!(
            peer_transport_for_node(&node(Protocol::Masque, Default::default())),
            BrokerSocketTransport::Udp
        );
        assert_eq!(
            peer_transport_for_node(&node(
                Protocol::Mieru,
                [("transport".into(), "UDP".into())].into()
            )),
            BrokerSocketTransport::Udp
        );
        assert_eq!(
            peer_transport_for_node(&node(
                Protocol::TrustTunnel,
                [("quic".into(), "true".into())].into()
            )),
            BrokerSocketTransport::Udp
        );
        assert_eq!(
            peer_transport_for_node(&node(Protocol::Vless, Default::default())),
            BrokerSocketTransport::Tcp
        );
    }
}
