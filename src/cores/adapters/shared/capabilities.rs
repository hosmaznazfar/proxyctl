//! Declarative per-core feature capabilities and compatibility evaluation.

use crate::domain::{Protocol, ProxyNode, TransportKind};

use super::{
    options::{option_string, shadowsocks_plugin},
    protocol::{finalmask_options, validate_common},
    tls::{reality_options, tls_options},
    transport::normalize_transport,
    types::Compatibility,
};

#[derive(Clone, Copy, Debug)]
pub(crate) struct CoreCapabilities {
    pub(crate) name: &'static str,
    pub(crate) shadowsocks_plugins: bool,
    pub(crate) shadowsocks_shadow_tls: bool,
    pub(crate) shadowsocksr: bool,
    pub(crate) reality_requires_tcp_grpc_xhttp: bool,
    pub(crate) reality_disallows_legacy_transport: bool,
    pub(crate) vmess_xhttp: bool,
    pub(crate) xhttp_auto_mode: bool,
    pub(crate) websocket_early_data_header: Option<&'static str>,
    pub(crate) hysteria2: bool,
    pub(crate) hysteria: bool,
    pub(crate) tuic: bool,
    pub(crate) anytls: bool,
    pub(crate) naive: bool,
    pub(crate) wireguard: bool,
    pub(crate) wireguard_workers: bool,
    pub(crate) wireguard_udp: bool,
    pub(crate) juicity: bool,
    pub(crate) snell: bool,
    pub(crate) snell_extended_obfs: bool,
    pub(crate) mihomo_tls_extensions: bool,
    pub(crate) ssh: bool,
    pub(crate) mieru: bool,
    pub(crate) trusttunnel: bool,
    pub(crate) masque: bool,
    pub(crate) shadowquic: bool,
    pub(crate) sudoku: bool,
    pub(crate) openvpn: bool,
    pub(crate) reality_vless: bool,
    pub(crate) reality_vmess: bool,
    pub(crate) reality_optional_fields: bool,
    pub(crate) vless_encryption: bool,
    pub(crate) tcp: bool,
    pub(crate) tcp_http_header: bool,
    pub(crate) mux: bool,
    pub(crate) websocket: bool,
    pub(crate) grpc: bool,
    pub(crate) http2: bool,
    pub(crate) http_upgrade: bool,
    pub(crate) xhttp: bool,
    pub(crate) xray_finalmask: bool,
    pub(crate) xray_extended_fingerprints: bool,
    pub(crate) grpc_advanced_settings: bool,
    pub(crate) grpc_service_name_required: bool,
    pub(crate) grpc_authority: bool,
    pub(crate) grpc_multi_mode: bool,
    pub(crate) certificate_sha256_pin: bool,
    pub(crate) verify_peer_cert_by_name: bool,
}

impl CoreCapabilities {
    fn supports_transport(self, transport: &TransportKind) -> bool {
        match transport {
            TransportKind::Tcp => self.tcp,
            TransportKind::WebSocket => self.websocket,
            TransportKind::Grpc => self.grpc,
            TransportKind::Http2 => self.http2,
            TransportKind::HttpUpgrade => self.http_upgrade,
            TransportKind::XHttp => self.xhttp,
            TransportKind::Unknown(_) => false,
        }
    }
}

fn compatibility_failure(reason: String) -> Compatibility {
    let normalized = reason.to_ascii_lowercase();
    if normalized.starts_with("option '") && normalized.contains("is not supported") {
        return Compatibility::unsupported(reason);
    }
    if normalized.starts_with("transport '") && normalized.contains("is not supported") {
        return Compatibility::unsupported(reason);
    }
    let invalid_markers = [
        "invalid",
        "fingerprint is not supported",
        "must be",
        "must not",
        "conflict",
        "ambiguous",
        "repeated",
        "empty",
        "missing",
        "malformed",
        "control characters",
        "was supplied while",
        "requires tls",
        "certificate sha-256 pin must",
    ];
    if invalid_markers
        .iter()
        .any(|marker| normalized.contains(marker))
    {
        return Compatibility::invalid(reason);
    }

    let unsupported_markers = [
        "not supported",
        "not implemented",
        "does not support",
        "does not implement",
        "unsupported",
        "removed",
        "currently mapped",
        "not enabled",
        "requires an explicit",
        "requires the sec-websocket-protocol",
    ];
    if unsupported_markers
        .iter()
        .any(|marker| normalized.contains(marker))
    {
        return Compatibility::unsupported(reason);
    }

    Compatibility::invalid(reason)
}

/// Validate the shared semantic node against one core's explicit capability set.
pub(crate) fn validate_for_core(
    capabilities: &'static CoreCapabilities,
    node: &ProxyNode,
) -> Result<(), Compatibility> {
    let core = capabilities.name;

    if matches!(
        node.protocol,
        Protocol::ShadowTls
            | Protocol::OpenConnect
            | Protocol::Dnstt
            | Protocol::VayDns
            | Protocol::MasterDns
            | Protocol::PingTunnel
            | Protocol::Chain
    ) {
        return Err(Compatibility::unsupported(format!(
            "{core} has no standalone outbound adapter for the generic {} URL import",
            node.protocol
        )));
    }

    validate_common(node).map_err(compatibility_failure)?;
    if option_string(node, "fp")
        .is_some_and(|fingerprint| matches!(fingerprint, "unsafe" | "randomized-noalpn"))
        && !capabilities.xray_extended_fingerprints
    {
        return Err(Compatibility::unsupported(format!(
            "{core} does not support the Xray-only TLS fingerprints"
        )));
    }
    if finalmask_options(node)
        .map_err(compatibility_failure)?
        .is_some()
        && !capabilities.xray_finalmask
    {
        // Mihomo supports this link's XHTTP transport but not Xray's optional
        // FinalMask extension. Permit the base XHTTP profile; import reporting
        // emits an explicit warning that FinalMask is omitted.
        let can_run_without_finalmask =
            capabilities.xhttp && option_string(node, "type") == Some("xhttp");
        if !can_run_without_finalmask {
            return Err(Compatibility::unsupported(format!(
                "{core} does not support this XHTTP transport and Xray FinalMask settings"
            )));
        }
    }
    if node.option_entries.iter().any(|entry| {
        matches!(
            entry.key.as_str(),
            "grpcInitialWindowsSize" | "grpcPermitWithoutStream"
        )
    }) && !capabilities.grpc_advanced_settings
    {
        return Err(Compatibility::unsupported(format!(
            "{core} does not support the Xray extended gRPC settings"
        )));
    }
    if option_string(node, "headerType").is_some_and(|value| value.eq_ignore_ascii_case("http"))
        && !capabilities.tcp_http_header
    {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement TCP HTTP header camouflage"
        )));
    }
    if node.option("mux").is_some() && !capabilities.mux {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement this Xray-style outbound mux configuration"
        )));
    }
    tls_options(node).map_err(compatibility_failure)?;

    // Report valid Hysteria2 nodes as unsupported only after validating
    // their shared protocol semantics, so malformed source values remain Invalid.
    if node.protocol == Protocol::Juicity && !capabilities.juicity {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement Juicity"
        )));
    }
    if node.protocol == Protocol::Snell
        && matches!(
            option_string(node, "obfs_mode"),
            Some("tls" | "shadow-tls" | "restls" | "jls")
        )
        && !capabilities.snell_extended_obfs
    {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement Snell advanced obfuscation"
        )));
    }
    if ["shadow_tls_opts", "restls_opts", "jls_opts"]
        .iter()
        .any(|key| node.option(key).is_some())
        && !capabilities.mihomo_tls_extensions
    {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement Mihomo TLS extension options"
        )));
    }
    if node.protocol == Protocol::Ssh && !capabilities.ssh {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement SSH proxy outbounds"
        )));
    }
    if node.protocol == Protocol::Snell && !capabilities.snell {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement Snell"
        )));
    }
    for (protocol, supported, label) in [
        (Protocol::Mieru, capabilities.mieru, "Mieru"),
        (
            Protocol::TrustTunnel,
            capabilities.trusttunnel,
            "TrustTunnel",
        ),
        (Protocol::Masque, capabilities.masque, "MASQUE"),
        (Protocol::ShadowQuic, capabilities.shadowquic, "ShadowQUIC"),
        (Protocol::Sudoku, capabilities.sudoku, "Sudoku"),
        (Protocol::OpenVpn, capabilities.openvpn, "OpenVPN"),
    ] {
        if node.protocol == protocol && !supported {
            return Err(Compatibility::unsupported(format!(
                "{core} does not implement {label}"
            )));
        }
    }
    if node.protocol == Protocol::Snell && capabilities.name == "sing-box" {
        let version = option_string(node, "version").unwrap_or("4");
        if !matches!(version, "4" | "6") {
            return Err(Compatibility::unsupported(
                "sing-box supports Snell versions 4 and 6",
            ));
        }
    }
    if node.protocol == Protocol::WireGuard && !capabilities.wireguard {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement WireGuard"
        )));
    }
    if node.protocol == Protocol::WireGuard {
        if option_string(node, "workers").is_some() && !capabilities.wireguard_workers {
            return Err(Compatibility::unsupported(format!(
                "{core} does not support the WireGuard workers option"
            )));
        }
        if option_string(node, "udp") == Some("false") && !capabilities.wireguard_udp {
            return Err(Compatibility::unsupported(format!(
                "{core} cannot disable UDP for WireGuard"
            )));
        }
        let addresses = option_string(node, "local_address")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>();
        let ipv4_count = addresses
            .iter()
            .filter(|address| !address.contains(':'))
            .count();
        let ipv6_count = addresses
            .iter()
            .filter(|address| address.contains(':'))
            .count();
        if (ipv4_count > 1 || ipv6_count > 1) && core.eq_ignore_ascii_case("mihomo") {
            return Err(Compatibility::unsupported(
                "Mihomo WireGuard supports one IPv4 and one IPv6 local address",
            ));
        }
    }
    if node.protocol == Protocol::Naive && !capabilities.naive {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement NaiveProxy"
        )));
    }
    if node.protocol == Protocol::Naive
        && option_string(node, "transport").is_some_and(|transport| transport != "https")
    {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement this NaiveProxy transport"
        )));
    }
    if node.protocol == Protocol::ShadowsocksR && !capabilities.shadowsocksr {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement ShadowsocksR"
        )));
    }
    if node.protocol == Protocol::AnyTls && !capabilities.anytls {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement AnyTLS"
        )));
    }
    if node.protocol == Protocol::Tuic && !capabilities.tuic {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement TUIC"
        )));
    }
    if node.protocol == Protocol::Hysteria && !capabilities.hysteria {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement Hysteria"
        )));
    }
    if node.protocol == Protocol::Hysteria2 && !capabilities.hysteria2 {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement Hysteria2"
        )));
    }
    if node.protocol == Protocol::Shadowsocks
        && option_string(node, "plugin")
            .is_some_and(|plugin| plugin.split(';').next() == Some("shadow-tls"))
        && !capabilities.shadowsocks_shadow_tls
    {
        return Err(Compatibility::unsupported(format!(
            "{core} does not implement the Mihomo Shadowsocks shadow-tls plugin"
        )));
    }
    if shadowsocks_plugin(node)
        .map_err(compatibility_failure)?
        .is_some()
        && !capabilities.shadowsocks_plugins
    {
        return Err(compatibility_failure(format!(
            "{core} does not implement Shadowsocks SIP003 plugins"
        )));
    }
    if node.protocol == Protocol::Vless
        && option_string(node, "encryption").is_some_and(|value| value != "none")
        && !capabilities.vless_encryption
    {
        return Err(Compatibility::unsupported(format!(
            "{core} does not support VLESS encryption"
        )));
    }

    let reality = reality_options(node).map_err(compatibility_failure)?;
    if let Some(reality) = reality.as_ref() {
        let protocol_supported = match node.protocol {
            Protocol::Vless => capabilities.reality_vless,
            Protocol::Vmess => capabilities.reality_vmess,
            _ => false,
        };
        if !protocol_supported {
            return Err(compatibility_failure(format!(
                "{core} does not support REALITY for this protocol"
            )));
        }
        if !capabilities.reality_optional_fields
            && (reality.get("spider_x").is_some() || reality.get("mldsa65_verify").is_some())
        {
            return Err(compatibility_failure(format!(
                "{core} does not support the supplied optional REALITY fields"
            )));
        }
        let transport = normalize_transport(node).map_err(compatibility_failure)?;
        if capabilities.reality_requires_tcp_grpc_xhttp
            && !matches!(
                &transport.kind,
                TransportKind::Tcp | TransportKind::Grpc | TransportKind::XHttp
            )
        {
            return Err(compatibility_failure(format!(
                "{core} REALITY supports only TCP/RAW, gRPC, and XHTTP transports"
            )));
        }
        if capabilities.reality_disallows_legacy_transport
            && matches!(
                &transport.kind,
                TransportKind::Http2 | TransportKind::HttpUpgrade | TransportKind::WebSocket
            )
        {
            return Err(compatibility_failure(format!(
                "{core} does not support REALITY with this transport mapping"
            )));
        }
    }

    if option_string(node, "vcn").is_some() && !capabilities.verify_peer_cert_by_name {
        return Err(compatibility_failure(format!(
            "{core} does not support separate certificate-name verification"
        )));
    }

    if option_string(node, "pcs")
        .or_else(|| option_string(node, "pinSHA256"))
        .is_some()
        && !capabilities.certificate_sha256_pin
    {
        return Err(compatibility_failure(format!(
            "{core} does not support the imported certificate SHA-256 pin"
        )));
    }

    let transport = normalize_transport(node).map_err(compatibility_failure)?;
    if matches!(&transport.kind, TransportKind::XHttp)
        && node.protocol == Protocol::Vmess
        && !capabilities.vmess_xhttp
    {
        return Err(compatibility_failure(format!(
            "{core} does not support VMess XHTTP"
        )));
    }
    if matches!(&transport.kind, TransportKind::XHttp)
        && !capabilities.xhttp_auto_mode
        && transport.mode.as_deref() == Some("auto")
    {
        return Err(compatibility_failure(format!(
            "{core} XHTTP does not support the explicit auto mode"
        )));
    }

    if !capabilities.supports_transport(&transport.kind) {
        return Err(compatibility_failure(format!(
            "{core} does not support this transport"
        )));
    }

    if let Some(required_header) = capabilities.websocket_early_data_header
        && matches!(&transport.kind, TransportKind::WebSocket)
        && transport
            .early_data_header_name
            .as_deref()
            .is_some_and(|name| name != required_header)
    {
        return Err(compatibility_failure(format!(
            "{core} WebSocket early data requires the Sec-WebSocket-Protocol header"
        )));
    }

    if matches!(&transport.kind, TransportKind::Grpc)
        && transport.authority.is_some()
        && !capabilities.grpc_authority
    {
        return Err(compatibility_failure(format!(
            "{core} does not support gRPC authority"
        )));
    }

    if matches!(&transport.kind, TransportKind::Grpc)
        && transport.mode.as_deref() == Some("multi")
        && !capabilities.grpc_multi_mode
    {
        return Err(compatibility_failure(format!(
            "{core} does not support gRPC multi mode"
        )));
    }

    if matches!(&transport.kind, TransportKind::Grpc)
        && capabilities.grpc_service_name_required
        && transport.service_name.as_deref().is_none_or(str::is_empty)
    {
        return Err(compatibility_failure(format!(
            "{core} requires an explicit gRPC service name"
        )));
    }

    Ok(())
}
