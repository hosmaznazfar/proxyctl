use crate::domain::{Protocol, ProxyNode, TransportKind};
use base64::{Engine as _, engine::general_purpose};

use super::{
    options::{option_string, reject_unknown_options, validate_string_options},
    tls::alpn_protocols,
    transport::normalize_transport,
};

fn vmess_alter_id(node: &ProxyNode) -> Result<Option<u32>, String> {
    if let Some(value) = node.option("aid") {
        return match value {
            serde_json::Value::String(value) if value.is_empty() => Ok(None),
            serde_json::Value::String(value) => value
                .parse::<u32>()
                .map(Some)
                .map_err(|_| "VMess alter ID is invalid".into()),
            serde_json::Value::Number(value) => value
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .map(Some)
                .ok_or_else(|| "VMess alter ID is invalid".into()),
            serde_json::Value::Null => Ok(None),
            _ => Err("VMess alter ID must be an unsigned integer".into()),
        };
    }
    node.options
        .get("aid")
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<u32>()
                .map_err(|_| "VMess alter ID is invalid".into())
        })
        .transpose()
}

pub(crate) fn finalmask_options(node: &ProxyNode) -> Result<Option<serde_json::Value>, String> {
    let entries = node
        .option_entries
        .iter()
        .filter(|entry| matches!(entry.key.as_str(), "finalmask" | "fm"))
        .collect::<Vec<_>>();
    if entries.len() > 1 {
        return Err("FinalMask option is repeated or supplied through conflicting aliases".into());
    }

    let parsed = if let Some(entry) = entries.first() {
        match &entry.value {
            serde_json::Value::String(raw) => serde_json::from_str(raw)
                .map_err(|_| "FinalMask settings contain malformed JSON".to_owned())?,
            value => value.clone(),
        }
    } else if node.option_entries.is_empty() {
        let canonical = node.options.get("finalmask");
        let alias = node.options.get("fm");
        if canonical.is_some() && alias.is_some() {
            return Err(
                "FinalMask option is repeated or supplied through conflicting aliases".into(),
            );
        }
        let Some(raw) = canonical.or(alias) else {
            return Ok(None);
        };
        serde_json::from_str::<serde_json::Value>(raw)
            .map_err(|_| "FinalMask settings contain malformed JSON".to_owned())?
    } else {
        return Ok(None);
    };

    if !parsed.is_object() {
        return Err("FinalMask settings must be a JSON object".into());
    }
    Ok(Some(parsed))
}

pub(crate) fn validate_common(node: &ProxyNode) -> Result<(), String> {
    if node.server.is_empty() || node.port == 0 {
        return Err("server and port must be valid".into());
    }
    if matches!(
        node.protocol,
        Protocol::Vless
            | Protocol::Vmess
            | Protocol::Tuic
            | Protocol::ShadowsocksR
            | Protocol::Naive
            | Protocol::WireGuard
            | Protocol::Juicity
            | Protocol::Ssh
            | Protocol::Mieru
            | Protocol::TrustTunnel
            | Protocol::Masque
            | Protocol::ShadowQuic
            | Protocol::Sudoku
    ) && node.identity.is_none()
    {
        return Err("protocol identity is missing".into());
    }
    if matches!(
        node.protocol,
        Protocol::Trojan
            | Protocol::Shadowsocks
            | Protocol::ShadowsocksR
            | Protocol::Hysteria2
            | Protocol::Tuic
            | Protocol::AnyTls
            | Protocol::Naive
            | Protocol::WireGuard
            | Protocol::Juicity
            | Protocol::Snell
            | Protocol::Mieru
            | Protocol::TrustTunnel
            | Protocol::Masque
            | Protocol::ShadowQuic
    ) && node.secret.is_none()
    {
        return Err("protocol secret is missing".into());
    }

    const VLESS_OPTIONS: &[&str] = &[
        "security",
        "tls",
        "sni",
        "encryption",
        "flow",
        "type",
        "headerType",
        "host",
        "path",
        "serviceName",
        "service_name",
        "authority",
        "mode",
        "ed",
        "eh",
        "maxEarlyData",
        "earlyDataHeaderName",
        "max_early_data",
        "early_data_header_name",
        "max-early-data",
        "early-data-header-name",
        "pcs",
        "insecure",
        "allowInsecure",
        "vcn",
        "alpn",
        "fp",
        "pbk",
        "publicKey",
        "sid",
        "spx",
        "mldsa65Verify",
        "extra",
        "shadow_tls_opts",
        "restls_opts",
        "jls_opts",
        "finalmask",
        "fm",
        "grpcIdleTimeout",
        "grpcHealthCheckTimeout",
        "grpcInitialWindowsSize",
        "grpcPermitWithoutStream",
        "headers",
        "mux",
    ];
    const VMESS_OPTIONS: &[&str] = &[
        "security",
        "tls",
        "sni",
        "aid",
        "scy",
        "net",
        "type",
        "headerType",
        "host",
        "path",
        "headers",
        "serviceName",
        "service_name",
        "authority",
        "mode",
        "ed",
        "eh",
        "maxEarlyData",
        "earlyDataHeaderName",
        "max_early_data",
        "early_data_header_name",
        "max-early-data",
        "early-data-header-name",
        "pcs",
        "insecure",
        "allowInsecure",
        "vcn",
        "alpn",
        "fp",
        "pbk",
        "publicKey",
        "sid",
        "spx",
        "mldsa65Verify",
        "extra",
        "shadow_tls_opts",
        "restls_opts",
        "jls_opts",
        "finalmask",
        "grpcIdleTimeout",
        "grpcHealthCheckTimeout",
        "grpcInitialWindowsSize",
        "grpcPermitWithoutStream",
        "mux",
    ];
    const TROJAN_OPTIONS: &[&str] = &[
        "security",
        "tls",
        "sni",
        "type",
        "headerType",
        "host",
        "path",
        "serviceName",
        "service_name",
        "authority",
        "mode",
        "ed",
        "eh",
        "maxEarlyData",
        "earlyDataHeaderName",
        "max_early_data",
        "early_data_header_name",
        "max-early-data",
        "early-data-header-name",
        "pcs",
        "insecure",
        "allowInsecure",
        "vcn",
        "alpn",
        "fp",
        "pbk",
        "publicKey",
        "sid",
        "spx",
        "mldsa65Verify",
        "shadow_tls_opts",
        "restls_opts",
        "jls_opts",
        "finalmask",
        "grpcIdleTimeout",
        "grpcHealthCheckTimeout",
        "grpcInitialWindowsSize",
        "grpcPermitWithoutStream",
        "headers",
        "mux",
    ];
    const SHADOWSOCKSR_OPTIONS: &[&str] = &[
        "protocol",
        "obfs",
        "protocol-param",
        "obfs-param",
        "udp",
        "uot",
    ];
    const HYSTERIA_OPTIONS: &[&str] = &[
        "auth",
        "auth_str",
        "ports",
        "obfs",
        "up_mbps",
        "down_mbps",
        "recv_window_conn",
        "recv_window",
        "disable_mtu_discovery",
        "protocol",
        "fast_open",
        "hop_interval",
        "hop-interval",
        "sni",
        "security",
        "tls",
        "insecure",
        "allowInsecure",
        "alpn",
        "fp",
    ];
    const HYSTERIA2_OPTIONS: &[&str] = &[
        "security",
        "tls",
        "sni",
        "insecure",
        "allowInsecure",
        "pinSHA256",
        "pcs",
        "alpn",
        "fp",
        "obfs",
        "obfs-password",
        "obfs_password",
        "obfs_username",
        "obfs_version_hint",
        "obfs_restls_script",
        "obfs-min-packet-size",
        "obfs-max-packet-size",
    ];

    const TUIC_OPTIONS: &[&str] = &[
        "sni",
        "security",
        "tls",
        "alpn",
        "insecure",
        "allowInsecure",
        "pinSHA256",
        "pcs",
        "congestion_control",
        "udp_relay_mode",
        "zero_rtt_handshake",
        "heartbeat",
        "disable_sni",
        "reduce_rtt",
    ];
    const ANYTLS_OPTIONS: &[&str] = &[
        "sni",
        "security",
        "tls",
        "alpn",
        "insecure",
        "allowInsecure",
        "fp",
        "idle_session_check_interval",
        "idle_session_timeout",
        "min_idle_session",
    ];

    let supported = match node.protocol {
        Protocol::Vless => VLESS_OPTIONS,
        Protocol::Vmess => VMESS_OPTIONS,
        Protocol::Trojan => TROJAN_OPTIONS,
        Protocol::Hysteria2 => HYSTERIA2_OPTIONS,
        Protocol::Hysteria => HYSTERIA_OPTIONS,
        Protocol::Tuic => TUIC_OPTIONS,
        Protocol::AnyTls => ANYTLS_OPTIONS,
        Protocol::Shadowsocks => &["plugin", "fp", "type", "headerType", "host", "path", "mux"],
        Protocol::ShadowsocksR => SHADOWSOCKSR_OPTIONS,
        Protocol::Socks | Protocol::Http => &["mux"],
        Protocol::Naive => &[
            "sni",
            "security",
            "tls",
            "alpn",
            "insecure",
            "allowInsecure",
            "fp",
            "transport",
        ],
        Protocol::WireGuard => &[
            "local_address",
            "pre_shared_key",
            "mtu",
            "reserved",
            "persistent_keepalive_interval",
            "workers",
            "udp",
        ],
        Protocol::Ssh => &[
            "private-key",
            "private-key-passphrase",
            "host-key",
            "host-key-algorithms",
        ],
        Protocol::Snell => &[
            "version",
            "userkey",
            "reuse",
            "network",
            "obfs_mode",
            "obfs_host",
            "obfs_password",
            "obfs_version",
            "obfs_alpn",
            "obfs_username",
            "obfs_version_hint",
            "obfs_restls_script",
            "snell_mode",
        ],
        Protocol::Mieru => &[
            "port_range",
            "transport",
            "multiplexing",
            "handshake_mode",
            "traffic_pattern",
        ],
        Protocol::TrustTunnel => &["sni", "quic", "insecure", "alpn"],
        Protocol::ShadowQuic => &[
            "sni",
            "alpn",
            "quic_versions",
            "udp_over_stream",
            "zero_rtt",
            "keep_alive_interval",
            "congestion_controller",
            "up",
            "down",
            "cwnd",
            "bbr_profile",
            "max_datagram_frame_size",
            "max_open_streams",
            "recv_window_conn",
            "recv_window",
            "disable_mtu_discovery",
        ],
        Protocol::OpenVpn => &[
            "proto",
            "ca",
            "cert",
            "key",
            "tls-auth",
            "tls-crypt",
            "tls-crypt-v2",
            "key-direction",
            "peer-info",
            "ping",
            "ping-restart",
            "tran-window",
            "handshake-timeout",
            "dev",
            "cipher",
            "data-ciphers",
            "data-ciphers-fallback",
            "auth",
            "comp-lzo",
            "udp",
            "mtu",
            "ip-stack",
            "remote-dns-resolve",
            "dns",
        ],
        Protocol::Sudoku => &[
            "aead_method",
            "padding_min",
            "padding_max",
            "table_type",
            "custom_table",
            "custom_tables",
            "multiplex",
            "enable_pure_downlink",
            "httpmask_disable",
            "httpmask_mode",
            "httpmask_tls",
            "httpmask_host",
            "httpmask_path_root",
            "httpmask_multiplex",
        ],
        Protocol::Masque => &[
            "ip",
            "ipv6",
            "mtu",
            "udp",
            "uri",
            "sni",
            "skip_cert_verify",
            "network",
            "congestion_controller",
            "cwnd",
            "bbr_profile",
            "remote_dns_resolve",
            "dns",
            "handshake_timeout",
        ],
        Protocol::Juicity => &[
            "sni",
            "security",
            "tls",
            "alpn",
            "insecure",
            "allowInsecure",
            "fp",
            "congestion_control",
        ],
        Protocol::ShadowTls
        | Protocol::OpenConnect
        | Protocol::Dnstt
        | Protocol::VayDns
        | Protocol::MasterDns
        | Protocol::PingTunnel
        | Protocol::Chain => &[],
    };
    reject_unknown_options(node, supported)?;
    let _ = finalmask_options(node)?;
    if node.protocol == Protocol::Vless
        && let Some(header_type) = option_string(node, "headerType")
        && header_type != "none"
    {
        if option_string(node, "type").unwrap_or("tcp") != "tcp" {
            return Err("VLESS headerType is only valid for TCP transport".into());
        }
        if header_type != "http" {
            return Err("VLESS TCP header types other than http or none are not supported".into());
        }
    }
    if node.protocol == Protocol::OpenVpn {
        if option_string(node, "ca").is_none_or(str::is_empty) {
            return Err("OpenVPN requires CA certificate content".into());
        }
        let username = node
            .identity
            .as_ref()
            .is_some_and(|value| !value.expose().is_empty());
        let password = node
            .secret
            .as_ref()
            .is_some_and(|value| !value.expose().is_empty());
        let certificate = option_string(node, "cert").is_some();
        let private_key = option_string(node, "key").is_some();
        if username != password
            || (!username && !(certificate && private_key))
            || (certificate != private_key)
        {
            return Err(
                "OpenVPN requires username/password or a matching client certificate/private key"
                    .into(),
            );
        }
        if let Some(proto) = option_string(node, "proto")
            && !["tcp", "udp"].contains(&proto.to_ascii_lowercase().as_str())
        {
            return Err("OpenVPN proto must be tcp or udp".into());
        }
        if option_string(node, "tls-auth").is_some()
            && (option_string(node, "tls-crypt").is_some()
                || option_string(node, "tls-crypt-v2").is_some())
        {
            return Err("OpenVPN tls-auth conflicts with tls-crypt modes".into());
        }
        if option_string(node, "tls-crypt").is_some()
            && option_string(node, "tls-crypt-v2").is_some()
        {
            return Err("OpenVPN tls-crypt and tls-crypt-v2 are mutually exclusive".into());
        }
        if option_string(node, "key-direction").is_some()
            && option_string(node, "tls-auth").is_none()
        {
            return Err("OpenVPN key-direction requires tls-auth".into());
        }
    }
    if node.protocol == Protocol::Mieru {
        if let Some(range) = option_string(node, "port_range") {
            let (start, end) = range.split_once('-').ok_or("Mieru port range is invalid")?;
            let start = start
                .parse::<u16>()
                .map_err(|_| "Mieru port range is invalid")?;
            let end = end
                .parse::<u16>()
                .map_err(|_| "Mieru port range is invalid")?;
            if start == 0 || end < start || range.matches('-').count() != 1 {
                return Err("Mieru port range is invalid".into());
            }
        }
        if let Some(value) = option_string(node, "transport")
            && !["tcp", "udp"].contains(&value.to_ascii_lowercase().as_str())
        {
            return Err("Mieru transport must be TCP or UDP".into());
        }
        if let Some(value) = option_string(node, "multiplexing")
            && ![
                "MULTIPLEXING_OFF",
                "MULTIPLEXING_LOW",
                "MULTIPLEXING_MIDDLE",
                "MULTIPLEXING_HIGH",
            ]
            .contains(&value)
        {
            return Err("Mieru multiplexing mode is invalid".into());
        }
        if let Some(value) = option_string(node, "handshake_mode")
            && !["HANDSHAKE_STANDARD", "HANDSHAKE_NO_WAIT"].contains(&value)
        {
            return Err("Mieru handshake mode is invalid".into());
        }
    }
    if node.protocol == Protocol::TrustTunnel
        && let Some(value) = node.option("quic")
        && !value.is_boolean()
        && !value.is_string()
    {
        return Err("TrustTunnel QUIC option must be a boolean".into());
    }
    if node.protocol == Protocol::Masque
        && (node
            .identity
            .as_ref()
            .is_none_or(|value| value.expose().is_empty())
            || node
                .secret
                .as_ref()
                .is_none_or(|value| value.expose().is_empty()))
    {
        return Err("MASQUE requires non-empty public and private keys".into());
    }
    if matches!(node.protocol, Protocol::Socks | Protocol::Http) {
        return Ok(());
    }
    validate_string_options(node)?;
    if !node.option_entries.is_empty() {
        let mut seen = std::collections::BTreeSet::new();
        for entry in &node.option_entries {
            if entry.key != "alpn" && !seen.insert(entry.key.as_str()) {
                return Err("an option is repeated and cannot be mapped safely".into());
            }
        }
    }
    alpn_protocols(node)?;
    let transport = normalize_transport(node)?;
    if node.protocol == Protocol::Vmess
        && option_string(node, "type").is_some_and(|value| {
            value != "none"
                && !(matches!(&transport.kind, TransportKind::Grpc)
                    && ["gun", "multi"].contains(&value))
                && !(matches!(&transport.kind, TransportKind::XHttp)
                    && ["auto", "packet-up", "stream-up", "stream-one"].contains(&value))
        })
    {
        return Err(
            "VMess transport-specific header modes are not implemented for this network".into(),
        );
    }
    if !matches!(
        &transport.kind,
        TransportKind::Tcp
            | TransportKind::WebSocket
            | TransportKind::Grpc
            | TransportKind::Http2
            | TransportKind::HttpUpgrade
            | TransportKind::XHttp
    ) {
        return Err("transport is not implemented by this adapter batch".into());
    }

    if let Some(fingerprint) = option_string(node, "fp") {
        const SUPPORTED_FINGERPRINTS: &[&str] = &[
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
            "randomized-noalpn",
            "unsafe",
        ];
        if !SUPPORTED_FINGERPRINTS.contains(&fingerprint) {
            return Err(
                "TLS fingerprint is not supported; use a common browser fingerprint".into(),
            );
        }
        if matches!(node.protocol, Protocol::Hysteria2) {
            return Err("TLS client fingerprints are not supported for Hysteria2".into());
        }
    }

    if node.protocol != Protocol::Vmess
        && option_string(node, "security").is_some()
        && option_string(node, "tls").is_some()
    {
        return Err(
            "both security and tls options were supplied; refusing ambiguous TLS settings".into(),
        );
    }

    if node.protocol == Protocol::WireGuard {
        let valid_key = |value: &str| {
            [
                &general_purpose::STANDARD,
                &general_purpose::STANDARD_NO_PAD,
                &general_purpose::URL_SAFE,
                &general_purpose::URL_SAFE_NO_PAD,
            ]
            .into_iter()
            .any(|engine| engine.decode(value).is_ok_and(|bytes| bytes.len() == 32))
        };
        if !node
            .identity
            .as_ref()
            .is_some_and(|key| valid_key(key.expose()))
            || !node
                .secret
                .as_ref()
                .is_some_and(|key| valid_key(key.expose()))
        {
            return Err("WireGuard public/private keys must be valid 32-byte Base64 keys".into());
        }
        if let Some(key) = option_string(node, "pre_shared_key")
            && !valid_key(key)
        {
            return Err("WireGuard pre-shared key must be a valid 32-byte Base64 key".into());
        }
        let addresses =
            option_string(node, "local_address").ok_or("WireGuard local_address is required")?;
        for address in addresses.split(',') {
            let (ip, prefix) = address
                .trim()
                .split_once('/')
                .ok_or("WireGuard local_address must use CIDR notation")?;
            let parsed = ip
                .parse::<std::net::IpAddr>()
                .map_err(|_| "WireGuard local_address contains an invalid IP address")?;
            let prefix = prefix
                .parse::<u8>()
                .map_err(|_| "WireGuard local_address contains an invalid prefix")?;
            if prefix > if parsed.is_ipv4() { 32 } else { 128 } {
                return Err("WireGuard local_address prefix is out of range".into());
            }
        }
        if let Some(reserved) = option_string(node, "reserved") {
            let values = reserved
                .split(',')
                .map(str::trim)
                .map(str::parse::<u8>)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "WireGuard reserved must contain three byte values")?;
            if values.len() != 3 {
                return Err("WireGuard reserved must contain exactly three byte values".into());
            }
        }
        if let Some(mtu) = option_string(node, "mtu")
            && mtu
                .parse::<u16>()
                .map_or(true, |value| !(576..=9000).contains(&value))
        {
            return Err("WireGuard mtu must be between 576 and 9000".into());
        }
        for key in ["persistent_keepalive_interval", "workers"] {
            if option_string(node, key).is_some_and(|value| value.parse::<u16>().is_err()) {
                return Err(format!("WireGuard {key} must be an unsigned integer"));
            }
        }
        if option_string(node, "udp").is_some_and(|value| !["true", "false"].contains(&value)) {
            return Err("WireGuard udp must be true or false".into());
        }
    }

    if node.protocol == Protocol::Snell {
        let version = option_string(node, "version").unwrap_or("4");
        if !matches!(version, "1" | "2" | "3" | "4" | "5" | "6") {
            return Err("Snell version must be between 1 and 6".into());
        }
        if version == "6"
            && !(12..=255).contains(&node.secret.as_ref().map(|v| v.expose().len()).unwrap_or(0))
        {
            return Err("Snell v6 PSK must contain 12 to 255 bytes".into());
        }
        if let Some(value) = option_string(node, "reuse")
            && !matches!(value, "true" | "false")
        {
            return Err("Snell reuse must be true or false".into());
        }
        if let Some(value) = option_string(node, "network")
            && !matches!(value, "tcp" | "udp" | "tcp,udp" | "udp,tcp")
        {
            return Err("Snell network must be tcp, udp, or both".into());
        }
        let obfs_mode = option_string(node, "obfs_mode");
        if obfs_mode.is_some_and(|value| {
            !["none", "http", "tls", "shadow-tls", "restls", "jls"].contains(&value)
        }) {
            return Err(
                "Snell obfs_mode must be none, http, tls, shadow-tls, restls or jls".into(),
            );
        }
        if obfs_mode == Some("shadow-tls") {
            if option_string(node, "obfs_host").is_none_or(str::is_empty)
                || option_string(node, "obfs_password").is_none_or(str::is_empty)
            {
                return Err("Snell shadow-tls obfuscation requires host and password".into());
            }
            if option_string(node, "obfs_version")
                .is_none_or(|value| !["1", "2", "3"].contains(&value))
            {
                return Err("Snell shadow-tls version must be 1, 2 or 3".into());
            }
            if let Some(alpn) = node.option("obfs_alpn")
                && (!alpn.is_array()
                    || alpn.as_array().is_some_and(|values| {
                        values.is_empty()
                            || values
                                .iter()
                                .any(|value| !matches!(value.as_str(), Some("h2" | "http/1.1")))
                    }))
            {
                return Err("Snell shadow-tls ALPN must contain h2 or http/1.1".into());
            }
        } else if obfs_mode == Some("restls") {
            if option_string(node, "obfs_host").is_none_or(str::is_empty)
                || option_string(node, "obfs_password").is_none_or(str::is_empty)
            {
                return Err("Snell restls obfuscation requires host and password".into());
            }
            if option_string(node, "obfs_version_hint")
                .is_some_and(|value| !["tls12", "tls13"].contains(&value))
            {
                return Err("Snell restls version-hint must be tls12 or tls13".into());
            }
            if option_string(node, "obfs_version").is_some()
                || option_string(node, "obfs_username").is_some()
                || node.option("obfs_alpn").is_some()
            {
                return Err("Snell restls does not accept ShadowTLS or JLS options".into());
            }
        } else if obfs_mode == Some("jls") {
            if option_string(node, "obfs_host").is_none_or(str::is_empty)
                || option_string(node, "obfs_username").is_none_or(str::is_empty)
                || option_string(node, "obfs_password").is_none_or(str::is_empty)
            {
                return Err("Snell JLS obfuscation requires host, username and password".into());
            }
            if option_string(node, "obfs_version").is_some()
                || option_string(node, "obfs_version_hint").is_some()
                || option_string(node, "obfs_restls_script").is_some()
                || node.option("obfs_alpn").is_some()
            {
                return Err("Snell JLS does not accept ShadowTLS or Restls options".into());
            }
        } else if [
            "obfs_password",
            "obfs_version",
            "obfs_alpn",
            "obfs_username",
            "obfs_version_hint",
            "obfs_restls_script",
        ]
        .iter()
        .any(|key| node.option(key).is_some())
        {
            return Err(
                "Snell advanced obfuscation options require shadow-tls, restls or jls mode".into(),
            );
        }
        if node.option("obfs_restls_script").is_some() && obfs_mode != Some("restls") {
            return Err("Snell restls-script requires restls mode".into());
        }
        if let Some(value) = option_string(node, "snell_mode")
            && !matches!(value, "default" | "unshaped" | "unsafe-raw")
        {
            return Err("Snell v6 mode is invalid".into());
        }
        if version == "6" && matches!(option_string(node, "obfs_mode"), Some("http" | "tls")) {
            return Err("Snell v6 does not support HTTP/TLS obfuscation".into());
        }
        if version != "6" && option_string(node, "snell_mode").is_some() {
            return Err("Snell mode is only valid for v6".into());
        }
    }
    let tls_extension_keys = ["shadow_tls_opts", "restls_opts", "jls_opts"];
    if tls_extension_keys
        .iter()
        .any(|key| node.option(key).is_some())
    {
        if option_string(node, "security") != Some("tls") {
            return Err("Mihomo ShadowTLS/Restls/JLS options require TLS".into());
        }
        if node.option("pbk").is_some() || option_string(node, "security") == Some("reality") {
            return Err("Mihomo TLS extensions cannot be combined with REALITY".into());
        }
        for (key, required) in [
            ("shadow_tls_opts", &["password"][..]),
            ("restls_opts", &["password"][..]),
            ("jls_opts", &["username", "password"][..]),
        ] {
            if let Some(value) = node.option(key) {
                let object = value
                    .as_object()
                    .ok_or_else(|| format!("{key} must be an object"))?;
                let allowed: &[&str] = match key {
                    "shadow_tls_opts" => &["version", "password"],
                    "restls_opts" => &["password", "version-hint", "restls-script"],
                    _ => &["username", "password"],
                };
                if object
                    .keys()
                    .any(|field| !allowed.contains(&field.as_str()))
                    || required.iter().any(|field| {
                        object
                            .get(*field)
                            .and_then(serde_json::Value::as_str)
                            .is_none_or(str::is_empty)
                    })
                {
                    return Err(format!("{key} has missing or unsupported fields"));
                }
                if key == "shadow_tls_opts"
                    && object
                        .get("version")
                        .is_some_and(|value| !matches!(value.as_u64(), Some(1..=3)))
                {
                    return Err("ShadowTLS version must be 1, 2 or 3".into());
                }
                if key == "restls_opts"
                    && object
                        .get("version-hint")
                        .is_some_and(|value| !matches!(value.as_str(), Some("tls12" | "tls13")))
                {
                    return Err("Restls version-hint must be tls12 or tls13".into());
                }
            }
        }
    }
    if node.protocol == Protocol::Ssh {
        let password = node
            .secret
            .as_ref()
            .is_some_and(|value| !value.expose().is_empty());
        let private_key = option_string(node, "private-key").is_some_and(|value| !value.is_empty());
        if !password && !private_key {
            return Err("SSH requires a password or private-key path".into());
        }
    }
    if node.protocol == Protocol::ShadowsocksR {
        for key in ["udp", "uot"] {
            if option_string(node, key)
                .is_some_and(|value| !["true", "false", "1", "0"].contains(&value))
            {
                return Err(format!("ShadowsocksR {key} must be a boolean"));
            }
        }
    }
    if node.protocol == Protocol::Hysteria {
        for key in ["recv_window_conn", "recv_window", "hop_interval"] {
            if option_string(node, key).is_some_and(|value| value.parse::<u64>().is_err()) {
                return Err(format!("Hysteria {key} must be an unsigned integer"));
            }
        }
        for key in ["up_mbps", "down_mbps"] {
            if option_string(node, key).is_some_and(|value| {
                let mut parts = value.split_whitespace();
                let amount = parts.next().and_then(|part| part.parse::<f64>().ok());
                amount.is_none_or(|amount| !amount.is_finite() || amount <= 0.0)
                    || parts.next().is_some_and(|unit| {
                        unit.is_empty() || unit.chars().any(char::is_control)
                    })
                    || parts.next().is_some()
            }) {
                return Err(format!("Hysteria {key} must be a positive bandwidth value"));
            }
        }
        for key in ["disable_mtu_discovery", "fast_open"] {
            if option_string(node, key).is_some_and(|value| !["true", "false"].contains(&value)) {
                return Err(format!("Hysteria {key} must be true or false"));
            }
        }
        if option_string(node, "protocol")
            .is_some_and(|v| !["udp", "wechat-video", "faketcp"].contains(&v))
        {
            return Err("Hysteria protocol must be udp, wechat-video, or faketcp".into());
        }
    }

    if node.protocol == Protocol::AnyTls {
        for key in ["idle_session_check_interval", "idle_session_timeout"] {
            if option_string(node, key).is_some_and(|value| {
                let number = value.strip_suffix('s').unwrap_or(value);
                number.parse::<u64>().is_err()
            }) {
                return Err(format!("AnyTLS {key} must be an unsigned integer duration"));
            }
        }
        let key = "min_idle_session";
        if option_string(node, key).is_some_and(|value| value.parse::<u32>().is_err()) {
            return Err(format!("AnyTLS {key} must be an unsigned integer"));
        }
    }

    if node.protocol == Protocol::Tuic {
        if option_string(node, "congestion_control")
            .is_some_and(|v| !["cubic", "new_reno", "bbr"].contains(&v))
        {
            return Err("TUIC congestion_control must be cubic, new_reno, or bbr".into());
        }
        if option_string(node, "udp_relay_mode").is_some_and(|v| !["native", "quic"].contains(&v)) {
            return Err("TUIC udp_relay_mode must be native or quic".into());
        }
        for key in ["zero_rtt_handshake", "disable_sni", "reduce_rtt"] {
            if option_string(node, key).is_some_and(|v| !["true", "false"].contains(&v)) {
                return Err(format!("TUIC {key} must be true or false"));
            }
        }
        if option_string(node, "heartbeat")
            .is_some_and(|v| v.strip_suffix("s").unwrap_or(v).parse::<u64>().is_err())
        {
            return Err("TUIC heartbeat must be an unsigned integer duration".into());
        }
    }

    if node.protocol == Protocol::Hysteria2 {
        let obfs = option_string(node, "obfs");
        let obfs_password =
            option_string(node, "obfs-password").or_else(|| option_string(node, "obfs_password"));
        if obfs.is_some_and(|value| !["salamander", "gecko"].contains(&value)) {
            return Err("Hysteria2 obfuscation type must be salamander or gecko".into());
        }
        if obfs.is_some() != obfs_password.is_some() {
            return Err("Hysteria2 obfuscation type and password must be supplied together".into());
        }
        if obfs_password.is_some_and(|value| value.chars().any(char::is_control)) {
            return Err("Hysteria2 obfuscation password contains control characters".into());
        }
        if option_string(node, "obfs-password").is_some()
            && option_string(node, "obfs_password").is_some()
            && option_string(node, "obfs-password") != option_string(node, "obfs_password")
        {
            return Err("Hysteria2 obfuscation password aliases conflict".into());
        }
        let min_size = option_string(node, "obfs-min-packet-size")
            .map(|value| {
                value
                    .parse::<u16>()
                    .map_err(|_| "Hysteria2 Gecko minimum packet size is invalid".to_owned())
            })
            .transpose()?;
        let max_size = option_string(node, "obfs-max-packet-size")
            .map(|value| {
                value
                    .parse::<u16>()
                    .map_err(|_| "Hysteria2 Gecko maximum packet size is invalid".to_owned())
            })
            .transpose()?;
        if (min_size.is_some() || max_size.is_some()) && obfs != Some("gecko") {
            return Err(
                "Hysteria2 packet-size options are only valid with Gecko obfuscation".into(),
            );
        }
        if min_size.is_some_and(|value| value == 0)
            || max_size.is_some_and(|value| value == 0)
            || max_size.unwrap_or(1200) < min_size.unwrap_or(512)
        {
            return Err("Hysteria2 Gecko packet-size range is invalid".into());
        }
    } else if node.protocol != Protocol::Hysteria
        && node.protocol != Protocol::ShadowsocksR
        && node.protocol != Protocol::Snell
        && (option_string(node, "obfs").is_some()
            || option_string(node, "obfs-password").is_some()
            || option_string(node, "obfs_password").is_some())
    {
        return Err("Hysteria2 obfuscation options are only valid for Hysteria2".into());
    }

    if node.protocol == Protocol::Vless {
        if option_string(node, "flow").is_some_and(|value| value != "xtls-rprx-vision") {
            return Err("only VLESS xtls-rprx-vision flow is currently mapped".into());
        }
        if option_string(node, "type").is_some_and(|value| {
            ![
                "tcp",
                "raw",
                "ws",
                "websocket",
                "grpc",
                "http",
                "h2",
                "http2",
                "httpupgrade",
                "http-upgrade",
                "xhttp",
            ]
            .contains(&value.to_ascii_lowercase().as_str())
        }) {
            return Err("only VLESS TCP, WebSocket, gRPC, HTTP/2, HTTP Upgrade, and XHTTP transports are currently mapped".into());
        }
    }
    if node.protocol == Protocol::Vmess {
        if option_string(node, "net").is_some_and(|value| {
            ![
                "tcp",
                "raw",
                "ws",
                "websocket",
                "grpc",
                "http",
                "h2",
                "http2",
                "httpupgrade",
                "http-upgrade",
                "xhttp",
            ]
            .contains(&value.to_ascii_lowercase().as_str())
        }) {
            return Err("only VMess TCP, WebSocket, gRPC, HTTP/2, HTTPUpgrade, and XHTTP transports are currently mapped".into());
        }
        let _ = vmess_alter_id(node)?;
        let security_cipher =
            option_string(node, "security").filter(|value| !["tls", "reality"].contains(value));
        if option_string(node, "scy").is_some()
            && security_cipher.is_some()
            && option_string(node, "scy") != security_cipher
        {
            return Err("VMess scy and security cipher aliases conflict".into());
        }
        if option_string(node, "scy")
            .or(security_cipher)
            .is_some_and(|value| {
                !["auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"].contains(&value)
            })
        {
            return Err("VMess cipher is not supported by this adapter".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_proxy_url;

    #[test]
    fn finalmask_must_be_a_structured_json_object() {
        use crate::domain::OptionEntry;

        let mut node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp",
        )
        .unwrap();
        node.option_entries.push(OptionEntry {
            key: "finalmask".into(),
            value: serde_json::json!({"tcp": {"fragment": {"packets": "1"}}}),
        });
        assert!(validate_common(&node).is_ok());

        node.option_entries.last_mut().unwrap().value =
            serde_json::Value::String("{not-json}".into());
        let error = validate_common(&node).unwrap_err();
        assert!(error.contains("FinalMask settings contain malformed JSON"));

        node.option_entries.last_mut().unwrap().value = serde_json::json!([]);
        let error = validate_common(&node).unwrap_err();
        assert!(error.contains("FinalMask settings must be a JSON object"));
    }

    #[test]
    fn vless_tcp_header_type_none_is_supported() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=none&security=reality&sni=example.com&fp=firefox&pbk=public-key&sid=abcd&type=tcp&headerType=none",
        )
        .unwrap();

        assert!(validate_common(&node).is_ok());
    }

    #[test]
    fn vless_tcp_http_header_type_is_valid_for_tcp_transport() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=tcp&headerType=http",
        )
        .unwrap();

        assert!(validate_common(&node).is_ok());
    }

    #[test]
    fn vless_tcp_http_header_type_is_rejected_for_non_tcp_transports() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=ws&headerType=http",
        )
        .unwrap();

        let error = validate_common(&node).unwrap_err();
        assert!(error.contains("only valid for TCP transport"));
    }

    #[test]
    fn vless_header_type_none_is_a_noop_for_non_tcp_transports() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=ws&headerType=none",
        )
        .unwrap();

        assert!(validate_common(&node).is_ok());
    }
}
