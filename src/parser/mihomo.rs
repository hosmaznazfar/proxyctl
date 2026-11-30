//! Mihomo profile traversal and safe skipped-entry diagnostics.
mod common;
mod limits;
mod proxy;
mod yaml;
use crate::domain::ProxyNode;
use serde_yaml::Value;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ProfileError {
    InvalidYaml,
    MissingProxies,
    ResourceLimitExceeded,
}

use limits::*;
use proxy::parse_proxy;
use yaml::expand_yaml_merges;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SkippedProxy {
    /// One-based position within the YAML `proxies` sequence.
    pub index: usize,
    /// A fixed, credential-free explanation; never contains source fragments.
    pub reason: &'static str,
}

#[derive(Debug, Clone)]
pub struct ParsedProfile {
    pub nodes: Vec<ProxyNode>,
    pub skipped: Vec<SkippedProxy>,
}

pub fn parse_profile(input: &str) -> Result<Vec<ProxyNode>, ProfileError> {
    parse_profile_detailed(input).map(|profile| profile.nodes)
}

/// Parse every proxy entry and retain safe diagnostics for entries that cannot
/// become standalone ProxyNode records.
pub fn parse_profile_detailed(input: &str) -> Result<ParsedProfile, ProfileError> {
    if input.len() > MAX_YAML_INPUT_BYTES {
        return Err(ProfileError::ResourceLimitExceeded);
    }
    let parsed: Value = serde_yaml::from_str(input).map_err(|_| ProfileError::InvalidYaml)?;
    let mut remaining_nodes = MAX_EXPANDED_YAML_NODES;
    let root = expand_yaml_merges(&parsed, 0, &mut remaining_nodes)
        .ok_or(ProfileError::ResourceLimitExceeded)?;
    let proxies = root.get("proxies").ok_or(ProfileError::MissingProxies)?;
    // Some node-import workflows accept name-to-proxy maps as well as the
    // native Mihomo sequence. Normalize that convenience shape without
    // changing the profile's source data or silently overwriting a proxy name.
    let entries: Vec<Value> = match proxies {
        Value::Sequence(items) => items.clone(),
        Value::Mapping(items) => {
            if items.len() > MAX_PROXY_ENTRIES {
                return Err(ProfileError::ResourceLimitExceeded);
            }
            items
                .iter()
                .map(|(name, value)| {
                    let mut proxy = value.as_mapping()?.clone();
                    let name_key = Value::String("name".into());
                    if !proxy.contains_key(&name_key) {
                        let name = name.as_str()?;
                        proxy.insert(name_key, Value::String(name.to_owned()));
                    }
                    Some(Value::Mapping(proxy))
                })
                .collect::<Option<Vec<_>>>()
                .ok_or(ProfileError::InvalidYaml)?
        }
        _ => return Err(ProfileError::MissingProxies),
    };
    if entries.len() > MAX_PROXY_ENTRIES {
        return Err(ProfileError::ResourceLimitExceeded);
    }

    let mut nodes = Vec::with_capacity(entries.len());
    let mut skipped = Vec::new();
    for (index, value) in entries.iter().enumerate() {
        match parse_proxy(value) {
            Some(node) => nodes.push(node),
            None => skipped.push(SkippedProxy {
                index: index + 1,
                reason: skip_reason(value),
            }),
        }
    }
    Ok(ParsedProfile { nodes, skipped })
}

fn skip_reason(value: &Value) -> &'static str {
    let Some(mapping) = value.as_mapping() else {
        return "proxy entry is not a YAML mapping";
    };
    let Some(kind) = mapping
        .get(Value::String("type".into()))
        .and_then(Value::as_str)
    else {
        return "proxy entry is missing a valid type";
    };
    let network = mapping
        .get(Value::String("network".into()))
        .and_then(Value::as_str);
    if network.is_some_and(|network| network.eq_ignore_ascii_case("xdrive")) {
        return "XDRIVE requires VLESS Encryption, Mux and remote-storage configuration; it is not representable as a standalone server/port proxy node";
    }
    if matches!(
        kind.to_ascii_lowercase().as_str(),
        "shadowtls"
            | "amneziawg"
            | "dnstt"
            | "vaydns"
            | "masterdns"
            | "openconnect"
            | "tailscale"
            | "zerotier"
            | "easytier"
    ) {
        return "protocol requires chained outbounds, overlay state, a separate VPN client, or custom core support not represented by a standalone proxy node";
    }
    if !matches!(
        kind.to_ascii_lowercase().as_str(),
        "vless"
            | "vmess"
            | "trojan"
            | "ss"
            | "shadowsocks"
            | "ssr"
            | "hysteria"
            | "hysteria2"
            | "hy2"
            | "tuic"
            | "anytls"
            | "naive"
            | "wireguard"
            | "juicity"
            | "snell"
            | "ssh"
            | "mieru"
            | "trusttunnel"
            | "masque"
            | "shadowquic"
            | "sudoku"
            | "openvpn"
    ) {
        return "proxy protocol is not supported";
    }
    "proxy entry is missing a valid server, port, or required credential field"
}

/// Expand YAML merge keys with explicit fields taking precedence over defaults.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Protocol;

    #[test]
    fn fixture_nested_options() {
        let n = parse_profile("proxies:\n - name: fixture\n   type: vless\n   server: edge.invalid\n   port: 443\n   uuid: synthetic\n   tls:\n     servername: tls.invalid\n   ws-opts:\n     path: /fixture\n").unwrap();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].identity.as_ref().unwrap().expose(), "synthetic");
        assert_eq!(n[0].option("security").unwrap(), "tls");
        assert_eq!(n[0].option("sni").unwrap(), "tls.invalid");
        assert_eq!(n[0].option("type").unwrap(), "ws");
        assert_eq!(n[0].option("path").unwrap(), "/fixture");
    }

    #[test]
    fn ss_credentials() {
        let n = parse_profile("proxies:\n - type: ss\n   server: ss.invalid\n   port: 8388\n   cipher: aes-128-gcm\n   password: synthetic\n").unwrap();
        assert_eq!(n[0].identity.as_ref().unwrap().expose(), "aes-128-gcm");
        assert_eq!(n[0].secret.as_ref().unwrap().expose(), "synthetic");
    }

    #[test]
    fn reports_each_unsupported_and_malformed_entry_without_source_values() {
        let profile = parse_profile_detailed(
            "proxies:\n - type: direct\n   password: must-not-appear\n - type: vless\n   server: edge.invalid\n   port: 70000\n   uuid: private-value\n - type: trojan\n   server: edge.invalid\n   port: 443\n",
        )
        .unwrap();
        assert!(profile.nodes.is_empty());
        assert_eq!(profile.skipped.len(), 3);
        assert_eq!(profile.skipped[0].index, 1);
        assert_eq!(profile.skipped[0].reason, "proxy protocol is not supported");
        assert_eq!(profile.skipped[1].index, 2);
        assert_eq!(profile.skipped[2].index, 3);
        let diagnostics = format!("{:?}", profile.skipped);
        assert!(!diagnostics.contains("must-not-appear"));
        assert!(!diagnostics.contains("private-value"));
    }

    #[test]
    fn rejects_zero_port_and_missing_credentials() {
        let profile = parse_profile_detailed(
            "proxies:\n - type: vless\n   server: edge.invalid\n   port: 0\n   uuid: synthetic\n - type: hysteria2\n   server: edge.invalid\n   port: 443\n",
        )
        .unwrap();
        assert!(profile.nodes.is_empty());
        assert_eq!(profile.skipped.len(), 2);
    }

    #[test]
    fn supports_mihomo_yaml_merge_keys_for_proxy_defaults() {
        let yaml = "proxies:\n  - <<: &defaults\n      type: vless\n      server: merge.fixture.invalid\n      port: 443\n      uuid: synthetic-id\n    name: merged fixture\n";
        let parsed = parse_profile(yaml).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].server, "merge.fixture.invalid");
        assert_eq!(parsed[0].name.as_deref(), Some("merged fixture"));
    }

    #[test]
    fn honors_mihomo_merge_sequence_precedence_and_explicit_overrides() {
        let yaml = "first: &first\n  type: vless\n  server: first.fixture.invalid\n  port: 443\n  uuid: first-id\nsecond: &second\n  type: vmess\n  server: second.fixture.invalid\n  port: 8443\n  uuid: second-id\nproxies:\n  - <<: [*first, *second]\n    name: explicit override\n    server: explicit.fixture.invalid\n";
        let parsed = parse_profile(yaml).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, Protocol::Vless);
        assert_eq!(parsed[0].server, "explicit.fixture.invalid");
        assert_eq!(parsed[0].port, 443);
        assert_eq!(parsed[0].identity.as_ref().unwrap().expose(), "first-id");
    }

    #[test]
    fn rejects_yaml_documents_over_input_limit_before_parsing() {
        let input = "#".to_owned() + &"x".repeat(MAX_YAML_INPUT_BYTES);
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[test]
    fn rejects_yaml_profiles_with_too_many_proxy_entries() {
        let mut input = String::from("proxies:\n");
        for _ in 0..=MAX_PROXY_ENTRIES {
            input.push_str("  - type: unsupported\n");
        }
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[test]
    fn rejects_yaml_documents_over_expansion_budget() {
        let values = vec!["0"; MAX_EXPANDED_YAML_NODES + 1].join(",");
        let input = format!("metadata: [{values}]\nproxies: []\n");
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[test]
    fn rejects_yaml_documents_over_nesting_limit() {
        let mut input = String::from("proxies: []\nmetadata:\n");
        for depth in 0..=MAX_YAML_DEPTH {
            input.push_str(&" ".repeat((depth + 1) * 2));
            input.push_str("nested:\n");
        }
        input.push_str(&" ".repeat((MAX_YAML_DEPTH + 2) * 2));
        input.push_str("value: 1\n");
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[test]
    fn imports_name_to_proxy_mapping_and_preserves_explicit_names() {
        let yaml = "proxies:\n  mapped-name:\n    type: vless\n    server: map.fixture.invalid\n    port: 443\n    uuid: synthetic\n  explicit-name:\n    name: source-name\n    type: trojan\n    server: map2.fixture.invalid\n    port: 443\n    password: synthetic\n";
        let parsed = parse_profile(yaml).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name.as_deref(), Some("mapped-name"));
        assert_eq!(parsed[1].name.as_deref(), Some("source-name"));
    }

    #[test]
    fn imports_mieru_trusttunnel_and_masque_without_losing_native_fields() {
        let yaml = r#"proxies:
  - name: mieru-range
    type: mieru
    server: mieru.fixture.invalid
    port-range: 2090-2099
    transport: UDP
    username: synthetic-user
    password: synthetic-password
    multiplexing: MULTIPLEXING_HIGH
    handshake-mode: HANDSHAKE_NO_WAIT
    traffic-pattern: ""
  - name: trusttunnel
    type: trusttunnel
    server: trust.fixture.invalid
    port: 443
    username: synthetic-user
    password: synthetic-password
    sni: trust.fixture.invalid
    quic: true
    alpn: [h3]
  - name: masque
    type: masque
    server: masque.fixture.invalid
    port: 443
    private-key: c3ludGhldGljLXByaXZhdGU=
    public-key: c3ludGhldGljLXB1YmxpYw==
    ip: 10.0.0.2/32
    ipv6: fd00::2/128
    mtu: 1280
    udp: true
"#;
        let nodes = parse_profile(yaml).unwrap();
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].protocol, Protocol::Mieru);
        assert_eq!(nodes[0].port, 2090);
        assert_eq!(
            nodes[0].options.get("port_range").map(String::as_str),
            Some("2090-2099")
        );
        assert_eq!(
            nodes[0].options.get("transport").map(String::as_str),
            Some("UDP")
        );
        assert_eq!(nodes[1].protocol, Protocol::TrustTunnel);
        assert_eq!(
            nodes[1].option("quic").and_then(serde_json::Value::as_bool),
            Some(true)
        );
        assert_eq!(nodes[2].protocol, Protocol::Masque);
        assert_eq!(
            nodes[2].options.get("ip").map(String::as_str),
            Some("10.0.0.2/32")
        );
    }

    #[test]
    fn rejects_invalid_or_conflicting_mieru_port_ranges() {
        for fields in [
            "port: 2090\n    port-range: 2090-2099",
            "port-range: 2099-2090",
            "port-range: 0-10",
            "port-range: 2090",
        ] {
            let yaml = format!(
                "proxies:\n  - type: mieru\n    server: mieru.fixture.invalid\n    username: user\n    password: pass\n    {fields}\n"
            );
            assert!(parse_profile(&yaml).unwrap().is_empty(), "{fields}");
        }
    }

    #[test]
    fn skips_non_mapping_and_missing_proxies() {
        let profile = parse_profile_detailed("proxies:\n - just-a-string\n").unwrap();
        assert_eq!(
            profile.skipped[0].reason,
            "proxy entry is not a YAML mapping"
        );
        assert_eq!(
            parse_profile("proxy-groups: []").unwrap_err(),
            ProfileError::MissingProxies
        );
    }
}
