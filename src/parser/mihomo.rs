//! Mihomo/Clash proxy-list YAML parser.
use crate::domain::{OptionEntry, Protocol, ProxyNode, SecretString};
use serde_json::Value as JsonValue;
use serde_yaml::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ProfileError {
    InvalidYaml,
    MissingProxies,
    ResourceLimitExceeded,
}

const MAX_YAML_INPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_PROXY_ENTRIES: usize = 10_000;
const MAX_EXPANDED_YAML_NODES: usize = 100_000;
const MAX_YAML_DEPTH: usize = 64;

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
fn expand_yaml_merges(value: &Value, depth: usize, remaining_nodes: &mut usize) -> Option<Value> {
    if depth > MAX_YAML_DEPTH || *remaining_nodes == 0 {
        return None;
    }
    *remaining_nodes -= 1;
    match value {
        Value::Mapping(mapping) => {
            let merge_key = Value::String("<<".into());
            let mut expanded = serde_yaml::Mapping::new();
            if let Some(merge) = mapping.get(&merge_key) {
                let sources: Vec<&Value> = match merge {
                    Value::Mapping(_) => vec![merge],
                    Value::Sequence(items) => items.iter().collect(),
                    _ => return None,
                };
                for source in sources {
                    let source = expand_yaml_merges(source, depth + 1, remaining_nodes)?;
                    let source = source.as_mapping()?;
                    for (key, value) in source {
                        if !expanded.contains_key(key) {
                            expanded.insert(key.clone(), value.clone());
                        }
                    }
                }
            }
            for (key, value) in mapping {
                if key == &merge_key {
                    continue;
                }
                expanded.insert(
                    key.clone(),
                    expand_yaml_merges(value, depth + 1, remaining_nodes)?,
                );
            }
            Some(Value::Mapping(expanded))
        }
        Value::Sequence(items) => Some(Value::Sequence(
            items
                .iter()
                .map(|item| expand_yaml_merges(item, depth + 1, remaining_nodes))
                .collect::<Option<Vec<_>>>()?,
        )),
        _ => Some(value.clone()),
    }
}

fn has_only_keys(value: &Value, allowed: &[&str]) -> bool {
    value.as_mapping().is_some_and(|mapping| {
        mapping
            .keys()
            .all(|key| key.as_str().is_some_and(|key| allowed.contains(&key)))
    })
}

fn values_conflict(left: Option<&Value>, right: Option<&Value>) -> bool {
    matches!((left, right), (Some(left), Some(right)) if left != right)
}

fn push_option(entries: &mut Vec<OptionEntry>, key: &str, value: &Value) {
    if let Ok(value) = serde_json::to_value(value) {
        entries.push(OptionEntry {
            key: key.into(),
            value,
        });
    }
}

fn push_string_option(entries: &mut Vec<OptionEntry>, key: &str, value: Option<&Value>) {
    if let Some(value) = value {
        let value = match value {
            Value::String(_) => value.clone(),
            Value::Bool(value) => Value::String(value.to_string()),
            Value::Number(value) => Value::String(value.to_string()),
            _ => value.clone(),
        };
        push_option(entries, key, &value);
    }
}

/// Normalize common Mihomo TLS and transport containers into the shared adapter vocabulary.
fn set_transport_type(
    entries: &mut Vec<OptionEntry>,
    protocol: Protocol,
    kind: &str,
) -> Option<()> {
    let key = if protocol == Protocol::Vmess {
        "net"
    } else {
        "type"
    };
    if let Some(existing) = entries.iter().find(|entry| entry.key == key) {
        return (existing.value.as_str()? == kind).then_some(());
    }
    entries.push(OptionEntry {
        key: key.into(),
        value: JsonValue::String(kind.into()),
    });
    Some(())
}

fn mihomo_plugin_option(v: &Value) -> Option<OptionEntry> {
    let plugin = v.get("plugin")?.as_str()?;
    let options = v.get("plugin-opts");
    let Some(options) = options else {
        return Some(OptionEntry {
            key: "plugin".into(),
            value: JsonValue::String(plugin.into()),
        });
    };
    let options = options.as_mapping()?;
    let value = match plugin {
        "obfs" | "obfs-local" | "simple-obfs" => {
            if !options.keys().all(|key| {
                key.as_str()
                    .is_some_and(|key| ["mode", "host"].contains(&key))
            }) {
                return None;
            }
            let mode = options.get(Value::String("mode".into()))?.as_str()?;
            if !["http", "tls"].contains(&mode) {
                return None;
            }
            let mut value = format!("obfs-local;obfs={mode}");
            if let Some(host) = options.get(Value::String("host".into())) {
                let host = host.as_str()?;
                if host.is_empty()
                    || host
                        .chars()
                        .any(|ch| ch.is_control() || ch == ';' || ch == '\\')
                {
                    return None;
                }
                value.push_str(&format!(";obfs-host={host}"));
            }
            value
        }
        "shadow-tls" => {
            if !options.keys().all(|key| {
                key.as_str()
                    .is_some_and(|key| ["host", "password", "version"].contains(&key))
            }) {
                return None;
            }
            let host = options.get(Value::String("host".into()))?.as_str()?;
            let password = options.get(Value::String("password".into()))?.as_str()?;
            let version = options
                .get(Value::String("version".into()))
                .and_then(Value::as_u64)
                .unwrap_or(2);
            if host.is_empty()
                || host
                    .chars()
                    .any(|ch| ch.is_control() || ch == ';' || ch == '\\')
                || password.is_empty()
                || ![1, 2, 3].contains(&version)
            {
                return None;
            }
            format!("shadow-tls;host={host};password={password};version={version}")
        }
        "v2ray-plugin" => {
            if !options.keys().all(|key| {
                key.as_str()
                    .is_some_and(|key| ["mode", "tls", "host", "path", "mux"].contains(&key))
            }) {
                return None;
            }
            let mode = options
                .get(Value::String("mode".into()))
                .and_then(Value::as_str)
                .unwrap_or("websocket");
            if mode != "websocket" {
                return None;
            }
            let mut value = "v2ray-plugin;mode=websocket".to_owned();
            if let Some(tls) = options.get(Value::String("tls".into()))
                && tls.as_bool()?
            {
                value.push_str(";tls");
            }
            for key in ["host", "path"] {
                if let Some(item) = options.get(Value::String(key.into())) {
                    let item = item.as_str()?;
                    if item
                        .chars()
                        .any(|ch| ch.is_control() || ch == ';' || ch == '\\')
                    {
                        return None;
                    }
                    value.push_str(&format!(";{key}={item}"));
                }
            }
            if let Some(mux) = options.get(Value::String("mux".into())) {
                value.push_str(&format!(";mux={}", mux.as_bool()?));
            }
            value
        }
        _ => return None,
    };
    Some(OptionEntry {
        key: "plugin".into(),
        value: JsonValue::String(value),
    })
}

fn normalized_options(v: &Value, protocol: Protocol) -> Option<Vec<OptionEntry>> {
    let mut entries = Vec::new();
    if protocol == Protocol::Vmess {
        push_string_option(&mut entries, "scy", v.get("cipher"));
        push_string_option(&mut entries, "aid", v.get("alterId"));
    }
    if let Some(network) = v.get("network").and_then(Value::as_str) {
        set_transport_type(&mut entries, protocol, network)?;
    }
    if let Some(tls) = v.get("tls") {
        match tls {
            Value::Bool(true) => entries.push(OptionEntry {
                key: "security".into(),
                value: JsonValue::String("tls".into()),
            }),
            Value::Bool(false) => {}
            Value::Mapping(_) => {
                if tls.get("enabled").is_some_and(|enabled| !enabled.is_bool())
                    || values_conflict(tls.get("servername"), tls.get("server-name"))
                    || values_conflict(
                        tls.get("servername").or_else(|| tls.get("server-name")),
                        v.get("servername"),
                    )
                    || values_conflict(tls.get("alpn"), v.get("alpn"))
                    || values_conflict(tls.get("client-fingerprint"), v.get("client-fingerprint"))
                {
                    return None;
                }
                if !has_only_keys(
                    tls,
                    &[
                        "enabled",
                        "servername",
                        "server-name",
                        "alpn",
                        "client-fingerprint",
                    ],
                ) {
                    return None;
                }
                if tls.get("enabled").and_then(Value::as_bool) != Some(false) {
                    entries.push(OptionEntry {
                        key: "security".into(),
                        value: JsonValue::String("tls".into()),
                    });
                }
                push_string_option(
                    &mut entries,
                    "sni",
                    tls.get("servername").or_else(|| tls.get("server-name")),
                );
                push_string_option(&mut entries, "alpn", tls.get("alpn"));
                push_string_option(&mut entries, "fp", tls.get("client-fingerprint"));
            }
            _ => return None,
        }
    }
    if !entries.iter().any(|entry| entry.key == "sni") {
        push_string_option(&mut entries, "sni", v.get("servername"));
    }
    if !entries.iter().any(|entry| entry.key == "alpn") {
        push_string_option(&mut entries, "alpn", v.get("alpn"));
    }
    if !entries.iter().any(|entry| entry.key == "fp") {
        push_string_option(&mut entries, "fp", v.get("client-fingerprint"));
    }
    if let Some(value) = v.get("skip-cert-verify") {
        push_string_option(&mut entries, "insecure", Some(value));
    }
    for (source, target, allowed) in [
        (
            "shadow-tls-opts",
            "shadow_tls_opts",
            &["version", "password"][..],
        ),
        (
            "restls-opts",
            "restls_opts",
            &["password", "version-hint", "restls-script"][..],
        ),
        ("jls-opts", "jls_opts", &["username", "password"][..]),
    ] {
        if let Some(options) = v.get(source) {
            if !matches!(
                protocol,
                Protocol::Vless | Protocol::Vmess | Protocol::Trojan
            ) || !has_only_keys(options, allowed)
            {
                return None;
            }
            let object = options.as_mapping()?;
            if object.is_empty() {
                return None;
            }
            let normalized = serde_json::to_value(options).ok()?;
            entries.push(OptionEntry {
                key: target.into(),
                value: normalized,
            });
        }
    }
    if let Some(reality) = v.get("reality-opts") {
        if !has_only_keys(reality, &["public-key", "short-id", "servername"]) {
            return None;
        }
        entries.retain(|entry| entry.key != "security");
        entries.push(OptionEntry {
            key: "security".into(),
            value: JsonValue::String("reality".into()),
        });
        push_string_option(&mut entries, "pbk", reality.get("public-key"));
        push_string_option(&mut entries, "sid", reality.get("short-id"));
        push_string_option(&mut entries, "sni", reality.get("servername"));
        push_string_option(&mut entries, "fp", v.get("client-fingerprint"));
    }
    if let Some(ws) = v.get("ws-opts") {
        if !has_only_keys(
            ws,
            &[
                "path",
                "headers",
                "max-early-data",
                "early-data-header-name",
            ],
        ) {
            return None;
        }
        set_transport_type(&mut entries, protocol, "ws")?;
        push_string_option(&mut entries, "path", ws.get("path"));
        if let Some(headers) = ws.get("headers") {
            let headers = headers.as_mapping()?;
            if let Some(host) = headers
                .get(Value::String("Host".into()))
                .or_else(|| headers.get(Value::String("host".into())))
            {
                push_string_option(&mut entries, "host", Some(host));
            }
            if headers.keys().any(|key| {
                key.as_str()
                    .is_none_or(|key| !key.eq_ignore_ascii_case("host"))
            }) {
                return None;
            }
        }
        push_string_option(&mut entries, "ed", ws.get("max-early-data"));
        push_string_option(&mut entries, "eh", ws.get("early-data-header-name"));
    }
    if let Some(grpc) = v.get("grpc-opts") {
        if !has_only_keys(grpc, &["grpc-service-name", "grpc-mode"]) {
            return None;
        }
        set_transport_type(&mut entries, protocol, "grpc")?;
        push_string_option(&mut entries, "serviceName", grpc.get("grpc-service-name"));
        push_string_option(&mut entries, "mode", grpc.get("grpc-mode"));
    }
    if let Some(h2) = v.get("h2-opts") {
        if !has_only_keys(h2, &["path", "host"]) {
            return None;
        }
        set_transport_type(&mut entries, protocol, "http")?;
        push_string_option(&mut entries, "path", h2.get("path"));
        if let Some(hosts) = h2.get("host") {
            let host = match hosts {
                Value::Sequence(values) => values
                    .iter()
                    .map(Value::as_str)
                    .collect::<Option<Vec<_>>>()?
                    .join(","),
                Value::String(value) => value.clone(),
                _ => return None,
            };
            entries.push(OptionEntry {
                key: "host".into(),
                value: JsonValue::String(host),
            });
        }
    }
    if let Some(upgrade) = v.get("http-upgrade-opts") {
        if !has_only_keys(upgrade, &["host", "path"]) {
            return None;
        }
        set_transport_type(&mut entries, protocol, "httpupgrade")?;
        push_string_option(&mut entries, "host", upgrade.get("host"));
        push_string_option(&mut entries, "path", upgrade.get("path"));
    }
    if let Some(xhttp) = v.get("xhttp-opts") {
        if !has_only_keys(xhttp, &["host", "path", "mode", "extra"]) {
            return None;
        }
        set_transport_type(&mut entries, protocol, "xhttp")?;
        push_string_option(&mut entries, "host", xhttp.get("host"));
        push_string_option(&mut entries, "path", xhttp.get("path"));
        push_string_option(&mut entries, "mode", xhttp.get("mode"));
        if let Some(extra) = xhttp.get("extra") {
            push_option(&mut entries, "extra", extra);
        }
    }
    Some(entries)
}

fn parse_proxy(v: &Value) -> Option<ProxyNode> {
    if v.get("network")
        .and_then(Value::as_str)
        .is_some_and(|network| network.eq_ignore_ascii_case("xdrive"))
    {
        return None;
    }
    let p = match v.get("type")?.as_str()?.to_ascii_lowercase().as_str() {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "ss" | "shadowsocks" => Protocol::Shadowsocks,
        "ssr" => Protocol::ShadowsocksR,
        "naive" => Protocol::Naive,
        "wireguard" => Protocol::WireGuard,
        "juicity" => Protocol::Juicity,
        "snell" => Protocol::Snell,
        "ssh" => Protocol::Ssh,
        "mieru" => Protocol::Mieru,
        "trusttunnel" => Protocol::TrustTunnel,
        "masque" => Protocol::Masque,
        "shadowquic" => Protocol::ShadowQuic,
        "sudoku" => Protocol::Sudoku,
        "openvpn" => Protocol::OpenVpn,
        "hysteria2" | "hy2" => Protocol::Hysteria2,
        "hysteria" => Protocol::Hysteria,
        "tuic" => Protocol::Tuic,
        "anytls" => Protocol::AnyTls,
        "socks5" | "socks" => Protocol::Socks,
        "http" => Protocol::Http,
        _ => return None,
    };
    let server = v.get("server")?.as_str()?.to_owned();
    if p == Protocol::Mieru && v.get("port").is_some() && v.get("port-range").is_some() {
        return None;
    }
    let port: u16 = if let Some(value) = v.get("port") {
        value.as_u64()?.try_into().ok()?
    } else if p == Protocol::OpenVpn {
        1194
    } else if p == Protocol::Mieru {
        let range = v.get("port-range")?.as_str()?;
        let (start, end) = range.split_once("-")?;
        let start: u16 = start.parse().ok()?;
        let end: u16 = end.parse().ok()?;
        if start == 0 || end < start {
            return None;
        }
        start
    } else {
        return None;
    };
    if server.trim().is_empty() || port == 0 {
        return None;
    }
    let name = v.get("name").and_then(Value::as_str).map(str::to_owned);
    let identity = match p {
        Protocol::Shadowsocks => v.get("cipher"),
        Protocol::Vless | Protocol::Vmess | Protocol::Tuic | Protocol::Juicity => v.get("uuid"),
        Protocol::ShadowsocksR => v.get("cipher"),
        Protocol::WireGuard => v.get("public-key"),
        Protocol::Snell => v.get("userkey"),
        Protocol::Ssh | Protocol::Mieru | Protocol::TrustTunnel => v.get("username"),
        Protocol::Masque => v.get("public-key"),
        Protocol::ShadowQuic => v.get("username"),
        Protocol::Sudoku => v.get("key"),
        Protocol::OpenVpn => v.get("username"),
        Protocol::Socks | Protocol::Http | Protocol::Naive => v.get("username"),
        _ => None,
    }
    .and_then(Value::as_str);
    let secret = match p {
        Protocol::Hysteria => v.get("auth").or_else(|| v.get("auth-str")),
        Protocol::ShadowsocksR => v.get("password"),
        Protocol::WireGuard => v.get("private-key"),
        Protocol::Trojan
        | Protocol::Hysteria2
        | Protocol::Tuic
        | Protocol::AnyTls
        | Protocol::Juicity
        | Protocol::Shadowsocks
        | Protocol::Socks
        | Protocol::Http
        | Protocol::Naive
        | Protocol::Snell => v.get("password").or_else(|| v.get("psk")),
        Protocol::Ssh | Protocol::Mieru | Protocol::TrustTunnel => v.get("password"),
        Protocol::Masque => v.get("private-key"),
        Protocol::ShadowQuic | Protocol::OpenVpn => v.get("password"),
        _ => None,
    }
    .and_then(Value::as_str);

    // Do not manufacture incomplete authentication data. For these supported
    // protocols the credential is part of the source node's identity.
    let credentials_valid = match p {
        Protocol::Vless | Protocol::Vmess => identity.is_some_and(|value| !value.trim().is_empty()),
        Protocol::Shadowsocks | Protocol::ShadowsocksR => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Socks | Protocol::Http => true,
        Protocol::Snell => secret.is_some_and(|value| !value.trim().is_empty()),
        Protocol::Ssh => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && (secret.is_some_and(|value| !value.is_empty())
                    || v.get("private-key")
                        .and_then(Value::as_str)
                        .is_some_and(|value| !value.is_empty()))
        }
        Protocol::Mieru | Protocol::TrustTunnel => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Masque | Protocol::ShadowQuic => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Sudoku => identity.is_some_and(|value| !value.trim().is_empty()),
        Protocol::OpenVpn => true,
        Protocol::Naive | Protocol::WireGuard | Protocol::Juicity => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Tuic => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Hysteria => true,
        Protocol::Trojan | Protocol::Hysteria2 | Protocol::AnyTls => {
            secret.is_some_and(|value| !value.trim().is_empty())
        }
    };
    if !credentials_valid {
        return None;
    }

    let excluded = [
        "name",
        "type",
        "server",
        "port",
        "port-range",
        "uuid",
        "username",
        "password",
        "psk",
        "userkey",
        "obfs-opts",
        "plugin",
        "plugin-opts",
        "network",
        "tls",
        "servername",
        "alpn",
        "skip-cert-verify",
        "reality-opts",
        "shadow-tls-opts",
        "restls-opts",
        "jls-opts",
        "client-fingerprint",
        "ws-opts",
        "grpc-opts",
        "h2-opts",
        "http-upgrade-opts",
        "xhttp-opts",
        "congestion-controller",
        "udp-relay-mode",
        "heartbeat-interval",
        "disable-sni",
        "reduce-rtt",
        "fast-open",
        "idle-session-check-interval",
        "idle-session-timeout",
        "min-idle-session",
        "protocol-param",
        "obfs-param",
        "protocol",
        "obfs",
        "udp",
        "uot",
        "auth",
        "auth-str",
        "up",
        "down",
        "obfs",
        "recv-window-conn",
        "recv-window",
        "disable-mtu-discovery",
        "public-key",
        "private-key",
        "pre-shared-key",
        "ip",
        "ipv6",
        "mtu",
        "reserved",
        "persistent-keepalive",
    ];
    let mut excluded = excluded.to_vec();
    if p == Protocol::Ssh {
        excluded.retain(|key| {
            !matches!(
                *key,
                "private-key" | "private-key-passphrase" | "host-key" | "host-key-algorithms"
            )
        });
    }
    match p {
        Protocol::Mieru => excluded.extend([
            "transport",
            "multiplexing",
            "handshake-mode",
            "traffic-pattern",
        ]),
        Protocol::TrustTunnel => excluded.extend(["sni", "quic", "skip-cert-verify", "alpn"]),
        Protocol::ShadowQuic => excluded.extend([
            "sni",
            "alpn",
            "quic-versions",
            "udp-over-stream",
            "zero-rtt",
            "keep-alive-interval",
            "congestion-controller",
            "up",
            "down",
            "cwnd",
            "bbr-profile",
            "max-datagram-frame-size",
            "max-open-streams",
            "recv-window-conn",
            "recv-window",
            "disable-mtu-discovery",
        ]),
        Protocol::Sudoku => excluded.extend([
            "key",
            "aead-method",
            "padding-min",
            "padding-max",
            "table-type",
            "custom-table",
            "custom-tables",
            "multiplex",
            "httpmask",
            "enable-pure-downlink",
        ]),
        Protocol::Masque => excluded.extend([
            "uri",
            "sni",
            "network",
            "congestion-controller",
            "cwnd",
            "bbr-profile",
            "remote-dns-resolve",
            "dns",
            "handshake-timeout",
        ]),
        _ => {}
    }
    if p == Protocol::Vmess {
        excluded.extend(["cipher", "alterId"]);
    } else if matches!(p, Protocol::Shadowsocks | Protocol::ShadowsocksR) {
        excluded.push("cipher");
    }
    let mut entries = v
        .as_mapping()
        .map(|m| {
            m.iter()
                .filter_map(|(k, val)| {
                    let key = k.as_str()?;
                    if excluded.contains(&key) {
                        return None;
                    }
                    Some(OptionEntry {
                        key: key.to_owned(),
                        value: serde_json::to_value(val).ok()?,
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    entries.extend(normalized_options(v, p)?);
    if p == Protocol::Tuic {
        for (source, target) in [
            ("congestion-controller", "congestion_control"),
            ("udp-relay-mode", "udp_relay_mode"),
            ("heartbeat-interval", "heartbeat"),
            ("disable-sni", "disable_sni"),
            ("reduce-rtt", "reduce_rtt"),
        ] {
            if let Some(value) = v.get(source) {
                entries.retain(|entry| entry.key != target);
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::Value::String(
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        }),
                    ),
                });
            }
        }
        if let Some(value) = v.get("fast-open") {
            entries.push(OptionEntry {
                key: "zero_rtt_handshake".into(),
                value: serde_json::Value::String(value.as_str().map(str::to_owned).unwrap_or_else(
                    || {
                        serde_json::to_value(value)
                            .map(|v| v.to_string())
                            .unwrap_or_default()
                    },
                )),
            });
        }
    }
    if v.get("plugin").is_some() {
        if p != Protocol::Shadowsocks {
            return None;
        }
        entries.push(mihomo_plugin_option(v)?);
    } else if v.get("plugin-opts").is_some() {
        return None;
    }
    if p == Protocol::Snell {
        entries.retain(|entry| entry.key != "mode" && entry.key != "udp");
        if let Some(value) = v.get("obfs-opts") {
            let object = value.as_mapping()?;
            if object.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    Some(
                        "mode"
                            | "host"
                            | "password"
                            | "version"
                            | "alpn"
                            | "username"
                            | "version-hint"
                            | "restls-script"
                    )
                )
            }) {
                return None;
            }
            for (source, target) in [
                ("mode", "obfs_mode"),
                ("host", "obfs_host"),
                ("password", "obfs_password"),
                ("version", "obfs_version"),
                ("username", "obfs_username"),
                ("version-hint", "obfs_version_hint"),
                ("restls-script", "obfs_restls_script"),
            ] {
                if let Some(value) = value.get(source) {
                    let normalized = if source == "version" {
                        serde_json::Value::String(value.as_u64()?.to_string())
                    } else {
                        serde_json::Value::String(value.as_str()?.to_owned())
                    };
                    entries.push(OptionEntry {
                        key: target.into(),
                        value: normalized,
                    });
                }
            }
            if let Some(value) = value.get("alpn") {
                let alpn = value
                    .as_sequence()?
                    .iter()
                    .map(|item| item.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()?;
                entries.push(OptionEntry {
                    key: "obfs_alpn".into(),
                    value: serde_json::json!(alpn),
                });
            }
        }
        for key in ["version", "reuse", "mode", "udp"] {
            if let Some(value) = v.get(key) {
                let normalized = if key == "udp" {
                    (
                        "network",
                        if value.as_bool()? {
                            "tcp,udp".to_owned()
                        } else {
                            "tcp".to_owned()
                        },
                    )
                } else {
                    (
                        if key == "mode" { "snell_mode" } else { key },
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        }),
                    )
                };
                entries.retain(|entry| entry.key != normalized.0);
                entries.push(OptionEntry {
                    key: normalized.0.into(),
                    value: serde_json::Value::String(normalized.1),
                });
            }
        }
    }
    if p == Protocol::Mieru {
        for (source, target) in [
            ("port-range", "port_range"),
            ("transport", "transport"),
            ("multiplexing", "multiplexing"),
            ("handshake-mode", "handshake_mode"),
            ("traffic-pattern", "traffic_pattern"),
        ] {
            if let Some(value) = v.get(source) {
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::Value::String(
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        }),
                    ),
                });
            }
        }
    }
    if p == Protocol::TrustTunnel {
        for (source, target) in [
            ("sni", "sni"),
            ("quic", "quic"),
            ("skip-cert-verify", "insecure"),
        ] {
            if let Some(value) = v.get(source) {
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::to_value(value).ok()?,
                });
            }
        }
    }
    if p == Protocol::Masque {
        for key in [
            "ip",
            "ipv6",
            "mtu",
            "udp",
            "uri",
            "sni",
            "skip-cert-verify",
            "network",
            "congestion-controller",
            "cwnd",
            "bbr-profile",
            "remote-dns-resolve",
            "dns",
            "handshake-timeout",
        ] {
            if let Some(value) = v.get(key) {
                entries.push(OptionEntry {
                    key: key.replace('-', "_"),
                    value: serde_json::to_value(value).ok()?,
                });
            }
        }
    }
    if p == Protocol::ShadowQuic {
        for key in [
            "sni",
            "quic-versions",
            "udp-over-stream",
            "zero-rtt",
            "keep-alive-interval",
            "congestion-controller",
            "up",
            "down",
            "cwnd",
            "bbr-profile",
            "max-datagram-frame-size",
            "max-open-streams",
            "recv-window-conn",
            "recv-window",
            "disable-mtu-discovery",
        ] {
            if let Some(value) = v.get(key) {
                entries.push(OptionEntry {
                    key: key.replace('-', "_"),
                    value: serde_json::to_value(value).ok()?,
                });
            }
        }
    }
    if p == Protocol::Sudoku {
        for (source, target) in [
            ("aead-method", "aead_method"),
            ("padding-min", "padding_min"),
            ("padding-max", "padding_max"),
            ("table-type", "table_type"),
            ("custom-table", "custom_table"),
            ("custom-tables", "custom_tables"),
            ("multiplex", "multiplex"),
            ("enable-pure-downlink", "enable_pure_downlink"),
        ] {
            if let Some(value) = v.get(source) {
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::to_value(value).ok()?,
                });
            }
        }
        if let Some(mask) = v.get("httpmask") {
            if !has_only_keys(
                mask,
                &["disable", "mode", "tls", "host", "path-root", "multiplex"],
            ) {
                return None;
            }
            for (source, target) in [
                ("disable", "httpmask_disable"),
                ("mode", "httpmask_mode"),
                ("tls", "httpmask_tls"),
                ("host", "httpmask_host"),
                ("path-root", "httpmask_path_root"),
                ("multiplex", "httpmask_multiplex"),
            ] {
                if let Some(value) = mask.get(source) {
                    entries.push(OptionEntry {
                        key: target.into(),
                        value: serde_json::to_value(value).ok()?,
                    });
                }
            }
        }
    }
    if p == Protocol::Juicity
        && let Some(value) = v.get("congestion-controller")
    {
        entries.push(OptionEntry {
            key: "congestion_control".into(),
            value: serde_json::Value::String(value.as_str().map(str::to_owned).unwrap_or_else(
                || {
                    serde_json::to_value(value)
                        .map(|value| value.to_string())
                        .unwrap_or_default()
                },
            )),
        });
    }
    if p == Protocol::WireGuard {
        let local = [v.get("ip"), v.get("ipv6")]
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(",");
        if !local.is_empty() {
            entries.push(OptionEntry {
                key: "local_address".into(),
                value: serde_json::Value::String(local),
            });
        }
        for (source, target) in [
            ("pre-shared-key", "pre_shared_key"),
            ("persistent-keepalive", "persistent_keepalive_interval"),
            ("mtu", "mtu"),
            ("reserved", "reserved"),
            ("udp", "udp"),
        ] {
            if let Some(value) = v.get(source) {
                let value = if let Some(values) = value.as_sequence() {
                    values
                        .iter()
                        .map(|value| {
                            serde_json::to_value(value)
                                .map(|value| value.to_string())
                                .unwrap_or_default()
                        })
                        .collect::<Vec<_>>()
                        .join(",")
                } else {
                    value.as_str().map(str::to_owned).unwrap_or_else(|| {
                        serde_json::to_value(value)
                            .map(|value| value.to_string())
                            .unwrap_or_default()
                    })
                };
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::Value::String(value),
                });
            }
        }
    }
    if p == Protocol::ShadowsocksR {
        for key in [
            "protocol",
            "obfs",
            "protocol-param",
            "obfs-param",
            "udp",
            "uot",
        ] {
            if let Some(value) = v.get(key) {
                entries.retain(|entry| entry.key != key);
                entries.push(OptionEntry {
                    key: key.into(),
                    value: serde_json::Value::String(
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        }),
                    ),
                });
            }
        }
    }
    if p == Protocol::Hysteria {
        for (source, target) in [
            ("up", "up_mbps"),
            ("down", "down_mbps"),
            ("recv-window-conn", "recv_window_conn"),
            ("recv-window", "recv_window"),
            ("disable-mtu-discovery", "disable_mtu_discovery"),
            ("auth-str", "auth_str"),
            ("obfs", "obfs"),
        ] {
            if let Some(value) = v.get(source) {
                entries.retain(|entry| entry.key != target);
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::Value::String(
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        }),
                    ),
                });
            }
        }
    }
    if p == Protocol::AnyTls {
        for (source, target) in [
            ("idle-session-check-interval", "idle_session_check_interval"),
            ("idle-session-timeout", "idle_session_timeout"),
            ("min-idle-session", "min_idle_session"),
        ] {
            if let Some(value) = v.get(source) {
                entries.retain(|entry| entry.key != target);
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::Value::String(
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        }),
                    ),
                });
            }
        }
    }
    let opts = entries
        .iter()
        .filter_map(|e| e.value.as_str().map(|s| (e.key.clone(), s.to_owned())))
        .collect::<BTreeMap<_, _>>();
    Some(
        ProxyNode::new(
            p,
            server,
            port,
            name,
            identity.map(SecretString::new),
            secret.map(SecretString::new),
            opts,
            SecretString::new("[Mihomo YAML profile]"),
        )
        .with_option_entries(entries),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
