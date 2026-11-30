//! Structured JSON profile parsing for sing-box and Xray outbound collections.
use crate::domain::{OptionEntry, Protocol, ProxyNode, SecretString};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ProfileError {
    InvalidJson,
    MissingOutbounds,
    ResourceLimitExceeded,
}

const MAX_JSON_INPUT_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_OUTBOUND_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SkippedOutbound {
    /// One-based position within the JSON `outbounds` array.
    pub index: usize,
    /// Fixed, credential-free explanation.
    pub reason: &'static str,
}

#[derive(Debug, Clone)]
pub struct ParsedProfile {
    pub nodes: Vec<ProxyNode>,
    pub skipped: Vec<SkippedOutbound>,
}

pub fn parse_profile(input: &str) -> Result<Vec<ProxyNode>, ProfileError> {
    parse_profile_detailed(input).map(|profile| profile.nodes)
}

/// Parse recognized outbounds and retain safe diagnostics for every skipped entry.
pub fn parse_profile_detailed(input: &str) -> Result<ParsedProfile, ProfileError> {
    if input.len() > MAX_JSON_INPUT_BYTES {
        return Err(ProfileError::ResourceLimitExceeded);
    }
    let root: Value = serde_json::from_str(input).map_err(|_| ProfileError::InvalidJson)?;
    let mut outbounds = Vec::new();

    match &root {
        Value::Array(items) => {
            for item in items {
                if let Some(nested) = item.get("outbounds").and_then(Value::as_array) {
                    outbounds.extend(nested.iter());
                } else {
                    outbounds.push(item);
                }
            }
        }
        Value::Object(object) => {
            if let Some(items) = object.get("outbounds").and_then(Value::as_array) {
                outbounds.extend(items.iter());
            } else if let Some(items) = object.get("servers").and_then(Value::as_array) {
                outbounds.extend(items.iter());
            } else if object.contains_key("type") || object.contains_key("protocol") {
                outbounds.push(&root);
            } else {
                return Err(ProfileError::MissingOutbounds);
            }
        }
        _ => return Err(ProfileError::MissingOutbounds),
    }
    if outbounds.len() > MAX_OUTBOUND_ENTRIES {
        return Err(ProfileError::ResourceLimitExceeded);
    }

    let mut nodes = Vec::with_capacity(outbounds.len());
    let mut skipped = Vec::new();
    for (index, value) in outbounds.into_iter().enumerate() {
        match parse_outbound(value) {
            Some(node) => nodes.push(node),
            None => skipped.push(SkippedOutbound {
                index: index + 1,
                reason: skip_reason(value),
            }),
        }
    }
    Ok(ParsedProfile { nodes, skipped })
}

fn skip_reason(value: &Value) -> &'static str {
    let Some(object) = value.as_object() else {
        return "outbound entry is not a JSON object";
    };
    if object.contains_key("server")
        && object.contains_key("method")
        && object.contains_key("password")
    {
        return if object.contains_key("plugin") {
            "SIP008 plugin field is malformed or exceeds the supported input limit"
        } else {
            "SIP008 server entry is missing valid endpoint or credential fields"
        };
    }
    let kind = object
        .get("type")
        .or_else(|| object.get("protocol"))
        .and_then(Value::as_str);
    let Some(kind) = kind else {
        return "outbound entry has no recognized protocol field";
    };
    if !matches!(
        kind.to_ascii_lowercase().as_str(),
        "vless"
            | "vmess"
            | "trojan"
            | "shadowsocks"
            | "hysteria2"
            | "hy2"
            | "hysteria"
            | "tuic"
            | "anytls"
            | "snell"
    ) {
        return "outbound protocol is not supported";
    }
    "outbound entry is missing valid endpoint or credential fields"
}
fn parse_outbound(v: &Value) -> Option<ProxyNode> {
    if v.get("type").and_then(Value::as_str).is_some() {
        parse_singbox(v)
    } else if v.get("protocol").and_then(Value::as_str).is_some() {
        parse_xray(v)
    } else {
        parse_sip008_server(v)
    }
}

fn parse_sip008_server(value: &Value) -> Option<ProxyNode> {
    let object = value.as_object()?;
    if object.contains_key("type") || object.contains_key("protocol") {
        return None;
    }
    let server = value.get("server")?.as_str()?.to_owned();
    let port: u16 = value.get("server_port")?.as_u64()?.try_into().ok()?;
    let method = value.get("method")?.as_str()?;
    let password = value.get("password")?.as_str()?;
    if server.trim().is_empty()
        || port == 0
        || method.trim().is_empty()
        || password.trim().is_empty()
    {
        return None;
    }
    let mut options = Vec::new();
    if let Some(plugin) = value.get("plugin") {
        let plugin = plugin.as_str()?;
        if plugin.is_empty() || plugin.len() > 1024 || plugin.chars().any(char::is_control) {
            return None;
        }
        options.push(OptionEntry {
            key: "plugin".into(),
            value: Value::String(plugin.to_owned()),
        });
    }
    Some(node(
        Protocol::Shadowsocks,
        server,
        port,
        value
            .get("remarks")
            .and_then(Value::as_str)
            .map(str::to_owned),
        Some(method),
        Some(password),
        options,
    ))
}
fn proto(s: &str) -> Option<Protocol> {
    match s.to_ascii_lowercase().as_str() {
        "vless" => Some(Protocol::Vless),
        "vmess" => Some(Protocol::Vmess),
        "trojan" => Some(Protocol::Trojan),
        "shadowsocks" => Some(Protocol::Shadowsocks),
        "hysteria2" | "hy2" => Some(Protocol::Hysteria2),
        "hysteria" => Some(Protocol::Hysteria),
        "tuic" => Some(Protocol::Tuic),
        "anytls" => Some(Protocol::AnyTls),
        "naive" => Some(Protocol::Naive),
        "wireguard" => Some(Protocol::WireGuard),
        "juicity" => Some(Protocol::Juicity),
        "snell" => Some(Protocol::Snell),
        "socks" | "socks5" => Some(Protocol::Socks),
        "http" => Some(Protocol::Http),
        _ => None,
    }
}
fn entries(v: &Value, exclude: &[&str]) -> Vec<OptionEntry> {
    v.as_object()
        .map(|o| {
            o.iter()
                .filter(|(k, _)| !exclude.contains(&k.as_str()))
                .map(|(k, x)| OptionEntry {
                    key: k.clone(),
                    value: x.clone(),
                })
                .collect()
        })
        .unwrap_or_default()
}
fn map(e: &[OptionEntry]) -> BTreeMap<String, String> {
    e.iter()
        .filter_map(|x| x.value.as_str().map(|s| (x.key.clone(), s.to_owned())))
        .collect()
}
fn credentials_valid(protocol: Protocol, identity: Option<&str>, secret: Option<&str>) -> bool {
    match protocol {
        Protocol::Vless | Protocol::Vmess => identity.is_some_and(|value| !value.trim().is_empty()),
        Protocol::Shadowsocks | Protocol::ShadowsocksR => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Trojan | Protocol::Hysteria2 => {
            secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Tuic | Protocol::Juicity => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::AnyTls => secret.is_some_and(|value| !value.trim().is_empty()),
        Protocol::Hysteria => true,
        Protocol::Naive | Protocol::WireGuard => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Socks | Protocol::Http => true,
        Protocol::Snell => secret.is_some_and(|value| !value.trim().is_empty()),
        Protocol::Ssh
        | Protocol::Mieru
        | Protocol::TrustTunnel
        | Protocol::Masque
        | Protocol::ShadowQuic
        | Protocol::Sudoku
        | Protocol::OpenVpn => false,
    }
}

fn node(
    p: Protocol,
    server: String,
    port: u16,
    name: Option<String>,
    identity: Option<&str>,
    secret: Option<&str>,
    e: Vec<OptionEntry>,
) -> ProxyNode {
    ProxyNode::new(
        p,
        server,
        port,
        name,
        identity.map(SecretString::new),
        secret.map(SecretString::new),
        map(&e),
        SecretString::new("[structured profile]"),
    )
    .with_option_entries(e)
}
fn parse_singbox_tls(value: Option<&Value>) -> Option<Vec<OptionEntry>> {
    let Some(tls) = value else {
        return Some(Vec::new());
    };
    let object = tls.as_object()?;
    if !has_only_keys(
        tls,
        &[
            "enabled",
            "server_name",
            "insecure",
            "disable_sni",
            "alpn",
            "utls",
            "reality",
        ],
    ) {
        return None;
    }
    if object.get("enabled").and_then(Value::as_bool) == Some(false) {
        return Some(Vec::new());
    }
    let mut entries = vec![OptionEntry {
        key: "security".into(),
        value: Value::String("tls".into()),
    }];
    push_string_option(&mut entries, "sni", object.get("server_name"));
    push_string_option(&mut entries, "alpn", object.get("alpn"));
    push_string_option(&mut entries, "insecure", object.get("insecure"));
    if let Some(value) = object.get("disable_sni").and_then(Value::as_bool) {
        entries.push(OptionEntry {
            key: "disable_sni".into(),
            value: Value::String(value.to_string()),
        });
    }
    push_string_option(
        &mut entries,
        "congestion_control",
        object.get("congestion_control"),
    );
    push_string_option(&mut entries, "udp_relay_mode", object.get("udp_relay_mode"));
    push_string_option(&mut entries, "heartbeat", object.get("heartbeat"));
    if let Some(utls) = object.get("utls") {
        let utls = utls.as_object()?;
        if !utls
            .keys()
            .all(|key| ["enabled", "fingerprint"].contains(&key.as_str()))
        {
            return None;
        }
        if utls.get("enabled").and_then(Value::as_bool) == Some(true) {
            push_string_option(&mut entries, "fp", utls.get("fingerprint"));
        }
    }
    if let Some(reality) = object.get("reality") {
        let reality = reality.as_object()?;
        if !reality
            .keys()
            .all(|key| ["enabled", "public_key", "short_id", "server_name"].contains(&key.as_str()))
        {
            return None;
        }
        if reality.get("enabled").and_then(Value::as_bool) == Some(true) {
            entries.retain(|entry| entry.key != "security");
            entries.push(OptionEntry {
                key: "security".into(),
                value: Value::String("reality".into()),
            });
            push_string_option(&mut entries, "pbk", reality.get("public_key"));
            push_string_option(&mut entries, "sid", reality.get("short_id"));
            push_string_option(&mut entries, "sni", reality.get("server_name"));
            push_string_option(
                &mut entries,
                "fp",
                object.get("utls").and_then(|v| v.get("fingerprint")),
            );
        }
    }
    Some(entries)
}

fn parse_singbox_transport(value: Option<&Value>, protocol: Protocol) -> Option<Vec<OptionEntry>> {
    let Some(transport) = value else {
        return Some(Vec::new());
    };
    let object = transport.as_object()?;
    let kind = object.get("type").and_then(Value::as_str)?;
    let allowed = match kind {
        "ws" => &[
            "type",
            "path",
            "headers",
            "max_early_data",
            "early_data_header_name",
        ][..],
        "grpc" => &["type", "service_name"][..],
        "http" | "h2" => &["type", "path", "host"][..],
        "httpupgrade" => &["type", "host", "path"][..],
        _ => return None,
    };
    if !has_only_keys(transport, allowed) {
        return None;
    }
    let key = if protocol == Protocol::Vmess {
        "net"
    } else {
        "type"
    };
    let mut entries = vec![OptionEntry {
        key: key.into(),
        value: Value::String(kind.into()),
    }];
    match kind {
        "ws" => {
            push_string_option(&mut entries, "path", object.get("path"));
            if let Some(headers) = object.get("headers") {
                let headers = headers.as_object()?;
                if headers.keys().any(|key| !key.eq_ignore_ascii_case("host")) {
                    return None;
                }
                if let Some(host) = headers.get("Host").or_else(|| headers.get("host")) {
                    push_string_option(&mut entries, "host", Some(host));
                }
                if headers.keys().any(|key| !key.eq_ignore_ascii_case("host")) {
                    return None;
                }
            }
            push_string_option(&mut entries, "ed", object.get("max_early_data"));
            push_string_option(&mut entries, "eh", object.get("early_data_header_name"));
        }
        "grpc" => {
            push_string_option(&mut entries, "serviceName", object.get("service_name"));
        }
        "http" | "h2" => {
            push_string_option(&mut entries, "path", object.get("path"));
            if let Some(host) = object.get("host") {
                let host = match host {
                    Value::Array(values) => values
                        .iter()
                        .map(Value::as_str)
                        .collect::<Option<Vec<_>>>()?
                        .join(","),
                    Value::String(value) => value.clone(),
                    _ => return None,
                };
                entries.push(OptionEntry {
                    key: "host".into(),
                    value: Value::String(host),
                });
            }
        }
        "httpupgrade" => {
            push_string_option(&mut entries, "host", object.get("host"));
            push_string_option(&mut entries, "path", object.get("path"));
        }
        _ => return None,
    }
    Some(entries)
}

fn parse_singbox(v: &Value) -> Option<ProxyNode> {
    let p = proto(v.get("type")?.as_str()?)?;
    let server = v.get("server")?.as_str()?.to_owned();
    let port: u16 = v.get("server_port")?.as_u64()?.try_into().ok()?;
    if server.trim().is_empty() || port == 0 {
        return None;
    }
    let name = v.get("tag").and_then(Value::as_str).map(str::to_owned);
    let identity = match p {
        Protocol::Vless | Protocol::Vmess | Protocol::Tuic | Protocol::Juicity => {
            v.get("uuid").and_then(Value::as_str)
        }
        Protocol::WireGuard => v.get("peer_public_key").and_then(Value::as_str),
        Protocol::Snell => v.get("userkey").and_then(Value::as_str),
        Protocol::Shadowsocks => v.get("method").and_then(Value::as_str),
        Protocol::Socks | Protocol::Http | Protocol::Naive => {
            v.get("username").and_then(Value::as_str)
        }
        _ => None,
    };
    let secret = match p {
        Protocol::Vless | Protocol::Vmess => None,
        Protocol::Hysteria => v
            .get("auth_str")
            .or_else(|| v.get("auth"))
            .and_then(Value::as_str),
        Protocol::WireGuard => v.get("private_key").and_then(Value::as_str),
        Protocol::Snell => v.get("psk").and_then(Value::as_str),
        Protocol::Ssh
        | Protocol::Mieru
        | Protocol::TrustTunnel
        | Protocol::Masque
        | Protocol::ShadowQuic
        | Protocol::Sudoku
        | Protocol::OpenVpn => None,
        Protocol::Socks | Protocol::Http | Protocol::Naive => {
            v.get("password").and_then(Value::as_str)
        }
        _ => v.get("password").and_then(Value::as_str),
    };
    let mut e = entries(
        v,
        &[
            "type",
            "tag",
            "server",
            "server_port",
            "uuid",
            "username",
            "password",
            "private_key",
            "peer_public_key",
            "psk",
            "userkey",
            "method",
            "tls",
            "transport",
            "obfs",
            "plugin",
            "plugin_opts",
            "alter_id",
        ],
    );
    if p == Protocol::Snell {
        e.retain(|entry| entry.key != "mode" && entry.key != "version");
        if let Some(value) = v.get("version") {
            e.push(OptionEntry {
                key: "version".into(),
                value: Value::String(value.as_u64()?.to_string()),
            });
        }
    }
    if p == Protocol::Snell
        && let Some(value) = v.get("mode")
    {
        e.push(OptionEntry {
            key: "snell_mode".into(),
            value: value.clone(),
        });
    }
    if p == Protocol::WireGuard {
        for key in ["local_address", "reserved"] {
            if let Some(value) = v.get(key) {
                let joined = value
                    .as_array()
                    .map(|values| {
                        values
                            .iter()
                            .map(|value| {
                                value
                                    .as_str()
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| value.to_string())
                            })
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .or_else(|| value.as_str().map(str::to_owned));
                if let Some(joined) = joined {
                    e.retain(|entry| entry.key != key);
                    e.push(OptionEntry {
                        key: key.into(),
                        value: Value::String(joined),
                    });
                }
            }
        }
        for key in ["mtu", "persistent_keepalive_interval", "workers"] {
            if let Some(value) = v.get(key).and_then(Value::as_u64) {
                e.retain(|entry| entry.key != key);
                e.push(OptionEntry {
                    key: key.into(),
                    value: Value::String(value.to_string()),
                });
            }
        }
        if let Some(value) = v.get("udp").and_then(Value::as_bool) {
            e.retain(|entry| entry.key != "udp");
            e.push(OptionEntry {
                key: "udp".into(),
                value: Value::String(value.to_string()),
            });
        }
    }
    if p == Protocol::Hysteria {
        for key in ["up_mbps", "down_mbps", "recv_window_conn", "recv_window"] {
            if let Some(value) = v.get(key).and_then(Value::as_u64) {
                e.retain(|entry| entry.key != key);
                e.push(OptionEntry {
                    key: key.into(),
                    value: Value::String(value.to_string()),
                });
            }
        }
        if let Some(value) = v.get("disable_mtu_discovery").and_then(Value::as_bool) {
            e.retain(|entry| entry.key != "disable_mtu_discovery");
            e.push(OptionEntry {
                key: "disable_mtu_discovery".into(),
                value: Value::String(value.to_string()),
            });
        }
    }
    if p == Protocol::AnyTls {
        let key = "min_idle_session";
        if let Some(value) = v.get(key).and_then(Value::as_u64) {
            e.retain(|entry| entry.key != key);
            e.push(OptionEntry {
                key: key.into(),
                value: Value::String(value.to_string()),
            });
        }
    }
    if p == Protocol::Tuic
        && let Some(value) = v.get("zero_rtt_handshake").and_then(Value::as_bool)
    {
        e.retain(|entry| entry.key != "zero_rtt_handshake");
        e.push(OptionEntry {
            key: "zero_rtt_handshake".into(),
            value: Value::String(value.to_string()),
        });
    }
    e.extend(parse_singbox_tls(v.get("tls"))?);
    e.extend(parse_singbox_transport(v.get("transport"), p)?);
    if p == Protocol::Vmess {
        push_string_option(&mut e, "aid", v.get("alter_id"));
    }
    if let Some(plugin) = v.get("plugin") {
        if p != Protocol::Shadowsocks {
            return None;
        }
        let plugin = plugin.as_str()?;
        let plugin_options = match v.get("plugin_opts") {
            Some(value) => value.as_str()?,
            None => "",
        };
        let value = if plugin_options.is_empty() {
            plugin.to_owned()
        } else {
            format!("{plugin};{plugin_options}")
        };
        e.push(OptionEntry {
            key: "plugin".into(),
            value: Value::String(value),
        });
    } else if v.get("plugin_opts").is_some() {
        return None;
    }
    if let Some(obfs) = v.get("obfs") {
        if p == Protocol::Hysteria2 {
            let obfs = obfs.as_object()?;
            if !obfs
                .keys()
                .all(|key| ["type", "password"].contains(&key.as_str()))
            {
                return None;
            }
            push_string_option(&mut e, "obfs", obfs.get("type"));
            push_string_option(&mut e, "obfs-password", obfs.get("password"));
        } else if p != Protocol::Hysteria || !obfs.is_string() {
            return None;
        }
    }
    if !credentials_valid(p, identity, secret) {
        return None;
    }
    Some(node(p, server, port, name, identity, secret, e))
}
fn has_only_keys(value: &Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|object| object.keys().all(|key| allowed.contains(&key.as_str())))
}

fn push_option(entries: &mut Vec<OptionEntry>, key: &str, value: &Value) {
    entries.push(OptionEntry {
        key: key.into(),
        value: value.clone(),
    });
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

/// Convert the Xray streamSettings subset understood by the shared adapters into
/// the core-independent option vocabulary. Native container objects are not stored
/// as opaque options because doing so makes otherwise valid nodes fail every adapter.
fn parse_xray_stream_settings(
    value: Option<&Value>,
    protocol: Protocol,
) -> Option<Vec<OptionEntry>> {
    let Some(stream) = value else {
        return Some(Vec::new());
    };
    let object = stream.as_object()?;
    if !has_only_keys(
        stream,
        &[
            "network",
            "security",
            "tlsSettings",
            "realitySettings",
            "wsSettings",
            "grpcSettings",
            "httpSettings",
            "httpupgradeSettings",
            "xhttpSettings",
        ],
    ) {
        return None;
    }
    let mut entries = Vec::new();
    let network = object
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp");
    push_string_option(
        &mut entries,
        if protocol == Protocol::Vmess {
            "net"
        } else {
            "type"
        },
        Some(&Value::String(network.to_owned())),
    );
    match network {
        "tcp" | "raw" => {
            if [
                "wsSettings",
                "grpcSettings",
                "httpSettings",
                "httpupgradeSettings",
                "xhttpSettings",
            ]
            .iter()
            .any(|key| object.contains_key(*key))
            {
                return None;
            }
        }
        "ws" => {
            if [
                "grpcSettings",
                "httpSettings",
                "httpupgradeSettings",
                "xhttpSettings",
            ]
            .iter()
            .any(|key| object.contains_key(*key))
            {
                return None;
            }
            let settings = object.get("wsSettings")?;
            if !has_only_keys(
                settings,
                &["path", "headers", "maxEarlyData", "earlyDataHeaderName"],
            ) {
                return None;
            }
            if settings
                .get("headers")
                .is_some_and(|headers| !has_only_keys(headers, &["Host", "host"]))
            {
                return None;
            }
            push_string_option(&mut entries, "path", settings.get("path"));
            push_string_option(&mut entries, "ed", settings.get("maxEarlyData"));
            push_string_option(&mut entries, "eh", settings.get("earlyDataHeaderName"));
            let headers = settings.get("headers");
            if let Some(host) = headers
                .and_then(|value| value.get("Host"))
                .or_else(|| headers.and_then(|value| value.get("host")))
            {
                push_string_option(&mut entries, "host", Some(host));
            }
        }
        "grpc" => {
            if [
                "wsSettings",
                "httpSettings",
                "httpupgradeSettings",
                "xhttpSettings",
            ]
            .iter()
            .any(|key| object.contains_key(*key))
            {
                return None;
            }
            let settings = object.get("grpcSettings")?;
            if !has_only_keys(settings, &["serviceName", "authority", "multiMode"]) {
                return None;
            }
            push_string_option(&mut entries, "serviceName", settings.get("serviceName"));
            push_string_option(&mut entries, "authority", settings.get("authority"));
            if settings.get("multiMode").and_then(Value::as_bool) == Some(true) {
                entries.push(OptionEntry {
                    key: "mode".into(),
                    value: Value::String("multi".into()),
                });
            }
        }
        "h2" | "http" => {
            if [
                "wsSettings",
                "grpcSettings",
                "httpupgradeSettings",
                "xhttpSettings",
            ]
            .iter()
            .any(|key| object.contains_key(*key))
            {
                return None;
            }
            let settings = object.get("httpSettings")?;
            if !has_only_keys(settings, &["path", "host"]) {
                return None;
            }
            push_string_option(&mut entries, "path", settings.get("path"));
            if let Some(hosts) = settings.get("host") {
                let host = match hosts {
                    Value::Array(values) => values
                        .iter()
                        .map(Value::as_str)
                        .collect::<Option<Vec<_>>>()?
                        .join(","),
                    Value::String(value) => value.clone(),
                    _ => return None,
                };
                entries.push(OptionEntry {
                    key: "host".into(),
                    value: Value::String(host),
                });
            }
        }
        "httpupgrade" => {
            if [
                "wsSettings",
                "grpcSettings",
                "httpSettings",
                "xhttpSettings",
            ]
            .iter()
            .any(|key| object.contains_key(*key))
            {
                return None;
            }
            let settings = object.get("httpupgradeSettings")?;
            if !has_only_keys(settings, &["host", "path"]) {
                return None;
            }
            push_string_option(&mut entries, "host", settings.get("host"));
            push_string_option(&mut entries, "path", settings.get("path"));
        }
        "xhttp" => {
            if [
                "wsSettings",
                "grpcSettings",
                "httpSettings",
                "httpupgradeSettings",
            ]
            .iter()
            .any(|key| object.contains_key(*key))
            {
                return None;
            }
            let settings = object.get("xhttpSettings")?;
            if !has_only_keys(settings, &["host", "path", "mode", "extra"]) {
                return None;
            }
            push_string_option(&mut entries, "host", settings.get("host"));
            push_string_option(&mut entries, "path", settings.get("path"));
            push_string_option(&mut entries, "mode", settings.get("mode"));
            if let Some(extra) = settings.get("extra") {
                push_option(&mut entries, "extra", extra);
            }
        }
        _ => return None,
    }

    match object
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("none")
    {
        "none" => {
            if object.contains_key("tlsSettings") || object.contains_key("realitySettings") {
                return None;
            }
        }
        "tls" => {
            if object.contains_key("realitySettings") {
                return None;
            }
            entries.push(OptionEntry {
                key: "security".into(),
                value: Value::String("tls".into()),
            });
            if let Some(settings) = object.get("tlsSettings") {
                if !has_only_keys(
                    settings,
                    &[
                        "serverName",
                        "alpn",
                        "fingerprint",
                        "allowInsecure",
                        "pinnedPeerCertSha256",
                        "verifyPeerCertByName",
                    ],
                ) {
                    return None;
                }
                push_string_option(&mut entries, "sni", settings.get("serverName"));
                push_string_option(&mut entries, "alpn", settings.get("alpn"));
                push_string_option(&mut entries, "fp", settings.get("fingerprint"));
                push_string_option(&mut entries, "insecure", settings.get("allowInsecure"));
                push_string_option(&mut entries, "pcs", settings.get("pinnedPeerCertSha256"));
                push_string_option(&mut entries, "vcn", settings.get("verifyPeerCertByName"));
            }
        }
        "reality" => {
            if object.contains_key("tlsSettings") {
                return None;
            }
            entries.push(OptionEntry {
                key: "security".into(),
                value: Value::String("reality".into()),
            });
            let settings = object.get("realitySettings")?;
            if !has_only_keys(
                settings,
                &[
                    "publicKey",
                    "password",
                    "shortId",
                    "serverName",
                    "fingerprint",
                    "spiderX",
                    "mldsa65Verify",
                ],
            ) {
                return None;
            }
            push_string_option(
                &mut entries,
                "pbk",
                settings
                    .get("publicKey")
                    .or_else(|| settings.get("password")),
            );
            push_string_option(&mut entries, "sid", settings.get("shortId"));
            push_string_option(&mut entries, "sni", settings.get("serverName"));
            push_string_option(&mut entries, "fp", settings.get("fingerprint"));
            push_string_option(&mut entries, "spx", settings.get("spiderX"));
            push_string_option(&mut entries, "mldsa65Verify", settings.get("mldsa65Verify"));
        }
        _ => return None,
    }
    Some(entries)
}

fn parse_xray(v: &Value) -> Option<ProxyNode> {
    if !has_only_keys(v, &["protocol", "tag", "settings", "streamSettings"]) {
        return None;
    }
    let p = proto(v.get("protocol")?.as_str()?)?;
    if matches!(
        p,
        Protocol::Tuic
            | Protocol::AnyTls
            | Protocol::Hysteria
            | Protocol::Naive
            | Protocol::WireGuard
            | Protocol::Juicity
    ) {
        return None;
    }
    let settings = v.get("settings")?;
    if !has_only_keys(settings, &["vnext", "servers"]) {
        return None;
    }
    let vnext = settings.get("vnext").and_then(Value::as_array);
    let servers = settings.get("servers").and_then(Value::as_array);
    if vnext.is_some() && servers.is_some()
        || vnext.is_some_and(|items| items.len() != 1)
        || servers.is_some_and(|items| items.len() != 1)
    {
        return None;
    }
    let s = settings
        .get("vnext")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .or_else(|| {
            settings
                .get("servers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
        })
        .unwrap_or(settings);
    if !has_only_keys(
        s,
        &[
            "address", "port", "users", "method", "password", "level", "email",
        ],
    ) {
        return None;
    }
    let server = s.get("address")?.as_str()?.to_owned();
    let port: u16 = s.get("port")?.as_u64()?.try_into().ok()?;
    if server.trim().is_empty() || port == 0 {
        return None;
    }
    let users = s.get("users").and_then(Value::as_array);
    if users.is_some_and(|users| users.len() != 1) {
        return None;
    }
    let user = users.and_then(|users| users.first());
    if user.is_some_and(|user| {
        !has_only_keys(
            user,
            &[
                "id",
                "flow",
                "encryption",
                "alterId",
                "security",
                "level",
                "email",
                "user",
                "pass",
            ],
        )
    }) {
        return None;
    }
    let identity = match p {
        Protocol::Vless | Protocol::Vmess => user.and_then(|u| u.get("id")).and_then(Value::as_str),
        Protocol::Shadowsocks => s.get("method").and_then(Value::as_str),
        Protocol::Socks | Protocol::Http => {
            user.and_then(|u| u.get("user")).and_then(Value::as_str)
        }
        _ => None,
    };
    let secret = match p {
        Protocol::Vless | Protocol::Vmess => None,
        Protocol::Hysteria => s
            .get("auth_str")
            .or_else(|| s.get("auth"))
            .and_then(Value::as_str),
        Protocol::Shadowsocks
        | Protocol::ShadowsocksR
        | Protocol::Trojan
        | Protocol::Hysteria2
        | Protocol::Tuic
        | Protocol::AnyTls
        | Protocol::Juicity => s.get("password").and_then(Value::as_str),
        Protocol::Socks | Protocol::Http | Protocol::Naive => {
            user.and_then(|u| u.get("pass")).and_then(Value::as_str)
        }
        Protocol::WireGuard => None,
        Protocol::Snell => v.get("psk").and_then(Value::as_str),
        Protocol::Ssh
        | Protocol::Mieru
        | Protocol::TrustTunnel
        | Protocol::Masque
        | Protocol::ShadowQuic
        | Protocol::Sudoku
        | Protocol::OpenVpn => None,
    };
    let name = v.get("tag").and_then(Value::as_str).map(str::to_owned);
    let mut e = parse_xray_stream_settings(v.get("streamSettings"), p)?;
    if let Some(x) = user.and_then(|u| u.get("flow")) {
        e.push(OptionEntry {
            key: "flow".into(),
            value: x.clone(),
        });
    }
    if p == Protocol::Vmess {
        if let Some(x) = user.and_then(|u| u.get("alterId")) {
            e.push(OptionEntry {
                key: "aid".into(),
                value: x.clone(),
            });
        }
        if let Some(x) = user.and_then(|u| u.get("security")) {
            e.push(OptionEntry {
                key: "scy".into(),
                value: x.clone(),
            });
        }
    }
    if p == Protocol::Vless
        && let Some(x) = user.and_then(|u| u.get("encryption"))
    {
        e.push(OptionEntry {
            key: "encryption".into(),
            value: x.clone(),
        });
    }
    if !credentials_valid(p, identity, secret) {
        return None;
    }
    Some(node(p, server, port, name, identity, secret, e))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn singbox_fixture() {
        let n=parse_profile(r#"{"outbounds":[{"type":"vless","server":"edge.invalid","server_port":443,"uuid":"fixture","tls":{"enabled":true,"server_name":"tls.invalid"}}]}"#).unwrap();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].option("security").unwrap(), "tls");
        assert_eq!(n[0].option("sni").unwrap(), "tls.invalid");
        assert_eq!(n[0].identity.as_ref().unwrap().expose(), "fixture");
        assert!(n[0].secret.is_none());
    }
    #[test]
    fn xray_vnext_fixture() {
        let n=parse_profile(r#"{"outbounds":[{"protocol":"vless","tag":"fixture","settings":{"vnext":[{"address":"vnext.invalid","port":443,"users":[{"id":"synthetic","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"reality.invalid"}}}]}"#).unwrap();
        assert_eq!(n[0].server, "vnext.invalid");
        assert_eq!(n[0].option("flow").unwrap(), "xtls-rprx-vision");
        assert_eq!(n[0].option("security").unwrap(), "reality");
        assert_eq!(n[0].option("type").unwrap(), "tcp");
        assert_eq!(n[0].option("sni").unwrap(), "reality.invalid");
    }
    #[test]
    fn singbox_shadowsocks_keeps_method_and_password_separate() {
        let n=parse_profile(r#"{"outbounds":[{"type":"shadowsocks","server":"ss.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-secret"}]}"#).unwrap();
        assert_eq!(
            n[0].identity.as_ref().unwrap().expose(),
            "chacha20-ietf-poly1305"
        );
        assert_eq!(n[0].secret.as_ref().unwrap().expose(), "synthetic-secret");
    }
    #[test]
    fn xray_shadowsocks_servers_fixture() {
        let n=parse_profile(r#"{"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[{"address":"ss.invalid","port":8388,"method":"aes-128-gcm","password":"synthetic-secret"}]}}]}"#).unwrap();
        assert_eq!(n[0].server, "ss.invalid");
        assert_eq!(n[0].identity.as_ref().unwrap().expose(), "aes-128-gcm");
        assert_eq!(n[0].secret.as_ref().unwrap().expose(), "synthetic-secret");
    }
    #[test]
    fn skips_direct() {
        assert_eq!(parse_profile(r#"{"outbounds":[{"type":"direct"},{"type":"vless","server":"x.invalid","server_port":1,"uuid":"x"}]}"#).unwrap().len(),1);
    }
    #[test]
    fn reports_unsupported_and_malformed_outbounds_without_source_values() {
        let profile = parse_profile_detailed(
            r#"{"outbounds":[{"type":"direct","password":"must-not-appear"},{"type":"vless","server":"edge.invalid","server_port":70000,"uuid":"private-value"},{"protocol":"trojan","settings":{}}]}"#,
        )
        .unwrap();
        assert!(profile.nodes.is_empty());
        assert_eq!(profile.skipped.len(), 3);
        assert_eq!(profile.skipped[0].index, 1);
        assert_eq!(
            profile.skipped[0].reason,
            "outbound protocol is not supported"
        );
        assert_eq!(profile.skipped[1].index, 2);
        assert_eq!(profile.skipped[2].index, 3);
        let diagnostics = format!("{:?}", profile.skipped);
        assert!(!diagnostics.contains("must-not-appear"));
        assert!(!diagnostics.contains("private-value"));
    }

    #[test]
    fn structured_profiles_reject_empty_server_and_zero_port() {
        let input = r#"{"outbounds":[{"type":"vless","server":"","server_port":443,"uuid":"synthetic"},{"type":"vless","server":"edge.invalid","server_port":0,"uuid":"synthetic"},{"protocol":"vless","settings":{"vnext":[{"address":"","port":443,"users":[{"id":"synthetic"}]}]}}]}"#;
        let profile = parse_profile_detailed(input).unwrap();
        assert!(profile.nodes.is_empty());
        assert_eq!(profile.skipped.len(), 3);
        assert!(
            profile
                .skipped
                .iter()
                .all(|item| item.reason.contains("missing valid"))
        );
    }

    #[test]
    fn imports_sip008_shadowsocks_json_profiles() {
        let object = r#"{"version":1,"servers":[{"server":"sip008.fixture.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-password","remarks":"SIP008 fixture"}]}"#;
        let array = r#"[{"server":"sip008-array.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"synthetic-password","remarks":"array fixture"}]"#;
        let parsed = parse_profile(object).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, Protocol::Shadowsocks);
        assert_eq!(parsed[0].server, "sip008.fixture.invalid");
        assert_eq!(parsed[0].name.as_deref(), Some("SIP008 fixture"));
        assert_eq!(
            parsed[0].identity.as_ref().unwrap().expose(),
            "chacha20-ietf-poly1305"
        );
        assert_eq!(
            parse_profile(array).unwrap()[0].server,
            "sip008-array.fixture.invalid"
        );
    }

    #[test]
    fn sip008_plugin_is_preserved_for_core_specific_validation() {
        let input = r#"{"servers":[{"server":"plugin.fixture.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-password","plugin":"obfs-local;obfs=http;obfs-host=cdn.fixture.invalid"}]}"#;
        let profile = parse_profile_detailed(input).unwrap();
        assert_eq!(profile.nodes.len(), 1);
        assert_eq!(
            profile.nodes[0].option("plugin").and_then(Value::as_str),
            Some("obfs-local;obfs=http;obfs-host=cdn.fixture.invalid")
        );
        let invalid = r#"{"servers":[{"server":"plugin.fixture.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-password","plugin":42}]}"#;
        let profile = parse_profile_detailed(invalid).unwrap();
        assert!(profile.nodes.is_empty());
        assert_eq!(profile.skipped.len(), 1);
        assert!(
            profile.skipped[0]
                .reason
                .contains("plugin field is malformed")
        );
    }

    #[test]
    fn rejects_json_documents_over_input_limit() {
        let input = " ".repeat(MAX_JSON_INPUT_BYTES + 1);
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[test]
    fn rejects_json_profiles_with_too_many_outbound_entries() {
        let input = format!(
            "{{\"outbounds\":[{}]}}",
            vec!["{}"; MAX_OUTBOUND_ENTRIES + 1].join(",")
        );
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[test]
    fn accepts_single_outbound_and_outbound_arrays() {
        let single =
            r#"{"type":"vless","server":"single.invalid","server_port":443,"uuid":"synthetic"}"#;
        let array = r#"[{"type":"vless","server":"array.invalid","server_port":443,"uuid":"synthetic"},{"type":"trojan","server":"trojan.invalid","server_port":443,"password":"synthetic"}]"#;
        let xray_config_array = r#"[{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"xray.invalid","port":443,"users":[{"id":"synthetic"}]}]}}]}]"#;

        assert_eq!(parse_profile(single).unwrap()[0].server, "single.invalid");
        assert_eq!(parse_profile(array).unwrap().len(), 2);
        assert_eq!(
            parse_profile(xray_config_array).unwrap()[0].server,
            "xray.invalid"
        );
    }

    #[test]
    fn invalid() {
        assert_eq!(parse_profile("no"), Err(ProfileError::InvalidJson));
        assert_eq!(parse_profile("{}"), Err(ProfileError::MissingOutbounds));
    }
}
