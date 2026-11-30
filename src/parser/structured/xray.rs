//! Xray outbound and streamSettings conversion.
use crate::domain::{OptionEntry, Protocol, ProxyNode};
use serde_json::Value;

use super::common::{
    credentials_valid, has_only_keys, node, proto, push_option, push_string_option,
};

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

pub(super) fn parse_xray(v: &Value) -> Option<ProxyNode> {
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
