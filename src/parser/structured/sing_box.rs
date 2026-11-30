//! sing-box outbound and nested TLS/transport conversion.
use crate::domain::{OptionEntry, Protocol, ProxyNode};
use serde_json::Value;

use super::common::{credentials_valid, entries, has_only_keys, node, proto, push_string_option};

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

pub(super) fn parse_singbox(v: &Value) -> Option<ProxyNode> {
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
