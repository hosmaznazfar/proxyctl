//! Structured JSON profile traversal and safe skipped-entry reporting.
mod common;
mod sing_box;
mod xray;
use crate::domain::{OptionEntry, Protocol, ProxyNode};
use serde_json::Value;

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
        sing_box::parse_singbox(v)
    } else if v.get("protocol").and_then(Value::as_str).is_some() {
        xray::parse_xray(v)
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
    Some(common::node(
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
