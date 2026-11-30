//! Human-readable import diagnostics, separate from parsing and core serialization.

use std::net::IpAddr;

use crate::{
    cores::{
        CoreId,
        adapters::{CompatibilityStatus, adapter},
    },
    domain::{Protocol, ProxyNode},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportWarning {
    pub message: String,
    /// Credential-free adapter diagnostic; displayed only with --developer-details.
    pub developer_detail: String,
}

/// Analyze security posture and per-core compatibility without exposing imported secrets.
pub fn analyze(node: &ProxyNode) -> Vec<ImportWarning> {
    let mut warnings = Vec::new();
    let mut option_keys = Vec::new();
    if node.option_entries.is_empty() {
        option_keys.extend(node.options.keys().map(String::as_str));
    } else {
        for entry in &node.option_entries {
            option_keys.push(entry.key.as_str());
            collect_nested_option_keys(&entry.value, &mut option_keys);
        }
    }
    option_keys.sort_unstable();
    option_keys.dedup();

    let identity_keys = matching_keys(&option_keys, is_identity_key);
    if !identity_keys.is_empty() {
        warnings.push(ImportWarning {
            message: "Imported settings contain account or device identifiers. Sharing this node or an exported profile may reveal who or what the configuration belongs to.".into(),
            developer_detail: format!(
                "Identity-bearing option names detected: {}. Values are intentionally omitted. Review these settings before sharing exports, logs, screenshots, or support bundles.",
                identity_keys.join(", ")
            ),
        });
    }

    let credential_keys = matching_keys(&option_keys, is_credential_key);
    if !credential_keys.is_empty() {
        warnings.push(ImportWarning {
            message: "Imported settings contain private credentials or key material. Anyone who obtains an exported copy may be able to authenticate as this client; keep the node and its exports private.".into(),
            developer_detail: format!(
                "Credential-bearing option names detected: {}. No values are displayed. Ensure exports, backups, logs, and support bundles are access-controlled.",
                credential_keys.join(", ")
            ),
        });
    }

    if is_private_endpoint(&node.server) {
        warnings.push(ImportWarning {
            message: "This node uses a private, loopback, or link-local IP address. Sharing the configuration may reveal internal network details, and the endpoint may only be reachable from its original network.".into(),
            developer_detail: "The imported server address belongs to a non-public IP range. The address itself is not repeated here.".into(),
        });
    }
    let tls_enabled = ["security", "tls"].iter().any(|key| {
        node.option(key).is_some_and(|value| match value {
            serde_json::Value::Bool(value) => *value,
            serde_json::Value::Number(value) => value.as_i64() == Some(1),
            serde_json::Value::String(value) => matches!(
                value.to_ascii_lowercase().as_str(),
                "tls" | "true" | "1" | "reality"
            ),
            serde_json::Value::Object(value) => value
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true),
            _ => false,
        })
    }) || node.option("reality-opts").is_some();
    let insecure = ["insecure", "allowInsecure", "skip-cert-verify"]
        .iter()
        .any(|key| {
            node.option(key).is_some_and(|value| match value {
                serde_json::Value::Bool(value) => *value,
                serde_json::Value::Number(value) => value.as_i64() == Some(1),
                serde_json::Value::String(value) => matches!(
                    value.to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                ),
                _ => false,
            })
        });

    if tls_enabled && insecure {
        warnings.push(ImportWarning {
            message: "TLS certificate verification is disabled. This makes interception by an untrusted network easier.".into(),
            developer_detail: "The imported insecure/allowInsecure option disables peer certificate verification.".into(),
        });
    } else if matches!(node.protocol, Protocol::Vless | Protocol::Vmess)
        && !tls_enabled
        && node.option("pbk").is_none()
        && node.option("publicKey").is_none()
    {
        warnings.push(ImportWarning {
            message: "This link does not enable TLS or REALITY. Traffic protection depends on the proxy protocol and server configuration.".into(),
            developer_detail: "No TLS or REALITY security mode was detected in the imported options.".into(),
        });
    }

    for core in CoreId::ALL {
        let compatibility = adapter(core).compatibility(node);
        let warning = match compatibility.status {
            CompatibilityStatus::Supported => None,
            CompatibilityStatus::Unsupported => Some(format!(
                "{} cannot apply every setting in this link. Choose another compatible core for this node.",
                core
            )),
            CompatibilityStatus::Invalid => Some(format!(
                "{} rejected this link's settings. Review the imported options before using this core.",
                core
            )),
        };
        if let Some(message) = warning {
            warnings.push(ImportWarning {
                message,
                developer_detail: compatibility.reason.unwrap_or_else(|| {
                    "The adapter could not validate this option combination.".into()
                }),
            });
        }
    }
    warnings
}

fn collect_nested_option_keys<'a>(value: &'a serde_json::Value, keys: &mut Vec<&'a str>) {
    match value {
        serde_json::Value::Object(object) => {
            for (key, value) in object {
                keys.push(key);
                collect_nested_option_keys(value, keys);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                collect_nested_option_keys(value, keys);
            }
        }
        _ => {}
    }
}

fn matching_keys(keys: &[&str], predicate: fn(&str) -> bool) -> Vec<String> {
    keys.iter()
        .filter(|key| predicate(key))
        .map(|key| key.to_string())
        .collect()
}

fn normalized_key(key: &str) -> String {
    let mut normalized = String::with_capacity(key.len());
    for (index, character) in key.trim().chars().enumerate() {
        if character.is_ascii_uppercase() && index > 0 {
            normalized.push('-');
        }
        normalized.push(character.to_ascii_lowercase());
    }
    normalized.replace(['_', ' '], "-")
}

fn is_identity_key(key: &str) -> bool {
    matches!(
        normalized_key(key).as_str(),
        "email"
            | "e-mail"
            | "username"
            | "user-name"
            | "user-id"
            | "userid"
            | "account"
            | "account-id"
            | "client-id"
            | "device-id"
            | "device-name"
            | "machine-id"
            | "peer-id"
            | "owner"
            | "phone"
            | "phone-number"
            | "mac-address"
            | "hardware-id"
            | "serial-number"
            | "subscriber-id"
    )
}

fn is_credential_key(key: &str) -> bool {
    matches!(
        normalized_key(key).as_str(),
        "password"
            | "passwd"
            | "passphrase"
            | "token"
            | "access-token"
            | "refresh-token"
            | "auth"
            | "authorization"
            | "private-key"
            | "privatekey"
            | "client-key"
            | "clientkey"
            | "client-cert"
            | "client-certificate"
            | "certificate"
            | "cert"
            | "psk"
            | "secret"
            | "api-key"
            | "apikey"
    )
}

fn is_private_endpoint(server: &str) -> bool {
    let Ok(address) = server.parse::<IpAddr>() else {
        return false;
    };
    match address {
        IpAddr::V4(address) => {
            address.is_private() || address.is_loopback() || address.is_link_local()
        }
        IpAddr::V6(address) => {
            address.is_loopback() || address.is_unique_local() || address.is_unicast_link_local()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_proxy_url;

    #[test]
    fn warns_about_disabled_certificate_verification_without_echoing_secrets() {
        let node = parse_proxy_url(
            "trojan://super-secret@example.test:443?security=tls&allowInsecure=true",
        )
        .unwrap();
        let warnings = analyze(&node);
        assert!(warnings.iter().any(|warning| {
            warning
                .message
                .contains("certificate verification is disabled")
        }));
        assert!(!format!("{warnings:?}").contains("super-secret"));
    }

    #[test]
    fn recognizes_mihomo_tls_object_and_skip_cert_verify_warning() {
        let node = crate::parser::mihomo::parse_profile(
            "proxies:
 - type: vless
   server: edge.invalid
   port: 443
   uuid: synthetic
   tls: {enabled: true}
   skip-cert-verify: true
",
        )
        .unwrap()
        .remove(0);
        let warnings = analyze(&node);
        assert!(warnings.iter().any(|warning| {
            warning
                .message
                .contains("certificate verification is disabled")
        }));
    }

    #[test]
    fn reports_core_specific_compatibility() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.test:443?type=xhttp&mode=auto",
        )
        .unwrap();
        let warnings = analyze(&node);
        assert!(
            warnings
                .iter()
                .any(|warning| warning.message.contains("sing-box cannot apply"))
        );
    }

    #[test]
    fn warns_about_identity_bearing_and_credential_settings_without_values() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=tls&client-id=private-account-123&email=person%40example.invalid&client-key=TOP-SECRET-KEY",
        )
        .unwrap();
        let warnings = analyze(&node);
        let rendered = format!("{warnings:?}");
        assert!(
            warnings
                .iter()
                .any(|warning| warning.message.contains("account or device identifiers"))
        );
        assert!(warnings.iter().any(|warning| {
            warning
                .message
                .contains("private credentials or key material")
        }));
        assert!(rendered.contains("client-id"));
        assert!(!rendered.contains("private-account-123"));
        assert!(!rendered.contains("person@example.invalid"));
        assert!(!rendered.contains("TOP-SECRET-KEY"));
    }

    #[test]
    fn detects_camel_case_identity_and_credential_option_names() {
        let keys = ["deviceId", "accountId", "privateKey", "accessToken"];
        assert!(keys.iter().any(|key| is_identity_key(key)));
        assert!(keys.iter().any(|key| is_credential_key(key)));
        assert_eq!(normalized_key("privateKey"), "private-key");
    }

    #[test]
    fn warns_when_imported_endpoint_exposes_private_network_address() {
        let node = parse_proxy_url("socks://user:password@192.168.10.4:1080").unwrap();
        let warnings = analyze(&node);
        assert!(warnings.iter().any(|warning| {
            warning
                .message
                .contains("private, loopback, or link-local IP address")
        }));
        assert!(!format!("{warnings:?}").contains("192.168.10.4"));
    }
}
