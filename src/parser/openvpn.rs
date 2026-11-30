//! Bounded importer for certificate-based OpenVPN client profiles (`.ovpn`).
use crate::domain::{OptionEntry, Protocol, ProxyNode, SecretString};
use serde_json::Value;

const MAX_PROFILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_REMOTES: usize = 128;

/// Parse an OpenVPN client profile into one node per remote endpoint.
/// Inline CA/certificate/key and inline username/password blocks are supported. External
/// credential/certificate files and unsupported directives are rejected rather than guessed.
pub fn parse_profile(input: &str) -> Result<Vec<ProxyNode>, &'static str> {
    if input.len() > MAX_PROFILE_BYTES {
        return Err("OpenVPN profile exceeds the 2 MiB limit");
    }
    let mut directives = std::collections::BTreeMap::<String, String>::new();
    let mut remotes = Vec::<(String, Option<u16>, Option<String>)>::new();
    let mut blocks = std::collections::BTreeMap::<String, String>::new();
    let mut active_block: Option<String> = None;
    let mut block_content = String::new();
    let mut is_client = false;

    for line in input.lines() {
        let trimmed = line.trim();
        if let Some(block) = active_block.as_ref() {
            let closing = format!("</{block}>");
            if trimmed.eq_ignore_ascii_case(&closing) {
                blocks.insert(block.clone(), std::mem::take(&mut block_content));
                active_block = None;
            } else {
                block_content.push_str(line);
                block_content.push('\n');
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('<') && trimmed.ends_with('>') && !trimmed.starts_with("</") {
            let block = trimmed[1..trimmed.len() - 1].to_ascii_lowercase();
            if !matches!(
                block.as_str(),
                "ca" | "cert"
                    | "key"
                    | "tls-auth"
                    | "tls-crypt"
                    | "tls-crypt-v2"
                    | "auth-user-pass"
            ) {
                return Err("OpenVPN profile contains an unsupported inline block");
            }
            if active_block.is_some() || blocks.contains_key(&block) {
                return Err("OpenVPN profile contains a repeated or nested inline block");
            }
            active_block = Some(block);
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let key = key.to_ascii_lowercase();
        let rest = parts.collect::<Vec<_>>();
        match key.as_str() {
            "client" => is_client = true,
            "remote" => {
                if remotes.len() >= MAX_REMOTES {
                    return Err("OpenVPN profile contains too many remote endpoints");
                }
                let Some(host) = rest.first() else {
                    return Err("OpenVPN remote directive is missing a host");
                };
                let port = rest.get(1).and_then(|value| value.parse::<u16>().ok());
                if rest.get(1).is_some() && port.is_none_or(|value| value == 0) {
                    return Err("OpenVPN remote port is invalid");
                }
                remotes.push((
                    (*host).to_owned(),
                    port,
                    rest.get(2).map(|value| (*value).to_owned()),
                ));
            }
            "proto"
            | "cipher"
            | "data-ciphers"
            | "data-ciphers-fallback"
            | "auth"
            | "comp-lzo"
            | "key-direction"
            | "ping"
            | "ping-restart"
            | "tran-window"
            | "connect-timeout"
            | "dev"
            | "tun-mtu"
            | "mtu" => {
                if let Some(value) = rest.first() {
                    directives.insert(key, (*value).trim_matches('"').to_owned());
                }
            }
            "auth-user-pass" => {
                return Err(
                    "OpenVPN external auth-user-pass files are not imported; use an inline <auth-user-pass> block or Mihomo YAML with explicit credentials",
                );
            }
            // Common operational directives that do not alter the imported proxy endpoint.
            "resolv-retry"
            | "nobind"
            | "persist-key"
            | "persist-tun"
            | "remote-cert-tls"
            | "verb"
            | "mute"
            | "explicit-exit-notify"
            | "auth-nocache"
            | "reneg-sec"
            | "remote-random"
            | "persist-remote-ip"
            | "allow-pull-fqdn"
            | "pull"
            | "client-to-client" => {}
            _ => return Err("OpenVPN profile contains an unsupported directive"),
        }
    }
    if active_block.is_some() {
        return Err("OpenVPN profile has an unterminated inline block");
    }
    if !is_client || remotes.is_empty() {
        return Err("OpenVPN profile must contain client and remote directives");
    }
    let ca = blocks
        .get("ca")
        .filter(|value| !value.trim().is_empty())
        .ok_or("OpenVPN profile requires an inline CA certificate")?;
    let cert = blocks.get("cert").filter(|value| !value.trim().is_empty());
    let key = blocks.get("key").filter(|value| !value.trim().is_empty());
    if cert.is_some() != key.is_some() {
        return Err("OpenVPN profile requires both inline client certificate and private key");
    }
    let auth_user_pass = blocks.get("auth-user-pass").and_then(|value| {
        let mut lines = value.lines().map(str::trim).filter(|line| !line.is_empty());
        let username = lines.next().unwrap_or_default();
        let password = lines.next().unwrap_or_default();
        if username.is_empty() || password.is_empty() || lines.next().is_some() {
            None
        } else {
            Some((username.to_owned(), password.to_owned()))
        }
    });
    if cert.is_none() && auth_user_pass.is_none() {
        return Err(
            "OpenVPN profile requires inline client certificate/key or a two-line inline auth-user-pass block",
        );
    }
    if cert.is_some() && auth_user_pass.is_some() {
        return Err(
            "OpenVPN profile must choose certificate authentication or auth-user-pass credentials",
        );
    }
    let proto = directives.get("proto").map(String::as_str).unwrap_or("udp");
    let proto = match proto.to_ascii_lowercase().as_str() {
        "udp" | "udp4" | "udp6" => "udp",
        "tcp" | "tcp-client" | "tcp4-client" | "tcp6-client" => "tcp",
        _ => return Err("OpenVPN proto must select TCP or UDP"),
    };
    if let Some(tls_auth) = blocks.get("tls-auth") {
        if blocks.contains_key("tls-crypt") || blocks.contains_key("tls-crypt-v2") {
            return Err("OpenVPN tls-auth conflicts with tls-crypt modes");
        }
        if !tls_auth.trim().is_empty() && !directives.contains_key("key-direction") {
            // Mihomo supports bidirectional mode without a direction; preserve absence.
        }
    }
    if blocks.contains_key("tls-crypt") && blocks.contains_key("tls-crypt-v2") {
        return Err("OpenVPN tls-crypt and tls-crypt-v2 are mutually exclusive");
    }

    let mut entries = vec![OptionEntry {
        key: "proto".into(),
        value: Value::String(proto.into()),
    }];
    for (source, target) in [
        ("cipher", "cipher"),
        ("data-ciphers", "data-ciphers"),
        ("data-ciphers-fallback", "data-ciphers-fallback"),
        ("auth", "auth"),
        ("comp-lzo", "comp-lzo"),
        ("key-direction", "key-direction"),
        ("ping", "ping"),
        ("ping-restart", "ping-restart"),
        ("tran-window", "tran-window"),
        ("connect-timeout", "handshake-timeout"),
        ("dev", "dev"),
        ("tun-mtu", "mtu"),
        ("mtu", "mtu"),
    ] {
        if let Some(value) = directives.get(source) {
            entries.retain(|entry| entry.key != target);
            entries.push(OptionEntry {
                key: target.into(),
                value: Value::String(value.clone()),
            });
        }
    }
    entries.push(OptionEntry {
        key: "ca".into(),
        value: Value::String(ca.clone()),
    });
    for block in ["cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"] {
        if let Some(value) = blocks.get(block) {
            entries.push(OptionEntry {
                key: block.into(),
                value: Value::String(value.clone()),
            });
        }
    }
    entries.push(OptionEntry {
        key: "udp".into(),
        value: Value::Bool(proto == "udp"),
    });

    let mut nodes = Vec::with_capacity(remotes.len());
    for (host, remote_port, remote_proto) in remotes {
        let mut node_entries = entries.clone();
        if let Some(remote_proto) = remote_proto {
            let remote_proto = match remote_proto.to_ascii_lowercase().as_str() {
                "udp" | "udp4" | "udp6" => "udp",
                "tcp" | "tcp-client" | "tcp4-client" | "tcp6-client" => "tcp",
                _ => return Err("OpenVPN remote protocol must select TCP or UDP"),
            };
            node_entries.retain(|entry| entry.key != "proto" && entry.key != "udp");
            node_entries.push(OptionEntry {
                key: "proto".into(),
                value: Value::String(remote_proto.into()),
            });
            node_entries.push(OptionEntry {
                key: "udp".into(),
                value: Value::Bool(remote_proto == "udp"),
            });
        }
        let name = Some(format!("OpenVPN {host}"));
        let (identity, secret) = auth_user_pass.as_ref().map_or(
            (None, SecretString::new("")),
            |(username, password)| {
                (
                    Some(SecretString::new(username)),
                    SecretString::new(password),
                )
            },
        );
        nodes.push(
            ProxyNode::new(
                Protocol::OpenVpn,
                host,
                remote_port.unwrap_or(1194),
                name,
                identity,
                Some(secret),
                Default::default(),
                SecretString::new(""),
            )
            .with_option_entries(node_entries),
        );
    }
    Ok(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_multiple_remotes_and_preserves_inline_credentials() {
        let input = r#"client
proto udp
remote vpn-a.example 1194 udp
remote vpn-b.example 443 tcp-client
<ca>
-----BEGIN CERTIFICATE-----
synthetic-ca
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
synthetic-cert
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
synthetic-key
-----END PRIVATE KEY-----
</key>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
synthetic-tls-auth
-----END OpenVPN Static key V1-----
</tls-auth>
key-direction 1
cipher AES-256-GCM
"#;
        let nodes = parse_profile(input).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].server, "vpn-a.example");
        assert_eq!(nodes[0].port, 1194);
        assert_eq!(
            nodes[0].option("proto").and_then(Value::as_str),
            Some("udp")
        );
        assert_eq!(nodes[1].server, "vpn-b.example");
        assert_eq!(nodes[1].port, 443);
        assert_eq!(
            nodes[1].option("proto").and_then(Value::as_str),
            Some("tcp")
        );
        assert!(
            nodes[0]
                .option("ca")
                .and_then(Value::as_str)
                .unwrap()
                .contains("synthetic-ca")
        );
        assert!(
            nodes[0]
                .option("key")
                .and_then(Value::as_str)
                .unwrap()
                .contains("synthetic-key")
        );
    }

    #[test]
    fn imports_inline_auth_user_pass_credentials_without_certificate_pair() {
        let input = r#"client
remote vpn-auth.example 443 tcp-client
<ca>
-----BEGIN CERTIFICATE-----
synthetic-ca
-----END CERTIFICATE-----
</ca>
<auth-user-pass>
fixture-user
fixture-password
</auth-user-pass>
"#;
        let nodes = parse_profile(input).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].identity.as_ref().unwrap().expose(), "fixture-user");
        assert_eq!(
            nodes[0].secret.as_ref().unwrap().expose(),
            "fixture-password"
        );
        assert!(nodes[0].option("cert").is_none());
        assert!(nodes[0].option("key").is_none());
    }

    #[test]
    fn rejects_external_auth_user_pass_and_missing_certificate_material() {
        let base = "client\\nremote vpn.example 1194\\n<ca>\\nca\\n</ca>\\n";
        assert!(parse_profile(&format!("{base}auth-user-pass credentials.txt\\n")).is_err());
        assert!(parse_profile(base).is_err());
    }
}
