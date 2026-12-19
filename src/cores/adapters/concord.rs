//! Conservative adapter for Concord's Clash-profile subset.
use std::{ffi::OsString, path::Path, process::Command};

use anyhow::ensure;
use serde_json::{Value, json};

use crate::{
    cores::CoreId,
    domain::{Protocol, ProxyNode},
};

use super::{
    BenchmarkTarget, CoreAdapter, TunAttachmentMode, json_config,
    shared::{Compatibility, CoreCapabilities, GeneratedConfig, tls_options, validate_for_core},
    summarize_validation_failure,
};

const CAPABILITIES: CoreCapabilities = CoreCapabilities {
    name: "Concord",
    shadowsocks_plugins: false,
    shadowsocks_shadow_tls: false,
    shadowsocksr: false,
    reality_requires_tcp_grpc_xhttp: false,
    reality_disallows_legacy_transport: false,
    vmess_xhttp: false,
    xhttp_auto_mode: false,
    websocket_early_data_header: None,
    hysteria2: false,
    hysteria: false,
    tuic: false,
    anytls: false,
    naive: false,
    wireguard: false,
    wireguard_workers: false,
    wireguard_udp: false,
    juicity: false,
    snell: false,
    snell_extended_obfs: false,
    mihomo_tls_extensions: false,
    ssh: false,
    mieru: false,
    trusttunnel: false,
    masque: false,
    shadowquic: false,
    sudoku: false,
    openvpn: false,
    reality_vless: false,
    reality_vmess: false,
    reality_optional_fields: false,
    vless_encryption: false,
    tcp: true,
    tcp_http_header: false,
    mux: false,
    websocket: false,
    grpc: false,
    http2: false,
    http_upgrade: false,
    xhttp: false,
    xray_finalmask: false,
    xray_extended_fingerprints: false,
    grpc_advanced_settings: false,
    grpc_service_name_required: false,
    grpc_authority: false,
    grpc_multi_mode: false,
    certificate_sha256_pin: false,
    verify_peer_cert_by_name: false,
};

const VLESS_ALLOWED_OPTIONS: &[&str] = &[
    "security",
    "tls",
    "sni",
    "insecure",
    "allowInsecure",
    "type",
    "encryption",
    "headerType",
];

const VMESS_ALLOWED_OPTIONS: &[&str] = &[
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
    "alpn",
    "fp",
    "insecure",
    "allowInsecure",
    "vcn",
    "pcs",
];

fn options_are_supported(node: &ProxyNode) -> bool {
    let allowed = match node.protocol {
        Protocol::Vless => VLESS_ALLOWED_OPTIONS,
        // The first VMess increment is deliberately limited to plain TCP/AEAD nodes.
        // Empty exporter fields and the inert TCP header host are retained in the model.
        Protocol::Vmess => VMESS_ALLOWED_OPTIONS,
        // No SIP003 plugin or extra Shadowsocks transport options are enabled yet.
        Protocol::Shadowsocks => &[],
        _ => return false,
    };

    node.options
        .keys()
        .all(|key| allowed.contains(&key.as_str()))
        && node
            .option_entries
            .iter()
            .all(|entry| allowed.contains(&entry.key.as_str()))
}

fn vmess_alter_id(node: &ProxyNode) -> u32 {
    match node.option("aid") {
        Some(Value::Number(value)) => value.as_u64().unwrap_or_default() as u32,
        Some(Value::String(value)) => value.parse().unwrap_or_default(),
        _ => 0,
    }
}

pub struct ConcordAdapter;

impl ConcordAdapter {
    fn proxy(&self, node: &ProxyNode, name: &str) -> anyhow::Result<Value> {
        let compatibility = self.compatibility(node);
        ensure!(
            compatibility.is_supported(),
            "{}",
            compatibility
                .reason
                .unwrap_or_else(|| "node is incompatible".into())
        );

        let mut proxy = match node.protocol {
            Protocol::Vless => json!({
                "name": name,
                "type": "vless",
                "server": node.server,
                "port": node.port,
                "uuid": node.identity.as_ref().map(|value| value.expose()).unwrap_or_default(),
                "network": "tcp"
            }),
            Protocol::Shadowsocks => json!({
                "name": name,
                "type": "ss",
                "server": node.server,
                "port": node.port,
                "cipher": node.identity.as_ref().map(|value| value.expose()).unwrap_or_default(),
                "password": node.secret.as_ref().map(|value| value.expose()).unwrap_or_default()
            }),
            Protocol::Vmess => json!({
                "name": name,
                "type": "vmess",
                "server": node.server,
                "port": node.port,
                "uuid": node.identity.as_ref().map(|value| value.expose()).unwrap_or_default(),
                "alterId": vmess_alter_id(node),
                "cipher": super::shared::option_string(node, "scy").unwrap_or("auto"),
                "network": "tcp"
            }),
            _ => anyhow::bail!("Concord adapter does not implement this proxy protocol"),
        };

        if let Some(tls) = tls_options(node).map_err(anyhow::Error::msg)? {
            if tls.get("enabled").and_then(Value::as_bool) == Some(true) {
                proxy["tls"] = json!(true);
            }
            if let Some(server_name) = tls.get("server_name").and_then(Value::as_str) {
                proxy["servername"] = json!(server_name);
            }
            if tls.get("insecure").and_then(Value::as_bool) == Some(true) {
                proxy["skip-cert-verify"] = json!(true);
            }
        }
        Ok(proxy)
    }

    fn base_config(&self, proxies: Vec<Value>) -> Value {
        let first_name = proxies
            .first()
            .and_then(|proxy| proxy.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| "proxy".to_owned());
        let group_name = if first_name.eq_ignore_ascii_case("proxyctl-route") {
            "proxyctl-default-route"
        } else {
            "proxyctl-route"
        };
        json!({
            "mixed-port": 0,
            "allow-lan": false,
            "bind-address": "127.0.0.1",
            "mode": "rule",
            "log-level": "warning",
            "proxies": proxies,
            "proxy-groups": [{
                "name": group_name,
                "type": "select",
                "proxies": [first_name]
            }],
            "rules": [format!("MATCH,{group_name}")]
        })
    }
}

impl CoreAdapter for ConcordAdapter {
    fn core(&self) -> CoreId {
        CoreId::Concord
    }

    fn compatibility(&self, node: &ProxyNode) -> Compatibility {
        // Preserve the shared invalid-vs-unsupported distinction before applying this
        // adapter's narrower serialization allowlist.
        if let Err(compatibility) = validate_for_core(&CAPABILITIES, node) {
            return compatibility;
        }
        if !matches!(
            node.protocol,
            Protocol::Vless | Protocol::Vmess | Protocol::Shadowsocks
        ) {
            return Compatibility::unsupported(
                "Concord adapter has not implemented this proxy protocol yet",
            );
        }
        if !options_are_supported(node) {
            return Compatibility::unsupported(
                "Concord adapter does not implement one or more supplied protocol options",
            );
        }
        if node.protocol == Protocol::Vmess {
            if vmess_alter_id(node) != 0 {
                return Compatibility::unsupported(
                    "Concord VMess adapter currently supports AEAD only (alterId 0)",
                );
            }
            if !matches!(
                super::shared::normalize_transport(node),
                Ok(crate::domain::Transport {
                    kind: crate::domain::TransportKind::Tcp,
                    ..
                })
            ) {
                return Compatibility::unsupported(
                    "Concord VMess adapter currently supports TCP transport only",
                );
            }
            if super::shared::tls_options(node).is_ok_and(|tls| tls.is_some()) {
                return Compatibility::unsupported(
                    "Concord VMess adapter currently supports plain TCP without TLS",
                );
            }
            if super::shared::option_string(node, "security")
                .is_some_and(|value| !value.eq_ignore_ascii_case("none"))
            {
                return Compatibility::unsupported(
                    "Concord VMess adapter currently supports plain TCP without TLS",
                );
            }
            if super::shared::option_string(node, "headerType")
                .is_some_and(|value| !value.eq_ignore_ascii_case("none"))
            {
                return Compatibility::unsupported(
                    "Concord VMess TCP header camouflage is not implemented",
                );
            }
        }
        Compatibility::supported()
    }

    fn generate_config(&self, node: &ProxyNode) -> anyhow::Result<GeneratedConfig> {
        let name = node
            .name
            .as_deref()
            .filter(|value| !value.is_empty())
            .unwrap_or("proxy");
        json_config(self.base_config(vec![self.proxy(node, name)?]))
    }

    fn generate_benchmark_batch_config(
        &self,
        targets: &[BenchmarkTarget<'_>],
    ) -> anyhow::Result<GeneratedConfig> {
        ensure!(
            !targets.is_empty(),
            "Concord benchmark batch must not be empty"
        );
        let mut proxies = Vec::with_capacity(targets.len());
        let mut listeners = Vec::with_capacity(targets.len());
        for target in targets {
            let name = format!("proxyctl-benchmark-out-{}", target.node_id);
            proxies.push(self.proxy(target.node, &name)?);
            listeners.push(json!({
                "name": format!("proxyctl-benchmark-in-{}", target.node_id),
                "type": "mixed",
                "listen": "127.0.0.1",
                "port": target.listen_port,
                "proxy": name
            }));
        }
        let mut config = self.base_config(proxies);
        config["mixed-port"] = json!(0);
        config["listeners"] = json!(listeners);
        config["proxy-groups"] = json!([]);
        config["rules"] = json!([]);
        json_config(config)
    }

    fn generate_activation_config(
        &self,
        node: &ProxyNode,
        listen_port: u16,
    ) -> anyhow::Result<GeneratedConfig> {
        let generated = self.generate_config(node)?;
        let mut config: Value = serde_json::from_slice(&generated.content)?;
        config["mixed-port"] = json!(listen_port);
        config["bind-address"] = json!("127.0.0.1");
        config["allow-lan"] = json!(false);
        json_config(config)
    }

    fn activation_args(&self, config: &Path) -> Vec<OsString> {
        vec![
            OsString::from("run"),
            OsString::from("-c"),
            config.as_os_str().to_owned(),
        ]
    }

    fn tun_attachment_mode(&self) -> TunAttachmentMode {
        TunAttachmentMode::Unsupported
    }

    fn generate_benchmark_config(
        &self,
        node: &ProxyNode,
        listen_port: u16,
    ) -> anyhow::Result<GeneratedConfig> {
        self.generate_activation_config(node, listen_port)
    }

    fn validate_config(&self, executable: &Path, config: &Path) -> anyhow::Result<()> {
        let mut command = Command::new(executable);
        command.arg("-t").arg("-c").arg(config);
        let output =
            super::validation::run_validator(command, "could not run Concord profile validation")?;
        ensure!(
            output.status.success(),
            "Concord rejected the generated configuration (exit status {:?}; {})",
            output.status.code(),
            summarize_validation_failure(&output.stdout, &output.stderr)
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_proxy_url;

    #[test]
    fn concord_supports_vless_tcp_and_never_advertises_tun_yet() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&sni=example.com",
        )
        .unwrap();
        assert!(ConcordAdapter.compatibility(&node).is_supported());
        let plain_tcp_defaults = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&type=tcp&headerType=none&encryption=none",
        )
        .unwrap();
        assert!(
            ConcordAdapter
                .compatibility(&plain_tcp_defaults)
                .is_supported()
        );
        assert_eq!(
            ConcordAdapter.tun_attachment_mode(),
            TunAttachmentMode::Unsupported
        );
        assert_eq!(
            ConcordAdapter.activation_args(Path::new("profile.json"))[0]
                .to_str()
                .unwrap(),
            "run"
        );
        let unsupported =
            parse_proxy_url("trojan://synthetic-password@example.com:443?sni=example.com").unwrap();
        assert_eq!(
            ConcordAdapter.compatibility(&unsupported).status,
            super::super::CompatibilityStatus::Unsupported
        );
    }

    #[test]
    fn concord_supports_standard_and_2022_shadowsocks_outbounds() {
        for (url, cipher, password) in [
            (
                "ss://chacha20-ietf-poly1305:synthetic-password@ss.example:443",
                "chacha20-ietf-poly1305",
                "synthetic-password",
            ),
            (
                "ss://2022-blake3-chacha20-poly1305:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@ss.example:443",
                "2022-blake3-chacha20-poly1305",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
        ] {
            let node = parse_proxy_url(url).unwrap();
            assert!(ConcordAdapter.compatibility(&node).is_supported());
            let config: Value =
                serde_json::from_slice(&ConcordAdapter.generate_config(&node).unwrap().content)
                    .unwrap();
            assert_eq!(config["proxies"][0]["type"], "ss");
            assert_eq!(config["proxies"][0]["cipher"], cipher);
            assert_eq!(config["proxies"][0]["password"], password);
        }
    }

    #[test]
    fn concord_supports_plain_tcp_vmess_aead_with_zero_alter_id() {
        use base64::{Engine as _, engine::general_purpose};

        let payload = serde_json::json!({
            "v": "2",
            "ps": "synthetic-vmess",
            "add": "vmess.example",
            "port": "18000",
            "id": "11111111-1111-4111-8111-111111111111",
            "aid": "0",
            "scy": "auto",
            "net": "tcp",
            "type": "none",
            "host": "/?inert-header-data",
            "path": "",
            "tls": "",
            "sni": "",
            "alpn": "",
            "fp": "",
            "insecure": "0",
            "vcn": "",
            "pcs": ""
        });
        let encoded = general_purpose::STANDARD.encode(serde_json::to_vec(&payload).unwrap());
        let node = parse_proxy_url(&format!("vmess://{encoded}")).unwrap();
        assert!(ConcordAdapter.compatibility(&node).is_supported());

        let config: Value =
            serde_json::from_slice(&ConcordAdapter.generate_config(&node).unwrap().content)
                .unwrap();
        assert_eq!(config["proxies"][0]["type"], "vmess");
        assert_eq!(
            config["proxies"][0]["uuid"],
            "11111111-1111-4111-8111-111111111111"
        );
        assert_eq!(config["proxies"][0]["alterId"], 0);
        assert_eq!(config["proxies"][0]["cipher"], "auto");
        assert_eq!(config["proxies"][0]["network"], "tcp");
        assert_eq!(config["proxies"][0]["tls"], Value::Null);
    }

    #[test]
    fn concord_rejects_vmess_legacy_alter_ids_and_non_tcp_transports() {
        use base64::{Engine as _, engine::general_purpose};

        let payload = serde_json::json!({
            "add": "vmess.example",
            "port": "18000",
            "id": "11111111-1111-4111-8111-111111111111",
            "aid": "64",
            "scy": "auto",
            "net": "tcp",
            "type": "none"
        });
        let encoded = general_purpose::STANDARD.encode(serde_json::to_vec(&payload).unwrap());
        let node = parse_proxy_url(&format!("vmess://{encoded}")).unwrap();
        assert_eq!(
            ConcordAdapter.compatibility(&node).status,
            super::super::CompatibilityStatus::Unsupported
        );
    }

    #[test]
    fn generated_profile_is_loopback_only_and_uses_concord_run_contract() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&sni=cdn.example.com",
        )
        .unwrap();
        let config: Value = serde_json::from_slice(
            &ConcordAdapter
                .generate_activation_config(&node, 10909)
                .unwrap()
                .content,
        )
        .unwrap();
        assert_eq!(config["mixed-port"], 10909);
        assert_eq!(config["allow-lan"], false);
        assert_eq!(config["bind-address"], "127.0.0.1");
        assert_eq!(config["tun"], Value::Null);
        assert_eq!(config["dns"], Value::Null);
        assert_eq!(config["routing-mark"], Value::Null);
        assert_eq!(config["proxies"][0]["type"], "vless");
        assert_eq!(config["proxies"][0]["tls"], true);
        assert_eq!(config["proxies"][0]["servername"], "cdn.example.com");
        assert_eq!(config["rules"][0], "MATCH,proxyctl-route");
    }

    #[test]
    fn generated_selection_group_avoids_a_node_name_collision() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443#proxyctl-route",
        )
        .unwrap();
        let config: Value =
            serde_json::from_slice(&ConcordAdapter.generate_config(&node).unwrap().content)
                .unwrap();
        assert_eq!(config["proxies"][0]["name"], "proxyctl-route");
        assert_eq!(config["proxy-groups"][0]["name"], "proxyctl-default-route");
        assert_eq!(config["rules"][0], "MATCH,proxyctl-default-route");
    }

    #[test]
    fn benchmark_batch_uses_named_loopback_mixed_listeners() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls",
        )
        .unwrap();
        let target = BenchmarkTarget {
            node_id: 7,
            node: &node,
            listen_port: 43210,
            proxy_type: crate::domain::BenchmarkProxyType::Socks5,
        };
        let config: Value = serde_json::from_slice(
            &ConcordAdapter
                .generate_benchmark_batch_config(&[target])
                .unwrap()
                .content,
        )
        .unwrap();
        assert_eq!(config["mixed-port"], 0);
        assert_eq!(config["allow-lan"], false);
        assert_eq!(config["listeners"][0]["listen"], "127.0.0.1");
        assert_eq!(config["listeners"][0]["port"], 43210);
        assert_eq!(config["listeners"][0]["proxy"], "proxyctl-benchmark-out-7");
        assert_eq!(config["proxies"][0]["name"], "proxyctl-benchmark-out-7");
        assert_eq!(config["tun"], Value::Null);
    }

    #[test]
    fn concord_rejects_unimplemented_websocket_transport_and_maps_insecure_tls_explicitly() {
        let websocket = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&type=ws&path=%2Fsocket",
        )
        .unwrap();
        assert_eq!(
            ConcordAdapter.compatibility(&websocket).status,
            super::super::CompatibilityStatus::Unsupported
        );

        let insecure = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&insecure=1",
        )
        .unwrap();
        let config: Value =
            serde_json::from_slice(&ConcordAdapter.generate_config(&insecure).unwrap().content)
                .unwrap();
        assert_eq!(config["proxies"][0]["skip-cert-verify"], true);
    }

    #[test]
    fn unsupported_options_are_not_silently_discarded_or_echoed() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&fp=chrome",
        )
        .unwrap();
        let compatibility = ConcordAdapter.compatibility(&node);
        assert_eq!(
            compatibility.status,
            super::super::CompatibilityStatus::Unsupported
        );
        let reason = compatibility.reason.unwrap();
        assert!(!reason.contains("chrome"));

        let mut stored_node = node;
        stored_node.option_entries.clear();
        assert_eq!(
            ConcordAdapter.compatibility(&stored_node).status,
            super::super::CompatibilityStatus::Unsupported,
            "the normalized option map must be checked even without ordered source entries"
        );

        let invalid = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=none&sni=example.com",
        )
        .unwrap();
        assert_eq!(
            ConcordAdapter.compatibility(&invalid).status,
            super::super::CompatibilityStatus::Invalid,
            "malformed common node data must remain Invalid rather than being hidden by the adapter allowlist"
        );
    }
}
