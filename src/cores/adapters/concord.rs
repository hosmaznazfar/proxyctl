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

const ALLOWED_OPTIONS: &[&str] = &[
    "security",
    "tls",
    "sni",
    "insecure",
    "allowInsecure",
    "type",
    "encryption",
    "headerType",
];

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

        let mut proxy = json!({
            "name": name,
            "type": "vless",
            "server": node.server,
            "port": node.port,
            "uuid": node.identity.as_ref().map(|value| value.expose()).unwrap_or_default(),
            "network": "tcp"
        });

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
        if node.protocol != Protocol::Vless {
            return Compatibility::unsupported(
                "Concord adapter currently supports only VLESS outbounds",
            );
        }
        if node
            .options
            .keys()
            .any(|key| !ALLOWED_OPTIONS.contains(&key.as_str()))
            || node
                .option_entries
                .iter()
                .any(|entry| !ALLOWED_OPTIONS.contains(&entry.key.as_str()))
        {
            return Compatibility::unsupported(
                "Concord adapter does not implement one or more supplied VLESS options",
            );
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
    fn concord_is_conservatively_vless_tcp_only_and_never_advertises_tun() {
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
            parse_proxy_url("vmess://11111111-1111-4111-8111-111111111111@example.com:443")
                .unwrap();
        assert_eq!(
            ConcordAdapter.compatibility(&unsupported).status,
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
