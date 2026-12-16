use std::{ffi::OsString, path::Path, process::Command};

use anyhow::ensure;
use serde_json::json;

use crate::{
    cores::CoreId,
    domain::{Protocol, ProxyNode},
};

use super::{
    CoreAdapter, json_config,
    shared::{
        Compatibility, CoreCapabilities, GeneratedConfig, normalize_transport, option_string,
        reality_options, shadowsocks_plugin, tls_options, validate_for_core,
    },
    summarize_validation_failure,
};

const CAPABILITIES: CoreCapabilities = CoreCapabilities {
    name: "sing-box",
    shadowsocks_plugins: true,
    shadowsocks_shadow_tls: false,
    shadowsocksr: false,
    reality_requires_tcp_grpc_xhttp: false,
    reality_disallows_legacy_transport: true,
    vmess_xhttp: false,
    xhttp_auto_mode: true,
    websocket_early_data_header: None,
    hysteria2: true,
    hysteria: true,
    tuic: true,
    anytls: true,
    naive: true,
    wireguard: true,
    wireguard_workers: true,
    wireguard_udp: false,
    juicity: true,
    snell: true,
    snell_extended_obfs: false,
    mihomo_tls_extensions: false,
    ssh: false,
    mieru: false,
    trusttunnel: false,
    masque: false,
    shadowquic: false,
    sudoku: false,
    openvpn: false,
    reality_vless: true,
    reality_vmess: false,
    reality_optional_fields: false,
    vless_encryption: false,
    tcp: true,
    tcp_http_header: false,
    mux: false,
    websocket: true,
    grpc: true,
    http2: true,
    http_upgrade: true,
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

pub struct SingBoxAdapter;

impl CoreAdapter for SingBoxAdapter {
    fn core(&self) -> CoreId {
        CoreId::SingBox
    }
    fn activation_args(&self, config: &Path) -> Vec<OsString> {
        vec![
            OsString::from("run"),
            OsString::from("-c"),
            config.as_os_str().to_owned(),
        ]
    }


    fn compatibility(&self, node: &ProxyNode) -> Compatibility {
        match validate_for_core(&CAPABILITIES, node) {
            Ok(()) => Compatibility::supported(),
            Err(compatibility) => compatibility,
        }
    }
    fn generate_config(&self, node: &ProxyNode) -> anyhow::Result<GeneratedConfig> {
        let compatibility = self.compatibility(node);
        ensure!(
            compatibility.is_supported(),
            "{}",
            compatibility
                .reason
                .unwrap_or_else(|| "node is incompatible".into())
        );
        let mut outbound = match node.protocol {
            Protocol::Vless => json!({
                "type": "vless", "tag": "proxy", "server": node.server, "server_port": node.port,
                "uuid": node.identity.as_ref().map(|v| v.expose()).unwrap_or_default()
            }),
            Protocol::Vmess => json!({
                "type": "vmess", "tag": "proxy", "server": node.server, "server_port": node.port,
                "uuid": node.identity.as_ref().map(|v| v.expose()).unwrap_or_default(),
                "alter_id": node.options.get("aid").and_then(|v| v.parse::<u32>().ok()).unwrap_or(0),
                "security": option_string(node, "scy").or_else(|| option_string(node, "security")).unwrap_or("auto")
            }),
            Protocol::Trojan => json!({
                "type": "trojan", "tag": "proxy", "server": node.server, "server_port": node.port,
                "password": node.secret.as_ref().map(|v| v.expose()).unwrap_or_default()
            }),
            Protocol::Shadowsocks => json!({
                "type": "shadowsocks", "tag": "proxy", "server": node.server, "server_port": node.port,
                "method": node.identity.as_ref().map(|v| v.expose()).unwrap_or_default(),
                "password": node.secret.as_ref().map(|v| v.expose()).unwrap_or_default()
            }),
            Protocol::ShadowsocksR => unreachable!("ShadowsocksR rejected by compatibility"),
            Protocol::Hysteria2 => json!({
                "type": "hysteria2", "tag": "proxy", "server": node.server, "server_port": node.port,
                "password": node.secret.as_ref().map(|v| v.expose()).unwrap_or_default()
            }),
            Protocol::Hysteria => {
                json!({"type":"hysteria","tag":"proxy","server":node.server,"server_port":node.port})
            }
            Protocol::Snell => {
                let version = option_string(node, "version")
                    .unwrap_or("4")
                    .parse::<u8>()
                    .expect("validated Snell version");
                let mut v = json!({"type":"snell","tag":"proxy","server":node.server,"server_port":node.port,"version":version,"psk":node.secret.as_ref().map(|x|x.expose()).unwrap_or_default()});
                for key in ["userkey", "obfs_mode", "obfs_host", "snell_mode", "network"] {
                    if let Some(value) = option_string(node, key) {
                        let target = if key == "snell_mode" { "mode" } else { key };
                        v[target] = json!(value);
                    }
                }
                if let Some(value) = option_string(node, "reuse") {
                    v["reuse"] = json!(value == "true");
                }
                v
            }
            Protocol::Juicity => {
                json!({"type":"juicity","tag":"proxy","server":node.server,"server_port":node.port,"uuid":node.identity.as_ref().map(|v|v.expose()).unwrap_or_default(),"password":node.secret.as_ref().map(|v|v.expose()).unwrap_or_default()})
            }
            Protocol::Tuic => {
                json!({"type":"tuic","tag":"proxy","server":node.server,"server_port":node.port,"uuid":node.identity.as_ref().map(|v|v.expose()).unwrap_or_default(),"password":node.secret.as_ref().map(|v|v.expose()).unwrap_or_default()})
            }
            Protocol::AnyTls => {
                json!({"type":"anytls","tag":"proxy","server":node.server,"server_port":node.port,"password":node.secret.as_ref().map(|v|v.expose()).unwrap_or_default()})
            }
            Protocol::Socks => {
                let mut v = json!({"type":"socks","tag":"proxy","server":node.server,"server_port":node.port});
                if let Some(u) = &node.identity {
                    v["username"] = json!(u.expose());
                }
                if let Some(p) = &node.secret {
                    v["password"] = json!(p.expose());
                }
                v
            }
            Protocol::WireGuard => {
                let mut outbound = json!({
                    "type": "wireguard", "tag": "proxy", "server": node.server, "server_port": node.port,
                    "private_key": node.secret.as_ref().map(|v| v.expose()).unwrap_or_default(),
                    "peer_public_key": node.identity.as_ref().map(|v| v.expose()).unwrap_or_default(),
                    "local_address": option_string(node, "local_address").unwrap_or_default().split(',').map(str::trim).collect::<Vec<_>>(),
                });
                if let Some(value) = option_string(node, "pre_shared_key") {
                    outbound["pre_shared_key"] = json!(value);
                }
                if let Some(value) = option_string(node, "mtu") {
                    outbound["mtu"] = json!(value.parse::<u16>().expect("validated WireGuard MTU"));
                }
                if let Some(value) = option_string(node, "reserved") {
                    outbound["reserved"] = json!(
                        value
                            .split(',')
                            .map(|v| v
                                .trim()
                                .parse::<u8>()
                                .expect("validated WireGuard reserved byte"))
                            .collect::<Vec<_>>()
                    );
                }
                for key in ["persistent_keepalive_interval", "workers"] {
                    if let Some(value) = option_string(node, key) {
                        outbound[key] = json!(
                            value
                                .parse::<u16>()
                                .expect("validated WireGuard numeric option")
                        );
                    }
                }
                outbound
            }
            Protocol::Naive => {
                json!({"type":"naive","tag":"proxy","server":node.server,"server_port":node.port,"username":node.identity.as_ref().map(|v|v.expose()).unwrap_or_default(),"password":node.secret.as_ref().map(|v|v.expose()).unwrap_or_default()})
            }
            Protocol::Ssh => unreachable!("SSH rejected by compatibility"),
            Protocol::Mieru | Protocol::TrustTunnel | Protocol::Masque => {
                unreachable!("Mihomo-only protocol rejected by compatibility")
            }
            Protocol::ShadowQuic | Protocol::Sudoku => {
                unreachable!("Mihomo-only protocol rejected by compatibility")
            }
            Protocol::OpenVpn => unreachable!("Mihomo-only protocol rejected by compatibility"),
            Protocol::Http => {
                let mut v = json!({"type":"http","tag":"proxy","server":node.server,"server_port":node.port});
                if let Some(u) = &node.identity {
                    v["username"] = json!(u.expose());
                }
                if let Some(p) = &node.secret {
                    v["password"] = json!(p.expose());
                }
                v
            }
            Protocol::ShadowTls
            | Protocol::OpenConnect
            | Protocol::Dnstt
            | Protocol::VayDns
            | Protocol::MasterDns
            | Protocol::PingTunnel
            | Protocol::Chain => {
                unreachable!("generic URL-only protocol rejected by compatibility")
            }
        };
        if node.protocol == Protocol::Hysteria {
            if let Some(auth) = &node.secret {
                outbound["auth_str"] = json!(auth.expose());
            }
            if let Some(value) = option_string(node, "obfs") {
                outbound["obfs"] = json!(value);
            }
            for key in ["up_mbps", "down_mbps", "recv_window_conn", "recv_window"] {
                if let Some(value) = option_string(node, key) {
                    outbound[key] = json!(
                        value
                            .parse::<u64>()
                            .expect("validated Hysteria numeric option")
                    );
                }
            }
            if let Some(value) = option_string(node, "disable_mtu_discovery") {
                outbound["disable_mtu_discovery"] = json!(value == "true");
            }
            if let Some(value) = option_string(node, "protocol") {
                outbound["network"] = json!(value);
            }
        }
        if node.protocol == Protocol::AnyTls {
            for key in [
                "idle_session_check_interval",
                "idle_session_timeout",
                "min_idle_session",
            ] {
                if let Some(value) = option_string(node, key) {
                    outbound[key] = if key.starts_with("min_") || key.starts_with("max_") {
                        json!(
                            value
                                .parse::<u32>()
                                .expect("validated AnyTLS session count")
                        )
                    } else {
                        json!(if value.ends_with("s") {
                            value.to_owned()
                        } else {
                            format!("{value}s")
                        })
                    };
                }
            }
        }
        if node.protocol == Protocol::Juicity
            && let Some(value) = option_string(node, "congestion_control")
        {
            outbound["congestion_control"] = json!(value);
        }
        if node.protocol == Protocol::Tuic {
            for key in ["congestion_control", "udp_relay_mode"] {
                if let Some(value) = option_string(node, key) {
                    outbound[key] = json!(value);
                }
            }
            if let Some(value) = option_string(node, "zero_rtt_handshake") {
                outbound["zero_rtt_handshake"] = json!(value == "true");
            }
            if let Some(value) = option_string(node, "heartbeat") {
                outbound["heartbeat"] = json!(if value.ends_with("s") {
                    value.to_owned()
                } else {
                    format!("{value}s")
                });
            }
        }
        if let Some(plugin) = shadowsocks_plugin(node).map_err(anyhow::Error::msg)? {
            outbound["plugin"] = json!(plugin.sing_box_name);
            outbound["plugin_opts"] = json!(plugin.sing_box_options);
        }
        if let Some(flow) = option_string(node, "flow") {
            outbound["flow"] = json!(flow);
        }
        if node.protocol == Protocol::Hysteria2
            && let Some(obfs) = option_string(node, "obfs")
        {
            outbound["obfs"] = json!({
                "type": obfs,
                "password": option_string(node, "obfs-password")
                    .or_else(|| option_string(node, "obfs_password"))
                    .unwrap_or_default()
            });
            if let Some(value) = option_string(node, "obfs-min-packet-size") {
                outbound["obfs"]["min_packet_size"] = json!(
                    value
                        .parse::<u16>()
                        .expect("validated Gecko minimum packet size")
                );
            }
            if let Some(value) = option_string(node, "obfs-max-packet-size") {
                outbound["obfs"]["max_packet_size"] = json!(
                    value
                        .parse::<u16>()
                        .expect("validated Gecko maximum packet size")
                );
            }
        }

        let transport = normalize_transport(node).map_err(anyhow::Error::msg)?;
        if matches!(&transport.kind, crate::domain::TransportKind::WebSocket) {
            let mut ws = serde_json::Map::new();
            ws.insert("type".into(), json!("ws"));
            if let Some(path) = transport.path {
                ws.insert("path".into(), json!(path));
            }
            if !transport.headers.is_empty() {
                ws.insert("headers".into(), json!(transport.headers));
            }
            if let Some(max_early_data) = transport.max_early_data {
                ws.insert("max_early_data".into(), json!(max_early_data));
                ws.insert(
                    "early_data_header_name".into(),
                    json!(
                        transport
                            .early_data_header_name
                            .unwrap_or_else(|| "Sec-WebSocket-Protocol".into())
                    ),
                );
            }
            outbound["transport"] = serde_json::Value::Object(ws);
        } else if matches!(&transport.kind, crate::domain::TransportKind::Grpc) {
            let mut grpc = serde_json::Map::new();
            grpc.insert("type".into(), json!("grpc"));
            if let Some(service_name) = transport.service_name {
                grpc.insert("service_name".into(), json!(service_name));
            }
            outbound["transport"] = serde_json::Value::Object(grpc);
        } else if matches!(&transport.kind, crate::domain::TransportKind::Http2) {
            let mut http = serde_json::Map::new();
            http.insert("type".into(), json!("http"));
            if let Some(path) = transport.path {
                http.insert("path".into(), json!(path));
            }
            if !transport.hosts.is_empty() {
                http.insert("host".into(), json!(transport.hosts));
            }
            outbound["transport"] = serde_json::Value::Object(http);
        } else if matches!(&transport.kind, crate::domain::TransportKind::HttpUpgrade) {
            let mut upgrade = serde_json::Map::new();
            upgrade.insert("type".into(), json!("httpupgrade"));
            if let Some(host) = transport.host {
                upgrade.insert("host".into(), json!(host));
            }
            if let Some(path) = transport.path {
                upgrade.insert("path".into(), json!(path));
            }
            if !transport.headers.is_empty() {
                upgrade.insert("headers".into(), json!(transport.headers));
            }
            outbound["transport"] = serde_json::Value::Object(upgrade);
        }
        if let Some(reality) = reality_options(node).map_err(anyhow::Error::msg)? {
            let mut tls = json!({
                "enabled": true,
                "reality": {
                    "enabled": true,
                    "public_key": reality["public_key"],
                    "short_id": reality["short_id"]
                },
                "utls": {
                    "enabled": true,
                    "fingerprint": reality["fingerprint"]
                }
            });
            if let Some(server_name) = reality.get("server_name") {
                tls["server_name"] = server_name.clone();
            }
            outbound["tls"] = tls;
        } else if let Some(mut tls) = tls_options(node).map_err(anyhow::Error::msg)? {
            if let Some(fingerprint) = tls
                .as_object_mut()
                .and_then(|options| options.remove("fingerprint"))
            {
                tls["utls"] = json!({"enabled": true, "fingerprint": fingerprint});
            }
            outbound
                .as_object_mut()
                .expect("outbound object")
                .insert("tls".into(), tls);
        }
        if node.protocol == Protocol::Tuic && option_string(node, "disable_sni") == Some("true") {
            outbound["tls"]["disable_sni"] = json!(true);
        }
        json_config(json!({ "outbounds": [outbound] }))
    }

    fn generate_benchmark_batch_config(
        &self,
        targets: &[super::BenchmarkTarget<'_>],
    ) -> anyhow::Result<GeneratedConfig> {
        use serde_json::Value;
        super::benchmark_batch::validate_targets(self, targets)?;
        let mut outbounds = Vec::with_capacity(targets.len());
        let mut inbounds = Vec::with_capacity(targets.len());
        let mut rules = Vec::with_capacity(targets.len());
        for target in targets {
            let mut document = super::benchmark_batch::node_config(self, target.node)?;
            let node_outbounds = document
                .get_mut("outbounds")
                .and_then(Value::as_array_mut)
                .ok_or_else(|| {
                    anyhow::anyhow!("sing-box node config must contain an outbound array")
                })?;
            ensure!(
                node_outbounds.len() == 1,
                "sing-box node config must contain exactly one proxy outbound"
            );
            let mut outbound = node_outbounds.remove(0);
            let outbound_tag = format!("proxyctl-benchmark-out-{}", target.node_id);
            let inbound_tag = format!("proxyctl-benchmark-in-{}", target.node_id);
            outbound["tag"] = json!(outbound_tag);
            outbounds.push(outbound);
            inbounds.push(json!({
                "type": match target.proxy_type {
                    crate::domain::BenchmarkProxyType::Socks5 => "socks",
                    crate::domain::BenchmarkProxyType::Http => "http",
                },
                "tag": inbound_tag, "listen": "127.0.0.1", "listen_port": target.listen_port
            }));
            rules.push(json!({"inbound": [inbound_tag], "outbound": outbound_tag}));
        }
        let final_outbound = format!("proxyctl-benchmark-out-{}", targets[0].node_id);
        json_config(
            json!({"inbounds": inbounds, "outbounds": outbounds, "route": {
                "rules": rules, "final": final_outbound
            }}),
        )
    }

    fn generate_activation_config(
        &self,
        node: &ProxyNode,
        listen_port: u16,
    ) -> anyhow::Result<GeneratedConfig> {
        let generated = self.generate_config(node)?;
        let mut document: serde_json::Value = serde_json::from_slice(&generated.content)?;
        document["inbounds"] = json!([{
            "type": "mixed", "tag": "proxy-in", "listen": "127.0.0.1", "listen_port": listen_port
        }]);
        document["route"] = json!({"final": "proxy"});
        json_config(document)
    }

    fn tun_attachment_mode(&self) -> super::TunAttachmentMode {
        super::TunAttachmentMode::NativeDeviceCreation
    }

    fn generate_tun_activation_config(
        &self,
        node: &ProxyNode,
        listen_port: u16,
        mark: super::TunOutboundMark,
    ) -> anyhow::Result<GeneratedConfig> {
        self.generate_tun_activation_config_for_family(
            node,
            listen_port,
            mark,
            crate::tun::address_family::ResolvedTunAddressFamily::DualStack,
        )
    }

    fn generate_tun_activation_config_for_family(
        &self,
        node: &ProxyNode,
        listen_port: u16,
        mark: super::TunOutboundMark,
        family: crate::tun::address_family::ResolvedTunAddressFamily,
    ) -> anyhow::Result<GeneratedConfig> {
        let generated = self.generate_activation_config(node, listen_port)?;
        let mut document: serde_json::Value = serde_json::from_slice(&generated.content)?;
        let mut addresses = Vec::with_capacity(2);
        if family.includes_ipv4() {
            addresses.push("198.18.0.1/30");
        }
        if family.includes_ipv6() {
            addresses.push("fdfe:dcba:9876::1/126");
        }
        document["inbounds"]
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("sing-box activation inbounds must be an array"))?
            .push(json!({
                "type": "tun", "tag": "tun-in", "interface_name": "tun-proxyctl",
                "address": addresses, "mtu": 1500,
                "auto_route": false, "strict_route": false, "dns_mode": "disabled"
            }));
        document["route"] = json!({"final": "proxy", "auto_detect_interface": true});
        let outbounds = document
            .get_mut("outbounds")
            .and_then(serde_json::Value::as_array_mut)
            .ok_or_else(|| anyhow::anyhow!("sing-box TUN config must contain an outbound array"))?;
        anyhow::ensure!(
            outbounds.len() == 1 && outbounds[0]["tag"] == "proxy",
            "sing-box TUN config must contain exactly the tagged proxy outbound"
        );
        outbounds[0]["routing_mark"] = json!(mark.value());
        json_config(document)
    }

    fn generate_benchmark_config(
        &self,
        node: &ProxyNode,
        listen_port: u16,
    ) -> anyhow::Result<GeneratedConfig> {
        let generated = self.generate_config(node)?;
        let mut document: serde_json::Value = serde_json::from_slice(&generated.content)?;
        document["inbounds"] = json!([{
            "type": "http", "tag": "benchmark-in", "listen": "127.0.0.1", "listen_port": listen_port
        }]);
        document["route"] = json!({"final": "proxy"});
        json_config(document)
    }

    fn validate_config(&self, executable: &Path, config: &Path) -> anyhow::Result<()> {
        let mut command = Command::new(executable);
        command.arg("check").arg("-c").arg(config);
        let output =
            super::validation::run_validator(command, "could not run sing-box config validation")?;
        ensure!(
            output.status.success(),
            "sing-box rejected the generated configuration (exit status {:?}; {})",
            output.status.code(),
            summarize_validation_failure(&output.stdout, &output.stderr)
        );
        Ok(())
    }
}

#[cfg(test)]
mod config_contract_tests {
    use super::*;
    use crate::parser::parse_proxy_url;

    #[test]
    fn sing_box_activation_benchmark_and_tun_options_stay_core_native() {
        assert_eq!(
            super::SingBoxAdapter.tun_attachment_mode(),
            super::super::TunAttachmentMode::NativeDeviceCreation
        );
        const {
            assert!(CAPABILITIES.hysteria2 && CAPABILITIES.reality_vless);
            assert!(
                !CAPABILITIES.reality_requires_tcp_grpc_xhttp
                    && CAPABILITIES.reality_disallows_legacy_transport
            );
            assert!(!CAPABILITIES.reality_vmess && !CAPABILITIES.xhttp);
            assert!(!CAPABILITIES.certificate_sha256_pin);
        }
        let node = parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@example.com:443")
            .unwrap();
        let activation: serde_json::Value = serde_json::from_slice(
            &SingBoxAdapter
                .generate_activation_config(&node, 43128)
                .unwrap()
                .content,
        )
        .unwrap();
        assert_eq!(activation["inbounds"][0]["type"], "mixed");
        assert_eq!(activation["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(activation["inbounds"][0]["listen_port"], 43128);

        let benchmark: serde_json::Value = serde_json::from_slice(
            &SingBoxAdapter
                .generate_benchmark_config(&node, 43129)
                .unwrap()
                .content,
        )
        .unwrap();
        assert_eq!(benchmark["inbounds"][0]["type"], "http");
        assert_eq!(benchmark["inbounds"][0]["listen_port"], 43129);

        let tun: serde_json::Value = serde_json::from_slice(
            &SingBoxAdapter
                .generate_tun_activation_config(
                    &node,
                    43128,
                    super::super::TunOutboundMark::new(0x42, 0xff).unwrap(),
                )
                .unwrap()
                .content,
        )
        .unwrap();
        assert_eq!(tun["inbounds"][1]["type"], "tun");
        assert_eq!(tun["inbounds"][1]["auto_route"], false);
        assert_eq!(tun["inbounds"][1]["dns_mode"], "disabled");

        assert_eq!(tun["outbounds"][0]["routing_mark"], 0x42);
        assert!(tun["inbounds"][0].get("routing_mark").is_none());
        assert!(tun["inbounds"][1].get("routing_mark").is_none());
        assert!(activation["outbounds"][0].get("routing_mark").is_none());
    }
}
