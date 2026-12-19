#![cfg(all(
    feature = "import-share-link",
    feature = "import-sing-box",
    feature = "import-xray",
    feature = "import-sip008",
    feature = "import-mihomo",
    feature = "import-ovpn"
))]

//! Synthetic end-to-end importer tests: file decoding, persistence, warnings and diagnostics.

use std::fs;
use tempfile::tempdir;

use proxyctl::{
    cores::{CoreId, adapters::adapter},
    parser::{mihomo, structured},
    services::nodes::{import_file, list_nodes},
};

fn import_fixture(
    contents: &str,
    filename: &str,
) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempdir().unwrap();
    let source = dir.path().join(filename);
    let database = dir.path().join("proxyctl.redb");
    fs::write(&source, contents).unwrap();
    (dir, source, database)
}

#[cfg(feature = "import-mobile-cleartext")]
#[test]
fn napsternetv_npvt1_imports_end_to_end_with_crypto_and_lock_warnings() {
    let bytes = include_bytes!(
        "../../proxy-importers/crates/proxy-import-mobile-cleartext/tests/fixtures/npvt1-three-chunk.npvt"
    );
    let dir = tempdir().unwrap();
    let source = dir.path().join("reference.npvt");
    let database = dir.path().join("proxyctl.redb");
    fs::write(&source, bytes).unwrap();

    let summary = import_file(&database, &source).unwrap();
    assert_eq!(summary.added, 1);
    assert_eq!(summary.invalid, 0);
    assert!(summary.warnings.iter().any(|warning| {
        warning
            .warning
            .message
            .contains("without an authentication tag")
    }));
    assert!(summary.warnings.iter().any(|warning| {
        warning
            .warning
            .message
            .contains("cannot be enforced outside NPV Tunnel")
    }));
    let nodes = list_nodes(&database, false).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].node.server, "edge.example");
}

#[test]
fn mihomo_yaml_import_persists_safe_node_and_tls_warning() {
    let yaml = r#"proxies:
  - name: synthetic-safe
    type: vless
    server: fixture.invalid
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: tls.fixture.invalid
    skip-cert-verify: true
    ws-opts:
      path: /synthetic
      headers:
        Host: ws.fixture.invalid
"#;
    let (_dir, source, database) = import_fixture(yaml, "fixture.yaml");
    let summary = import_file(&database, &source).unwrap();
    assert_eq!(summary.added, 1);
    assert_eq!(summary.duplicates, 0);
    assert_eq!(summary.invalid, 0);
    assert!(summary.warnings.iter().any(|w| {
        w.warning
            .message
            .contains("certificate verification is disabled")
    }));
    let nodes = list_nodes(&database, false).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].node.server, "fixture.invalid");
}

#[test]
fn mihomo_yaml_name_mapping_imports_end_to_end() {
    let yaml = "proxies:\n  mapped-name:\n    type: vless\n    server: map.fixture.invalid\n    port: 443\n    uuid: synthetic\n  explicit-name:\n    name: source-name\n    type: trojan\n    server: map2.fixture.invalid\n    port: 443\n    password: synthetic\n";
    let (_dir, source, database) = import_fixture(yaml, "mapped.yaml");
    let summary = import_file(&database, &source).unwrap();
    assert_eq!(summary.added, 2);
    assert_eq!(summary.invalid, 0);
    let nodes = list_nodes(&database, false).unwrap();
    assert_eq!(nodes.len(), 2);
    assert!(
        nodes
            .iter()
            .any(|node| node.node.name.as_deref() == Some("mapped-name"))
    );
    assert!(
        nodes
            .iter()
            .any(|node| node.node.name.as_deref() == Some("source-name"))
    );
}

#[test]
fn structured_json_import_is_partial_and_secret_safe() {
    let json = r#"{
      "outbounds": [
        {"type":"vless","tag":"synthetic","server":"fixture.invalid","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111","tls":{"enabled":true,"server_name":"tls.fixture.invalid"}},
        {"type":"direct","password":"DO_NOT_LEAK_THIS"},
        {"type":"trojan","server":"fixture.invalid","server_port":443}
      ]
    }"#;
    let (_dir, source, database) = import_fixture(json, "fixture.json");
    let summary = import_file(&database, &source).unwrap();
    assert_eq!(summary.added, 1);
    assert_eq!(summary.invalid, 2);
    assert_eq!(summary.failures.len(), 2);
    let diagnostics = format!("{:?}", summary.failures);
    assert!(!diagnostics.contains("DO_NOT_LEAK_THIS"));
    assert_eq!(list_nodes(&database, false).unwrap().len(), 1);
}

#[test]
fn base64_json_subscription_imports_without_mutating_source() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let json = r#"[{"type":"vless","server":"fixture.invalid","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111"},{"type":"trojan","server":"trojan.fixture.invalid","server_port":443,"password":"synthetic-password"}]"#;
    let encoded = URL_SAFE_NO_PAD.encode(json);
    let (_dir, source, database) = import_fixture(&encoded, "subscription.txt");
    let summary = import_file(&database, &source).unwrap();
    assert_eq!(summary.added, 2);
    assert_eq!(summary.invalid, 0);
    assert_eq!(fs::read_to_string(source).unwrap(), encoded);
    assert_eq!(list_nodes(&database, false).unwrap().len(), 2);
}

#[test]
fn json_import_accepts_utf8_bom_without_modifying_source() {
    let json = r#"{"outbounds":[{"type":"vless","server":"bom.fixture.invalid","server_port":443,"uuid":"synthetic-id"}]}"#;
    let contents = format!("\u{feff}{json}");
    let (_dir, source, database) = import_fixture(&contents, "bom.json");
    let summary = import_file(&database, &source).unwrap();
    assert_eq!(summary.added, 1);
    assert_eq!(summary.invalid, 0);
    assert_eq!(fs::read_to_string(source).unwrap(), contents);
}

#[test]
fn single_outbound_and_json_array_profiles_import_end_to_end() {
    let fixtures = [
        (
            "single.json",
            r#"{"type":"vless","server":"single.fixture.invalid","server_port":443,"uuid":"synthetic-id"}"#,
            "single.fixture.invalid",
        ),
        (
            "array.json",
            r#"[{"type":"vless","server":"array.fixture.invalid","server_port":443,"uuid":"synthetic-id"},{"type":"trojan","server":"trojan.fixture.invalid","server_port":443,"password":"synthetic-password"}]"#,
            "array.fixture.invalid",
        ),
        (
            "xray-config-array.json",
            r#"[{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"xray-array.fixture.invalid","port":443,"users":[{"id":"synthetic-id"}]}]}}]}]"#,
            "xray-array.fixture.invalid",
        ),
    ];

    for (filename, contents, expected_server) in fixtures {
        let (_dir, source, database) = import_fixture(contents, filename);
        let summary = import_file(&database, &source).unwrap();
        assert_eq!(summary.added, if filename == "array.json" { 2 } else { 1 });
        assert_eq!(summary.invalid, 0);
        let nodes = list_nodes(&database, false).unwrap();
        assert!(nodes.iter().any(|node| node.node.server == expected_server));
    }
}

#[test]
fn sip008_shadowsocks_json_import_persists_node() {
    let json = r#"{"version":1,"servers":[{"server":"sip008.fixture.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-password","remarks":"SIP008 fixture"}]}"#;
    let (_dir, source, database) = import_fixture(json, "sip008.json");
    let summary = import_file(&database, &source).unwrap();
    assert_eq!(summary.added, 1);
    assert_eq!(summary.invalid, 0);
    let nodes = list_nodes(&database, false).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(
        nodes[0].node.protocol,
        proxyctl::domain::Protocol::Shadowsocks
    );
    assert_eq!(nodes[0].node.server, "sip008.fixture.invalid");
}

#[test]
fn sip008_plugin_is_preserved_and_checked_by_each_core_adapter() {
    let json = r#"{"servers":[{"server":"sip008-plugin.fixture.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-password","plugin":"obfs-local;obfs=http;obfs-host=cdn.fixture.invalid"}]}"#;
    let node = structured::parse_profile(json).unwrap().remove(0);
    assert_eq!(
        node.option("plugin").and_then(serde_json::Value::as_str),
        Some("obfs-local;obfs=http;obfs-host=cdn.fixture.invalid")
    );

    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        let compatibility = adapter(core).compatibility(&node);
        if core == CoreId::Xray {
            assert!(
                !compatibility.is_supported(),
                "Xray must reject Shadowsocks SIP003 plugins"
            );
            assert!(
                compatibility
                    .reason
                    .unwrap()
                    .contains("does not implement Shadowsocks SIP003 plugins")
            );
            continue;
        }
        assert!(
            compatibility.is_supported(),
            "SIP008 plugin should map for {core:?}, got {:?}",
            compatibility.reason
        );
        let generated = adapter(core).generate_config(&node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        assert!(!config.is_null());
    }
}

#[test]
fn repeat_import_reports_duplicate_instead_of_adding_another_record() {
    let yaml = "proxies:\n  - type: vless\n    server: fixture.invalid\n    port: 443\n    uuid: synthetic\n";
    let dir = tempdir().unwrap();
    let source = dir.path().join("fixture.yaml");
    let database = dir.path().join("proxyctl.redb");
    fs::write(&source, yaml).unwrap();
    let first = import_file(&database, &source).unwrap();
    let second = import_file(&database, &source).unwrap();
    assert_eq!(first.added, 1);
    assert_eq!(second.added, 0);
    assert_eq!(second.duplicates, 1);
    assert_eq!(list_nodes(&database, false).unwrap().len(), 1);
}

#[test]
fn structured_and_mihomo_imports_are_checked_against_every_adapter() {
    let sing_box = r#"{"outbounds":[{"type":"vless","server":"singbox.fixture.invalid","server_port":443,"uuid":"synthetic-id","tls":{"enabled":true,"server_name":"tls.fixture.invalid","alpn":["h2"],"insecure":false},"transport":{"type":"ws","path":"/fixture","headers":{"Host":"ws.fixture.invalid"}}}]}"#;
    let xray = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"xray.fixture.invalid","port":443,"users":[{"id":"synthetic-id"}]}]},"streamSettings":{"network":"ws","wsSettings":{"path":"/fixture","headers":{"Host":"ws.fixture.invalid"}},"security":"tls","tlsSettings":{"serverName":"tls.fixture.invalid","alpn":["h2"],"allowInsecure":false}}}]}"#;
    let mihomo_yaml = "proxies:\n  - type: vless\n    server: mihomo.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    servername: tls.fixture.invalid\n    alpn: [h2]\n    ws-opts:\n      path: /fixture\n      headers:\n        Host: ws.fixture.invalid\n";
    let nodes = [
        structured::parse_profile(sing_box).unwrap().remove(0),
        structured::parse_profile(xray).unwrap().remove(0),
        mihomo::parse_profile(mihomo_yaml).unwrap().remove(0),
    ];
    for (index, node) in nodes.iter().enumerate() {
        for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
            let compatibility = adapter(core).compatibility(node);
            assert!(
                compatibility.is_supported(),
                "fixture {index} should be compatible with {core:?}, got {:?}",
                compatibility.reason
            );
            let generated = adapter(core).generate_config(node).unwrap();
            let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
            match core {
                CoreId::SingBox => {
                    assert_eq!(
                        config["outbounds"][0]["tls"]["server_name"],
                        "tls.fixture.invalid"
                    );
                    assert_eq!(config["outbounds"][0]["transport"]["path"], "/fixture");
                    assert_eq!(
                        config["outbounds"][0]["transport"]["headers"]["Host"],
                        "ws.fixture.invalid"
                    );
                }
                CoreId::Xray => {
                    assert_eq!(
                        config["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"],
                        "tls.fixture.invalid"
                    );
                    assert_eq!(
                        config["outbounds"][0]["streamSettings"]["wsSettings"]["path"],
                        "/fixture"
                    );
                    assert_eq!(
                        config["outbounds"][0]["streamSettings"]["wsSettings"]["host"],
                        "ws.fixture.invalid"
                    );
                }
                CoreId::Mihomo => {
                    assert_eq!(config["proxies"][0]["servername"], "tls.fixture.invalid");
                    assert_eq!(config["proxies"][0]["ws-opts"]["path"], "/fixture");
                    assert_eq!(
                        config["proxies"][0]["ws-opts"]["headers"]["Host"],
                        "ws.fixture.invalid"
                    );
                }
                _ => unreachable!("fixture loop only covers the three legacy cores"),
            }
        }
    }
}

#[test]
fn structured_decoders_fail_closed_on_unmapped_nested_settings() {
    let sing_box = r#"{"outbounds":[{"type":"vless","server":"fixture.invalid","server_port":443,"uuid":"synthetic-id","tls":{"enabled":true,"unmapped":{"enabled":true}}}]}"#;
    let xray = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"fixture.invalid","port":443,"users":[{"id":"synthetic-id"}]}]},"streamSettings":{"network":"tcp","sockopt":{"mark":123}}}]}"#;
    let mihomo = "proxies:\n  - type: vless\n    server: fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    ws-opts:\n      path: /fixture\n      headers:\n        Host: ws.fixture.invalid\n        X-Unsupported: value\n";
    let xray_multiple_users = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"fixture.invalid","port":443,"users":[{"id":"one"},{"id":"two"}]}]}}]}"#;
    let xray_multiple_servers = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"one.fixture.invalid","port":443,"users":[{"id":"one"}]},{"address":"two.fixture.invalid","port":443,"users":[{"id":"two"}]}]}}]}"#;

    assert_eq!(structured::parse_profile(sing_box).unwrap().len(), 0);
    assert_eq!(structured::parse_profile(xray).unwrap().len(), 0);
    assert_eq!(
        structured::parse_profile(xray_multiple_users)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        structured::parse_profile(xray_multiple_servers)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(mihomo::parse_profile(mihomo).unwrap().len(), 0);
}

#[test]
fn protocol_specific_structured_fields_survive_normalization_and_adapter_generation() {
    let sing_box_ss = r#"{"outbounds":[{"type":"shadowsocks","server":"ss.fixture.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-password","plugin":"v2ray-plugin","plugin_opts":"mode=websocket;tls;host=plugin.fixture.invalid;path=/ss"}]}"#;
    let sing_box_hy2 = r#"{"outbounds":[{"type":"hysteria2","server":"hy2.fixture.invalid","server_port":443,"password":"synthetic-password","obfs":{"type":"salamander","password":"synthetic-obfs"}}]}"#;
    let mihomo_vmess = "proxies:\n  - type: vmess\n    server: vmess.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    cipher: aes-128-gcm\n    alterId: 3\n";
    let mihomo_ss = "proxies:\n  - type: ss\n    server: ss-mihomo.fixture.invalid\n    port: 8388\n    cipher: aes-128-gcm\n    password: synthetic-password\n    plugin: obfs\n    plugin-opts:\n      mode: http\n      host: obfs.fixture.invalid\n";

    let ss = structured::parse_profile(sing_box_ss).unwrap().remove(0);
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        assert!(adapter(core).compatibility(&ss).is_supported());
        let generated = adapter(core).generate_config(&ss).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        match core {
            CoreId::SingBox => assert_eq!(config["outbounds"][0]["plugin"], "v2ray-plugin"),
            CoreId::Mihomo => assert_eq!(config["proxies"][0]["plugin"], "v2ray-plugin"),
            CoreId::Xray => unreachable!(),
            _ => unreachable!("fixture loop only covers the three legacy cores"),
        }
    }
    let hy2 = structured::parse_profile(sing_box_hy2).unwrap().remove(0);
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        assert!(adapter(core).compatibility(&hy2).is_supported());
        let generated = adapter(core).generate_config(&hy2).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        match core {
            CoreId::SingBox => assert_eq!(config["outbounds"][0]["obfs"]["type"], "salamander"),
            CoreId::Mihomo => assert_eq!(config["proxies"][0]["obfs"], "salamander"),
            CoreId::Xray => unreachable!(),
            _ => unreachable!("fixture loop only covers the three legacy cores"),
        }
    }
    let vmess = mihomo::parse_profile(mihomo_vmess).unwrap().remove(0);
    assert_eq!(vmess.option("scy").unwrap(), "aes-128-gcm");
    assert_eq!(vmess.option("aid").unwrap(), "3");
    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        assert!(adapter(core).compatibility(&vmess).is_supported());
        let generated = adapter(core).generate_config(&vmess).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        match core {
            CoreId::SingBox => {
                assert_eq!(config["outbounds"][0]["alter_id"], 3);
                assert_eq!(config["outbounds"][0]["security"], "aes-128-gcm");
            }
            CoreId::Xray => {
                assert_eq!(
                    config["outbounds"][0]["settings"]["vnext"][0]["users"][0]["alterId"],
                    3
                );
                assert_eq!(
                    config["outbounds"][0]["settings"]["vnext"][0]["users"][0]["security"],
                    "aes-128-gcm"
                );
            }
            CoreId::Mihomo => {
                assert_eq!(config["proxies"][0]["alterId"], 3);
                assert_eq!(config["proxies"][0]["cipher"], "aes-128-gcm");
            }
            _ => unreachable!("fixture loop only covers the three legacy cores"),
        }
    }
    let mihomo_ss = mihomo::parse_profile(mihomo_ss).unwrap().remove(0);
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        assert!(adapter(core).compatibility(&mihomo_ss).is_supported());
        let generated = adapter(core).generate_config(&mihomo_ss).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        match core {
            CoreId::SingBox => assert_eq!(config["outbounds"][0]["plugin"], "obfs-local"),
            CoreId::Mihomo => assert_eq!(config["proxies"][0]["plugin"], "obfs"),
            CoreId::Xray => unreachable!(),
            _ => unreachable!("fixture loop only covers the three legacy cores"),
        }
    }
}

#[test]
fn sip008_plugin_import_persists_option_and_reports_per_core_support() {
    let json = r#"{"servers":[{"server":"sip008-plugin-import.fixture.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-password","plugin":"obfs-local;obfs=http;obfs-host=cdn.fixture.invalid"}]}"#;
    let (_dir, source, database) = import_fixture(json, "sip008-plugin-import.json");
    let summary = import_file(&database, &source).unwrap();

    assert_eq!(summary.added, 1);
    assert!(summary.warnings.iter().any(|warning| {
        warning
            .warning
            .developer_detail
            .as_deref()
            .unwrap_or_default()
            .contains("does not implement Shadowsocks SIP003 plugins")
    }));

    let nodes = list_nodes(&database, false).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(
        nodes[0]
            .node
            .option("plugin")
            .and_then(serde_json::Value::as_str),
        Some("obfs-local;obfs=http;obfs-host=cdn.fixture.invalid")
    );
}

#[test]
fn socks_and_http_protocols_import_and_generate_all_core_configs() {
    use proxyctl::cores::adapters::adapter;
    use proxyctl::{cores::CoreId, parser};

    let adapters = [
        adapter(CoreId::SingBox),
        adapter(CoreId::Xray),
        adapter(CoreId::Mihomo),
    ];
    for (url, protocol, expected_type) in [
        (
            "socks5://alice:secret@socks.fixture.invalid:1080#socks",
            "socks",
            "socks",
        ),
        (
            "http://alice:secret@http.fixture.invalid:8080#http",
            "http",
            "http",
        ),
    ] {
        let node = parser::parse_proxy_url(url).unwrap();
        assert_eq!(node.protocol.as_str(), protocol);
        assert_eq!(
            node.identity.as_ref().map(|value| value.expose()),
            Some("alice")
        );
        assert_eq!(
            node.secret.as_ref().map(|value| value.expose()),
            Some("secret")
        );
        for adapter in adapters {
            assert!(
                adapter.compatibility(&node).is_supported(),
                "{}",
                adapter.core()
            );
            let generated = adapter.generate_config(&node).unwrap();
            let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
            let outbound = if adapter.core() == CoreId::Mihomo {
                &config["proxies"][0]
            } else {
                &config["outbounds"][0]
            };
            if adapter.core() == CoreId::Xray {
                assert_eq!(outbound["protocol"], expected_type);
                assert_eq!(
                    outbound["settings"]["servers"][0]["users"][0]["user"],
                    "alice"
                );
                assert_eq!(
                    outbound["settings"]["servers"][0]["users"][0]["pass"],
                    "secret"
                );
            } else {
                assert_eq!(
                    outbound["type"],
                    if adapter.core() == CoreId::Mihomo && expected_type == "socks" {
                        "socks5"
                    } else {
                        expected_type
                    }
                );
                assert_eq!(outbound["username"], "alice");
                assert_eq!(outbound["password"], "secret");
            }
        }
    }

    let sing_box = r#"{"outbounds":[{"type":"socks","tag":"sb-socks","server":"sb.fixture.invalid","server_port":1080,"username":"sb-user","password":"sb-pass"},{"type":"http","tag":"sb-http","server":"sb-http.fixture.invalid","server_port":8080,"username":"http-user","password":"http-pass"}]}"#;
    let nodes = parser::structured::parse_profile(sing_box).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].protocol.as_str(), "socks");
    assert_eq!(nodes[1].protocol.as_str(), "http");

    let mihomo = "proxies:\n  - name: socks-node\n    type: socks5\n    server: socks-yaml.fixture.invalid\n    port: 1080\n    username: yaml-user\n    password: yaml-pass\n  - name: http-node\n    type: http\n    server: http-yaml.fixture.invalid\n    port: 8080\n    username: yaml-user\n    password: yaml-pass\n";
    let nodes = parser::mihomo::parse_profile(mihomo).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].protocol.as_str(), "socks");
    assert_eq!(nodes[1].protocol.as_str(), "http");
}

#[test]
fn tuic_uri_and_native_imports_generate_supported_core_configs() {
    use proxyctl::{domain::Protocol, parser::parse_proxy_url};
    let uri = "tuic://11111111-1111-4111-8111-111111111111:synthetic-password@tuic.fixture.invalid:443?congestion_control=bbr&udp_relay_mode=native&zero_rtt_handshake=true&heartbeat=8&disable_sni=true&alpn=h3#tuic-fixture";
    let node = parse_proxy_url(uri).unwrap();
    assert_eq!(node.protocol, Protocol::Tuic);
    assert_eq!(
        node.identity.as_ref().unwrap().expose(),
        "11111111-1111-4111-8111-111111111111"
    );
    assert_eq!(node.secret.as_ref().unwrap().expose(), "synthetic-password");
    assert!(
        adapter(CoreId::Xray).compatibility(&node).status
            == proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        let compatibility = adapter(core).compatibility(&node);
        assert!(
            compatibility.is_supported(),
            "{core:?}: {:?}",
            compatibility.reason
        );
        let generated = adapter(core).generate_config(&node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        let proxy = if core == CoreId::SingBox {
            &config["outbounds"][0]
        } else {
            &config["proxies"][0]
        };
        assert_eq!(proxy["uuid"], "11111111-1111-4111-8111-111111111111");
        assert_eq!(proxy["password"], "synthetic-password");
        let alpn = if core == CoreId::SingBox {
            &proxy["tls"]["alpn"][0]
        } else {
            &proxy["alpn"][0]
        };
        assert_eq!(alpn, "h3");
    }
}

#[test]
fn tuic_native_singbox_and_mihomo_import_preserve_credentials_and_options() {
    let sing_box = r#"{"outbounds":[{"type":"tuic","tag":"tuic-sb","server":"sb.fixture.invalid","server_port":443,"uuid":"synthetic-uuid","password":"synthetic-password","congestion_control":"bbr","udp_relay_mode":"native","zero_rtt_handshake":true,"heartbeat":"8s","tls":{"enabled":true,"server_name":"tls.fixture.invalid","alpn":["h3"],"disable_sni":true}}]}"#;
    let node = structured::parse_profile(sing_box).unwrap().remove(0);
    assert_eq!(node.protocol, proxyctl::domain::Protocol::Tuic);
    assert_eq!(node.option("congestion_control").unwrap(), "bbr");
    assert_eq!(node.option("udp_relay_mode").unwrap(), "native");
    assert_eq!(node.option("zero_rtt_handshake").unwrap(), "true");
    let generated = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["outbounds"][0]["zero_rtt_handshake"], true);
    assert_eq!(config["outbounds"][0]["heartbeat"], "8s");
    assert_eq!(config["outbounds"][0]["tls"]["disable_sni"], true);

    let mihomo = "proxies:\n  - name: tuic-yaml\n    type: tuic\n    server: mihomo-tuic.fixture.invalid\n    port: 443\n    uuid: synthetic-uuid\n    password: synthetic-password\n    congestion-controller: bbr\n    udp-relay-mode: native\n    heartbeat-interval: 8\n    alpn: [h3]\n";
    let parsed = mihomo::parse_profile(mihomo).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, proxyctl::domain::Protocol::Tuic);
    assert_eq!(parsed[0].option("congestion_control").unwrap(), "bbr");
    let generated = adapter(CoreId::Mihomo).generate_config(&parsed[0]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["congestion-controller"], "bbr");
    assert_eq!(config["proxies"][0]["udp-relay-mode"], "native");
}

#[test]
fn anytls_uri_and_native_imports_generate_supported_core_configs() {
    use proxyctl::{domain::Protocol, parser::parse_proxy_url};
    let uri = "anytls://synthetic-password@anytls.fixture.invalid:443?sni=tls.fixture.invalid&alpn=h2&idle_session_check_interval=30&idle_session_timeout=60&min_idle_session=2#anytls-fixture";
    let node = parse_proxy_url(uri).unwrap();
    assert_eq!(node.protocol, Protocol::AnyTls);
    assert_eq!(node.secret.as_ref().unwrap().expose(), "synthetic-password");
    assert!(
        adapter(CoreId::Xray).compatibility(&node).status
            == proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        let compatibility = adapter(core).compatibility(&node);
        assert!(
            compatibility.is_supported(),
            "{core:?}: {:?}",
            compatibility.reason
        );
        let generated = adapter(core).generate_config(&node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        let proxy = if core == CoreId::SingBox {
            &config["outbounds"][0]
        } else {
            &config["proxies"][0]
        };
        assert_eq!(proxy["password"], "synthetic-password");
        assert_eq!(
            proxy["sni"]
                .as_str()
                .or(proxy["servername"].as_str())
                .or(proxy["tls"]["server_name"].as_str()),
            Some("tls.fixture.invalid")
        );
    }
}

#[test]
fn anytls_native_singbox_and_mihomo_import_preserve_session_options() {
    let sing_box = r#"{"outbounds":[{"type":"anytls","tag":"anytls-sb","server":"sb-anytls.fixture.invalid","server_port":443,"password":"synthetic-password","idle_session_check_interval":"30s","idle_session_timeout":"60s","min_idle_session":2,"tls":{"enabled":true,"server_name":"tls.fixture.invalid","alpn":["h2"]}}]}"#;
    let node = structured::parse_profile(sing_box).unwrap().remove(0);
    assert_eq!(node.protocol, proxyctl::domain::Protocol::AnyTls);
    assert_eq!(node.option("idle_session_check_interval").unwrap(), "30s");
    let generated = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["outbounds"][0]["idle_session_check_interval"], "30s");
    assert_eq!(config["outbounds"][0]["min_idle_session"], 2);

    let mihomo = "proxies:\n  - name: anytls-yaml\n    type: anytls\n    server: mihomo-anytls.fixture.invalid\n    port: 443\n    password: synthetic-password\n    sni: tls.fixture.invalid\n    alpn: [h2]\n    idle-session-check-interval: 30s\n    idle-session-timeout: 60s\n    min-idle-session: 2\n";
    let parsed = mihomo::parse_profile(mihomo).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, proxyctl::domain::Protocol::AnyTls);
    assert_eq!(
        parsed[0].option("idle_session_check_interval").unwrap(),
        "30s"
    );
    let generated = adapter(CoreId::Mihomo).generate_config(&parsed[0]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["idle-session-check-interval"], "30s");
    assert_eq!(config["proxies"][0]["min-idle-session"], 2);
}

#[test]
fn hysteria_v1_uri_and_native_imports_generate_supported_core_configs() {
    use proxyctl::{domain::Protocol, parser::parse_proxy_url};
    let uri = "hysteria://hysteria.fixture.invalid:443?auth=synthetic-auth&peer=tls.fixture.invalid&upmbps=100&downmbps=200&obfs=synthetic-obfs&alpn=hysteria";
    let node = parse_proxy_url(uri).unwrap();
    assert_eq!(node.protocol, Protocol::Hysteria);
    assert_eq!(node.secret.as_ref().unwrap().expose(), "synthetic-auth");
    assert_eq!(node.option("up_mbps").unwrap(), "100");
    assert_eq!(node.option("sni").unwrap(), "tls.fixture.invalid");
    let xray_compatibility = adapter(CoreId::Xray).compatibility(&node);
    assert_eq!(
        xray_compatibility.status,
        proxyctl::cores::adapters::CompatibilityStatus::Unsupported,
        "{:?}",
        xray_compatibility.reason
    );
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        let compatibility = adapter(core).compatibility(&node);
        assert!(
            compatibility.is_supported(),
            "{core:?}: {:?}",
            compatibility.reason
        );
        let generated = adapter(core).generate_config(&node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        let proxy = if core == CoreId::SingBox {
            &config["outbounds"][0]
        } else {
            &config["proxies"][0]
        };
        let auth_key = if core == CoreId::SingBox {
            "auth_str"
        } else {
            "auth"
        };
        assert_eq!(proxy[auth_key], "synthetic-auth");
        let up_key = if core == CoreId::SingBox {
            "up_mbps"
        } else {
            "up"
        };
        let expected_up = if core == CoreId::SingBox {
            serde_json::json!(100)
        } else {
            // Mihomo's Hysteria schema represents bandwidth as a string.
            serde_json::json!("100")
        };
        assert_eq!(proxy[up_key], expected_up);
    }
}

#[test]
fn hysteria_v1_native_singbox_and_mihomo_import_preserve_options() {
    let sing_box = r#"{"outbounds":[{"type":"hysteria","tag":"hysteria-sb","server":"sb-hysteria.fixture.invalid","server_port":443,"auth_str":"synthetic-auth","up_mbps":100,"down_mbps":200,"obfs":"synthetic-obfs","recv_window_conn":8388608,"disable_mtu_discovery":true,"tls":{"enabled":true,"server_name":"tls.fixture.invalid","alpn":["hysteria"]}}]}"#;
    let node = structured::parse_profile(sing_box).unwrap().remove(0);
    assert_eq!(node.protocol, proxyctl::domain::Protocol::Hysteria);
    assert_eq!(node.secret.as_ref().unwrap().expose(), "synthetic-auth");
    assert_eq!(node.option("up_mbps").unwrap(), "100");
    let generated = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["outbounds"][0]["up_mbps"], 100);
    assert_eq!(config["outbounds"][0]["disable_mtu_discovery"], true);

    let mihomo = "proxies:\n  - name: hysteria-yaml\n    type: hysteria\n    server: mihomo-hysteria.fixture.invalid\n    port: 443\n    auth: synthetic-auth\n    up: "100"\n    down: "200"\n    obfs: synthetic-obfs\n    recv-window-conn: 8388608\n    disable-mtu-discovery: true\n    sni: tls.fixture.invalid\n    alpn: [hysteria]\n";
    let parsed = mihomo::parse_profile(mihomo).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, proxyctl::domain::Protocol::Hysteria);
    assert_eq!(parsed[0].option("up_mbps").unwrap(), "100");
    let generated = adapter(CoreId::Mihomo).generate_config(&parsed[0]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["up"], 100);
    assert_eq!(config["proxies"][0]["disable-mtu-discovery"], true);
}

#[test]
fn shadowsocksr_uri_and_mihomo_yaml_import_generate_mihomo_config() {
    use base64::{Engine as _, engine::general_purpose};
    use proxyctl::{domain::Protocol, parser::parse_proxy_url};
    let password = general_purpose::STANDARD_NO_PAD.encode("synthetic-ssr-password");
    let params = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(
            "remarks",
            &general_purpose::STANDARD_NO_PAD.encode("SSR fixture"),
        )
        .append_pair(
            "obfsparam",
            &general_purpose::STANDARD_NO_PAD.encode("front.fixture.invalid"),
        )
        .append_pair(
            "protoparam",
            &general_purpose::STANDARD_NO_PAD.encode("protocol.fixture"),
        )
        .append_pair("udp", "1")
        .append_pair("uot", "1")
        .finish();
    let payload = format!("ssr.fixture.invalid:8388:origin:aes-128-ctr:plain:{password}/?{params}");
    let uri = format!("ssr://{}", general_purpose::URL_SAFE_NO_PAD.encode(payload));
    let node = parse_proxy_url(&uri).unwrap();
    assert_eq!(node.protocol, Protocol::ShadowsocksR);
    assert_eq!(node.name.as_deref(), Some("SSR fixture"));
    assert_eq!(node.identity.as_ref().unwrap().expose(), "aes-128-ctr");
    assert_eq!(
        node.secret.as_ref().unwrap().expose(),
        "synthetic-ssr-password"
    );
    for core in [CoreId::SingBox, CoreId::Xray] {
        assert_eq!(
            adapter(core).compatibility(&node).status,
            proxyctl::cores::adapters::CompatibilityStatus::Unsupported
        );
    }
    let generated = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["type"], "ssr");
    assert_eq!(config["proxies"][0]["protocol"], "origin");
    assert_eq!(config["proxies"][0]["obfs-param"], "front.fixture.invalid");
    assert_eq!(config["proxies"][0]["udp"], true);

    let mihomo = "proxies:\n  - name: ssr-yaml\n    type: ssr\n    server: mihomo-ssr.fixture.invalid\n    port: 8388\n    cipher: aes-128-ctr\n    password: synthetic-ssr-password\n    protocol: origin\n    obfs: plain\n    protocol-param: protocol.fixture\n    obfs-param: front.fixture.invalid\n    udp: true\n    uot: true\n";
    let parsed = mihomo::parse_profile(mihomo).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, Protocol::ShadowsocksR);
    let generated = adapter(CoreId::Mihomo).generate_config(&parsed[0]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["protocol-param"], "protocol.fixture");
    assert_eq!(config["proxies"][0]["uot"], true);
}

#[test]
fn generic_client_url_protocols_are_retained_but_never_claim_core_support() {
    use proxyctl::{cores::adapters::CompatibilityStatus, parser::parse_proxy_url};

    let links = [
        "shadowtls://synthetic-user:synthetic-password@shadow.fixture.invalid:443",
        "openconnect://synthetic-user:synthetic-password@oc.fixture.invalid:443",
        "dnstt://synthetic-user:synthetic-password@dnstt.fixture.invalid:443",
        "vaydns://synthetic-user:synthetic-password@vay.fixture.invalid:443",
        "masterdns://synthetic-user:synthetic-password@master.fixture.invalid:443",
        "pingtunnel://synthetic-user:synthetic-password@ping.fixture.invalid:443",
        "chain://synthetic-user:synthetic-password@chain.fixture.invalid:443",
    ];
    for link in links {
        let node = parse_proxy_url(link).unwrap_or_else(|error| panic!("{link}: {error:?}"));
        for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
            assert_eq!(
                adapter(core).compatibility(&node).status,
                CompatibilityStatus::Unsupported,
                "{core:?} unexpectedly accepted {link}"
            );
        }
    }
}

#[test]
fn naiveproxy_uri_and_native_imports_generate_supported_core_configs() {
    use proxyctl::{domain::Protocol, parser::parse_proxy_url};
    let uri = "naive+https://fixture-user:synthetic-password@naive.fixture.invalid:443?sni=tls.fixture.invalid&alpn=h2";
    let node = parse_proxy_url(uri).unwrap();
    assert_eq!(node.protocol, Protocol::Naive);
    assert_eq!(node.identity.as_ref().unwrap().expose(), "fixture-user");
    assert_eq!(node.secret.as_ref().unwrap().expose(), "synthetic-password");
    let xray = adapter(CoreId::Xray).compatibility(&node);
    assert_eq!(
        xray.status,
        proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );
    let compatibility = adapter(CoreId::SingBox).compatibility(&node);
    assert!(compatibility.is_supported(), "{:?}", compatibility.reason);
    let generated = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["outbounds"][0]["username"], "fixture-user");
    assert_eq!(config["outbounds"][0]["password"], "synthetic-password");
    assert_eq!(
        adapter(CoreId::Mihomo).compatibility(&node).status,
        proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );
    let naive_quic =
        parse_proxy_url("naive+quic://fixture-user:synthetic-password@naive.fixture.invalid:443")
            .unwrap();
    assert_eq!(
        adapter(CoreId::SingBox).compatibility(&naive_quic).status,
        proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );

    let sing_box = r#"{"outbounds":[{"type":"naive","tag":"naive-sb","server":"sb-naive.fixture.invalid","server_port":443,"username":"fixture-user","password":"synthetic-password","tls":{"enabled":true,"server_name":"tls.fixture.invalid","alpn":["h2"]}}]}"#;
    let parsed = structured::parse_profile(sing_box).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, Protocol::Naive);
    let mihomo = "proxies:\n  - name: naive-yaml\n    type: naive\n    server: mihomo-naive.fixture.invalid\n    port: 443\n    username: fixture-user\n    password: synthetic-password\n    sni: tls.fixture.invalid\n    alpn: [h2]\n";
    let parsed = mihomo::parse_profile_detailed(mihomo).unwrap();
    assert!(parsed.nodes.is_empty());
    assert_eq!(parsed.skipped.len(), 1);
    assert!(
        parsed.skipped[0]
            .reason
            .contains("do not support this proxy type")
    );
}

#[test]
fn wireguard_uri_and_native_imports_generate_supported_core_configs() {
    use base64::{Engine as _, engine::general_purpose};
    use proxyctl::{domain::Protocol, parser::parse_proxy_url};
    let private_key = general_purpose::STANDARD.encode([1_u8; 32]);
    let public_key = general_purpose::STANDARD.encode([2_u8; 32]);
    let preshared_key = general_purpose::STANDARD.encode([3_u8; 32]);
    let uri = format!(
        "wireguard://{private_key}@wg.fixture.invalid:51820?publickey={public_key}&address=10.0.0.2%2F32%2Cfd00%3A%3A2%2F128&presharedkey={preshared_key}&mtu=1280&reserved=1%2C2%2C3&keepalive=25&udp=true"
    );
    let node = parse_proxy_url(&uri).unwrap();
    assert_eq!(node.protocol, Protocol::WireGuard);
    assert_eq!(node.identity.as_ref().unwrap().expose(), public_key);
    assert_eq!(node.secret.as_ref().unwrap().expose(), private_key);
    assert_eq!(
        node.option("local_address").unwrap(),
        "10.0.0.2/32,fd00::2/128"
    );
    assert_eq!(node.option("reserved").unwrap(), "1,2,3");
    assert_eq!(
        adapter(CoreId::Xray).compatibility(&node).status,
        proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        let compatibility = adapter(core).compatibility(&node);
        assert!(
            compatibility.is_supported(),
            "{core:?}: {:?}",
            compatibility.reason
        );
        let generated = adapter(core).generate_config(&node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        let proxy = if core == CoreId::SingBox {
            &config["outbounds"][0]
        } else {
            &config["proxies"][0]
        };
        let private_field = if core == CoreId::SingBox {
            "private_key"
        } else {
            "private-key"
        };
        let public_field = if core == CoreId::SingBox {
            "peer_public_key"
        } else {
            "public-key"
        };
        assert_eq!(proxy[private_field], private_key);
        assert_eq!(proxy[public_field], public_key);
    }

    let sing_box = format!(
        r#"{{"outbounds":[{{"type":"wireguard","tag":"wg-sb","server":"sb-wg.fixture.invalid","server_port":51820,"private_key":"{private_key}","peer_public_key":"{public_key}","pre_shared_key":"{preshared_key}","local_address":["10.0.0.2/32","fd00::2/128"],"mtu":1280,"reserved":[1,2,3],"persistent_keepalive_interval":25,"workers":2}}]}}"#
    );
    let parsed = structured::parse_profile(&sing_box).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, Protocol::WireGuard);
    assert_eq!(
        parsed[0].option("local_address").unwrap(),
        "10.0.0.2/32,fd00::2/128"
    );
    let generated = adapter(CoreId::SingBox)
        .generate_config(&parsed[0])
        .unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(
        config["outbounds"][0]["reserved"],
        serde_json::json!([1, 2, 3])
    );

    let mihomo = format!(
        "proxies:\n  - name: wg-yaml\n    type: wireguard\n    server: mihomo-wg.fixture.invalid\n    port: 51820\n    private-key: {private_key}\n    public-key: {public_key}\n    pre-shared-key: {preshared_key}\n    ip: 10.0.0.2/32\n    ipv6: fd00::2/128\n    mtu: 1280\n    reserved: [1, 2, 3]\n    persistent-keepalive: 25\n    udp: true\n"
    );
    let parsed = mihomo::parse_profile(&mihomo).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, Protocol::WireGuard);
    assert_eq!(
        parsed[0].option("local_address").unwrap(),
        "10.0.0.2/32,fd00::2/128"
    );
    let generated = adapter(CoreId::Mihomo).generate_config(&parsed[0]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(
        config["proxies"][0]["reserved"],
        serde_json::json!([1, 2, 3])
    );
    assert_eq!(config["proxies"][0]["persistent-keepalive"], 25);
}

#[test]
fn wireguard_core_specific_options_are_rejected_instead_of_dropped() {
    use base64::{Engine as _, engine::general_purpose};
    use proxyctl::{domain::Protocol, parser::parse_proxy_url};
    let private_key = general_purpose::STANDARD.encode([6_u8; 32]);
    let public_key = general_purpose::STANDARD.encode([7_u8; 32]);
    let prefix = format!(
        "wireguard://{private_key}@wg.fixture.invalid:51820?publickey={public_key}&address=10.0.0.2%2F32"
    );
    let udp_disabled = parse_proxy_url(&format!("{prefix}&udp=false")).unwrap();
    assert_eq!(udp_disabled.protocol, Protocol::WireGuard);
    assert_eq!(
        adapter(CoreId::SingBox).compatibility(&udp_disabled).status,
        proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );
    assert!(
        adapter(CoreId::Mihomo)
            .compatibility(&udp_disabled)
            .is_supported()
    );

    let workers = parse_proxy_url(&format!("{prefix}&workers=4")).unwrap();
    assert!(
        adapter(CoreId::SingBox)
            .compatibility(&workers)
            .is_supported()
    );
    assert_eq!(
        adapter(CoreId::Mihomo).compatibility(&workers).status,
        proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );

    let multiple_ipv4 = parse_proxy_url(&format!("wireguard://{private_key}@wg.fixture.invalid:51820?publickey={public_key}&address=10.0.0.2%2F32%2C10.0.0.3%2F32")).unwrap();
    assert!(
        adapter(CoreId::SingBox)
            .compatibility(&multiple_ipv4)
            .is_supported()
    );
    assert_eq!(
        adapter(CoreId::Mihomo).compatibility(&multiple_ipv4).status,
        proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );
}

#[test]
fn juicity_uri_and_native_imports_generate_supported_core_configs() {
    use proxyctl::{domain::Protocol, parser::parse_proxy_url};
    let uri = "juicity://11111111-1111-4111-8111-111111111111:synthetic-password@juicity.fixture.invalid:443?sni=tls.fixture.invalid&alpn=h3&congestion_control=bbr";
    let node = parse_proxy_url(uri).unwrap();
    assert_eq!(node.protocol, Protocol::Juicity);
    assert_eq!(
        node.identity.as_ref().unwrap().expose(),
        "11111111-1111-4111-8111-111111111111"
    );
    assert_eq!(node.secret.as_ref().unwrap().expose(), "synthetic-password");
    assert_eq!(
        adapter(CoreId::Xray).compatibility(&node).status,
        proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );
    let compatibility = adapter(CoreId::SingBox).compatibility(&node);
    assert!(compatibility.is_supported(), "{:?}", compatibility.reason);
    let generated = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(
        config["outbounds"][0]["uuid"],
        "11111111-1111-4111-8111-111111111111"
    );
    assert_eq!(config["outbounds"][0]["password"], "synthetic-password");
    assert_eq!(
        adapter(CoreId::Mihomo).compatibility(&node).status,
        proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );

    let sing_box = r#"{"outbounds":[{"type":"juicity","tag":"juicity-sb","server":"sb-juicity.fixture.invalid","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111","password":"synthetic-password","congestion_control":"bbr","tls":{"enabled":true,"server_name":"tls.fixture.invalid","alpn":["h3"]}}]}"#;
    let parsed = structured::parse_profile(sing_box).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, Protocol::Juicity);
    let mihomo = "proxies:\n  - name: juicity-yaml\n    type: juicity\n    server: mihomo-juicity.fixture.invalid\n    port: 443\n    uuid: 11111111-1111-4111-8111-111111111111\n    password: synthetic-password\n    congestion-controller: bbr\n    sni: tls.fixture.invalid\n    alpn: [h3]\n";
    let parsed = mihomo::parse_profile_detailed(mihomo).unwrap();
    assert!(parsed.nodes.is_empty());
    assert_eq!(parsed.skipped.len(), 1);
    assert!(
        parsed.skipped[0]
            .reason
            .contains("do not support this proxy type")
    );
}

#[test]
fn snell_native_imports_preserve_version_auth_and_obfuscation() {
    let mihomo_yaml = r#"proxies:
  - name: snell-v4
    type: snell
    server: snell.fixture.invalid
    port: 44046
    psk: synthetic-snell-psk
    version: 4
    reuse: true
    obfs-opts:
      mode: http
      host: obfs.fixture.invalid
"#;
    let mihomo_nodes = mihomo::parse_profile(mihomo_yaml).unwrap();
    assert_eq!(mihomo_nodes.len(), 1);
    let node = &mihomo_nodes[0];
    assert_eq!(node.protocol, proxyctl::domain::Protocol::Snell);
    assert_eq!(
        node.secret.as_ref().unwrap().expose(),
        "synthetic-snell-psk"
    );
    assert_eq!(node.options.get("version").map(String::as_str), Some("4"));
    assert_eq!(
        node.options.get("obfs_mode").map(String::as_str),
        Some("http")
    );
    assert_eq!(
        node.options.get("obfs_host").map(String::as_str),
        Some("obfs.fixture.invalid")
    );
    assert!(adapter(CoreId::SingBox).compatibility(node).is_supported());
    assert!(
        adapter(CoreId::Mihomo).compatibility(node).is_supported(),
        "{:?}",
        adapter(CoreId::Mihomo).compatibility(node)
    );
    assert!(!adapter(CoreId::Xray).compatibility(node).is_supported());
    let sing_box = adapter(CoreId::SingBox).generate_config(node).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&sing_box.content).unwrap();
    let outbound = &config["outbounds"][0];
    assert_eq!(outbound["type"], "snell");
    assert_eq!(outbound["version"], 4);
    assert_eq!(outbound["psk"], "synthetic-snell-psk");
    assert_eq!(outbound["obfs_mode"], "http");
    let mihomo = adapter(CoreId::Mihomo).generate_config(node).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&mihomo.content).unwrap();
    assert_eq!(config["proxies"][0]["type"], "snell");
    assert_eq!(
        config["proxies"][0]["obfs-opts"]["host"],
        "obfs.fixture.invalid"
    );

    let sing_box_json = r#"{"outbounds":[{"type":"snell","tag":"snell-json","server":"snell-json.fixture.invalid","server_port":44046,"version":6,"psk":"123456789012","userkey":"synthetic-userkey","mode":"default"}]}"#;
    let parsed = structured::parse_profile(sing_box_json).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, proxyctl::domain::Protocol::Snell);
    assert_eq!(
        parsed[0].options.get("version").map(String::as_str),
        Some("6")
    );
    assert_eq!(
        parsed[0].options.get("snell_mode").map(String::as_str),
        Some("default")
    );
}

#[test]
fn mihomo_mieru_trusttunnel_and_masque_import_and_generate_without_cross_core_claims() {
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
    private-key: MHcCAQEEIAtEn1+r3JpXj3uNIKEJXrCoIURR47R9rmCye+SlaS8OoAoGCCqGSM49AwEHoUQDQgAEBjAyjRi7Hl4LN3F470E/XF/BEjP8nYN+hKyZ+rupULat/WLQSQCVZ3KBcP8pDKbrfXg4ncxd4ZJksc9VrLabYg==
    public-key: MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEBjAyjRi7Hl4LN3F470E/XF/BEjP8nYN+hKyZ+rupULat/WLQSQCVZ3KBcP8pDKbrfXg4ncxd4ZJksc9VrLabYg==
    ip: 10.0.0.2/32
    ipv6: fd00::2/128
    mtu: 1280
    udp: true
"#;
    let nodes = mihomo::parse_profile(yaml).unwrap();
    assert_eq!(nodes.len(), 3);
    for (node, protocol) in nodes.iter().zip([
        proxyctl::domain::Protocol::Mieru,
        proxyctl::domain::Protocol::TrustTunnel,
        proxyctl::domain::Protocol::Masque,
    ]) {
        assert_eq!(node.protocol, protocol);
        assert!(
            adapter(CoreId::Mihomo).compatibility(node).is_supported(),
            "{:?}",
            adapter(CoreId::Mihomo).compatibility(node)
        );
        assert!(!adapter(CoreId::SingBox).compatibility(node).is_supported());
        assert!(!adapter(CoreId::Xray).compatibility(node).is_supported());
        let generated = adapter(CoreId::Mihomo).generate_config(node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        assert_eq!(config["proxies"][0]["type"], protocol.as_str());
    }
    let generated = adapter(CoreId::Mihomo).generate_config(&nodes[0]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["port-range"], "2090-2099");
    assert!(config["proxies"][0].get("port").is_none());
    let generated = adapter(CoreId::Mihomo).generate_config(&nodes[1]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["quic"], true);
    assert_eq!(config["proxies"][0]["alpn"][0], "h3");
    let generated = adapter(CoreId::Mihomo).generate_config(&nodes[2]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(
        config["proxies"][0]["private-key"],
        "MHcCAQEEIAtEn1+r3JpXj3uNIKEJXrCoIURR47R9rmCye+SlaS8OoAoGCCqGSM49AwEHoUQDQgAEBjAyjRi7Hl4LN3F470E/XF/BEjP8nYN+hKyZ+rupULat/WLQSQCVZ3KBcP8pDKbrfXg4ncxd4ZJksc9VrLabYg=="
    );
    assert_eq!(
        config["proxies"][0]["public-key"],
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEBjAyjRi7Hl4LN3F470E/XF/BEjP8nYN+hKyZ+rupULat/WLQSQCVZ3KBcP8pDKbrfXg4ncxd4ZJksc9VrLabYg=="
    );
}

#[test]
fn mihomo_shadowquic_and_sudoku_import_and_generate_without_cross_core_claims() {
    let yaml = r#"proxies:
  - name: shadowquic
    type: shadowquic
    server: shadowquic.fixture.invalid
    port: 10443
    username: synthetic-user
    password: synthetic-password
    sni: shadowquic.fixture.invalid
    alpn: [h3]
    quic-versions: [v1, v2]
    udp-over-stream: false
    zero-rtt: false
    congestion-controller: cubic
    keep-alive-interval: 10000
  - name: sudoku
    type: sudoku
    server: sudoku.fixture.invalid
    port: 443
    key: 11111111-1111-4111-8111-111111111111
    aead-method: chacha20-poly1305
    padding-min: 2
    padding-max: 7
    table-type: prefer_ascii
    httpmask:
      disable: false
      mode: legacy
      tls: true
      host: sudoku.fixture.invalid
      path-root: /fixture
      multiplex: "off"
    enable-pure-downlink: false
"#;
    let nodes = mihomo::parse_profile(yaml).unwrap();
    assert_eq!(nodes.len(), 2);
    for (node, protocol) in nodes.iter().zip([
        proxyctl::domain::Protocol::ShadowQuic,
        proxyctl::domain::Protocol::Sudoku,
    ]) {
        assert_eq!(node.protocol, protocol);
        assert!(
            adapter(CoreId::Mihomo).compatibility(node).is_supported(),
            "{:?}",
            adapter(CoreId::Mihomo).compatibility(node)
        );
        assert!(!adapter(CoreId::SingBox).compatibility(node).is_supported());
        assert!(!adapter(CoreId::Xray).compatibility(node).is_supported());
        let generated = adapter(CoreId::Mihomo).generate_config(node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        assert_eq!(config["proxies"][0]["type"], protocol.as_str());
    }
    let generated = adapter(CoreId::Mihomo).generate_config(&nodes[0]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["quic-versions"][1], "v2");
    let generated = adapter(CoreId::Mihomo).generate_config(&nodes[1]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["httpmask"]["path-root"], "/fixture");
}

#[test]
fn openvpn_client_file_imports_all_remote_endpoints() {
    let profile = r#"client
proto udp
remote vpn-a.fixture.invalid 1194 udp
remote vpn-b.fixture.invalid 443 tcp-client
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
"#;
    let (_dir, source, database) = import_fixture(profile, "client.ovpn");
    let summary = import_file(&database, &source).unwrap();
    assert_eq!(summary.added, 2);
    assert_eq!(summary.invalid, 0);
    let nodes = list_nodes(&database, false).unwrap();
    assert_eq!(nodes.len(), 2);
    assert!(
        nodes
            .iter()
            .any(|node| node.node.server == "vpn-a.fixture.invalid" && node.node.port == 1194)
    );
    assert!(
        nodes
            .iter()
            .any(|node| node.node.server == "vpn-b.fixture.invalid" && node.node.port == 443)
    );
}

#[test]
fn openvpn_client_file_imports_inline_auth_user_pass() {
    let profile = r#"client
remote vpn-auth.fixture.invalid 443 tcp-client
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
    let (_dir, source, database) = import_fixture(profile, "client-auth.ovpn");
    let summary = import_file(&database, &source).unwrap();
    assert_eq!(summary.added, 1);
    let nodes = list_nodes(&database, false).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(
        nodes[0].node.identity.as_ref().unwrap().expose(),
        "fixture-user"
    );
    assert_eq!(
        nodes[0].node.secret.as_ref().unwrap().expose(),
        "fixture-password"
    );
}

#[test]
fn mihomo_openvpn_import_preserves_authentication_and_inline_material() {
    let yaml = r#"proxies:
  - name: openvpn-password
    type: openvpn
    server: vpn.fixture.invalid
    username: synthetic-user
    password: synthetic-password
    ca: |-
      -----BEGIN CERTIFICATE-----
      synthetic-ca
      -----END CERTIFICATE-----
    proto: udp
    data-ciphers: [AES-256-GCM, AES-128-GCM]
    tls-auth: |-
      -----BEGIN OpenVPN Static key V1-----
      synthetic-tls-auth
      -----END OpenVPN Static key V1-----
    key-direction: "1"
  - name: openvpn-certificate
    type: openvpn
    server: vpn-cert.fixture.invalid
    port: 443
    ca: |-
      -----BEGIN CERTIFICATE-----
      synthetic-ca
      -----END CERTIFICATE-----
    cert: |-
      -----BEGIN CERTIFICATE-----
      synthetic-client-cert
      -----END CERTIFICATE-----
    key: |-
      -----BEGIN PRIVATE KEY-----
      synthetic-client-key
      -----END PRIVATE KEY-----
"#;
    let nodes = mihomo::parse_profile(yaml).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].protocol, proxyctl::domain::Protocol::OpenVpn);
    assert_eq!(nodes[0].port, 1194);
    assert_eq!(nodes[1].port, 443);
    for node in &nodes {
        assert!(
            adapter(CoreId::Mihomo).compatibility(node).is_supported(),
            "{:?}",
            adapter(CoreId::Mihomo).compatibility(node)
        );
        assert!(!adapter(CoreId::SingBox).compatibility(node).is_supported());
        assert!(!adapter(CoreId::Xray).compatibility(node).is_supported());
        let generated = adapter(CoreId::Mihomo).generate_config(node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        assert_eq!(config["proxies"][0]["type"], "openvpn");
    }
    let generated = adapter(CoreId::Mihomo).generate_config(&nodes[0]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["username"], "synthetic-user");
    assert_eq!(config["proxies"][0]["data-ciphers"][0], "AES-256-GCM");
    assert_eq!(config["proxies"][0]["key-direction"], "1");
    let generated = adapter(CoreId::Mihomo).generate_config(&nodes[1]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert!(
        config["proxies"][0]["cert"]
            .as_str()
            .unwrap()
            .contains("synthetic-client-cert")
    );
    assert!(
        config["proxies"][0]["key"]
            .as_str()
            .unwrap()
            .contains("synthetic-client-key")
    );
}

#[test]
fn mihomo_known_non_node_protocols_report_specific_safe_skip_reason() {
    let yaml = r#"proxies:
  - {name: awg, type: amneziawg, server: awg.fixture.invalid, port: 51820}
  - {name: dns, type: dnstt, server: dns.fixture.invalid, port: 443}
  - {name: vay, type: vaydns, server: vay.fixture.invalid, port: 443}
  - {name: master, type: masterdns, server: master.fixture.invalid, port: 443}
  - {name: tailscale, type: tailscale}
  - {name: zero, type: zerotier}
  - {name: easy, type: easytier}
  - {name: shadow, type: shadowtls, server: shadow.fixture.invalid, port: 443}
  - {name: xdrive, type: vless, server: storage.fixture.invalid, port: 443, uuid: 11111111-1111-4111-8111-111111111131, network: xdrive}
"#;
    let parsed = mihomo::parse_profile_detailed(yaml).unwrap();
    assert!(parsed.nodes.is_empty());
    assert_eq!(parsed.skipped.len(), 9);
    for index in [0, 1, 2, 3, 7] {
        assert!(
            parsed.skipped[index]
                .reason
                .contains("do not support this proxy type"),
            "{}: {}",
            index,
            parsed.skipped[index].reason
        );
    }
    for index in [4, 5, 6] {
        assert!(
            parsed.skipped[index].reason.contains("overlay outbound"),
            "{}: {}",
            index,
            parsed.skipped[index].reason
        );
    }
    assert!(
        parsed.skipped[8]
            .reason
            .contains("XDRIVE requires VLESS Encryption, Mux")
    );
}

#[test]
fn mihomo_tls_extension_maps_reject_invalid_or_unknown_fields() {
    let yaml = r#"proxies:
  - name: bad-shadow-version
    type: vless
    server: bad-shadow.fixture.invalid
    port: 443
    uuid: 11111111-1111-4111-8111-111111111121
    tls: true
    shadow-tls-opts:
      version: 4
      password: synthetic-password
  - name: bad-restls-hint
    type: trojan
    server: bad-restls.fixture.invalid
    port: 443
    password: synthetic-password
    tls: true
    restls-opts:
      password: synthetic-password
      version-hint: tls14
  - name: bad-jls-missing-user
    type: vmess
    server: bad-jls.fixture.invalid
    port: 443
    uuid: 11111111-1111-4111-8111-111111111122
    cipher: auto
    tls: true
    jls-opts:
      password: synthetic-password
"#;
    let parsed = mihomo::parse_profile_detailed(yaml).unwrap();
    assert_eq!(parsed.nodes.len(), 3);
    assert!(parsed.skipped.is_empty());
    for node in &parsed.nodes {
        let compatibility = adapter(CoreId::Mihomo).compatibility(node);
        assert!(!compatibility.is_supported());
        assert!(compatibility.reason.is_some());
    }
}

#[test]
fn mihomo_vless_vmess_trojan_tls_extensions_are_preserved_and_core_scoped() {
    let yaml = r#"proxies:
  - name: vless-shadow-tls
    type: vless
    server: vless-shadow.fixture.invalid
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    sni: www.example.invalid
    shadow-tls-opts:
      version: 3
      password: synthetic-shadow-password
  - name: trojan-restls
    type: trojan
    server: trojan-restls.fixture.invalid
    port: 443
    password: synthetic-trojan-password
    tls: true
    sni: www.example.invalid
    restls-opts:
      password: synthetic-restls-password
      version-hint: tls13
      restls-script: "300?100<1,400~100"
  - name: vmess-jls
    type: vmess
    server: vmess-jls.fixture.invalid
    port: 443
    uuid: 11111111-1111-4111-8111-111111111112
    cipher: auto
    tls: true
    sni: www.example.invalid
    jls-opts:
      username: synthetic-jls-user
      password: synthetic-jls-password
"#;
    let nodes = mihomo::parse_profile(yaml).unwrap();
    assert_eq!(nodes.len(), 3);
    for node in &nodes {
        let compatibility = adapter(CoreId::Mihomo).compatibility(node);
        assert!(compatibility.is_supported(), "{:?}", compatibility.reason);
        assert!(!adapter(CoreId::SingBox).compatibility(node).is_supported());
        assert!(!adapter(CoreId::Xray).compatibility(node).is_supported());
        let generated = adapter(CoreId::Mihomo).generate_config(node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        assert!(
            config["proxies"][0].get("shadow-tls-opts").is_some()
                || config["proxies"][0].get("restls-opts").is_some()
                || config["proxies"][0].get("jls-opts").is_some()
        );
    }
}

#[test]
fn mihomo_snell_restls_and_jls_obfuscation_are_preserved() {
    let yaml = r#"proxies:
  - name: snell-restls
    type: snell
    server: restls.fixture.invalid
    port: 44046
    psk: synthetic-psk
    version: 4
    obfs-opts:
      mode: restls
      host: www.example.invalid
      password: synthetic-restls-password
      version-hint: tls13
      restls-script: "300?100<1,400~100"
  - name: snell-jls
    type: snell
    server: jls.fixture.invalid
    port: 44046
    psk: synthetic-psk
    version: 4
    obfs-opts:
      mode: jls
      host: www.example.invalid
      username: synthetic-jls-user
      password: synthetic-jls-password
"#;
    let nodes = mihomo::parse_profile(yaml).unwrap();
    assert_eq!(nodes.len(), 2);
    for node in &nodes {
        let compatibility = adapter(CoreId::Mihomo).compatibility(node);
        assert!(compatibility.is_supported(), "{:?}", compatibility.reason);
        assert!(!adapter(CoreId::SingBox).compatibility(node).is_supported());
        assert!(!adapter(CoreId::Xray).compatibility(node).is_supported());
    }
    let restls = adapter(CoreId::Mihomo).generate_config(&nodes[0]).unwrap();
    let restls: serde_json::Value = serde_json::from_slice(&restls.content).unwrap();
    assert_eq!(restls["proxies"][0]["obfs-opts"]["version-hint"], "tls13");
    assert_eq!(
        restls["proxies"][0]["obfs-opts"]["restls-script"],
        "300?100<1,400~100"
    );
    let jls = adapter(CoreId::Mihomo).generate_config(&nodes[1]).unwrap();
    let jls: serde_json::Value = serde_json::from_slice(&jls.content).unwrap();
    assert_eq!(
        jls["proxies"][0]["obfs-opts"]["username"],
        "synthetic-jls-user"
    );
    assert_eq!(
        jls["proxies"][0]["obfs-opts"]["password"],
        "synthetic-jls-password"
    );
}

#[test]
fn mihomo_snell_shadow_tls_obfuscation_is_preserved_and_core_scoped() {
    let yaml = r#"proxies:
  - name: snell-shadow-tls
    type: snell
    server: snell-shadow.fixture.invalid
    port: 44046
    psk: synthetic-psk
    version: 4
    obfs-opts:
      mode: shadow-tls
      host: www.example.invalid
      password: synthetic-shadow-tls-password
      version: 2
      alpn: [h2, http/1.1]
"#;
    let node = mihomo::parse_profile(yaml).unwrap().remove(0);
    let mihomo = adapter(CoreId::Mihomo).compatibility(&node);
    assert!(mihomo.is_supported(), "{:?}", mihomo.reason);
    assert!(!adapter(CoreId::SingBox).compatibility(&node).is_supported());
    assert!(!adapter(CoreId::Xray).compatibility(&node).is_supported());
    let generated = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["obfs-opts"]["mode"], "shadow-tls");
    assert_eq!(
        config["proxies"][0]["obfs-opts"]["password"],
        "synthetic-shadow-tls-password"
    );
    assert_eq!(config["proxies"][0]["obfs-opts"]["version"], 2);
    assert_eq!(config["proxies"][0]["obfs-opts"]["alpn"][0], "h2");
}

#[test]
fn mihomo_shadowsocks_shadow_tls_plugin_is_preserved_and_core_scoped() {
    let yaml = r#"proxies:
  - name: ss-shadow-tls
    type: ss
    server: ss-shadow.fixture.invalid
    port: 443
    cipher: chacha20-ietf-poly1305
    password: synthetic-password
    client-fingerprint: chrome
    plugin: shadow-tls
    plugin-opts:
      host: www.example.invalid
      password: synthetic-shadow-tls-password
      version: 2
"#;
    let node = mihomo::parse_profile(yaml).unwrap().remove(0);
    assert_eq!(node.protocol, proxyctl::domain::Protocol::Shadowsocks);
    let compatibility = adapter(CoreId::Mihomo).compatibility(&node);
    assert!(compatibility.is_supported(), "{:?}", compatibility.reason);
    assert!(!adapter(CoreId::SingBox).compatibility(&node).is_supported());
    assert!(!adapter(CoreId::Xray).compatibility(&node).is_supported());
    let generated = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(config["proxies"][0]["plugin"], "shadow-tls");
    assert_eq!(
        config["proxies"][0]["plugin-opts"]["host"],
        "www.example.invalid"
    );
    assert_eq!(
        config["proxies"][0]["plugin-opts"]["password"],
        "synthetic-shadow-tls-password"
    );
    assert_eq!(config["proxies"][0]["plugin-opts"]["version"], 2);
    assert_eq!(config["proxies"][0]["client-fingerprint"], "chrome");
}

#[test]
fn mihomo_ssh_password_and_key_auth_import_without_cross_core_claims() {
    let yaml = r#"proxies:
  - name: ssh-password
    type: ssh
    server: ssh.fixture.invalid
    port: 22
    username: synthetic-user
    password: synthetic-password
    host-key-algorithms:
      - rsa-sha2-256
  - name: ssh-key
    type: ssh
    server: ssh-key.fixture.invalid
    port: 22
    username: synthetic-key-user
    private-key: /synthetic/path/id_ed25519
"#;
    let nodes = mihomo::parse_profile(yaml).unwrap();
    assert_eq!(nodes.len(), 2);
    for node in &nodes {
        assert_eq!(node.protocol, proxyctl::domain::Protocol::Ssh);
        assert!(
            adapter(CoreId::Mihomo).compatibility(node).is_supported(),
            "{:?}",
            adapter(CoreId::Mihomo).compatibility(node)
        );
        assert!(!adapter(CoreId::SingBox).compatibility(node).is_supported());
        assert!(!adapter(CoreId::Xray).compatibility(node).is_supported());
        let generated = adapter(CoreId::Mihomo).generate_config(node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        assert_eq!(config["proxies"][0]["type"], "ssh");
    }
    let password_config = adapter(CoreId::Mihomo).generate_config(&nodes[0]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&password_config.content).unwrap();
    assert_eq!(config["proxies"][0]["password"], "synthetic-password");
    assert_eq!(
        config["proxies"][0]["host-key-algorithms"][0],
        "rsa-sha2-256"
    );
    let key_config = adapter(CoreId::Mihomo).generate_config(&nodes[1]).unwrap();
    let config: serde_json::Value = serde_json::from_slice(&key_config.content).unwrap();
    assert_eq!(
        config["proxies"][0]["private-key"],
        "/synthetic/path/id_ed25519"
    );
}
