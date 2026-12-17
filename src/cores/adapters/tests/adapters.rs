use super::*;

#[test]
fn compatibility_status_matrix_covers_all_adapters_with_sanitized_inputs() {
    let cases = [
        (
            "vless://11111111-1111-4111-8111-111111111111@example.com:443",
            [
                CompatibilityStatus::Supported,
                CompatibilityStatus::Supported,
                CompatibilityStatus::Supported,
            ],
        ),
        (
            "hysteria2://synthetic-secret@example.com:443",
            [
                CompatibilityStatus::Supported,
                CompatibilityStatus::Unsupported,
                CompatibilityStatus::Supported,
            ],
        ),
        (
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?sni=first-value&sni=second-value",
            [
                CompatibilityStatus::Invalid,
                CompatibilityStatus::Invalid,
                CompatibilityStatus::Invalid,
            ],
        ),
    ];
    let cores = [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo];

    for (url, expected_statuses) in cases {
        let node = parse_proxy_url(url).unwrap();
        for (core, expected) in cores.into_iter().zip(expected_statuses) {
            let compatibility = adapter(core).compatibility(&node);
            assert_eq!(
                compatibility.status, expected,
                "{core} compatibility for {}",
                node.protocol
            );
            if let Some(reason) = compatibility.reason {
                assert!(!reason.contains("synthetic-secret"));
                assert!(!reason.contains("first-value"));
                assert!(!reason.contains("second-value"));
            }
        }
    }
}

#[test]
fn compatibility_diagnostics_do_not_echo_user_controlled_option_names_or_values() {
    let unknown = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?secret-option-name=secret-option-value",
    )
    .unwrap();
    let compatibility = adapter(CoreId::SingBox).compatibility(&unknown);
    assert_eq!(compatibility.status, CompatibilityStatus::Unsupported);
    let reason = compatibility.reason.unwrap();
    assert!(reason.contains("option is not supported"));
    assert!(!reason.contains("secret-option-name"));
    assert!(!reason.contains("secret-option-value"));

    let repeated = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?sni=first-secret-value&sni=second-secret-value",
    )
    .unwrap();
    let compatibility = adapter(CoreId::SingBox).compatibility(&repeated);
    assert_eq!(compatibility.status, CompatibilityStatus::Invalid);
    let reason = compatibility.reason.unwrap();
    assert!(reason.contains("option is repeated"));
    assert!(!reason.contains("first-secret-value"));
    assert!(!reason.contains("second-secret-value"));
}

#[test]
fn naiveproxy_compatibility_reason_does_not_echo_transport_values() {
    let node =
        parse_proxy_url("naive://user:password@example.com:443?transport=secret-transport-value")
            .unwrap();

    let compatibility = adapter(CoreId::SingBox).compatibility(&node);
    assert_eq!(compatibility.status, CompatibilityStatus::Unsupported);
    let reason = compatibility.reason.unwrap();
    assert!(reason.contains("NaiveProxy transport"));
    assert!(!reason.contains("secret-transport-value"));
    assert!(!reason.contains("password"));
}

#[test]
fn vmess_numeric_alter_id_is_preserved_and_validated() {
    use base64::{Engine as _, engine::general_purpose};

    let valid = general_purpose::STANDARD.encode(
        br#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","aid":7}"#,
    );
    let node = parse_proxy_url(&format!("vmess://{valid}")).unwrap();
    let generated = adapter(CoreId::Xray).generate_config(&node).unwrap();
    let document: Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(
        document["outbounds"][0]["settings"]["vnext"][0]["users"][0]["alterId"],
        7
    );

    let invalid = general_purpose::STANDARD.encode(
        br#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","aid":-1}"#,
    );
    let node = parse_proxy_url(&format!("vmess://{invalid}")).unwrap();
    assert_eq!(
        adapter(CoreId::Xray).compatibility(&node).status,
        CompatibilityStatus::Invalid
    );
}

#[test]
fn all_adapters_generate_a_native_document_for_basic_vless() {
    let node =
        parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@example.com:443").unwrap();
    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        let adapter = adapter(core);
        assert!(adapter.compatibility(&node).is_supported(), "{core}");
        let generated = adapter.generate_config(&node).unwrap();
        let document: Value = serde_json::from_slice(&generated.content).unwrap();
        assert!(document.is_object());
    }
}

#[test]
fn benchmark_configs_bind_only_to_loopback_for_each_core() {
    let node =
        parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@example.com:443").unwrap();

    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        let generated = adapter(core)
            .generate_benchmark_config(&node, 43127)
            .unwrap();
        let document: Value = serde_json::from_slice(&generated.content).unwrap();
        match core {
            CoreId::SingBox => {
                assert_eq!(document["inbounds"][0]["type"], "http");
                assert_eq!(document["inbounds"][0]["listen"], "127.0.0.1");
                assert_eq!(document["inbounds"][0]["listen_port"], 43127);
                assert_eq!(document["route"]["final"], "proxy");
            }
            CoreId::Xray => {
                assert_eq!(document["inbounds"][0]["protocol"], "mixed");
                assert_eq!(document["inbounds"][0]["listen"], "127.0.0.1");
                assert_eq!(document["inbounds"][0]["port"], 43127);
            }
            CoreId::Mihomo => {
                assert_eq!(document["port"], 43127);
                assert_eq!(document["bind-address"], "127.0.0.1");
                assert_eq!(document["allow-lan"], false);
            }
            _ => unreachable!("test only exercises the explicitly listed core variants"),
        }
    }
}

#[test]
fn activation_configs_share_one_loopback_port_for_socks5_and_http() {
    let node =
        parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@example.com:443").unwrap();

    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        let generated = adapter(core)
            .generate_activation_config(&node, 43128)
            .unwrap();
        let document: Value = serde_json::from_slice(&generated.content).unwrap();
        match core {
            CoreId::SingBox => {
                assert_eq!(document["inbounds"][0]["type"], "mixed");
                assert_eq!(document["inbounds"][0]["listen"], "127.0.0.1");
                assert_eq!(document["inbounds"][0]["listen_port"], 43128);
                assert_eq!(document["route"]["final"], "proxy");
            }
            CoreId::Xray => {
                assert_eq!(document["inbounds"][0]["protocol"], "mixed");
                assert_eq!(document["inbounds"][0]["listen"], "127.0.0.1");
                assert_eq!(document["inbounds"][0]["port"], 43128);
                assert_eq!(document["inbounds"][0]["settings"]["auth"], "noauth");
                assert_eq!(document["inbounds"][0]["settings"]["udp"], true);
            }
            CoreId::Mihomo => {
                assert_eq!(document["mixed-port"], 43128);
                assert_eq!(document["bind-address"], "127.0.0.1");
                assert_eq!(document["allow-lan"], false);
                assert!(document.get("port").is_none());
                assert!(document.get("socks-port").is_none());
            }
            _ => unreachable!("test only exercises the explicitly listed core variants"),
        }
    }
}

#[test]
fn tun_activation_configs_apply_outbound_mark_for_each_supported_core() {
    let node =
        parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@example.com:443").unwrap();
    let mark = crate::cores::adapters::TunOutboundMark::new(0x100, 0xffff).unwrap();

    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        let generated = adapter(core)
            .generate_tun_activation_config(&node, 43129, mark)
            .unwrap();
        let document: Value = serde_json::from_slice(&generated.content).unwrap();

        match core {
            CoreId::SingBox => {
                assert_eq!(document["inbounds"][0]["type"], "mixed");
                assert_eq!(document["inbounds"][0]["listen"], "127.0.0.1");
                assert_eq!(document["inbounds"][0]["listen_port"], 43129);
                assert_eq!(document["inbounds"][1]["type"], "tun");
                assert_eq!(document["inbounds"][1]["interface_name"], "tun-proxyctl");
                assert_eq!(document["inbounds"][1]["auto_route"], false);
                assert_eq!(document["inbounds"][1]["dns_mode"], "disabled");
                assert_eq!(document["route"]["auto_detect_interface"], true);
                assert_eq!(document["outbounds"][0]["routing_mark"], mark.value());
            }
            CoreId::Xray => {
                assert_eq!(document["inbounds"][0]["protocol"], "mixed");
                assert_eq!(document["inbounds"][0]["listen"], "127.0.0.1");
                assert_eq!(document["inbounds"][0]["port"], 43129);
                assert_eq!(document["inbounds"][1]["protocol"], "tun");
                assert_eq!(
                    document["inbounds"][1]["settings"]["autoOutboundsInterface"],
                    "auto"
                );
                assert_eq!(
                    document["inbounds"][1]["settings"]["autoSystemDnsToGateway"],
                    false
                );
                assert_eq!(
                    document["outbounds"][0]["streamSettings"]["sockopt"]["mark"],
                    mark.value()
                );
            }
            CoreId::Mihomo => {
                assert_eq!(document["mixed-port"], 43129);
                assert_eq!(document["bind-address"], "127.0.0.1");
                assert_eq!(document["allow-lan"], false);
                assert_eq!(document["tun"]["enable"], true);
                assert_eq!(document["tun"]["device"], "tun-proxyctl");
                assert_eq!(document["tun"]["auto-route"], false);
                assert_eq!(document["tun"]["auto-redirect"], false);
                assert_eq!(document["tun"]["dns-mode"], "disabled");
                assert_eq!(document["tun"]["auto-detect-interface"], true);
                assert_eq!(document["routing-mark"], mark.value());
            }
            _ => unreachable!("test only exercises the explicitly listed core variants"),
        }
    }
}

#[test]
fn tun_configs_include_only_the_selected_address_families_for_all_cores() {
    let node =
        parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@example.com:443").unwrap();
    let mark = crate::cores::adapters::TunOutboundMark::new(0x100, 0xffff).unwrap();
    for (family, ipv4, ipv6) in [
        (
            crate::tun::address_family::ResolvedTunAddressFamily::Ipv4,
            true,
            false,
        ),
        (
            crate::tun::address_family::ResolvedTunAddressFamily::Ipv6,
            false,
            true,
        ),
    ] {
        for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
            let generated = adapter(core)
                .generate_tun_activation_config_for_family(&node, 43130, mark, family)
                .unwrap();
            let document: Value = serde_json::from_slice(&generated.content).unwrap();
            match core {
                CoreId::SingBox => {
                    let addresses = document["inbounds"][1]["address"].as_array().unwrap();
                    assert_eq!(addresses.len(), 1);
                    assert_eq!(addresses[0].as_str().unwrap().contains("."), ipv4);
                    assert_eq!(addresses[0].as_str().unwrap().contains("::"), ipv6);
                }
                CoreId::Xray => {
                    let gateways = document["inbounds"][1]["settings"]["gateway"]
                        .as_array()
                        .unwrap();
                    assert_eq!(gateways.len(), 1);
                    assert_eq!(gateways[0].as_str().unwrap().contains("."), ipv4);
                    assert_eq!(gateways[0].as_str().unwrap().contains("::"), ipv6);
                }
                CoreId::Mihomo => {
                    assert_eq!(
                        document["tun"]["inet4-address"].as_array().unwrap().len(),
                        usize::from(ipv4 as u8)
                    );
                    assert_eq!(
                        document["tun"]["inet6-address"].as_array().unwrap().len(),
                        usize::from(ipv6 as u8)
                    );
                    assert_eq!(document["ipv6"], true);
                }
                _ => unreachable!("test only exercises the explicitly listed core variants"),
            }
        }
    }
}

#[test]
fn adapters_reject_unknown_transport_without_dropping_it() {
    let node =
        parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@example.com:443?type=quic")
            .unwrap();
    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        let compatibility = adapter(core).compatibility(&node);
        assert_eq!(compatibility.status, CompatibilityStatus::Unsupported);
        assert!(compatibility.reason.unwrap().contains("transport"));
    }
}

#[test]
fn xray_explicitly_rejects_hysteria2() {
    let node = parse_proxy_url("hysteria2://secret@example.com:443").unwrap();
    let compatibility = adapter(CoreId::Xray).compatibility(&node);
    assert_eq!(compatibility.status, CompatibilityStatus::Unsupported);
}

#[test]
fn basic_protocol_matrix_matches_the_initial_support_contract() {
    use base64::{Engine as _, engine::general_purpose};

    let vmess_payload = general_purpose::STANDARD.encode(
            br#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","ps":"vmess"}"#,
        );
    let vmess_url = format!("vmess://{vmess_payload}");
    let cases: [(&str, bool); 5] = [
        (
            "vless://11111111-1111-4111-8111-111111111111@example.com:443",
            true,
        ),
        (vmess_url.as_str(), true),
        ("trojan://secret@example.com:443", true),
        ("ss://YWVzLTI1Ni1nY206cGFzcw@ss.example:8388", true),
        ("hysteria2://secret@example.com:443", false),
    ];
    for (url, all_cores) in cases {
        let node = parse_proxy_url(url).unwrap();
        for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
            let expected = all_cores || core != CoreId::Xray;
            let result = adapter(core).compatibility(&node);
            assert_eq!(
                result.is_supported(),
                expected,
                "{core} / {}",
                node.protocol
            );
            if expected {
                let generated = adapter(core).generate_config(&node).unwrap();
                let _: Value = serde_json::from_slice(&generated.content).unwrap();
            }
        }
    }
}

#[test]
fn adapters_reject_repeated_or_ambiguous_options() {
    let repeated = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?sni=a.example&sni=b.example&security=tls",
        )
        .unwrap();
    let ambiguous = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&tls=tls",
    )
    .unwrap();
    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        assert!(!adapter(core).compatibility(&repeated).is_supported());
        assert!(!adapter(core).compatibility(&ambiguous).is_supported());
    }
}

#[test]
fn hysteria2_obfuscation_maps_to_sing_box_and_mihomo() {
    let node = parse_proxy_url(
        "hysteria2://secret@example.com:443?obfs=salamander&obfs-password=obfs-secret",
    )
    .unwrap();

    let sing_box = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let sing_box_doc: Value = serde_json::from_slice(&sing_box.content).unwrap();
    assert_eq!(sing_box_doc["outbounds"][0]["obfs"]["type"], "salamander");
    assert_eq!(
        sing_box_doc["outbounds"][0]["obfs"]["password"],
        "obfs-secret"
    );

    let mihomo = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let mihomo_doc: Value = serde_json::from_slice(&mihomo.content).unwrap();
    assert_eq!(mihomo_doc["proxies"][0]["obfs"], "salamander");
    assert_eq!(mihomo_doc["proxies"][0]["obfs-password"], "obfs-secret");

    assert_eq!(
        adapter(CoreId::Xray).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
}

#[test]
fn hysteria2_obfuscation_requires_a_supported_type_and_password() {
    let missing_password =
        parse_proxy_url("hysteria2://secret@example.com:443?obfs=salamander").unwrap();
    let missing_type =
        parse_proxy_url("hysteria2://secret@example.com:443?obfs-password=secret").unwrap();
    let unknown_type =
        parse_proxy_url("hysteria2://secret@example.com:443?obfs=unknown&obfs-password=secret")
            .unwrap();

    for node in [&missing_password, &missing_type, &unknown_type] {
        assert_eq!(
            adapter(CoreId::SingBox).compatibility(node).status,
            CompatibilityStatus::Invalid
        );
        assert_eq!(
            adapter(CoreId::Mihomo).compatibility(node).status,
            CompatibilityStatus::Invalid
        );
    }
}

#[test]
fn shadowsocks_obfs_local_plugin_maps_to_sing_box_and_mihomo() {
    let node = parse_proxy_url(
        "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example",
    ).unwrap();

    let sing_box = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let sing_box_doc: Value = serde_json::from_slice(&sing_box.content).unwrap();
    assert_eq!(sing_box_doc["outbounds"][0]["plugin"], "obfs-local");
    assert_eq!(
        sing_box_doc["outbounds"][0]["plugin_opts"],
        "obfs=http;obfs-host=cdn.example"
    );

    let mihomo = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let mihomo_doc: Value = serde_json::from_slice(&mihomo.content).unwrap();
    assert_eq!(mihomo_doc["proxies"][0]["plugin"], "obfs");
    assert_eq!(mihomo_doc["proxies"][0]["plugin-opts"]["mode"], "http");
    assert_eq!(
        mihomo_doc["proxies"][0]["plugin-opts"]["host"],
        "cdn.example"
    );

    assert_eq!(
        adapter(CoreId::Xray).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
}

#[test]
fn shadowsocks_v2ray_plugin_maps_to_sing_box_and_mihomo() {
    let node = parse_proxy_url(
        "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example:8388/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dcdn.example%3Bpath%3D%2Fws",
    ).unwrap();

    let sing_box = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let sing_box_doc: Value = serde_json::from_slice(&sing_box.content).unwrap();
    assert_eq!(sing_box_doc["outbounds"][0]["plugin"], "v2ray-plugin");

    let mihomo = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let mihomo_doc: Value = serde_json::from_slice(&mihomo.content).unwrap();
    assert_eq!(mihomo_doc["proxies"][0]["plugin"], "v2ray-plugin");
    assert_eq!(mihomo_doc["proxies"][0]["plugin-opts"]["tls"], true);
    assert_eq!(
        mihomo_doc["proxies"][0]["plugin-opts"]["host"],
        "cdn.example"
    );
    assert_eq!(mihomo_doc["proxies"][0]["plugin-opts"]["path"], "/ws");
}

#[test]
fn unsupported_shadowsocks_plugin_options_are_not_dropped() {
    let node =
        parse_proxy_url("ss://YWVzLTI1Ni1nY206cGFzcw@ss.example:8388/?plugin=unknown-plugin")
            .unwrap();
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        assert_eq!(
            adapter(core).compatibility(&node).status,
            CompatibilityStatus::Unsupported
        );
    }
}

#[test]
fn hysteria2_gecko_packet_size_controls_map_to_both_supported_cores() {
    let node = parse_proxy_url(
        "hysteria2://secret@example.com:443?obfs=gecko&obfs-password=secret&obfs-min-packet-size=512&obfs-max-packet-size=1200",
    ).unwrap();

    let sing_box = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let sing_box_doc: Value = serde_json::from_slice(&sing_box.content).unwrap();
    assert_eq!(sing_box_doc["outbounds"][0]["obfs"]["min_packet_size"], 512);
    assert_eq!(
        sing_box_doc["outbounds"][0]["obfs"]["max_packet_size"],
        1200
    );

    let mihomo = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let mihomo_doc: Value = serde_json::from_slice(&mihomo.content).unwrap();
    assert_eq!(mihomo_doc["proxies"][0]["obfs-min-packet-size"], 512);
    assert_eq!(mihomo_doc["proxies"][0]["obfs-max-packet-size"], 1200);
}

#[test]
fn hysteria2_packet_size_controls_require_gecko_and_valid_ranges() {
    let salamander = parse_proxy_url(
        "hysteria2://secret@example.com:443?obfs=salamander&obfs-password=secret&obfs-min-packet-size=512",
    ).unwrap();
    let invalid_range = parse_proxy_url(
        "hysteria2://secret@example.com:443?obfs=gecko&obfs-password=secret&obfs-min-packet-size=1200&obfs-max-packet-size=512",
    ).unwrap();

    for node in [&salamander, &invalid_range] {
        assert_eq!(
            adapter(CoreId::SingBox).compatibility(node).status,
            CompatibilityStatus::Invalid
        );
        assert_eq!(
            adapter(CoreId::Mihomo).compatibility(node).status,
            CompatibilityStatus::Invalid
        );
    }
}

#[test]
fn empty_shadowsocks_plugin_value_is_invalid_not_ignored() {
    let node = parse_proxy_url("ss://YWVzLTI1Ni1nY206cGFzcw@ss.example:8388/?plugin=").unwrap();
    for core in [CoreId::SingBox, CoreId::Mihomo, CoreId::Xray] {
        assert_eq!(
            adapter(core).compatibility(&node).status,
            CompatibilityStatus::Invalid
        );
    }
}

#[test]
fn vless_encryption_is_preserved_only_by_cores_with_native_support() {
    let encryption = "mlkem768x25519plus.native.0rtt.synthetic-public-key";
    let node = parse_proxy_url(&format!(
        "vless://11111111-1111-4111-8111-111111111111@example.com:5856?encryption={encryption}&flow=xtls-rprx-vision&security=reality&sni=play.google.com&fp=chrome&pbk=synthetic-pbk&sid=f4d2522dc36529d1&type=tcp&headerType=none"
    ))
    .unwrap();

    assert_eq!(
        adapter(CoreId::SingBox).compatibility(&node).status,
        CompatibilityStatus::Unsupported,
        "sing-box 1.14.5 has no native VLESS encryption field"
    );

    for core in [CoreId::Xray, CoreId::Mihomo] {
        let compatibility = adapter(core).compatibility(&node);
        assert_eq!(
            compatibility.status,
            CompatibilityStatus::Supported,
            "{core}: {:?}",
            compatibility.reason
        );
        let generated = adapter(core).generate_config(&node).unwrap();
        let document: Value = serde_json::from_slice(&generated.content).unwrap();
        let mapped = match core {
            CoreId::Xray => {
                &document["outbounds"][0]["settings"]["vnext"][0]["users"][0]["encryption"]
            }
            CoreId::Mihomo => &document["proxies"][0]["encryption"],
            CoreId::SingBox => unreachable!(),
            _ => unreachable!("test only exercises the explicitly listed core variants"),
        };
        assert_eq!(mapped, encryption, "{core}");
        match core {
            CoreId::Xray => {
                let outbound = &document["outbounds"][0];
                let user = &outbound["settings"]["vnext"][0]["users"][0];
                let reality = &outbound["streamSettings"]["realitySettings"];
                assert_eq!(user["flow"], "xtls-rprx-vision");
                // Current Xray config uses password for the Reality public key.
                assert_eq!(reality["password"], "synthetic-pbk");
                assert_eq!(reality["serverName"], "play.google.com");
                assert_eq!(reality["fingerprint"], "chrome");
                assert_eq!(reality["shortId"], "f4d2522dc36529d1");
            }
            CoreId::Mihomo => {
                let proxy = &document["proxies"][0];
                let reality = &proxy["reality-opts"];
                assert_eq!(proxy["flow"], "xtls-rprx-vision");
                assert_eq!(reality["public-key"], "synthetic-pbk");
                assert_eq!(proxy["servername"], "play.google.com");
                assert_eq!(proxy["client-fingerprint"], "chrome");
                assert_eq!(reality["short-id"], "f4d2522dc36529d1");
            }
            CoreId::SingBox => unreachable!(),
            _ => unreachable!("test only exercises the explicitly listed core variants"),
        }
    }
}

#[test]
fn vless_encryption_none_is_preserved_or_uses_native_default() {
    let node = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=none",
    )
    .unwrap();

    let sing_box = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let sing_box_document: Value = serde_json::from_slice(&sing_box.content).unwrap();
    assert!(
        sing_box_document["outbounds"][0]["encryption"].is_null(),
        "sing-box uses its native default when VLESS encryption=none"
    );

    for core in [CoreId::Xray, CoreId::Mihomo] {
        let generated = adapter(core).generate_config(&node).unwrap();
        let document: Value = serde_json::from_slice(&generated.content).unwrap();
        let mapped = match core {
            CoreId::Xray => {
                &document["outbounds"][0]["settings"]["vnext"][0]["users"][0]["encryption"]
            }
            CoreId::Mihomo => &document["proxies"][0]["encryption"],
            CoreId::SingBox => unreachable!(),
            _ => unreachable!("test only exercises the explicitly listed core variants"),
        };
        assert_eq!(mapped, "none", "{core}");
    }
}

#[test]
fn adapters_provide_their_native_loopback_activation_arguments() {
    let config = std::path::Path::new("/tmp/proxyctl-activation.json");
    let cases = [
        (
            CoreId::SingBox,
            vec!["run", "-c", "/tmp/proxyctl-activation.json"],
        ),
        (
            CoreId::Xray,
            vec!["run", "-c", "/tmp/proxyctl-activation.json"],
        ),
        (CoreId::Mihomo, vec!["-f", "/tmp/proxyctl-activation.json"]),
    ];

    for (core, expected) in cases {
        let actual = adapter(core)
            .activation_args(config)
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(actual, expected, "{core} activation arguments");
    }
}
