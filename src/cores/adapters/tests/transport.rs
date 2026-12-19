use super::*;

#[test]
fn raw_transport_alias_normalizes_to_tcp() {
    let vless =
        parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@example.com:443?type=raw")
            .unwrap();
    let xray = adapter(CoreId::Xray).generate_config(&vless).unwrap();
    let document: Value = serde_json::from_slice(&xray.content).unwrap();
    assert_eq!(document["outbounds"][0]["streamSettings"]["network"], "tcp");

    use base64::{Engine as _, engine::general_purpose};
    let payload = general_purpose::STANDARD.encode(
        br#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"raw"}"#,
    );
    let vmess = parse_proxy_url(&format!("vmess://{payload}")).unwrap();
    assert!(
        adapter(CoreId::SingBox)
            .compatibility(&vmess)
            .is_supported()
    );
}

#[test]
fn adapters_map_grpc_service_names_with_core_specific_requirements() {
    let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=grpc&serviceName=proxy.Service&mode=gun&security=tls&sni=tls.example",
        )
        .unwrap();

    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        let compatibility = adapter(core).compatibility(&node);
        if core == CoreId::Mihomo {
            assert_eq!(compatibility.status, CompatibilityStatus::Supported);
        } else {
            assert!(
                compatibility.is_supported(),
                "{core}: {:?}",
                compatibility.reason
            );
        }
        let generated = adapter(core).generate_config(&node).unwrap();
        let document: Value = serde_json::from_slice(&generated.content).unwrap();
        let (network, service_name) = match core {
            CoreId::SingBox => (
                document["outbounds"][0]["transport"]["type"].as_str(),
                document["outbounds"][0]["transport"]["service_name"].as_str(),
            ),
            CoreId::Xray => (
                document["outbounds"][0]["streamSettings"]["network"].as_str(),
                document["outbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"].as_str(),
            ),
            CoreId::Mihomo => (
                document["proxies"][0]["network"].as_str(),
                document["proxies"][0]["grpc-opts"]["grpc-service-name"].as_str(),
            ),
            _ => unreachable!("test only exercises the explicitly listed core variants"),
        };
        assert_eq!(network, Some("grpc"), "{core}");
        assert_eq!(service_name, Some("proxy.Service"), "{core}");
    }
}

#[test]
fn mihomo_requires_a_grpc_service_name() {
    let node =
        parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@example.com:443?type=grpc")
            .unwrap();
    assert_eq!(
        adapter(CoreId::Mihomo).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
    assert!(adapter(CoreId::SingBox).compatibility(&node).is_supported());
    assert!(adapter(CoreId::Xray).compatibility(&node).is_supported());
}

#[test]
fn adapters_map_http2_transport_and_host_lists() {
    use base64::{Engine as _, engine::general_purpose};

    let vless = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=h2&host=one.example%2Ctwo.example&path=%2Fservice",
        )
        .unwrap();
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        let generated = adapter(core).generate_config(&vless).unwrap();
        let document: Value = serde_json::from_slice(&generated.content).unwrap();
        let (network, hosts, path) = match core {
            CoreId::SingBox => (
                document["outbounds"][0]["transport"]["type"].as_str(),
                &document["outbounds"][0]["transport"]["host"],
                document["outbounds"][0]["transport"]["path"].as_str(),
            ),
            CoreId::Xray => (
                document["outbounds"][0]["streamSettings"]["network"].as_str(),
                &document["outbounds"][0]["streamSettings"]["httpSettings"]["host"],
                document["outbounds"][0]["streamSettings"]["httpSettings"]["path"].as_str(),
            ),
            CoreId::Mihomo => (
                document["proxies"][0]["network"].as_str(),
                &document["proxies"][0]["h2-opts"]["host"],
                document["proxies"][0]["h2-opts"]["path"].as_str(),
            ),
            _ => unreachable!("test only exercises the explicitly listed core variants"),
        };
        assert_eq!(
            network,
            Some(if core == CoreId::SingBox {
                "http"
            } else {
                "h2"
            }),
            "{core}"
        );
        assert_eq!(
            hosts,
            &serde_json::json!(["one.example", "two.example"]),
            "{core}"
        );
        assert_eq!(path, Some("/service"), "{core}");
    }
    assert_eq!(
        adapter(CoreId::Xray).compatibility(&vless).status,
        CompatibilityStatus::Unsupported
    );

    let payload = general_purpose::STANDARD.encode(
            br#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"h2","host":"cdn.example","path":"/vmess"}"#,
        );
    let vmess = parse_proxy_url(&format!("vmess://{payload}")).unwrap();
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        assert!(adapter(core).compatibility(&vmess).is_supported(), "{core}");
        let _: Value =
            serde_json::from_slice(&adapter(core).generate_config(&vmess).unwrap().content)
                .unwrap();
    }
    assert_eq!(
        adapter(CoreId::Xray).compatibility(&vmess).status,
        CompatibilityStatus::Unsupported
    );
}

#[test]
fn adapters_map_http_upgrade_without_conflating_host_and_sni() {
    let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=httpupgrade&host=upgrade.example&path=%2Fupgrade&security=tls&sni=tls.example",
        )
        .unwrap();

    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        let generated = adapter(core).generate_config(&node).unwrap();
        let document: Value = serde_json::from_slice(&generated.content).unwrap();
        let (transport, host, path, sni) = match core {
            CoreId::SingBox => (
                document["outbounds"][0]["transport"]["type"].as_str(),
                document["outbounds"][0]["transport"]["host"].as_str(),
                document["outbounds"][0]["transport"]["path"].as_str(),
                document["outbounds"][0]["tls"]["server_name"].as_str(),
            ),
            CoreId::Xray => (
                document["outbounds"][0]["streamSettings"]["network"].as_str(),
                document["outbounds"][0]["streamSettings"]["httpupgradeSettings"]["host"].as_str(),
                document["outbounds"][0]["streamSettings"]["httpupgradeSettings"]["path"].as_str(),
                document["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"].as_str(),
            ),
            CoreId::Mihomo => (
                document["proxies"][0]["ws-opts"]["v2ray-http-upgrade"]
                    .as_bool()
                    .map(|v| if v { "httpupgrade" } else { "ws" }),
                document["proxies"][0]["ws-opts"]["headers"]["Host"].as_str(),
                document["proxies"][0]["ws-opts"]["path"].as_str(),
                document["proxies"][0]["servername"].as_str(),
            ),
            _ => unreachable!("test only exercises the explicitly listed core variants"),
        };
        assert_eq!(transport, Some("httpupgrade"), "{core}");
        assert_eq!(host, Some("upgrade.example"), "{core}");
        assert_eq!(path, Some("/upgrade"), "{core}");
        assert_eq!(sni, Some("tls.example"), "{core}");
        if core == CoreId::Xray {
            assert_eq!(
                document["outbounds"][0]["streamSettings"]["tlsSettings"]["allowInsecure"],
                false
            );
            assert!(document["outbounds"][0]["streamSettings"]["wsSettings"]["headers"].is_null());
        }
    }
}

#[test]
fn xhttp_is_mapped_only_by_cores_with_verified_schema_support() {
    let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&host=cdn.example&path=%2Fapi&mode=packet-up",
        )
        .unwrap();

    assert_eq!(
        adapter(CoreId::SingBox).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );

    let xray = adapter(CoreId::Xray).generate_config(&node).unwrap();
    let xray_doc: Value = serde_json::from_slice(&xray.content).unwrap();
    assert_eq!(
        xray_doc["outbounds"][0]["streamSettings"]["network"],
        "xhttp"
    );
    assert_eq!(
        xray_doc["outbounds"][0]["streamSettings"]["xhttpSettings"]["mode"],
        "packet-up"
    );
    assert_eq!(
        xray_doc["outbounds"][0]["streamSettings"]["xhttpSettings"]["host"],
        "cdn.example"
    );

    let mihomo = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let mihomo_doc: Value = serde_json::from_slice(&mihomo.content).unwrap();
    assert_eq!(mihomo_doc["proxies"][0]["network"], "xhttp");
    assert_eq!(mihomo_doc["proxies"][0]["xhttp-opts"]["mode"], "packet-up");
    assert_eq!(mihomo_doc["proxies"][0]["xhttp-opts"]["path"], "/api");
}

#[test]
fn vmess_xhttp_is_supported_only_by_xray() {
    use base64::{Engine as _, engine::general_purpose};

    let payload = general_purpose::STANDARD.encode(
            br#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"xhttp","type":"stream-one","host":"cdn.example","path":"/xhttp","tls":"tls"}"#,
        );
    let node = parse_proxy_url(&format!("vmess://{payload}")).unwrap();
    let xray = adapter(CoreId::Xray).generate_config(&node).unwrap();
    let document: Value = serde_json::from_slice(&xray.content).unwrap();
    assert_eq!(
        document["outbounds"][0]["streamSettings"]["xhttpSettings"]["mode"],
        "stream-one"
    );
    assert_eq!(
        adapter(CoreId::SingBox).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
    assert_eq!(
        adapter(CoreId::Mihomo).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
}

#[test]
fn vmess_http_upgrade_uses_native_core_mappings() {
    use base64::{Engine as _, engine::general_purpose};

    let payload = general_purpose::STANDARD.encode(
            br#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"httpupgrade","host":"upgrade.example","path":"/upgrade","tls":"tls"}"#,
        );
    let node = parse_proxy_url(&format!("vmess://{payload}")).unwrap();
    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        assert!(adapter(core).compatibility(&node).is_supported(), "{core}");
        let _: Value =
            serde_json::from_slice(&adapter(core).generate_config(&node).unwrap().content).unwrap();
    }
}

#[test]
fn xhttp_rejects_unknown_modes() {
    let node = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&mode=unknown",
    )
    .unwrap();
    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        assert_eq!(
            adapter(core).compatibility(&node).status,
            CompatibilityStatus::Invalid
        );
    }
}

#[test]
fn websocket_early_data_is_mapped_per_core() {
    let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=ws&path=%2Fws&ed=2048&eh=Sec-WebSocket-Protocol",
        )
        .unwrap();

    let sing_box = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let sing_box_doc: Value = serde_json::from_slice(&sing_box.content).unwrap();
    assert_eq!(
        sing_box_doc["outbounds"][0]["transport"]["max_early_data"],
        2048
    );
    assert_eq!(
        sing_box_doc["outbounds"][0]["transport"]["early_data_header_name"],
        "Sec-WebSocket-Protocol"
    );

    let xray = adapter(CoreId::Xray).generate_config(&node).unwrap();
    let xray_doc: Value = serde_json::from_slice(&xray.content).unwrap();
    assert_eq!(
        xray_doc["outbounds"][0]["streamSettings"]["wsSettings"]["path"],
        "/ws?ed=2048"
    );

    let mihomo = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let mihomo_doc: Value = serde_json::from_slice(&mihomo.content).unwrap();
    assert_eq!(mihomo_doc["proxies"][0]["ws-opts"]["max-early-data"], 2048);
    assert_eq!(
        mihomo_doc["proxies"][0]["ws-opts"]["early-data-header-name"],
        "Sec-WebSocket-Protocol"
    );
}

#[test]
fn xray_rejects_custom_websocket_early_data_header() {
    let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=ws&ed=1024&eh=X-Custom-Early-Data",
        )
        .unwrap();
    assert_eq!(
        adapter(CoreId::Xray).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
    assert!(adapter(CoreId::SingBox).compatibility(&node).is_supported());
    assert!(adapter(CoreId::Mihomo).compatibility(&node).is_supported());
}

#[test]
fn vmess_grpc_authority_and_multi_mode_are_xray_specific() {
    use base64::{Engine as _, engine::general_purpose};

    let payload = general_purpose::STANDARD.encode(
            br#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"grpc","type":"multi","host":"grpc.example","path":"proxy.Service","tls":"tls"}"#,
        );
    let node = parse_proxy_url(&format!("vmess://{payload}")).unwrap();

    let xray = adapter(CoreId::Xray).generate_config(&node).unwrap();
    let document: Value = serde_json::from_slice(&xray.content).unwrap();
    assert_eq!(
        document["outbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"],
        "proxy.Service"
    );
    assert_eq!(
        document["outbounds"][0]["streamSettings"]["grpcSettings"]["authority"],
        "grpc.example"
    );
    assert_eq!(
        document["outbounds"][0]["streamSettings"]["grpcSettings"]["multiMode"],
        true
    );
    assert_eq!(
        adapter(CoreId::SingBox).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
    assert_eq!(
        adapter(CoreId::Mihomo).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
}

#[test]
fn vless_grpc_multi_mode_is_not_silently_downgraded() {
    let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=grpc&serviceName=proxy.Service&authority=grpc.example&mode=multi",
        )
        .unwrap();
    assert!(adapter(CoreId::Xray).compatibility(&node).is_supported());
    assert_eq!(
        adapter(CoreId::SingBox).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
    assert_eq!(
        adapter(CoreId::Mihomo).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
}

#[test]
fn adapters_map_websocket_transport_and_keep_host_separate_from_sni() {
    let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=ws&host=cdn.example&path=%2Fsocket&security=tls&sni=tls.example",
        )
        .unwrap();

    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        let generated = adapter(core).generate_config(&node).unwrap();
        let document: Value = serde_json::from_slice(&generated.content).unwrap();
        let (network, path, host, sni) = match core {
            CoreId::SingBox => (
                document["outbounds"][0]["transport"]["type"].as_str(),
                document["outbounds"][0]["transport"]["path"].as_str(),
                document["outbounds"][0]["transport"]["headers"]["Host"].as_str(),
                document["outbounds"][0]["tls"]["server_name"].as_str(),
            ),
            CoreId::Xray => (
                document["outbounds"][0]["streamSettings"]["network"].as_str(),
                document["outbounds"][0]["streamSettings"]["wsSettings"]["path"].as_str(),
                document["outbounds"][0]["streamSettings"]["wsSettings"]["host"].as_str(),
                document["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"].as_str(),
            ),
            CoreId::Mihomo => (
                document["proxies"][0]["network"].as_str(),
                document["proxies"][0]["ws-opts"]["path"].as_str(),
                document["proxies"][0]["ws-opts"]["headers"]["Host"].as_str(),
                document["proxies"][0]["servername"].as_str(),
            ),
            _ => unreachable!("test only exercises the explicitly listed core variants"),
        };
        assert_eq!(network, Some("ws"));
        assert_eq!(path, Some("/socket"), "{core}");
        assert_eq!(host, Some("cdn.example"), "{core}");
        assert_eq!(sni, Some("tls.example"), "{core}");
    }
}

#[test]
fn xray_trojan_websocket_tls_matches_v2rayn_native_fields() {
    let node = parse_proxy_url(
        "trojan://test-secret@199.232.78.159:443?type=ws&host=copy_az_channel_NUFiLTER_6i.global.ssl.fastly.net&path=%2FTELEGRAM-NUFiLTER&security=tls&sni=cdn.akamai.steamstatic.com",
    )
    .unwrap();

    let generated = adapter(CoreId::Xray).generate_config(&node).unwrap();
    let document: Value = serde_json::from_slice(&generated.content).unwrap();
    let outbound = &document["outbounds"][0];
    let stream = &outbound["streamSettings"];

    assert_eq!(outbound["protocol"], "trojan");
    assert_eq!(
        outbound["settings"]["servers"][0]["address"],
        "199.232.78.159"
    );
    assert_eq!(outbound["settings"]["servers"][0]["port"], 443);
    assert_eq!(stream["network"], "ws");
    assert_eq!(
        stream["wsSettings"]["host"],
        "copy_az_channel_NUFiLTER_6i.global.ssl.fastly.net"
    );
    assert_eq!(stream["wsSettings"]["path"], "/TELEGRAM-NUFiLTER");
    assert_eq!(stream["security"], "tls");
    assert_eq!(
        stream["tlsSettings"]["serverName"],
        "cdn.akamai.steamstatic.com"
    );
    assert_eq!(stream["tlsSettings"]["allowInsecure"], false);
}

#[test]
fn adapters_support_websocket_for_vless_and_vmess() {
    use base64::{Engine as _, engine::general_purpose};

    let vless = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=ws&path=%2Fws",
    )
    .unwrap();
    let payload = general_purpose::STANDARD.encode(
            br#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"ws","path":"/vmess","host":"cdn.example","tls":"tls"}"#,
        );
    let vmess = parse_proxy_url(&format!("vmess://{payload}")).unwrap();

    for node in [&vless, &vmess] {
        for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
            assert!(
                adapter(core).compatibility(node).is_supported(),
                "{core}: {:?}",
                adapter(core).compatibility(node).reason
            );
            let _: Value =
                serde_json::from_slice(&adapter(core).generate_config(node).unwrap().content)
                    .unwrap();
        }
    }
}

#[test]
fn xhttp_extra_settings_map_to_xray_and_mihomo_native_schemas() {
    let extra = r#"{"headers":{"User-Agent":"proxyctl-test"},"xPaddingBytes":"100-500","xPaddingObfsMode":true,"noGRPCHeader":false,"xmux":{"maxConcurrency":"16-32","hMaxReusableSecs":"1800-3000"}}"#;
    let encoded = url::form_urlencoded::byte_serialize(extra.as_bytes()).collect::<String>();
    let node = parse_proxy_url(&format!(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&extra={encoded}"
    ))
    .unwrap();

    let xray = adapter(CoreId::Xray).generate_config(&node).unwrap();
    let xray_doc: Value = serde_json::from_slice(&xray.content).unwrap();
    assert_eq!(
        xray_doc["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["xPaddingBytes"],
        "100-500"
    );
    assert_eq!(
        xray_doc["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["xmux"]["maxConcurrency"],
        "16-32"
    );

    let mihomo = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let mihomo_doc: Value = serde_json::from_slice(&mihomo.content).unwrap();
    assert_eq!(
        mihomo_doc["proxies"][0]["xhttp-opts"]["x-padding-bytes"],
        "100-500"
    );
    assert_eq!(
        mihomo_doc["proxies"][0]["xhttp-opts"]["x-padding-obfs-mode"],
        true
    );
    assert_eq!(
        mihomo_doc["proxies"][0]["xhttp-opts"]["reuse-settings"]["max-concurrency"],
        "16-32"
    );
    assert_eq!(
        adapter(CoreId::SingBox).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
}

#[test]
fn xray_preserves_v2rayn_finalmask_and_extended_grpc_settings() {
    let mut xhttp = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&mode=auto&path=%2Fxhttp",
    )
    .unwrap();
    let finalmask = serde_json::json!({
        "quicParams": { "congestion": "bbr", "initStreamReceiveWindow": 65536 }
    });
    xhttp.option_entries.push(crate::domain::OptionEntry {
        key: "finalmask".into(),
        value: finalmask.clone(),
    });
    xhttp.option_entries.push(crate::domain::OptionEntry {
        key: "extra".into(),
        value: serde_json::json!({ "mode": "auto", "xPaddingBytes": "100-1000" }),
    });
    let xhttp_config = adapter(CoreId::Xray).generate_config(&xhttp).unwrap();
    let xhttp_document: Value = serde_json::from_slice(&xhttp_config.content).unwrap();
    assert_eq!(
        xhttp_document["outbounds"][0]["streamSettings"]["finalmask"],
        finalmask
    );
    assert_eq!(
        xhttp_document["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["mode"],
        "auto"
    );
    assert_eq!(
        xhttp_document["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["xPaddingBytes"],
        "100-1000"
    );
    assert_eq!(
        adapter(CoreId::SingBox).compatibility(&xhttp).status,
        CompatibilityStatus::Unsupported,
        "sing-box must not silently discard Xray FinalMask"
    );
    assert_eq!(
        adapter(CoreId::Mihomo).compatibility(&xhttp).status,
        CompatibilityStatus::Supported,
        "Mihomo may run the base XHTTP profile; import reporting warns that FinalMask is omitted"
    );
    let mihomo_config = adapter(CoreId::Mihomo).generate_config(&xhttp).unwrap();
    let mihomo_document: Value = serde_json::from_slice(&mihomo_config.content).unwrap();
    assert_eq!(mihomo_document["proxies"][0]["network"], "xhttp");
    assert!(mihomo_document["proxies"][0].get("finalmask").is_none());

    let mut grpc = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=grpc&serviceName=proxy.Service",
    )
    .unwrap();
    grpc.option_entries.push(crate::domain::OptionEntry {
        key: "grpcInitialWindowsSize".into(),
        value: serde_json::json!(65536),
    });
    grpc.option_entries.push(crate::domain::OptionEntry {
        key: "grpcPermitWithoutStream".into(),
        value: serde_json::json!(true),
    });
    let grpc_config = adapter(CoreId::Xray).generate_config(&grpc).unwrap();
    let grpc_document: Value = serde_json::from_slice(&grpc_config.content).unwrap();
    assert_eq!(
        grpc_document["outbounds"][0]["streamSettings"]["grpcSettings"]["initial_windows_size"],
        65536
    );
    assert_eq!(
        grpc_document["outbounds"][0]["streamSettings"]["grpcSettings"]["permit_without_stream"],
        true
    );
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        assert_eq!(
            adapter(core).compatibility(&grpc).status,
            CompatibilityStatus::Unsupported,
            "{core} must not silently discard Xray extended gRPC settings"
        );
    }
}

#[test]
fn xray_accepts_v2rayn_socks_mux_and_unsafe_tls_fingerprint() {
    let mut socks =
        parse_proxy_url("socks://synthetic-user:synthetic-pass@socks.example:1080").unwrap();
    let mux = serde_json::json!({ "enabled": false, "concurrency": -1 });
    socks.option_entries.push(crate::domain::OptionEntry {
        key: "mux".into(),
        value: mux.clone(),
    });
    let socks_config = adapter(CoreId::Xray).generate_config(&socks).unwrap();
    let socks_document: Value = serde_json::from_slice(&socks_config.content).unwrap();
    assert_eq!(socks_document["outbounds"][0]["mux"], mux);

    let tls = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&sni=example.com&fp=unsafe",
    )
    .unwrap();
    let tls_config = adapter(CoreId::Xray).generate_config(&tls).unwrap();
    let tls_document: Value = serde_json::from_slice(&tls_config.content).unwrap();
    assert_eq!(
        tls_document["outbounds"][0]["streamSettings"]["tlsSettings"]["fingerprint"],
        "unsafe"
    );
}

#[test]
fn mihomo_applies_xray_default_xhttp_padding_header() {
    let extra = r#"{"xPaddingObfsMode":true,"xPaddingPlacement":"queryInHeader","xPaddingKey":"stream","xPaddingMethod":"tokenish"}"#;
    let encoded = url::form_urlencoded::byte_serialize(extra.as_bytes()).collect::<String>();
    let node = parse_proxy_url(&format!(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&extra={encoded}"
    ))
    .unwrap();

    let generated = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let document: Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(
        document["proxies"][0]["xhttp-opts"]["x-padding-header"],
        "X-Padding"
    );

    let explicit_extra = r#"{"xPaddingObfsMode":true,"xPaddingPlacement":"queryInHeader","xPaddingHeader":"X-Custom-Padding"}"#;
    let explicit_encoded =
        url::form_urlencoded::byte_serialize(explicit_extra.as_bytes()).collect::<String>();
    let explicit_node = parse_proxy_url(&format!(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&extra={explicit_encoded}"
    ))
    .unwrap();
    let explicit_generated = adapter(CoreId::Mihomo)
        .generate_config(&explicit_node)
        .unwrap();
    let explicit_document: Value =
        serde_json::from_slice(&explicit_generated.content).unwrap();
    assert_eq!(
        explicit_document["proxies"][0]["xhttp-opts"]["x-padding-header"],
        "X-Custom-Padding"
    );
}

#[test]
fn xhttp_extra_rejects_malformed_or_unknown_fields() {
    let malformed = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&extra=not-json",
    )
    .unwrap();
    let unknown_extra = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&extra=%7B%22unknown%22%3Atrue%7D"
    ).unwrap();
    for core in [CoreId::Xray, CoreId::Mihomo] {
        assert_eq!(
            adapter(core).compatibility(&malformed).status,
            CompatibilityStatus::Invalid
        );
        assert_eq!(
            adapter(core).compatibility(&unknown_extra).status,
            CompatibilityStatus::Unsupported
        );
    }
}

#[test]
fn vmess_xhttp_headers_map_to_xray_direct_headers_field() {
    use base64::{Engine as _, engine::general_purpose};

    let payload = general_purpose::STANDARD.encode(
        br#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"xhttp","host":"cdn.example","path":"/api","headers":{"User-Agent":"proxyctl-test"}}"#,
    );
    let node = parse_proxy_url(&format!("vmess://{payload}")).unwrap();

    let xray = adapter(CoreId::Xray).generate_config(&node).unwrap();
    let doc: Value = serde_json::from_slice(&xray.content).unwrap();
    assert_eq!(
        doc["outbounds"][0]["streamSettings"]["xhttpSettings"]["headers"]["User-Agent"],
        "proxyctl-test"
    );
    assert_eq!(
        adapter(CoreId::Mihomo).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
}

#[test]
fn xhttp_auto_mode_is_supported_by_xray_and_mihomo_but_not_sing_box() {
    let node = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp&mode=auto",
    )
    .unwrap();
    assert_eq!(
        adapter(CoreId::Xray).compatibility(&node).status,
        CompatibilityStatus::Supported
    );
    assert_eq!(
        adapter(CoreId::Mihomo).compatibility(&node).status,
        CompatibilityStatus::Supported
    );
    let mihomo = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let document: Value = serde_json::from_slice(&mihomo.content).unwrap();
    assert_eq!(document["proxies"][0]["xhttp-opts"]["mode"], "auto");
    assert_eq!(
        adapter(CoreId::SingBox).compatibility(&node).status,
        CompatibilityStatus::Unsupported
    );
}

#[test]
fn http_transport_alias_normalizes_to_http2_for_vless_and_vmess() {
    use base64::{Engine as _, engine::general_purpose};

    let vless = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=http&host=cdn.example&path=%2Fh2&security=tls&sni=tls.example",
    )
    .unwrap();
    let payload = general_purpose::STANDARD.encode(
        br#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"http","host":"cdn.example","path":"/h2","tls":"tls","sni":"tls.example"}"#,
    );
    let vmess = parse_proxy_url(&format!("vmess://{payload}")).unwrap();

    for node in [&vless, &vmess] {
        for core in [CoreId::SingBox, CoreId::Mihomo] {
            let compatibility = adapter(core).compatibility(node);
            assert!(
                compatibility.is_supported(),
                "{core}: {:?}",
                compatibility.reason
            );

            let generated = adapter(core).generate_config(node).unwrap();
            let document: Value = serde_json::from_slice(&generated.content).unwrap();
            let (transport, path) = match core {
                CoreId::SingBox => (
                    document["outbounds"][0]["transport"]["type"].as_str(),
                    document["outbounds"][0]["transport"]["path"].as_str(),
                ),
                CoreId::Mihomo => (
                    document["proxies"][0]["network"].as_str(),
                    document["proxies"][0]["h2-opts"]["path"].as_str(),
                ),
                CoreId::Xray => unreachable!(),
                _ => unreachable!("test only exercises the explicitly listed core variants"),
            };
            assert_eq!(
                transport,
                Some(if core == CoreId::SingBox {
                    "http"
                } else {
                    "h2"
                }),
                "{core}"
            );
            assert_eq!(path, Some("/h2"), "{core}");
        }
        assert_eq!(
            adapter(CoreId::Xray).compatibility(node).status,
            CompatibilityStatus::Unsupported
        );
    }
}

#[test]
fn websocket_early_data_embedded_in_encoded_path_is_normalized_for_each_core() {
    let node = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=ws&path=%2Fws%3Fed%3D2048",
    )
    .unwrap();

    let sing_box = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let sing_box_doc: Value = serde_json::from_slice(&sing_box.content).unwrap();
    assert_eq!(sing_box_doc["outbounds"][0]["transport"]["path"], "/ws");
    assert_eq!(
        sing_box_doc["outbounds"][0]["transport"]["max_early_data"],
        2048
    );
    assert_eq!(
        sing_box_doc["outbounds"][0]["transport"]["early_data_header_name"],
        "Sec-WebSocket-Protocol"
    );

    let xray = adapter(CoreId::Xray).generate_config(&node).unwrap();
    let xray_doc: Value = serde_json::from_slice(&xray.content).unwrap();
    assert_eq!(
        xray_doc["outbounds"][0]["streamSettings"]["wsSettings"]["path"],
        "/ws?ed=2048"
    );

    let mihomo = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
    let mihomo_doc: Value = serde_json::from_slice(&mihomo.content).unwrap();
    assert_eq!(mihomo_doc["proxies"][0]["ws-opts"]["path"], "/ws");
    assert_eq!(mihomo_doc["proxies"][0]["ws-opts"]["max-early-data"], 2048);
    assert_eq!(
        mihomo_doc["proxies"][0]["ws-opts"]["early-data-header-name"],
        "Sec-WebSocket-Protocol"
    );
}

#[test]
fn websocket_path_early_data_preserves_other_query_parameters() {
    let node = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=ws&path=%2Fws%3Ftoken%3Dabc%26ed%3D2048",
    )
    .unwrap();

    let sing_box = adapter(CoreId::SingBox).generate_config(&node).unwrap();
    let sing_box_doc: Value = serde_json::from_slice(&sing_box.content).unwrap();
    assert_eq!(
        sing_box_doc["outbounds"][0]["transport"]["path"],
        "/ws?token=abc"
    );

    let xray = adapter(CoreId::Xray).generate_config(&node).unwrap();
    let xray_doc: Value = serde_json::from_slice(&xray.content).unwrap();
    assert_eq!(
        xray_doc["outbounds"][0]["streamSettings"]["wsSettings"]["path"],
        "/ws?token=abc&ed=2048"
    );
}

#[test]
fn websocket_path_and_explicit_early_data_must_not_conflict() {
    let node = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=ws&path=%2Fws%3Fed%3D2048&ed=1024",
    )
    .unwrap();

    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        assert_eq!(
            adapter(core).compatibility(&node).status,
            CompatibilityStatus::Invalid,
            "{core}"
        );
        assert!(adapter(core).generate_config(&node).is_err(), "{core}");
    }
}

#[test]
fn xray_maps_tcp_http_header_and_other_cores_report_unsupported() {
    let mut vless = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=none&type=tcp&headerType=http",
    )
    .unwrap();
    vless.option_entries.push(crate::domain::OptionEntry {
        key: "mux".into(),
        value: serde_json::json!({
            "enabled": true,
            "concurrency": 8,
            "xudpConcurrency": 16,
            "xudpProxyUDP443": ""
        }),
    });
    let vless_compatibility = adapter(CoreId::Xray).compatibility(&vless);
    assert!(
        vless_compatibility.is_supported(),
        "{vless_compatibility:?}; options={:?}; entries={:?}",
        vless.options,
        vless.option_entries
    );
    for core in [CoreId::SingBox, CoreId::Mihomo] {
        assert_eq!(
            adapter(core).compatibility(&vless).status,
            CompatibilityStatus::Unsupported,
            "{core}"
        );
    }
    let generated = adapter(CoreId::Xray).generate_config(&vless).unwrap();
    let document: Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(
        document["outbounds"][0]["streamSettings"]["tcpSettings"]["header"]["type"],
        "http"
    );
    assert_eq!(document["outbounds"][0]["mux"]["enabled"], true);

    let shadowsocks = parse_proxy_url(
        "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:443?type=tcp&headerType=http",
    )
    .unwrap();
    assert!(
        adapter(CoreId::Xray)
            .compatibility(&shadowsocks)
            .is_supported()
    );
    let generated = adapter(CoreId::Xray).generate_config(&shadowsocks).unwrap();
    let document: Value = serde_json::from_slice(&generated.content).unwrap();
    assert_eq!(
        document["outbounds"][0]["streamSettings"]["tcpSettings"]["header"]["type"],
        "http"
    );
}

#[test]
fn vless_reality_tcp_ignores_unused_host_metadata_for_all_cores() {
    let node = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=none&security=reality&sni=1.4.4.4&fp=chrome&pbk=test-key&sid=abcd&type=tcp&headerType=none&host=%2F%3F",
    )
    .unwrap();

    for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
        let compatibility = adapter(core).compatibility(&node);
        assert!(
            compatibility.is_supported(),
            "{core}: {:?}",
            compatibility.reason
        );
        let generated = adapter(core).generate_config(&node).unwrap();
        let _: Value = serde_json::from_slice(&generated.content).unwrap();
    }
}

#[test]
fn sing_box_omits_disabled_vless_encryption_and_rejects_enabled_encryption() {
    let disabled = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=none",
    )
    .unwrap();
    let generated = adapter(CoreId::SingBox).generate_config(&disabled).unwrap();
    let document: Value = serde_json::from_slice(&generated.content).unwrap();
    assert!(document["outbounds"][0].get("encryption").is_none());

    let enabled = parse_proxy_url(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=mlkem768x25519plus.native.1rtt.key",
    )
    .unwrap();
    assert_eq!(
        adapter(CoreId::SingBox).compatibility(&enabled).status,
        CompatibilityStatus::Unsupported
    );
    assert!(adapter(CoreId::Xray).compatibility(&enabled).is_supported());
    assert!(
        adapter(CoreId::Mihomo)
            .compatibility(&enabled)
            .is_supported()
    );
}
