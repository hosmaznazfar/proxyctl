#![cfg(feature = "import-share-link")]

//! Sanitized end-to-end import smoke tests for every currently supported share-link scheme.

use base64::{Engine as _, engine::general_purpose};
use proxyctl::{
    cores::{CoreId, adapters::adapter},
    parser::parse_proxy_url,
};

#[test]
fn every_supported_share_link_scheme_imports_and_reaches_a_core_adapter() {
    let vmess_payload = general_purpose::STANDARD.encode(
        br#"{"v":"2","ps":"fixture-vmess","add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","aid":"0","scy":"auto","net":"tcp","tls":"tls","sni":"vmess.example"}"#,
    );
    let fixtures = [
        (
            "VLESS",
            "vless://11111111-1111-4111-8111-111111111111@vless.example:443?security=tls&sni=vless.example",
        ),
        ("VMess", ""),
        (
            "Trojan",
            "trojan://fixture-password@trojan.example:443?sni=trojan.example",
        ),
        (
            "Shadowsocks",
            "ss://YWVzLTI1Ni1nY206Zml4dHVyZS1wYXNzd29yZA@ss.example:8388#fixture-ss",
        ),
        (
            "Hysteria2",
            "hysteria2://fixture-password@hy2.example:443?sni=hy2.example",
        ),
        (
            "Hysteria",
            "hysteria://hysteria.example:443?auth=fixture-auth&peer=hysteria.example&upmbps=100&downmbps=200",
        ),
        (
            "TUIC",
            "tuic://11111111-1111-4111-8111-111111111111:fixture-password@tuic.example:443?sni=tuic.example",
        ),
        (
            "AnyTLS",
            "anytls://fixture-password@anytls.example:443?sni=anytls.example",
        ),
        (
            "SOCKS5",
            "socks5://fixture-user:fixture-password@socks.example:1080",
        ),
        (
            "HTTP",
            "http://fixture-user:fixture-password@http.example:8080",
        ),
    ];

    let ssr_password = general_purpose::STANDARD_NO_PAD.encode("fixture-ssr-password");
    let ssr_payload = format!("ssr.example:8388:origin:aes-128-ctr:plain:{ssr_password}/?");
    let ssr_uri = format!(
        "ssr://{}",
        general_purpose::URL_SAFE_NO_PAD.encode(ssr_payload)
    );
    let ssr_node = parse_proxy_url(&ssr_uri).expect("SSR fixture must import successfully");
    assert!(
        adapter(CoreId::Mihomo)
            .compatibility(&ssr_node)
            .is_supported()
    );
    let ssr_config = adapter(CoreId::Mihomo).generate_config(&ssr_node).unwrap();
    serde_json::from_slice::<serde_json::Value>(&ssr_config.content)
        .expect("SSR Mihomo config must be valid JSON");
    assert!(
        adapter(CoreId::SingBox).compatibility(&ssr_node).status
            == proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );
    assert!(
        adapter(CoreId::Xray).compatibility(&ssr_node).status
            == proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );

    let wg_private = general_purpose::STANDARD.encode([4_u8; 32]);
    let wg_public = general_purpose::STANDARD.encode([5_u8; 32]);
    let wg_uri = format!(
        "wireguard://{wg_private}@wg.example:51820?publickey={wg_public}&address=10.10.0.2%2F32"
    );
    let wg_node = parse_proxy_url(&wg_uri).expect("WireGuard fixture must import successfully");
    assert!(
        adapter(CoreId::SingBox)
            .compatibility(&wg_node)
            .is_supported()
    );
    assert!(
        adapter(CoreId::Mihomo)
            .compatibility(&wg_node)
            .is_supported()
    );
    assert_eq!(
        adapter(CoreId::Xray).compatibility(&wg_node).status,
        proxyctl::cores::adapters::CompatibilityStatus::Unsupported
    );

    for (name, fixture) in fixtures {
        let owned;
        let url = if name == "VMess" {
            owned = format!("vmess://{vmess_payload}");
            owned.as_str()
        } else {
            fixture
        };
        let node = parse_proxy_url(url)
            .unwrap_or_else(|error| panic!("{name} fixture must import successfully: {error}"));
        let mut generated_by_any_core = false;

        for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
            let compatibility = adapter(core).compatibility(&node);
            if compatibility.is_supported() {
                let generated = adapter(core)
                    .generate_config(&node)
                    .unwrap_or_else(|error| panic!("{name} must map to {core}: {error}"));
                serde_json::from_slice::<serde_json::Value>(&generated.content).unwrap_or_else(
                    |error| panic!("{name} {core} config must be valid JSON: {error}"),
                );
                generated_by_any_core = true;
            }
        }

        assert!(
            generated_by_any_core,
            "{name} must be supported by at least one available core adapter"
        );
    }
}
