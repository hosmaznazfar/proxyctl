//! Opt-in native conformance checks for the sanitized adapter fixture matrix.
//!
//! Run with:
//! `cargo test --test native_adapter_validation -- --ignored --nocapture`
//!
//! The test uses only proxyctl-managed binaries and their config-check modes. It never starts a
//! proxy core or changes system networking.

use base64::{Engine as _, engine::general_purpose};
use proxyctl::{
    cores::{CoreId, adapters, adapters::TunOutboundMark, core_binary_path},
    parser::parse_proxy_url,
};

struct Fixture {
    name: &'static str,
    url: String,
    supported_by: &'static [CoreId],
}

#[test]
#[ignore = "requires all three proxyctl-managed core binaries"]
fn validates_supported_adapter_fixtures_with_native_core_binaries() {
    let executables = CoreId::ALL
        .into_iter()
        .map(|core| {
            let path = core_binary_path(core).expect("managed core path should resolve");
            assert!(
                path.is_file(),
                "{core} is not installed at {}; run `proxyctl setup` first",
                path.display()
            );
            (core, path)
        })
        .collect::<Vec<_>>();

    let fixtures = fixtures();
    let tun_mark = TunOutboundMark::new(0x100, 0xffff)
        .expect("native TUN validation mark should satisfy the shared contract");
    let mut validated = 0usize;
    let mut benchmark_configs_validated = 0usize;
    let mut activation_configs_validated = 0usize;
    let mut tun_configs_validated = 0usize;

    for fixture in &fixtures {
        let node = parse_proxy_url(&fixture.url)
            .unwrap_or_else(|error| panic!("fixture '{}' failed to parse: {error}", fixture.name));

        for (core, executable) in &executables {
            let adapter = adapters::adapter(*core);
            let compatibility = adapter.compatibility(&node);
            let expected = fixture.supported_by.contains(core);

            assert_eq!(
                compatibility.is_supported(),
                expected,
                "fixture '{}' compatibility mismatch for {core}: {:?}",
                fixture.name,
                compatibility.reason
            );

            if !expected {
                continue;
            }

            let generated = adapter.generate_config(&node).unwrap_or_else(|error| {
                panic!(
                    "fixture '{}' config generation failed for {core}: {error:#}",
                    fixture.name
                )
            });
            if let Err(error) =
                adapters::validation::validate_generated_config(*core, &generated, executable)
            {
                let diagnostic = if *core == CoreId::Xray {
                    xray_validation_diagnostic(&generated, executable)
                } else {
                    String::new()
                };
                panic!(
                    "native validation failed for fixture '{}' on {core}: {error:#}\\n{diagnostic}",
                    fixture.name
                );
            }
            validated += 1;

            let benchmark_generated = adapter
                .generate_benchmark_config(&node, 43127)
                .unwrap_or_else(|error| {
                    panic!(
                        "fixture '{}' benchmark config generation failed for {core}: {error:#}",
                        fixture.name
                    )
                });
            if let Err(error) = adapters::validation::validate_generated_config(
                *core,
                &benchmark_generated,
                executable,
            ) {
                let diagnostic = if *core == CoreId::Xray {
                    xray_validation_diagnostic(&benchmark_generated, executable)
                } else {
                    String::new()
                };
                panic!(
                    "native benchmark config validation failed for fixture '{}' on {core}: {error:#}\\n{diagnostic}",
                    fixture.name
                );
            }
            benchmark_configs_validated += 1;

            let activation_generated = adapter
                .generate_activation_config(&node, 43128)
                .unwrap_or_else(|error| {
                    panic!(
                        "fixture '{}' activation config generation failed for {core}: {error:#}",
                        fixture.name
                    )
                });
            if let Err(error) = adapters::validation::validate_generated_config(
                *core,
                &activation_generated,
                executable,
            ) {
                let diagnostic = if *core == CoreId::Xray {
                    xray_validation_diagnostic(&activation_generated, executable)
                } else {
                    String::new()
                };
                panic!(
                    "native activation config validation failed for fixture '{}' on {core}: {error:#}\\n{diagnostic}",
                    fixture.name
                );
            }
            activation_configs_validated += 1;
            // This validates native schema acceptance only. It does not establish that
            // Mihomo socket marking avoids proxy-looping during live TUN use.

            let tun_generated = adapter
                .generate_tun_activation_config(&node, 43129, tun_mark)
                .unwrap_or_else(|error| {
                    panic!(
                        "fixture '{}' marked TUN config generation failed for {core}: {error:#}",
                        fixture.name
                    )
                });
            if let Err(error) =
                adapters::validation::validate_generated_config(*core, &tun_generated, executable)
            {
                let diagnostic = if *core == CoreId::Xray {
                    xray_validation_diagnostic(&tun_generated, executable)
                } else {
                    String::new()
                };
                panic!(
                    "native TUN config validation failed for fixture '{}' on {core}: {error:#}\n{diagnostic}",
                    fixture.name
                );
            }
            tun_configs_validated += 1;
        }
    }

    println!(
        "Native validation succeeded for {validated} standard configs, {benchmark_configs_validated} loopback benchmark configs, {activation_configs_validated} shared SOCKS5/HTTP activation configs, and {tun_configs_validated} marked native TUN activation configs (schema acceptance only; not live routing verification) across {} fixtures.",
        fixtures.len()
    );
}

/// Re-run a failed Xray check and expose its native diagnostic. This is deliberately
/// limited to this integration test: its fixtures contain synthetic credentials only.
/// Production validation errors must never include core output or generated config content.
fn xray_validation_diagnostic(
    generated: &adapters::GeneratedConfig,
    executable: &std::path::Path,
) -> String {
    use std::{io::Write, process::Command};
    let mut config = tempfile::Builder::new()
        .suffix(".json")
        .tempfile()
        .expect("temporary JSON config should be created");
    config
        .write_all(&generated.content)
        .expect("temporary config should be written");

    match Command::new(executable)
        .arg("run")
        .arg("-test")
        .arg("-c")
        .arg(config.path())
        .output()
    {
        Ok(output) => format!(
            "Xray diagnostic (stdout):\\n{}\\nXray diagnostic (stderr):\\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
        Err(error) => format!("Could not collect Xray diagnostic: {error}"),
    }
}

fn fixtures() -> Vec<Fixture> {
    use CoreId::{Mihomo, SingBox, Xray};

    let all = &[SingBox, Xray, Mihomo];
    let sing_box_and_mihomo = &[SingBox, Mihomo];
    let xray_only = &[Xray];
    let xray_and_mihomo = &[Xray, Mihomo];

    let vmess = |json: &str| {
        format!(
            "vmess://{}",
            general_purpose::STANDARD.encode(json.as_bytes())
        )
    };

    let xhttp_extra = serde_json::json!({
        "scStreamUpServerSecs": "20-80",
        "xPaddingBytes": "100-1000",
        "xmux": {
            "cMaxReuseTimes": "0",
            "hMaxRequestTimes": "600-900",
            "hMaxReusableSecs": "1800-3000",
            "maxConcurrency": "16-32",
            "maxConnections": "0"
        }
    });
    let encoded_extra = url::form_urlencoded::byte_serialize(xhttp_extra.to_string().as_bytes())
        .collect::<String>();
    // Xray expects ML-DSA-65 verification material as unpadded base64url encoding
    // of exactly 1,952 bytes; the deterministic bytes are synthetic test data.
    let mldsa_verify = general_purpose::URL_SAFE_NO_PAD.encode([0x42; 1952]);

    // Xray 26.7.11+ rejects unencrypted VLESS to public addresses. Use the reserved
    // private `.local` test domain for fixtures that intentionally omit TLS/REALITY.
    vec![
        Fixture {
            name: "basic VLESS",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443".into(),
            supported_by: all,
        },
        Fixture {
            name: "VLESS TLS, ALPN and fingerprint",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?security=tls&sni=tls.example.com&alpn=h2,http%2F1.1&fp=chrome".into(),
            supported_by: all,
        },
        Fixture {
            name: "VLESS Vision flow",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?security=tls&flow=xtls-rprx-vision".into(),
            supported_by: all,
        },
        Fixture {
            name: "VLESS REALITY",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?security=reality&sni=www.example.com&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=0123456789abcdef".into(),
            supported_by: all,
        },
        Fixture {
            name: "REALITY SpiderX",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?security=reality&sni=www.example.com&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=0123456789abcdef&spx=%2Fdns-query".into(),
            supported_by: xray_only,
        },
        Fixture {
            name: "REALITY ML-DSA-65 verification",
            url: format!(
                "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?security=reality&sni=www.example.com&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=0123456789abcdef&mldsa65Verify={mldsa_verify}"
            ),
            supported_by: xray_only,
        },
        Fixture {
            name: "VMess REALITY",
            url: vmess(r#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"tcp","tls":"reality","sni":"www.example.com","fp":"chrome","pbk":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","sid":"0123456789abcdef"}"#),
            supported_by: xray_only,
        },
        Fixture {
            name: "WebSocket Host distinct from TLS SNI",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?type=ws&host=cdn.example.com&path=%2Fsocket&security=tls&sni=tls.example.com".into(),
            supported_by: all,
        },
        Fixture {
            name: "WebSocket early data",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?type=ws&path=%2Fws&ed=2048&eh=Sec-WebSocket-Protocol".into(),
            supported_by: all,
        },
        Fixture {
            name: "standard gRPC",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?type=grpc&serviceName=proxy.Service".into(),
            supported_by: all,
        },
        Fixture {
            name: "gRPC authority and multi mode",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?type=grpc&serviceName=proxy.Service&authority=grpc.example.com&mode=multi".into(),
            supported_by: xray_only,
        },
        Fixture {
            name: "HTTP/2 transport",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?type=http&host=cdn.example.com&path=%2Fh2&security=tls&sni=tls.example.com".into(),
            supported_by: sing_box_and_mihomo,
        },
        Fixture {
            name: "HTTPUpgrade transport",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?type=httpupgrade&host=cdn.example.com&path=%2Fupgrade".into(),
            supported_by: all,
        },
        Fixture {
            name: "VLESS XHTTP",
            url: "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?type=xhttp&mode=packet-up&host=cdn.example.com&path=%2Fapi".into(),
            supported_by: xray_and_mihomo,
        },
        Fixture {
            name: "VLESS XHTTP extra settings",
            url: format!(
                "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?type=xhttp&extra={encoded_extra}"
            ),
            supported_by: xray_and_mihomo,
        },
        Fixture {
            name: "VLESS REALITY XHTTP auto mode with stream extras",
            url: format!(
                "vless://11111111-1111-4111-8111-111111111111@proxy.local:443?encryption=none&security=reality&sni=ment.fixture.invalid&fp=firefox&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=80c8ca3c&type=xhttp&host=ment.fixture.invalid&path=%2Fassets%2Fv49%2Fmedia&mode=auto&extra={encoded_extra}"
            ),
            supported_by: xray_and_mihomo,
        },
        Fixture {
            name: "VMess XHTTP",
            url: vmess(r#"{"add":"vmess.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"xhttp","type":"stream-one","host":"cdn.example.com","path":"/xhttp","tls":"tls"}"#),
            supported_by: xray_only,
        },
        Fixture {
            name: "Trojan TLS",
            url: "trojan://fixture-password@proxy.local:443?sni=tls.example.com&alpn=h2".into(),
            supported_by: all,
        },
        Fixture {
            name: "Shadowsocks basic",
            url: "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:8388".into(),
            supported_by: all,
        },
        Fixture {
            name: "Shadowsocks obfs-local",
            url: "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com".into(),
            supported_by: sing_box_and_mihomo,
        },
        Fixture {
            name: "Shadowsocks v2ray-plugin",
            url: "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:8388/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws".into(),
            supported_by: sing_box_and_mihomo,
        },
        Fixture {
            name: "Hysteria2 basic TLS",
            url: "hysteria2://fixture-password@proxy.local:443?sni=tls.example.com&alpn=h3".into(),
            supported_by: sing_box_and_mihomo,
        },
        Fixture {
            name: "Hysteria2 Salamander obfuscation",
            url: "hysteria2://fixture-password@proxy.local:443?obfs=salamander&obfs-password=fixture-obfs-password".into(),
            supported_by: sing_box_and_mihomo,
        },
        Fixture {
            name: "Hysteria2 Gecko packet-size controls",
            url: "hysteria2://fixture-password@proxy.local:443?obfs=gecko&obfs-password=fixture-obfs-password&obfs-min-packet-size=512&obfs-max-packet-size=1200".into(),
            supported_by: sing_box_and_mihomo,
        },
    ]
}

#[cfg(feature = "import-sing-box")]
#[test]
#[ignore = "requires installed sing-box and Mihomo binaries"]
fn validates_native_snell_outbounds() {
    use proxyctl::parser::structured;
    let fixtures = [
        r#"{"outbounds":[{"type":"snell","tag":"snell-v4","server":"snell.fixture.invalid","server_port":44046,"version":4,"psk":"synthetic-snell-psk","obfs_mode":"http","obfs_host":"obfs.fixture.invalid"}]}"#,
        r#"{"outbounds":[{"type":"snell","tag":"snell-v6","server":"snell-v6.fixture.invalid","server_port":44046,"version":6,"psk":"123456789012","userkey":"synthetic-userkey","mode":"default"}]}"#,
    ];
    for input in fixtures {
        let node = structured::parse_profile(input).unwrap().remove(0);
        for core in [CoreId::SingBox, CoreId::Mihomo] {
            let executable = core_binary_path(core).expect("managed core path should resolve");
            assert!(executable.is_file(), "{core} is not installed");
            let generated = adapters::adapter(core).generate_config(&node).unwrap();
            adapters::validation::validate_generated_config(core, &generated, &executable)
                .unwrap_or_else(|error| {
                    panic!("native Snell config rejected by {core}: {error:#}")
                });
        }
    }
}

#[cfg(feature = "import-mihomo")]
#[test]
#[ignore = "requires installed Mihomo 1.19.34 or newer binary"]
fn validates_native_mihomo_extended_protocol_outbounds() {
    use proxyctl::parser::mihomo;
    let input = r#"proxies:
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
  - name: mieru-range
    type: mieru
    server: mieru.fixture.invalid
    port-range: 2090-2099
    transport: UDP
    username: synthetic-user
    password: synthetic-password
    multiplexing: MULTIPLEXING_HIGH
    handshake-mode: HANDSHAKE_NO_WAIT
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
    let nodes = mihomo::parse_profile(input).unwrap();
    let executable = core_binary_path(CoreId::Mihomo).expect("managed Mihomo path should resolve");
    assert!(executable.is_file(), "Mihomo is not installed");
    for node in nodes {
        let generated = adapters::adapter(CoreId::Mihomo)
            .generate_config(&node)
            .unwrap();
        adapters::validation::validate_generated_config(CoreId::Mihomo, &generated, &executable)
            .unwrap_or_else(|error| {
                panic!(
                    "native {:?} config rejected by Mihomo: {error:#}",
                    node.protocol
                )
            });
    }
}

#[cfg(all(feature = "import-mihomo", feature = "import-ovpn"))]
#[test]
#[ignore = "requires installed Mihomo binary"]
fn validates_native_mihomo_openvpn_outbounds() {
    use proxyctl::parser::{mihomo, openvpn};
    let ca = include_str!("fixtures/openvpn/ca.pem").trim();
    let key = include_str!("fixtures/openvpn/client.key").trim();
    let indent = |value: &str| {
        value
            .lines()
            .map(|line| format!("      {line}\n"))
            .collect::<String>()
    };
    let input = format!(
        "proxies:\n  - name: openvpn-password\n    type: openvpn\n    server: vpn.fixture.invalid\n    username: synthetic-user\n    password: synthetic-password\n    ca: |-\n{}    proto: udp\n    data-ciphers: [AES-256-GCM, AES-128-GCM]\n",
        indent(ca)
    );
    let mut nodes = mihomo::parse_profile(&input).unwrap();
    let profile = format!(
        "client\nproto udp\nremote vpn-file.fixture.invalid 1194 udp\n<ca>\n{ca}\n</ca>\n<cert>\n{ca}\n</cert>\n<key>\n{key}\n</key>\n"
    );
    nodes.extend(openvpn::parse_profile(&profile).unwrap());
    let executable = core_binary_path(CoreId::Mihomo).expect("managed Mihomo path should resolve");
    assert!(executable.is_file(), "Mihomo is not installed");
    for node in nodes {
        let generated = adapters::adapter(CoreId::Mihomo)
            .generate_config(&node)
            .unwrap();
        adapters::validation::validate_generated_config(CoreId::Mihomo, &generated, &executable)
            .unwrap_or_else(|error| panic!("native OpenVPN config rejected by Mihomo: {error:#}"));
    }
}

#[cfg(feature = "import-mihomo")]
#[test]
#[ignore = "requires installed Mihomo binary"]
fn validates_native_mihomo_ssh_outbounds() {
    use proxyctl::parser::mihomo;
    let input = r#"proxies:
  - name: ssh-native
    type: ssh
    server: ssh.fixture.invalid
    port: 22
    username: synthetic-user
    password: synthetic-password
"#;
    let node = mihomo::parse_profile(input).unwrap().remove(0);
    let executable = core_binary_path(CoreId::Mihomo).expect("managed Mihomo path should resolve");
    assert!(executable.is_file(), "Mihomo is not installed");
    let generated = adapters::adapter(CoreId::Mihomo)
        .generate_config(&node)
        .unwrap();
    adapters::validation::validate_generated_config(CoreId::Mihomo, &generated, &executable)
        .unwrap_or_else(|error| panic!("native SSH config rejected by Mihomo: {error:#}"));
}

#[test]
#[ignore = "requires the proxyctl-managed Mihomo binary"]
fn validates_imported_hysteria_v1_options_with_native_mihomo() {
    let executable = core_binary_path(CoreId::Mihomo).expect("managed Mihomo path should resolve");
    assert!(
        executable.is_file(),
        "Mihomo is not installed at {}; run proxyctl setup first",
        executable.display()
    );
    let yaml = r#"proxies:
  - name: hysteria-v1-native-fixture
    type: hysteria
    server: hy1.fixture.invalid
    port: 443
    ports: 1000,2000-3000
    auth-str: synthetic-auth
    protocol: wechat-video
    up: "30 Mbps"
    down: "200 Mbps"
    recv-window-conn: 12582912
    recv-window: 52428800
    fast-open: true
    hop-interval: 17
    disable-mtu-discovery: true
"#;
    let node = proxy_import::mihomo::parse_profile(yaml)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let generated = adapters::adapter(CoreId::Mihomo)
        .generate_config(&node)
        .expect("Mihomo adapter should generate a config for imported Hysteria v1");
    adapters::validation::validate_generated_config(
        CoreId::Mihomo,
        &generated,
        &executable,
    )
    .expect("installed Mihomo should accept imported Hysteria v1 configuration");
}
