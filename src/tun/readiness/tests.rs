use super::*;
use std::time::Duration;

fn expected() -> ReadinessExpectation<'static> {
    ReadinessExpectation {
        interface_name: "tun-proxyctl",
        interface_index: 77,
        core_mark: 0x42,
        core_mark_mask: 0xff,
    }
}

fn healthy() -> ReadinessEvidence {
    ReadinessEvidence {
        core_process_verified: true,
        local_listener: Some("127.0.0.1:1080".parse().unwrap()),
        tun_interface: Some(InterfaceEvidence {
            name: "tun-proxyctl".into(),
            index: 77,
        }),
        route_policy_verified: true,
        core_outbound_socket_mark: Some(0x42),
        physical_egress_bypass_verified: true,
        proxied_traffic_verified: true,
        dns_unchanged: true,
        firewall_unchanged: true,
    }
}

#[cfg(target_os = "linux")]
#[test]
fn parses_proc_tcp_ipv4_and_ipv6_endpoints() {
    assert_eq!(
        parse_proc_tcp_endpoint("0100007F:0438", false),
        Some(("127.0.0.1".parse().unwrap(), 1080))
    );
    assert_eq!(
        parse_proc_tcp_endpoint("00000000000000000000000001000000:0438", true),
        Some(("::1".parse().unwrap(), 1080))
    );
    assert_eq!(parse_proc_tcp_endpoint("bad:0438", false), None);
    assert_eq!(parse_proc_tcp_endpoint("0100007F:0438", true), None);
}

#[test]
fn parses_kernel_rule_mark_and_mask_from_iproute2_json_shapes() {
    assert_eq!(
        parse_rule_mark(Some(&serde_json::json!("0x42/0xff")), None),
        Some((0x42, 0xff))
    );
    assert_eq!(
        parse_rule_mark(Some(&serde_json::json!("66/255")), None),
        Some((66, 255))
    );
    // iproute2 JSON can expose FRA_FWMARK and FRA_FWMASK as separate fields.
    assert_eq!(
        parse_rule_mark(
            Some(&serde_json::json!("0x41234567")),
            Some(&serde_json::json!("0x7fffffff"))
        ),
        Some((0x41234567, 0x7fffffff))
    );
    assert_eq!(
        parse_rule_mark(
            Some(&serde_json::json!(0x41234567u32)),
            Some(&serde_json::json!(0x7fff_ffffu32))
        ),
        Some((0x41234567, 0x7fffffff))
    );
    assert_eq!(
        parse_rule_mark(Some(&serde_json::json!("0x42")), None),
        Some((0x42, u32::MAX))
    );
    assert_eq!(
        parse_rule_mark(
            Some(&serde_json::json!("0x42/0xff")),
            Some(&serde_json::json!("0xffff"))
        ),
        None
    );
    assert_eq!(
        parse_rule_mark(
            Some(&serde_json::json!("0x100")),
            Some(&serde_json::json!("0xff"))
        ),
        None
    );
    assert_eq!(
        parse_rule_mark(Some(&serde_json::json!("invalid/0xff")), None),
        None
    );
}

#[cfg(target_os = "linux")]
#[test]
fn readiness_can_only_accept_a_mark_from_a_valid_broker_response() {
    use crate::tun::{
        privilege_broker::{
            BROKER_REQUEST_VERSION, BrokerSocketTransport, SocketMarkBrokerResponse,
        },
        socket_diag_records::{SocketAddressFamily, SocketDiagnosticRecord},
    };
    use std::net::{IpAddr, Ipv4Addr};
    let response = SocketMarkBrokerResponse {
        version: BROKER_REQUEST_VERSION,
        expected_peer: "198.51.100.8:443".parse().unwrap(),
        transport: BrokerSocketTransport::Tcp,
        expected_mark: 0x42,
        mark_mask: 0xff,
        records: vec![SocketDiagnosticRecord {
            family: SocketAddressFamily::Ipv4,
            state: 1,
            local_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 40000,
            remote_address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)),
            remote_port: 443,
            inode: 9,
            mark: 0x42,
        }],
    };
    let mut evidence = healthy();
    evidence.core_outbound_socket_mark = None;
    verify_readiness_with_socket_mark(
        &expected(),
        &evidence,
        &response,
        "198.51.100.8:443".parse().unwrap(),
        BrokerSocketTransport::Tcp,
    )
    .unwrap();
    assert!(
        verify_readiness_with_socket_mark(
            &expected(),
            &evidence,
            &response,
            "198.51.100.9:443".parse().unwrap(),
            BrokerSocketTransport::Tcp,
        )
        .is_err()
    );
    let mut empty = response;
    empty.records.clear();
    assert!(
        verify_readiness_with_socket_mark(
            &expected(),
            &evidence,
            &empty,
            "198.51.100.8:443".parse().unwrap(),
            BrokerSocketTransport::Tcp,
        )
        .is_err()
    );
}

#[test]
fn rejects_invalid_expected_interface_identity_before_evaluating_evidence() {
    let mut expected = expected();
    expected.interface_name = "bad/name";
    assert!(verify_readiness(&expected, &healthy()).is_err());
    expected.interface_name = "tun-proxyctl";
    expected.interface_index = 0;
    assert!(verify_readiness(&expected, &healthy()).is_err());
}

#[test]
fn accepts_only_complete_end_to_end_readiness_evidence() {
    verify_readiness(&expected(), &healthy()).unwrap();
}

#[test]
fn process_and_listener_alone_are_not_dataplane_readiness() {
    let mut evidence = healthy();
    evidence.route_policy_verified = false;
    assert!(verify_readiness(&expected(), &evidence).is_err());
    evidence.route_policy_verified = true;
    evidence.physical_egress_bypass_verified = false;
    assert!(verify_readiness(&expected(), &evidence).is_err());
    evidence.physical_egress_bypass_verified = true;
    evidence.proxied_traffic_verified = false;
    assert!(verify_readiness(&expected(), &evidence).is_err());
}

#[test]
fn requires_the_observed_proxy_outbound_mark_to_match_the_policy() {
    let mut evidence = healthy();
    evidence.core_outbound_socket_mark = None;
    assert!(verify_readiness(&expected(), &evidence).is_err());

    evidence.core_outbound_socket_mark = Some(0x41);
    assert!(verify_readiness(&expected(), &evidence).is_err());

    evidence.core_outbound_socket_mark = Some(0x142);
    evidence.physical_egress_bypass_verified = false;
    assert!(
        verify_readiness(&expected(), &evidence)
            .unwrap_err()
            .to_string()
            .contains("physical-egress")
    );
}

#[test]
fn rejects_invalid_expected_core_mark_policy() {
    let mut expected = expected();
    expected.core_mark = 0;
    assert!(verify_readiness(&expected, &healthy()).is_err());
    expected.core_mark = 0x100;
    expected.core_mark_mask = 0xff;
    assert!(verify_readiness(&expected, &healthy()).is_err());
    expected.core_mark = 0x8000_0000;
    expected.core_mark_mask = u32::MAX;
    assert!(verify_readiness(&expected, &healthy()).is_err());
}

#[test]
fn rejects_wildcard_and_non_loopback_proxy_listeners() {
    for address in [
        "0.0.0.0:1080",
        "192.0.2.10:1080",
        "[::]:1080",
        "127.0.0.1:0",
    ] {
        let mut evidence = healthy();
        evidence.local_listener = Some(address.parse().unwrap());
        assert!(
            verify_readiness(&expected(), &evidence).is_err(),
            "accepted non-loopback listener {address}"
        );
    }
    let mut evidence = healthy();
    evidence.local_listener = Some("[::1]:1080".parse().unwrap());
    verify_readiness(&expected(), &evidence).unwrap();
}

#[test]
fn rejects_foreign_or_replaced_tun_interfaces() {
    for interface in [
        InterfaceEvidence {
            name: "tun-foreign".into(),
            index: 77,
        },
        InterfaceEvidence {
            name: "tun-proxyctl".into(),
            index: 78,
        },
    ] {
        let mut evidence = healthy();
        evidence.tun_interface = Some(interface);
        assert!(verify_readiness(&expected(), &evidence).is_err());
    }
}

#[test]
fn rejects_missing_listener_interface_or_system_isolation() {
    let mut evidence = healthy();
    evidence.local_listener = None;
    assert!(verify_readiness(&expected(), &evidence).is_err());
    let mut evidence = healthy();
    evidence.tun_interface = None;
    assert!(verify_readiness(&expected(), &evidence).is_err());
    let mut evidence = healthy();
    evidence.dns_unchanged = false;
    assert!(verify_readiness(&expected(), &evidence).is_err());
    let mut evidence = healthy();
    evidence.firewall_unchanged = false;
    assert!(verify_readiness(&expected(), &evidence).is_err());
}

#[cfg(all(test, target_os = "linux"))]
mod http_tun_probe_tests {
    #[test]
    fn validates_xray_tun_link_mtu_and_dual_stack_gateway_addresses() {
        let record = serde_json::json!({
            "ifname": "tun-proxyctl",
            "ifindex": 42,
            "mtu": 1500,
            "flags": ["POINTOPOINT", "NOARP", "UP", "LOWER_UP"],
            "addr_info": [
                {"family":"inet","local":"198.18.0.1","prefixlen":30},
                {"family":"inet6","local":"fdfe:dcba:9876::1","prefixlen":126}
            ]
        });
        assert!(super::validate_xray_tun_address_record(&record, "tun-proxyctl", 42).is_ok());
        assert!(super::validate_xray_tun_address_record(&record, "tun-proxyctl", 43).is_err());
        let mut wrong_mtu = record.clone();
        wrong_mtu["mtu"] = serde_json::json!(9000);
        assert!(super::validate_xray_tun_address_record(&wrong_mtu, "tun-proxyctl", 42).is_err());
        let mut missing_ipv6 = record.clone();
        missing_ipv6["addr_info"].as_array_mut().unwrap().pop();
        assert!(
            super::validate_xray_tun_address_record(&missing_ipv6, "tun-proxyctl", 42).is_err()
        );
    }

    #[test]
    fn validates_the_exact_unmarked_kernel_route_result() {
        let plan = super::super::super::route_policy::RoutingPolicyPlan::new(
            10001,
            10002,
            10003,
            0x4123_4567,
            0x7fff_ffff,
            "tun-proxyctl",
            42,
        );
        let accepted: serde_json::Value = serde_json::json!({
            "dev": "tun-proxyctl",
            "table": 10001
        });
        assert!(super::validate_unmarked_route_record(&accepted, &plan).is_ok());
        let wrong_device = serde_json::json!({"dev":"eth0","table":10001});
        assert!(super::validate_unmarked_route_record(&wrong_device, &plan).is_err());
        let wrong_table = serde_json::json!({"dev":"tun-proxyctl","table":254});
        assert!(super::validate_unmarked_route_record(&wrong_table, &plan).is_err());
        let incomplete = serde_json::json!({"dev":"tun-proxyctl"});
        assert!(super::validate_unmarked_route_record(&incomplete, &plan).is_err());
    }

    use super::*;

    fn target() -> HttpProbeTarget {
        HttpProbeTarget {
            destination: "192.0.2.80:80".parse().unwrap(),
            host_header: "probe.example".into(),
            path: "/health".into(),
            expected_status: 200,
        }
    }

    #[test]
    fn dual_stack_probe_targets_require_one_address_per_family() {
        let ipv4 = HttpProbeTarget {
            destination: "198.51.100.10:80".parse().unwrap(),
            host_header: "probe.example".into(),
            path: "/health".into(),
            expected_status: 204,
        };
        let ipv6 = HttpProbeTarget {
            destination: "[2001:db8::10]:80".parse().unwrap(),
            host_header: "probe.example".into(),
            path: "/health".into(),
            expected_status: 204,
        };
        assert!(validate_dual_stack_probe_targets(&[ipv4.clone(), ipv6.clone()]).is_ok());
        assert!(validate_dual_stack_probe_targets(std::slice::from_ref(&ipv4)).is_err());
        assert!(validate_dual_stack_probe_targets(&[ipv4.clone(), ipv4]).is_err());
        assert!(validate_dual_stack_probe_targets(&[ipv6.clone(), ipv6.clone()]).is_err());
        assert!(validate_dual_stack_probe_targets(&[ipv6]).is_err());
    }

    #[test]
    fn validates_explicit_numeric_http_probe_target() {
        assert!(target().validate().is_ok());
    }

    #[test]
    fn rejects_http_probe_header_and_request_injection() {
        let mut value = target();
        value.host_header = "probe.example\r\nX-Injected: yes".into();
        assert!(value.validate().is_err());
        value = target();
        value.path = "/health\r\nHost: attacker.example".into();
        assert!(value.validate().is_err());
    }

    #[test]
    fn rejects_unspecified_http_probe_destinations() {
        let mut value = target();
        value.destination = "0.0.0.0:80".parse().unwrap();
        assert!(value.validate().is_err());
    }

    #[test]
    fn parses_http_status_without_accepting_malformed_responses() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n";
        assert_eq!(parse_http_status(response).unwrap(), 200);
        assert!(parse_http_status(b"not-http\r\n").is_err());
    }

    #[test]
    fn persistent_readiness_response_rejects_connection_close() {
        assert!(super::http_response_allows_keepalive(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap());
        assert!(
            !super::http_response_allows_keepalive(
                b"HTTP/1.1 204 No Content\r\nConnection: keep-alive, close\r\n\r\n"
            )
            .unwrap()
        );
    }

    #[test]
    fn parser_requires_complete_supported_status_line() {
        assert!(parse_http_status(b"HTTP/2 200 OK\r\n").is_err());
        assert!(parse_http_status(b"HTTP/1.1 700 Bad\r\n").is_err());
        assert!(parse_http_status(b"HTTP/1.1 nope Bad\r\n").is_err());
    }
    #[test]
    fn tun_readiness_retries_transient_io_failure_once_with_bounded_backoff() {
        use std::{cell::Cell, io};
        let attempts = Cell::new(0);
        let started = std::time::Instant::now();
        let result = run_tun_readiness_probe_with_retry(
            Duration::from_secs(2),
            || Ok(true),
            |_attempt_timeout| {
                let attempt = attempts.get() + 1;
                attempts.set(attempt);
                if attempt == 1 {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "temporary timeout").into())
                } else {
                    Ok("ready")
                }
            },
        )
        .unwrap();
        assert_eq!(result, "ready");
        assert_eq!(attempts.get(), 2);
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn tun_readiness_does_not_retry_non_transient_probe_failures() {
        use std::{cell::Cell, io};
        let attempts = Cell::new(0);
        let result = run_tun_readiness_probe_with_retry::<(), _, _>(
            Duration::from_secs(1),
            || Ok(true),
            |_attempt_timeout| {
                attempts.set(attempts.get() + 1);
                Err(io::Error::new(io::ErrorKind::InvalidData, "invalid response").into())
            },
        );
        assert!(result.is_err());
        assert_eq!(attempts.get(), 1);
    }

    #[test]
    fn tun_readiness_does_not_retry_after_core_exit() {
        use std::{cell::Cell, io};
        let attempts = Cell::new(0);
        let result = run_tun_readiness_probe_with_retry::<(), _, _>(
            Duration::from_secs(1),
            || Ok(false),
            |_attempt_timeout| {
                attempts.set(attempts.get() + 1);
                Err(io::Error::new(io::ErrorKind::ConnectionReset, "connection reset").into())
            },
        );
        assert!(result.is_err());
        assert_eq!(attempts.get(), 1);
    }
}
