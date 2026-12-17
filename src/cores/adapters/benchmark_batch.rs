//! Multi-node benchmark configuration generation.
//!
//! Each target receives a dedicated loopback listener and a uniquely tagged outbound. The
//! listener protocol is selected with the benchmark settings.
//! The caller must pre-filter unsupported/invalid nodes before invoking this function.

use std::collections::HashSet;

use anyhow::{Context, ensure};
use serde_json::Value;

use crate::domain::ProxyNode;

use super::contract::{BenchmarkTarget, CoreAdapter};

pub(super) fn validate_targets<A: CoreAdapter + ?Sized>(
    adapter: &A,
    targets: &[BenchmarkTarget<'_>],
) -> anyhow::Result<()> {
    ensure!(
        !targets.is_empty(),
        "benchmark batch must contain at least one node"
    );
    let mut node_ids = HashSet::with_capacity(targets.len());
    let mut ports = HashSet::with_capacity(targets.len());
    for target in targets {
        ensure!(target.node_id > 0, "benchmark node ID must be non-zero");
        ensure!(
            target.listen_port > 0,
            "benchmark listener port must be non-zero"
        );
        ensure!(
            node_ids.insert(target.node_id),
            "benchmark batch contains a duplicate node ID"
        );
        ensure!(
            ports.insert(target.listen_port),
            "benchmark batch contains a duplicate listener port"
        );
        ensure!(
            adapter.compatibility(target.node).is_supported(),
            "benchmark batch contains a node unsupported by {}",
            adapter.core()
        );
    }
    Ok(())
}

pub(super) fn node_config<A: CoreAdapter + ?Sized>(
    adapter: &A,
    node: &ProxyNode,
) -> anyhow::Result<Value> {
    let generated = adapter
        .generate_config(node)
        .context("could not generate a node's native outbound configuration")?;
    serde_json::from_slice(&generated.content)
        .context("adapter generated an invalid JSON configuration")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cores::{CoreId, adapters::adapter},
        domain::BenchmarkProxyType,
        parser::parse_proxy_url,
    };

    fn targets<'a>(first: &'a ProxyNode, second: &'a ProxyNode) -> [BenchmarkTarget<'a>; 2] {
        [
            BenchmarkTarget {
                node_id: 11,
                node: first,
                listen_port: 43131,
                proxy_type: BenchmarkProxyType::Socks5,
            },
            BenchmarkTarget {
                node_id: 22,
                node: second,
                listen_port: 43132,
                proxy_type: BenchmarkProxyType::Socks5,
            },
        ]
    }

    #[test]
    fn every_adapter_routes_each_loopback_listener_to_its_own_outbound() {
        let first =
            parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@first.example:443")
                .unwrap();
        let second = parse_proxy_url("trojan://second-secret@second.example:8443").unwrap();

        for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
            let generated = adapter(core)
                .generate_benchmark_batch_config(&targets(&first, &second))
                .unwrap();
            let document: Value = serde_json::from_slice(&generated.content).unwrap();
            match core {
                CoreId::SingBox => {
                    assert_eq!(document["outbounds"].as_array().unwrap().len(), 2);
                    assert_eq!(document["inbounds"].as_array().unwrap().len(), 2);
                    assert_eq!(document["inbounds"][0]["listen"], "127.0.0.1");
                    assert_eq!(document["inbounds"][0]["listen_port"], 43131);
                    assert_eq!(document["inbounds"][1]["listen_port"], 43132);
                    assert_eq!(
                        document["route"]["rules"][0]["outbound"],
                        "proxyctl-benchmark-out-11"
                    );
                    assert_eq!(
                        document["route"]["rules"][1]["outbound"],
                        "proxyctl-benchmark-out-22"
                    );
                }
                CoreId::Xray => {
                    assert_eq!(document["outbounds"].as_array().unwrap().len(), 2);
                    assert_eq!(document["inbounds"].as_array().unwrap().len(), 2);
                    assert_eq!(document["inbounds"][0]["listen"], "127.0.0.1");
                    assert_eq!(document["inbounds"][0]["port"], 43131);
                    assert_eq!(document["inbounds"][1]["port"], 43132);
                    assert_eq!(
                        document["routing"]["rules"][0]["outboundTag"],
                        "proxyctl-benchmark-out-11"
                    );
                    assert_eq!(
                        document["routing"]["rules"][1]["outboundTag"],
                        "proxyctl-benchmark-out-22"
                    );
                }
                CoreId::Mihomo => {
                    assert_eq!(document["proxies"].as_array().unwrap().len(), 2);
                    assert_eq!(document["listeners"].as_array().unwrap().len(), 2);
                    assert_eq!(document["listeners"][0]["listen"], "127.0.0.1");
                    assert_eq!(document["listeners"][0]["port"], 43131);
                    assert_eq!(
                        document["listeners"][0]["proxy"],
                        "proxyctl-benchmark-out-11"
                    );
                    assert_eq!(document["listeners"][1]["port"], 43132);
                    assert_eq!(
                        document["listeners"][1]["proxy"],
                        "proxyctl-benchmark-out-22"
                    );
                    assert_eq!(document["allow-lan"], false);
                }
                            _ => unreachable!("test only exercises the explicitly listed core variants"),
}
            let serialized = String::from_utf8(generated.content).unwrap();
            assert!(!serialized.contains("first-secret"));
            assert!(serialized.contains("second-secret"));
        }
    }

    #[test]
    fn batch_generation_selects_socks5_or_http_inbounds() {
        let node = parse_proxy_url("trojan://secret@example.com:443").unwrap();
        for proxy_type in [BenchmarkProxyType::Socks5, BenchmarkProxyType::Http] {
            let targets = [BenchmarkTarget {
                node_id: 7,
                node: &node,
                listen_port: 43137,
                proxy_type,
            }];
            for core in [CoreId::SingBox, CoreId::Xray] {
                let generated = adapter(core)
                    .generate_benchmark_batch_config(&targets)
                    .unwrap();
                let document: Value = serde_json::from_slice(&generated.content).unwrap();
                match core {
                    CoreId::SingBox => assert_eq!(
                        document["inbounds"][0]["type"],
                        if proxy_type == BenchmarkProxyType::Socks5 {
                            "socks"
                        } else {
                            "http"
                        }
                    ),
                    CoreId::Xray => {
                        assert_eq!(document["inbounds"][0]["protocol"], "mixed");
                        assert_eq!(document["inbounds"][0]["settings"]["auth"], "noauth");
                        assert_eq!(document["inbounds"][0]["settings"]["udp"], true);
                        assert_eq!(document["inbounds"][0]["settings"]["ip"], "127.0.0.1");
                    }
                    CoreId::Mihomo => unreachable!(),
                                    _ => unreachable!("test only exercises the explicitly listed core variants"),
}
            }
        }
    }

    #[test]
    fn batch_generation_rejects_duplicate_ids_and_ports() {
        let first =
            parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@first.example:443")
                .unwrap();
        let second = parse_proxy_url("trojan://second-secret@second.example:8443").unwrap();

        let duplicate_id = [
            BenchmarkTarget {
                node_id: 11,
                node: &first,
                listen_port: 43131,
                proxy_type: BenchmarkProxyType::Socks5,
            },
            BenchmarkTarget {
                node_id: 11,
                node: &second,
                listen_port: 43132,
                proxy_type: BenchmarkProxyType::Socks5,
            },
        ];
        assert!(
            adapter(CoreId::SingBox)
                .generate_benchmark_batch_config(&duplicate_id)
                .is_err()
        );

        let duplicate_port = [
            BenchmarkTarget {
                node_id: 11,
                node: &first,
                listen_port: 43131,
                proxy_type: BenchmarkProxyType::Socks5,
            },
            BenchmarkTarget {
                node_id: 22,
                node: &second,
                listen_port: 43131,
                proxy_type: BenchmarkProxyType::Socks5,
            },
        ];
        assert!(
            adapter(CoreId::Xray)
                .generate_benchmark_batch_config(&duplicate_port)
                .is_err()
        );
    }

    #[test]
    fn unsupported_node_is_rejected_before_batch_document_is_emitted() {
        let first =
            parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@first.example:443")
                .unwrap();
        let unsupported = parse_proxy_url("hysteria2://secret@second.example:443").unwrap();
        let targets = [
            BenchmarkTarget {
                node_id: 11,
                node: &first,
                listen_port: 43131,
                proxy_type: BenchmarkProxyType::Socks5,
            },
            BenchmarkTarget {
                node_id: 22,
                node: &unsupported,
                listen_port: 43132,
                proxy_type: BenchmarkProxyType::Socks5,
            },
        ];
        assert!(
            adapter(CoreId::Xray)
                .generate_benchmark_batch_config(&targets)
                .is_err()
        );
    }
    #[test]
    fn synthetic_batch_scaling_keeps_one_listener_and_route_per_node() {
        let node =
            parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@batch.example:443")
                .unwrap();

        for count in [1_usize, 10, 50] {
            let targets = (0..count)
                .map(|index| BenchmarkTarget {
                    node_id: index as u64 + 1,
                    node: &node,
                    listen_port: 20_000 + index as u16,
                    proxy_type: BenchmarkProxyType::Socks5,
                })
                .collect::<Vec<_>>();

            for core in [CoreId::SingBox, CoreId::Xray, CoreId::Mihomo] {
                let generated = adapter(core)
                    .generate_benchmark_batch_config(&targets)
                    .unwrap();
                let document: Value = serde_json::from_slice(&generated.content).unwrap();
                let (inbounds, outbounds) = match core {
                    CoreId::SingBox => (
                        document["inbounds"].as_array().unwrap().len(),
                        document["outbounds"].as_array().unwrap().len(),
                    ),
                    CoreId::Xray => (
                        document["inbounds"].as_array().unwrap().len(),
                        document["outbounds"].as_array().unwrap().len(),
                    ),
                    CoreId::Mihomo => (
                        document["listeners"].as_array().unwrap().len(),
                        document["proxies"].as_array().unwrap().len(),
                    ),
                                    _ => unreachable!("test only exercises the explicitly listed core variants"),
};
                assert_eq!(
                    inbounds, count,
                    "{core} listener count at batch size {count}"
                );
                assert_eq!(
                    outbounds, count,
                    "{core} outbound count at batch size {count}"
                );
                match core {
                    CoreId::SingBox => {
                        assert_eq!(document["route"]["rules"].as_array().unwrap().len(), count);
                    }
                    CoreId::Xray => {
                        assert_eq!(
                            document["routing"]["rules"].as_array().unwrap().len(),
                            count
                        );
                    }
                    CoreId::Mihomo => {}
                                    _ => unreachable!("test only exercises the explicitly listed core variants"),
}
            }
        }
    }
}
