//! Persisted activation state and host-baseline snapshots.
use anyhow::ensure;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::cores::CoreId;

use super::system::ip_json_snapshot;

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct ActiveProcess {
    pub(super) pid: u32,
    pub(super) start_ticks: u64,
    pub(super) executable: PathBuf,
    pub(super) config: PathBuf,
    pub(super) node_id: u64,
    pub(super) core: String,
    pub(super) port: u16,
    #[serde(default)]
    pub(super) tun: Option<TunProcess>,
}
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct TunProcess {
    pub(super) unit: String,
    pub(super) uid: u32,
    pub(super) baseline: TunBaseline,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct TunBaseline {
    pub(super) interfaces: Vec<String>,
    pub(super) tun_interfaces: Vec<String>,
    pub(super) default_routes: Vec<String>,
    pub(super) dns_servers: Vec<String>,
    pub(super) resolv_conf_target: Option<String>,
    pub(super) ipv4_routes: Vec<String>,
    pub(super) ipv6_routes: Vec<String>,
    pub(super) ipv4_rules: Vec<String>,
    pub(super) ipv6_rules: Vec<String>,
}

impl TunBaseline {
    #[cfg(target_os = "linux")]
    pub(super) fn capture() -> anyhow::Result<Self> {
        let status = crate::tun::inspect()?;
        ensure!(
            status.routes_inspected && status.dns_inspected,
            "TUN activation requires readable baseline route and DNS state; no changes were made"
        );
        Ok(Self {
            interfaces: status.interfaces,
            tun_interfaces: status.tun_interfaces,
            default_routes: status.default_routes,
            dns_servers: status.dns_servers,
            resolv_conf_target: status.resolv_conf_target,
            ipv4_routes: ip_json_snapshot(&["-j", "-4", "route", "show", "table", "all"])?,
            ipv6_routes: ip_json_snapshot(&["-j", "-6", "route", "show", "table", "all"])?,
            ipv4_rules: ip_json_snapshot(&["-j", "-4", "rule", "show"])?,
            ipv6_rules: ip_json_snapshot(&["-j", "-6", "rule", "show"])?,
        })
    }
    #[cfg(target_os = "linux")]
    pub(super) fn differences(&self, current: &Self) -> Vec<String> {
        let mut differences = Vec::new();
        macro_rules! compare {
            ($field:ident, $label:literal) => {
                if self.$field != current.$field {
                    differences.push($label.to_owned());
                }
            };
        }
        compare!(interfaces, "network interfaces");
        compare!(tun_interfaces, "TUN/TAP interfaces");
        compare!(default_routes, "default routes");
        compare!(dns_servers, "DNS nameservers");
        compare!(resolv_conf_target, "resolv.conf target");
        compare!(ipv4_routes, "IPv4 routing tables");
        compare!(ipv6_routes, "IPv6 routing tables");
        compare!(ipv4_rules, "IPv4 policy rules");
        compare!(ipv6_rules, "IPv6 policy rules");
        differences
    }
}

pub(super) fn core_from_session_name(name: &str) -> Option<CoreId> {
    match name {
        "sing-box" => Some(CoreId::SingBox),
        "xray" => Some(CoreId::Xray),
        "mihomo" => Some(CoreId::Mihomo),
        _ => None,
    }
}
