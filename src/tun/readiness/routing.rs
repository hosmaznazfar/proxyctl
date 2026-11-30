//! TUN interface, Xray addressing, and policy-routing evidence.
use anyhow::{Context, Result, ensure};

use super::evidence::InterfaceEvidence;

/// Verify the manifest-bound TUN interface against a fresh sysfs and NETLINK_ROUTE snapshot.
///
/// Both inventories must agree before this returns evidence. A matching name alone is never
/// sufficient because Linux may reuse an interface name after the original link disappears.
#[cfg(target_os = "linux")]
pub fn probe_tun_interface(
    interface_name: &str,
    interface_index: u32,
) -> Result<InterfaceEvidence> {
    ensure!(
        !interface_name.is_empty()
            && interface_name.len() <= 15
            && interface_name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
            && interface_index > 0,
        "expected TUN interface identity is invalid"
    );
    let snapshot = super::super::kernel_inventory::inspect_snapshot()
        .context("cannot capture live interface identity for TUN readiness")?;
    let matches = snapshot
        .interfaces
        .iter()
        .filter(|interface| interface.name == interface_name)
        .collect::<Vec<_>>();
    ensure!(
        matches.len() == 1,
        "manifest-bound TUN interface is missing or ambiguous"
    );
    let interface = matches[0];
    ensure!(
        interface.index == interface_index && interface.is_tun,
        "live interface name, ifindex, or link kind does not match the activation manifest"
    );
    Ok(InterfaceEvidence {
        name: interface.name.clone(),
        index: interface.index,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn probe_tun_interface(
    _interface_name: &str,
    _interface_index: u32,
) -> Result<InterfaceEvidence> {
    anyhow::bail!("live TUN interface probing is supported only on Linux");
}

/// Verify the interface address and MTU contract emitted by the Xray TUN adapter.
#[cfg(target_os = "linux")]
pub fn probe_xray_tun_addressing(interface_name: &str, interface_index: u32) -> Result<()> {
    ensure!(
        !interface_name.is_empty() && interface_name.len() <= 15 && interface_index > 0,
        "Xray TUN interface identity is invalid"
    );
    let output =
        super::super::kernel_inventory::run_ip(&["-j", "address", "show", "dev", interface_name])
            .context("cannot inspect Xray TUN interface addresses")?;
    let value: serde_json::Value = serde_json::from_slice(&output)
        .context("kernel returned invalid JSON for Xray TUN address inspection")?;
    let records = value
        .as_array()
        .context("Xray TUN address inspection did not return an array")?;
    ensure!(
        records.len() == 1,
        "Xray TUN address record is missing or ambiguous"
    );
    validate_xray_tun_address_record(&records[0], interface_name, interface_index)
}

#[cfg(not(target_os = "linux"))]
pub fn probe_xray_tun_addressing(_interface_name: &str, _interface_index: u32) -> Result<()> {
    anyhow::bail!("Xray TUN address verification is supported only on Linux");
}

#[cfg(target_os = "linux")]
pub(super) fn validate_xray_tun_address_record(
    record: &serde_json::Value,
    interface_name: &str,
    interface_index: u32,
) -> Result<()> {
    ensure!(
        record.get("ifname").and_then(serde_json::Value::as_str) == Some(interface_name)
            && record.get("ifindex").and_then(serde_json::Value::as_u64)
                == Some(u64::from(interface_index)),
        "Xray TUN address record does not match the manifest-bound interface identity"
    );
    ensure!(
        record.get("mtu").and_then(serde_json::Value::as_u64) == Some(1500),
        "Xray TUN interface MTU differs from the generated adapter contract"
    );
    ensure!(
        record
            .get("flags")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|flags| flags.iter().any(|flag| flag.as_str() == Some("UP"))),
        "Xray TUN interface is not administratively up"
    );
    let addresses = record
        .get("addr_info")
        .and_then(serde_json::Value::as_array)
        .context("Xray TUN interface has no address inventory")?;
    let ipv4 = addresses.iter().any(|address| {
        address.get("family").and_then(serde_json::Value::as_str) == Some("inet")
            && address.get("local").and_then(serde_json::Value::as_str) == Some("198.18.0.1")
            && address.get("prefixlen").and_then(serde_json::Value::as_u64) == Some(30)
    });
    let ipv6 = addresses.iter().any(|address| {
        address.get("family").and_then(serde_json::Value::as_str) == Some("inet6")
            && address.get("local").and_then(serde_json::Value::as_str) == Some("fdfe:dcba:9876::1")
            && address.get("prefixlen").and_then(serde_json::Value::as_u64) == Some(126)
    });
    ensure!(
        ipv4 && ipv6,
        "Xray TUN interface is missing one or more configured dual-stack gateway addresses"
    );
    Ok(())
}

/// Compare the live kernel routes and policy rules with the exact activation plan.
///
/// This is a read-only snapshot probe. It requires one matching default route and both
/// expected rules for each address family; ambiguous duplicates or missing attributes fail
/// closed. It does not prove that the core actually applies its socket mark or that traffic
/// traverses the proxy; those remain separate readiness checks.
#[cfg(target_os = "linux")]
pub fn probe_routing_policy(plan: &super::super::route_policy::RoutingPolicyPlan) -> Result<()> {
    use super::super::route_policy::{RT_TABLE_MAIN, RulePurpose};
    plan.validate()?;
    let snapshot = super::super::kernel_inventory::inspect_snapshot()
        .context("cannot capture live routing policy for TUN readiness")?;

    for family in [
        super::super::route_policy::AddressFamily::Ipv4,
        super::super::route_policy::AddressFamily::Ipv6,
    ] {
        let route_matches = snapshot
            .routes
            .iter()
            .filter(|record| {
                if record.family != family || record.table_id != plan.table_id {
                    return false;
                }
                let Ok(value) =
                    serde_json::from_str::<serde_json::Value>(&record.canonical_attributes)
                else {
                    return false;
                };
                value
                    .get("dst")
                    .and_then(serde_json::Value::as_str)
                    .is_none_or(|destination| {
                        destination == "default" || destination == family.default_prefix()
                    })
                    && value.get("dev").and_then(serde_json::Value::as_str)
                        == Some(plan.interface_name.as_str())
                    && value
                        .get("type")
                        .and_then(serde_json::Value::as_str)
                        .is_none_or(|kind| kind == "unicast")
            })
            .count();
        ensure!(
            route_matches == 1,
            "live {family:?} Proxyctl default route is missing, duplicated, or mismatched"
        );

        for purpose in [RulePurpose::CoreTrafficBypass, RulePurpose::ProxyTraffic] {
            let expected = plan
                .rules
                .iter()
                .find(|rule| rule.family == family && rule.purpose == purpose)
                .ok_or_else(|| {
                    anyhow::anyhow!("routing plan is missing a {family:?} {purpose:?} rule")
                })?;
            let matches = snapshot
                .rules
                .iter()
                .filter(|record| {
                    if record.family != family
                        || record.priority != expected.priority
                        || record.table_id != Some(expected.lookup_table)
                    {
                        return false;
                    }
                    let Ok(value) =
                        serde_json::from_str::<serde_json::Value>(&record.canonical_attributes)
                    else {
                        return false;
                    };
                    match expected.mark {
                        Some(mark) => {
                            parse_rule_mark(value.get("fwmark"), value.get("fwmask"))
                                == Some((mark.value, mark.mask))
                        }
                        None => value.get("fwmark").is_none() && value.get("fwmask").is_none(),
                    }
                })
                .count();
            if matches != 1 {
                let live_candidates = snapshot
                    .rules
                    .iter()
                    .filter(|record| {
                        record.family == family && record.priority == expected.priority
                    })
                    .map(|record| record.canonical_attributes.as_str())
                    .collect::<Vec<_>>();
                anyhow::bail!(
                    "live {family:?} {purpose:?} policy rule is missing, duplicated, or mismatched; expected priority={}, table={}, mark={:?}; live rules at that priority={live_candidates:?}",
                    expected.priority,
                    expected.lookup_table,
                    expected.mark
                );
            }
            if purpose == RulePurpose::CoreTrafficBypass {
                ensure!(
                    expected.lookup_table == RT_TABLE_MAIN,
                    "core bypass rule does not use the main table"
                );
            }
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn probe_routing_policy(_plan: &super::super::route_policy::RoutingPolicyPlan) -> Result<()> {
    anyhow::bail!("live routing-policy probing is supported only on Linux");
}

pub(super) fn parse_rule_mark(
    value: Option<&serde_json::Value>,
    separate_mask: Option<&serde_json::Value>,
) -> Option<(u32, u32)> {
    fn parse_part(value: &serde_json::Value) -> Option<u32> {
        if let Some(number) = value.as_u64() {
            return u32::try_from(number).ok();
        }
        let text = value.as_str()?;
        let (radix, digits) =
            if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                (16, hex)
            } else {
                (10, text)
            };
        if digits.is_empty() {
            return None;
        }
        u32::from_str_radix(digits, radix).ok()
    }

    let value = value?;
    let (mark, embedded_mask) = if let Some(text) = value.as_str() {
        if let Some((mark, mask)) = text.split_once('/') {
            (
                parse_part(&serde_json::Value::String(mark.to_owned()))?,
                Some(parse_part(&serde_json::Value::String(mask.to_owned()))?),
            )
        } else {
            (parse_part(value)?, None)
        }
    } else {
        (parse_part(value)?, None)
    };
    let explicit_mask = match separate_mask {
        Some(value) => Some(parse_part(value)?),
        None => None,
    };
    if embedded_mask.is_some() && explicit_mask.is_some() && embedded_mask != explicit_mask {
        return None;
    }
    let mask = embedded_mask.or(explicit_mask).unwrap_or(u32::MAX);
    if mask == 0 || mark & !mask != 0 {
        return None;
    }
    Some((mark, mask))
}
