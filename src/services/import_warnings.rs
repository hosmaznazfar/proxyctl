//! Proxyctl-specific compatibility diagnostics layered onto the shared importer report.

use crate::{
    cores::{
        CoreId,
        adapters::{CompatibilityStatus, adapter},
    },
    domain::ProxyNode,
};

pub use proxy_import::report::{
    ImportWarning, WarningCategory as ImportWarningCategory, WarningSeverity,
    WarningSource as ImportWarningSource, analyze_node_security,
};

/// Combined warnings used by Proxyctl for a node being added directly.
pub fn analyze(node: &ProxyNode) -> Vec<ImportWarning> {
    let mut warnings = analyze_node_security(node);
    warnings.extend(analyze_core_compatibility(node));
    warnings
}

/// Compatibility depends on the destination core and therefore remains application-owned.
pub fn analyze_core_compatibility(node: &ProxyNode) -> Vec<ImportWarning> {
    let mut warnings = Vec::new();
    for core in CoreId::ALL {
        let compatibility = adapter(core).compatibility(node);
        let is_supported = compatibility.is_supported();
        let message = match compatibility.status {
            CompatibilityStatus::Supported => None,
            CompatibilityStatus::Unsupported => Some(format!(
                "{} cannot apply every setting in this link. Choose another compatible core for this node.",
                core
            )),
            CompatibilityStatus::Invalid => Some(format!(
                "{} rejected this link's settings. Review the imported options before using this core.",
                core
            )),
        };
        if let Some(message) = message {
            warnings.push(ImportWarning {
                source: ImportWarningSource::CoreCompatibility,
                category: match compatibility.status {
                    CompatibilityStatus::Unsupported => ImportWarningCategory::UnsupportedSettings,
                    CompatibilityStatus::Invalid => ImportWarningCategory::InvalidSettings,
                    CompatibilityStatus::Supported => {
                        unreachable!("supported compatibility has no warning")
                    }
                },
                severity: match compatibility.status {
                    CompatibilityStatus::Unsupported => WarningSeverity::Warning,
                    CompatibilityStatus::Invalid => WarningSeverity::High,
                    CompatibilityStatus::Supported => {
                        unreachable!("supported compatibility has no warning")
                    }
                },
                message,
                developer_detail: Some(compatibility.reason.unwrap_or_else(|| {
                    "The adapter could not validate this option combination.".into()
                })),
                location: None,
                importer_id: Some("proxyctl-core-compatibility".into()),
            });
        }
        if core == CoreId::Mihomo
            && is_supported
            && (node.option("finalmask").is_some()
                || node.option("fm").is_some()
                || node.options.contains_key("finalmask")
                || node.options.contains_key("fm"))
        {
            warnings.push(ImportWarning {
                source: ImportWarningSource::CoreCompatibility,
                category: ImportWarningCategory::UnsupportedSettings,
                severity: WarningSeverity::Warning,
                message: "Mihomo can use this XHTTP link, but its Xray-specific FinalMask packet-fragmentation and UDP-noise settings will be omitted. The connection may behave differently.".into(),
                developer_detail: Some("Mihomo's adapter maps the XHTTP transport and supported XHTTP extra settings, but it has no native Xray streamSettings.finalmask mapping. The FinalMask object is intentionally not serialized; imported values are not included in this diagnostic.".into()),
                location: None,
                importer_id: Some("proxyctl-core-compatibility".into()),
            });
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "import-share-link", feature = "import-mihomo"))]
    use super::*;
    #[cfg(feature = "import-share-link")]
    use crate::parser::parse_proxy_url;

    #[cfg(feature = "import-share-link")]
    #[test]
    fn mihomo_runs_xhttp_with_an_explicit_warning_when_finalmask_is_omitted() {
        use crate::domain::OptionEntry;

        let mut node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.test:443?type=xhttp&mode=auto&path=%2Fstream&extra=%7B%7D",
        )
        .unwrap();
        node.option_entries.push(OptionEntry {
            key: "fm".into(),
            value: serde_json::Value::String(
                serde_json::json!({
                    "tcp": {"fragment": {"packets": "1"}},
                    "udp": {"noise": [{"type": "str", "packet": "10", "delay": "1", "randRange": "0-255"}]}
                })
                .to_string(),
            ),
        });

        let warnings = analyze_core_compatibility(&node);
        let mihomo_warning = warnings
            .iter()
            .find(|warning| {
                warning
                    .message
                    .starts_with("Mihomo can use this XHTTP link")
            })
            .expect("Mihomo FinalMask omission warning");
        assert_eq!(
            mihomo_warning.source,
            ImportWarningSource::CoreCompatibility
        );
        assert_eq!(
            mihomo_warning.category,
            ImportWarningCategory::UnsupportedSettings
        );
        assert_eq!(mihomo_warning.severity, WarningSeverity::Warning);
        assert!(
            mihomo_warning
                .developer_detail
                .as_deref()
                .unwrap()
                .contains("streamSettings.finalmask")
        );
        assert!(
            !warnings
                .iter()
                .any(|warning| warning.message.starts_with("Xray "))
        );

        let xray_generated = adapter(CoreId::Xray).generate_config(&node).unwrap();
        let xray_config: serde_json::Value =
            serde_json::from_slice(&xray_generated.content).unwrap();
        assert_eq!(
            xray_config["outbounds"][0]["streamSettings"]["network"],
            "xhttp"
        );
        assert_eq!(
            xray_config["outbounds"][0]["streamSettings"]["finalmask"],
            serde_json::json!({
                "tcp": {"fragment": {"packets": "1"}},
                "udp": {"noise": [{"type": "str", "packet": "10", "delay": "1", "randRange": "0-255"}]}
            })
        );

        let generated = adapter(CoreId::Mihomo).generate_config(&node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&generated.content).unwrap();
        assert_eq!(config["proxies"][0]["network"], "xhttp");
        assert_eq!(config["proxies"][0]["xhttp-opts"]["mode"], "auto");
        assert!(config["proxies"][0].get("finalmask").is_none());

        assert!(
            warnings
                .iter()
                .any(|warning| warning.message.starts_with("sing-box cannot apply")),
            "sing-box must remain incompatible because it cannot apply this link's XHTTP transport"
        );
        assert!(
            warnings
                .iter()
                .any(|warning| warning.message.starts_with("Concord cannot apply")),
            "Concord must remain incompatible because it cannot apply this link's XHTTP transport"
        );
    }

    #[cfg(feature = "import-share-link")]
    #[test]
    fn warns_about_disabled_certificate_verification_without_echoing_secrets() {
        let node = parse_proxy_url(
            "trojan://super-secret@example.test:443?security=tls&allowInsecure=true",
        )
        .unwrap();
        let warnings = analyze(&node);
        assert!(warnings.iter().any(
            |w| w.message.contains("certificate verification is disabled")
                && w.source == ImportWarningSource::Security
                && w.category == ImportWarningCategory::InsecureTls
        ));
        assert!(!format!("{warnings:?}").contains("super-secret"));
    }

    #[cfg(feature = "import-mihomo")]
    #[test]
    fn recognizes_mihomo_boolean_tls_and_skip_cert_verify_warning() {
        let node=crate::parser::mihomo::parse_profile("proxies:\n - type: vless\n   server: edge.invalid\n   port: 443\n   uuid: synthetic\n   tls: true\n   servername: tls.edge.invalid\n   skip-cert-verify: true\n").unwrap().remove(0);
        assert!(
            analyze(&node)
                .iter()
                .any(|w| w.message.contains("certificate verification is disabled"))
        );
    }

    #[cfg(feature = "import-share-link")]
    #[test]
    fn reports_core_specific_compatibility() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.test:443?type=xhttp&mode=auto",
        )
        .unwrap();
        assert!(
            analyze(&node)
                .iter()
                .any(|w| w.message.contains("sing-box cannot apply")
                    && w.source == ImportWarningSource::CoreCompatibility
                    && w.category == ImportWarningCategory::UnsupportedSettings)
        );
    }

    #[cfg(feature = "import-share-link")]
    #[test]
    fn classifies_invalid_core_settings_separately_from_unsupported_settings() {
        let node=parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@example.test:443?pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").unwrap();
        assert!(
            analyze(&node)
                .iter()
                .any(|w| w.source == ImportWarningSource::CoreCompatibility
                    && w.category == ImportWarningCategory::InvalidSettings
                    && w.message.contains("rejected this link's settings"))
        );
    }

    #[cfg(feature = "import-share-link")]
    #[test]
    fn security_and_core_warnings_share_one_redacted_contract() {
        let node=parse_proxy_url("vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=tls&client-id=private-account-123&email=person%40example.invalid&client-key=TOP-SECRET-KEY").unwrap();
        let warnings = analyze(&node);
        let rendered = format!("{warnings:?}");
        assert!(
            warnings
                .iter()
                .any(|w| w.category == ImportWarningCategory::IdentityExposure)
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.category == ImportWarningCategory::CredentialExposure)
        );
        assert!(rendered.contains("client-id"));
        for secret in [
            "private-account-123",
            "person@example.invalid",
            "TOP-SECRET-KEY",
        ] {
            assert!(!rendered.contains(secret));
        }
        assert!(
            warnings
                .iter()
                .filter(|w| w.source == ImportWarningSource::CoreCompatibility)
                .all(|w| !w
                    .developer_detail
                    .as_deref()
                    .unwrap_or_default()
                    .contains("private-account-123"))
        );
    }

    #[cfg(feature = "import-share-link")]
    #[test]
    fn warns_when_imported_endpoint_exposes_private_network_address() {
        let node = parse_proxy_url("socks://user:password@192.168.10.4:1080").unwrap();
        let warnings = analyze(&node);
        assert!(
            warnings
                .iter()
                .any(|w| w.category == ImportWarningCategory::PrivateEndpoint)
        );
        assert!(!format!("{warnings:?}").contains("192.168.10.4"));
    }
}
