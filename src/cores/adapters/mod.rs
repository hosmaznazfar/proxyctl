//! Core-independent adapter contract and dispatch.
mod benchmark_batch;
mod concord;
mod contract;
mod mihomo;
mod shared;
mod sing_box;
pub mod validation;
mod xray;

use anyhow::Context;
use serde_json::Value;

use crate::cores::CoreId;

pub use contract::{BenchmarkTarget, CoreAdapter, TunAttachmentMode, TunOutboundMark};
/// Linux interface name shared by Xray's native TUN config and supervisor attachment checks.
pub const XRAY_TUN_INTERFACE_NAME: &str = "tun-proxyctl";
/// Legacy descriptor-orchestrator compatibility constant. The active Xray adapter uses
/// NativeDeviceCreation and never selects or exports this environment variable.
pub const XRAY_TUN_FD_ENV: &str = "XRAY_TUN_FD";
pub use shared::{Compatibility, CompatibilityStatus, GeneratedConfig};

/// Reduce native validator output to a fixed, credential-free diagnostic category.
pub(crate) fn summarize_validation_failure(stdout: &[u8], stderr: &[u8]) -> &'static str {
    let diagnostic = format!(
        "{} {}",
        String::from_utf8_lossy(stdout),
        String::from_utf8_lossy(stderr)
    )
    .to_ascii_lowercase();

    if diagnostic.contains("unknown field")
        || diagnostic.contains("unknown config field")
        || diagnostic.contains("unknown configuration field")
    {
        "the core rejected an unrecognized configuration field; raw diagnostics withheld"
    } else if diagnostic.contains("failed to build inbound")
        || diagnostic.contains("invalid inbound")
        || diagnostic.contains("inbound config")
    {
        "the core rejected the loopback HTTP inbound; raw diagnostics withheld"
    } else if diagnostic.contains("failed to build outbound")
        || diagnostic.contains("invalid outbound")
        || diagnostic.contains("proxy outbound")
    {
        "the core rejected the proxy outbound settings; raw diagnostics withheld"
    } else if diagnostic.contains("reality") {
        "the core rejected the proxy REALITY settings; raw diagnostics withheld"
    } else if diagnostic.contains("tls") || diagnostic.contains("certificate") {
        "the core rejected the proxy TLS or certificate settings; raw diagnostics withheld"
    } else if diagnostic.contains("failed to parse")
        || diagnostic.contains("invalid character")
        || diagnostic.contains("unexpected end of json")
        || diagnostic.contains("invalid json")
        || diagnostic.contains("yaml:")
    {
        "the core could not parse the generated configuration; raw diagnostics withheld"
    } else {
        "the core returned a native configuration validation error; raw diagnostics withheld"
    }
}

pub fn adapter(core: CoreId) -> &'static dyn CoreAdapter {
    match core {
        CoreId::SingBox => &sing_box::SingBoxAdapter,
        CoreId::Xray => &xray::XrayAdapter,
        CoreId::Mihomo => &mihomo::MihomoAdapter,
        CoreId::Concord => &concord::ConcordAdapter,
    }
}

/// Serialize the JSON document shared by the three native config adapters. JSON is also a
/// YAML 1.2 subset, so Mihomo can consume the generated JSON document as a config file.
pub(crate) fn json_config(value: Value) -> anyhow::Result<GeneratedConfig> {
    Ok(GeneratedConfig {
        format: "json",
        content: serde_json::to_vec_pretty(&value).context("could not serialize core config")?,
    })
}

#[cfg(test)]
mod tun_mark_tests {
    use super::{TunAttachmentMode, TunOutboundMark};

    #[cfg(target_os = "linux")]
    #[test]
    fn core_tun_attachment_inventory_matches_verified_launch_contracts() {
        assert_eq!(
            super::adapter(crate::cores::CoreId::Xray).tun_attachment_mode(),
            TunAttachmentMode::NativeDeviceCreation
        );
        assert_eq!(
            super::adapter(crate::cores::CoreId::SingBox).tun_attachment_mode(),
            TunAttachmentMode::NativeDeviceCreation
        );
        assert_eq!(
            super::adapter(crate::cores::CoreId::Mihomo).tun_attachment_mode(),
            TunAttachmentMode::NativeDeviceCreation
        );
        assert_eq!(
            super::adapter(crate::cores::CoreId::Concord).tun_attachment_mode(),
            TunAttachmentMode::Unsupported
        );
    }

    #[test]
    fn only_external_descriptor_modes_advertise_broker_fd_adoption() {
        assert_eq!(
            TunAttachmentMode::ExternalDescriptorEnvironment {
                variable: "XRAY_TUN_FD"
            }
            .external_descriptor_environment(),
            Some("XRAY_TUN_FD")
        );
        assert_eq!(
            TunAttachmentMode::NativeDeviceCreation.external_descriptor_environment(),
            None
        );
        assert_eq!(
            TunAttachmentMode::Unsupported.external_descriptor_environment(),
            None
        );
    }

    #[test]
    fn outbound_mark_must_be_nonzero_and_fit_the_policy_mask() {
        assert_eq!(TunOutboundMark::new(0x42, 0xff).unwrap().value(), 0x42);
        assert_eq!(TunOutboundMark::new(0x42, 0xff).unwrap().mask(), 0xff);
        assert!(TunOutboundMark::new(0, 0xff).is_err());
        assert!(TunOutboundMark::new(0x42, 0).is_err());
        assert!(TunOutboundMark::new(0x100, 0xff).is_err());
        assert!(TunOutboundMark::new(0x8000_0000, 0xffff_ffff).is_err());
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod validation_diagnostic_tests {
    use super::summarize_validation_failure;

    #[test]
    fn native_validation_diagnostics_are_allowlisted() {
        let cases = [
            (
                b"unknown field secret-value".as_slice(),
                "unrecognized configuration field",
            ),
            (
                b"failed to build inbound with private-address".as_slice(),
                "loopback HTTP inbound",
            ),
            (
                b"failed to build outbound with credential".as_slice(),
                "proxy outbound settings",
            ),
            (
                b"TLS certificate verification setting".as_slice(),
                "TLS or certificate",
            ),
            (
                b"invalid JSON document".as_slice(),
                "parse the generated configuration",
            ),
        ];

        for (diagnostic, expected) in cases {
            let summary = summarize_validation_failure(diagnostic, b"");
            assert!(summary.contains(expected));
            assert!(!summary.contains("secret-value"));
            assert!(!summary.contains("private-address"));
            assert!(!summary.contains("credential"));
        }
    }
}
