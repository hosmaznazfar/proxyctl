//! Stable adapter contract and cross-core configuration types.
use std::{ffi::OsString, path::Path};

use crate::{cores::CoreId, domain::ProxyNode};

use super::shared::{Compatibility, GeneratedConfig};

#[derive(Clone, Copy)]
pub struct BenchmarkTarget<'a> {
    pub node_id: u64,
    pub node: &'a ProxyNode,
    pub listen_port: u16,
    pub proxy_type: crate::domain::BenchmarkProxyType,
}

/// Socket mark used only by a core's proxy outbound during TUN operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunOutboundMark {
    value: u32,
    mask: u32,
}

impl TunOutboundMark {
    pub fn new(value: u32, mask: u32) -> anyhow::Result<Self> {
        anyhow::ensure!(
            value != 0 && value <= i32::MAX as u32 && mask != 0 && value & !mask == 0,
            "TUN outbound socket mark must be non-zero, fit the common native-core range, and fit its non-zero policy mask"
        );
        Ok(Self { value, mask })
    }

    pub fn value(self) -> u32 {
        self.value
    }

    pub fn mask(self) -> u32 {
        self.mask
    }
}

/// How a core obtains its TUN device. This describes the native core contract only; it does
/// not imply that Proxyctl currently launches the core with a transferred descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunAttachmentMode {
    /// The core accepts an externally supplied descriptor through a documented environment key.
    ExternalDescriptorEnvironment { variable: &'static str },
    /// The core creates or opens the device itself from its native configuration.
    /// Proxyctl may pre-create a generation-owned persistent interface for the core to open.
    NativeDeviceCreation,
    /// No supported TUN attachment contract is available in this adapter.
    Unsupported,
}

impl TunAttachmentMode {
    /// Return the environment key only when the core can consume an externally supplied fd.
    pub const fn external_descriptor_environment(self) -> Option<&'static str> {
        match self {
            Self::ExternalDescriptorEnvironment { variable } => Some(variable),
            Self::NativeDeviceCreation | Self::Unsupported => None,
        }
    }
}

/// A core adapter must either represent every retained connection option or explain why it
/// cannot. It must never emit a partial configuration after silently dropping an option.
pub trait CoreAdapter {
    fn core(&self) -> CoreId;
    fn compatibility(&self, node: &ProxyNode) -> Compatibility;
    fn generate_config(&self, node: &ProxyNode) -> anyhow::Result<GeneratedConfig>;

    /// Generate a native benchmark configuration for a batch of nodes.
    fn generate_benchmark_batch_config(
        &self,
        targets: &[BenchmarkTarget<'_>],
    ) -> anyhow::Result<GeneratedConfig>;

    /// Add this core's loopback-only SOCKS5 + HTTP activation listener.
    fn generate_activation_config(
        &self,
        node: &ProxyNode,
        listen_port: u16,
    ) -> anyhow::Result<GeneratedConfig>;

    /// Return the native process arguments used to launch this core with a generated
    /// loopback activation config. The executable itself is supplied by core management.
    fn activation_args(&self, config: &Path) -> Vec<OsString>;

    /// Describe how the native core obtains its TUN device.
    fn tun_attachment_mode(&self) -> TunAttachmentMode {
        TunAttachmentMode::Unsupported
    }

    /// Generate a marked TUN config. The mark is mandatory so an unmarked TUN config
    /// cannot accidentally be selected by a future activation path. Unsupported adapters fail closed.
    fn generate_tun_activation_config(
        &self,
        _node: &ProxyNode,
        _listen_port: u16,
        _mark: TunOutboundMark,
    ) -> anyhow::Result<GeneratedConfig> {
        anyhow::bail!(
            "{} does not have a verified proxy-outbound-only socket mark option",
            self.core()
        )
    }

    /// Generate a TUN config for the exact application address families selected for this run.
    /// The default preserves compatibility for adapters that only implement dual-stack TUN.
    fn generate_tun_activation_config_for_family(
        &self,
        node: &ProxyNode,
        listen_port: u16,
        mark: TunOutboundMark,
        _family: crate::tun::address_family::ResolvedTunAddressFamily,
    ) -> anyhow::Result<GeneratedConfig> {
        self.generate_tun_activation_config(node, listen_port, mark)
    }

    /// Add this core's loopback-only HTTP/SOCKS benchmark listener.
    fn generate_benchmark_config(
        &self,
        node: &ProxyNode,
        listen_port: u16,
    ) -> anyhow::Result<GeneratedConfig>;

    fn validate_config(&self, executable: &Path, config: &Path) -> anyhow::Result<()>;
}
