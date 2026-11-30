#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompatibilityStatus {
    Supported,
    Unsupported,
    Invalid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Compatibility {
    pub status: CompatibilityStatus,
    /// Safe diagnostic: must not contain credentials or option values.
    pub reason: Option<String>,
}

impl Compatibility {
    pub fn supported() -> Self {
        Self {
            status: CompatibilityStatus::Supported,
            reason: None,
        }
    }

    pub fn unsupported(reason: impl Into<String>) -> Self {
        Self {
            status: CompatibilityStatus::Unsupported,
            reason: Some(reason.into()),
        }
    }

    pub fn invalid(reason: impl Into<String>) -> Self {
        Self {
            status: CompatibilityStatus::Invalid,
            reason: Some(reason.into()),
        }
    }

    pub fn is_supported(&self) -> bool {
        self.status == CompatibilityStatus::Supported
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct GeneratedConfig {
    pub format: &'static str,
    pub content: Vec<u8>,
}

/// Core-specific representations of a parsed Shadowsocks SIP003 plugin.
pub(crate) struct ShadowsocksPlugin {
    pub sing_box_name: String,
    pub sing_box_options: String,
    pub mihomo_name: String,
    pub mihomo_options: serde_json::Value,
}
