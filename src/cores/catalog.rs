//! Stable identity and upstream metadata for supported proxy cores.
use anyhow::Context;
use std::{fmt, str::FromStr};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CoreId {
    SingBox,
    Xray,
    Mihomo,
    Concord,
}

impl CoreId {
    pub const ALL: [Self; 4] = [Self::SingBox, Self::Xray, Self::Mihomo, Self::Concord];

    /// Build the CLI's accepted core-name list from the authoritative core catalog.
    pub fn cli_value_parser() -> clap::builder::PossibleValuesParser {
        clap::builder::PossibleValuesParser::new(Self::ALL.map(Self::as_str))
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingBox => "sing-box",
            Self::Xray => "xray",
            Self::Mihomo => "mihomo",
            Self::Concord => "concord",
        }
    }

    pub const fn executable_name(self) -> &'static str {
        self.as_str()
    }

    pub const fn release_api(self) -> &'static str {
        match self {
            Self::SingBox => "https://api.github.com/repos/SagerNet/sing-box/releases?per_page=10",
            Self::Xray => "https://api.github.com/repos/XTLS/Xray-core/releases?per_page=10",
            Self::Mihomo => "https://api.github.com/repos/MetaCubeX/mihomo/releases?per_page=10",
            Self::Concord => {
                "https://api.github.com/repos/concord-net/concord/releases?per_page=10"
            }
        }
    }

    pub const fn version_argument(self) -> Option<&'static str> {
        match self {
            Self::SingBox | Self::Xray => Some("version"),
            Self::Mihomo => Some("-v"),
            Self::Concord => None,
        }
    }
}

impl fmt::Display for CoreId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CoreId {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let normalized = value.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|core| core.as_str() == normalized)
            .with_context(|| {
                let expected = Self::ALL.map(Self::as_str).join(", ");
                format!("unknown core '{value}'; expected {expected}")
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concord_catalog_entry_uses_its_managed_binary_and_recorded_version_strategy() {
        assert!(CoreId::ALL.contains(&CoreId::Concord));
        assert_eq!(CoreId::Concord.executable_name(), "concord");
        assert_eq!(
            CoreId::Concord.release_api(),
            "https://api.github.com/repos/concord-net/concord/releases?per_page=10"
        );
        assert_eq!(CoreId::Concord.version_argument(), None);
    }

    #[test]
    fn parses_core_names_without_case_sensitivity() {
        assert_eq!("sing-box".parse::<CoreId>().unwrap(), CoreId::SingBox);
        assert_eq!("XRAY".parse::<CoreId>().unwrap(), CoreId::Xray);
        assert_eq!("Mihomo".parse::<CoreId>().unwrap(), CoreId::Mihomo);
        assert_eq!("Concord".parse::<CoreId>().unwrap(), CoreId::Concord);
        assert!("unknown".parse::<CoreId>().is_err());
    }
}
