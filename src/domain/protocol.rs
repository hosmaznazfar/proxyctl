use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// A proxy URL protocol understood by proxyctl.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    ShadowsocksR,
    Hysteria2,
    Hysteria,
    Tuic,
    AnyTls,
    Socks,
    Http,
    Naive,
    WireGuard,
    Juicity,
    Snell,
    Ssh,
    Mieru,
    TrustTunnel,
    Masque,
    ShadowQuic,
    Sudoku,
    OpenVpn,
}

impl Protocol {
    /// Parse a URL scheme into a supported protocol.
    pub fn from_scheme(scheme: &str) -> Option<Self> {
        match scheme.to_ascii_lowercase().as_str() {
            "vless" => Some(Self::Vless),
            "vmess" => Some(Self::Vmess),
            "trojan" => Some(Self::Trojan),
            "ss" | "shadowsocks" => Some(Self::Shadowsocks),
            "ssr" | "shadowsocksr" => Some(Self::ShadowsocksR),
            "hysteria2" | "hy2" => Some(Self::Hysteria2),
            "hysteria" => Some(Self::Hysteria),
            "tuic" => Some(Self::Tuic),
            "anytls" => Some(Self::AnyTls),
            "socks" | "socks5" => Some(Self::Socks),
            "http" | "https" => Some(Self::Http),
            "naive+https" | "naive" => Some(Self::Naive),
            "wireguard" | "wg" => Some(Self::WireGuard),
            "juicity" => Some(Self::Juicity),
            "snell" => Some(Self::Snell),
            "ssh" => Some(Self::Ssh),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::ShadowsocksR => "shadowsocksr",
            Self::Hysteria2 => "hysteria2",
            Self::Hysteria => "hysteria",
            Self::Tuic => "tuic",
            Self::AnyTls => "anytls",
            Self::Socks => "socks",
            Self::Http => "http",
            Self::Naive => "naive",
            Self::WireGuard => "wireguard",
            Self::Juicity => "juicity",
            Self::Snell => "snell",
            Self::Ssh => "ssh",
            Self::Mieru => "mieru",
            Self::TrustTunnel => "trusttunnel",
            Self::Masque => "masque",
            Self::ShadowQuic => "shadowquic",
            Self::Sudoku => "sudoku",
            Self::OpenVpn => "openvpn",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Protocol {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_scheme(value).ok_or(())
    }
}
