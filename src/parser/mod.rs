//! Compatibility re-exports for the external proxy-importers library.

#[cfg(feature = "import-share-link")]
pub use proxy_import::share_link::{ParseError, parse_proxy_url};

#[cfg(all(not(feature = "import-share-link"), test))]
pub use proxy_import_share_link::{ParseError, parse_proxy_url};

#[cfg(all(not(feature = "import-share-link"), not(test)))]
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
#[error("share-link import support was not enabled in this Proxyctl build")]
pub struct ParseError;

#[cfg(all(not(feature = "import-share-link"), not(test)))]
pub fn parse_proxy_url(_input: &str) -> Result<crate::domain::ProxyNode, ParseError> {
    Err(ParseError)
}

#[cfg(feature = "import-mihomo")]
pub use proxy_import::mihomo;
#[cfg(feature = "import-ovpn")]
pub use proxy_import::openvpn;
#[cfg(any(
    feature = "import-sing-box",
    feature = "import-xray",
    feature = "import-sip008"
))]
pub use proxy_import::structured;
