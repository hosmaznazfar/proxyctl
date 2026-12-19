//! Shared validation and normalization primitives used by core adapters.

mod types;
pub use types::{Compatibility, CompatibilityStatus, GeneratedConfig};

mod capabilities;
mod options;
mod protocol;
mod tls;
mod transport;
mod xhttp;

pub(crate) use capabilities::{CoreCapabilities, validate_for_core};
pub(crate) use protocol::finalmask_options;
pub(crate) use options::{option_string, shadowsocks_plugin};
pub(crate) use tls::{reality_options, tls_options};
pub(crate) use transport::normalize_transport;
