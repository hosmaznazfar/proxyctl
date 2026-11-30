//! Fail-closed evidence collection and verification for native TUN readiness.
//!
//! The facade re-exports the public readiness contract while keeping listener ownership,
//! host-state evidence, routing, application traffic, and SOCKS diagnostics independently owned.
mod evidence;
mod listener;
mod orchestration;
mod routing;
mod socks;
mod traffic;

pub use evidence::*;
pub use listener::probe_core_listener;
pub use orchestration::verify_readiness;
pub use routing::*;
pub use socks::*;
pub use traffic::*;

#[cfg(test)]
use listener::parse_proc_tcp_endpoint;
#[cfg(test)]
use routing::{parse_rule_mark, validate_xray_tun_address_record};
#[cfg(test)]
use traffic::{
    http_response_allows_keepalive, parse_http_status, run_tun_readiness_probe_with_retry,
    validate_unmarked_route_record,
};

#[cfg(test)]
mod tests;
