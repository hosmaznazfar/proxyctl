//! Shared benchmark execution state and bounded-probe policy.
use std::{sync::atomic::AtomicBool, time::Duration};

pub(super) static CANCELLED: AtomicBool = AtomicBool::new(false);
pub(super) const SAMPLES_PER_METRIC: u8 = 3;
pub(super) const DIRECT_TARGET: &str = "direct";
pub(super) const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const MAX_PROBE_CONCURRENCY: usize = 3;

#[derive(Clone)]
pub(super) struct SampleContext {
    pub(super) run_id: u64,
    pub(super) node_id: u64,
    pub(super) target: String,
    pub(super) version: Option<String>,
}
