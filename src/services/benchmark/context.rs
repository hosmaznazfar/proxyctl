//! Shared benchmark execution state and bounded-probe policy.
use std::{sync::atomic::AtomicBool, time::Duration};

pub(super) static CANCELLED: AtomicBool = AtomicBool::new(false);
pub(super) const SAMPLES_PER_METRIC: u8 = 3;
pub(super) const THROUGHPUT_SAMPLES_PER_METRIC: u8 = 2;
pub(super) const DIRECT_TARGET: &str = "direct";

pub(super) fn throughput_samples_per_metric(profile: crate::domain::BenchmarkProfile) -> u8 {
    match profile {
        crate::domain::BenchmarkProfile::Quick => 1,
        crate::domain::BenchmarkProfile::Accurate => THROUGHPUT_SAMPLES_PER_METRIC,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_profile_uses_one_bounded_throughput_sample() {
        assert_eq!(
            throughput_samples_per_metric(crate::domain::BenchmarkProfile::Quick),
            1
        );
    }

    #[test]
    fn accurate_profile_keeps_repeated_throughput_samples() {
        assert_eq!(
            throughput_samples_per_metric(crate::domain::BenchmarkProfile::Accurate),
            THROUGHPUT_SAMPLES_PER_METRIC
        );
    }
}
pub(super) const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const MAX_PROBE_CONCURRENCY: usize = 3;

#[derive(Clone)]
pub(super) struct SampleContext {
    pub(super) run_id: u64,
    pub(super) node_id: u64,
    pub(super) target: String,
    pub(super) version: Option<String>,
}
