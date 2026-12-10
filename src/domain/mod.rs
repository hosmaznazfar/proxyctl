//! Proxyctl domain types plus the shared importer model.

mod benchmark;

pub use benchmark::{
    BenchmarkMetric, BenchmarkProfile, BenchmarkProxyType, BenchmarkRun, BenchmarkRunStatus,
    BenchmarkSample, BenchmarkSampleStatus, BenchmarkSettings, median_successful_samples,
    throughput_bps,
};
pub use proxy_import::model::{
    OptionEntry, Protocol, ProxyNode, SecretString, Transport, TransportKind,
};
