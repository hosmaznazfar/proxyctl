//! Bounded HTTP measurements routed through the benchmark's explicit local proxy.

use std::{
    io::Read,
    process::Command,
    time::{Duration, Instant},
};

use anyhow::{Context, ensure};
use ureq::{Agent, Proxy};
use url::Url;

use crate::domain::{BenchmarkProxyType, BenchmarkSettings, throughput_bps};

const MAX_DOWNLOAD_BYTES: u64 = 32 * 1024 * 1024;
const MAX_UPLOAD_BYTES: u64 = 1024 * 1024;
const MAX_WARMUP_BYTES: u64 = 1024 * 1024;
/// Three total attempts, matching the v2rayN retry budget.
const DOWNLOAD_ATTEMPTS: usize = 3;
/// Minimum body bytes required before a failed download can be retained as a partial sample.
const MIN_PARTIAL_DOWNLOAD_BYTES: u64 = 16 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(200);

/// A successful, timed HTTP measurement.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Measurement {
    pub value: f64,
    pub duration: Duration,
    pub transferred_bytes: Option<u64>,
    /// True when a download reached the useful partial threshold but not its byte cap.
    pub partial: bool,
}

/// Safe failure classification; deliberately excludes raw URLs and library diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MeasurementFailure {
    Timeout,
    Unreachable,
    InvalidResponse,
    Unavailable,
    ProxyTunnelFailed,
    TlsFailed,
    HttpStatus(u16),
    ProtocolFailed,
    IncompleteResponse,
    IncompleteTransfer {
        transferred_bytes: u64,
        duration_ms: u64,
    },
    ReadFailed,
    Cancelled,
}

impl MeasurementFailure {
    pub const fn category(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Unreachable => "unreachable",
            Self::InvalidResponse => "invalid_response",
            Self::Unavailable => "unavailable",
            Self::ProxyTunnelFailed => "proxy_tunnel_failed",
            Self::TlsFailed => "tls_failed",
            Self::HttpStatus(_) => "http_status",
            Self::ProtocolFailed => "protocol_failed",
            Self::IncompleteResponse | Self::IncompleteTransfer { .. } => "incomplete_response",
            Self::ReadFailed => "read_failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn reason(self) -> String {
        match self {
            Self::Timeout => "the measurement request exceeded its time limit".into(),
            Self::Unreachable => "the measurement endpoint could not be reached".into(),
            Self::InvalidResponse => "the measurement endpoint returned an invalid payload".into(),
            Self::Unavailable => "the measurement request failed for an unclassified reason".into(),
            Self::ProxyTunnelFailed => {
                "the selected core could not establish the outbound HTTPS tunnel to the measurement endpoint".into()
            },
            Self::TlsFailed => "the TLS connection to the measurement endpoint failed".into(),
            Self::HttpStatus(status) => format!("the measurement endpoint returned HTTP status {status}"),
            Self::ProtocolFailed => "the measurement endpoint returned an invalid HTTP response".into(),
            Self::IncompleteResponse | Self::IncompleteTransfer { .. } => "the response ended before the expected transfer was complete".into(),
            Self::ReadFailed => "the response stream could not be read".into(),
            Self::Cancelled => "measurement cancelled by user".into(),
        }
    }
}

/// Throttled progress snapshot for one bounded download sample.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TransferProgress {
    pub transferred_bytes: u64,
    pub target_bytes: u64,
    pub elapsed: Duration,
    pub bits_per_second: Option<f64>,
}

impl TransferProgress {
    fn new(transferred_bytes: u64, target_bytes: u64, elapsed: Duration) -> Self {
        Self {
            transferred_bytes,
            target_bytes,
            elapsed,
            bits_per_second: crate::domain::throughput_bps(transferred_bytes, elapsed),
        }
    }
}

/// HTTP client pinned to the selected core's loopback inbound.
pub struct BenchmarkHttpClient {
    agent: Agent,
    latency_url: Url,
    download_url: Url,
    upload_url: Url,
    proxy_url: String,
    request_timeout: Duration,
    use_curl_for_latency: bool,
}

impl BenchmarkHttpClient {
    pub fn new(port: u16, settings: &BenchmarkSettings) -> anyhow::Result<Self> {
        Self::new_with_timeout(
            port,
            settings,
            Duration::from_millis(settings.request_timeout_ms),
        )
    }

    /// Build an isolated local-proxy client with a metric-specific request deadline.
    pub fn new_with_timeout(
        port: u16,
        settings: &BenchmarkSettings,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        Self::new_with_timeout_and_curl(port, settings, timeout, false)
    }

    /// Build a client that can use curl directly for latency on Mihomo listeners.
    pub fn new_with_timeout_and_curl(
        port: u16,
        settings: &BenchmarkSettings,
        timeout: Duration,
        use_curl_for_latency: bool,
    ) -> anyhow::Result<Self> {
        validate_settings(settings)?;
        ensure!(port != 0, "benchmark proxy port must be non-zero");
        ensure!(
            !timeout.is_zero(),
            "benchmark request timeout must be non-zero"
        );
        let latency_url = validate_endpoint(&settings.latency_url)?;
        let download_url = validate_endpoint(&settings.download_url)?;
        let upload_url = validate_endpoint(&settings.upload_url)?;
        let proxy_url = match settings.proxy_type {
            BenchmarkProxyType::Socks5 => format!("socks5h://127.0.0.1:{port}"),
            BenchmarkProxyType::Http => format!("http://127.0.0.1:{port}"),
        };
        let proxy =
            Proxy::new(&proxy_url).context("could not configure the local benchmark HTTP proxy")?;
        let config = Agent::config_builder()
            .proxy(Some(proxy))
            .timeout_global(Some(timeout))
            .build();
        let agent: Agent = config.into();
        Ok(Self {
            agent,
            latency_url,
            download_url,
            upload_url,
            proxy_url,
            request_timeout: timeout,
            use_curl_for_latency,
        })
    }

    /// Measure a real HTTP response through the proxy; 204 No Content is valid.
    pub fn latency(&self) -> Result<Measurement, MeasurementFailure> {
        if self.use_curl_for_latency {
            return self.curl_latency_fallback();
        }
        let started = Instant::now();
        let response = self
            .agent
            .get(self.latency_url.as_str())
            .header("Accept-Encoding", "identity")
            .call();
        if let Err(error) = response {
            let failure = classify_error(error);
            if failure == MeasurementFailure::IncompleteResponse {
                // Mihomo's mixed/listener inbounds can close ureq's proxy exchange
                // before ureq accepts the response, even though the same listener
                // serves the request correctly to curl. Retry only this phase with
                // curl and retain time-to-first-byte semantics.
                return self.curl_latency_fallback();
            }
            return Err(failure);
        }
        // Latency is strictly time-to-response-headers. Do not read the body:
        // body transfer time and body-read failures belong to throughput semantics.
        let duration = started.elapsed();
        Ok(Measurement {
            value: duration.as_secs_f64() * 1_000.0,
            duration,
            transferred_bytes: None,
            partial: false,
        })
    }

    fn curl_latency_fallback(&self) -> Result<Measurement, MeasurementFailure> {
        let timeout = format!("{:.3}", self.request_timeout.as_secs_f64().max(0.001));
        let mut command = Command::new("curl");
        command.args([
            "--disable",
            "--silent",
            "--show-error",
            "--location",
            "--max-redirs",
            "5",
        ]);
        if let Some(address) = self.proxy_url.strip_prefix("socks5h://") {
            command.arg("--socks5-hostname").arg(address);
        } else {
            command.arg("--proxy").arg(&self.proxy_url);
        }
        let output = command
            .arg("--connect-timeout")
            .arg(&timeout)
            .arg("--max-time")
            .arg(&timeout)
            .arg("--header")
            .arg("Accept-Encoding: identity")
            .arg("--output")
            .arg("/dev/null")
            .arg("--write-out")
            .arg("%{time_starttransfer}\\t%{http_code}")
            .arg(self.latency_url.as_str())
            .output()
            .map_err(|_| MeasurementFailure::Unavailable)?;
        parse_curl_latency_output(&output.stdout)
    }

    /// Measure a profile-bounded download. Warm-up traffic is discarded; measured
    /// streams run concurrently and share one total byte budget.
    pub fn download_profile<F>(
        &self,
        max_bytes: u64,
        duration: Duration,
        streams: usize,
        warmup_bytes: u64,
        progress: F,
    ) -> Result<Measurement, MeasurementFailure>
    where
        F: FnMut(TransferProgress) + Send,
    {
        if max_bytes == 0
            || duration.is_zero()
            || !(1..=3).contains(&streams)
            || warmup_bytes > MAX_WARMUP_BYTES
        {
            return Err(MeasurementFailure::InvalidResponse);
        }
        let streams = streams.min(max_bytes as usize);

        // Warm-up is deliberately best-effort and is excluded from the measurement clock.
        if warmup_bytes > 0 {
            let timeout = self.request_timeout.min(Duration::from_secs(2));
            if let Ok(proxy) = Proxy::new(&self.proxy_url) {
                let agent: Agent = Agent::config_builder()
                    .proxy(Some(proxy))
                    .timeout_global(Some(timeout))
                    .build()
                    .into();
                if let Ok(mut response) = agent
                    .get(self.download_url.as_str())
                    .header("Accept-Encoding", "identity")
                    .call()
                {
                    let mut discarded = Vec::new();
                    let _ = response
                        .body_mut()
                        .as_reader()
                        .take(warmup_bytes)
                        .read_to_end(&mut discarded);
                }
            }
        }

        let started = Instant::now();
        let base = max_bytes / streams as u64;
        let remainder = max_bytes % streams as u64;
        let per_attempt_timeout = duration
            .min(self.request_timeout)
            .max(Duration::from_millis(1));

        let progress_callback = std::sync::Arc::new(std::sync::Mutex::new(progress));
        let stream_progress = std::sync::Arc::new(
            (0..streams)
                .map(|_| std::sync::atomic::AtomicU64::new(0))
                .collect::<Vec<_>>(),
        );
        let results = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(streams);
            for index in 0..streams {
                let target = base + if (index as u64) < remainder { 1 } else { 0 };
                let proxy = match Proxy::new(&self.proxy_url) {
                    Ok(proxy) => proxy,
                    Err(_) => return vec![Err(MeasurementFailure::Unavailable)],
                };
                let agent: Agent = Agent::config_builder()
                    .proxy(Some(proxy))
                    .timeout_global(Some(per_attempt_timeout))
                    .build()
                    .into();
                let worker = Self {
                    agent,
                    latency_url: self.latency_url.clone(),
                    download_url: self.download_url.clone(),
                    upload_url: self.upload_url.clone(),
                    proxy_url: self.proxy_url.clone(),
                    request_timeout: per_attempt_timeout,
                    use_curl_for_latency: self.use_curl_for_latency,
                };
                let callback = std::sync::Arc::clone(&progress_callback);
                let counters = std::sync::Arc::clone(&stream_progress);
                handles.push(scope.spawn(move || {
                    let publish = |bytes: u64| {
                        counters[index].store(bytes, std::sync::atomic::Ordering::Relaxed);
                        let total = counters
                            .iter()
                            .map(|counter| counter.load(std::sync::atomic::Ordering::Relaxed))
                            .sum::<u64>()
                            .min(max_bytes);
                        if let Ok(mut callback) = callback.lock() {
                            callback(TransferProgress::new(total, max_bytes, started.elapsed()));
                        }
                    };
                    let result = worker.download_once(target, |snapshot| {
                        publish(snapshot.transferred_bytes);
                    });
                    if let Ok(measurement) = &result {
                        publish(measurement.transferred_bytes.unwrap_or(0));
                    }
                    result
                }));
            }
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .unwrap_or(Err(MeasurementFailure::Unavailable))
                })
                .collect::<Vec<_>>()
        });

        let mut received = 0_u64;
        let mut longest = Duration::ZERO;
        let mut last_failure = MeasurementFailure::Unavailable;
        for result in results {
            match result {
                Ok(measurement) => {
                    received = received.saturating_add(measurement.transferred_bytes.unwrap_or(0));
                    longest = longest.max(measurement.duration);
                }
                Err(failure) => last_failure = failure,
            }
        }
        received = received.min(max_bytes);
        let elapsed = started.elapsed().max(longest);
        if received >= max_bytes {
            if let Ok(mut callback) = progress_callback.lock() {
                callback(TransferProgress::new(max_bytes, max_bytes, elapsed));
            }
            return Ok(Measurement {
                value: throughput_bps(max_bytes, elapsed)
                    .ok_or(MeasurementFailure::InvalidResponse)?,
                duration: elapsed,
                transferred_bytes: Some(max_bytes),
                partial: false,
            });
        }
        if received >= MIN_PARTIAL_DOWNLOAD_BYTES {
            if let Ok(mut callback) = progress_callback.lock() {
                callback(TransferProgress::new(received, max_bytes, elapsed));
            }
            return partial_download_measurement(received, elapsed);
        }
        Err(last_failure)
    }

    /// Measure a bounded download through ureq's streaming response reader.
    ///
    /// Read each body chunk directly from the response stream so bytes received before a
    /// later EOF, timeout, or connection reset are retained in the partial sample.
    /// Perform one bounded request; profile-aware retry policy belongs to orchestration.
    pub fn download<F>(
        &self,
        max_bytes: u64,
        mut progress: F,
    ) -> Result<Measurement, MeasurementFailure>
    where
        F: FnMut(TransferProgress),
    {
        let mut last_failure = MeasurementFailure::Unavailable;
        let mut best_partial: Option<Measurement> = None;
        for attempt in 0..DOWNLOAD_ATTEMPTS {
            match self.download_once(max_bytes, &mut progress) {
                Ok(measurement)
                    if measurement
                        .transferred_bytes
                        .is_some_and(|bytes| bytes < max_bytes) =>
                {
                    let replace = best_partial.is_none_or(|best| measurement.value > best.value);
                    if replace {
                        best_partial = Some(measurement);
                    }
                    last_failure = MeasurementFailure::IncompleteResponse;
                }
                Ok(measurement) => return Ok(measurement),
                Err(failure) => {
                    last_failure = failure;
                    if !is_retryable_download_failure(failure) {
                        return best_partial.ok_or(failure);
                    }
                }
            }
            if attempt + 1 == DOWNLOAD_ATTEMPTS {
                return best_partial.ok_or(last_failure);
            }
        }
        best_partial.ok_or(last_failure)
    }

    fn download_once<F>(
        &self,
        max_bytes: u64,
        mut progress: F,
    ) -> Result<Measurement, MeasurementFailure>
    where
        F: FnMut(TransferProgress),
    {
        if max_bytes == 0 {
            return Err(MeasurementFailure::InvalidResponse);
        }

        let started = Instant::now();
        let mut response = self
            .agent
            .get(self.download_url.as_str())
            .header("Accept-Encoding", "identity")
            .call()
            .map_err(classify_download_request_error)?;

        let mut received = 0_u64;
        let mut last_progress = Instant::now();
        let mut buffer = [0_u8; 16 * 1024];
        let read_result = {
            let mut reader = response.body_mut().as_reader();
            loop {
                let remaining = max_bytes.saturating_sub(received);
                if remaining == 0 {
                    break Ok(());
                }
                let read_limit = buffer
                    .len()
                    .min(usize::try_from(remaining).unwrap_or(usize::MAX));
                match reader.read(&mut buffer[..read_limit]) {
                    Ok(0) => break Ok(()),
                    Ok(count) => {
                        received = received.saturating_add(count as u64);
                        if last_progress.elapsed() >= PROGRESS_INTERVAL || received == max_bytes {
                            progress(TransferProgress::new(
                                received,
                                max_bytes,
                                started.elapsed(),
                            ));
                            last_progress = Instant::now();
                        }
                    }
                    Err(error) => break Err(classify_body_io_error(error)),
                }
            }
        };

        let duration = started.elapsed();
        progress(TransferProgress::new(received, max_bytes, duration));

        if received >= max_bytes {
            return Ok(Measurement {
                value: throughput_bps(max_bytes, duration)
                    .ok_or(MeasurementFailure::InvalidResponse)?,
                duration,
                transferred_bytes: Some(max_bytes),
                partial: false,
            });
        }
        if received >= MIN_PARTIAL_DOWNLOAD_BYTES {
            return partial_download_measurement(received, duration);
        }

        match read_result {
            Err(failure) => Err(failure),
            Ok(()) => Err(MeasurementFailure::IncompleteResponse),
        }
    }

    /// Upload a deterministic in-memory payload and wait for a successful response.
    pub fn upload(&self, bytes: u64) -> Result<Measurement, MeasurementFailure> {
        let size = usize::try_from(bytes).map_err(|_| MeasurementFailure::InvalidResponse)?;
        let body = vec![0x5a; size];
        let started = Instant::now();
        let mut response = self
            .agent
            .post(self.upload_url.as_str())
            .header("Content-Type", "application/octet-stream")
            .header("Accept-Encoding", "identity")
            .send(body.as_slice())
            .map_err(classify_error)?;
        let response_body = response
            .body_mut()
            .with_config()
            .limit(64 * 1024 + 1)
            .read_to_vec()
            .map_err(classify_response_error)?;
        if response_body.len() > 64 * 1024 {
            return Err(MeasurementFailure::InvalidResponse);
        }
        let duration = started.elapsed();
        Ok(Measurement {
            value: throughput_bps(bytes, duration).ok_or(MeasurementFailure::InvalidResponse)?,
            duration,
            transferred_bytes: Some(bytes),
            partial: false,
        })
    }
}

fn parse_curl_latency_output(output: &[u8]) -> Result<Measurement, MeasurementFailure> {
    let output = std::str::from_utf8(output).map_err(|_| MeasurementFailure::InvalidResponse)?;
    let (time_to_first_byte, status) = output
        .trim()
        .split_once('\t')
        .ok_or(MeasurementFailure::InvalidResponse)?;
    let status = status
        .parse::<u16>()
        .map_err(|_| MeasurementFailure::InvalidResponse)?;
    if status == 0 {
        return Err(MeasurementFailure::Unreachable);
    }
    if status >= 400 {
        return Err(MeasurementFailure::HttpStatus(status));
    }
    let seconds = time_to_first_byte
        .parse::<f64>()
        .map_err(|_| MeasurementFailure::InvalidResponse)?;
    if !seconds.is_finite() || seconds <= 0.0 || seconds > 3_600.0 {
        return Err(MeasurementFailure::InvalidResponse);
    }
    let duration = Duration::from_secs_f64(seconds);
    Ok(Measurement {
        value: duration.as_secs_f64() * 1_000.0,
        duration,
        transferred_bytes: None,
        partial: false,
    })
}

fn is_retryable_download_failure(failure: MeasurementFailure) -> bool {
    matches!(
        failure,
        MeasurementFailure::Timeout
            | MeasurementFailure::IncompleteResponse
            | MeasurementFailure::ReadFailed
    )
}

fn partial_download_measurement(
    received: u64,
    duration: Duration,
) -> Result<Measurement, MeasurementFailure> {
    Ok(Measurement {
        value: throughput_bps(received, duration).ok_or(MeasurementFailure::InvalidResponse)?,
        duration,
        transferred_bytes: Some(received),
        partial: true,
    })
}

pub fn validate_settings(settings: &BenchmarkSettings) -> anyhow::Result<()> {
    validate_endpoint(&settings.latency_url)?;
    validate_endpoint(&settings.download_url)?;
    validate_endpoint(&settings.upload_url)?;
    ensure!(
        settings.download_bytes > 0 && settings.download_bytes <= MAX_DOWNLOAD_BYTES,
        "download sample must be between 1 byte and 32 MiB"
    );
    ensure!(
        settings.upload_bytes > 0 && settings.upload_bytes <= MAX_UPLOAD_BYTES,
        "upload payload must be between 1 byte and 1 MiB"
    );
    ensure!(
        settings.download_duration_ms > 0,
        "download duration must be positive"
    );
    ensure!(
        (1..=3).contains(&settings.download_streams),
        "download streams must be between 1 and 3"
    );
    ensure!(
        settings.warmup_bytes <= MAX_WARMUP_BYTES,
        "download warm-up must not exceed 1 MiB"
    );
    ensure!(
        settings.request_timeout_ms > 0,
        "throughput request timeout must be positive"
    );
    ensure!(
        settings.latency_timeout_ms > 0,
        "latency request timeout must be positive"
    );
    ensure!(
        (1..=3).contains(&settings.probe_concurrency),
        "probe concurrency must be between 1 and 3"
    );
    ensure!(
        settings.startup_timeout_ms > 0,
        "startup timeout must be positive"
    );
    Ok(())
}

fn validate_endpoint(value: &str) -> anyhow::Result<Url> {
    let url = Url::parse(value).context("benchmark endpoint URL is invalid")?;
    ensure!(
        url.scheme() == "https",
        "benchmark endpoints must use HTTPS"
    );
    ensure!(
        url.host_str().is_some(),
        "benchmark endpoint must include a host"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "benchmark endpoint must not contain URL credentials"
    );
    ensure!(
        url.fragment().is_none(),
        "benchmark endpoint must not contain a fragment"
    );
    ensure!(
        url.query().is_none(),
        "benchmark endpoint must not contain query parameters"
    );
    Ok(url)
}

fn classify_error(error: ureq::Error) -> MeasurementFailure {
    match error {
        ureq::Error::Timeout(_) => MeasurementFailure::Timeout,
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => {
            MeasurementFailure::Unreachable
        }
        ureq::Error::ConnectProxyFailed(_) => MeasurementFailure::ProxyTunnelFailed,
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => MeasurementFailure::TlsFailed,
        ureq::Error::StatusCode(status) => MeasurementFailure::HttpStatus(status),
        ureq::Error::Protocol(_) => MeasurementFailure::ProtocolFailed,
        ureq::Error::Io(error) => classify_request_io_error(error),
        _ => MeasurementFailure::Unavailable,
    }
}

fn classify_download_request_error(error: ureq::Error) -> MeasurementFailure {
    // This function runs before a response body exists. Protocol errors here
    // describe an invalid HTTP exchange; truncation after headers is handled
    // separately by classify_response_error/classify_body_io_error.
    classify_error(error)
}

fn classify_response_error(error: ureq::Error) -> MeasurementFailure {
    match error {
        ureq::Error::Io(error) => classify_body_io_error(error),
        // ureq can surface a truncated Content-Length body as a protocol error
        // rather than an UnexpectedEof I/O error. Headers have already arrived,
        // so this is an incomplete exchange, not a request/setup failure.
        ureq::Error::Protocol(_) => MeasurementFailure::IncompleteResponse,
        other => classify_error(other),
    }
}

/// Errors before response headers are received are connection/request failures.
fn classify_request_io_error(error: std::io::Error) -> MeasurementFailure {
    match error.kind() {
        std::io::ErrorKind::TimedOut => MeasurementFailure::Timeout,
        // rustls reports certificate and handshake validation failures as InvalidData
        // when ureq wraps the TLS source in an I/O error.
        std::io::ErrorKind::InvalidData => MeasurementFailure::TlsFailed,
        std::io::ErrorKind::ConnectionRefused
        | std::io::ErrorKind::NotConnected
        | std::io::ErrorKind::AddrNotAvailable => MeasurementFailure::Unreachable,
        std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::BrokenPipe => MeasurementFailure::IncompleteResponse,
        _ => MeasurementFailure::ReadFailed,
    }
}

/// Once a response has started, a reset/EOF means that the HTTP exchange was truncated,
/// not that the endpoint was unreachable.
fn classify_body_io_error(error: std::io::Error) -> MeasurementFailure {
    match error.kind() {
        std::io::ErrorKind::TimedOut => MeasurementFailure::Timeout,
        std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::BrokenPipe => MeasurementFailure::IncompleteResponse,
        _ => MeasurementFailure::ReadFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_https_and_credential_bearing_endpoints() {
        assert!(validate_endpoint("http://speed.example/test").is_err());
        assert!(validate_endpoint("https://user:pass@speed.example/test").is_err());
        assert!(validate_endpoint("https://speed.example/test#fragment").is_err());
        assert!(validate_endpoint("https://speed.example/test?token=secret").is_err());
    }

    #[test]
    fn local_https_endpoint_exercises_certificate_validation() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            sync::Arc,
            thread,
        };

        use crate::benchmark::http_test_cert::{CERTIFICATE_DER_BASE64, PRIVATE_KEY_DER_BASE64};
        use base64::Engine as _;
        use rustls::{
            ServerConfig, ServerConnection,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        };

        // A test-only self-signed localhost identity. The client intentionally does not
        // trust it: this verifies the real TLS handshake and safe TLS failure mapping.
        let certificate = CertificateDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(CERTIFICATE_DER_BASE64)
                .unwrap(),
        );
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(PRIVATE_KEY_DER_BASE64)
                .unwrap(),
        ));
        let server_config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![certificate], private_key)
                .unwrap();

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let Ok(connection) = ServerConnection::new(Arc::new(server_config)) else {
                return;
            };
            let mut tls = rustls::StreamOwned::new(connection, stream);
            let mut request = [0_u8; 1024];
            let _ = tls.read(&mut request);
            let _ = tls.write_all(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        });

        let config = Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(2)))
            .build();
        let client = BenchmarkHttpClient {
            agent: config.into(),
            latency_url: Url::parse(&format!("https://127.0.0.1:{}/ping", address.port())).unwrap(),
            download_url: Url::parse("https://127.0.0.1/download").unwrap(),
            upload_url: Url::parse("https://127.0.0.1/upload").unwrap(),
            proxy_url: String::new(),
            request_timeout: Duration::from_secs(2),
            use_curl_for_latency: false,
        };

        assert_eq!(client.latency().unwrap_err(), MeasurementFailure::TlsFailed);
        let _ = server.join();
    }

    #[test]
    fn validates_profile_stream_duration_and_download_caps() {
        let mut settings = crate::services::benchmark::default_settings();
        assert!(validate_settings(&settings).is_ok());

        settings.download_streams = 4;
        assert!(validate_settings(&settings).is_err());
        settings.download_streams = 3;

        settings.download_duration_ms = 0;
        assert!(validate_settings(&settings).is_err());
        settings.download_duration_ms = 20_000;

        settings.download_bytes = 33 * 1024 * 1024;
        assert!(validate_settings(&settings).is_err());
    }

    #[test]
    fn accepts_v2rayn_style_https_endpoints() {
        assert!(validate_endpoint("https://www.google.com/generate_204").is_ok());
        assert!(validate_endpoint("https://cachefly.cachefly.net/10mb.test").is_ok());
        assert!(validate_endpoint("https://speed.cloudflare.com/__up").is_ok());
    }

    #[test]
    fn measurements_work_through_a_local_fake_http_proxy() {
        use std::{
            io::{BufReader, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let (method, target, request_body) = read_fake_request(&mut reader);
                let (method, target, request_body) = if method == "CONNECT" {
                    reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .unwrap();
                    reader.get_mut().flush().unwrap();
                    read_fake_request(&mut reader)
                } else {
                    (method, target, request_body)
                };
                let target = if target.starts_with("http://") {
                    target
                } else {
                    format!("http://measurement.invalid{target}")
                };
                let url = Url::parse(&target).unwrap();
                let response_body = match (method.as_str(), url.path()) {
                    ("GET", "/ping") => Vec::new(),
                    ("GET", "/download") => vec![0x33; 32],
                    ("POST", "/upload") => {
                        assert_eq!(request_body, vec![0x5a; 8]);
                        b"ok".to_vec()
                    }
                    other => panic!("unexpected fake request: {other:?}"),
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response_body.len()
                );
                let stream = reader.get_mut();
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(&response_body).unwrap();
                stream.flush().unwrap();
            }
        });

        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let proxy = Proxy::new(&proxy_url).unwrap();
        let config = Agent::config_builder()
            .proxy(Some(proxy))
            .timeout_global(Some(Duration::from_secs(2)))
            .build();
        let client = BenchmarkHttpClient {
            agent: config.into(),
            latency_url: Url::parse("http://measurement.invalid/ping").unwrap(),
            download_url: Url::parse("http://measurement.invalid/download").unwrap(),
            upload_url: Url::parse("http://measurement.invalid/upload").unwrap(),
            proxy_url: String::new(),
            request_timeout: Duration::from_secs(2),
            use_curl_for_latency: false,
        };

        assert!(client.latency().unwrap().value >= 0.0);
        let mut progress = Vec::new();
        let download = client
            .download(8, |snapshot| progress.push(snapshot))
            .unwrap();
        assert_eq!(download.transferred_bytes, Some(8));
        assert_eq!(
            progress.last().map(|value| value.transferred_bytes),
            Some(8)
        );
        assert_eq!(progress.last().map(|value| value.target_bytes), Some(8));
        assert!(client.upload(8).unwrap().value > 0.0);
        server.join().unwrap();
    }

    #[test]
    fn latency_uses_a_local_socks5_proxy_and_remote_dns() {
        use std::{
            io::{BufReader, Read, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server =
            thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let mut greeting = [0_u8; 3];
                reader.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                reader.get_mut().write_all(&[5, 0]).unwrap();

                let mut request = [0_u8; 4];
                reader.read_exact(&mut request).unwrap();
                assert_eq!(&request[..3], &[5, 1, 0]);
                let address_length = match request[3] {
                    1 => 4,
                    3 => {
                        let mut length = [0_u8; 1];
                        reader.read_exact(&mut length).unwrap();
                        usize::from(length[0])
                    }
                    4 => 16,
                    other => panic!("unexpected SOCKS5 address type: {other}"),
                };
                let mut address = vec![0_u8; address_length + 2];
                reader.read_exact(&mut address).unwrap();
                if request[3] == 3 {
                    assert_eq!(&address[..address_length], b"measurement.invalid");
                }
                reader
                    .get_mut()
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                    .unwrap();

                let _ = read_fake_request(&mut reader);
                reader.get_mut().write_all(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ).unwrap();
                reader.get_mut().flush().unwrap();
            });

        let proxy = Proxy::new(&format!("socks5h://127.0.0.1:{port}")).unwrap();
        let agent: Agent = Agent::config_builder()
            .proxy(Some(proxy))
            .timeout_global(Some(Duration::from_secs(2)))
            .build()
            .into();
        let client = BenchmarkHttpClient {
            agent,
            latency_url: Url::parse("http://measurement.invalid/ping").unwrap(),
            download_url: Url::parse("http://measurement.invalid/download").unwrap(),
            upload_url: Url::parse("http://measurement.invalid/upload").unwrap(),
            proxy_url: String::new(),
            request_timeout: Duration::from_secs(2),
            use_curl_for_latency: false,
        };

        assert!(client.latency().is_ok());
        server.join().unwrap();
    }

    #[test]
    fn accurate_profile_aggregates_three_streams_and_excludes_warmup_bytes() {
        use std::{
            io::{BufReader, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            // One warm-up request followed by three independently measured streams.
            for index in 0..4 {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let _ = read_fake_proxy_request(&mut reader);
                let body = if index == 0 {
                    vec![0x11; 1024]
                } else {
                    vec![0x33; 32 * 1024]
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let stream = reader.get_mut();
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(&body).unwrap();
                stream.flush().unwrap();
            }
        });
        let proxy_url = format!("http://127.0.0.1:{port}");
        let proxy = Proxy::new(&proxy_url).unwrap();
        let agent: Agent = Agent::config_builder()
            .proxy(Some(proxy))
            .timeout_global(Some(Duration::from_secs(3)))
            .build()
            .into();
        let client = BenchmarkHttpClient {
            agent,
            latency_url: Url::parse("http://measurement.invalid/ping").unwrap(),
            download_url: Url::parse("http://measurement.invalid/download").unwrap(),
            upload_url: Url::parse("http://measurement.invalid/upload").unwrap(),
            proxy_url,
            request_timeout: Duration::from_secs(3),
            use_curl_for_latency: false,
        };

        let mut progress = Vec::new();
        let result = client
            .download_profile(96 * 1024, Duration::from_secs(6), 3, 1024, |snapshot| {
                progress.push(snapshot)
            })
            .unwrap();
        assert_eq!(result.transferred_bytes, Some(96 * 1024));
        assert!(!result.partial);
        assert_eq!(progress.last().unwrap().transferred_bytes, 96 * 1024);
        assert_eq!(progress.last().unwrap().target_bytes, 96 * 1024);
        server.join().unwrap();
    }

    #[test]
    fn download_keeps_a_useful_partial_transfer_after_body_truncation() {
        use std::{
            io::{BufReader, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for _ in 0..DOWNLOAD_ATTEMPTS {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let _ = read_fake_proxy_request(&mut reader);
                let body = vec![0x33; 32 * 1024];
                let stream = reader.get_mut();
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 131072\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                for chunk in body.chunks(8 * 1024) {
                    stream.write_all(chunk).unwrap();
                    stream.flush().unwrap();
                    thread::sleep(Duration::from_millis(20));
                }
            }
        });
        let proxy = Proxy::new(&format!("http://127.0.0.1:{port}")).unwrap();
        let agent: Agent = Agent::config_builder()
            .proxy(Some(proxy))
            .timeout_global(Some(Duration::from_secs(2)))
            .build()
            .into();
        let client = BenchmarkHttpClient {
            agent,
            latency_url: Url::parse("http://measurement.invalid/ping").unwrap(),
            download_url: Url::parse("http://measurement.invalid/download").unwrap(),
            upload_url: Url::parse("http://measurement.invalid/upload").unwrap(),
            proxy_url: String::new(),
            request_timeout: Duration::from_secs(2),
            use_curl_for_latency: false,
        };

        let measurement = client.download(64 * 1024, |_| {}).unwrap();
        assert_eq!(measurement.transferred_bytes, Some(32 * 1024));
        assert!(measurement.partial);
        assert!(measurement.value > 0.0);
        server.join().unwrap();
    }

    #[test]
    fn download_rejects_early_eof_instead_of_scoring_a_short_sample() {
        use std::{
            io::{BufReader, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for _ in 0..DOWNLOAD_ATTEMPTS {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let _ = read_fake_proxy_request(&mut reader);
                let stream = reader.get_mut();
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata",
                    )
                    .unwrap();
                stream.flush().unwrap();
            }
        });
        let proxy = Proxy::new(&format!("http://127.0.0.1:{port}")).unwrap();
        let agent: Agent = Agent::config_builder()
            .proxy(Some(proxy))
            .timeout_global(Some(Duration::from_secs(2)))
            .build()
            .into();
        let client = BenchmarkHttpClient {
            agent,
            latency_url: Url::parse("http://measurement.invalid/ping").unwrap(),
            download_url: Url::parse("http://measurement.invalid/download").unwrap(),
            upload_url: Url::parse("http://measurement.invalid/upload").unwrap(),
            proxy_url: String::new(),
            request_timeout: Duration::from_secs(2),
            use_curl_for_latency: false,
        };
        assert_eq!(
            client.download(8, |_| {}),
            Err(MeasurementFailure::IncompleteResponse)
        );
        server.join().unwrap();
    }

    #[test]
    fn download_preserves_http_status_failures_after_response_headers() {
        use std::{
            io::{BufReader, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let (method, _, _) = read_fake_proxy_request(&mut reader);
            assert_eq!(method, "GET");
            let stream = reader.get_mut();
            stream
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();
        });
        let proxy = Proxy::new(&format!("http://127.0.0.1:{port}")).unwrap();
        let agent: Agent = Agent::config_builder()
            .proxy(Some(proxy))
            .timeout_global(Some(Duration::from_secs(2)))
            .build()
            .into();
        let client = BenchmarkHttpClient {
            agent,
            latency_url: Url::parse("http://measurement.invalid/ping").unwrap(),
            download_url: Url::parse("http://measurement.invalid/download").unwrap(),
            upload_url: Url::parse("http://measurement.invalid/upload").unwrap(),
            proxy_url: String::new(),
            request_timeout: Duration::from_secs(2),
            use_curl_for_latency: false,
        };

        assert_eq!(
            client.download(8, |_| {}),
            Err(MeasurementFailure::HttpStatus(503))
        );
        server.join().unwrap();
    }

    #[test]
    fn upload_rejects_unsuccessful_http_response() {
        use std::{
            io::{BufReader, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let (method, _, _) = read_fake_request(&mut reader);
            assert_eq!(method, "CONNECT");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
            reader.get_mut().flush().unwrap();
            let (method, _, body) = read_fake_request(&mut reader);
            assert_eq!(method, "POST");
            assert_eq!(body, vec![0x5a; 8]);
            let stream = reader.get_mut();
            stream
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();
        });
        let proxy = Proxy::new(&format!("http://127.0.0.1:{port}")).unwrap();
        let agent: Agent = Agent::config_builder()
            .proxy(Some(proxy))
            .timeout_global(Some(Duration::from_secs(2)))
            .build()
            .into();
        let client = BenchmarkHttpClient {
            agent,
            latency_url: Url::parse("http://measurement.invalid/ping").unwrap(),
            download_url: Url::parse("http://measurement.invalid/download").unwrap(),
            upload_url: Url::parse("http://measurement.invalid/upload").unwrap(),
            proxy_url: String::new(),
            request_timeout: Duration::from_secs(2),
            use_curl_for_latency: false,
        };

        assert_eq!(client.upload(8), Err(MeasurementFailure::HttpStatus(500)));
        server.join().unwrap();
    }

    #[test]
    fn transfer_progress_reports_exact_target_and_monotonic_rate() {
        let progress = TransferProgress::new(1_024, 2_048, Duration::from_secs(2));
        assert_eq!(progress.transferred_bytes, 1_024);
        assert_eq!(progress.target_bytes, 2_048);
        assert_eq!(progress.elapsed, Duration::from_secs(2));
        assert_eq!(progress.bits_per_second, Some(4_096.0));
    }

    #[test]
    fn download_retries_after_a_real_request_timeout() {
        use std::{
            io::{BufReader, Write},
            net::TcpListener,
            thread,
        };

        // Use a direct loopback HTTP endpoint here: this test targets the
        // download retry loop, not proxy CONNECT or TLS negotiation.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let (method, _, _) = read_fake_request(&mut reader);
            assert_eq!(method, "GET");
            let mut first_stream = reader.into_inner();
            first_stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 32768\r\nConnection: close\r\n\r\nX",
                )
                .unwrap();
            first_stream.flush().unwrap();

            // Keep the first response open past the read deadline, but do so
            // concurrently so the listener can accept the client's retry.
            let stalled_connection = thread::spawn(move || {
                thread::sleep(Duration::from_millis(750));
                drop(first_stream);
            });

            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let (method, _, _) = read_fake_request(&mut reader);
            assert_eq!(method, "GET");
            let stream = reader.get_mut();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32768\r\nConnection: close\r\n\r\n")
                .unwrap();
            stream.write_all(&vec![0x44; 32 * 1024]).unwrap();
            stream.flush().unwrap();
            stalled_connection.join().unwrap();
        });

        let agent: Agent = Agent::config_builder()
            .timeout_global(Some(Duration::from_millis(500)))
            .build()
            .into();
        let endpoint = format!("http://127.0.0.1:{port}");
        let client = BenchmarkHttpClient {
            agent,
            latency_url: Url::parse(&format!("{endpoint}/ping")).unwrap(),
            download_url: Url::parse(&format!("{endpoint}/download")).unwrap(),
            upload_url: Url::parse(&format!("{endpoint}/upload")).unwrap(),
            proxy_url: String::new(),
            request_timeout: Duration::from_secs(2),
            use_curl_for_latency: false,
        };

        let measurement = client.download(32 * 1024, |_| {}).unwrap();
        assert_eq!(measurement.transferred_bytes, Some(32 * 1024));
        server.join().unwrap();
    }

    fn read_fake_proxy_request(
        reader: &mut std::io::BufReader<std::net::TcpStream>,
    ) -> (String, String, Vec<u8>) {
        let request = read_fake_request(reader);
        if request.0 != "CONNECT" {
            return request;
        }

        use std::io::Write;
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        reader.get_mut().flush().unwrap();
        read_fake_request(reader)
    }

    fn read_fake_request(
        reader: &mut std::io::BufReader<std::net::TcpStream>,
    ) -> (String, String, Vec<u8>) {
        use std::io::{BufRead, Read};

        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        let mut content_length = 0usize;
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).unwrap();
            if header == "\r\n" || header.is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                content_length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; content_length];
        reader.read_exact(&mut body).unwrap();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap().to_owned();
        let target = parts.next().unwrap().to_owned();
        (method, target, body)
    }

    #[test]
    fn classifies_request_and_response_failures_by_phase() {
        assert_eq!(
            classify_request_io_error(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
            MeasurementFailure::Unreachable
        );
        assert_eq!(
            classify_body_io_error(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            MeasurementFailure::IncompleteResponse
        );
        assert_eq!(
            classify_body_io_error(std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
            MeasurementFailure::IncompleteResponse
        );
        assert_eq!(
            classify_body_io_error(std::io::Error::other("socket read failed")),
            MeasurementFailure::ReadFailed
        );
    }

    #[test]
    fn classifies_ureq_transport_failures_without_exposing_diagnostics() {
        assert_eq!(
            classify_error(ureq::Error::Timeout(ureq::Timeout::Global)),
            MeasurementFailure::Timeout
        );
        assert_eq!(
            classify_error(ureq::Error::HostNotFound),
            MeasurementFailure::Unreachable
        );
        assert_eq!(
            classify_error(ureq::Error::ConnectProxyFailed(
                "secret proxy detail".into()
            )),
            MeasurementFailure::ProxyTunnelFailed
        );
        assert_eq!(
            classify_error(ureq::Error::Tls("secret tls detail")),
            MeasurementFailure::TlsFailed
        );
        assert_eq!(
            classify_error(ureq::Error::StatusCode(502)),
            MeasurementFailure::HttpStatus(502)
        );
    }

    #[test]
    fn parses_curl_latency_fallback_without_accepting_bad_status_or_timing() {
        let measurement = parse_curl_latency_output(b"0.125000\t200").unwrap();
        assert_eq!(measurement.value, 125.0);
        assert_eq!(measurement.transferred_bytes, None);
        assert_eq!(measurement.duration, Duration::from_millis(125));
        assert_eq!(
            parse_curl_latency_output(b"0.2\t502"),
            Err(MeasurementFailure::HttpStatus(502))
        );
        assert_eq!(
            parse_curl_latency_output(b"0.0\t000"),
            Err(MeasurementFailure::Unreachable)
        );
    }

    #[test]
    fn retries_only_transient_download_failures() {
        assert!(is_retryable_download_failure(MeasurementFailure::Timeout));
        assert!(is_retryable_download_failure(
            MeasurementFailure::IncompleteResponse
        ));
        assert!(is_retryable_download_failure(
            MeasurementFailure::ReadFailed
        ));
        assert!(!is_retryable_download_failure(
            MeasurementFailure::HttpStatus(503)
        ));
        assert!(!is_retryable_download_failure(
            MeasurementFailure::TlsFailed
        ));
        assert!(!is_retryable_download_failure(
            MeasurementFailure::ProxyTunnelFailed
        ));
    }

    #[test]
    fn throughput_is_bits_per_second() {
        assert_eq!(throughput_bps(1_000, Duration::from_secs(2)), Some(4_000.0));
        assert_eq!(throughput_bps(0, Duration::from_secs(1)), None);
    }
}
