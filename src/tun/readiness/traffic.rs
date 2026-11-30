//! Bounded application-traffic probes and managed-core readiness evidence.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    net::{SocketAddr, TcpStream},
    time::Duration,
};

use super::{
    evidence::{ReadinessEvidence, ReadinessExpectation, verify_host_network_unchanged},
    listener::{is_link_local_ip, probe_core_listener},
    orchestration::verify_readiness,
    routing::{probe_routing_policy, probe_tun_interface},
};

/// Hard defaults for a conservative diagnostic traffic observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyTrafficProbeLimits {
    pub timeout: Duration,
    pub maximum_response_bytes: usize,
}

impl ProxyTrafficProbeLimits {
    /// Construct validated limits; no timeout above thirty seconds or body above one MiB.
    pub fn new(timeout: Duration, maximum_response_bytes: usize) -> Result<Self> {
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(30),
            "proxy traffic timeout must be between zero and thirty seconds"
        );
        ensure!(
            maximum_response_bytes > 0 && maximum_response_bytes <= 1024 * 1024,
            "proxy traffic response bound must be within one MiB"
        );
        Ok(Self {
            timeout,
            maximum_response_bytes,
        })
    }

    /// Conservative default bounds for a future explicit diagnostic probe.
    pub fn conservative() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            maximum_response_bytes: 64 * 1024,
        }
    }
}

/// Evidence from a bounded, externally executed end-to-end proxy traffic probe.
///
/// This record intentionally does not execute traffic itself. The caller must use a verifier
/// that binds the request to the proxy process and activation generation; validation here
/// prevents incomplete or unbounded probe results from being promoted to readiness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyTrafficObservation {
    pub activation_id: String,
    pub generation: u64,
    pub process: super::super::process::ProcessIdentity,
    pub destination: SocketAddr,
    pub completed: bool,
    pub elapsed: Duration,
    pub response_bytes: usize,
    pub expected_response_verified: bool,
}

/// An explicit, numeric-address HTTP target for a bounded application probe through the host TUN route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HttpProbeTarget {
    pub destination: SocketAddr,
    pub host_header: String,
    pub path: String,
    pub expected_status: u16,
}

impl HttpProbeTarget {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.destination.ip().is_unspecified()
                && !self.destination.ip().is_multicast()
                && !self.destination.ip().is_loopback()
                && !is_link_local_ip(self.destination.ip())
                && self.destination.port() != 0,
            "HTTP probe destination must be a concrete non-local unicast endpoint"
        );
        ensure!(
            !self.host_header.is_empty()
                && self.host_header.len() <= 253
                && self
                    .host_header
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric()
                        || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')),
            "HTTP probe Host header contains invalid characters"
        );
        ensure!(
            self.path.starts_with('/')
                && self.path.len() <= 2048
                && !self
                    .path
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte == b' '),
            "HTTP probe path must be an absolute-path without control characters"
        );
        ensure!(
            (200..=299).contains(&self.expected_status),
            "HTTP probe expected status must be a successful 2xx response"
        );
        Ok(())
    }
}

/// Ask the kernel how an unmarked application packet to this destination will route.
#[cfg(target_os = "linux")]
pub fn probe_unmarked_route_to_tun(
    plan: &super::super::route_policy::RoutingPolicyPlan,
    destination: std::net::IpAddr,
) -> Result<()> {
    plan.validate()?;
    ensure!(
        !destination.is_unspecified()
            && !destination.is_multicast()
            && !destination.is_loopback()
            && !is_link_local_ip(destination),
        "TUN route probe destination must be a concrete non-local unicast address"
    );
    let family = if destination.is_ipv4() { "-4" } else { "-6" };
    let destination = destination.to_string();
    let output = super::super::kernel_inventory::run_ip(&[
        "-j",
        family,
        "route",
        "get",
        &destination,
        "mark",
        "0",
    ])
    .context("cannot query the kernel route for an unmarked application flow")?;
    let value: serde_json::Value = serde_json::from_slice(&output)
        .context("kernel returned invalid JSON for the unmarked route lookup")?;
    let records = value
        .as_array()
        .context("unmarked route lookup did not return an array")?;
    ensure!(
        records.len() == 1,
        "unmarked route lookup is missing or ambiguous"
    );
    validate_unmarked_route_record(&records[0], plan)
}

#[cfg(not(target_os = "linux"))]
pub fn probe_unmarked_route_to_tun(
    _plan: &super::super::route_policy::RoutingPolicyPlan,
    _destination: std::net::IpAddr,
) -> Result<()> {
    anyhow::bail!("unmarked TUN route probing is supported only on Linux");
}

#[cfg(target_os = "linux")]
pub(super) fn validate_unmarked_route_record(
    record: &serde_json::Value,
    plan: &super::super::route_policy::RoutingPolicyPlan,
) -> Result<()> {
    ensure!(
        record.get("dev").and_then(serde_json::Value::as_str) == Some(plan.interface_name.as_str()),
        "kernel would not route the unmarked application flow through the owned TUN interface"
    );
    let table = record.get("table").and_then(|value| {
        value
            .as_u64()
            .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
    });
    ensure!(
        table == Some(u64::from(plan.table_id)),
        "kernel selected a different routing table for the unmarked application flow"
    );
    Ok(())
}

/// A verified TUN-routed HTTP response whose TCP stream remains open while socket marks are inspected.
pub struct TunTrafficProbe {
    pub observation: ProxyTrafficObservation,
    _stream: TcpStream,
}

/// Send a direct application HTTP request through the host's unmarked TUN route.
#[cfg(target_os = "linux")]
pub fn probe_tun_routed_http_traffic(
    process: &super::super::process::ProcessIdentity,
    target: &HttpProbeTarget,
    activation_id: &str,
    generation: u64,
    timeout: Duration,
    maximum_response_bytes: usize,
) -> Result<TunTrafficProbe> {
    use std::{io::Write, net::TcpStream, time::Instant};

    target.validate()?;
    ensure!(
        !activation_id.is_empty() && generation > 0,
        "TUN HTTP probe activation identity is invalid"
    );
    ensure!(
        !timeout.is_zero() && timeout <= Duration::from_secs(30),
        "TUN HTTP probe timeout must be between zero and thirty seconds"
    );
    ensure!(
        maximum_response_bytes > 0 && maximum_response_bytes <= 16 * 1024,
        "TUN HTTP response-header bound must be within sixteen KiB"
    );
    ensure!(
        process.verify()?,
        "managed core identity is not live before TUN traffic probe"
    );
    let started = Instant::now();
    let deadline = started + timeout;
    let connect_timeout = timeout.min(Duration::from_secs(5));
    let mut stream = TcpStream::connect_timeout(&target.destination, connect_timeout)
        .context("cannot establish the direct application TCP flow through the TUN route")?;
    ensure!(
        stream.peer_addr()? == target.destination,
        "direct TUN probe connected to a different destination endpoint"
    );
    let remaining = deadline.saturating_duration_since(Instant::now());
    ensure!(
        !remaining.is_zero(),
        "TUN HTTP probe deadline expired during TCP connection"
    );
    stream.set_read_timeout(Some(remaining))?;
    stream.set_write_timeout(Some(remaining))?;
    let authority = if target.destination.port() == 80 {
        target.host_header.clone()
    } else {
        format!("{}:{}", target.host_header, target.destination.port())
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nAccept: */*\r\n\r\n",
        target.path, authority
    );
    stream
        .write_all(request.as_bytes())
        .context("cannot send HTTP request through the host TUN route")?;
    let response_headers = read_http_header_block(&mut stream, maximum_response_bytes, deadline)
        .context("cannot read HTTP response headers from the TUN-routed application flow")?;
    let status = parse_http_status(&response_headers)?;
    ensure!(
        status == target.expected_status,
        "TUN-routed HTTP probe returned an unexpected status"
    );
    ensure!(
        http_response_allows_keepalive(&response_headers)?,
        "TUN readiness endpoint requested connection closure before outbound socket-mark inspection"
    );
    ensure!(
        Instant::now() <= deadline,
        "TUN HTTP probe exceeded its aggregate deadline"
    );
    ensure!(
        process.verify()?,
        "managed core identity changed during TUN traffic probe"
    );
    Ok(TunTrafficProbe {
        observation: ProxyTrafficObservation {
            activation_id: activation_id.to_owned(),
            generation,
            process: process.clone(),
            destination: target.destination,
            completed: true,
            elapsed: started.elapsed(),
            response_bytes: response_headers.len(),
            expected_response_verified: true,
        },
        _stream: stream,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn probe_tun_routed_http_traffic(
    _process: &(),
    _target: &HttpProbeTarget,
    _activation_id: &str,
    _generation: u64,
    _timeout: Duration,
    _maximum_response_bytes: usize,
) -> Result<TunTrafficProbe> {
    anyhow::bail!("direct TUN-routed HTTP probing is supported only on Linux");
}

/// Retry only transient, read-only dataplane observations within one aggregate deadline.
/// This never restarts a core or reapplies TUN/kernel state.
#[cfg(target_os = "linux")]
pub fn probe_tun_routed_http_traffic_with_retry(
    process: &super::super::process::ProcessIdentity,
    target: &HttpProbeTarget,
    activation_id: &str,
    generation: u64,
    timeout: Duration,
    maximum_response_bytes: usize,
) -> Result<TunTrafficProbe> {
    target.validate()?;
    ensure!(
        !activation_id.is_empty() && generation > 0,
        "TUN HTTP probe activation identity is invalid"
    );
    ensure!(
        !timeout.is_zero() && timeout <= Duration::from_secs(30),
        "TUN HTTP retry deadline must be between zero and thirty seconds"
    );
    ensure!(
        process.verify()?,
        "managed core identity is not live before TUN traffic retry"
    );
    run_tun_readiness_probe_with_retry(
        timeout,
        || process.verify(),
        |attempt_timeout| {
            probe_tun_routed_http_traffic(
                process,
                target,
                activation_id,
                generation,
                attempt_timeout,
                maximum_response_bytes,
            )
        },
    )
}

#[cfg(target_os = "linux")]
pub(super) fn run_tun_readiness_probe_with_retry<T, P, F>(
    timeout: Duration,
    mut process_is_live: P,
    mut probe: F,
) -> Result<T>
where
    P: FnMut() -> Result<bool>,
    F: FnMut(Duration) -> Result<T>,
{
    use std::time::Instant;
    const MAX_ATTEMPTS: usize = 2;
    const RETRY_BACKOFF: Duration = Duration::from_millis(250);
    const MAX_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
    ensure!(
        !timeout.is_zero(),
        "TUN readiness retry deadline must be non-zero"
    );
    let deadline = Instant::now() + timeout;
    let mut first_error = None;
    for attempt in 1..=MAX_ATTEMPTS {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "TUN readiness retry deadline expired");
        let reserve = if attempt < MAX_ATTEMPTS {
            RETRY_BACKOFF
        } else {
            Duration::ZERO
        };
        let attempt_timeout = remaining.saturating_sub(reserve).min(MAX_ATTEMPT_TIMEOUT);
        ensure!(
            !attempt_timeout.is_zero(),
            "no time remains for a TUN readiness attempt"
        );
        match probe(attempt_timeout) {
            Ok(value) => return Ok(value),
            Err(error) => {
                if attempt == MAX_ATTEMPTS || !is_retryable_tun_probe_error(&error) {
                    if let Some(first) = first_error {
                        return Err(error).context(format!("TUN dataplane readiness failed on both bounded attempts (first attempt: {first:#})"));
                    }
                    return Err(error).context("TUN dataplane readiness probe failed");
                }
                ensure!(
                    process_is_live()?,
                    "managed core exited after the first transient TUN readiness failure"
                );
                first_error = Some(error);
                let sleep_for =
                    RETRY_BACKOFF.min(deadline.saturating_duration_since(Instant::now()));
                if sleep_for.is_zero() {
                    anyhow::bail!("TUN readiness retry deadline expired before the second attempt");
                }
                std::thread::sleep(sleep_for);
            }
        }
    }
    anyhow::bail!("TUN readiness retry loop ended without a probe result")
}

#[cfg(target_os = "linux")]
fn is_retryable_tun_probe_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_error| {
                matches!(
                    io_error.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::NotConnected
                        | std::io::ErrorKind::AddrNotAvailable
                        | std::io::ErrorKind::NetworkUnreachable
                        | std::io::ErrorKind::HostUnreachable
                )
            })
    })
}

#[cfg(not(target_os = "linux"))]
pub fn probe_tun_routed_http_traffic_with_retry(
    _process: &(),
    _target: &HttpProbeTarget,
    _activation_id: &str,
    _generation: u64,
    _timeout: Duration,
    _maximum_response_bytes: usize,
) -> Result<TunTrafficProbe> {
    anyhow::bail!("direct TUN-routed HTTP probing is supported only on Linux");
}

#[cfg(target_os = "linux")]
fn read_http_header_block(
    stream: &mut TcpStream,
    maximum: usize,
    deadline: std::time::Instant,
) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut headers = Vec::new();
    headers
        .try_reserve_exact(maximum)
        .context("cannot reserve bounded HTTP response headers")?;
    let mut byte = [0u8; 1];
    while headers.len() < maximum {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        ensure!(
            !remaining.is_zero(),
            "HTTP response headers exceeded the TUN probe deadline"
        );
        stream.set_read_timeout(Some(remaining))?;
        stream
            .read_exact(&mut byte)
            .context("HTTP response ended before its header terminator")?;
        headers.push(byte[0]);
        if headers.ends_with(b"\r\n\r\n") {
            return Ok(headers);
        }
    }
    anyhow::bail!("HTTP response headers exceeded their configured bound")
}

#[cfg(target_os = "linux")]
pub(super) fn http_response_allows_keepalive(response: &[u8]) -> Result<bool> {
    let end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("HTTP response has no complete header block")?;
    let headers = std::str::from_utf8(&response[..end])
        .context("HTTP response headers are not valid ASCII")?;
    let mut lines = headers.lines();
    let status_line = lines.next().context("HTTP response has no status line")?;
    let protocol = status_line
        .split_ascii_whitespace()
        .next()
        .unwrap_or_default();
    let mut keep_alive = protocol == "HTTP/1.1";
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("connection")
        {
            for token in value.split(',').map(str::trim) {
                if token.eq_ignore_ascii_case("close") {
                    return Ok(false);
                }
                if token.eq_ignore_ascii_case("keep-alive") {
                    keep_alive = true;
                }
            }
        }
    }
    Ok(keep_alive)
}

#[cfg(target_os = "linux")]
pub(super) fn parse_http_status(response: &[u8]) -> Result<u16> {
    let line_end = response
        .windows(2)
        .position(|window| window == b"\r\n")
        .context("HTTP response has no complete status line")?;
    let line = std::str::from_utf8(&response[..line_end])
        .context("HTTP response status line is not valid ASCII")?;
    let mut fields = line.split_ascii_whitespace();
    ensure!(
        matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")),
        "HTTP response uses an unsupported protocol version"
    );
    let status = fields
        .next()
        .context("HTTP response has no status code")?
        .parse::<u16>()
        .context("HTTP response status code is invalid")?;
    ensure!(
        (100..=599).contains(&status),
        "HTTP response status code is outside the valid range"
    );
    Ok(status)
}

/// Validate bounded traffic-probe evidence against the activation identity and limits.
///
/// The API requires a non-zero generation, a concrete destination, bounded duration,
/// and response-size ceiling. It does not infer that traffic was proxied from metadata alone;
/// callers must set `expected_response_verified` only after the probe independently confirms
/// the expected response through the proxy path.
#[cfg(target_os = "linux")]
pub fn validate_proxy_traffic_observation(
    observation: &ProxyTrafficObservation,
    activation_id: &str,
    generation: u64,
    process: &super::super::process::ProcessIdentity,
    maximum_duration: Duration,
    maximum_response_bytes: usize,
) -> Result<()> {
    ensure!(
        !activation_id.is_empty(),
        "activation identity must not be empty"
    );
    ensure!(generation > 0, "activation generation must be non-zero");
    ensure!(
        observation.activation_id == activation_id && observation.generation == generation,
        "traffic observation belongs to a different activation generation"
    );
    ensure!(
        observation.process == *process && process.verify()?,
        "traffic observation process identity is mismatched or no longer live"
    );
    ensure!(
        !observation.destination.ip().is_unspecified() && observation.destination.port() != 0,
        "traffic observation destination is invalid"
    );
    ensure!(
        !maximum_duration.is_zero() && maximum_duration <= Duration::from_secs(30),
        "traffic observation duration bound must be within thirty seconds"
    );
    ensure!(
        observation.completed && observation.elapsed <= maximum_duration,
        "traffic probe did not complete within its duration bound"
    );
    ensure!(
        maximum_response_bytes > 0 && maximum_response_bytes <= 1024 * 1024,
        "traffic response bound must be within one MiB"
    );
    ensure!(
        observation.response_bytes > 0 && observation.response_bytes <= maximum_response_bytes,
        "traffic probe response size is empty or exceeded its configured bound"
    );
    ensure!(
        observation.expected_response_verified,
        "traffic probe did not independently verify its expected response"
    );
    ensure!(
        process.verify()?,
        "managed core identity changed after traffic probe"
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn validate_proxy_traffic_observation(
    _observation: &ProxyTrafficObservation,
    _activation_id: &str,
    _generation: u64,
    _process: &(),
    _maximum_duration: Duration,
    _maximum_response_bytes: usize,
) -> Result<()> {
    anyhow::bail!("managed proxy traffic observation validation is supported only on Linux");
}

/// Promote a validated traffic observation into complete readiness evidence.
///
/// This validates the observation's generation/process binding and then runs the common
/// readiness gate over the supplied evidence. The supplied evidence must already contain
/// all other independently collected signals.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub fn verify_readiness_with_traffic_observation(
    expected: &ReadinessExpectation<'_>,
    evidence: &ReadinessEvidence,
    observation: &ProxyTrafficObservation,
    activation_id: &str,
    generation: u64,
    process: &super::super::process::ProcessIdentity,
    maximum_duration: Duration,
    maximum_response_bytes: usize,
) -> Result<()> {
    validate_proxy_traffic_observation(
        observation,
        activation_id,
        generation,
        process,
        maximum_duration,
        maximum_response_bytes,
    )?;
    ensure!(
        evidence.core_process_verified,
        "readiness process evidence is missing"
    );
    ensure!(
        evidence.local_listener.is_some(),
        "readiness listener evidence is missing"
    );
    let mut promoted = evidence.clone();
    promoted.proxied_traffic_verified = true;
    verify_readiness(expected, &promoted)
}

/// Complete preflight evidence plus the exact kernel socket-diagnostic response needed by the final readiness gate.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedPreflight {
    pub evidence: ReadinessEvidence,
    pub socket_mark_response: super::super::privilege_broker::SocketMarkBrokerResponse,
}

/// Collect all locally observable readiness evidence after a real proxy traffic probe.
///
/// This is deliberately separate from the traffic probe: the caller must first generate traffic
/// through the local listener so the core has an attributable outbound socket to inspect.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub fn collect_managed_preflight_with_response(
    _runtime_directory: &std::path::Path,
    _activation_id: &str,
    process: &super::super::process::ProcessIdentity,
    listener: SocketAddr,
    listener_timeout: Duration,
    plan: &super::super::route_policy::RoutingPolicyPlan,
    expected_peers: &[SocketAddr],
    transport: super::super::privilege_broker::BrokerSocketTransport,
    baseline_host: &super::super::NetworkStatus,
    current_host: &super::super::NetworkStatus,
) -> Result<ManagedPreflight> {
    ensure!(
        process.verify()?,
        "managed core identity is not live at preflight start"
    );
    ensure!(
        !expected_peers.is_empty() && expected_peers.len() <= 8,
        "proxy outbound peer candidate list must contain one to eight addresses"
    );
    let listener = probe_core_listener(process, listener, listener_timeout)?;
    let interface = probe_tun_interface(&plan.interface_name, plan.interface_index)?;
    probe_routing_policy(plan)?;
    let egress = super::super::egress_probe::inspect_marked_egress(plan)?;
    ensure!(
        egress.mark == plan.core_mark && egress.mask == plan.core_mark_mask,
        "marked physical-egress evidence is bound to a different mark policy"
    );

    let response = super::super::socket_mark_probe::observe_proxy_outbound_mark(
        process.clone(),
        expected_peers,
        transport,
        plan.core_mark,
        plan.core_mark_mask,
    )
    .context("no exact marked proxy-peer socket matched the resolved node endpoints")?;
    ensure!(
        expected_peers.contains(&response.expected_peer) && response.transport == transport,
        "socket-mark diagnostic response did not match a requested proxy peer and transport"
    );
    let mark = super::super::socket_mark_probe::observed_proxy_outbound_mark(
        &response,
        plan.core_mark,
        plan.core_mark_mask,
    )?;
    verify_host_network_unchanged(baseline_host, current_host)?;
    ensure!(
        process.verify()?,
        "managed core identity changed during preflight"
    );
    Ok(ManagedPreflight {
        evidence: ReadinessEvidence {
            core_process_verified: true,
            local_listener: Some(listener),
            tun_interface: Some(interface),
            route_policy_verified: true,
            core_outbound_socket_mark: Some(mark),
            physical_egress_bypass_verified: true,
            proxied_traffic_verified: false,
            dns_unchanged: true,
            firewall_unchanged: true,
        },
        socket_mark_response: response,
    })
}

/// Verify a native named-device core using direct TUN dataplane and marked outbound-socket evidence.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub fn verify_native_core_end_to_end_readiness(
    runtime_directory: &std::path::Path,
    process: &super::super::process::ProcessIdentity,
    interface_name: &str,
    interface_index: u32,
    core_mark: u32,
    core_mark_mask: u32,
    listener: SocketAddr,
    listener_timeout: Duration,
    plan: &super::super::route_policy::RoutingPolicyPlan,
    expected_peers: &[SocketAddr],
    transport: super::super::privilege_broker::BrokerSocketTransport,
    target: &HttpProbeTarget,
    activation_id: &str,
    generation: u64,
    probe_timeout: Duration,
    maximum_response_bytes: usize,
    baseline_host: &super::super::NetworkStatus,
    current_host: &super::super::NetworkStatus,
) -> Result<ReadinessEvidence> {
    ensure!(
        plan.interface_name == interface_name && plan.interface_index == interface_index,
        "native TUN readiness plan does not match the exact persistent interface identity"
    );
    ensure!(
        plan.core_mark == core_mark && plan.core_mark_mask == core_mark_mask,
        "native TUN readiness plan does not match the core outbound mark"
    );
    ensure!(
        !expected_peers.is_empty()
            && expected_peers.len() <= 8
            && expected_peers.iter().all(|peer| !peer.ip().is_unspecified()
                && !peer.ip().is_multicast()
                && peer.port() > 0),
        "native core outbound peer candidates must contain one to eight unicast endpoints"
    );
    target.validate()?;
    plan.validate()?;
    probe_unmarked_route_to_tun(plan, target.destination.ip())?;
    let family = if target.destination.is_ipv4() {
        "IPv4"
    } else {
        "IPv6"
    };
    let traffic = probe_tun_routed_http_traffic_with_retry(
        process,
        target,
        activation_id,
        generation,
        probe_timeout,
        maximum_response_bytes,
    )
    .with_context(|| {
        format!(
            "{family} TUN application-flow readiness failed for {}",
            target.destination
        )
    })?;
    let mut preflight = collect_managed_preflight_with_response(
        runtime_directory,
        activation_id,
        process,
        listener,
        listener_timeout,
        plan,
        expected_peers,
        transport,
        baseline_host,
        current_host,
    )?;
    ensure!(
        preflight.evidence.core_process_verified
            && preflight.evidence.local_listener == Some(listener)
            && preflight
                .evidence
                .tun_interface
                .as_ref()
                .is_some_and(|interface| interface.name == interface_name
                    && interface.index == interface_index)
            && preflight.evidence.route_policy_verified
            && preflight.evidence.physical_egress_bypass_verified
            && preflight.evidence.dns_unchanged
            && preflight.evidence.firewall_unchanged,
        "native core preflight did not produce all required independent evidence"
    );
    ensure!(
        preflight.socket_mark_response.expected_peer.port() > 0,
        "native core socket-mark evidence has an invalid peer"
    );
    let _traffic_observation = traffic.observation;
    preflight.evidence.proxied_traffic_verified = true;
    ensure!(
        process.verify()?,
        "native core process identity changed during end-to-end readiness"
    );
    Ok(preflight.evidence)
}

/// Validate that a pair of explicit HTTP targets covers exactly one IPv4 and one IPv6 path.
#[cfg(target_os = "linux")]
pub fn validate_dual_stack_probe_targets(targets: &[HttpProbeTarget]) -> Result<()> {
    ensure!(
        targets.len() == 2,
        "dual-stack TUN readiness requires exactly two HTTP targets"
    );
    for target in targets {
        target.validate()?;
    }
    ensure!(
        targets
            .iter()
            .filter(|target| target.destination.is_ipv4())
            .count()
            == 1
            && targets
                .iter()
                .filter(|target| target.destination.is_ipv6())
                .count()
                == 1,
        "dual-stack TUN readiness requires one IPv4 and one IPv6 destination"
    );
    Ok(())
}

/// Validate exactly one numeric readiness destination for each selected application family.
pub fn validate_resolved_family_probe_targets(
    targets: &[HttpProbeTarget],
    family: crate::tun::address_family::ResolvedTunAddressFamily,
) -> Result<()> {
    let has_ipv4 = targets
        .iter()
        .filter(|target| target.destination.is_ipv4())
        .count();
    let has_ipv6 = targets
        .iter()
        .filter(|target| target.destination.is_ipv6())
        .count();
    family.validate_targets(has_ipv4 == 1, has_ipv6 == 1)?;
    ensure!(
        targets.len()
            == (usize::from(family.includes_ipv4() as u8))
                + (usize::from(family.includes_ipv6() as u8))
            && has_ipv4 == (usize::from(family.includes_ipv4() as u8))
            && has_ipv6 == (usize::from(family.includes_ipv6() as u8)),
        "TUN readiness requires exactly one destination for each selected address family"
    );
    for target in targets {
        target.validate()?;
    }
    Ok(())
}
/// Verify the selected application address families through the exact TUN routing policy.
///
/// Each target is routed independently with an unmarked kernel lookup and a real bounded
/// HTTP exchange. Listener, process, socket-mark, physical-egress, DNS-preservation, and
/// firewall-preservation checks are repeated for each address family. This proves numeric
/// address dataplane paths; it does not claim to exercise DNS resolution.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub fn verify_native_core_address_family_end_to_end_readiness(
    runtime_directory: &std::path::Path,
    process: &super::super::process::ProcessIdentity,
    interface_name: &str,
    interface_index: u32,
    core_mark: u32,
    core_mark_mask: u32,
    listener: SocketAddr,
    listener_timeout: Duration,
    plan: &super::super::route_policy::RoutingPolicyPlan,
    expected_peers: &[SocketAddr],
    transport: super::super::privilege_broker::BrokerSocketTransport,
    targets: &[HttpProbeTarget],
    family: crate::tun::address_family::ResolvedTunAddressFamily,
    activation_id: &str,
    generation: u64,
    probe_timeout: Duration,
    maximum_response_bytes: usize,
    baseline_host: &super::super::NetworkStatus,
    current_host: &super::super::NetworkStatus,
) -> Result<ReadinessEvidence> {
    validate_resolved_family_probe_targets(targets, family)?;
    let mut combined: Option<ReadinessEvidence> = None;
    let mut failures = Vec::new();
    for target in targets {
        let family = if target.destination.is_ipv4() {
            "IPv4"
        } else {
            "IPv6"
        };
        match verify_native_core_end_to_end_readiness(
            runtime_directory,
            process,
            interface_name,
            interface_index,
            core_mark,
            core_mark_mask,
            listener,
            listener_timeout,
            plan,
            expected_peers,
            transport,
            target,
            activation_id,
            generation,
            probe_timeout,
            maximum_response_bytes,
            baseline_host,
            current_host,
        ) {
            Ok(evidence) => {
                if let Some(previous) = &combined {
                    if previous != &evidence {
                        failures.push(format!(
                            "{family}: readiness evidence disagrees with the other address family"
                        ));
                    }
                } else {
                    combined = Some(evidence);
                }
            }
            Err(error) => failures.push(format!(
                "{family} destination {} failed: {error:#}",
                target.destination
            )),
        }
    }
    ensure!(
        failures.is_empty(),
        "TUN address-family readiness diagnostics: {}",
        failures.join("; ")
    );
    combined.context("address-family readiness produced no evidence")
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
pub fn verify_native_core_end_to_end_readiness(
    _runtime_directory: &std::path::Path,
    _process: &(),
    _interface_name: &str,
    _interface_index: u32,
    _core_mark: u32,
    _core_mark_mask: u32,
    _listener: SocketAddr,
    _listener_timeout: Duration,
    _plan: &super::super::route_policy::RoutingPolicyPlan,
    _expected_peers: &[SocketAddr],
    _transport: (),
    _target: &HttpProbeTarget,
    _activation_id: &str,
    _generation: u64,
    _probe_timeout: Duration,
    _maximum_response_bytes: usize,
    _baseline_host: &super::super::NetworkStatus,
    _current_host: &super::super::NetworkStatus,
) -> Result<ReadinessEvidence> {
    anyhow::bail!("native TUN readiness is supported only on Linux");
}

/// Collect independent read-only evidence for a managed activation preflight.
///
/// This composes process/listener, TUN identity, routing-policy, marked physical-egress,
/// socket-mark, and host DNS/firewall checks. End-to-end proxied traffic remains an explicit
/// external evidence requirement and is not inferred from these observations.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub fn collect_managed_preflight(
    runtime_directory: &std::path::Path,
    activation_id: &str,
    process: &super::super::process::ProcessIdentity,
    listener: SocketAddr,
    listener_timeout: Duration,
    plan: &super::super::route_policy::RoutingPolicyPlan,
    expected_peer: SocketAddr,
    transport: super::super::privilege_broker::BrokerSocketTransport,
    baseline_host: &super::super::NetworkStatus,
    current_host: &super::super::NetworkStatus,
) -> Result<ReadinessEvidence> {
    Ok(collect_managed_preflight_with_response(
        runtime_directory,
        activation_id,
        process,
        listener,
        listener_timeout,
        plan,
        &[expected_peer],
        transport,
        baseline_host,
        current_host,
    )?
    .evidence)
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
pub fn collect_managed_preflight(
    _runtime_directory: &std::path::Path,
    _activation_id: &str,
    _process: &(),
    _listener: SocketAddr,
    _listener_timeout: Duration,
    _plan: &super::super::route_policy::RoutingPolicyPlan,
    _expected_peer: SocketAddr,
    _transport: (),
    _baseline_host: &super::super::NetworkStatus,
    _current_host: &super::super::NetworkStatus,
) -> Result<ReadinessEvidence> {
    anyhow::bail!("managed TUN preflight evidence collection is supported only on Linux");
}

/// Collect and validate live marked outbound-socket evidence for the managed core.
///
/// The dedicated helper performs read-only INET_DIAG collection. The process identity is
/// checked around the helper round trip, and the response must match the exact peer,
/// transport, mark, and mask requested by the activation manifest.
#[cfg(target_os = "linux")]
pub fn probe_core_outbound_socket_mark(
    runtime_directory: &std::path::Path,
    activation_id: &str,
    process: &super::super::process::ProcessIdentity,
    expected_peer: SocketAddr,
    transport: super::super::privilege_broker::BrokerSocketTransport,
    expected_mark: u32,
    mark_mask: u32,
) -> Result<u32> {
    ensure!(
        process.verify()?,
        "managed core identity changed before socket-mark probe"
    );
    let _ = (runtime_directory, activation_id);
    let response = super::super::socket_mark_probe::observe_proxy_outbound_mark(
        process.clone(),
        &[expected_peer],
        transport,
        expected_mark,
        mark_mask,
    )?;
    ensure!(
        process.verify()?,
        "managed core identity changed during socket-mark probe"
    );
    ensure!(
        response.expected_peer == expected_peer && response.transport == transport,
        "socket-mark helper response does not match the requested outbound peer and transport"
    );
    super::super::socket_mark_probe::observed_proxy_outbound_mark(
        &response,
        expected_mark,
        mark_mask,
    )
}

#[cfg(not(target_os = "linux"))]
pub fn probe_core_outbound_socket_mark(
    _runtime_directory: &std::path::Path,
    _activation_id: &str,
    _process: &(),
    _expected_peer: SocketAddr,
    _transport: (),
    _expected_mark: u32,
    _mark_mask: u32,
) -> Result<u32> {
    anyhow::bail!("managed-core socket-mark probing is supported only on Linux");
}

/// Verify readiness using the actual broker response rather than a caller-supplied mark.
///
/// The remaining evidence fields must come from independent live probes. This function
/// binds the diagnostic result to the expected mark policy before invoking the common gate.
#[cfg(target_os = "linux")]
pub fn verify_readiness_with_socket_mark(
    expected: &ReadinessExpectation<'_>,
    evidence: &ReadinessEvidence,
    response: &super::super::privilege_broker::SocketMarkBrokerResponse,
    expected_peer: SocketAddr,
    expected_transport: super::super::privilege_broker::BrokerSocketTransport,
) -> Result<()> {
    ensure!(
        response.expected_peer == expected_peer && response.transport == expected_transport,
        "socket-mark response peer or transport does not match the readiness target"
    );
    let observed_mark = super::super::socket_mark_probe::observed_proxy_outbound_mark(
        response,
        expected.core_mark,
        expected.core_mark_mask,
    )?;
    let mut complete_evidence = evidence.clone();
    complete_evidence.core_outbound_socket_mark = Some(observed_mark);
    verify_readiness(expected, &complete_evidence)
}
