//! Core-batched benchmark orchestration. Database handles are never held during network work.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{atomic::Ordering, mpsc},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, ensure};

mod context;
mod probes;
mod samples;
use context::{
    CANCELLED, DIRECT_TARGET, SAMPLES_PER_METRIC, SampleContext, throughput_samples_per_metric,
};
#[cfg(test)]
use probes::probe_chunks;
use probes::{LatencyBatchEntry, execute_latency_batch, execute_tcp_ping_batch};
use samples::{
    failed_sample, failed_transfer_sample, install_cancellation_handler, persist_sample,
    record_preflight, status_for_failure, successful_sample, unix_timestamp,
};

use crate::{
    benchmark::{
        http::{BenchmarkHttpClient, Measurement, MeasurementFailure, validate_settings},
        process::ManagedCoreProcess,
    },
    cores::{CoreId, adapters, core_binary_path, installer::current_version},
    database::{NodeDatabase, NodeRecord},
    domain::{
        BenchmarkMetric, BenchmarkProxyType, BenchmarkRun, BenchmarkRunStatus,
        BenchmarkSampleStatus, BenchmarkSettings,
    },
};

const BENCHMARK_HISTORY_LIMIT: usize = 3;
/// Keep generated multi-node core configurations small enough for native parsers and startup.
const MAX_CORE_BATCH_NODES: usize = 32;

mod options;
pub use options::{
    BenchmarkMetricSelection, BenchmarkOptions, METHODOLOGY, default_settings, default_settings_for,
};

/// Run the requested benchmark scope and persist each node/core sample batch after its core exits.
pub fn run_benchmark(database_path: &Path, options: BenchmarkOptions) -> anyhow::Result<u64> {
    let has_node_selector = options.node_id.is_some() || !options.node_ids.is_empty();
    ensure!(
        !(options.node_id.is_some() && !options.node_ids.is_empty()),
        "use either node_id or node_ids, not both"
    );
    ensure!(
        (options.all_cores && options.core.is_none())
            || (!options.all_cores && has_node_selector && options.core.is_some()),
        "choose --all-cores (optionally with --node), or both --node and --core"
    );
    ensure!(
        options
            .node_ids
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == options.node_ids.len(),
        "selected node IDs must be unique"
    );
    validate_settings(&options.settings)?;
    install_cancellation_handler();
    CANCELLED.store(false, Ordering::Relaxed);

    let (nodes, cores) = load_scope(database_path, &options)?;
    let core_versions = installed_core_versions(&cores);
    let mut targets = vec![DIRECT_TARGET.to_owned()];
    targets.extend(cores.iter().map(|core| core.as_str().to_owned()));
    let run = BenchmarkRun {
        id: 0,
        status: BenchmarkRunStatus::Running,
        started_at: unix_timestamp(),
        completed_at: None,
        node_ids: nodes.iter().map(|record| record.id).collect(),
        cores: targets,
        settings: options.settings.clone(),
        core_versions: core_versions.clone(),
        summary: None,
    };

    let run_id = {
        let database = NodeDatabase::open(database_path)?;
        database.recover_interrupted_benchmark_runs()?;
        database.start_benchmark_run(run)?
    };

    println!(
        "Benchmark run #{run_id}: {} node(s), {} core(s)",
        nodes.len(),
        cores.len()
    );
    println!(
        "Local HTTP measurement inbound: {}",
        match options.settings.proxy_type {
            BenchmarkProxyType::Socks5 => "SOCKS5",
            BenchmarkProxyType::Http => "HTTP",
        }
    );
    match options.metric_selection {
        BenchmarkMetricSelection::All => println!(
            "Direct TCP ping runs once per node; all HTTP metrics run through each compatible core."
        ),
        BenchmarkMetricSelection::Latency => {
            println!("Latency-only mode: HTTP latency runs through each compatible core.")
        }
        BenchmarkMetricSelection::Download => {
            println!("Download-only mode: download tests run through each compatible core.")
        }
        BenchmarkMetricSelection::Upload => {
            println!("Upload-only mode: upload tests run through each compatible core.")
        }
    }
    let execution = execute_run(
        database_path,
        run_id,
        &nodes,
        &cores,
        &core_versions,
        &options.settings,
        options.metric_selection,
    );
    let cancelled = CANCELLED.load(Ordering::Relaxed);
    if cancelled {
        record_cancelled_remainder(
            database_path,
            run_id,
            &nodes,
            &cores,
            &core_versions,
            options.metric_selection,
        )?;
    }
    let (status, summary) = if cancelled {
        (
            BenchmarkRunStatus::Cancelled,
            Some("cancelled by user; completed samples were retained".to_owned()),
        )
    } else if execution.is_ok() {
        (BenchmarkRunStatus::Completed, None)
    } else {
        (
            BenchmarkRunStatus::Interrupted,
            Some("benchmark orchestration stopped after an internal error".to_owned()),
        )
    };

    let database = NodeDatabase::open(database_path)?;
    let samples = database.list_benchmark_samples(run_id)?;
    let success_count = samples
        .iter()
        .filter(|sample| sample.status == BenchmarkSampleStatus::Success)
        .count();
    let failed_count = samples.len().saturating_sub(success_count);
    let summary = Some(format!(
        "{}: {success_count} successful attempt(s), {failed_count} failed/skipped/cancelled attempt(s)",
        summary.unwrap_or_else(|| "completed".to_owned())
    ));
    database
        .finish_benchmark_run(run_id, status, unix_timestamp(), summary)
        .context("could not finalize benchmark run")?;
    database
        .prune_benchmark_history(BENCHMARK_HISTORY_LIMIT)
        .context("could not enforce benchmark history retention")?;

    execution?;
    if cancelled {
        println!("Benchmark run #{run_id} cancelled; completed samples were retained.");
    } else {
        println!("Benchmark run #{run_id} completed.");
    }
    Ok(run_id)
}

fn record_cancelled_remainder(
    database_path: &Path,
    run_id: u64,
    nodes: &[NodeRecord],
    cores: &[CoreId],
    core_versions: &BTreeMap<String, String>,
    selection: BenchmarkMetricSelection,
) -> anyhow::Result<()> {
    let existing = NodeDatabase::open(database_path)?.list_benchmark_samples(run_id)?;
    let record_next_cancelled = |context: &SampleContext, metric: BenchmarkMetric| {
        let attempts = existing
            .iter()
            .filter(|sample| {
                sample.node_id == context.node_id
                    && sample.core == context.target
                    && sample.metric == metric
                    && sample.sample_index > 0
            })
            .collect::<Vec<_>>();
        if attempts.iter().any(|sample| {
            matches!(
                sample.status,
                BenchmarkSampleStatus::Success | BenchmarkSampleStatus::Cancelled
            )
        }) {
            return Ok(());
        }
        if existing.iter().any(|sample| {
            sample.node_id == context.node_id
                && sample.core == context.target
                && sample.metric == metric
                && sample.sample_index == 0
        }) {
            return Ok(());
        }
        let next_attempt = attempts
            .iter()
            .map(|sample| sample.sample_index)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        if next_attempt <= SAMPLES_PER_METRIC {
            persist_sample(
                database_path,
                failed_sample(
                    context,
                    metric,
                    next_attempt,
                    BenchmarkSampleStatus::Cancelled,
                    "cancelled",
                    "next attempt was not run because the benchmark was cancelled",
                ),
            )?;
        }
        Ok::<(), anyhow::Error>(())
    };

    for node in nodes {
        if selection.includes_direct_tcp() {
            let context = SampleContext {
                run_id,
                node_id: node.id,
                target: DIRECT_TARGET.to_owned(),
                version: None,
            };
            record_next_cancelled(&context, BenchmarkMetric::TcpPing)?;
        }
        for core in cores {
            let context = SampleContext {
                run_id,
                node_id: node.id,
                target: core.as_str().to_owned(),
                version: core_versions.get(core.as_str()).cloned(),
            };
            for &metric in selection.metrics() {
                record_next_cancelled(&context, metric)?;
            }
        }
    }
    Ok(())
}

fn load_scope(
    database_path: &Path,
    options: &BenchmarkOptions,
) -> anyhow::Result<(Vec<NodeRecord>, Vec<CoreId>)> {
    let database = NodeDatabase::open(database_path)?;
    let nodes = if !options.node_ids.is_empty() {
        options
            .node_ids
            .iter()
            .map(|node_id| {
                database
                    .get_node(*node_id)?
                    .with_context(|| format!("node #{node_id} was not found"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?
    } else if let Some(node_id) = options.node_id {
        vec![
            database
                .get_node(node_id)?
                .with_context(|| format!("node #{node_id} was not found"))?,
        ]
    } else {
        database.list_nodes(false)?
    };
    ensure!(!nodes.is_empty(), "there are no active nodes to benchmark");
    ensure!(
        nodes.iter().all(|record| !record.is_deleted()),
        "one or more selected nodes are deleted; restore them before benchmarking"
    );
    let cores = if options.all_cores {
        CoreId::ALL
            .into_iter()
            .filter(|core| core_binary_path(*core).is_ok_and(|path| path.is_file()))
            .collect::<Vec<_>>()
    } else {
        vec![options.core.expect("validated core selector")]
    };
    ensure!(
        !cores.is_empty(),
        "no Proxyctl-managed core is installed; run proxyctl setup first"
    );
    Ok((nodes, cores))
}

fn installed_core_versions(cores: &[CoreId]) -> BTreeMap<String, String> {
    cores
        .iter()
        .filter_map(|core| {
            let path = core_binary_path(*core).ok()?;
            if !path.is_file() {
                return None;
            }
            current_version(*core, &path)
                .ok()
                .map(|version| (core.as_str().to_owned(), version))
        })
        .collect()
}

fn execute_run(
    database_path: &Path,
    run_id: u64,
    nodes: &[NodeRecord],
    cores: &[CoreId],
    core_versions: &BTreeMap<String, String>,
    settings: &BenchmarkSettings,
    metric_selection: BenchmarkMetricSelection,
) -> anyhow::Result<()> {
    let latency_concurrency = usize::from(settings.probe_concurrency);
    let active_nodes = NodeDatabase::open(database_path)?.list_nodes(false)?;
    let display_numbers = nodes
        .iter()
        .map(|record| {
            let number = active_nodes
                .iter()
                .position(|active| active.id == record.id)
                .map(|index| index + 1)
                .unwrap_or(record.id as usize);
            (record.id, number)
        })
        .collect::<BTreeMap<_, _>>();

    // Direct TCP is independent of a core and uses the same bounded worker limit.
    if metric_selection.includes_direct_tcp() {
        execute_tcp_ping_batch(
            database_path,
            run_id,
            nodes,
            &display_numbers,
            latency_concurrency,
        )?;
    }

    // Core-first scheduling means one managed process per selected core, never multiple cores
    // at once. Unsupported/invalid nodes are persisted and excluded before batch generation.
    for core in cores {
        if CANCELLED.load(Ordering::Relaxed) {
            return Ok(());
        }
        let executable = core_binary_path(*core)?;
        let mut eligible = Vec::new();
        for record in nodes {
            let display_number = display_numbers[&record.id];
            let context = SampleContext {
                run_id,
                node_id: record.id,
                target: core.as_str().to_owned(),
                version: core_versions.get(core.as_str()).cloned(),
            };
            if !executable.is_file() {
                record_preflight(
                    database_path,
                    &context,
                    metric_selection.metrics(),
                    BenchmarkSampleStatus::Unavailable,
                    "core_missing",
                    "the selected managed core is not installed",
                )?;
                continue;
            }
            let compatibility = adapters::adapter(*core).compatibility(&record.node);
            if !compatibility.is_supported() {
                let (status, category, reason) = match compatibility.status {
                    crate::cores::adapters::CompatibilityStatus::Unsupported => (
                        BenchmarkSampleStatus::Unsupported,
                        "unsupported",
                        "the node options are not supported by this core",
                    ),
                    crate::cores::adapters::CompatibilityStatus::Invalid => (
                        BenchmarkSampleStatus::Invalid,
                        "invalid",
                        "the node configuration is invalid for this core",
                    ),
                    crate::cores::adapters::CompatibilityStatus::Supported => unreachable!(),
                };
                record_preflight(
                    database_path,
                    &context,
                    metric_selection.metrics(),
                    status,
                    category,
                    reason,
                )?;
                println!("run #{run_id} node #{display_number} {core}: {category}");
                continue;
            }
            if let Err(error) =
                ManagedCoreProcess::validate_node_config(*core, &record.node, &executable)
            {
                let (status, category, reason) = classify_core_start_failure(&error);
                record_preflight(
                    database_path,
                    &context,
                    metric_selection.metrics(),
                    status,
                    category,
                    reason,
                )?;
                println!("run #{run_id} node #{display_number} {core}: {reason}");
                continue;
            }
            eligible.push((record, display_number, context));
        }
        if eligible.is_empty() {
            continue;
        }

        let batch_count = eligible.len().div_ceil(MAX_CORE_BATCH_NODES);
        for (batch_index, batch) in eligible.chunks(MAX_CORE_BATCH_NODES).enumerate() {
            if CANCELLED.load(Ordering::Relaxed) {
                break;
            }
            println!(
                "run #{run_id}: preparing {core} batch {}/{} with {} compatible node(s)...",
                batch_index + 1,
                batch_count,
                batch.len()
            );
            let mut targets = Vec::with_capacity(batch.len());
            let mut ports = Vec::with_capacity(batch.len());
            for (record, _, _) in batch {
                let port = crate::benchmark::process::reserve_loopback_port()?;
                ports.push(port);
                targets.push(adapters::BenchmarkTarget {
                    node_id: record.id,
                    node: &record.node,
                    listen_port: port,
                    proxy_type: settings.proxy_type,
                });
            }

            let process = match ManagedCoreProcess::start_batch(
                *core,
                &targets,
                &executable,
                Duration::from_millis(settings.startup_timeout_ms),
            ) {
                Ok(process) => process,
                Err(error) => {
                    let (status, category, reason) = classify_core_start_failure(&error);
                    for (_, display_number, context) in batch {
                        record_preflight(
                            database_path,
                            context,
                            metric_selection.metrics(),
                            status,
                            category,
                            reason,
                        )?;
                        println!("run #{run_id} node #{display_number} {core}: {reason}");
                    }
                    continue;
                }
            };

            let entries = batch
                .iter()
                .zip(ports)
                .map(|((_, display_number, context), port)| LatencyBatchEntry {
                    display_number: *display_number,
                    context: (*context).clone(),
                    port,
                })
                .collect::<Vec<_>>();
            let mut process = Some(process);
            let mut completed_samples = Vec::new();
            let latency_succeeded = if metric_selection
                .metrics()
                .contains(&BenchmarkMetric::Latency)
            {
                execute_latency_batch(
                    *core,
                    run_id,
                    &entries,
                    settings,
                    latency_concurrency,
                    &mut process,
                    &mut completed_samples,
                )?
            } else {
                vec![false; entries.len()]
            };

            // Throughput transfers stay sequential. A full run's per-node gate is based on any
            // successful real-latency sample; metric-only modes intentionally bypass that gate.
            for (index, entry) in entries.iter().enumerate() {
                if CANCELLED.load(Ordering::Relaxed) {
                    break;
                }
                let client = match BenchmarkHttpClient::new(entry.port, settings) {
                    Ok(client) => client,
                    Err(_) => {
                        for &metric in metric_selection.metrics() {
                            if matches!(metric, BenchmarkMetric::Download | BenchmarkMetric::Upload)
                            {
                                completed_samples.push(failed_sample(
                                    &entry.context,
                                    metric,
                                    0,
                                    BenchmarkSampleStatus::Invalid,
                                    "measurement_settings",
                                    "the configured measurement endpoint settings are invalid",
                                ));
                            }
                        }
                        continue;
                    }
                };
                let throughput_samples = throughput_samples_per_metric(settings.profile);
                for &metric in [BenchmarkMetric::Download, BenchmarkMetric::Upload].iter() {
                    if !metric_selection.metrics().contains(&metric) {
                        continue;
                    }
                    if !throughput_allowed(metric, metric_selection, latency_succeeded[index]) {
                        let reason =
                            "throughput test skipped because all real-latency samples failed";
                        println!(
                            "run #{run_id} node #{} {core} {}: skipped — {reason}",
                            entry.display_number,
                            metric.label()
                        );
                        completed_samples.push(failed_sample(
                            &entry.context,
                            metric,
                            0,
                            BenchmarkSampleStatus::Skipped,
                            "latency_gate",
                            reason,
                        ));
                        continue;
                    }
                    for attempt in 1..=throughput_samples {
                        let label = format!(
                            "run #{run_id} node #{} {core} {} attempt {attempt}/{throughput_samples}",
                            entry.display_number,
                            metric.label()
                        );
                        println!("{label}: starting...");
                        let measurement_started = std::time::Instant::now();
                        let outcome =
                            measure_interruptibly(&client, metric, settings, &mut process, &label);
                        let failed_duration_ms =
                            u64::try_from(measurement_started.elapsed().as_millis())
                                .unwrap_or(u64::MAX);
                        let outcome = match outcome {
                            Ok(measurement)
                                if metric == BenchmarkMetric::Download
                                    && settings.profile
                                        == crate::domain::BenchmarkProfile::Accurate
                                    && measurement.partial =>
                            {
                                Err(MeasurementFailure::IncompleteTransfer {
                                    transferred_bytes: measurement
                                        .transferred_bytes
                                        .unwrap_or_default(),
                                    duration_ms: u64::try_from(measurement.duration.as_millis())
                                        .unwrap_or(u64::MAX),
                                })
                            }
                            other => other,
                        };
                        let sample = match outcome {
                            Ok(measurement) if !CANCELLED.load(Ordering::Relaxed) => {
                                println!(
                                    "{label}: {:.2} {} ({:.2}s){}",
                                    measurement.value,
                                    metric.unit(),
                                    measurement.duration.as_secs_f64(),
                                    if measurement.partial {
                                        " (partial)"
                                    } else {
                                        ""
                                    }
                                );
                                successful_sample(&entry.context, metric, attempt, measurement)
                            }
                            Ok(_) | Err(MeasurementFailure::Cancelled) => {
                                println!("{label}: cancelled");
                                failed_sample(
                                    &entry.context,
                                    metric,
                                    attempt,
                                    BenchmarkSampleStatus::Cancelled,
                                    "cancelled",
                                    "measurement cancelled by user",
                                )
                            }
                            Err(error) => {
                                let reason = error.reason();
                                println!("{label}: {reason}");
                                let mut sample = if matches!(
                                    error,
                                    MeasurementFailure::IncompleteTransfer { .. }
                                ) {
                                    failed_transfer_sample(&entry.context, metric, attempt, error)
                                } else {
                                    failed_sample(
                                        &entry.context,
                                        metric,
                                        attempt,
                                        status_for_failure(error),
                                        error.category(),
                                        &reason,
                                    )
                                };
                                if metric == BenchmarkMetric::Upload {
                                    sample.duration_ms = Some(failed_duration_ms);
                                }
                                sample
                            }
                        };
                        completed_samples.push(sample);
                        if CANCELLED.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                }
            }

            if let Some(process) = process.as_ref()
                && let Some(diagnostic) = process.runtime_diagnostic()
            {
                println!("run #{run_id} {core}: runtime diagnostic: {diagnostic}");
            }
            let stop_result = if let Some(process) = process {
                process.stop()
            } else {
                Ok(())
            };
            // redb remains closed for the entire core process and all its network work.
            for sample in completed_samples {
                persist_sample(database_path, sample)?;
            }
            stop_result?;
        }
    }
    Ok(())
}

fn throughput_allowed(
    metric: BenchmarkMetric,
    selection: BenchmarkMetricSelection,
    latency_succeeded: bool,
) -> bool {
    selection != BenchmarkMetricSelection::All
        || !matches!(metric, BenchmarkMetric::Download | BenchmarkMetric::Upload)
        || latency_succeeded
}

fn measure_interruptibly(
    client: &BenchmarkHttpClient,
    metric: BenchmarkMetric,
    settings: &BenchmarkSettings,
    process: &mut Option<ManagedCoreProcess>,
    label: &str,
) -> Result<Measurement, MeasurementFailure> {
    if CANCELLED.load(Ordering::Relaxed) {
        if let Some(process) = process.take() {
            let _ = process.stop();
        }
        return Err(MeasurementFailure::Cancelled);
    }
    let (sender, receiver) = mpsc::channel();
    let label = label.to_owned();

    thread::scope(|scope| {
        scope.spawn(move || {
            let result = match metric {
                BenchmarkMetric::TcpPing => Err(MeasurementFailure::InvalidResponse),
                BenchmarkMetric::Latency => client.latency(),
                BenchmarkMetric::Download => client.download_profile(
                    settings.download_bytes,
                    Duration::from_millis(settings.download_duration_ms),
                    usize::from(settings.download_streams),
                    settings.warmup_bytes,
                    {
                        let mut last_progress = Instant::now();
                        move |progress| {
                            if last_progress.elapsed() >= Duration::from_secs(1)
                                || progress.transferred_bytes >= progress.target_bytes
                            {
                                let rate =
                                    progress.bits_per_second.unwrap_or_default() / 1_000_000.0;
                                println!(
                                    "{label}: {}/{} bytes ({rate:.2} Mbps)",
                                    progress.transferred_bytes, progress.target_bytes
                                );
                                last_progress = Instant::now();
                            }
                        }
                    },
                ),
                BenchmarkMetric::Upload => client.upload(settings.upload_bytes),
            };
            let _ = sender.send(result);
        });

        loop {
            if CANCELLED.load(Ordering::Relaxed) {
                if let Some(process) = process.take() {
                    let _ = process.stop();
                }
                let _ = receiver.recv();
                return Err(MeasurementFailure::Cancelled);
            }

            match receiver.recv_timeout(Duration::from_millis(50)) {
                Ok(result) => return result,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(MeasurementFailure::Unavailable);
                }
            }
        }
    })
}

/// Map process preparation failures to stable, credential-free benchmark outcomes.
fn classify_core_start_failure(
    error: &anyhow::Error,
) -> (BenchmarkSampleStatus, &'static str, &'static str) {
    let chain = error
        .chain()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    if chain.contains("unrecognized configuration field") {
        (
            BenchmarkSampleStatus::Invalid,
            "core_config_field_invalid",
            "the selected core rejected a configuration field it does not recognize",
        )
    } else if chain.contains("loopback http inbound") {
        (
            BenchmarkSampleStatus::Invalid,
            "core_config_inbound_invalid",
            "the selected core rejected the generated loopback HTTP inbound",
        )
    } else if chain.contains("proxy outbound settings") {
        (
            BenchmarkSampleStatus::Invalid,
            "core_config_outbound_invalid",
            "the selected core rejected the generated proxy outbound settings",
        )
    } else if chain.contains("tls or certificate") {
        (
            BenchmarkSampleStatus::Invalid,
            "core_config_tls_invalid",
            "the selected core rejected the generated TLS or certificate settings",
        )
    } else if chain.contains("reality settings") {
        (
            BenchmarkSampleStatus::Invalid,
            "core_config_reality_invalid",
            "the selected core rejected the generated REALITY settings",
        )
    } else if chain.contains("rejected the benchmark configuration")
        || chain.contains("could not generate benchmark config")
    {
        (
            BenchmarkSampleStatus::Invalid,
            "core_config_invalid",
            "the adapter-generated configuration was rejected by the selected core",
        )
    } else if chain.contains("did not become ready")
        || chain.contains("local http listener readiness timed out")
    {
        (
            BenchmarkSampleStatus::Timeout,
            "core_readiness_timeout",
            "the core did not open its loopback HTTP listener before the startup deadline",
        )
    } else if chain.contains("could not run")
        || chain.contains("could not start managed")
        || chain.contains("could not create private")
        || chain.contains("could not write benchmark configuration")
    {
        (
            BenchmarkSampleStatus::Unavailable,
            "core_execution_unavailable",
            "the selected core could not be executed or its configuration could not be validated",
        )
    } else {
        (
            BenchmarkSampleStatus::Unavailable,
            "core_startup_failed",
            "the selected core could not be prepared or started",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{database::NodeDatabase, parser::parse_proxy_url};
    use tempfile::tempdir;

    #[test]
    fn selected_node_ids_resolve_to_one_multi_node_scope() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("proxyctl.redb");
        let database = NodeDatabase::open(&path).unwrap();
        let first = parse_proxy_url("vless://first@example-one.com:443?security=tls").unwrap();
        let second = parse_proxy_url("vless://second@example-two.com:443?security=tls").unwrap();
        database.add_node(&first).unwrap();
        database.add_node(&second).unwrap();
        drop(database);

        let options = BenchmarkOptions {
            all_cores: false,
            node_id: None,
            node_ids: vec![1, 2],
            core: Some(CoreId::Xray),
            settings: default_settings(),
            metric_selection: BenchmarkMetricSelection::All,
        };
        let (nodes, cores) = load_scope(&path, &options).unwrap();
        assert_eq!(
            nodes.iter().map(|node| node.id).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(cores, vec![CoreId::Xray]);
    }

    #[test]
    fn cancelled_remainder_preserves_existing_and_latency_gate_samples() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("proxyctl.redb");
        let database = NodeDatabase::open(&path).unwrap();
        let node = parse_proxy_url("vless://first@example.com:443?security=tls").unwrap();
        database.add_node(&node).unwrap();
        let run_id = database
            .start_benchmark_run(BenchmarkRun {
                id: 0,
                status: BenchmarkRunStatus::Running,
                started_at: 1,
                completed_at: None,
                node_ids: vec![1],
                cores: vec![DIRECT_TARGET.into(), CoreId::SingBox.as_str().into()],
                settings: default_settings(),
                core_versions: BTreeMap::new(),
                summary: None,
            })
            .unwrap();
        drop(database);
        let direct_context = SampleContext {
            run_id,
            node_id: 1,
            target: DIRECT_TARGET.into(),
            version: None,
        };
        {
            let index = 1;
            persist_sample(
                &path,
                failed_sample(
                    &direct_context,
                    BenchmarkMetric::TcpPing,
                    index,
                    BenchmarkSampleStatus::Timeout,
                    "timeout",
                    "test timeout",
                ),
            )
            .unwrap();
        }
        let context = SampleContext {
            run_id,
            node_id: 1,
            target: CoreId::SingBox.as_str().into(),
            version: None,
        };
        {
            let index = 1;
            persist_sample(
                &path,
                failed_sample(
                    &context,
                    BenchmarkMetric::Latency,
                    index,
                    BenchmarkSampleStatus::Timeout,
                    "timeout",
                    "test timeout",
                ),
            )
            .unwrap();
        }
        for metric in [BenchmarkMetric::Download, BenchmarkMetric::Upload] {
            persist_sample(
                &path,
                failed_sample(
                    &context,
                    metric,
                    0,
                    BenchmarkSampleStatus::Skipped,
                    "latency_gate",
                    "throughput skipped",
                ),
            )
            .unwrap();
        }

        record_cancelled_remainder(
            &path,
            run_id,
            &[NodeRecord {
                id: 1,
                node,
                created_at: 1,
                active_order: 1,
                deleted_at: None,
            }],
            &[CoreId::SingBox],
            &BTreeMap::new(),
            BenchmarkMetricSelection::All,
        )
        .unwrap();

        let samples = NodeDatabase::open(&path)
            .unwrap()
            .list_benchmark_samples(run_id)
            .unwrap();
        assert_eq!(samples.len(), 6);
        assert_eq!(
            samples
                .iter()
                .filter(|sample| sample.status == BenchmarkSampleStatus::Cancelled)
                .count(),
            2
        );
        assert_eq!(
            samples
                .iter()
                .filter(|sample| sample.failure_category.as_deref() == Some("latency_gate"))
                .count(),
            2
        );
    }

    #[test]
    fn probe_workers_are_hard_bounded_to_three() {
        let values = [0_u8; 8];
        let sizes = probe_chunks(&values, usize::MAX)
            .map(|chunk| chunk.len())
            .collect::<Vec<_>>();
        assert_eq!(sizes, vec![3, 3, 2]);
    }

    #[test]
    fn metric_selection_runs_only_the_requested_metric() {
        assert_eq!(
            BenchmarkMetricSelection::All.metrics(),
            &[
                BenchmarkMetric::Latency,
                BenchmarkMetric::Download,
                BenchmarkMetric::Upload
            ]
        );
        assert_eq!(
            BenchmarkMetricSelection::Latency.metrics(),
            &[BenchmarkMetric::Latency]
        );
        assert_eq!(
            BenchmarkMetricSelection::Download.metrics(),
            &[BenchmarkMetric::Download]
        );
        assert_eq!(
            BenchmarkMetricSelection::Upload.metrics(),
            &[BenchmarkMetric::Upload]
        );
        assert!(BenchmarkMetricSelection::All.includes_direct_tcp());
        assert!(!BenchmarkMetricSelection::Latency.includes_direct_tcp());
        assert!(!BenchmarkMetricSelection::Download.includes_direct_tcp());
        assert!(!BenchmarkMetricSelection::Upload.includes_direct_tcp());
    }

    #[test]
    fn full_benchmark_skips_throughput_until_latency_has_succeeded() {
        assert!(throughput_allowed(
            BenchmarkMetric::Latency,
            BenchmarkMetricSelection::All,
            false
        ));
        assert!(!throughput_allowed(
            BenchmarkMetric::Download,
            BenchmarkMetricSelection::All,
            false
        ));
        assert!(!throughput_allowed(
            BenchmarkMetric::Upload,
            BenchmarkMetricSelection::All,
            false
        ));
        assert!(throughput_allowed(
            BenchmarkMetric::Download,
            BenchmarkMetricSelection::All,
            true
        ));
        assert!(throughput_allowed(
            BenchmarkMetric::Upload,
            BenchmarkMetricSelection::All,
            true
        ));
        assert!(throughput_allowed(
            BenchmarkMetric::Download,
            BenchmarkMetricSelection::Download,
            false
        ));
        assert!(throughput_allowed(
            BenchmarkMetric::Upload,
            BenchmarkMetricSelection::Upload,
            false
        ));
    }

    #[test]
    fn core_start_failures_distinguish_invalid_config_from_runtime_startup() {
        let invalid = anyhow::anyhow!("native validator exit status 23")
            .context("mihomo rejected the benchmark configuration");
        assert_eq!(
            classify_core_start_failure(&invalid),
            (
                BenchmarkSampleStatus::Invalid,
                "core_config_invalid",
                "the adapter-generated configuration was rejected by the selected core",
            )
        );

        let startup = anyhow::anyhow!("the core did not open its local HTTP listener")
            .context("mihomo did not become ready after 3 attempts");
        assert_eq!(
            classify_core_start_failure(&startup),
            (
                BenchmarkSampleStatus::Timeout,
                "core_readiness_timeout",
                "the core did not open its loopback HTTP listener before the startup deadline",
            )
        );
    }

    #[test]
    fn incomplete_transfer_failure_persists_measured_bytes_and_duration() {
        let context = SampleContext {
            run_id: 7,
            node_id: 3,
            target: CoreId::Xray.as_str().into(),
            version: Some("test-version".into()),
        };
        let sample = failed_transfer_sample(
            &context,
            BenchmarkMetric::Download,
            2,
            MeasurementFailure::IncompleteTransfer {
                transferred_bytes: 5 * 1024 * 1024,
                duration_ms: 20_000,
            },
        );
        assert_eq!(sample.status, BenchmarkSampleStatus::Incomplete);
        assert_eq!(sample.transferred_bytes, Some(5 * 1024 * 1024));
        assert_eq!(sample.duration_ms, Some(20_000));
        assert_eq!(sample.value, None);
        assert!(!sample.partial);
        assert_eq!(sample.validate(), Ok(()));
    }

    #[test]
    fn measurement_failures_map_to_stable_sample_statuses() {
        let cases = [
            (MeasurementFailure::Timeout, BenchmarkSampleStatus::Timeout),
            (
                MeasurementFailure::Unreachable,
                BenchmarkSampleStatus::Unreachable,
            ),
            (
                MeasurementFailure::InvalidResponse,
                BenchmarkSampleStatus::Invalid,
            ),
            (
                MeasurementFailure::Unavailable,
                BenchmarkSampleStatus::Unavailable,
            ),
            (
                MeasurementFailure::ProxyTunnelFailed,
                BenchmarkSampleStatus::Unavailable,
            ),
            (
                MeasurementFailure::TlsFailed,
                BenchmarkSampleStatus::Unavailable,
            ),
            (
                MeasurementFailure::HttpStatus(502),
                BenchmarkSampleStatus::Unavailable,
            ),
            (
                MeasurementFailure::ProtocolFailed,
                BenchmarkSampleStatus::Unavailable,
            ),
            (
                MeasurementFailure::IncompleteResponse,
                BenchmarkSampleStatus::Incomplete,
            ),
            (
                MeasurementFailure::IncompleteTransfer {
                    transferred_bytes: 1024,
                    duration_ms: 50,
                },
                BenchmarkSampleStatus::Incomplete,
            ),
            (
                MeasurementFailure::ReadFailed,
                BenchmarkSampleStatus::Unavailable,
            ),
            (
                MeasurementFailure::Cancelled,
                BenchmarkSampleStatus::Cancelled,
            ),
        ];

        for (failure, expected) in cases {
            assert_eq!(status_for_failure(failure), expected, "{failure:?}");
        }
    }

    #[test]
    fn default_settings_match_v2rayn_style_targets_and_are_bounded() {
        let settings = default_settings();
        assert_eq!(settings.latency_url, "https://www.google.com/generate_204");
        assert_eq!(
            settings.download_url,
            "https://cachefly.cachefly.net/10mb.test"
        );
        assert_eq!(settings.upload_url, "https://speed.cloudflare.com/__up");
        assert_eq!(settings.download_bytes, 1_048_576);
        assert_eq!(settings.upload_bytes, 1_048_576);
        assert_eq!(settings.request_timeout_ms, 60_000);
        assert_eq!(settings.latency_timeout_ms, 5_000);
        assert_eq!(settings.probe_concurrency, 3);
    }
}
