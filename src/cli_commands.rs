//! Clap command and argument definitions, independent of dispatch and presentation.
use std::path::PathBuf;

use clap::{ArgGroup, Parser, Subcommand};
use clap_complete::Shell;

#[derive(Debug, Parser)]
#[command(
    name = "proxyctl",
    version,
    about = "A lightweight CLI for managing and benchmarking proxy nodes"
)]
pub struct Cli {
    #[command(subcommand)]
    pub(super) command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub(super) enum CompletionAction {
    /// Install completion for the detected shell, or explicitly select a supported shell.
    Install {
        /// Shell to install completion for: fish, bash, or zsh.
        #[arg(long, value_parser = ["fish", "bash", "zsh"])]
        shell: Option<String>,
    },
    /// Print a completion script to standard output.
    Generate {
        /// Target shell for the generated completion script.
        shell: Shell,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum TunCommand {
    /// Transition the currently active loopback session to native TUN mode.
    Start {
        /// Keep the TUN supervisor attached to this terminal.
        #[arg(long)]
        foreground: bool,
        /// Override the saved TUN address-family preference for this transition only.
        #[arg(long, value_name = "FAMILY", value_parser = ["auto", "ipv4", "ipv6", "dual-stack"])]
        family: Option<String>,
    },
    /// Stop the privileged core, recover its journaled resources, and restore prior loopback mode when saved.
    Stop,
    /// Show interfaces, default routes, DNS, and firewall state (read-only).
    Status,
    /// Inspect a candidate external VPN process for a future scoped coexistence bypass.
    Bypass {
        #[command(subcommand)]
        command: TunBypassCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum TunBypassCommand {
    /// Inspect process identity and its exact cgroup v2 scope without changing the host.
    Inspect {
        /// PID of the external VPN application's long-lived core process.
        #[arg(long)]
        pid: u32,
    },
    /// Verify cgroup v2 socket matching with nftables check mode in an isolated network namespace.
    Probe {
        /// PID of the external VPN application's long-lived core process.
        #[arg(long)]
        pid: u32,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum NodesCommand {
    /// Permanently purge soft-deleted nodes and their node-specific benchmark data.
    /// Soft-delete persistent node IDs (used by safe external lifecycle managers).
    Retire {
        /// Persistent database IDs to retire; the active node is always protected.
        #[arg(long, required = true, num_args = 1..)]
        id: Vec<u64>,
    },
    Purge {
        /// Select soft-deleted nodes only; active nodes are never eligible.
        #[arg(long, conflicts_with = "id")]
        deleted: bool,
        /// Restrict permanent deletion to these soft-deleted persistent IDs.
        #[arg(long, num_args = 1.., conflicts_with = "deleted")]
        id: Vec<u64>,
        /// Minimum time since deletion (for example 30d, 12h, or 45m).
        #[arg(long, default_value = "0s")]
        older_than: String,
        /// Apply the purge. Without this flag the command is a dry run.
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
        /// Explicitly request a preview without changing the database.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum ConfigAction {
    /// Show or set the preferred managed runtime core.
    Core {
        #[arg(value_parser = crate::cores::CoreId::cli_value_parser())]
        core: Option<String>,
    },
    /// Show or set the persistent TUN address-family preference.
    TunFamily {
        #[arg(value_parser = ["auto", "ipv4", "ipv6", "dual-stack"])]
        family: Option<String>,
    },
    /// Set the persistent shared HTTP/SOCKS5 listener port.
    Set {
        #[arg(value_parser = ["listen-port"])]
        key: String,
        value: u16,
    },
    /// Restore a setting to its built-in default.
    Reset {
        #[arg(value_parser = ["listen-port", "tun-family", "core"])]
        key: String,
    },
    /// Configure table profiles used by show and report.
    Display {
        #[command(subcommand)]
        action: Option<DisplayAction>,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum DisplayAction {
    /// Select the active table profile: compact, normal, or full.
    Profile {
        #[arg(value_parser = ["compact", "normal", "full"])]
        name: String,
    },
    /// Add a supported column to a profile.
    AddField {
        #[arg(value_parser = ["compact", "normal", "full"])]
        profile: String,
        #[arg(value_parser = ["node", "name", "server", "port", "protocol", "core", "version", "latency", "tcp-ping", "download", "upload", "status", "samples", "failures", "run", "tested"])]
        field: String,
    },
    /// Remove a column from a profile (at least one must remain).
    RemoveField {
        #[arg(value_parser = ["compact", "normal", "full"])]
        profile: String,
        #[arg(value_parser = ["node", "name", "server", "port", "protocol", "core", "version", "latency", "tcp-ping", "download", "upload", "status", "samples", "failures", "run", "tested"])]
        field: String,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum Command {
    /// Install shell completion or generate a script manually.
    Completions {
        #[command(subcommand)]
        action: CompletionAction,
    },
    /// Permanently manage stored node records.
    Nodes {
        #[command(subcommand)]
        command: NodesCommand,
    },
    /// Add one proxy URL to the local database.
    Add {
        /// Proxy URL to parse and store (credentials are masked in normal output).
        url: String,
        /// Include developer-oriented compatibility details in import warnings.
        #[arg(long)]
        developer_details: bool,
    },
    /// Import proxy links or supported structured profile files.
    Import {
        /// Text file containing one proxy URL per line.
        file: PathBuf,
        /// Include developer-oriented compatibility details in import warnings.
        #[arg(long)]
        developer_details: bool,
    },
    /// List archived source profiles, or display one archived profile by ID.
    Profiles {
        /// Archived profile ID to display in full.
        id: Option<u64>,
        /// Permanently delete the archived profile (does not remove imported nodes).
        #[arg(long, conflicts_with = "id", value_name = "ID")]
        delete: Option<u64>,
    },
    /// List stored nodes, with optional filters and benchmark sorting.
    List {
        /// Include soft-deleted nodes in the listing.
        #[arg(long)]
        include_deleted: bool,
        /// Filter by protocol: vless, vmess, trojan, shadowsocks, or hysteria2.
        #[arg(
            long,
            value_name = "PROTOCOL",
            value_parser = ["vless", "vmess", "trojan", "shadowsocks", "ss", "hysteria2", "hy2"]
        )]
        protocol: Option<String>,
        /// Case-insensitive substring filter over server address and display name.
        #[arg(long, value_name = "TEXT")]
        search: Option<String>,
        /// Sort by real ping, direct TCP ping, download, or upload.
        #[arg(long, value_name = "METRIC", value_parser = ["ping", "tcp-ping", "download", "upload"])]
        sort: Option<String>,
        /// Restrict benchmark sorting to one managed core; requires --sort.
        #[arg(long, value_name = "CORE", value_parser = crate::cores::CoreId::cli_value_parser(), requires = "sort")]
        core: Option<String>,
        /// Emit machine-readable JSON including persistent node IDs and benchmark values.
        #[arg(long)]
        json: bool,
    },
    /// Show benchmark results or connection details for selected nodes.
    Show {
        #[arg(required = true, num_args = 1.., value_name = "NUMBER|RANGE|all")]
        nodes: Vec<String>,
        /// Show connection/configuration details instead of benchmark results.
        #[arg(long)]
        details: bool,
    },
    /// Soft-delete selected nodes without removing their benchmark history.
    Remove {
        /// Node numbers, ranges (for example 2..5), or all.
        #[arg(required = true, num_args = 1.., value_name = "NUMBER|RANGE|all")]
        nodes: Vec<String>,
        /// Skip the confirmation prompt when removing all nodes.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Restore previously soft-deleted nodes.
    Restore {
        /// Deleted node numbers, ranges, or all.
        #[arg(required = true, num_args = 1.., value_name = "NUMBER|RANGE|all")]
        nodes: Vec<String>,
    },
    /// Validate one or more stored nodes' generated configs without starting a proxy core.
    Check {
        /// Node numbers, ranges, or all.
        #[arg(required = true, num_args = 1.., value_name = "NUMBER|RANGE|all")]
        nodes: Vec<String>,
        /// Validate only with this managed core; otherwise check all supported cores.
        #[arg(long, value_name = "CORE", value_parser = crate::cores::CoreId::cli_value_parser())]
        core: Option<String>,
    },
    /// Show managed core status and versions.
    Cores,
    /// Activate one node using one Proxyctl-managed core (loopback only by default).
    Use {
        #[arg(value_name = "NUMBER")]
        id: u64,
        #[arg(long, value_name = "CORE", value_parser = crate::cores::CoreId::cli_value_parser())]
        core: Option<String>,
        /// Override the persistent shared HTTP/SOCKS5 listener port for this activation only.
        #[arg(long, value_name = "PORT")]
        port: Option<u16>,
        /// Request TUN mode using the single-executable privileged supervisor.
        #[arg(long)]
        tun: bool,
        /// Override the saved TUN address-family preference for this activation only.
        #[arg(long, value_name = "FAMILY", value_parser = ["auto", "ipv4", "ipv6", "dual-stack"], requires = "tun")]
        tun_family: Option<String>,
        /// Keep the selected core attached to this terminal instead of backgrounding it.
        #[arg(long)]
        foreground: bool,
        /// Plain HTTP endpoint used for a bounded direct TUN probe; it must return the expected 2xx status and keep the HTTP connection alive.
        #[arg(
            long,
            default_value = "http://connectivitycheck.gstatic.com/generate_204"
        )]
        tun_probe_url: String,
        /// Expected final HTTP status from the TUN readiness endpoint.
        #[arg(long, default_value_t = 204, value_parser = clap::value_parser!(u16).range(200..=299))]
        tun_probe_status: u16,
    },
    /// Show or change persistent listener settings.
    Config {
        #[command(subcommand)]
        action: Option<ConfigAction>,
    },
    /// Show the current Proxyctl-managed session and its mode.
    Status,
    /// Stop the active Proxyctl session; invoke privileged TUN recovery only when a TUN marker is present.
    Stop,
    /// Install all supported cores, or one selected core.
    Setup {
        #[arg(long, value_name = "CORE", value_parser = crate::cores::CoreId::cli_value_parser())]
        core: Option<String>,
    },
    /// Run direct TCP ping and real-ping/download/upload tests through managed proxy cores.
    #[command(group(ArgGroup::new("test_scope").args(["all_cores", "core"]).required(true).multiple(false)))]
    #[command(group(ArgGroup::new("metric_selection").args(["latency_only", "download_only", "upload_only"]).multiple(false)))]
    Test {
        /// Test all active nodes, or only --node, against all installed compatible managed cores.
        #[arg(long)]
        all_cores: bool,
        /// Restrict testing to selected stored nodes; omit to test all active nodes.
        #[arg(long, num_args = 1.., value_name = "NUMBER|RANGE|all")]
        node: Vec<String>,
        /// Test selected --node values with one managed core (mutually exclusive with --all-cores).
        #[arg(long, value_name = "CORE", value_parser = crate::cores::CoreId::cli_value_parser(), requires = "node")]
        core: Option<String>,
        /// Run only HTTP latency through the selected core.
        #[arg(long, group = "metric_selection")]
        latency_only: bool,
        /// Run only download throughput measurements.
        #[arg(long, group = "metric_selection")]
        download_only: bool,
        /// Run only upload throughput measurements.
        #[arg(long, group = "metric_selection")]
        upload_only: bool,
        /// Throughput profile: quick (default) or accurate.
        #[arg(long, value_parser = ["quick", "accurate"], default_value = "quick")]
        profile: String,
        /// Local benchmark inbound protocol (default SOCKS5; HTTP remains available).
        #[arg(long, value_parser = ["socks5", "http"], default_value = "socks5")]
        proxy_type: String,
        /// HTTPS URL used for real HTTP ping through the selected core.
        #[arg(long, default_value = "https://www.google.com/generate_204")]
        latency_url: String,
        /// HTTPS URL of a download test object (profile default: 1 MiB quick, 8 MiB accurate).
        #[arg(long, default_value = "https://cachefly.cachefly.net/10mb.test")]
        download_url: String,
        /// HTTPS endpoint accepting a POST body for uploads.
        #[arg(long, default_value = "https://speed.cloudflare.com/__up")]
        upload_url: String,
        /// Override the profile's download byte budget (maximum 32 MiB).
        #[arg(long = "download-max-bytes", alias = "download-bytes")]
        download_bytes: Option<u64>,
        /// Override the profile's upload payload size (maximum 1 MiB).
        #[arg(long)]
        upload_bytes: Option<u64>,
        /// Maximum duration of each download/upload HTTP request, in seconds (default 60).
        #[arg(long, alias = "throughput-timeout-secs", default_value_t = 60)]
        request_timeout_secs: u64,
        /// Maximum duration of each real-latency HTTP request, in seconds.
        #[arg(long, default_value_t = 5)]
        latency_timeout_secs: u64,
        /// Maximum concurrent latency/TCP probes (1–3).
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=3))]
        concurrency: u8,
        /// Maximum startup/readiness wait for a managed core, in seconds.
        #[arg(long, default_value_t = 10)]
        startup_timeout_secs: u64,
    },
    /// Show benchmark results, per-node history, or per-core comparisons.
    #[command(group(ArgGroup::new("report_view").args(["history", "compare"]).multiple(false)))]
    Report {
        /// Restrict the report to selected stored nodes.
        #[arg(long, num_args = 1.., value_name = "NUMBER|RANGE|all")]
        node: Vec<String>,
        /// Show every benchmark run, newest first.
        #[arg(long)]
        history: bool,
        /// Compare the latest completed result for each core independently.
        #[arg(long)]
        compare: bool,
        /// Restrict --compare to one managed core.
        #[arg(long, value_name = "CORE", value_parser = crate::cores::CoreId::cli_value_parser(), requires = "compare")]
        core: Option<String>,
        /// Show the full benchmark detail columns (full display profile).
        #[arg(long)]
        details: bool,
        /// Show full core build/version metadata instead of concise versions.
        #[arg(long)]
        verbose: bool,
    },
    /// Soft-delete nodes that have no successful real-ping path through any of the three cores.
    #[command(group(ArgGroup::new("prune_scope").args(["unavailable_all", "unavailable"]).required(true).multiple(false)))]
    Prune {
        /// Evaluate sing-box, Xray, and Mihomo; unsupported and invalid combinations count as unusable.
        #[arg(long)]
        unavailable_all: bool,
        /// Evaluate one selected core; requires --core.
        #[arg(long, requires = "core")]
        unavailable: bool,
        /// Managed core used with --unavailable.
        #[arg(long, value_name = "CORE", value_parser = crate::cores::CoreId::cli_value_parser(), requires = "unavailable")]
        core: Option<String>,
        /// Preview only (the default); never changes node state.
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        /// Apply eligible soft-deletions.
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
    },
    /// Internal privileged TUN supervisor entry point.
    #[command(name = "__tun-supervisor", hide = true)]
    __TunSupervisor,

    /// Internal privileged TUN recovery entry point.
    #[command(name = "__tun-recover", hide = true)]
    __TunRecover,

    /// Inspect Linux networking state without changing it.
    Tun {
        #[command(subcommand)]
        command: TunCommand,
    },
    /// Check for and install proxyctl and managed-core updates.
    #[command(group(ArgGroup::new("update_target").args(["app", "cores", "core"]).multiple(false)))]
    Update {
        /// Report available versions without downloading or installing files.
        #[arg(long)]
        check: bool,
        /// Update Proxyctl only.
        #[arg(long)]
        app: bool,
        /// Update all installed managed cores.
        #[arg(long)]
        cores: bool,
        /// Update one selected managed core.
        #[arg(long, value_name = "CORE", value_parser = crate::cores::CoreId::cli_value_parser())]
        core: Option<String>,
        /// Include prereleases instead of selecting stable releases only.
        #[arg(long)]
        prerelease: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use crate::cores::CoreId;
    use clap::Parser;

    #[test]
    fn config_core_commands_accept_show_set_and_reset() {
        assert!(Cli::try_parse_from(["proxyctl", "config", "core"]).is_ok());
        for core in CoreId::ALL {
            assert!(
                Cli::try_parse_from(["proxyctl", "config", "core", core.as_str()]).is_ok(),
                "CLI rejected preferred core {core}"
            );
        }
        assert!(Cli::try_parse_from(["proxyctl", "config", "core", "unknown"]).is_err());
        assert!(Cli::try_parse_from(["proxyctl", "config", "core", "xray", "mihomo"]).is_err());
        assert!(Cli::try_parse_from(["proxyctl", "config", "reset", "core"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "config", "reset", "unknown"]).is_err());
    }

    #[test]
    fn use_command_accepts_every_core_in_the_catalog() {
        for core in CoreId::ALL {
            let result = Cli::try_parse_from(["proxyctl", "use", "1", "--core", core.as_str()]);
            assert!(result.is_ok(), "CLI rejected catalog core {core}");
        }
    }

    #[test]
    fn use_command_rejects_unknown_cores() {
        let result = Cli::try_parse_from(["proxyctl", "use", "1", "--core", "unknown"]);
        assert!(result.is_err());
    }
}
