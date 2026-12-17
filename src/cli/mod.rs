//! CLI definitions and dispatch. Application behavior belongs in services.
mod handlers;

pub use crate::cli_commands::Cli;
pub use handlers::dispatch;

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use crate::{
        cli_commands::{Cli, Command, TunCommand},
        cli_presentation::display_core_version,
        cli_support::completion_script,
    };

    #[test]
    fn use_foreground_is_supported_for_loopback_and_supervised_tun_modes() {
        let loopback =
            Cli::try_parse_from(["proxyctl", "use", "7", "--core", "xray", "--foreground"])
                .expect("ordinary foreground activation arguments should parse");
        assert!(matches!(
            loopback.command,
            Some(Command::Use {
                foreground: true,
                tun: false,
                ..
            })
        ));

        let tun = Cli::try_parse_from([
            "proxyctl",
            "use",
            "7",
            "--core",
            "sing-box",
            "--foreground",
            "--tun",
        ])
        .expect("foreground TUN activation uses the same supervised lifecycle");
        assert!(matches!(
            tun.command,
            Some(Command::Use {
                foreground: true,
                tun: true,
                ..
            })
        ));
    }

    #[test]
    fn tun_family_overrides_are_available_for_both_activation_paths() {
        let use_tun = Cli::try_parse_from([
            "proxyctl",
            "use",
            "7",
            "--core",
            "xray",
            "--tun",
            "--tun-family",
            "ipv4",
        ])
        .expect("TUN use family override should parse");
        assert!(
            matches!(use_tun.command, Some(Command::Use { tun_family: Some(value), .. }) if value == "ipv4")
        );

        let start = Cli::try_parse_from(["proxyctl", "tun", "start", "--family", "dual-stack"])
            .expect("TUN start family override should parse");
        assert!(
            matches!(start.command, Some(Command::Tun { command: TunCommand::Start { family: Some(value), .. } }) if value == "dual-stack")
        );

        assert!(
            Cli::try_parse_from([
                "proxyctl",
                "use",
                "7",
                "--core",
                "xray",
                "--tun-family",
                "ipv4",
            ])
            .is_err()
        );
    }

    #[test]
    fn every_supported_shell_completes_subcommand_options() {
        for shell in [
            clap_complete::Shell::Bash,
            clap_complete::Shell::Fish,
            clap_complete::Shell::Zsh,
        ] {
            let script = completion_script(shell);
            assert!(!script.is_empty(), "empty script for {shell:?}");
            for expected in ["proxyctl", "completions", "test"] {
                assert!(
                    script.contains(expected),
                    "{shell:?} completion script is missing {expected}"
                );
            }
            let command_options = [
                "protocol",
                "details",
                "yes",
                "core",
                "tun",
                "foreground",
                "all-cores",
                "latency-only",
                "download-only",
                "upload-only",
                "history",
                "unavailable-all",
                "prerelease",
            ];
            for option in command_options {
                let expected = match shell {
                    clap_complete::Shell::Fish => format!("-l {option}"),
                    _ => format!("--{option}"),
                };
                assert!(
                    script.contains(&expected),
                    "{shell:?} completion script is missing {expected}"
                );
            }
        }
    }

    #[test]
    fn fish_completion_offers_options_for_all_commands_without_hiding_import_paths() {
        let script = completion_script(clap_complete::Shell::Fish);
        assert!(script.starts_with("complete -c proxyctl -f\n"));
        assert!(
            script.contains("complete -c proxyctl -F -n '__fish_seen_subcommand_from import'"),
            "Fish completion must retain file suggestions for import"
        );

        for (command, option) in [
            ("list", "--protocol"),
            ("show", "--details"),
            ("remove", "--yes"),
            ("check", "--core"),
            ("use", "--tun"),
            ("use", "--foreground"),
            ("test", "--all-cores"),
            ("report", "--history"),
            ("prune", "--unavailable-all"),
            ("update", "--prerelease"),
        ] {
            let expected = "complete -c proxyctl -a ";
            assert!(
                script.lines().any(|line| {
                    line.starts_with(expected)
                        && line.contains(option)
                        && line.contains(&format!("__fish_seen_subcommand_from {command}"))
                }),
                "Fish completion is missing {option} for {command}"
            );
        }
    }

    #[test]
    fn positional_value_completions_are_generated_for_all_shells() {
        for shell in [
            clap_complete::Shell::Bash,
            clap_complete::Shell::Fish,
            clap_complete::Shell::Zsh,
        ] {
            let script = completion_script(shell);
            for expected in [
                "listen-port",
                "compact",
                "normal",
                "full",
                "tcp-ping",
                "tested",
                "sing-box",
                "xray",
                "mihomo",
            ] {
                assert!(
                    script.contains(expected),
                    "{shell:?} completion is missing positional or option value {expected}"
                );
            }
        }
    }

    #[test]
    fn completions_command_supports_generation_and_installation_for_all_shells() {
        for shell in ["bash", "fish", "zsh"] {
            assert!(Cli::try_parse_from(["proxyctl", "completions", "generate", shell]).is_ok());
        }
        assert!(Cli::try_parse_from(["proxyctl", "completions", "install"]).is_ok());
        for shell in ["bash", "fish", "zsh"] {
            assert!(
                Cli::try_parse_from(["proxyctl", "completions", "install", "--shell", shell])
                    .is_ok()
            );
        }
        assert!(Cli::try_parse_from(["proxyctl", "completions", "generate", "unknown"]).is_err());
        assert!(
            Cli::try_parse_from(["proxyctl", "completions", "install", "--shell", "nu"]).is_err()
        );
    }

    #[test]
    fn profiles_command_accepts_listing_selection_and_delete() {
        assert!(Cli::try_parse_from(["proxyctl", "profiles"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "profiles", "4"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "profiles", "bad"]).is_err());
        assert!(Cli::try_parse_from(["proxyctl", "profiles", "--delete", "4"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "profiles", "--delete", "bad"]).is_err());
        assert!(Cli::try_parse_from(["proxyctl", "profiles", "4", "--delete", "5"]).is_err());
    }

    #[test]
    fn list_command_accepts_metric_sorting_and_optional_sort_core() {
        assert!(Cli::try_parse_from(["proxyctl", "list", "--sort", "ping"]).is_ok());
        assert!(
            Cli::try_parse_from(["proxyctl", "list", "--sort", "download", "--core", "xray"])
                .is_ok()
        );
        assert!(Cli::try_parse_from(["proxyctl", "list", "--core", "xray"]).is_err());
        assert!(Cli::try_parse_from(["proxyctl", "list", "--sort", "unknown"]).is_err());
        assert!(Cli::try_parse_from(["proxyctl", "stop"]).is_ok());
    }

    #[test]
    fn use_command_accepts_optional_core_and_tun_flags() {
        assert!(Cli::try_parse_from(["proxyctl", "use", "12"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "use", "12", "--core", "xray"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "use", "12", "--core", "xray", "--tun"]).is_ok());
    }

    #[test]
    fn list_command_accepts_protocol_and_search_filters() {
        assert!(Cli::try_parse_from(["proxyctl", "list", "--protocol", "vless"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "list", "--search", "example.com"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "list", "--protocol", "invalid"]).is_err());
    }

    #[test]
    fn concise_report_versions_extract_core_version_and_verbose_keeps_metadata() {
        assert_eq!(
            display_core_version("sing-box version 1.14.4 (linux; go1.26.0)", false),
            "1.14.4"
        );
        assert_eq!(
            display_core_version("Mihomo Meta v1.19.33", false),
            "1.19.33"
        );
        assert_eq!(
            display_core_version("Xray 26.11.9 (go1.26.0)", true),
            "Xray 26.11.9 (go1.26.0)"
        );
    }

    #[test]
    fn show_uses_result_table_by_default_and_details_are_explicit() {
        assert!(Cli::try_parse_from(["proxyctl", "show", "1"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "show", "1", "--details"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "show", "--details", "all"]).is_ok());
    }

    #[test]
    fn display_profiles_can_be_selected_and_customized() {
        assert!(Cli::try_parse_from(["proxyctl", "config", "display"]).is_ok());
        assert!(
            Cli::try_parse_from(["proxyctl", "config", "display", "profile", "compact"]).is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "proxyctl",
                "config",
                "display",
                "add-field",
                "full",
                "tcp-ping"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "proxyctl",
                "config",
                "display",
                "remove-field",
                "normal",
                "protocol"
            ])
            .is_ok()
        );
    }

    #[test]
    fn report_command_accepts_latest_history_and_core_comparison_views() {
        assert!(Cli::try_parse_from(["proxyctl", "report"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "report", "--node", "18", "--history"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "report", "--compare"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "report", "--compare", "--core", "xray"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "report", "--verbose"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "report", "--details"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "report", "--core", "xray"]).is_err());
        assert!(Cli::try_parse_from(["proxyctl", "report", "--history", "--compare"]).is_err());
    }

    #[test]
    fn machine_readable_list_and_persistent_id_retirement_are_available() {
        assert!(Cli::try_parse_from(["proxyctl", "list", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "list", "--json", "--sort", "ping"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "nodes", "retire", "--id", "41", "42"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "nodes", "retire"]).is_err());
    }

    #[test]
    fn prune_command_requires_one_scope_and_supports_preview_or_apply() {
        assert!(Cli::try_parse_from(["proxyctl", "prune", "--unavailable-all"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "prune", "--unavailable-all", "--apply"]).is_ok());
        assert!(
            Cli::try_parse_from(["proxyctl", "prune", "--core", "xray", "--unavailable"]).is_ok()
        );
        assert!(Cli::try_parse_from(["proxyctl", "prune"]).is_err());
        assert!(
            Cli::try_parse_from([
                "proxyctl",
                "prune",
                "--unavailable-all",
                "--unavailable",
                "--core",
                "xray"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "proxyctl",
                "prune",
                "--unavailable-all",
                "--apply",
                "--dry-run"
            ])
            .is_err()
        );
    }

    #[test]
    fn test_command_defaults_to_quick_profile_and_accepts_accurate_override() {
        let default = Cli::try_parse_from(["proxyctl", "test", "--all-cores"]).unwrap();
        assert!(matches!(
            default.command,
            Some(Command::Test { ref profile, download_bytes: None, upload_bytes: None, .. })
                if profile == "quick"
        ));
        let accurate =
            Cli::try_parse_from(["proxyctl", "test", "--all-cores", "--profile", "accurate"])
                .unwrap();
        assert!(matches!(
            accurate.command,
            Some(Command::Test { ref profile, .. }) if profile == "accurate"
        ));
        assert!(
            Cli::try_parse_from(["proxyctl", "test", "--all-cores", "--profile", "invalid"])
                .is_err()
        );
    }

    #[test]
    fn test_command_defaults_to_socks5_and_accepts_http_override() {
        let default = Cli::try_parse_from(["proxyctl", "test", "--all-cores"]).unwrap();
        assert!(
            matches!(default.command, Some(Command::Test { ref proxy_type, .. }) if proxy_type == "socks5")
        );
        let http = Cli::try_parse_from(["proxyctl", "test", "--all-cores", "--proxy-type", "http"])
            .unwrap();
        assert!(
            matches!(http.command, Some(Command::Test { ref proxy_type, .. }) if proxy_type == "http")
        );
        assert!(
            Cli::try_parse_from(["proxyctl", "test", "--all-cores", "--proxy-type", "invalid"])
                .is_err()
        );
    }

    #[test]
    fn test_command_exposes_bounded_concurrency_and_separate_timeouts() {
        assert!(
            Cli::try_parse_from([
                "proxyctl",
                "test",
                "--all-cores",
                "--latency-timeout-secs",
                "4",
                "--request-timeout-secs",
                "25",
                "--concurrency",
                "2"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["proxyctl", "test", "--all-cores", "--concurrency", "4"]).is_err()
        );
    }

    #[test]
    fn test_command_accepts_all_cores_scope() {
        let cli = Cli::try_parse_from(["proxyctl", "test", "--all-cores"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Test {
                all_cores: true,
                ref node,
                core: None,
                ..
            }) if node.is_empty()
        ));
    }

    #[test]
    fn test_command_accepts_each_metric_only_selector_and_rejects_combinations() {
        for selector in ["--latency-only", "--download-only", "--upload-only"] {
            assert!(Cli::try_parse_from(["proxyctl", "test", "--all-cores", selector]).is_ok());
        }
        assert!(
            Cli::try_parse_from([
                "proxyctl",
                "test",
                "--all-cores",
                "--latency-only",
                "--download-only"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "proxyctl",
                "test",
                "--all-cores",
                "--download-only",
                "--upload-only"
            ])
            .is_err()
        );
    }

    #[test]
    fn test_command_requires_a_valid_scope_and_rejects_conflicting_core() {
        assert!(Cli::try_parse_from(["proxyctl", "test", "--node", "7"]).is_err());
        assert!(Cli::try_parse_from(["proxyctl", "test", "--core", "xray"]).is_err());
        assert!(
            Cli::try_parse_from([
                "proxyctl",
                "test",
                "--all-cores",
                "--node",
                "7",
                "--core",
                "xray"
            ])
            .is_err()
        );
    }

    #[test]
    fn test_command_accepts_one_node_with_all_cores() {
        let cli = Cli::try_parse_from(["proxyctl", "test", "--node", "18", "--all-cores"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Test {
                all_cores: true,
                ref node,
                core: None,
                ..
            }) if node == &vec!["18".to_owned()]
        ));
    }

    #[test]
    fn node_purge_requires_explicit_deleted_scope_and_supports_preview_or_apply() {
        assert!(Cli::try_parse_from(["proxyctl", "nodes", "purge"]).is_ok()); // handler requires an explicit scope
        assert!(Cli::try_parse_from(["proxyctl", "nodes", "purge", "--deleted"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "nodes", "purge", "--id", "41", "42"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "proxyctl",
                "nodes",
                "purge",
                "--deleted",
                "--older-than",
                "30d",
                "--apply"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "proxyctl",
                "nodes",
                "purge",
                "--deleted",
                "--apply",
                "--dry-run"
            ])
            .is_err()
        );
    }

    #[test]
    fn node_commands_accept_lists_ranges_and_remove_all_confirmation_flag() {
        assert!(Cli::try_parse_from(["proxyctl", "show", "1", "2", "3"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "show", "1..5"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "remove", "all"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "remove", "all", "--yes"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "restore", "1..5"]).is_ok());
        assert!(Cli::try_parse_from(["proxyctl", "check", "1", "2", "--core", "xray"]).is_ok());
        let cli = Cli::try_parse_from(["proxyctl", "test", "--node", "1", "2", "3", "--all-cores"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Test { node, .. })
                if node.iter().map(String::as_str).collect::<Vec<_>>() == vec!["1", "2", "3"]
        ));
    }

    #[test]
    fn internal_tun_supervisor_command_is_hidden_and_parses() {
        assert!(Cli::try_parse_from(["proxyctl", "__tun-supervisor"]).is_ok());
        let mut command = Cli::command();
        let help = command.render_help().to_string();
        assert!(!help.contains("__tun-supervisor"));
    }

    #[test]
    fn tun_cli_accepts_start_stop_and_status_without_legacy_aliases() {
        let cli = Cli::try_parse_from(["proxyctl", "tun", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Tun {
                command: TunCommand::Status
            })
        ));
        let start = Cli::try_parse_from(["proxyctl", "tun", "start"]).unwrap();
        assert!(matches!(
            start.command,
            Some(Command::Tun {
                command: TunCommand::Start {
                    foreground: false,
                    ..
                }
            })
        ));
        let foreground = Cli::try_parse_from(["proxyctl", "tun", "start", "--foreground"]).unwrap();
        assert!(matches!(
            foreground.command,
            Some(Command::Tun {
                command: TunCommand::Start {
                    foreground: true,
                    ..
                }
            })
        ));
        let stop = Cli::try_parse_from(["proxyctl", "tun", "stop"]).unwrap();
        assert!(matches!(
            stop.command,
            Some(Command::Tun {
                command: TunCommand::Stop
            })
        ));
        assert!(Cli::try_parse_from(["proxyctl", "tun", "on"]).is_err());
        assert!(Cli::try_parse_from(["proxyctl", "tun", "off"]).is_err());
    }

    #[test]
    fn test_command_accepts_one_node_and_core_with_custom_payloads() {
        let cli = Cli::try_parse_from([
            "proxyctl",
            "test",
            "--node",
            "7",
            "--core",
            "sing-box",
            "--download-bytes",
            "1048576",
            "--upload-bytes",
            "1048576",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Test {
                all_cores: false,
                ref node,
                core: Some(ref core),
                download_bytes: Some(1_048_576),
                upload_bytes: Some(1_048_576),
                ..
            }) if node == &vec!["7".to_owned()] && core == "sing-box"
        ));
    }
}
