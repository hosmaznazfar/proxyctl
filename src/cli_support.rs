//! Completion, selection and small CLI interaction helpers.
use clap::CommandFactory;
use clap_complete::Shell;

use crate::cli_commands::*;
use crate::services::{node_selection, nodes};

pub(super) fn completion_script(shell: Shell) -> String {
    let mut command = Cli::command();
    let mut output = Vec::new();
    clap_complete::generate(shell, &mut command, "proxyctl", &mut output);
    let mut script = String::from_utf8(output).expect("clap completion scripts are valid UTF-8");

    if shell == Shell::Fish {
        // Fish otherwise falls back to filesystem entries for an empty argument.
        // Keep file suggestions only for the import command's path argument.
        let mut candidate_rules = Vec::new();
        append_fish_option_candidates(&Cli::command(), &mut Vec::new(), &mut candidate_rules);
        candidate_rules.extend([
            "complete -c proxyctl -a 'listen-port' -n '__fish_seen_subcommand_from config set'",
            "complete -c proxyctl -a 'listen-port core tun-family' -n '__fish_seen_subcommand_from config reset'",
            "complete -c proxyctl -a 'sing-box xray mihomo' -n '__fish_seen_subcommand_from config core'",
            "complete -c proxyctl -a 'compact normal full' -n '__fish_seen_subcommand_from config display profile'",
            "complete -c proxyctl -a 'compact normal full' -n '__fish_seen_subcommand_from config display add-field'",
            "complete -c proxyctl -a 'compact normal full' -n '__fish_seen_subcommand_from config display remove-field'",
            "complete -c proxyctl -a 'node name server port protocol core version latency tcp-ping download upload status samples failures run tested' -n '__fish_seen_subcommand_from config display add-field'",
            "complete -c proxyctl -a 'node name server port protocol core version latency tcp-ping download upload status samples failures run tested' -n '__fish_seen_subcommand_from config display remove-field'",
        ].into_iter().map(str::to_owned));
        script = format!(
            "complete -c proxyctl -f\ncomplete -c proxyctl -F -n '__fish_seen_subcommand_from import'\n{}\n{script}",
            candidate_rules.join("\n")
        );
    }

    script
}

pub(super) fn append_fish_option_candidates(
    command: &clap::Command,
    ancestors: &mut Vec<String>,
    rules: &mut Vec<String>,
) {
    for subcommand in command.get_subcommands() {
        let Some(name) = subcommand.get_name().split_whitespace().next() else {
            continue;
        };
        ancestors.push(name.to_owned());

        let options = subcommand
            .get_arguments()
            .filter(|argument| !argument.is_hide_set())
            .filter_map(|argument| argument.get_long().map(|long| format!("--{long}")))
            .collect::<Vec<_>>();

        if !options.is_empty() {
            let condition = ancestors
                .iter()
                .map(|part| format!("__fish_seen_subcommand_from {part}"))
                .collect::<Vec<_>>()
                .join("; and ");
            rules.push(format!(
                "complete -c proxyctl -a '{}' -n '{}'",
                options.join(" "),
                condition
            ));
        }

        append_fish_option_candidates(subcommand, ancestors, rules);
        ancestors.pop();
    }
}

pub(super) fn install_shell_completion(
    shell: crate::services::shell_completion::Shell,
) -> anyhow::Result<()> {
    let completion_shell = match shell {
        crate::services::shell_completion::Shell::Bash => Shell::Bash,
        crate::services::shell_completion::Shell::Fish => Shell::Fish,
        crate::services::shell_completion::Shell::Zsh => Shell::Zsh,
    };
    let path =
        crate::services::shell_completion::install(shell, &completion_script(completion_shell))?;
    println!("{} completion installed: {}", shell.name(), path.display());
    match shell {
        crate::services::shell_completion::Shell::Fish => {
            println!("Fish loads it automatically in new sessions.")
        }
        crate::services::shell_completion::Shell::Bash => {
            println!("Bash loads it automatically when bash-completion is installed and enabled.")
        }
        crate::services::shell_completion::Shell::Zsh => println!(
            "Zsh completion path was added to ~/.zshrc; restart Zsh or run 'source ~/.zshrc'."
        ),
    }
    Ok(())
}

pub(super) fn offer_first_setup_completion() -> anyhow::Result<()> {
    use crate::services::shell_completion;
    use std::io::{self, IsTerminal, Write};

    let Some(shell) = shell_completion::detect_current() else {
        return Ok(());
    };
    if !io::stdin().is_terminal() || !shell_completion::should_offer_first_setup_prompt(shell)? {
        return Ok(());
    }

    print!(
        "Install {} tab completion for proxyctl now? [y/N] ",
        shell.name()
    );
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    shell_completion::mark_first_setup_prompted(shell)?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        install_shell_completion(shell)?;
    } else {
        println!("Skipped. You can install it later with: proxyctl completions install");
    }
    Ok(())
}

pub(super) fn confirm_remove_all() -> anyhow::Result<bool> {
    use std::io::{self, IsTerminal, Write};

    if !io::stdin().is_terminal() {
        anyhow::bail!(
            "'remove all' requires an interactive terminal; use --yes to confirm explicitly"
        );
    }
    print!("Remove every active node? Reversible with 'proxyctl restore all'. [y/N] ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

pub(super) fn print_batch_summary(
    action: &str,
    summary: &nodes::BatchNodeSummary,
    unchanged: &str,
) {
    println!(
        "{action}: {} node(s); {} not found; {} {unchanged}.",
        summary.changed.len(),
        summary.missing.len(),
        summary.unchanged.len()
    );
    if !summary.missing.is_empty() {
        println!(
            "Not found: {}",
            summary
                .missing
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !summary.unchanged.is_empty() {
        println!(
            "Unchanged: {}",
            summary
                .unchanged
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}

pub(super) fn selected_ids(
    path: &std::path::Path,
    selectors: &[String],
) -> anyhow::Result<Vec<u64>> {
    let selection = node_selection::parse_node_selection(selectors)?;
    let ids = nodes::resolve_node_selection(path, &selection, false)?;
    for id in &ids {
        let record = nodes::get_node(path, *id)?
            .ok_or_else(|| anyhow::anyhow!("node #{id} was not found"))?;
        anyhow::ensure!(
            !record.is_deleted(),
            "node #{id} is deleted; restore it before using this selection"
        );
    }
    Ok(ids)
}
