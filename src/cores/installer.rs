//! Shared core installation use case: resolve, verify, extract, validate, and install.
use anyhow::{Context, ensure};
use semver::Version;

use crate::{
    cores::{CoreId, archive::extract_binary, core_binary_path, core_install_directory, releases},
    updates::{
        artifact::{download, verify_sha256},
        installer::replace_executable_with_hook,
        release::{ReleaseChannel, latest_release},
    },
};

pub fn install_or_update(
    core: CoreId,
    check_only: bool,
    channel: ReleaseChannel,
    before_replace: impl FnOnce(&mut dyn FnMut() -> anyhow::Result<()>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "managed core installation currently supports Linux x86_64 only"
    );
    let release = latest_release(core.release_api(), channel)?;
    let spec = releases::resolve(core, &release.tag_name)?;
    let asset = release.asset(&spec.name)?;
    let digest = asset
        .digest
        .as_deref()
        .and_then(|value| value.strip_prefix("sha256:"))
        .context("official release asset has no SHA-256 digest; refusing installation")?;
    let version = releases::version_from_tag(&release.tag_name)?;
    let destination = core_binary_path(core)?;
    if destination.is_file() {
        let current = current_version(core, &destination).unwrap_or_else(|_| "unknown".to_owned());
        if reported_version_matches(&current, version) {
            println!("{core}: already up to date ({current}).");
            return Ok(());
        }
        println!("{core}: update available ({current} -> {version}).");
    } else {
        println!("{core}: installation available ({version}).");
    }
    if check_only {
        return Ok(());
    }
    let archive = download(&asset.browser_download_url)?;
    verify_sha256(&archive, digest).context("upstream archive failed SHA-256 verification")?;
    let binary = extract_binary(&archive, spec.format, core.executable_name())?;
    let destination = core_install_directory(core)?.join(core.executable_name());
    let version_argument = core
        .version_argument()
        .context("this core requires a core-specific staged validation strategy")?;
    replace_executable_with_hook(
        &destination,
        &binary,
        version,
        version_argument,
        before_replace,
    )
    .with_context(|| format!("could not install verified {core} executable"))?;
    println!("{core}: installed version {version}.");
    Ok(())
}

pub fn current_version(core: CoreId, path: &std::path::Path) -> anyhow::Result<String> {
    let Some(version_argument) = core.version_argument() else {
        return crate::cores::install_record::installed_version_at(core, path);
    };
    let mut command = std::process::Command::new(path);
    command.arg(version_argument);
    let output = crate::process::run_bounded_command(
        command,
        &format!("could not query installed {core} version"),
        std::time::Duration::from_secs(10),
    )?;
    ensure!(
        output.status.success(),
        "installed {core} version command failed"
    );
    let banner = String::from_utf8_lossy(&output.stdout);
    reported_version(&banner)
        .with_context(|| format!("could not parse installed {core} version banner"))
}

fn reported_version(output: &str) -> anyhow::Result<String> {
    output
        .split_whitespace()
        .filter_map(|part| {
            let token = part
                .trim_matches(|character: char| {
                    !character.is_ascii_alphanumeric()
                        && character != '.'
                        && character != '-'
                        && character != '+'
                })
                .trim_start_matches('v');
            Version::parse(token).ok()
        })
        .next()
        .map(|version| version.to_string())
        .context("version banner contains no semantic version")
}

fn reported_version_matches(output: &str, expected: &str) -> bool {
    output
        .split_whitespace()
        .map(|part| {
            part.trim_matches(|character: char| {
                !character.is_ascii_alphanumeric()
                    && character != '.'
                    && character != '-'
                    && character != '+'
            })
            .trim_start_matches('v')
        })
        .any(|part| part == expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_only_the_core_version_from_multiline_banners() {
        assert_eq!(
            reported_version("sing-box version 1.14.4\nEnvironment: go1.26.10 linux/amd64")
                .unwrap(),
            "1.14.4"
        );
        assert_eq!(
            reported_version("Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6").unwrap(),
            "26.11.9"
        );
        assert_eq!(
            reported_version("Mihomo Meta v1.19.34 linux amd64 with go1.26.11").unwrap(),
            "1.19.34"
        );
        assert!(reported_version("version unknown").is_err());
    }

    #[test]
    fn matches_core_versions_with_optional_v_prefix() {
        assert!(reported_version_matches(
            "Mihomo Meta v1.19.33 linux amd64",
            "1.19.33"
        ));
        assert!(reported_version_matches(
            "sing-box version 1.14.4",
            "1.14.4"
        ));
        assert!(!reported_version_matches(
            "Mihomo Meta v1.19.330",
            "1.19.33"
        ));
        assert!(reported_version_matches(
            "sing-box version 1.15.0-alpha.13",
            "1.15.0-alpha.13"
        ));
    }
}
