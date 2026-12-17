//! Shared core installation use case: resolve, verify, extract, validate, and install.
use anyhow::{Context, ensure};
use semver::Version;

use crate::{
    cores::{CoreId, archive::extract_binary, core_binary_path, core_install_directory, releases},
    updates::{
        artifact::{download, verify_sha256},
        installer::{replace_executable_with_hook, replace_executable_with_staged_validator_and_hook},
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
    if let Some(version_argument) = core.version_argument() {
        replace_executable_with_hook(
            &destination,
            &binary,
            version,
            version_argument,
            before_replace,
        )
        .with_context(|| format!("could not install verified {core} executable"))?;
    } else {
        ensure!(
            core == CoreId::Concord,
            "this core has no registered staged validation strategy"
        );
        replace_executable_with_staged_validator_and_hook(
            &destination,
            &binary,
            validate_concord_staged_profile,
            |staged, replace| {
                let mut commit = || {
                    crate::cores::install_record::save(core, version, staged)?;
                    replace()
                };
                before_replace(&mut commit)
            },
        )
        .with_context(|| format!("could not install verified {core} executable"))?;
    }
    println!("{core}: installed version {version}.");
    Ok(())
}

fn validate_concord_staged_profile(executable: &std::path::Path) -> anyhow::Result<()> {
    use std::{fs, process::Command, time::Duration};

    const MINIMAL_PROFILE: &str = "mixed-port: 0\nallow-lan: false\nbind-address: 127.0.0.1\nlog-level: warning\n";

    let directory = tempfile::tempdir().context("could not create private Concord validation directory")?;
    let profile = directory.path().join("profile.yaml");
    fs::write(&profile, MINIMAL_PROFILE)
        .context("could not write private Concord validation profile")?;

    let mut command = Command::new(executable);
    command.arg("-t").arg("-c").arg(&profile);
    let output = crate::process::run_bounded_command(
        command,
        "could not run staged Concord profile validation",
        Duration::from_secs(15),
    )?;
    ensure!(
        output.status.success(),
        "staged Concord executable rejected the minimal profile (exit status {:?}; native diagnostics withheld)",
        output.status.code()
    );
    Ok(())
}

pub fn current_version(core: CoreId, path: &std::path::Path) -> anyhow::Result<String> {pub fn current_version(core: CoreId, path: &std::path::Path) -> anyhow::Result<String> {
    let Some(version_argument) = core.version_argument() else {
        return crate::cores::install_record::installed_version_at(path);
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

    #[cfg(unix)]
    #[test]
    fn concord_staged_validation_uses_check_mode_and_a_private_loopback_profile() {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("concord");
        fs::write(
            &executable,
            b"#!/bin/sh\ntest \"$1\" = \"-t\" || exit 11\ntest \"$2\" = \"-c\" || exit 12\ntest -f \"$3\" || exit 13\ngrep -q '^mixed-port: 0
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
 \"$3\" || exit 14\ngrep -q '^allow-lan: false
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
 \"$3\" || exit 15\ngrep -q '^bind-address: 127.0.0.1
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
 \"$3\" || exit 16\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();

        validate_concord_staged_profile(&executable)
            .expect("Concord staged profile check should succeed");
    }

    #[cfg(unix)]
    #[test]
    fn concord_staged_validation_withholds_native_error_output() {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("concord");
        std::fs::write(&executable, b"#!/bin/sh\nprintf 'private-secret-value\\n' >&2\nexit 1\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();

        let error = validate_concord_staged_profile(&executable).unwrap_err();
        assert!(error.to_string().contains("native diagnostics withheld"));
        assert!(!format!("{error:#}").contains("private-secret-value"));
    }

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
