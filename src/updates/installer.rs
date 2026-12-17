//! Staging, validating, and installing executable artifacts.
use anyhow::{Context, ensure};
use semver::Version;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Duration,
};

static STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub fn replace_executable(
    destination: &Path,
    bytes: &[u8],
    expected_version: &str,
    version_argument: &str,
) -> anyhow::Result<()> {
    replace_executable_with_hook(
        destination,
        bytes,
        expected_version,
        version_argument,
        |replace| replace(),
    )
}

/// Run the lifecycle hook only after the staged executable has passed validation.
pub fn replace_executable_with_hook(
    destination: &Path,
    bytes: &[u8],
    expected_version: &str,
    version_argument: &str,
    before_replace: impl FnOnce(&mut dyn FnMut() -> anyhow::Result<()>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    replace_executable_with_validator_and_hook(
        destination,
        bytes,
        |staged| {
            let output = validate_staged_executable(staged, version_argument)?;
            ensure!(
                output.status.success(),
                "staged executable failed its version check"
            );
            let version_output = String::from_utf8_lossy(&output.stdout);
            ensure!(
                reported_version_matches(&version_output, expected_version),
                "staged executable version does not match expected release {expected_version}"
            );
            Ok(())
        },
        before_replace,
    )
}

/// Stage an executable, validate it with a caller-owned contract, then run the lifecycle hook
/// before the atomic replacement. This supports cores whose CLI has no version command while
/// preserving the same stop/replace serialization used by version-reporting cores.
pub fn replace_executable_with_validator_and_hook(
    destination: &Path,
    bytes: &[u8],
    validate_staged: impl FnOnce(&Path) -> anyhow::Result<()>,
    before_replace: impl FnOnce(&mut dyn FnMut() -> anyhow::Result<()>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    replace_executable_with_staged_validator_and_hook(
        destination,
        bytes,
        validate_staged,
        |_staged, replace| before_replace(replace),
    )
}

/// Like `replace_executable_with_validator_and_hook`, but also exposes the validated staged
/// path to the lifecycle hook. Callers can commit metadata for the exact staged bytes inside the
/// same serialized replacement boundary, immediately before invoking the atomic rename closure.
pub fn replace_executable_with_staged_validator_and_hook(
    destination: &Path,
    bytes: &[u8],
    validate_staged: impl FnOnce(&Path) -> anyhow::Result<()>,
    before_replace: impl FnOnce(&Path, &mut dyn FnMut() -> anyhow::Result<()>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let parent = destination
        .parent()
        .context("executable destination has no parent")?;
    fs::create_dir_all(parent).context("could not create executable directory")?;
    let parent = fs::canonicalize(parent).context("could not resolve executable directory")?;
    let file_name = destination
        .file_name()
        .context("executable destination has no filename")?;
    let destination = parent.join(file_name);
    let staged = staged_path(&parent);

    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)
            .with_context(|| format!("cannot stage executable beside {}", destination.display()))?;
        file.write_all(bytes)
            .context("could not write staged executable")?;
        file.sync_all()
            .context("could not sync staged executable")?;
        set_executable_permissions(&staged)?;

        // Linux returns ETXTBSY when an executable is launched while a writable
        // file descriptor for it remains open. Close it before version validation.
        drop(file);

        validate_staged(&staged).context("staged executable validation failed")?;
        let mut committed = false;
        {
            let mut replace = || {
                fs::rename(&staged, &destination).with_context(|| {
                    format!(
                        "could not safely install {}; previous executable was preserved",
                        destination.display()
                    )
                })?;
                committed = true;
                Ok(())
            };
            before_replace(&staged, &mut replace)
                .context("pre-replacement lifecycle action failed")?;
        }
        ensure!(
            committed,
            "pre-replacement lifecycle hook returned without committing the executable"
        );
        if let Ok(directory) = OpenOptions::new().read(true).open(&parent) {
            let _ = directory.sync_all();
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    result
}

fn reported_version_matches(output: &str, expected: &str) -> bool {
    let Ok(expected) = Version::parse(expected) else {
        return false;
    };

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
        .any(|reported| reported == expected)
}

/// Execute the staged artifact, retrying only Linux ETXTBSY transient races.
fn validate_staged_executable(
    path: &Path,
    version_argument: &str,
) -> anyhow::Result<std::process::Output> {
    const MAX_ATTEMPTS: usize = 4;
    for attempt in 0..MAX_ATTEMPTS {
        let mut command = Command::new(path);
        command.arg(version_argument);
        match crate::process::run_bounded_command(
            command,
            "staged executable version check",
            Duration::from_secs(10),
        ) {
            Ok(output) => return Ok(output),
            Err(error)
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.raw_os_error() == Some(libc::ETXTBSY))
                }) && attempt + 1 < MAX_ATTEMPTS =>
            {
                thread::sleep(Duration::from_millis(25));
            }
            Err(error) => {
                return Err(error).context("could not validate staged executable");
            }
        }
    }
    unreachable!("the bounded validation loop always returns")
}

fn staged_path(parent: &Path) -> PathBuf {
    let sequence = STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".proxyctl-install-{}-{sequence}.tmp",
        std::process::id()
    ))
}

#[cfg(unix)]
fn set_executable_permissions(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .context("could not set executable permissions")
}

#[cfg(not(unix))]
fn set_executable_permissions(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_version_matching_requires_an_exact_semver_token() {
        assert!(reported_version_matches("core version 1.2.3", "1.2.3"));
        assert!(reported_version_matches("core version v1.2.3", "1.2.3"));
        assert!(reported_version_matches(
            "core version 1.2.3-alpha.1",
            "1.2.3-alpha.1"
        ));
        assert!(!reported_version_matches("core version 1.2.30", "1.2.3"));
        assert!(!reported_version_matches(
            "core version 1.2.3-alpha.10",
            "1.2.3-alpha.1"
        ));
        assert!(!reported_version_matches("core version unknown", "1.2.3"));
    }

    #[cfg(unix)]
    #[test]
    fn replacement_hook_runs_only_after_staged_version_validation() {
        use std::cell::Cell;

        let directory = tempfile::tempdir().expect("temporary directory");
        let destination = directory.path().join("managed-core");
        let called = Cell::new(false);
        let invalid = b"#!/bin/sh\nprintf 'wrong version\\n'\n";

        assert!(
            replace_executable_with_hook(&destination, invalid, "1.2.3", "--version", |_replace| {
                called.set(true);
                Ok(())
            },)
            .is_err()
        );
        assert!(
            !called.get(),
            "invalid staged binaries must not stop active cores"
        );

        let valid = b"#!/bin/sh\nprintf 'core version 1.2.3\\n'\n";
        replace_executable_with_hook(&destination, valid, "1.2.3", "--version", |replace| {
            called.set(true);
            replace()
        })
        .expect("valid staged executable should be installed");
        assert!(called.get(), "the hook should run before replacement");

        let skipped_destination = directory.path().join("skipped-core");
        assert!(
            replace_executable_with_hook(
                &skipped_destination,
                valid,
                "1.2.3",
                "--version",
                |_replace| Ok(()),
            )
            .is_err(),
            "a lifecycle hook must not report success without committing the replacement"
        );
        assert!(!skipped_destination.exists());
    }

    #[cfg(unix)]
    #[test]
    fn custom_staged_validation_runs_before_lifecycle_hook_and_preserves_old_binary() {
        use std::cell::Cell;

        let directory = tempfile::tempdir().expect("temporary directory");
        let destination = directory.path().join("managed-core");
        let current = b"#!/bin/sh\nprintf 'core version 1.2.3\\n'\n";
        replace_executable(&destination, current, "1.2.3", "--version")
            .expect("initial executable should install");

        let hook_called = Cell::new(false);
        let invalid = b"#!/bin/sh\nprintf 'new binary\\n'\n";
        assert!(
            replace_executable_with_validator_and_hook(
                &destination,
                invalid,
                |_staged| anyhow::bail!("native profile check failed"),
                |_replace| {
                    hook_called.set(true);
                    Ok(())
                },
            )
            .is_err()
        );
        assert!(
            !hook_called.get(),
            "invalid staged binaries must not stop active cores"
        );

        let output = Command::new(&destination)
            .arg("--version")
            .output()
            .expect("previous executable should remain usable");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "core version 1.2.3"
        );
    }

    #[cfg(unix)]
    #[test]
    fn staged_path_is_available_inside_the_serialized_replacement_hook() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let destination = directory.path().join("managed-core");
        let bytes = b"#!/bin/sh\nprintf 'custom core\\n'\n";
        replace_executable_with_staged_validator_and_hook(
            &destination,
            bytes,
            |staged| {
                assert!(staged.is_file());
                assert_eq!(fs::read(staged).unwrap(), bytes);
                Ok(())
            },
            |staged, replace| {
                assert!(staged.is_file());
                assert_ne!(staged, destination);
                replace()
            },
        )
        .expect("custom validated executable should install");
        assert_eq!(fs::read(&destination).unwrap(), bytes);
        let output = Command::new(&destination)
            .output()
            .expect("installed custom executable should run");
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "custom core"
        );
    }

    #[cfg(unix)]
    #[test]
    fn staged_release_record_matches_the_atomically_replaced_executable() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let destination = directory.path().join("concord");
        let record = directory.path().join("installed-release.json");
        let bytes = b"#!/bin/sh\\nprintf 'concord test build\\\\n'\\n";

        replace_executable_with_staged_validator_and_hook(
            &destination,
            bytes,
            |staged| {
                assert!(staged.is_file());
                Ok(())
            },
            |staged, replace| {
                crate::cores::install_record::save_at(&record, "0.1.0+3", staged)?;
                replace()
            },
        )
        .expect("staged Concord executable and release record should commit together");

        assert_eq!(
            crate::cores::install_record::installed_version_at(&destination).unwrap(),
            "0.1.0+3"
        );
    }

    #[cfg(unix)]
    #[test]
    fn closes_staged_file_before_executing_version_check() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let destination = directory.path().join("managed-core");
        let script = b"#!/bin/sh\nprintf 'core version 1.2.3\\n'\n";

        replace_executable(&destination, script, "1.2.3", "--version")
            .expect("staged executable should run and install");

        let output = Command::new(&destination)
            .arg("--version")
            .output()
            .expect("installed executable should run");
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("1.2.3"));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_version_prefix_collision_and_preserves_previous_executable() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let destination = directory.path().join("managed-core");
        let current = b"#!/bin/sh\nprintf 'core version 1.2.3\\n'\n";
        let mismatched = b"#!/bin/sh\nprintf 'core version 1.2.30\\n'\n";

        replace_executable(&destination, current, "1.2.3", "--version")
            .expect("initial executable should install");

        assert!(
            replace_executable(&destination, mismatched, "1.2.3", "--version").is_err(),
            "a 1.2.30 executable must not satisfy the expected 1.2.3 release"
        );

        let output = Command::new(&destination)
            .arg("--version")
            .output()
            .expect("previous executable should remain usable");
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "core version 1.2.3"
        );
    }

    #[cfg(unix)]
    #[test]
    fn removes_staged_file_when_version_validation_fails() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let destination = directory.path().join("managed-core");
        let script = b"#!/bin/sh\nprintf 'wrong version\\n'\n";

        assert!(replace_executable(&destination, script, "1.2.3", "--version").is_err());
        assert!(!destination.exists());
        let remaining = fs::read_dir(directory.path())
            .expect("read staging directory")
            .count();
        assert_eq!(remaining, 0);
    }
}
