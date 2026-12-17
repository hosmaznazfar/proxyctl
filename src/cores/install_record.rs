//! Digest-backed release identity for managed cores without a version-reporting CLI.
use std::{
    fs::{self, File},
    io::Read,
    path::Path,
};

use anyhow::{Context, ensure};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cores::{CoreId, core_install_directory};

const RECORD_FILE: &str = "installed-release.json";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InstallRecord {
    version: String,
    executable_sha256: String,
}

/// Record the exact release identity for an already staged/installed executable.
pub fn save(core: CoreId, version: &str, executable: &Path) -> anyhow::Result<()> {
    let directory = core_install_directory(core)?;
    save_at(&directory.join(RECORD_FILE), version, executable)
}

/// Save a digest-backed record at an explicit path. Kept crate-private so lifecycle tests can
/// prove the record and executable are committed as one replacement operation.
pub(crate) fn save_at(
    record_path: &Path,
    version: &str,
    executable: &Path,
) -> anyhow::Result<()> {
    Version::parse(version).context("managed core release record has an invalid SemVer version")?;
    save_to_path(record_path, version, &hash_file(executable)?)
}

/// Return the recorded version only when the installed executable still matches its digest.
/// Return the recorded version for an explicit managed executable path.
pub fn installed_version_at(executable: &Path) -> anyhow::Result<String> {
    let record_path = executable
        .parent()
        .context("managed core executable has no parent directory")?
        .join(RECORD_FILE);
    verified_version_from_paths(&record_path, executable)
}

fn verified_version_from_paths(record_path: &Path, executable: &Path) -> anyhow::Result<String> {
    let record = read_record(record_path)?;
    let actual = hash_file(executable)?;
    ensure!(
        actual == record.executable_sha256,
        "managed core release record does not match the installed executable"
    );
    Ok(record.version)
}

fn read_record(path: &Path) -> anyhow::Result<InstallRecord> {
    let bytes = fs::read(path).context("could not read managed core release record")?;
    let record: InstallRecord = serde_json::from_slice(&bytes)
        .context("managed core release record is invalid; refusing to guess its version")?;
    Version::parse(&record.version)
        .context("managed core release record contains an invalid SemVer version")?;
    ensure!(
        record.executable_sha256.len() == 64
            && record
                .executable_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit()),
        "managed core release record contains an invalid SHA-256 digest"
    );
    Ok(record)
}

fn save_to_path(path: &Path, version: &str, executable_sha256: &str) -> anyhow::Result<()> {
    Version::parse(version).context("managed core release record has an invalid SemVer version")?;
    ensure!(
        executable_sha256.len() == 64
            && executable_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit()),
        "managed core executable SHA-256 digest is malformed"
    );
    let parent = path
        .parent()
        .context("managed core release record has no parent")?;
    fs::create_dir_all(parent)?;
    set_private_dir(parent)?;
    let bytes = serde_json::to_vec_pretty(&InstallRecord {
        version: version.to_owned(),
        executable_sha256: executable_sha256.to_ascii_lowercase(),
    })?;
    let mut file = tempfile::Builder::new()
        .prefix(".proxyctl-release-record-")
        .tempfile_in(parent)?;
    set_private_file(file.as_file())?;
    use std::io::Write;
    file.write_all(&bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)
        .context("could not atomically save managed core release record")?;
    if let Ok(directory) = File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

fn hash_file(path: &Path) -> anyhow::Result<String> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("could not inspect managed executable {}", path.display()))?;
    ensure!(
        metadata.file_type().is_file(),
        "managed core executable is not a regular file"
    );
    let mut file = File::open(path)
        .with_context(|| format!("could not open managed executable {}", path.display()))?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[cfg(unix)]
fn set_private_dir(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_private_dir(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_private_file(file: &File) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_private_file(_file: &File) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_record_reports_version_only_for_matching_executable() {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("concord");
        let record = directory.path().join(RECORD_FILE);
        fs::write(&executable, b"official concord build").unwrap();
        let digest = hash_file(&executable).unwrap();

        save_to_path(&record, "0.1.0+3", &digest).unwrap();
        assert_eq!(
            verified_version_from_paths(&record, &executable).unwrap(),
            "0.1.0+3"
        );

        fs::write(&executable, b"replaced executable").unwrap();
        assert!(verified_version_from_paths(&record, &executable).is_err());
    }

    #[test]
    fn malformed_or_unknown_release_records_fail_closed() {
        let directory = tempfile::tempdir().unwrap();
        let record = directory.path().join(RECORD_FILE);
        fs::write(&record, b"not-json").unwrap();
        assert!(read_record(&record).is_err());

        fs::write(
            &record,
            br#"{"version":"0.1.0+3","executable_sha256":"abc","extra":true}"#,
        )
        .unwrap();
        assert!(read_record(&record).is_err());
    }

    #[test]
    fn release_record_rejects_non_semver_versions_and_digests() {
        let directory = tempfile::tempdir().unwrap();
        let record = directory.path().join(RECORD_FILE);
        assert!(save_to_path(&record, "unknown", &"0".repeat(64)).is_err());
        assert!(save_to_path(&record, "0.1.0+3", "short").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn release_record_uses_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let record = directory.path().join("private").join(RECORD_FILE);
        save_to_path(&record, "0.1.0+3", &"a".repeat(64)).unwrap();

        assert_eq!(
            fs::metadata(record.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&record).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
