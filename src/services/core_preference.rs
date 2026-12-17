//! Persistent default core preference, separate from listener configuration.
use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use crate::{cores::CoreId, database::default_database_path};

const PREFERENCE_FILE: &str = "preferred-core.json";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Preference {
    core: String,
}

fn preference_path() -> anyhow::Result<PathBuf> {
    let database = default_database_path()?;
    let directory = database
        .parent()
        .context("Proxyctl data directory is unavailable")?;
    Ok(directory.join(PREFERENCE_FILE))
}

/// Return the saved core preference, or None when no preference has been set.
pub fn preferred_core() -> anyhow::Result<Option<CoreId>> {
    load_from_path(&preference_path()?)
}

/// Save a preferred core only when its managed executable is installed.
pub fn set_preferred_core(core: CoreId) -> anyhow::Result<()> {
    let executable = crate::cores::core_binary_path(core)?;
    set_preferred_core_at_path(&preference_path()?, core, &executable)
}

fn set_preferred_core_at_path(path: &Path, core: CoreId, executable: &Path) -> anyhow::Result<()> {
    ensure!(
        executable.is_file(),
        "{core} is not installed by Proxyctl; run 'proxyctl setup --core {core}' first"
    );
    save_to_path(path, core)
}

/// Clear the preferred core without affecting other Proxyctl settings.
pub fn reset_preferred_core() -> anyhow::Result<()> {
    reset_path(&preference_path()?)
}

fn load_from_path(path: &Path) -> anyhow::Result<Option<CoreId>> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).context("could not read the preferred-core setting")?;
    let preference: Preference = serde_json::from_slice(&bytes)
        .context("Proxyctl preferred-core setting is invalid; refusing to guess a core")?;
    let core = preference
        .core
        .parse::<CoreId>()
        .context("Proxyctl preferred-core setting names an unknown core")?;
    Ok(Some(core))
}

fn save_to_path(path: &Path, core: CoreId) -> anyhow::Result<()> {
    let parent = path.parent().context("preferred-core path has no parent")?;
    fs::create_dir_all(parent)?;
    set_private_dir(parent)?;
    let bytes = serde_json::to_vec_pretty(&Preference {
        core: core.as_str().to_owned(),
    })?;
    let mut file = tempfile::Builder::new()
        .prefix(".proxyctl-preferred-core-")
        .tempfile_in(parent)?;
    set_private_file(file.as_file())?;
    file.write_all(&bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)
        .context("could not atomically save preferred core")?;
    Ok(())
}

fn reset_path(path: &Path) -> anyhow::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn set_private_dir(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn set_private_file(file: &fs::File) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preference_round_trips_and_reset_is_idempotent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(PREFERENCE_FILE);
        let listener_settings = directory.path().join("config.json");
        fs::write(&listener_settings, br#"{"listen_port":10909}"#).unwrap();

        assert_eq!(load_from_path(&path).unwrap(), None);
        save_to_path(&path, CoreId::Mihomo).unwrap();
        assert_eq!(load_from_path(&path).unwrap(), Some(CoreId::Mihomo));
        reset_path(&path).unwrap();
        reset_path(&path).unwrap();
        assert_eq!(load_from_path(&path).unwrap(), None);
        assert_eq!(
            fs::read(&listener_settings).unwrap(),
            br#"{"listen_port":10909}"#
        );
    }

    #[test]
    fn setting_requires_an_installed_executable_and_preserves_existing_value() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(PREFERENCE_FILE);
        let installed = directory.path().join("xray");
        fs::write(&installed, b"test executable").unwrap();

        set_preferred_core_at_path(&path, CoreId::Xray, &installed).unwrap();
        assert_eq!(load_from_path(&path).unwrap(), Some(CoreId::Xray));

        let missing = directory.path().join("mihomo");
        let error = set_preferred_core_at_path(&path, CoreId::Mihomo, &missing).unwrap_err();
        assert!(error.to_string().contains("not installed by Proxyctl"));
        assert_eq!(load_from_path(&path).unwrap(), Some(CoreId::Xray));
    }

    #[cfg(unix)]
    #[test]
    fn saved_preference_uses_private_file_and_directory_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("private").join(PREFERENCE_FILE);
        save_to_path(&path, CoreId::Xray).unwrap();

        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn invalid_or_unknown_preference_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(PREFERENCE_FILE);

        fs::write(&path, br#"{"core":"unknown"}"#).unwrap();
        assert!(load_from_path(&path).is_err());
        fs::write(&path, b"not-json").unwrap();
        assert!(load_from_path(&path).is_err());
        fs::write(&path, br#"{"core":"xray","unexpected":true}"#).unwrap();
        assert!(load_from_path(&path).is_err());
    }
}
