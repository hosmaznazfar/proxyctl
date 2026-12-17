//! Concord Linux x86_64 glibc release asset policy.
use super::{CoreAsset, version_from_tag};
use crate::cores::archive::ArchiveFormat;

pub fn resolve(tag: &str) -> anyhow::Result<CoreAsset> {
    let version = version_from_tag(tag)?;
    // Concord's release workflow writes SemVer build metadata as a dot in asset filenames:
    // v0.1.0+3 -> concord-v0.1.0.3-x86_64-unknown-linux-gnu.tar.gz.
    let asset_version = version.replace('+', ".");
    Ok(CoreAsset {
        name: format!("concord-v{asset_version}-x86_64-unknown-linux-gnu.tar.gz"),
        format: ArchiveFormat::TarGz,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_the_glibc_x86_64_release_archive_and_preserves_build_identity() {
        let asset = resolve("v0.1.0+3").unwrap();
        assert_eq!(
            asset.name,
            "concord-v0.1.0.3-x86_64-unknown-linux-gnu.tar.gz"
        );
        assert!(matches!(asset.format, ArchiveFormat::TarGz));
    }

    #[test]
    fn rejects_non_semver_concord_release_tags() {
        assert!(resolve("latest").is_err());
    }
}
