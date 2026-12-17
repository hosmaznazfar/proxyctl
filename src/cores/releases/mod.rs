//! Upstream-specific asset naming and archive policy.
mod concord;
mod mihomo;
mod sing_box;
mod xray;
use super::archive::ArchiveFormat;
use crate::cores::CoreId;
use semver::Version;

pub struct CoreAsset {
    pub name: String,
    pub format: ArchiveFormat,
}
pub fn resolve(core: CoreId, tag: &str) -> anyhow::Result<CoreAsset> {
    match core {
        CoreId::SingBox => sing_box::resolve(tag),
        CoreId::Xray => xray::resolve(),
        CoreId::Mihomo => mihomo::resolve(tag),
        CoreId::Concord => concord::resolve(tag),
    }
}
pub fn version_from_tag(tag: &str) -> anyhow::Result<&str> {
    let version = tag.strip_prefix('v').unwrap_or(tag);
    Version::parse(version)
        .map_err(|_| anyhow::anyhow!("upstream release tag has an unsupported version format"))?;
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::version_from_tag;

    #[test]
    fn accepts_semver_build_metadata_in_release_tags() {
        assert_eq!(version_from_tag("v0.1.0+3").unwrap(), "0.1.0+3");
        assert_eq!(
            version_from_tag("v1.2.3-alpha.1+build.7").unwrap(),
            "1.2.3-alpha.1+build.7"
        );
    }

    #[test]
    fn concord_dispatch_resolves_the_pinned_release_asset_shape() {
        let asset = super::resolve(crate::cores::CoreId::Concord, "v0.1.0+3").unwrap();
        assert_eq!(
            asset.name,
            "concord-v0.1.0.3-x86_64-unknown-linux-gnu.tar.gz"
        );
        assert!(matches!(
            asset.format,
            super::super::archive::ArchiveFormat::TarGz
        ));
    }

    #[test]
    fn rejects_non_semver_release_tags() {
        for tag in ["", "v", "latest", "v1.2", "v1.2.3+bad metadata"] {
            assert!(version_from_tag(tag).is_err(), "{tag}");
        }
    }
}
