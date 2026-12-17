//! GitHub Releases metadata access.
use super::artifact::validate_github_download_url;
use std::{io::Read, time::Duration};

use anyhow::{Context, ensure};
use semver::Version;
use serde::Deserialize;
use ureq::Agent;

const USER_AGENT: &str = concat!("proxyctl/", env!("CARGO_PKG_VERSION"));
const METADATA_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_METADATA_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReleaseChannel {
    #[default]
    Stable,
    Prerelease,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Release {
    pub tag_name: String,
    pub draft: bool,
    pub prerelease: bool,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
    pub digest: Option<String>,
    pub size: u64,
}

impl Release {
    pub fn stable(&self) -> bool {
        !self.draft && !self.prerelease
    }

    pub fn asset(&self, name: &str) -> anyhow::Result<&ReleaseAsset> {
        self.assets
            .iter()
            .find(|asset| asset.name == name)
            .with_context(|| format!("release {} has no asset named {name}", self.tag_name))
    }
}

pub fn latest_release(api_url: &str, channel: ReleaseChannel) -> anyhow::Result<Release> {
    latest_release_optional(api_url, channel)?.with_context(|| match channel {
        ReleaseChannel::Stable => "no valid stable release was found",
        ReleaseChannel::Prerelease => "no valid non-draft release was found",
    })
}

pub fn latest_release_optional(
    api_url: &str,
    channel: ReleaseChannel,
) -> anyhow::Result<Option<Release>> {
    let endpoint = url::Url::parse(api_url).context("invalid release metadata endpoint")?;
    ensure!(
        endpoint.scheme() == "https"
            && endpoint.host_str() == Some("api.github.com")
            && endpoint.path().starts_with("/repos/")
            && endpoint.query() == Some("per_page=10")
            && endpoint.fragment().is_none(),
        "release metadata endpoint must use the official GitHub Releases API"
    );

    let agent: Agent = Agent::config_builder()
        .timeout_global(Some(METADATA_TIMEOUT))
        .build()
        .into();
    let response = agent
        .get(api_url)
        .header("User-Agent", USER_AGENT)
        .header("Accept", "application/vnd.github+json")
        .call()
        .context("could not query official GitHub release metadata")?;
    // Bound metadata independently of the request deadline. Read one byte beyond
    // the limit so oversized responses are rejected rather than truncated.
    let mut body = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut body)
        .context("could not read GitHub release metadata")?;
    ensure!(
        body.len() as u64 <= MAX_METADATA_BYTES,
        "GitHub release metadata exceeds the 10 MiB safety limit"
    );
    let releases: Vec<Release> =
        serde_json::from_slice(&body).context("could not parse GitHub release metadata")?;
    let Some(release) = select_release(releases, channel) else {
        return Ok(None);
    };
    for asset in &release.assets {
        validate_github_download_url(&asset.browser_download_url)?;
    }
    Ok(Some(release))
}

fn select_release(releases: Vec<Release>, channel: ReleaseChannel) -> Option<Release> {
    let mut selected: Option<(Version, Release)> = None;
    // GitHub returns releases newest-first. SemVer deliberately ignores build metadata
    // for precedence, so retain the first release when two tags differ only by build metadata.
    for release in releases {
        let eligible = match channel {
            ReleaseChannel::Stable => release.stable(),
            ReleaseChannel::Prerelease => !release.draft,
        };
        if !eligible {
            continue;
        }
        let version = release
            .tag_name
            .strip_prefix('v')
            .unwrap_or(&release.tag_name);
        let Ok(version) = Version::parse(version) else {
            continue;
        };
        if selected
            .as_ref()
            .is_none_or(|(best, _)| version.cmp(best).is_gt())
        {
            selected = Some((version, release));
        }
    }
    selected.map(|(_, release)| release)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str, draft: bool, prerelease: bool) -> Release {
        Release {
            tag_name: tag.to_owned(),
            draft,
            prerelease,
            assets: Vec::new(),
        }
    }

    #[test]
    fn empty_repository_release_list_is_a_normal_no_update_state() {
        assert!(select_release(Vec::new(), ReleaseChannel::Stable).is_none());
        assert!(select_release(Vec::new(), ReleaseChannel::Prerelease).is_none());
    }

    #[test]
    fn stable_is_the_default_release_channel() {
        let selected = select_release(
            vec![
                release("v1.15.0-alpha.13", false, true),
                release("v1.14.4", false, false),
                release("v1.16.0", true, false),
            ],
            ReleaseChannel::Stable,
        )
        .unwrap();
        assert_eq!(selected.tag_name, "v1.14.4");
    }

    #[test]
    fn prerelease_channel_can_select_a_newer_prerelease() {
        let selected = select_release(
            vec![
                release("v1.15.0-alpha.13", false, true),
                release("v1.14.4", false, false),
            ],
            ReleaseChannel::Prerelease,
        )
        .unwrap();
        assert_eq!(selected.tag_name, "v1.15.0-alpha.13");
    }

    #[test]
    fn equal_semver_builds_keep_the_newest_release_api_entry() {
        let selected = select_release(
            vec![
                release("v0.1.0+3", false, false),
                release("v0.1.0+2", false, false),
            ],
            ReleaseChannel::Stable,
        )
        .unwrap();
        assert_eq!(selected.tag_name, "v0.1.0+3");
    }

    #[test]
    fn drafts_are_never_selected() {
        assert!(
            select_release(
                vec![release("v2.0.0", true, false)],
                ReleaseChannel::Prerelease,
            )
            .is_none()
        );
    }
}
