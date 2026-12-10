use std::{io::Read, path::Path};

use anyhow::{Context, bail};

use crate::{
    database::{AddNodeOutcome, NodeDatabase},
    parser::parse_proxy_url,
};

pub(crate) const MAX_IMPORT_FILE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct ImportSummary {
    pub added: usize,
    /// Persistent database IDs created by this import (duplicates are deliberately excluded).
    pub added_node_ids: Vec<u64>,
    pub duplicates: usize,
    pub invalid: usize,
    pub failures: Vec<ImportFailure>,
    pub warnings: Vec<ImportLineWarning>,
}

#[derive(Debug)]
pub struct ImportLineWarning {
    pub location: String,
    pub warning: super::import_warnings::ImportWarning,
}

#[derive(Debug)]
pub struct ImportFailure {
    /// Human-readable source position: line N, proxies[N], outbounds[N], or Import.
    pub location: String,
    /// Retained for line-oriented callers and existing diagnostics.
    pub line_number: usize,
    pub reason: String,
}

pub fn add_url(database_path: &Path, input: &str) -> anyhow::Result<AddNodeOutcome> {
    let node = parse_proxy_url(input)?;
    let database = NodeDatabase::open(database_path)?;
    database.add_node(&node)
}

pub fn import_file(database_path: &Path, source_path: &Path) -> anyhow::Result<ImportSummary> {
    import_file_with_options(
        database_path,
        source_path,
        &proxy_import::api::ImportOptions::default(),
    )
}

pub fn import_file_with_options(
    database_path: &Path,
    source_path: &Path,
    options: &proxy_import::api::ImportOptions,
) -> anyhow::Result<ImportSummary> {
    let file = std::fs::File::open(source_path)
        .with_context(|| format!("could not read import file {}", source_path.display()))?;
    let mut content = Vec::new();
    file.take(MAX_IMPORT_FILE_BYTES as u64 + 1)
        .read_to_end(&mut content)
        .with_context(|| format!("could not read import file {}", source_path.display()))?;
    if content.len() > MAX_IMPORT_FILE_BYTES {
        bail!("import file exceeds the 32 MiB size limit");
    }

    let name = source_path.file_name().and_then(|value| value.to_str());
    let input = proxy_import::api::ImportInput {
        name,
        bytes: &content,
    };
    let document = match proxy_import::default_registry().import(&input, options) {
        Ok(document) => document,
        Err(error) => {
            let reason = match error {
                proxy_import::api::ImportError::InvalidInput(reason)
                | proxy_import::api::ImportError::ResourceLimitExceeded(reason) => reason,
                proxy_import::api::ImportError::InvalidEncoding => "import file is not valid UTF-8 or is a binary format not supported by an enabled importer".into(),
                proxy_import::api::ImportError::UnrecognizedFormat => "import file format is not recognized or no importer for it was enabled at build time".into(),
                proxy_import::api::ImportError::PasswordRequired => "import profile is encrypted and requires a password".into(),
                proxy_import::api::ImportError::InvalidPassword => "the supplied import password could not unlock the profile".into(),
                proxy_import::api::ImportError::UnsupportedRequiredSettings => "profile contains required settings that this importer cannot preserve".into(),
            };
            let mut summary = ImportSummary {
                invalid: 1,
                ..ImportSummary::default()
            };
            summary.failures.push(ImportFailure {
                location: "Import".into(),
                line_number: 1,
                reason,
            });
            return Ok(summary);
        }
    };

    let database = NodeDatabase::open(database_path)?;
    let mut summary = ImportSummary {
        invalid: document.report.rejected_entries,
        ..ImportSummary::default()
    };
    for skipped in &document.report.skipped {
        let source_location = skipped.location.as_ref();
        let location = source_location
            .and_then(|value| value.label.clone())
            .or_else(|| source_location.and_then(|value| value.path.clone()))
            .or_else(|| {
                source_location.and_then(|value| value.entry.map(|entry| format!("line {entry}")))
            })
            .unwrap_or_else(|| "Import".into());
        summary.failures.push(ImportFailure {
            location,
            line_number: source_location.and_then(|value| value.entry).unwrap_or(1),
            reason: skipped.reason.clone(),
        });
    }
    for warning in document.report.warnings.iter().cloned() {
        let location = warning
            .location
            .as_ref()
            .and_then(|value| value.label.clone())
            .or_else(|| {
                warning
                    .location
                    .as_ref()
                    .and_then(|value| value.path.clone())
            })
            .unwrap_or_else(|| "Import".into());
        summary
            .warnings
            .push(ImportLineWarning { location, warning });
    }

    if let Some(profile) = document
        .profile
        .as_ref()
        .filter(|profile| !profile.sections.is_empty())
    {
        database.store_import_profile(document.source.clone(), profile)?;
        summary.warnings.push(ImportLineWarning {
            location: "Profile".into(),
            warning: proxy_import::report::ImportWarning {
                source: proxy_import::report::WarningSource::Conversion,
                category: proxy_import::report::WarningCategory::LossyConversion,
                severity: proxy_import::report::WarningSeverity::Info,
                message: "Profile-level settings were retained in Proxyctl's import-profile archive; active proxy behavior still uses the normalized node entries.".into(),
                developer_detail: Some("The original structured profile sections and importer provenance are persisted separately from nodes. They are retained for future profile-aware features, but are not yet applied to proxy runtime behavior.".into()),
                location: None,
                importer_id: Some("proxyctl-storage-adapter".into()),
            },
        });
    }

    for (index, node) in document.nodes.into_iter().enumerate() {
        for warning in super::import_warnings::analyze_core_compatibility(&node) {
            summary.warnings.push(ImportLineWarning {
                location: format!("profile node #{}", index + 1),
                warning,
            });
        }
        match database.add_node(&node)? {
            AddNodeOutcome::Added(id) => {
                summary.added += 1;
                summary.added_node_ids.push(id);
            }
            AddNodeOutcome::Duplicate(_) => summary.duplicates += 1,
        }
    }
    if summary.added + summary.duplicates == 0 && summary.invalid == 0 {
        summary.invalid = 1;
        summary.failures.push(ImportFailure {
            location: "Import".into(),
            line_number: 1,
            reason: "importer returned no proxy nodes or skipped-entry diagnostics".into(),
        });
    }
    Ok(summary)
}
