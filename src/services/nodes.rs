//! Node-management use cases.

use std::path::Path;

use anyhow::Context;

use crate::database::{NodeDatabase, NodeRecord};

pub(crate) use super::import::add_url;
pub use super::import::import_file;
pub(crate) use super::import::import_file_with_options;

pub fn list_nodes(database_path: &Path, include_deleted: bool) -> anyhow::Result<Vec<NodeRecord>> {
    NodeDatabase::open(database_path)?.list_nodes(include_deleted)
}

pub fn get_node(path: &Path, id: u64) -> anyhow::Result<Option<NodeRecord>> {
    NodeDatabase::open(path)?.get_node(id)
}

/// Return the current one-based display position for an active persistent node ID.
pub fn active_display_number(path: &Path, id: u64) -> anyhow::Result<Option<usize>> {
    Ok(NodeDatabase::open(path)?
        .list_nodes(false)?
        .iter()
        .position(|record| record.id == id)
        .map(|index| index + 1))
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BatchNodeSummary {
    pub changed: Vec<u64>,
    pub missing: Vec<u64>,
    pub unchanged: Vec<u64>,
}

pub fn resolve_node_selection(
    path: &Path,
    selection: &super::node_selection::NodeSelection,
    include_deleted: bool,
) -> anyhow::Result<Vec<u64>> {
    let database = NodeDatabase::open(path)?;
    match selection {
        super::node_selection::NodeSelection::All => Ok(database
            .list_nodes(true)?
            .into_iter()
            .filter(|record| record.is_deleted() == include_deleted)
            .map(|record| record.id)
            .collect()),
        // Both active and deleted selectors are one-based positions in their
        // respective lists. Persistent IDs never escape this resolution boundary.
        super::node_selection::NodeSelection::Ids(positions) => {
            let records = database.list_nodes(include_deleted)?;
            let selected = if include_deleted {
                records
                    .into_iter()
                    .filter(NodeRecord::is_deleted)
                    .collect::<Vec<_>>()
            } else {
                records
            };
            positions
                .iter()
                .map(|position| {
                    let index = usize::try_from(*position - 1)
                        .map_err(|_| anyhow::anyhow!("node number {position} is out of range"))?;
                    selected.get(index).map(|record| record.id).ok_or_else(|| {
                        anyhow::anyhow!(
                            "node number {position} does not exist; there are {} {} node(s)",
                            selected.len(),
                            if include_deleted { "deleted" } else { "active" }
                        )
                    })
                })
                .collect()
        }
    }
}

pub fn remove_nodes(path: &Path, ids: &[u64]) -> anyhow::Result<BatchNodeSummary> {
    let database = NodeDatabase::open(path)?;
    let mut summary = BatchNodeSummary::default();
    for id in ids {
        match database.get_node(*id)? {
            None => summary.missing.push(*id),
            Some(record) if record.is_deleted() => summary.unchanged.push(*id),
            Some(_) if database.soft_delete(*id)? => summary.changed.push(*id),
            Some(_) => summary.unchanged.push(*id),
        }
    }
    Ok(summary)
}

/// Permanently purge soft-deleted nodes whose deletion age meets the requested duration.
pub fn purge_deleted_nodes(
    path: &Path,
    older_than: &str,
    apply: bool,
) -> anyhow::Result<crate::database::PurgeSummary> {
    let age_seconds = parse_age_seconds(older_than)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let cutoff = now.saturating_sub(age_seconds);
    NodeDatabase::open(path)?.purge_deleted_nodes(cutoff, apply)
}

/// Permanently purge only the specified IDs, and only if they are already soft-deleted.
pub fn purge_deleted_node_ids(
    path: &Path,
    ids: &[u64],
    apply: bool,
) -> anyhow::Result<crate::database::PurgeSummary> {
    let ids = ids
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    NodeDatabase::open(path)?.purge_deleted_node_ids(&ids, apply)
}

fn parse_age_seconds(value: &str) -> anyhow::Result<u64> {
    let split = value
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(value.len());
    let (digits, unit) = value.split_at(split);
    anyhow::ensure!(
        !digits.is_empty(),
        "age must be a non-negative duration such as 30d or 0s"
    );
    let amount = digits.parse::<u64>()?;
    let multiplier = match unit {
        "d" => 86_400,
        "h" => 3_600,
        "m" => 60,
        "s" => 1,
        _ => {
            anyhow::bail!("unsupported age '{value}'; use a duration such as 30d, 12h, 45m, or 0s")
        }
    };
    amount
        .checked_mul(multiplier)
        .context("age duration is too large")
}

/// Soft-delete persistent IDs while protecting the active loopback node.
/// Refuses all retirement during native TUN sessions/handoffs.
pub fn retire_nodes(path: &Path, ids: &[u64]) -> anyhow::Result<BatchNodeSummary> {
    let protected = crate::services::activation::active_node_id()?;
    let eligible = ids
        .iter()
        .copied()
        .filter(|id| Some(*id) != protected)
        .collect::<Vec<_>>();
    let mut summary = remove_nodes(path, &eligible)?;
    if let Some(active) = protected.filter(|id| ids.contains(id)) {
        summary.unchanged.push(active);
    }
    Ok(summary)
}

pub fn restore_nodes(path: &Path, ids: &[u64]) -> anyhow::Result<BatchNodeSummary> {
    let database = NodeDatabase::open(path)?;
    let mut summary = BatchNodeSummary::default();
    for id in ids {
        match database.get_node(*id)? {
            None => summary.missing.push(*id),
            Some(record) if !record.is_deleted() => summary.unchanged.push(*id),
            Some(_) if database.restore(*id)? => summary.changed.push(*id),
            Some(_) => summary.unchanged.push(*id),
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::import::MAX_IMPORT_FILE_BYTES;
    #[cfg(feature = "import-share-link")]
    use crate::database::AddNodeOutcome;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn purge_age_parser_accepts_seconds_minutes_hours_and_days() {
        assert_eq!(parse_age_seconds("30d").unwrap(), 2_592_000);
        assert_eq!(parse_age_seconds("12h").unwrap(), 43_200);
        assert_eq!(parse_age_seconds("45m").unwrap(), 2_700);
        assert_eq!(parse_age_seconds("0s").unwrap(), 0);
        assert!(parse_age_seconds("yesterday").is_err());
        assert!(parse_age_seconds("2w").is_err());
    }

    #[test]
    fn rejects_import_files_over_the_size_limit() {
        let directory = tempdir().unwrap();
        let source = directory.path().join("oversized.txt");
        let database = directory.path().join("proxyctl.redb");
        fs::write(&source, vec![b'x'; MAX_IMPORT_FILE_BYTES + 1]).unwrap();
        let error = import_file(&database, &source).unwrap_err();
        assert!(error.to_string().contains("32 MiB size limit"));
    }

    #[cfg(feature = "import-sing-box")]
    #[test]
    fn reports_structured_json_resource_limit_without_raw_source() {
        let directory = tempdir().unwrap();
        let source = directory.path().join("too-many.json");
        let database = directory.path().join("proxyctl.redb");
        let json = format!(
            "{{\"outbounds\":[{}]}}",
            vec!["{}"; proxy_import::structured::MAX_OUTBOUND_ENTRIES + 1].join(",")
        );
        fs::write(&source, json).unwrap();
        let summary = import_file(&database, &source).unwrap();
        assert_eq!(summary.invalid, 1);
        assert_eq!(
            summary.failures[0].reason,
            "structured profile exceeds importer resource limits"
        );
    }

    #[cfg(feature = "import-mihomo")]
    #[test]
    fn imports_mihomo_yaml_with_comments_and_document_marker() {
        let directory = tempdir().unwrap();
        let source = directory.path().join("profile.yaml");
        let database = directory.path().join("proxyctl.redb");
        let contents = "\u{feff}# generated profile\n---\nproxies:\n  - type: vless\n    server: edge.invalid\n    port: 443\n    uuid: synthetic\n";
        fs::write(&source, contents).unwrap();

        let summary = import_file(&database, &source).unwrap();

        assert_eq!(summary.added, 1);
        assert_eq!(summary.invalid, 0);
    }

    #[cfg(feature = "import-mihomo")]
    #[test]
    fn imports_base64_mihomo_yaml_subscription() {
        use base64::Engine as _;
        let directory = tempdir().unwrap();
        let source = directory.path().join("subscription.txt");
        let database = directory.path().join("proxyctl.redb");
        let yaml = "proxies:\n  - type: vless\n    server: edge.invalid\n    port: 443\n    uuid: synthetic\n";
        let encoded = base64::engine::general_purpose::STANDARD.encode(yaml);
        fs::write(&source, encoded).unwrap();

        let summary = import_file(&database, &source).unwrap();

        assert_eq!(summary.added, 1);
        assert_eq!(summary.invalid, 0);
    }

    #[cfg(feature = "import-share-link")]
    #[test]
    fn imports_valid_lines_and_preserves_source_file() {
        let directory = tempdir().unwrap();
        let source = directory.path().join("nodes.txt");
        let database = directory.path().join("proxyctl.redb");
        let contents = concat!(
            "# proxy list\n",
            "\n",
            "vless://uuid@example.com:443?security=tls\n",
            "not-a-proxy-url\n",
            "vless://uuid@example.com:443?security=tls\n"
        );
        fs::write(&source, contents).unwrap();

        let summary = import_file(&database, &source).unwrap();

        assert_eq!(summary.added, 1);
        assert_eq!(summary.duplicates, 1);
        assert_eq!(summary.invalid, 1);
        assert_eq!(summary.failures[0].line_number, 4);
        assert_eq!(fs::read_to_string(source).unwrap(), contents);
    }

    #[cfg(feature = "import-mihomo")]
    #[test]
    fn imports_mihomo_yaml_and_reports_skipped_entries_without_echoing_credentials() {
        let directory = tempdir().unwrap();
        let source = directory.path().join("profile.yaml");
        let database = directory.path().join("proxyctl.redb");
        let contents = concat!(
            "proxies:\n",
            "  - name: imported\n",
            "    type: vless\n",
            "    server: edge.invalid\n",
            "    port: 443\n",
            "    uuid: synthetic-uuid\n",
            "  - name: unsupported\n",
            "    type: direct\n",
            "    password: must-not-appear\n",
            "  - type: trojan\n",
            "    server: edge.invalid\n",
            "    port: 443\n"
        );
        fs::write(&source, contents).unwrap();

        let summary = import_file(&database, &source).unwrap();

        assert_eq!(summary.added, 1);
        assert_eq!(summary.duplicates, 0);
        assert_eq!(summary.invalid, 2);
        assert_eq!(summary.failures.len(), 2);
        assert_eq!(summary.failures[0].line_number, 2);
        assert_eq!(
            summary.failures[0].reason,
            "proxy protocol is not supported"
        );
        assert_eq!(summary.failures[1].line_number, 3);
        let diagnostics = format!(
            "{:?}",
            summary
                .failures
                .iter()
                .map(|f| &f.reason)
                .collect::<Vec<_>>()
        );
        assert!(!diagnostics.contains("must-not-appear"));
        assert_eq!(list_nodes(&database, false).unwrap().len(), 1);
    }

    #[cfg(any(
        feature = "import-sing-box",
        feature = "import-xray",
        feature = "import-sip008"
    ))]
    #[test]
    fn imports_json_profile_and_reports_skipped_outbounds() {
        let directory = tempdir().unwrap();
        let source = directory.path().join("profile.json");
        let database = directory.path().join("proxyctl.redb");
        let contents = r#"{"outbounds":[{"type":"vless","server":"edge.invalid","server_port":443,"uuid":"synthetic"},{"type":"direct"},{"type":"trojan","settings":{}}]}"#;
        fs::write(&source, contents).unwrap();

        let summary = import_file(&database, &source).unwrap();

        assert_eq!(summary.added, 1);
        assert_eq!(summary.invalid, 2);
        assert_eq!(summary.failures.len(), 2);
        assert_eq!(summary.failures[0].line_number, 2);
        assert_eq!(summary.failures[1].line_number, 3);
        assert_eq!(list_nodes(&database, false).unwrap().len(), 1);
    }

    #[cfg(feature = "import-share-link")]
    #[test]
    fn batch_remove_and_restore_preserve_records_and_report_missing_ids() {
        let directory = tempdir().unwrap();
        let database = directory.path().join("proxyctl.redb");
        let first = add_url(&database, "vless://uuid@one.example:443").unwrap();
        let second = add_url(&database, "vless://uuid@two.example:443").unwrap();
        assert_eq!(first, AddNodeOutcome::Added(1));
        assert_eq!(second, AddNodeOutcome::Added(2));

        let removed = remove_nodes(&database, &[1, 2, 99]).unwrap();
        assert_eq!(removed.changed, vec![1, 2]);
        assert_eq!(removed.missing, vec![99]);
        assert!(removed.unchanged.is_empty());

        let restored = restore_nodes(&database, &[1, 2, 99]).unwrap();
        assert_eq!(restored.changed, vec![1, 2]);
        assert_eq!(restored.missing, vec![99]);
        assert!(restored.unchanged.is_empty());

        let repeated = restore_nodes(&database, &[1, 2]).unwrap();
        assert!(repeated.changed.is_empty());
        assert_eq!(repeated.unchanged, vec![1, 2]);
    }

    #[cfg(feature = "import-share-link")]
    #[test]
    fn display_numbers_compact_after_remove_and_new_nodes_keep_existing_records_stable() {
        let directory = tempdir().unwrap();
        let database = directory.path().join("proxyctl.redb");
        for host in ["one", "two", "three"] {
            add_url(&database, &format!("vless://uuid@{host}.example:443")).unwrap();
        }

        let selection = super::super::node_selection::NodeSelection::Ids(vec![2]);
        let removed_id = resolve_node_selection(&database, &selection, false).unwrap();
        assert_eq!(removed_id, vec![2]);
        remove_nodes(&database, &removed_id).unwrap();

        assert_eq!(
            resolve_node_selection(&database, &selection, false).unwrap(),
            vec![3]
        );
        assert_eq!(
            add_url(&database, "vless://uuid@four.example:443").unwrap(),
            AddNodeOutcome::Added(4)
        );
        let third_position = super::super::node_selection::NodeSelection::Ids(vec![3]);
        assert_eq!(
            resolve_node_selection(&database, &third_position, false).unwrap(),
            vec![4]
        );

        // Deleted-list position 1 resolves to the old stable record ID 2 and appends it.
        let deleted_position = super::super::node_selection::NodeSelection::Ids(vec![1]);
        let restore_id = resolve_node_selection(&database, &deleted_position, true).unwrap();
        assert_eq!(restore_id, vec![2]);
        restore_nodes(&database, &restore_id).unwrap();
        let fourth_position = super::super::node_selection::NodeSelection::Ids(vec![4]);
        assert_eq!(
            resolve_node_selection(&database, &fourth_position, false).unwrap(),
            vec![2]
        );
        let active = list_nodes(&database, false).unwrap();
        assert_eq!(
            active.iter().map(|record| record.id).collect::<Vec<_>>(),
            vec![1, 3, 4, 2]
        );
    }

    #[cfg(feature = "import-share-link")]
    #[test]
    fn add_url_reports_duplicate_records() {
        let directory = tempdir().unwrap();
        let database = directory.path().join("proxyctl.redb");
        let url = "vless://uuid@example.com:443";

        assert_eq!(add_url(&database, url).unwrap(), AddNodeOutcome::Added(1));
        assert_eq!(
            add_url(&database, url).unwrap(),
            AddNodeOutcome::Duplicate(1)
        );
    }
    #[cfg(feature = "import-wireguard")]
    #[test]
    fn imports_wireguard_configuration_through_shared_importer() {
        let directory = tempdir().unwrap();
        let source = directory.path().join("client.conf");
        let database = directory.path().join("proxyctl.redb");
        let config = concat!(
            "[Interface]\n",
            "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
            "Address = 10.0.0.2/32\n",
            "DNS = 1.1.1.1\n\n",
            "[Peer]\n",
            "PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
            "AllowedIPs = 0.0.0.0/0, ::/0\n",
            "Endpoint = wg.example.invalid:51820\n"
        );
        fs::write(&source, config).unwrap();
        let summary = import_file(&database, &source).unwrap();
        assert_eq!(summary.added, 1);
        assert_eq!(summary.invalid, 0);
        let nodes = list_nodes(&database, false).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(
            nodes[0].node.protocol,
            proxy_import::model::Protocol::WireGuard
        );
        assert!(
            summary
                .warnings
                .iter()
                .any(|warning| warning.warning.category
                    == proxy_import::report::WarningCategory::LossyConversion
                    && warning.location == "Profile")
        );
    }

    #[cfg(feature = "import-mobile-cleartext")]
    #[test]
    fn imports_mobile_cleartext_uri_and_rejects_opaque_encrypted_export_safely() {
        let directory = tempdir().unwrap();
        let source = directory.path().join("clear.hc");
        let database = directory.path().join("proxyctl.redb");
        fs::write(
            &source,
            "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=tls\n",
        )
        .unwrap();
        let summary = import_file(&database, &source).unwrap();
        assert_eq!(summary.added, 1);
        assert_eq!(summary.invalid, 0);

        let locked = directory.path().join("locked.npvs");
        let header = serde_json::json!({
            "passphrase": {
                "kdf": "pbkdf2-hmac-sha256",
                "iters": 1000,
                "salt": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [1u8; 16]),
                "wrap": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [2u8; 60])
            }
        }).to_string();
        let mut locked_bytes = b"NPVS\x01".to_vec();
        locked_bytes.extend((header.len() as u32).to_be_bytes());
        locked_bytes.extend(header.as_bytes());
        fs::write(&locked, locked_bytes).unwrap();
        let summary = import_file(&database, &locked).unwrap();
        assert_eq!(summary.added, 0);
        assert_eq!(summary.invalid, 1);
        assert_eq!(
            summary.failures[0].reason,
            "import profile is encrypted and requires a password"
        );

        // Known encrypted mobile families should explain the actual blocker
        // instead of collapsing into a generic "unrecognized format" error.
        for (extension, expected) in [
            ("npv4", "NPV Tunnel"),
            ("inpv", "NPV Tunnel"),
            ("tls", "TLS Tunnel"),
            ("dark", "DARK TUNNEL VPN"),
            ("drak", "DARK TUNNEL VPN"),
            ("dt", "DARK TUNNEL VPN"),
            ("ziv", "ZIVPN"),
        ] {
            let opaque = directory.path().join(format!("opaque.{extension}"));
            fs::write(&opaque, b"opaque encrypted payload").unwrap();
            let summary = import_file(&database, &opaque).unwrap();
            assert_eq!(summary.added, 0, "{extension}");
            assert_eq!(summary.invalid, 1, "{extension}");
            assert!(
                summary.failures[0].reason.contains(expected),
                "{extension}: {}",
                summary.failures[0].reason
            );
        }

        let npvtsub = directory.path().join("legacy.npvt");
        fs::write(&npvtsub, b"NPVTSUB1\nlegacy").unwrap();
        let summary = import_file(&database, &npvtsub).unwrap();
        assert_eq!(summary.invalid, 1);
        assert!(summary.failures[0].reason.contains("NPVTSUB1"));
    }
    #[cfg(feature = "import-mobile-cleartext")]
    #[test]
    fn imports_napsternetv_npvo1_and_archives_profile_metadata() {
        use base64::Engine as _;
        let encode = |value: &str| {
            format!(
                "npvs1:{}",
                base64::engine::general_purpose::STANDARD.encode(value)
            )
        };
        let profile = serde_json::json!({
            "configType": 5,
            "server": encode("edge.example"),
            "serverPort": encode("443"),
            "password": encode("f47ac10b-58cc-4372-a567-0e02b2c3d4e5"),
            "network": encode("ws"),
            "security": encode("tls"),
            "host": encode("cdn.example"),
            "path": encode("/ws"),
            "remarks": encode("NPVO fixture")
        });
        let contents = format!(
            "NPVO1\n{}",
            serde_json::json!({"configs":[{"name":"NPVO fixture","v2rayProfile":profile}]})
        );
        let directory = tempdir().unwrap();
        let source = directory.path().join("open.npvs");
        let database = directory.path().join("proxyctl.redb");
        fs::write(&source, contents).unwrap();

        let summary = import_file(&database, &source).unwrap();
        assert_eq!(summary.added, 1);
        assert_eq!(summary.invalid, 0);
        assert!(summary.warnings.iter().any(|warning| {
            warning.warning.category
                == super::super::import_warnings::ImportWarningCategory::LossyConversion
                && warning
                    .warning
                    .message
                    .contains("retained in Proxyctl's import-profile archive")
        }));
        let archived = NodeDatabase::open(&database)
            .unwrap()
            .list_import_profiles()
            .unwrap();
        assert_eq!(archived.len(), 1);
        assert_eq!(archived[0].profile.format, "napsternetv-npvo1");
        assert!(!archived[0].profile.sections.is_empty());
        let nodes = list_nodes(&database, false).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].node.protocol, proxy_import::model::Protocol::Vless);
    }
}
