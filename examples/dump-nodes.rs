use proxyctl::database::{NodeDatabase, default_database_path};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
fn main() -> anyhow::Result<()> {
    let db = NodeDatabase::open(&default_database_path()?)?;
    let records = db.list_nodes(true)?;
    let rows = records.into_iter().map(|record| json!({"id": record.id, "deleted": record.deleted_at.is_some(), "node": record.node})).collect::<Vec<_>>();
    let path = "/tmp/proxyctl-nodes-dump.json";
    std::fs::write(path, serde_json::to_vec(&rows)?)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    println!("wrote {} nodes", rows.len());
    Ok(())
}
