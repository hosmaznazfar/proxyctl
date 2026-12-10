#![cfg(feature = "import-ovpn")]

use std::fs;

use proxyctl::services::nodes::{import_file, list_nodes};
use tempfile::tempdir;

#[test]
fn openvpn_only_build_imports_inline_client_profile() {
    let directory = tempdir().unwrap();
    let source = directory.path().join("client.ovpn");
    let database = directory.path().join("proxyctl.redb");
    let profile = r#"client
proto udp
remote vpn.fixture.invalid 1194 udp
<ca>
-----BEGIN CERTIFICATE-----
synthetic-ca
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
synthetic-cert
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
synthetic-key
-----END PRIVATE KEY-----
</key>
"#;
    fs::write(&source, profile).unwrap();
    let summary = import_file(&database, &source).unwrap();
    assert_eq!(summary.added, 1);
    assert_eq!(summary.invalid, 0);
    let nodes = list_nodes(&database, false).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].node.server, "vpn.fixture.invalid");
}
