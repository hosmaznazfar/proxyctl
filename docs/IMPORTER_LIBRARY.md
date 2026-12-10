# Importer library integration

Proxyctl's import parser implementation has been extracted to the sibling repository `~/Projects/Rust/proxy-importers`. That workspace is a reusable Rust library ecosystem, not a separate runtime application.

## Responsibilities

| Component | Responsibility |
|---|---|
| `proxy-import-model` | Shared node and profile model |
| `proxy-import-api` | Importer trait, input/options, document and safe errors |
| `proxy-import-report` | Structured warnings, severities, locations, skipped entries and security analysis |
| `proxy-import-core` | Explicit registration, detection ranking, dispatch and optional Base64 subscription decoding |
| Format crates | Format-specific parsing and normalization |
| `proxy-import` | Feature-selectable facade and default registry |
| Proxyctl import service (`services/import.rs`) | Bounded file reading, shared registry invocation, report translation, core-compatibility analysis and normalized-node persistence |
| Proxyctl node service (`services/nodes.rs`) | Node listing, selection, editing and lifecycle operations |

## Build selection

```sh
cargo build --release
cargo build --release --no-default-features --features import-ovpn,import-wireguard,import-amneziawg,import-mobile-cleartext
cargo build --release --no-default-features --features 'import-share-link,import-mihomo'
```

Only enabled format crates are included in the consuming binary. The facade uses explicit compile-time registration; there is no dynamic plugin loading or runtime discovery.

## Warning contract

Importers return one `ImportReport`. A single `ImportWarning` record supplies both normal and developer presentation. It carries typed source, category, severity, safe user-facing message, optional redacted developer detail, source location and importer ID. Importer/security findings and Proxyctl's core-compatibility findings are merged into the same report contract. Developer detail must never contain secret values.

## Local dependency caveat

During extraction, Proxyctl's manifest points to `../proxy-importers/crates/proxy-import`. This is a local development dependency only. The importer repository is private and its current changes remain uncommitted and unpushed. A pinned Git dependency is the intended distributable configuration; the local path dependency remains in place for validation until Git authentication can be configured for this environment. No commit or push was performed by this work.

## Enabled importer families

The default `import-default` feature now enables share links, sing-box, Xray, SIP008, Mihomo, OpenVPN, WireGuard, AmneziaWG and the bounded mobile cleartext importer. The corresponding individual features remain available for minimal builds. Mobile extension recognition does not imply support for every encrypted app export; NapsternetV creator-passphrase NPVS Gen-1/Gen-2 are supported, while AppKey/recipient-key and other mobile formats remain partial. Proxyctl prompts for the recognized NPVS creator password without echoing it or placing it in command arguments. Consult the importer workspace `docs/FORMAT_STATUS.md` for exact generation-level support.

## Profile-level persistence boundary

The shared importer returns an optional `ImportedProfile` for settings that belong to the whole source profile rather than an individual node. Proxyctl stores these structured sections separately in the redb `imported_profiles` table, with stable archive IDs, timestamps, and importer provenance. Schema version 4 introduces this archive without altering normalized node records. The archive can be listed and inspected from the CLI (`proxyctl profiles`, `proxyctl profiles <ID>`) or enumerated through the database API (`list_import_profiles`). Profile settings are retained, not yet interpreted or applied to active runtime configuration. The adapter emits an informational `LossyConversion`-category warning to make that runtime boundary explicit. This archive is a preservation step, not a claim of fully effective or lossless runtime support.


### Archived profile management

Use `proxyctl profiles` to list archived profile-level source metadata and `proxyctl profiles <ID>` to inspect a record. `proxyctl profiles --delete <ID>` permanently removes that archive record only; normalized proxy nodes produced by importing it are left intact.
