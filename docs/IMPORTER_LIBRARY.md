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

## Repository and dependency arrangement

The importer workspace is maintained separately at [hosmaznazfar/proxy-importers](https://github.com/hosmaznazfar/proxy-importers). Proxyctl currently consumes it through the sibling path dependency `../proxy-importers/crates/proxy-import`, which is convenient for coordinated local development and requires both repositories to be checked out side by side. This is a build-time Rust dependency, not a separate runtime service.

The source integration is complete: Proxyctl's import service constructs the shared `ImportInput`, calls the shared registry, and translates the returned document/report into Proxyctl's persistence and CLI behavior. Parser ownership remains in the importer workspace; do not reintroduce duplicate format parsers in Proxyctl. The repositories are versioned and maintained independently.

## Enabled importer families

The default `import-default` feature enables share links, sing-box, Xray, SIP008, Mihomo, OpenVPN, WireGuard, AmneziaWG and the bounded mobile importer families. Individual features remain available for minimal builds. Mobile extension recognition does not imply support for every encrypted export: NPVS creator-passphrase paths and a documented legacy NPVT container are implemented, while other NPVS unlock methods, newer subscription framing, protected/device-bound exports and some app-specific settings remain partial or unsupported. Proxyctl prompts for recognized NPVS creator passwords without echoing them or placing them in command arguments. Consult the importer workspace `docs/FORMAT_STATUS.md` for exact generation-level support.

Real-world compatibility is being hardened against the user's v2rayN and Throne test set. Approximately 95% of tested importer files succeeded in that sample. Remaining work is focused on NPVS/NPVT edge cases, broader real-world .ovpn verification, and individual failing fixtures—not on redesigning the library integration.

## Profile-level persistence boundary

The shared importer returns an optional `ImportedProfile` for settings that belong to the whole source profile rather than an individual node. Proxyctl stores these structured sections separately in the redb `imported_profiles` table, with stable archive IDs, timestamps, and importer provenance. Schema version 4 introduces this archive without altering normalized node records. The archive can be listed and inspected from the CLI (`proxyctl profiles`, `proxyctl profiles <ID>`) or enumerated through the database API (`list_import_profiles`). Profile settings are retained, not yet interpreted or applied to active runtime configuration. The adapter emits an informational `LossyConversion`-category warning to make that runtime boundary explicit. This archive is a preservation step, not a claim of fully effective or lossless runtime support.


### Archived profile management

Use `proxyctl profiles` to list archived profile-level source metadata and `proxyctl profiles <ID>` to inspect a record. `proxyctl profiles --delete <ID>` permanently removes that archive record only; normalized proxy nodes produced by importing it are left intact.
