# Import formats and file support

This page describes the formats currently documented for the public `proxyctl import FILE` command. It distinguishes individual share links, text subscriptions, and structured configuration files. A parser accepting a format does not mean every imported setting can be represented by every proxy core.

## Supported input types

| Input / file type | Content expected | Current documented support |
|---|---|---|
| Plain text (`.txt`, or another text filename) | One supported proxy URI per line | Supported |
| Base64 text subscription | Base64-encoded UTF-8 text that decodes clearly to a URL list, JSON profile, or Mihomo YAML document | Conservative decoding supported |
| sing-box JSON (`.json`) | A configuration containing `outbounds[]` | Supported for recognized proxy outbound types |
| Xray JSON (`.json`) | A configuration containing `outbounds[]` and recognized protocol settings | Supported for recognized proxy outbound protocols |
| Mihomo / Clash YAML (`.yaml`, `.yml`) | A configuration containing `proxies:` | Supported for recognized proxy entries |
| OpenVPN profile (`.ovpn`) | OpenVPN client profile | Integrated through the shared library's `ovpn` feature; broader real-world fixture and core validation remains |
| WireGuard / AmneziaWG (`.conf`) | Standard configuration | Integrated through shared importer features; WGTunnel encrypted app bundles are not supported |
| NapsternetV (`.nvpm`, `.nvpt`, `.npvs`, `.npvt`) | App-specific profile/container | Common `.nvpm` / `.nvpt` cases have broad practical coverage; `.npvs` / `.npvt` retain generation- and unlock-specific limitations |
| Other mobile formats (`.hat`, `.ehi`, `.hc`, `.tls`, `.dark`, `.ziv`) | App-specific profile/archive | Selected cleartext or unlocked variants are implemented; coverage is partial and format-specific |

File extensions are hints, not proof of format. The importer should identify structured content from its contents; renaming an unsupported file does not convert it into a supported format.

## Share-link schemes

The current Proxyctl import-format contract documents these URI schemes:

| Scheme | Status |
|---|---|
| VLESS | Supported |
| VMess (Base64 JSON payload) | Supported |
| Trojan | Supported |
| Shadowsocks SIP002 | Supported |
| Hysteria2 / `hy2` | Supported |
| Other share-link schemes | Not currently documented as supported |

The parser preserves repeated URI query parameters and structured VMess JSON option values. A successfully parsed node is not automatically compatible with every target core.

## Structured profiles

- **sing-box JSON:** recognized proxy outbounds are extracted from `outbounds[]`.
- **Xray JSON:** recognized proxy outbounds and protocol settings are extracted from `outbounds[]`.
- **Mihomo / Clash YAML:** recognized entries are extracted from `proxies[]`.
- **Base64 subscriptions:** decoded only when the payload clearly resembles a supported URL list, JSON profile, or Mihomo YAML document. Unclear payloads are not guessed.

Mihomo YAML detection tolerates a UTF-8 BOM, a YAML document-start marker, and leading comments or blank lines. Unsupported or malformed entries are reported individually with one-based positions inside `proxies[]`. Diagnostics must not echo source values.

## Important boundaries

The structured-profile import scope is proxy endpoint extraction. Routing rules, DNS policy, inbounds, listeners, selectors, groups, health checks, providers, and profile-level policy are not standalone node connection settings. They must be reported as profile-level or out-of-scope data rather than silently presented as imported nodes.

Importer support and core support are separate questions. A node may be valid source data but unsupported by one target core. Keep the node when parsing succeeds and report per-core compatibility separately.

## Import result behavior

A batch import must handle each record independently:

- A malformed entry must not prevent unrelated valid entries from being imported.
- The summary must distinguish added, duplicate, invalid, and warning counts.
- Warnings must identify unsupported or lossy settings without exposing UUIDs, passwords, private keys, subscription URLs, or raw source fragments.
- Original source files are read-only.

## Library versus CLI support

The separate [proxy-importers library](https://github.com/hosmaznazfar/proxy-importers) exposes the feature-selectable Rust API used by Proxyctl. Proxyctl's import service delegates to this library's registry; format support is controlled by features enabled in the consuming build. This integration is complete, while individual format compatibility remains subject to the limitations documented here.

The importer-library integration is complete in the current Proxyctl source: the import service delegates to the shared registry and maps its structured report into Proxyctl's import result. Format-level coverage is not uniform: selected mobile variants are implemented, while protected/encrypted generations and some app-specific settings remain partial. In the user's real-world test set, approximately 95% of tested importer files imported successfully; this is an observed result for that sample, not a universal compatibility guarantee.

Known follow-up areas include NPVS/NPVT generation and unlock variants, broader end-to-end .ovpn validation, and individual files in the remaining failure set. For NapsternetV, NPVS creator-passphrase paths and a documented legacy NPVT container have implementations, but this does not establish support for every generation, key method, or genuine device-produced export. See the library's [format status](https://github.com/hosmaznazfar/proxy-importers/blob/main/docs/FORMAT_STATUS.md) for precise limitations.

## Compatibility and validation

- v2rayN and Throne are useful references for share-link aliases, VMess parsing, and user-facing import diagnostics.
- Native core validation is separate from importer parsing. A source field should be marked compatible with a core only after the generated configuration is accepted by the relevant core version.
- Unsupported meaningful settings must produce a warning instead of being silently discarded.
- Diagnostics must remain secret-safe.

## Test expectations

For each supported decoder, test minimal and fully populated valid fixtures, missing required values, malformed types, unknown protocols/transports, unsupported meaningful fields, conflicting aliases, secret redaction, duplicate detection, and per-core compatibility. Use synthetic fixtures; do not commit live credentials, subscriptions, or copied personal profiles.
