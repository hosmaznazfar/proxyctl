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
| OpenVPN profile (`.ovpn`) | OpenVPN client profile using the `.ovpn` extension | Supported by the separate `proxy-importers` library's `ovpn` feature; not supported by the current documented Proxyctl CLI import contract |
| Application-specific formats (for example `.npvs`, `.npvt`, `.hat`, `.ehi`, `.hc`, `.tls`, `.dark`, or `.ziv`) | App-specific profile or archive | Not documented as supported by the current public Proxyctl CLI importer |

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

The separate [proxy-importers library](https://github.com/hosmaznazfar/proxy-importers) exposes a feature-selectable Rust API. Its current facade features include share links, sing-box JSON, Xray JSON, SIP008 JSON, Mihomo/Clash YAML, and OpenVPN `.ovpn` profiles. That library capability must not be read as proof that every format is already wired into the Proxyctl CLI.

The current public Proxyctl CLI contract above does not claim support for application-specific formats such as NPVS/NPVT, HTTP Injector, HTTP Custom, TLS Tunnel, Dark Tunnel, or ZIVPN. Add those formats to this table only after their importer implementation, tests, and CLI integration are present in the public source.

## Compatibility and validation

- v2rayN and Throne are useful references for share-link aliases, VMess parsing, and user-facing import diagnostics.
- Native core validation is separate from importer parsing. A source field should be marked compatible with a core only after the generated configuration is accepted by the relevant core version.
- Unsupported meaningful settings must produce a warning instead of being silently discarded.
- Diagnostics must remain secret-safe.

## Test expectations

For each supported decoder, test minimal and fully populated valid fixtures, missing required values, malformed types, unknown protocols/transports, unsupported meaningful fields, conflicting aliases, secret redaction, duplicate detection, and per-core compatibility. Use synthetic fixtures; do not commit live credentials, subscriptions, or copied personal profiles.
