# Import compatibility comparison

**Checked:** 2026-11-30
**Reference projects:** Throne (throneproj/Throne, dev), v2rayN (2dust/v2rayN, master), and Mihomo-based clients: Clash Party (mihomo-party-org/clash-party, smart_core) plus Clash Verge Rev (clash-verge-rev/clash-verge-rev, dev).

This comparison is about **importing profiles into Proxyctl's node model**, not whether a proxy core can run a protocol. The parser code now resides in the separate reusable importer workspace; this comparison describes its current formats and the remaining product-level fidelity gaps. The reference clients have different persistence models: several can retain an entire native configuration, while Proxyctl currently extracts standalone proxy nodes into ProxyNode.

## Importer implementation boundary

The parser implementation is now extracted into the separate `proxy-importers` Rust workspace at `~/Projects/Rust/proxy-importers`. Proxyctl consumes the feature-selectable `proxy-import` facade and keeps only CLI/storage/core-specific behavior. The library is intended for any Rust consumer; it has no dependency on Proxyctl. Its shared model includes both standalone nodes and a profile-level container, although the current decoders still extract node records rather than preserving full routing/DNS/profile policy.

Proxyctl build features: `import-share-link`, `import-sing-box`, `import-xray`, `import-sip008`, `import-mihomo`, and `import-ovpn`. Build only OpenVPN with `cargo build --release --no-default-features --features import-ovpn`. The default feature `import-default` includes the current importer set. See `docs/IMPORT_FORMATS.md` and the `FEATURES.md` document in the sibling `proxy-importers` repository.

Import warnings are part of the shared library API. One structured `ImportWarning` includes typed source/category/severity, safe human text, optional redacted developer detail, location and importer identity. Proxyctl contributes core-compatibility findings to the same report.

## Executive result

Proxyctl does **not** yet match the import coverage of any reference client. It currently models twenty-nine protocols and a bounded subset of their native configuration fields. It is not a full profile manager/importer.

The current implementation now accepts the following JSON container shapes in addition to the original outbounds[] shape:

- A single sing-box outbound object.
- A single Xray outbound object.
- A bare array of outbound objects.
- An array containing full JSON config objects with outbounds[] arrays.

Subscription Base64 decoding accepts standard and URL-safe alphabets, with and without padding, but still requires recognizable UTF-8 URL-list, JSON, or Mihomo YAML content.

## Format comparison

| Import shape | Proxyctl | Throne | v2rayN | Mihomo clients (Clash Party / Clash Verge Rev) |
|---|---|---|---|---|
| Plain share-link lists | Twenty-nine recognized URI protocol identifiers; dedicated decoders for standard links plus generic URL-field preservation with warnings for client-specific protocols | Broad protocol registry; mixed lines | Broad protocol formatter registry | Clash Party accepts SS/SSR, VMess, VLESS, Trojan, Hysteria/Hysteria2, TUIC, AnyTLS, SOCKS and HTTP(S); Clash Verge Rev additionally parses WireGuard URI |
| Base64-wrapped share list | Yes; standard and URL-safe Base64 variants, conservative content detection | Yes; recursive document decoding | Yes; subscription decoding and additional subscription handling | Clash Party's local node paste parser does not decode an outer Base64 blob; native remote profiles are YAML. Clash Verge Rev profile retrieval is separate from URI parsing |
| sing-box full JSON config | Extracts recognized outbounds[]; does not retain inbounds, route, DNS, endpoints or profile policy | Reads outbound and endpoint collections; unsupported native outbounds can be reported | Can retain a full sing-box config as a sing-box profile, and can also extract outbound entries | Not a general sing-box JSON profile importer |
| sing-box single outbound | Yes, for supported protocols | Yes; preserved as a custom outbound when applicable | Yes | Not a general sing-box JSON importer |
| sing-box outbound JSON array | Yes, for supported protocols | Yes | Yes | Not applicable |
| Xray full JSON config | Extracts supported entries from outbounds[]; no full-config preservation | Imports outbound collections and can retain full Xray config arrays/custom outbounds | Core/config workflows exist, but this comparison does not establish parity with Throne's custom Xray import path | Not a general Xray JSON importer |
| Xray single outbound / array | Yes, for supported protocols | Yes; typed VLESS where safe, otherwise custom outbound | Not established as a general standalone import contract by the inspected formatter | Not applicable |
| SIP008 Shadowsocks JSON | Yes; endpoint/method/password/remarks and preserved plugin string; per-core validation determines support | Yes | Yes | No dedicated SIP008 importer in the inspected Clash Party node parser or Clash Verge Rev URI parser |
| Mihomo / Clash YAML with proxies[] or name-to-proxy map | Yes; extracts the currently normalized protocol set and a bounded option mapping | Yes; broad Clash proxy type mapping | Yes; stores the YAML as a Mihomo profile | Yes; both clients accept native YAML profiles; Clash Party also has a node-only YAML import path |
| Full Mihomo profile (groups/rules/DNS/providers) | No; extracts proxy nodes only | Imports proxy entries, not the entire profile policy as standalone nodes | Retains the Clash YAML as a Mihomo profile | Yes; both clients retain and run native Mihomo profiles |
| WireGuard config file | No | Yes | Share-link support; file import depends on the relevant profile workflow | WireGuard URI parser; native YAML profile also supports core proxy definitions |
| OpenVPN files | Yes; Mihomo YAML and bounded inline-credential `.ovpn` client profiles; Mihomo only | Yes | Not covered by the inspected share-link formatter | No equivalent generic file importer in the inspected URI parser |
| OpenConnect files | No | Yes | Not covered by the inspected share-link formatter | No equivalent generic file importer in the inspected URI parser |
| Client-specific deep links / container bundles | No | Yes (json://, throne://add/, vpn://) | Client-specific subscription/profile mechanisms | No matching Throne-style container bundle in the inspected parser |

The table deliberately distinguishes a native profile being stored as-is from parsing each node into a portable record. A full YAML/JSON profile accepted by a client is not evidence that every node type can be normalized into Proxyctl's current model.

## Protocol coverage

Proxyctl's domain enum currently models twenty-nine protocols:

- VLESS, VMess, Trojan and Shadowsocks
- ShadowsocksR / SSR (Mihomo import and generation)
- Hysteria v1 and Hysteria2
- SOCKS5 and HTTP(S)
- TUIC and AnyTLS
- NaiveProxy (share-link recognition and sing-box target support; the checked Mihomo Meta v1.19.29 and v1.19.34 cores reject `type: naive`)
- WireGuard
- Juicity (sing-box target support; the checked Mihomo Meta v1.19.29 and v1.19.34 cores reject `type: juicity`)
- Snell (sing-box native JSON and Mihomo YAML; sing-box v4/v6, Mihomo v1-v6; Mihomo-only TLS, ShadowTLS, Restls and JLS obfuscation fields)
- SSH (Mihomo YAML; password or private-key path)
- Mieru (Mihomo YAML; TCP/UDP transport, single port or port range)
- TrustTunnel (Mihomo YAML; HTTP/2 and QUIC options)
- MASQUE (Mihomo YAML; key material and local addressing)
- ShadowQUIC (Mihomo YAML)
- Sudoku (Mihomo YAML; nested HTTP-mask options)
- OpenVPN (Mihomo YAML and bounded inline-credential `.ovpn` client files)
- ShadowTLS, OpenConnect, DNSTT, VayDNS, MasterDNS, ping-tunnel and chain labels (generic URL preservation only; no dedicated core adapter)

The shared importer model now recognizes twenty-nine protocol identifiers. The share-link importer uses dedicated decoders for VMess, Shadowsocks and ShadowsocksR, typed URI parsing for the common protocols, and a permissive generic URL-field path for client-specific schemes. Generic URL imports retain endpoint, credentials, query values and fragment/name while attaching a compatibility warning; they do not imply a dedicated protocol schema or runnable target-core configuration. Several of the added identifiers (ShadowTLS, OpenConnect, DNSTT, VayDNS, MasterDNS, ping-tunnel and chain) are generic-preservation placeholders, not native Proxyctl core adapters. OpenVPN `.ovpn` import requires `client`, one or more `remote` directives, inline CA plus either client certificate/private key or inline `auth-user-pass` credentials, and only the explicitly supported directives; external credential files and unsupported directives fail closed.

The reference projects expose substantially broader protocol sets:

- **Throne:** SOCKS, HTTP(S), Shadowsocks, Trojan, VMess, VLESS, TUIC, Hysteria/Hysteria2, AnyTLS, Mieru, Snell, NaïveProxy, Juicity, TrustTunnel, ShadowTLS, WireGuard/AmneziaWG, MASQUE, SSH, DNSTT/VayDNS, MasterDNS, Xray VLESS XHTTP/XDRIVE, OpenVPN/OpenConnect, and custom outbounds/configs.
- **v2rayN's inspected share-link formatter:** VMess, Shadowsocks, SOCKS, Trojan, VLESS, Hysteria2 (including realm variants), TUIC, WireGuard, AnyTLS, and NaïveProxy. Other profile/core workflows may extend beyond this share-link list.
- **Clash Party URI parser:** SS, SSR, VMess, VLESS, Trojan, Hysteria/Hysteria2, TUIC, AnyTLS, SOCKS and HTTP(S). Its node-type registry also includes Snell, WireGuard, ShadowQUIC, SSH, Mieru, MASQUE, TrustTunnel, OpenVPN, Tailscale, ZeroTier and EasyTier among other native Mihomo node types.
- **Clash Verge Rev URI parser:** SS, SSR, VMess, VLESS, Trojan, AnyTLS, Hysteria, Hysteria2, TUIC, WireGuard, HTTP(S), and SOCKS.

The shared importer model now recognizes twenty-nine protocol identifiers, but that count includes generic URL-preservation placeholders and must not be read as twenty-nine runnable adapters. Remaining differences from the reference clients are the explicitly unsupported non-standalone nodes and full native-profile preservation described below, plus upstream-specific options not represented in the shared model. SOCKS5 and HTTP proxy nodes have URL and structured import paths with sing-box/Xray/Mihomo adapter generation. Snell URLs are retained through generic share-link import with a warning; native Snell is imported from sing-box/Mihomo sources and generated by sing-box 1.14.5 (v4/v6) and Mihomo (v1-v6); advanced TLS/ShadowTLS/Restls/JLS modes are Mihomo-only. SSH, Mieru, TrustTunnel, MASQUE, ShadowQUIC, Sudoku and OpenVPN have Mihomo-specific node generation; OpenVPN `.ovpn` files support bounded inline credentials. SSR is Mihomo-only. Xray and sing-box incompatibilities are explicit rather than implied by import success.

## Live VLESS Reality ML-KEM compatibility case — 2026-12-03

A user-supplied VLESS link using `encryption=mlkem768x25519plus.native.0rtt.*`, `xtls-rprx-vision`, Reality, TCP, SNI, Chrome fingerprint and a short ID was imported against the live database. Re-import correctly reported a duplicate rather than creating a second node. The secret-bearing real link is not stored in the repository; a synthetic equivalent is used in regression tests.

| Check | Result |
|---|---|
| Share-link parsing | Accepted; all nine relevant query fields and the fragment/name are preserved |
| Proxyctl persistence | Existing matching node found; duplicate detected safely |
| Xray 26.11.9 config validation | Valid |
| Mihomo 1.19.34 config validation | Valid |
| sing-box 1.14.5 config validation | Explicitly unsupported because it has no native VLESS encryption field |
| Proxyctl Xray download | Two 4 MiB transfers completed, approximately 2.99 Mbps and 2.32 Mbps |
| Proxyctl Xray upload | Unstable: one attempt measured approximately 0.20 Mbps; the second timed out |
| Proxyctl Telegram page | HTTP 200, 108,063 bytes, two `tgme_page` markers, 1.82 seconds |
| v2rayN-generated config validation | Xray 26.11.9 accepted the generated profile with `Configuration OK` |
| v2rayN-generated config Telegram page | HTTP 200, 108,234 bytes, two `tgme_page` markers, 4.99 seconds after DNS resolution was warmed |
| Overall runtime verdict | Both configurations reached Telegram; upload quality remains unverified/unstable, so the node is not fully healthy yet |

The user's report that this link connects in v2rayN is consistent with local evidence: v2rayN had generated 11 `configTest` profiles for this exact endpoint and option set. I ran one v2rayN-generated profile with its bundled Xray 26.11.9 on a temporary loopback inbound and fetched the same Telegram page successfully. Proxyctl's active Xray session fetched the same page successfully too. The first v2rayN attempt used an 8-second connect timeout and failed while system DNS was still resolving the hostname; after DNS resolution completed, the retry succeeded. The v2rayN profile uses `publicKey` and `raw`; Proxyctl's current Xray schema uses the equivalent `password` field and normalized `tcp` transport. The public-key values match exactly. This establishes same-endpoint Telegram reachability, not equal throughput or upload performance.

The regression test in `proxy-import-share-link` verifies the `native.0rtt` form and preserves encryption, flow, Reality, SNI, fingerprint, public key, short ID, TCP transport and header type. Proxyctl adapter tests verify that Xray and Mihomo receive the exact encryption value while sing-box reports the explicit limitation.

## Explicitly unsupported non-standalone node types

The Mihomo node importer now distinguishes these recognized upstream/client types from arbitrary unknown proxy types and reports a fixed reason rather than silently dropping them:

- **XDRIVE:** requires VLESS Encryption, Mux, and remote-storage service configuration; it does not connect to a conventional server/port endpoint and needs a richer endpoint/transport model.
- **ShadowTLS standalone nodes:** require a chained outbound/detour. Mihomo's Shadowsocks plugin and TLS extension forms are supported where represented in their native parent node, but a standalone ShadowTLS wrapper is not flattened into a normal proxy node.
- **AmneziaWG:** Amnezia-specific handshake/packet obfuscation fields are not equivalent to ordinary WireGuard `reserved` bytes and are not represented by the current adapters.
- **DNSTT / VayDNS / MasterDNS:** client-specific tunnel transports require custom binaries/outbounds and are not native ProxyNode protocols for the installed cores.
- **OpenConnect:** requires a separate OpenConnect client and profile/authentication lifecycle; it is not an OpenVPN profile alias.
- **Tailscale / ZeroTier / EasyTier:** overlay nodes require persistent identity/state, control-plane or peer configuration, and network lifecycle semantics rather than a fixed server/port endpoint.

These entries are reported with a specific safe skip reason. They are not claimed as supported imports, and no credentials or source fragments are echoed in diagnostics.

## Field and fidelity gaps

Import diagnostics also include secret-safe security warnings for recognized account/device identifiers, credential/key material, private IP endpoints, weakened TLS verification and per-core incompatibilities. Every warning remains in one shared `ImportReport` warning list and carries typed source, category and severity (`Info`, `Warning`, `High` or `Critical`). Sources include `Security`, `CoreCompatibility`, `Conversion`, `Format` and `Importer`; categories include `CredentialExposure`, `IdentityExposure`, `PrivateEndpoint`, `InsecureTls`, `UnsupportedSettings`, `InvalidSettings` and conversion/format findings. Human-facing warnings describe the potential consequence; `--developer-details` adds safe option-key names or fixed adapter/importer reasons, never imported values, file names or raw source fragments. Structured profiles identify the affected parsed node within the profile rather than mislabeling every warning as line 1. See `docs/IMPORT_FORMATS.md` for the warning contract and detection limits.

Even for the twenty-nine currently modeled protocols, Proxyctl is not a complete native-profile importer:

- Structured sing-box/Xray/Mihomo fields are mapped only where explicit normalization exists. Unknown or unsupported nested structures may cause an entry to be skipped.
- Profile-level settings (routing, DNS, inbounds, listeners, groups, providers, rules, and health checks) are not represented in ProxyNode.
- sing-box endpoints[] are not currently imported.
- Xray custom outbound semantics and full Xray config arrays are not retained verbatim.
- SIP008 Shadowsocks JSON preserves a bounded, control-free plugin string. Mihomo TLS extension maps (`shadow-tls-opts`, `restls-opts`, `jls-opts`) are imported for VLESS/VMess/Trojan and are explicitly unsupported by sing-box and Xray adapters. The SIP003 adapter parser validates supported plugin syntax; `obfs-local` and `v2ray-plugin` are supported by sing-box and Mihomo, while Mihomo-only `shadow-tls` (host/password/version plus optional client fingerprint) is generated only by Mihomo. Xray reports SIP003 plugins as unsupported. Unknown plugin implementations remain preserved but fail per-core compatibility instead of being silently discarded.
- Clash YAML proxy sequences and name-to-proxy maps are accepted; mapping keys supply names only when the node has no explicit name. YAML merge keys are expanded with explicit fields taking precedence. For merge sequences, the earlier mapping wins when keys overlap. The import file reader is bounded to 32 MiB. JSON is bounded to 32 MiB and 10,000 outbound entries. YAML is bounded to 2 MiB, 10,000 proxy entries, 100,000 expanded nodes, and 64 levels of nesting. These are defensive parser limits; exact behavior still needs comparison against the selected Mihomo version.
- Protocols outside the twenty-nine-value enum cannot be represented, even if an adapter core supports them.
- Adapter compatibility remains core- and version-specific; source import success must not be interpreted as universal core compatibility.

## Recommended implementation order

1. **SIP008 plugin preservation — implemented within the current model.** The source plugin string is retained, malformed values are rejected safely, and each adapter independently reports whether it can apply the plugin. Tests cover a supported `obfs-local` form and Xray's expected incompatibility.
2. **Mihomo YAML defensive parsing — implemented within the current parser.** Merge-sequence precedence, explicit overrides, input size, proxy count, recursive expansion budget, nesting depth, scalar coercion and less-common YAML constructs have regression tests. Scalar and native schema behavior has been differentially checked against the v2rayN-bundled Mihomo Meta v1.19.29 and Proxyctl-managed Mihomo Meta v1.19.34; repeat the comparison when the pinned core version changes.
3. **Broader protocol recognition — implemented within the current model.** Twenty-nine protocol identifiers are recognized; common links have typed parsing, while additional client-specific URL schemes use generic preservation with warnings. Mihomo TLS boolean/SNI and obfuscation forms have per-core compatibility checks. Remaining non-standalone nodes are explicitly rejected with safe reasons; making them runnable requires new domain/lifecycle support, not a parser-only alias.
4. **Custom/native config import — separate product capability.** Add a profile artifact type rather than forcing route/DNS/inbound configuration into ProxyNode. This is required to match clients that preserve full sing-box, Xray or Mihomo profiles.
5. **Import reporting — current per-entry and per-core reporting is present.** Further work is needed only if the product adopts full-profile artifacts and must report intentionally unimported profile-level policy.

## Upstream implementation references

### Throne

- [README and supported protocols / subscription formats](https://github.com/throneproj/Throne)
- [SubscriptionParser.cpp](https://github.com/throneproj/Throne/blob/dev/src/configs/sub/SubscriptionParser.cpp) — JSON shape detection, sing-box/Xray handling, Clash YAML, SIP008, WireGuard/OpenVPN/OpenConnect files, and deep links.
- [clash.cpp](https://github.com/throneproj/Throne/blob/dev/src/configs/sub/clash.cpp) — Mihomo/Clash proxy field decoding, including transport and advanced options.

### v2rayN

- [FmtHandler.cs](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/FmtHandler.cs) — share-link protocol dispatch.
- [SingboxFmt.cs](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/SingboxFmt.cs) — full sing-box profile, outbound collection and single-outbound handling.
- [ClashFmt.cs](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/ClashFmt.cs) — Clash YAML profile handling.
- [ShadowsocksFmt.cs](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/ShadowsocksFmt.cs) — legacy SS, SIP002 and SIP008 parsing.
- [SubscriptionHandler.cs](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/SubscriptionHandler.cs) — subscription retrieval and additional subscription content.

### Mihomo-based clients

**Clash Party**

- [Local node parser](https://github.com/mihomo-party-org/clash-party/blob/smart_core/src/shared/local-node/parse.ts) — mixed URI lines and YAML/JSON node extraction (proxy arrays, single objects and name-to-proxy maps).
- [Local node protocol registry](https://github.com/mihomo-party-org/clash-party/blob/smart_core/src/shared/local-node/protocols/index.ts) — native node types exposed by the node editor.
- [Node import UI](https://github.com/mihomo-party-org/clash-party/blob/smart_core/src/renderer/src/components/local/node-import.tsx) — link and YAML node-import modes.
- [Profile manager](https://github.com/mihomo-party-org/clash-party/blob/smart_core/src/main/config/profile.ts) — local and remote native Mihomo profile handling.

**Clash Verge Rev**

- [URI parser registry](https://github.com/clash-verge-rev/clash-verge-rev/blob/dev/src/utils/uri-parser/index.ts) — URI schemes accepted by the client parser.
- [VLESS URI parser](https://github.com/clash-verge-rev/clash-verge-rev/blob/dev/src/utils/uri-parser/vless.ts)
- [VMess URI parser](https://github.com/clash-verge-rev/clash-verge-rev/blob/dev/src/utils/uri-parser/vmess.ts)
- [Clash Verge Rev profile management](https://github.com/clash-verge-rev/clash-verge-rev/tree/dev/src-tauri/src)
- [Mihomo proxy configuration reference](https://wiki.metacubex.one/en/config/proxies/)

## Scope note

This document compares upstream source implementations and documented behavior, not a live runtime import test of each GUI application. The comparison should be revisited when any upstream project changes its import parser or protocol registry.


## Local client/core differential recheck — 2026-12-01

The installed application binaries on the maintainer's CachyOS machine were inspected directly (package versions: Throne 1.4.5-1 and v2rayN 8.0.2-1). The URI schemes present in the Throne application binary were `anytls`, `http`, `hy2`, `hysteria`, `hysteria2`, `mieru`, `shadowtls`, `snell`, `socks`, `ss`, `ssh`, `trojan`, `tuic`, `vless`, `vmess` and `wireguard`. The v2rayN application binary exposed `anytls`, `http`, `hy2`, `hysteria2`, `naive`, `socks`, `ss`, `trojan`, `tuic`, `vless`, `vmess` and `wireguard`. The importer model now recognizes every scheme in both inventories; regression tests exercise the scheme registry and conventional URL parsing, while VMess/SS retain their dedicated payload decoders. This binary inspection establishes scheme presence, not successful GUI import of every protocol-specific link.

The v2rayN bundle includes Mihomo Meta v1.19.29, and Proxyctl manages Mihomo Meta v1.19.34. Their actual `mihomo -t` validators were used for differential checks. Synthetic configurations passed for VLESS, VMess, Trojan, Shadowsocks (including obfs plugin), Hysteria v1/v2, TUIC, AnyTLS, SOCKS5, HTTP, Snell, WireGuard, Mieru, SSH, ShadowQUIC, Sudoku, TrustTunnel, MASQUE and OpenVPN when their required fields were supplied. Both cores rejected `naive`, `juicity`, `openconnect`, `shadow-tls`, AmneziaWG, DNSTT, VayDNS, MasterDNS, ping-tunnel and chain. Tailscale, ZeroTier and EasyTier are accepted when required fields are present but remain intentionally skipped because overlay identity/peer/route state cannot be represented as standalone server/port nodes. The importer now skips unsupported Mihomo YAML types with fixed explanations rather than treating generic model identifiers as native Mihomo proxy types.

The same core check confirmed YAML anchors/aliases, merge keys (including merge sequences), flow collections and quoted scalars are accepted. Mihomo accepts numeric-string ports and integral floating-point notation; the importer normalizes valid integral values while rejecting invalid booleans, fractional values, zero, negative and out-of-range ports. The core rejects mismatched types for `network`, `tls`, WebSocket paths, gRPC service names, certificate-verification flags and REALITY public keys. It requires `tls` to be a boolean in this checked version; a nested TLS mapping is rejected. Mieru requires `transport`, WireGuard/MASQUE require a local `ip` or `ipv6`, and OpenVPN requires a CA certificate.

This was a core configuration-validation exercise, not a GUI import test. It did not activate any proxy core for network traffic, run TUN, or perform a real-world benchmark. The benchmark runbook remains user-run by design.


## Live v2rayN-reference configuration check — 2026-12-03

The user supplied a VLESS Reality/TCP/Vision URI using `mlkem768x25519plus.native.0rtt`. The credential-bearing URI is intentionally not stored in this repository; a synthetic equivalent remains in the share-link parser regression tests.

| Stage | Result | Notes |
|---|---|---|
| Proxyctl import | Pass (recognized as duplicate) | Existing stored node; no duplicate record created. |
| Field preservation | Pass | VLESS identity and encryption, flow, Reality security, SNI, fingerprint, public key, short ID, TCP transport and header type retained. |
| Xray config validation | Pass | Generated Xray configuration accepted. |
| Mihomo config validation | Pass | Generated Mihomo configuration accepted. |
| sing-box config validation | Unsupported by core | sing-box 1.14.5 has no native VLESS encryption support; Proxyctl reports this instead of silently dropping the encryption setting. |
| Proxyctl/Xray live Telegram fetch | Pass | `https://t.me/s/singbox1`: HTTP 200, 76,845 bytes, 2.05 s. |
| Proxyctl/Xray benchmark | Partial | Real HTTP latency varied from 3.61–4.34 s with one timeout; 1 MiB downloads measured about 1.76–2.49 Mbps; uploads about 0.196–0.201 Mbps. |
| Proxyctl/Mihomo live request | Fail | Three attempts ended before the expected transfer completed, including against Telegram and the default HTTPS latency endpoint. |
| v2rayN comparison | Not same profile | v2rayN's currently active outbound was VLESS at `204.11.2.50:4423` over WebSocket, not the supplied Reality endpoint. Its SOCKS listener fetched the Telegram page (HTTP 200, 76,842 bytes, 6.38 s), but this is not an apples-to-apples result for the supplied URI. |

This check proves import preservation and Xray reachability for the supplied node, not full v2rayN parity. Exact v2rayN parity still requires selecting/importing this same URI in v2rayN and comparing its active outbound endpoint and settings with Proxyctl.
