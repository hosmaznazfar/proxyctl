# Structured profile import

Proxyctl accepts sing-box and Xray JSON outbound collections, single outbound objects, bare outbound arrays, arrays of full config objects containing `outbounds[]`, SIP008 Shadowsocks JSON (`servers[]` or a server array), and Mihomo/Clash YAML profiles containing a `proxies[]` sequence. The decoders normalize supported endpoint, authentication, TLS/REALITY, transport, and selected protocol-specific fields into the shared `ProxyNode` model and its canonical option entries. This is a bounded mapping, not a full native-profile importer. Import files and JSON profiles are each capped at 32 MiB, and structured profiles are capped at 10,000 outbound entries.

## JSON extraction

The JSON decoder recognizes sing-box outbound objects through `type` and Xray outbound objects through `protocol`. It accepts single objects, `outbounds[]`, bare outbound arrays, and arrays containing full configs with `outbounds[]`. It maps endpoint and tag data, required credentials, sing-box TLS/REALITY and common transports, Xray `streamSettings` for TCP/WebSocket/gRPC/HTTP/2/HTTP Upgrade/XHTTP and TLS/REALITY, VMess user settings, Shadowsocks plugin options, and Hysteria2 obfuscation. SIP008 JSON is normalized from `servers[]` (or a bare server array) into Shadowsocks nodes. A bounded, control-free `plugin` string is retained as the normalized `plugin` option. The adapters then validate it independently: sing-box and Mihomo support selected SIP003 plugin forms, while Xray reports SIP003 plugins as unsupported. Unknown plugin implementations are preserved but are not treated as compatible. Supported protocol kinds currently include VLESS, VMess, Trojan, Shadowsocks, and Hysteria2 aliases. Xray outbounds with multiple servers or users are skipped rather than importing only the first entry.

## YAML extraction

The Mihomo decoder recognizes VLESS, VMess, Trojan, Shadowsocks, and Hysteria2 proxy entries. TLS/REALITY and supported transport groups are normalized; VMess cipher/alter-ID fields, Shadowsocks SIP003 plugin options, and Hysteria2 obfuscation are mapped explicitly. YAML merge keys are expanded with explicit proxy fields taking precedence over inherited defaults. Required endpoint and credential fields are validated before a node is accepted; the importer does not synthesize missing credentials.

## Diagnostics and safety

Every skipped JSON outbound or YAML proxy entry is reported with its one-based position in the source array/sequence and a fixed reason. Diagnostics never include raw source fragments, endpoint credentials, UUIDs, passwords, or other imported values. Valid entries are still imported when other entries are unsupported or malformed.

Base64 subscription text is decoded conservatively only when the decoded UTF-8 payload has a recognizable supported shape (proxy URL lines, JSON object, or Mihomo `proxies:` document). Ambiguous input is retained unchanged.

Profile routing, DNS, inbounds, listeners, selectors, groups, health checks, and other profile-level policy are outside the standalone node model. Their presence does not imply that those policies are imported or applied.

Fixtures are synthetic and use reserved/invalid domains and placeholder credentials.
