# Proxyctl implementation and remaining work

**Status reviewed:** 2026-12-17

## Current approved workstream: multi-core expansion

The active backend workstream is Phase 5 of the incremental core-expansion plan: integrating Concord as the first additional Rust-based runtime. Phase 4 is accepted: the maintainer reports the final preferred-core behavior tests, formatting, and push completed successfully. Concord now has a Linux glibc x86_64 release resolver, a managed-core catalog entry, a conservative VLESS/TCP adapter, and a digest-backed installer that validates a minimal profile with the upstream `-t -c` command before committing the binary and its exact release record under the lifecycle replacement lock. The initial adapter intentionally rejects other protocols and unrepresented VLESS options; it does not support TUN. Installed Concord versions are reported only when the executable hash matches the private release record. Local focused tests and actual upstream-binary/profile/loopback validation remain pending, so Phase 5 is not yet accepted. A source-level inventory finds 19 of Proxyctl's 22 current protocol types in Concord's default T0/T1 lists; this is only a candidate list, not a feature-level compatibility claim. Juicity is absent, while TrustTunnel and Sudoku are T2-only and quarantined by Concord's default profile. A later, explicitly deferred capability is also recorded: users will be able to define a custom ordered core-priority list or opt into automatic core ranking based on measured network performance and relevant hardware/platform/runtime specifications. It will remain separate from the current singular preferred-core setting, respect compatibility and installation as hard eligibility gates, and never silently switch an active core or fall back after activation failure. The separate `proxyctl-ui` application is deferred until the core/backend phases and their validation are complete.

See [Core Expansion Plan](CORE_EXPANSION_PLAN.md) for the approved architecture decisions, phase sequence, acceptance criteria, safety invariants, and per-commit progress log. Importer parsing remains core-neutral. The 1.0.0 importer crates have been published, and Proxyctl consumes `proxy-import` and its direct share-link test dependency from crates.io. The migration is complete: all 12 importer crates resolve from the registry, local sibling-repository path dependencies are removed, and the maintainer reports the full local verification suite, including strict Clippy, passed.

This document is the current status summary. Historical design notes remain in the architecture, import, benchmark and TUN documents; when historical notes conflict with the current source, this page and the current implementation status take precedence.

## Implemented product scope

- Linux-first Rust CLI for managing stored proxy nodes and four managed cores: sing-box, Xray, Mihomo, and Concord (initial VLESS/TCP adapter; acceptance pending).
- Twenty-two normalized protocols: VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, Hysteria v1, Hysteria2, SOCKS5, HTTP, NaiveProxy, WireGuard, Juicity, TUIC, AnyTLS, Snell, SSH, Mieru, TrustTunnel, MASQUE, ShadowQUIC, Sudoku and OpenVPN.
- Share-link import, conservative Base64 subscription decoding, sing-box/Xray JSON outbound extraction, SIP008 Shadowsocks JSON and Mihomo proxy-list YAML.
- Per-entry safe import diagnostics, deduplication, persistent redb storage, per-core compatibility analysis and native config generation/validation.
- Core setup/update, loopback activation and stop, benchmark profiles, three-attempt sample handling, history, reporting, sorting and pruning.
- Optional Linux TUN lifecycle through the native privileged supervisor, journaled kernel operations, exact process ownership, readiness checks, cleanup and recovery. This implementation is experimental until the maintainer completes real-host validation.
- Local code intelligence: CodeGraph Rust (`cgr`) for Rust symbols/callers/impact and Graphify for code relationship exploration. See `docs/DEVELOPMENT.md`.

## Import compatibility status

**Status clarification (2026-12-19):** The coverage statement below records the previously implemented standalone-node baseline; it is not a declaration that all source formats or protocol fields have complete coverage. A subsequent cross-importer/upstream audit identified additional field-level and format gaps. The active completion sequence and preserved pending work are tracked in [Importer coverage completion plan](https://github.com/hosmaznazfar/proxy-importers/blob/main/docs/IMPORTER_COVERAGE_PLAN.md). Until that plan's evidence matrix and acceptance criteria are complete, treat the detailed statements below as the existing implementation baseline, not universal or exhaustive coverage.

**Previously implemented standalone-node baseline:** The importer handles share-link lists (including Base64 SSR links), supported Base64-wrapped URL/JSON/YAML documents, single and collection-style sing-box/Xray JSON outbounds, SIP008 Shadowsocks JSON, Mihomo `proxies[]` YAML and bounded OpenVPN `.ovpn` client files. Twenty-two protocols are normalized, with per-core compatibility rather than universal support. Mihomo-specific nested Shadowsocks/Snell ShadowTLS, Snell Restls/JLS and VLESS/VMess/Trojan TLS extension maps are retained and generated only by Mihomo. SSH, Mieru, TrustTunnel, MASQUE, ShadowQUIC, Sudoku and OpenVPN are Mihomo-only; Snell is sing-box v4/v6 and Mihomo v1-v6; SSR is Mihomo-only. Unsupported core combinations are explicit.

The importer also reports known non-standalone gaps with fixed safe reasons: standalone ShadowTLS chains, AmneziaWG, DNSTT/VayDNS/MasterDNS, OpenConnect, Tailscale, ZeroTier and EasyTier. These require chain/detour representation, a separate VPN client, custom core integration or overlay lifecycle state; they are not silently flattened into ProxyNode. Full native sing-box/Xray/Mihomo profile preservation (routing, DNS, inbounds, groups, rules and providers) remains a separate product capability.

SIP008 plugin strings are preserved for per-core validation, Mihomo merge-sequence precedence and explicit overrides have regression coverage, and import resources are bounded: files/JSON to 32 MiB, JSON to 10,000 outbounds, YAML to 2 MiB/10,000 proxies/100,000 expanded nodes/64 nesting levels.

## Remaining work before TUN host testing

1. The broad standalone-node import stage is implemented and locally verified. Native schema validation is opt-in and requires installed core binaries; this machine has sing-box, Xray and Mihomo available, so the native fixtures are run as part of the maintainer checks.
2. The remaining compatibility limits are explicitly listed above and in `docs/IMPORT_COMPATIBILITY_COMPARISON.md`; do not claim full parity with Throne, v2rayN or Mihomo GUI clients.
3. Proceed next with the user-run real-world benchmark comparison using `docs/BENCHMARK_REAL_WORLD_VALIDATION.md`; keep it separate from offline tests and do not infer live routing success from schema acceptance.
4. After import and benchmark work is accepted, the maintainer performs the TUN host-validation matrix. Do not mark TUN stable or infer host safety from unit tests alone.

## Targeted maintainability follow-ups

- CLI command definitions, presentation, shared support and table rendering are separated into focused modules; handler dispatch remains in `src/cli/handlers.rs`.
- Adapter contracts/shared conversion helpers, benchmark context, structured JSON parsing, Mihomo YAML parsing, TUN readiness probes, activation identity/runtime utilities, and TUN handoff/recovery coordination now have dedicated modules. Keep future changes within those boundaries rather than reintroducing cross-module imports or oversized facades.
- The activation facade still owns lifecycle orchestration and TUN handoff coordination; only extract further when a cohesive boundary can be preserved without widening internal APIs.
- Keep the current static core adapter dispatch; do not add a generic plugin or dependency-injection framework without a concrete second implementation.

## Local verification policy

Proxyctl intentionally has no GitHub Actions CI. Run checks locally from the repository root:

```fish
cargo fmt --all -- --check
cargo test --all-targets --all-features --color auto -q
cargo clippy --all-targets --all-features --color auto -- -D warnings
cargo build --release --bins
git diff --check
```

Keep ordinary tests offline. Run native adapter validation only when the matching managed core binaries are installed. TUN host validation is a separate explicit maintainer operation and must not be folded into ordinary tests.
