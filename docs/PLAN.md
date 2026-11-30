# Proxyctl implementation and remaining work

**Status reviewed:** 2026-11-28

This document is the current status summary. Historical design notes remain in the architecture, import, benchmark and TUN documents; when historical notes conflict with the current source, this page and the current implementation status take precedence.

## Implemented product scope

- Linux-first Rust CLI for managing stored proxy nodes and three managed cores: sing-box, Xray and Mihomo.
- Twenty-two normalized protocols: VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, Hysteria v1, Hysteria2, SOCKS5, HTTP, NaiveProxy, WireGuard, Juicity, TUIC, AnyTLS, Snell, SSH, Mieru, TrustTunnel, MASQUE, ShadowQUIC, Sudoku and OpenVPN.
- Share-link import, conservative Base64 subscription decoding, sing-box/Xray JSON outbound extraction, SIP008 Shadowsocks JSON and Mihomo proxy-list YAML.
- Per-entry safe import diagnostics, deduplication, persistent redb storage, per-core compatibility analysis and native config generation/validation.
- Core setup/update, loopback activation and stop, benchmark profiles, three-attempt sample handling, history, reporting, sorting and pruning.
- Optional Linux TUN lifecycle through the native privileged supervisor, journaled kernel operations, exact process ownership, readiness checks, cleanup and recovery. This implementation is experimental until the maintainer completes real-host validation.
- Local code intelligence: CodeGraph Rust (`cgr`) for Rust symbols/callers/impact and Graphify for code relationship exploration. See `docs/DEVELOPMENT.md`.

## Import compatibility status

Current import support is intentionally bounded to the twenty-two-protocol `ProxyNode` model. The importer handles share-link lists (including Base64 SSR links), supported Base64-wrapped URL/JSON/YAML documents, single and collection-style sing-box/Xray JSON outbounds, SIP008 Shadowsocks JSON and Mihomo `proxies[]` YAML. SSR is Mihomo-only; Hysteria v1, TUIC, AnyTLS, NaiveProxy, WireGuard and Juicity are supported by sing-box and Mihomo; Snell is supported from native sing-box JSON (v4/v6) and Mihomo YAML (v1-v6); SSH, Mieru, TrustTunnel, MASQUE, ShadowQUIC, Sudoku and OpenVPN are supported from Mihomo YAML only (OpenVPN also accepts bounded inline-certificate `.ovpn` client files); Xray and sing-box incompatibilities are explicit. Recognized settings are normalized and retained; unsupported nested fields are rejected per entry, and retained options are checked separately by each core adapter.

Recent hardening preserves SIP008 plugin strings for per-core validation (Xray correctly rejects SIP003 plugins), tests Mihomo merge-sequence precedence and explicit overrides, and bounds import files to 8 MiB, JSON to 8 MiB/10,000 outbounds, and YAML to 2 MiB/10,000 proxies/100,000 expanded nodes/64 nesting levels.

Not included in the current model: Mieru, ShadowTLS, TrustTunnel, MASQUE and other additional protocols; complete native sing-box/Xray/Mihomo profile preservation (routing, DNS, inbounds, groups, rules and providers); and parity for every upstream-specific option. These are separate domain/persistence/adapter features, not aliases that can safely be added only in a parser.

## Remaining work before TUN host testing

1. Finish local verification and review of the current import changes. Native core schema validation is opt-in and requires all three managed core binaries; the current machine does not have those binaries available.
2. Compare Mihomo YAML scalar coercion and less-common YAML constructs against a pinned Mihomo version when that core is installed. Current merge precedence and resource limits have offline regression coverage.
3. Keep the broader protocol list and full native-profile preservation explicitly deferred unless the product scope is expanded. Do not claim parity with Throne, v2rayN or Mihomo GUI clients.
4. Complete the user-run real-world benchmark comparison using `docs/BENCHMARK_REAL_WORLD_VALIDATION.md`; this is separate from offline tests.
5. After import and benchmark work is accepted, the maintainer performs the TUN host-validation matrix. Do not mark TUN stable or infer host safety from unit tests alone.

## Targeted maintainability follow-ups

- Consider moving shell completion generation/installation and interactive prompts out of `src/cli/mod.rs` when that area is next changed.
- Consider extracting activation runtime-state persistence only if `src/services/activation.rs` continues to grow.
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
