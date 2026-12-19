# Multi-core expansion plan

**Status:** Phase 5 in progress  
**Last reviewed:** 2026-12-17  
**Scope:** Proxyctl CLI/backend only. The separate `proxyctl-ui` application is deferred until the core expansion and its validation are complete.

This plan records the agreed implementation sequence after the read-only core architecture audit. The existing static adapter architecture is retained; this is a targeted extension, not a rewrite or a dynamic plugin system.

## Architecture decisions

### Core-neutral import pipeline

- Importers parse source formats into the shared, core-neutral normalized model and return structured diagnostics.
- The active importer coverage audit/implementation sequence is maintained in [proxy-importers' coverage completion plan](https://github.com/hosmaznazfar/proxy-importers/blob/main/docs/IMPORTER_COVERAGE_PLAN.md); that plan supplements, and does not replace, this runtime-core roadmap.
- Importer format support is independent of the runtime core selected by the user.
- A sing-box-format profile may be imported even when the user intends to run a compatible node with Concord; the importer must not be coupled to the selected runtime.
- Core adapters own native config generation, validation, compatibility decisions, launch metadata, and core-specific lifecycle behavior.
- Core management owns discovery, installation, version reporting, explicit selection, activation, stop, and recovery.
- Do not add a separate importer implementation merely because a new runtime core is added. Add an importer format only when a new source format actually needs parsing.
- Consume the published `proxy-import` facade and direct importer test dependencies from crates.io; keep the importer repository independently maintained. Do not reintroduce sibling-repository path dependencies in Proxyctl.

### User choice and compatibility

- Users can explicitly choose and switch among installed, supported cores.
- Preserve explicit per-command core overrides.
- A saved preferred core may be added as a default, but automatic compatibility recommendations must not silently switch the user's selected core.
- Compatibility is evaluated per node and per core (and per core version where native schemas differ). Report supported, unsupported, and invalid outcomes clearly.
- Never silently drop a meaningful option to make a node appear compatible.
- Keep core-specific importer/source-format support separate from runtime-core support.

### Safety invariants

- Normal `proxyctl use` remains loopback-only on `127.0.0.1:10909`; it must not change system proxy settings, DNS, routes, firewall rules, or TUN state.
- TUN remains a separate, explicit, privileged operation. A core may be supported for ordinary loopback activation without being eligible for Proxyctl's TUN supervisor.
- Do not enable a core in the privileged TUN lifecycle until its device ownership, process identity, readiness, stop, cleanup, and crash-recovery contracts are independently verified.
- Keep secrets out of logs, diagnostics, progress documents, and persisted runtime metadata.

## Phases and acceptance criteria

### Phase 0 — Record the roadmap

- [x] Record architecture decisions, implementation phases, constraints, and acceptance criteria.
- [x] Link this plan from the main implementation status document.

### Phase 1 — Core contract and extensibility audit fixes

Inspect each affected source path immediately before changing it. Make only the smallest changes needed.

- [x] Define core-owned launch arguments in the adapter contract; activation now delegates native argument selection to the selected adapter.
- [x] Confirm native validation is already core-owned through each adapter's `validate_config()`; retain that strategy rather than adding a duplicate metadata layer.
- [x] Preserve static adapter dispatch and the existing config-generation contract.
- [x] Add regression coverage for native activation arguments; existing validation tests already assert each core's native validation command.
- [x] Maintainer reports local formatting and tests passed; the exact full-check command list was not included in the report.

**Acceptance:** formatting, full tests, strict Clippy, release build, and diff checks pass locally; existing three-core activation and validation behavior is unchanged.

### Phase 2 — Core catalog, install, and version lifecycle

- [x] Review the core ID/catalog, executable paths, release metadata, asset selection, archive extraction, checksums, and version parsing.
- [x] Add new cores to the catalog using the same explicit and auditable installation lifecycle; Concord's Phase 5 catalog entry and installer path are implemented, while further candidates remain deferred.
- [x] Confirm managed installation is explicitly limited to Linux x86_64 and each current resolver selects its matching Linux x86_64 release asset; unsupported targets fail before download.
- [ ] Test installation, upgrade, executable validation, and version detection for each added core; Concord's exact upstream binary and record-backed version still require maintainer operational verification.
- [x] Require an exact parsed semantic-version match when validating a staged core executable; add regression coverage for prefix collisions and preservation of the previously installed binary.
- [x] Derive all CLI core-name validators and unknown-core error hints from the authoritative `CoreId` catalog instead of maintaining repeated name lists.
- [x] Defer stopping an active core until the replacement artifact has passed download, checksum, extraction, and staged-version validation; avoid stopping for no-op or check-only operations. Keep the activation lock held through the atomic rename so a concurrent activation cannot race the replacement.

**Acceptance:** each added core can be discovered/installed/updated and reports its actual version; invalid or untrusted artifacts are rejected.

### Phase 3 — Per-core capability and compatibility reporting

Audit findings before implementation:

- The three existing adapters already have separate declarative `CoreCapabilities` profiles, and the shared compatibility evaluator checks normalized `ProxyNode` data independently for each core.
- Compatibility already distinguishes `Supported`, `Unsupported`, and `Invalid`; reasons are intended to be credential-free.
- The current `proxyctl check` service prints every non-supported result as `unsupported`, so invalid node data is mislabelled. This is the first small correction.
- `proxyctl check` already checks every core when `--core` is omitted, reports when a compatible core is not installed, and runs native validation only for installed compatible cores.
- Keep existing profiles as the source of truth; do not add a second capability registry or duplicate protocol metadata. Revisit version-specific capability profiles only when a concrete upstream schema difference requires them.

Implementation sequence:

- [x] Preserve the three compatibility outcomes in CLI output (`supported`, `unsupported`, `invalid`) and add a focused status-label regression test; local verification pending.
- [x] Complete the shared compatibility-diagnostic safety audit: raw NaiveProxy transport values and user-controlled unknown/repeated option names are no longer echoed; regression tests cover redaction of names and values.
- [x] Review per-node/per-core reporting: `proxyctl check` already separates semantic compatibility, managed installation presence, and native validation outcomes; no additional output change was justified.
- [x] Add a sanitized compatibility-status matrix covering supported, unsupported, and invalid outcomes across all three current adapters.
- [x] Confirm the current compatibility-check and activation paths do not auto-select or silently switch cores; keep any future recommendations advisory.
- [x] Maintainer reports Phase 3 acceptance checks passed: formatting, all-target/all-feature tests, strict Clippy, release binary build, and diff checks.
- [ ] For each future core, add its capability profile and fixtures alongside its adapter; evaluate upstream-version differences only when evidenced.

**Acceptance:** compatibility results are deterministic, accurately distinguish invalid input from unsupported features, explain the reason without exposing secrets, and never silently discard source options. Native validation remains a separate check performed only when a compatible managed executable is installed.

### Phase 4 — Explicit core selection and preference

- [x] Review the pre-change CLI selection and activation flow: `proxyctl use` required explicit `--core`; activation received a concrete `CoreId`, checked node compatibility, and did not resolve or change preferences. `proxyctl cores` reports installed versions; `proxyctl status` reports the active session core. Compatibility remains node-specific and is available through `proxyctl check`.
- [x] Preserve explicit `--core` selection and current behavior when no preference exists: explicit selection overrides the saved preference; without an explicit core or saved preference, the command explains how to configure one.
- [x] Add a separate private `preferred-core.json` preference store, independent of listener settings; validate the selected core against its installed executable before saving, write atomically with restrictive permissions, and fail closed on malformed or unknown values. Maintainer reports the focused storage tests passed (2/2).
- [x] Make `proxyctl use <node>` resolve the saved preference only when `--core` is omitted; explicit `--core` overrides it without changing the saved preference. If the saved core is no longer installed, fail with setup/change/reset guidance and never fall back. Focused selection tests passed (4/4).
- [x] Clarify core-state output without conflating concepts: `proxyctl cores` marks the preferred core and flags a saved preference whose executable is missing; plain `proxyctl config` and `proxyctl config core` show whether the preference is set and installed; `proxyctl status` reports the active session core; `proxyctl check` reports compatibility; list/show benchmark core columns remain measured targets, not compatibility claims.
- [x] Confirmed there is no automatic compatibility- or benchmark-based core switching; explicit selection and the saved preference remain under user control.

**Acceptance:** users can explicitly select/switch cores; a saved preference is predictable and can be overridden per command. The maintainer reports the focused Phase 4 tests, formatting, and push completed successfully; Phase 4 is accepted.

### Deferred future capability — Core priority and adaptive selection

This is a later feature, not part of the current Phase 4 acceptance. Keep the existing single preferred-core setting as the simple default until the expanded core set and benchmark evidence are available.

- [ ] Add an optional ordered core-priority policy alongside (not instead of) the singular preferred core.
- [ ] Support a user-defined custom order, limited to supported cores; validate configuration and make the effective order visible in CLI output.
- [ ] Support an explicit automatic mode that ranks installed cores using measured network performance (latency, download and upload results), per-node compatibility, and relevant host/runtime constraints.
- [ ] Include hardware and platform characteristics where they materially affect suitability (for example CPU architecture/instruction support, available memory, OS/architecture support, and core version); avoid arbitrary assumptions or vendor marketing scores.
- [ ] Define deterministic scoring, measurement freshness/validity rules, tie-breaking, and behavior when metrics are missing. Explain why a core ranks above another and expose the evidence used.
- [ ] Keep network performance and runtime suitability distinct: compatibility is a hard eligibility gate; benchmark results and host constraints inform ranking only among eligible, installed cores.
- [ ] Preserve explicit `--core` as highest priority. Define precedence between an explicit override, the singular preferred core, and the optional custom/automatic priority policy before implementation.
- [ ] Never silently change an already active core, mutate the saved preference, or fall back after an activation failure. Automatic mode may choose a candidate only when the user has explicitly enabled that policy; report the selected core and rationale.
- [ ] Add tests for custom ordering, automatic ranking, stale/missing benchmark data, unsupported/incompatible nodes, unavailable cores, deterministic ties, and explicit override precedence.

**Acceptance:** custom and automatic policies are opt-in, explainable, deterministic, and benchmark-evidence-based; explicit user choices remain authoritative; compatibility and installation are hard gates; no hidden active-session switching or fallback occurs.

### Phase 5 — Concord evaluation and integration

Concord's identity is confirmed as [concord-net/concord](https://github.com/concord-net/concord), a Rust runtime that reads Clash profiles. Do not confuse it with unrelated projects also named Concord.

**Upstream audit (2026-12-17):**

- [x] Confirmed the upstream repository is public, active (not archived), and maintained on its `main` branch.
- [x] Confirmed the upstream license is GPL-3.0-or-later. Keep Concord as a separately installed executable; do not link Concord crates into Proxyctl or bundle its binary in Proxyctl distributions without a separate license/compliance review.
- [x] Confirmed upstream Rust toolchain 1.100.0 and edition 2024; this matches Proxyctl's current Rust 1.100 MSRV at the toolchain level.
- [x] Confirmed the latest stable release observed is tag `v0.1.0+3` (release name `0.1.0`, published 2026-12-16). Linux x86_64 is provided as a glibc executable and a tar.gz archive; the archive includes the Tailscale library, which is not required for ordinary standalone proxy profiles. SHA-256 asset digests are published. Upstream states that binaries are unsigned.
- [x] Confirmed the Linux release target is `x86_64-unknown-linux-gnu`; this matches the current managed-installer platform gate, but requires glibc. The user's CachyOS target is glibc-based.
- [x] Confirmed the standalone process contract: `concord run -c <profile>`; validation is `concord -t -c <profile>`, returning JSON warnings or an error. The profile is a Clash YAML configuration; JSON is a YAML 1.2 subset, so the existing Mihomo-style JSON generation is a candidate representation, not yet validated against Concord.
- [x] Reviewed upstream compatibility documentation: Concord intentionally differs from Mihomo in several areas and reports unsupported/changed inputs with structured warnings. A Concord capability profile must be independently evidenced; do not copy the Mihomo capability table.
- [x] Completed a source-level proxy-type inventory against Concord's default full profile: its T0/T1 lists include the current Proxyctl types VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, Hysteria, Hysteria2, SOCKS5, HTTP, NaiveProxy, WireGuard, TUIC, AnyTLS, Snell, SSH, Mieru, MASQUE, ShadowQUIC, and OpenVPN. Juicity is absent. TrustTunnel and Sudoku appear only in Concord's T2 list, which is not included in its default full capability set and is quarantined by the default parser. Treat the 19 listed T0/T1 types as candidates only, not as confirmed support for every normalized option.
- [x] Resolve the release/version contract: valid SemVer build metadata is accepted; the exact release archive must provide a SHA-256 digest; the staged Concord executable is validated with `-t -c`; a private record stores the exact release SemVer plus the extracted executable digest; installed-version reporting verifies that digest and fails closed. The record is committed inside the existing activation/replacement lock. No binary-string version inference or weakened artifact checks are used.
- [x] Implement the initial Concord adapter and managed-core lifecycle integration: VLESS/TCP, Shadowsocks (including the upstream-supported `2022-blake3-chacha20-poly1305` cipher), and plain VMess/TCP AEAD with `alterId: 0`; protocol-specific option allowlists; explicit rejection of unsupported plugins, TLS, transports, and unrepresented settings; `run -c` activation; `-t -c` native validation; and a loopback-only mixed listener. TUN integration remains a separate pending safety audit.
- [x] Add sanitized unit fixtures for supported/unsupported/invalid compatibility, VLESS/TCP, standard and 2022 Shadowsocks, plain VMess/TCP AEAD, loopback-only listeners, benchmark listener routing, staged validation, native command arguments, release-record identity, and diagnostic redaction.
- [ ] Run generated VLESS/TCP, Shadowsocks, Shadowsocks 2022, and VMess/TCP profiles through the exact upstream Concord release binary; verify managed install/upgrade, record-backed version reporting, real-node checks, and loopback activation/stop on the maintainer's machine.
- [x] Keep TUN disabled; the adapter reports `TunAttachmentMode::Unsupported` and emits no TUN configuration.

**Current decision:** the release/version blocker is resolved in source and the managed Concord integration now maps VLESS/TCP, standard Shadowsocks, Shadowsocks 2022 with `2022-blake3-chacha20-poly1305`, and plain VMess/TCP AEAD with `alterId: 0`. This is a deliberately small first expansion, not a claim that all Concord-supported options are mapped. Native validation and live-node testing against the exact `v0.1.0+3` executable, resource measurements, and the TUN integration decision remain open. The 19 upstream T0/T1 protocol types remain candidates, not blanket Proxyctl support. Preserve the existing three cores and their exact-version installer behavior. Concord remains a separately installed GPL-3.0-or-later executable; do not link or bundle it without separate compliance review.

**Acceptance:** supported nodes validate and activate through the loopback endpoint; unsupported features are reported; Concord's installed version is reliably verified; existing cores remain unaffected; TUN remains disabled.

**Maintainer operational validation (after the local regression suite passes):**

1. Install the managed release with `proxyctl setup --core concord`; verify `proxyctl cores` reports the recorded `0.1.0+3` version.
2. Run `proxyctl check --core concord` with at least one stored VLESS/TCP node. Confirm the real Concord `-t -c` validator accepts the generated profile and unsupported transports/options are reported rather than dropped.
3. For an explicit loopback smoke test, run `proxyctl use <node-id> --core concord`, inspect `proxyctl status`, verify the listener remains on `127.0.0.1:10909`, then run `proxyctl stop`. Use explicit `--core`; do not change the saved preferred core.
4. Do not test Concord through TUN. Its adapter is intentionally ineligible until a separate audit and host-validation phase.

The loopback smoke test changes the active proxy session while it runs; use a node known to work with Concord's currently supported VLESS/TCP subset and stop or restore the previous session afterward.

### Phase 6 — meow-rs evaluation and possible integration

- [ ] Recheck current source, license, releases, platform support, and runtime interface.
- [ ] Determine whether it is suitable as a separately managed core rather than only an app-embedded kernel.
- [ ] Compare its configuration and compatibility model with Proxyctl's normalized model.
- [ ] Integrate only if it provides a maintainable, independently installable runtime with a clear user benefit.

**Acceptance:** either a documented no-go decision with reasons, or a separately tested adapter and lifecycle integration.

### Phase 7 — ClashRS evaluation and possible integration

- [ ] Recheck current source, license, releases, maintenance, config compatibility, and platform support.
- [ ] Compare its real compatibility surface with Concord and Mihomo.
- [ ] Avoid duplicating a core that provides no meaningful additional compatibility or operational value.
- [ ] Integrate only after the same adapter, installer, validation, and loopback acceptance criteria are met.

**Acceptance:** either a documented no-go decision with reasons, or a separately tested adapter and lifecycle integration.

### Phase 9 — Cross-core regression and operational validation

- [ ] Run the complete adapter conformance matrix for every supported core.
- [ ] Validate installation/update and process lifecycle for every core.
- [ ] Validate loopback-only activation, stop, restart, and cleanup.
- [ ] Benchmark comparable workloads on the maintainer's actual hardware; report methodology and resource use rather than relying on upstream marketing benchmarks.
- [ ] Verify that core selection, importer behavior, storage, and existing three-core workflows have no regressions.
- [ ] Revisit TUN eligibility independently for each core; do not infer it from loopback support.

**Acceptance:** all supported cores pass the documented local test matrix and real-runtime checks. TUN remains experimental unless its separate host-validation matrix passes.

### Deferred — UI application

The separate `proxyctl-ui` repository is intentionally out of scope until the backend/core work above is complete and accepted. Backend interfaces should remain suitable for a future UI, but do not add UI dependencies or frontend work during these phases.

### Deferred — test-suite organization

This work is intentionally postponed until **all planned core-expansion phases are complete, every new core selected for implementation is integrated, and the resulting core set has passed its operational validation**. Do not reorganize tests during the active backend/core implementation phases.

After that gate:

- [ ] Inventory the existing tests and classify each as a unit test or an integration test based on the boundary it verifies.
- [ ] Establish a consistent `tests/` layout for integration tests, grouped by domain/workflow (for example CLI, core lifecycle, import, runtime, and shell behavior).
- [ ] Keep implementation-focused unit tests close to the source module when they need private access; do not make internal APIs public solely to relocate tests.
- [ ] Move tests in small, reviewable groups, preserving test names, fixtures, assertions, and coverage; avoid changing production behavior as part of this cleanup.
- [ ] Add or retain end-to-end integration coverage for important user-facing workflows, especially core preference/configuration, selection, activation, stop, and compatibility reporting.
- [ ] Run focused tests after each move and the complete formatting, all-target/all-feature test, strict Clippy, release build, and diff checks at completion.

**Acceptance:** unit and integration test responsibilities are clearly separated and documented; coverage and behavior are preserved; the complete local verification suite passes. This is a maintainability-only follow-up, not a prerequisite for implementing or validating the planned cores.

| 2026-12-17 | Phase 5 | Reconciled the Phase 5 checklist: release/version contract, initial conservative adapter/lifecycle integration, and TUN-disabled invariant are implemented; actual upstream-binary validation and end-to-end loopback acceptance remain open | `b589942b` | Source/docs status only; maintainer verification pending |

## Incremental commit and verification process

For every phase:

1. Inspect the current local Git state and the exact source/docs that will be touched.
2. Identify one cohesive, small change and explain its scope before applying it.
3. Make the smallest implementation/documentation change.
4. Review the diff for correctness, scope creep, safety invariants, and accidental unrelated edits.
5. Run the narrow relevant tests first, then the required repository checks for the phase.
6. Commit only after the checks pass. Use focused commit messages.
7. Update this document's progress log in the same commit as the phase change where practical; otherwise make a dedicated documentation commit immediately after.
8. Stop and report any failure instead of continuing to the next phase.

No GitHub Actions/CI or `gh` automation is to be introduced. Local verification is performed by the maintainer on the target CachyOS machine. Never claim a test passed unless its output was actually observed.

## Progress log

| 2026-12-16 | Phase 3 | Maintainer reports all Phase 3 acceptance checks passed; phase accepted and Phase 4 read-only selection/activation audit completed | — | Formatting, all-target/all-feature tests, strict Clippy, release binary build, and `git diff --check` reported passed by maintainer; Phase 4 findings are documented above |

| Date | Phase | Change | Commit | Verification |
|---|---|---|---|---|
| 2026-12-17 | Phase 5 | Split the completed sanitized unit-fixture work from the still-pending real upstream Concord binary validation and end-to-end install/activation acceptance | `956d4fe1` | Documentation consistency review |
| 2026-12-17 | Phase 5 | Allowed explicit no-op VLESS TCP defaults (`headerType=none`, `encryption=none`) while retaining shared validation for malformed or unsupported values; added a compatibility fixture | `970ceb32` | Focused adapter test pending |
| 2026-12-17 | Phase 5 | Reconciled the earlier core-lifecycle checklist with the Phase 5 Concord catalog/installer implementation; the remaining open item is actual install/upgrade/native-validation/version verification on the maintainer's machine | `dfe734ee` | Documentation consistency review |
| 2026-12-17 | Phase 5 | Documented the exact maintainer acceptance sequence for managed Concord installation/version reporting, native compatibility validation, explicit loopback activation/stop, and the prohibition on TUN/preference changes during the smoke test | `f2ad6667` | Documentation only |
| 2026-12-17 | Phase 5 | Added a lifecycle regression proving the digest-backed `0.1.0+3` release record written for the staged bytes still verifies after those exact bytes are atomically renamed into the Concord executable path | `1a5c85e4` | Focused lifecycle test pending |
| 2026-12-17 | Phase 5 | Simplified the release-record fixture to opaque executable bytes because this regression verifies digest identity and atomic replacement, not process execution | `fbeda049` | Focused lifecycle test pending |
| 2026-12-17 | Phase 5 | Added a crate-private path-scoped release-record writer so the staged replacement lifecycle can be tested against a temporary executable/record pair without touching the maintainer's real managed-core directory | `8f13eea1` | Focused install-record/lifecycle tests pending |
| 2026-12-17 | Phase 5 | Set Concord's generated profile log level to `warning` so runtime warnings/errors remain available to Proxyctl diagnostics without enabling verbose debug logging | `07f974d8` | Focused adapter test pending |
| 2026-12-17 | Phase 5 | Made the generated first-outbound name owned before moving the proxy array into the serialized Concord profile, avoiding a borrow/move conflict in the config builder | `197030cb` | Compile and adapter tests pending |
| 2026-12-17 | Phase 5 | Made the invalid-node fixture independent of fingerprint-list changes by using SNI while TLS is disabled; the valid-but-unmapped fingerprint fixture remains explicitly unsupported | `b164b25d` | Focused compatibility tests pending |
| 2026-12-17 | Phase 5 | Preserved Phase 3 compatibility semantics in Concord: shared validation now classifies malformed nodes as `invalid` before the adapter allowlist reports valid-but-unmapped options as `unsupported`; added both regressions | `0563d37d` | Focused compatibility tests pending |
| 2026-12-17 | Phase 5 | Removed superseded release-version blocker wording from the completed checklist item; the remaining open item is actual upstream-binary/profile validation | `125ab76b` | Documentation consistency review |
| 2026-12-17 | Phase 5 | Reconciled the Phase 5 checklist: release/version contract, initial conservative adapter/lifecycle integration, and TUN-disabled invariant are implemented; actual upstream-binary validation and end-to-end loopback acceptance remain open | `0b04c7e9` | Source/docs status only; maintainer verification pending |
| 2026-12-16 | Audit | Read-only review of the existing core architecture; no source changes | — | Static GitHub source review only; no tests run |
| 2026-12-16 | Phase 0 | Added the roadmap and linked it from the main implementation plan | `193dd568`, `e1f3644b` | Documentation re-read from GitHub; links and phase sections verified |
| 2026-12-16 | Phase 1 | Moved native activation argument selection into each core adapter; confirmed validation was already adapter-owned; added launch-argument regression test | `23b65f4e` | Maintainer reports formatting and tests passed; not independently run in this session |
| 2026-12-16 | Phase 2 | Tightened staged executable validation to require an exact semantic-version token and preserve the prior binary on mismatch | `9c4fba34` | Maintainer reports focused and full local checks passed |
| 2026-12-16 | Phase 2 | Centralized all eight CLI core-name validators, generated unknown-core hints from `CoreId::ALL`, and added CLI acceptance/rejection regression tests | `376a4aae`, `212dd99c`, `1793462d`, `67f958a9` | Maintainer reports focused and full repository checks passed |
| 2026-12-16 | Phase 2 | Deferred active-core stop until the verified replacement boundary; added regression coverage proving invalid staged binaries do not invoke the stop hook | `b6aa1441`, `6596e8df`, `ad5631ee`, `2ab626f5`, `c5319c3b`, `cd2a330d` | Maintainer reports focused and full repository checks passed |
| 2026-12-16 | Phase 2 | Closed the activation/replacement race by holding the activation lock through the atomic rename; required the lifecycle hook to commit replacement; removed two redundant closures flagged by strict Clippy | `c60ed8a0`, `9e37f7f7`, `ea7e257b`, `86e8a2ea`, `d06e7c59`, `ce6802a2`, `a1714442`, `17be66e4`, `0c32fcf5` | Maintainer reports formatting, all-target/all-feature tests (776 main tests plus remaining test targets), strict Clippy, release binary build, and `git diff --check` passed |

| 2026-12-16 | Phase 2 | Reviewed release selection, official metadata endpoint constraints, asset URL allowlisting, bounded downloads, mandatory SHA-256 verification, archive extraction policy, current three-core asset resolvers, and active/TUN stop behavior during replacement; no further source change was warranted | — | Static source review; maintainer reports full local formatting, test, strict Clippy, release build, and diff checks passed after the redundant-closure fix |

| 2026-12-16 | Phase 3 | Corrected `proxyctl check` so invalid node data is labelled `invalid` rather than being conflated with unsupported core features; added coverage for all three status labels | `b2ca8efe` | Maintainer local focused and full checks pending |
| 2026-12-16 | Phase 3 | Removed raw NaiveProxy transport values from compatibility diagnostics and added a regression test asserting transport values and credentials are not echoed | `8018840f`, `6ca60bfe` | Focused local test pending; broader diagnostic-safety audit remains open |
| 2026-12-16 | Phase 3 | Redacted user-controlled option names from unknown/repeated-option diagnostics and added regression coverage proving option names and values are not echoed | `2a4f2fcc`, `595dfcf2`, `64878d0b`, `b63886da` | Focused regression test passed; unused binding removed |
| 2026-12-16 | Phase 3 | Added a sanitized three-adapter compatibility matrix; reviewed remaining compatibility diagnostics and `proxyctl check` output paths, finding no further actionable reporting or raw-option leakage issue | `1238efdd`, `e40e5dea` | Maintainer reports focused matrix test passed; static source review only for the reporting/diagnostic follow-up |
| 2026-12-16 | Phase 3 | Completed the current-core capability-fixture and selection-safety review; existing tests cover protocol/feature-specific support boundaries, and current activation has no implicit compatibility-based core switching | `99d3aa94` | Static source review; full Phase 3 acceptance checks pending |
| 2026-12-17 | Phase 4 | Added a separate, private preferred-core store with installed-core validation, atomic writes, restrictive permissions, fail-closed parsing, and focused round-trip/reset/corruption tests | `a29c2b85`, `0afd34c5`, `d3b77c6` | Maintainer reports `cargo test --lib core_preference -- --nocapture`: 2 passed; `cargo fmt --all` completed and formatting change committed |
| 2026-12-17 | Phase 4 | Exposed optional `use --core`, separated CLI argument coverage by command, tightened `config core` parser rejection cases, and extracted/tested explicit-over-preferred core resolution | `bef2ffe`, `19ee1f1`, `81aaad2`, `835054ff`, `fb57b5cb`, `707a6299` | Maintainer reports focused selection, optional-core parser, and config parser tests all passed |
| 2026-12-17 | Dependency migration | Replaced local path dependencies for `proxy-import` and direct `proxy-import-share-link` dev dependency with crates.io `1.0.0`; verified registry resolution for all 12 published importer crates | `0d3976b4`, `a9b8aac`, `e84e1f19` | Maintainer confirmed migration checks complete, including strict Clippy after moving the test module to the end of `src/cli/handlers.rs` |
| 2026-12-17 | Phase 4 | Clarified preferred-core state in `proxyctl cores` and both config summaries; stale preferences are visibly marked unavailable. Audited list/show/status semantics to keep active session, compatibility, and benchmark targets distinct | `21a03fb5`, `cb3c9494` | Maintainer reports the focused presentation test and formatting completed |
| 2026-12-17 | Roadmap | Added a deferred core-priority policy: custom ordered list and opt-in automatic ranking from measured network performance plus relevant host/runtime specifications, with explicit-selection and no-silent-switch safeguards | — | Plan-only; no implementation or behavior change |
| 2026-12-17 | Phase 4 | Made preferred-core installation validation directly testable; added regressions proving an uninstalled core cannot overwrite an existing preference and saved preference files/directories retain private Unix permissions | `461af93a` | Focused local service tests pending |
| 2026-12-17 | Phase 4 | Extracted the saved-preference availability guard and added tests for the unavailable-core failure guidance and the installed-core success path; the `use` handler still fails closed without fallback | `c83c0ebd` | Focused local selection tests pending |
| 2026-12-17 | Phase 4 | Extended the preference reset regression to prove clearing the preferred core leaves the separate listener settings file untouched; reset remains idempotent | `87927f98` | Focused local preference tests pending |
| 2026-12-17 | Phase 4 | Completed preferred-core validation, stale-preference failure, reset-isolation, CLI parser, and presentation regressions; maintainer reports tests, formatting, and push completed | `461af93a`, `c83c0ebd`, `87927f98`, `c595c430` | Maintainer-confirmed local tests and formatting passed; Phase 4 accepted |
| 2026-12-17 | Phase 5 | Audited `concord-net/concord`: GPL-3.0-or-later, Rust 1.100, Linux glibc x86_64 release assets and SHA-256 metadata, Clash-profile CLI/validation contract, and compatibility differences. Found release tag `v0.1.0+3` rejected by current tag parser and no standalone version command/build identifier | — | Static upstream/repository audit only; no Proxyctl code changed; integration held pending reliable exact-version identification and config fixtures |
| 2026-12-17 | Phase 5 | Cross-checked Concord's default T0/T1 proxy-type lists against Proxyctl's 22 normalized protocols: 19 types are present, Juicity is absent, and TrustTunnel/Sudoku are T2-only and quarantined by the default profile | — | Static upstream source audit; protocol-option compatibility and generated-config fixtures remain unverified |
| 2026-12-17 | Phase 5 | Selected a fail-closed installer-owned version record for Concord: exact SemVer release tag plus extracted executable SHA-256, with native staged-profile validation and hash verification on later version reads | — | Design decision only; implementation and failure-mode tests pending |
| 2026-12-17 | Phase 5 | Updated core release-tag parsing to validate full SemVer, including build metadata such as Concord's `0.1.0+3`; added valid build/prerelease and invalid-tag regressions | `7c3e4184` | Focused local release-tag tests pending |
| 2026-12-17 | Phase 5 | Added a generic staged-executable validation callback while preserving existing exact-version validation; a regression proves failed custom validation never invokes the lifecycle hook or replaces the prior binary | `28ed1492` | Focused local installer tests pending |
| 2026-12-17 | Phase 5 | Added a private digest-backed release-record module that stores SemVer plus the installed executable SHA-256, streams file hashing, verifies the digest before reporting a version, and fails closed on malformed/mismatched records | `6750b6dd` | Focused local release-record tests pending |
| 2026-12-17 | Phase 5 | Registered the digest-backed managed release-record module for use by the core installer | `6ae7a7a1` | Formatting and focused compile/tests pending |
| 2026-12-17 | Phase 5 | Corrected the custom staged-validation regression fixtures to contain real script newlines, and removed the unused release-parser import | `aa1e8151`, `6f1824fd` | Maintainer's first run exposed malformed test fixture bytes; rerun the targeted validation and release-tag tests before proceeding |
| 2026-12-17 | Phase 5 | Made core version-command metadata optional and wired record-backed installed-version reads through the exact executable path; installation still refuses cores without a core-specific staged validator, so existing installers retain their exact-version path | `7e685aea`, `450913bf`, `d939a5c9`, `7e4bf931`, `6b584147`, `babc51ad` | Maintainer reports release-tag (2), custom staged-validation (1), install-record (4), and exact-SemVer (1) tests passed before this follow-up; focused validation of this change pending |

| 2026-12-17 | Phase 5 | Extended the staged replacement hook to expose the validated temporary executable path, allowing a core-specific lifecycle hook to write digest metadata for the exact staged bytes inside the existing serialized replacement boundary; added an executable fixture regression | `6d547025`, `5aaeb8b2` | Maintainer verification pending |

| 2026-12-17 | Phase 5 | Added the Concord Linux glibc x86_64 tarball resolver, preserving SemVer build metadata while matching the upstream asset filename convention | `9823603e` | Resolver tests pending |
| 2026-12-17 | Phase 5 | Registered Concord's upstream release resolver in the core release dispatch | `ff961fcd` | Catalog integration pending at this commit boundary |
| 2026-12-17 | Phase 5 | Added Concord to the authoritative core catalog with its release API, executable name, CLI value, and no-version-command metadata | `116541e8` | Catalog/parser tests pending |
| 2026-12-17 | Phase 5 | Added a deliberately narrow Concord adapter: VLESS over TCP only, explicit unsupported reporting for other protocols/options, loopback-only mixed listener, native `run -c` arguments, and no TUN support | `df07c925` | Adapter tests pending; native release validation pending |
| 2026-12-17 | Phase 5 | Registered Concord adapter dispatch and asserted its TUN attachment mode remains unsupported | `f91d0eb3`, `0d60a273` | Focused adapter tests pending |
| 2026-12-17 | Phase 5 | Connected Concord installation to native `-t -c` staged-profile validation and wrote the exact staged executable digest record inside the serialized lifecycle replacement hook | `6b0900d5` | Installer and record integration tests pending |
| 2026-12-17 | Phase 5 | Corrected the staged profile to contain real YAML line breaks and added tests for check-mode arguments, loopback-only validation settings, and withheld native error output | `b6737245`, `570277cb`, `bd4a4519`, `32542648`, `4805791b` | Test fixtures reviewed; maintainer verification pending |
| 2026-12-17 | Phase 5 | Cleaned Concord adapter imports and made the launch-argument assertion explicit | `ce697f09` | Formatting, compile, and focused tests pending |

| 2026-12-17 | Phase 5 | Maintainer confirmed the staged-path hook, custom staged validation, and exact-version lifecycle replacement regressions passed; formatting and diff checks passed, and local commit `d75f275` was pushed | `d75f275` | Maintainer-confirmed focused checks passed |
| 2026-12-17 | Phase 5 | Fixed release selection for tags with equal SemVer precedence: retain the newest-first GitHub API entry when build metadata differs, avoiding accidental selection of an older Concord build | `31f9beda` | Release-selection regression pending |

| 2026-12-17 | Phase 5 | Updated the project status summary to reflect the Concord catalog/installer/initial adapter implementation and explicitly retain pending native validation and Phase 5 acceptance | `ced8155a` | Documentation only |

| 2026-12-17 | Phase 5 | Hardened Concord's VLESS option allowlist to inspect both the normalized option map and ordered option entries, preventing stored/structured nodes from silently losing unsupported options | `1b545a00` | Focused compatibility regression pending |

| 2026-12-17 | Phase 5 | Added a regression proving Concord rejects unsupported options retained only in the normalized stored option map, even when ordered source entries are absent | `509a75e0` | Focused adapter test pending |

| 2026-12-17 | Phase 5 | Removed an unused Concord adapter import before strict lint verification | `9d5081c7` | Formatting and strict Clippy pending |

| 2026-12-17 | Phase 5 | Reconciled the current-action summary with the implemented Concord catalog, staged validator, and in-lock digest-record commit path; clarified that additional candidate cores remain deferred | `c30f0df5` | Documentation only |

| 2026-12-17 | Phase 5 | Added catalog regression coverage for Concord's canonical executable name, official release endpoint, catalog membership, and record-backed version strategy | `60c25c82` | Focused catalog test pending |

| 2026-12-17 | Phase 5 | Added a release-dispatch regression proving Concord resolves the exact upstream `v0.1.0+3` Linux glibc x86_64 archive name and TarGz format | `7ea1ea05` | Focused release test pending |

| 2026-12-17 | Phase 5 | Added an early glibc target-environment gate for Concord so musl Linux x86_64 hosts fail before release lookup/download instead of receiving an incompatible upstream binary | `824c903e` | Platform-gate source review pending |

| 2026-12-17 | Phase 5 | Expanded Concord adapter regressions to verify no TUN/DNS/routing-mark settings are emitted, WebSocket transport is explicitly unsupported, and the supported insecure-TLS flag is mapped rather than dropped | `2c7e1b62` | Focused adapter tests pending |

| 2026-12-17 | Phase 5 | Added Concord benchmark-batch coverage proving each target receives a named mixed listener bound only to `127.0.0.1`, routed to its matching proxy outbound, with the global mixed port disabled and no TUN config | `d828a706` | Focused benchmark adapter test pending |

| 2026-12-17 | Phase 5 | Avoided a possible Clash-profile duplicate-name collision when an imported VLESS node is itself named like the generated selection group; the generated rule now references a collision-safe group name | `3ff84d82` | Focused adapter test pending |

| 2026-12-17 | Phase 5 | Added a regression for a VLESS node whose imported name collides with Concord's generated selection-group name; the fallback group and MATCH rule remain consistent | `3917fdd1` | Focused adapter test pending |

| 2026-12-17 | Phase 5 | Aligned the Concord activation-profile regression with the generated `proxyctl-route` selection group name after collision hardening | `95d0a685` | Focused adapter test pending |
| 2026-12-17 | Phase 5 | Made the SemVer tie-break comparison explicit through `Version::cmp`, preserving newest-first release ordering without moving from a borrowed version | `af53eb7f` | Release-selection regression pending |

| 2026-12-17 | Phase 5 | Extended the shared native-validation command regression to require Concord's exact `-t -c <private-config>` invocation and temporary-file cleanup | `fa7f6ab7` | Focused validation test pending |

| 2026-12-17 | Phase 5 | Made the native TUN argument builder reject Concord explicitly; Concord remains unavailable to the persistent-device launcher | `e2fbf178` | Compile coverage pending |

| 2026-12-17 | Phase 5 | Added Concord's native `run -c` invocation to managed benchmark process startup and a command-argument regression | `5b4e89a1` | Compile and focused benchmark tests pending |

| 2026-12-17 | Phase 5 | Added explicit fail-closed Concord rejection to the legacy TUN activation dispatch rather than routing it through another core | `6c81ed41` | Compile coverage pending |

| 2026-12-17 | Phase 5 | Reject Concord at the start of TUN preparation; its adapter does not provide a TUN launch kind | `faf27e83` | Compile and focused TUN tests pending |

| 2026-12-17 | Phase 5 | Added explicit legacy-core-only fallbacks to benchmark-batch test matches; Concord benchmark behavior is covered separately rather than being implicitly treated as Sing-box/Xray/Mihomo | `aa1e5e6d` | Compile and focused regression checks pending |

| 2026-12-17 | Phase 5 | Made adapter fixture matches explicitly limited to the three legacy adapters; Concord-specific assertions remain in its own adapter tests | `1ee3d66b` | Compile and focused regression checks pending |

| 2026-12-17 | Phase 5 | Made TLS fixture matches explicit for their legacy-core loops, avoiding false assumptions that Concord shares their TLS output schema | `bc45c602` | Compile and focused regression checks pending |

| 2026-12-17 | Phase 5 | Made transport fixture matches explicit for their legacy-core loops; unsupported Concord transports remain governed by Concord compatibility tests | `2a1c3327` | Compile and focused regression checks pending |

| 2026-12-17 | Phase 5 | Added explicit Concord benchmark launch-argument coverage and made legacy benchmark-output fixtures explicit about their three-core scope | `88efac9e` | Compile and focused regression checks pending |

| 2026-12-17 | Phase 5 | Added a direct regression asserting Concord's native TUN argument builder rejects the core; no TUN launch path is exposed | `cdc693ee` | Focused TUN test pending |

| 2026-12-19 | Phase 5 | Hardened loopback stop cleanup: distinguish an exited/reused PID from a still-live PID whose executable identity is uncertain; the latter now fails closed and retains activation state/config. Added regressions for exact identity classification, live identity mismatch, and PID reuse without signalling the replacement process | `ecdf0e87`, `ed9f19df`, `4fb6b0c2` | Focused lifecycle tests, formatting, and diff checks pending |

| 2026-12-19 | Phase 5 | Added direct process-stat regressions for zombie (`Z`), dead (`X`), mismatched start-time, and running-state classification so the shutdown edge case is tested independently of process scheduling | `aa26b19f` | Maintainer verification pending |

## Current next action

The Phase 2 lifecycle baseline for the currently supported three cores has passed source review and local verification. The Concord catalog entry and candidate-specific release/install audit are implemented; further candidates remain deferred until their own evidence-based evaluations. The compatibility diagnostic and per-node reporting reviews are complete for the current three adapters; the sanitized status matrix passes, and the maintainer reports all Phase 3 acceptance checks passed. Phase 3 is accepted. The preferred-core store and CLI integration are implemented: explicit `--core` overrides the preference, omitted `--core` uses the saved preference, missing preferences produce configuration guidance, and unavailable preferences fail without fallback. Focused Phase 4 storage, selection, and parser tests were reported passing. The crates.io migration is accepted: all 12 published importer crates resolve from the registry, the local path dependencies were removed, and the maintainer confirmed the full migration checks passed, including strict Clippy after test-module relocation (`e84e1f19`). The output audit is complete: `cores` and config summaries distinguish preferred from installed state, `status` reports the active session, `check` reports compatibility, and list/show benchmark targets are not presented as compatibility guarantees. The final Phase 4 behavioral regressions are now in place: setting an uninstalled core cannot overwrite the saved value; Unix preference storage permissions are checked; a stale preferred core fails with setup/change/reset guidance and no fallback; and resetting the preference leaves listener settings untouched. Existing parser and presentation tests cover config show/set/reset argument shapes and installed/unavailable status output. The maintainer reports the final focused Phase 4 tests and formatting passed and the changes were pushed; Phase 4 is accepted. Phase 5 is active. The Concord upstream/license/release/configuration/platform audit is documented. Release tags accept valid SemVer build metadata, custom staged validation is available, and Concord has a Linux glibc x86_64 asset resolver, catalog entry, and digest-backed version record. Its installer uses native `-t -c` validation and records the exact staged executable digest under the existing lifecycle replacement lock. The initial adapter now maps VLESS/TCP, standard Shadowsocks, Shadowsocks 2022, and plain VMess/TCP AEAD (`alterId: 0`); unsupported plugins, TLS variants, transports, and options remain explicit. Real release validation, live-node activation, RAM measurements, and the TUN integration decision remain open. The staged replacement hook exposes the validated temporary executable path, and Concord writes its digest-backed release record inside that activation-lock-protected replacement boundary. The deferred custom core-priority list and opt-in adaptive ranking must not weaken explicit selection or introduce silent switching/fallback. Test-suite reorganization remains deferred until all planned phases and selected new-core implementations are complete and operationally validated.

| 2026-12-17 | Phase 5 | Scoped five importer end-to-end fixture matches to their explicit legacy-core loops so adding Concord does not imply it shares Sing-box/Xray/Mihomo output schemas | `5585219a` | Local all-target check exposed the remaining exhaustive matches; compile verification pending |

| 2026-12-17 | Phase 5 | Replaced the malformed VMess URI test fixture with a valid Trojan share link when asserting Concord rejects non-VLESS protocols; the prior fixture failed during parsing before reaching the adapter | `10f70f68` | Focused Concord test pending |

| 2026-12-17 | Phase 5 | Maintainer confirmed `cargo check --all-targets --all-features`, Concord adapter tests, importer end-to-end tests, formatting, and `git diff --check` all passed after the exhaustive-match and invalid-fixture fixes | `5585219a`, `10f70f68`, `e6420062` | Compile/focused-test checkpoint accepted; actual Concord release installation, native profile validation, and loopback runtime smoke test remain open |

| 2026-12-18 | Phase 5 | Expanded the Concord adapter for standard Shadowsocks, Shadowsocks 2022 (`2022-blake3-chacha20-poly1305`), and plain VMess/TCP AEAD with `alterId: 0`; added protocol-specific option allowlists and synthetic import/config-generation regressions | `15a0738f` | Maintainer verification pending; exact-release native validation and live-node tests still required |
| 2026-12-18 | Phase 5 | Rechecked the exact Concord `v0.1.0+3` compatibility source: the release includes the requested Shadowsocks 2022 cipher, VMess support, and a native TUN implementation; Proxyctl's TUN integration remains unverified and is not enabled by this adapter change | — | Upstream source audit only; no TUN behavior change |


| 2026-12-19 | Phase 5 | Normalized the VLESS share-link `fm` alias to canonical `finalmask` and parsed valid JSON payloads into structured option values; malformed payloads remain preserved for adapter validation | `proxy-importers@70207370` | Importer parser regressions added; local tests pending |

| 2026-12-19 | Phase 5 | Prepared `proxy-import-share-link` 1.0.1 so the published importer facade can resolve the normalized FinalMask parser fix through its existing compatible dependency range | `proxy-importers@42d37729` | Local package/test and crates.io publication pending |

| 2026-12-19 | Phase 5 | Added shared validation that FinalMask is a structured JSON object; malformed/unparsed values are classified as invalid rather than passed to native config generation as strings | `2e9482e6` | Focused adapter validation tests pending |

| 2026-12-19 | Phase 5 | Allowed Mihomo's supported XHTTP profile to run without the unsupported Xray-only FinalMask extension; cores lacking XHTTP remain incompatible, and a separate explicit warning is added next | `55c95c7c` | Focused compatibility and config-generation tests pending |

| 2026-12-19 | Phase 5 | Added paired human-readable and developer-detail warnings when Mihomo runs the supported XHTTP profile while intentionally omitting Xray-only FinalMask; the diagnostic contains no imported values | `1d11e744` | Warning regression and native Mihomo validation pending |

| 2026-12-19 | Phase 5 | Added a regression proving Mihomo generates XHTTP without FinalMask, emits a human/developer warning, and leaves Xray fully supported while sing-box and Concord remain incompatible | `915e01e0` | Focused regression pending |

| 2026-12-19 | Phase 5 | Extended the regression to assert Xray receives the parsed FinalMask object in native `streamSettings.finalmask` alongside XHTTP, with no compatibility warning | `86348f92` | Focused regression pending |

| 2026-12-19 | Phase 5 | Added a regression for valid structured FinalMask values and rejection of malformed string payloads before native config generation | `7a711d41` | Focused test pending |

| 2026-12-19 | Phase 5 | Added backward-compatible recognition of the already-stored `fm` alias, including JSON-string decoding and fail-closed handling of repeated/conflicting aliases | `29c6ed6f` | Focused tests pending |
| 2026-12-19 | Phase 5 | Simplified the legacy FinalMask alias parser to keep both option-entry and older map-only record paths explicit | `af82aa3f` | Focused tests pending |

| 2026-12-19 | Phase 5 | Routed core compatibility through the shared FinalMask normalizer so existing database records using `fm` receive the same per-core decision as newly imported canonical records | `5c0ac62c` | Focused tests pending |

| 2026-12-19 | Phase 5 | Updated Xray config generation to serialize normalized FinalMask objects, including legacy `fm` records already stored in the user's database | `2b97d39a` | Focused config-generation test pending |

| 2026-12-19 | Phase 5 | Changed the cross-core regression to use the exact legacy stored `fm` key with a JSON-string payload, proving backward compatibility for existing node records rather than only new imports | `669632c1` | Focused tests pending |

| 2026-12-19 | Phase 5 | Re-exported the shared FinalMask normalizer for adapter config generation and compatibility evaluation | `3e02bb57` | Compile verification pending |

| 2026-12-19 | Phase 5 | Cached the compatibility-supported state before consuming the optional diagnostic reason, fixing the ownership error without changing warning classification or content | `49c2b200` | Local compile and warning regression tests pending |


| 2026-12-19 | Phase 5 | Corrected FinalMask validation regressions to distinguish malformed JSON from valid non-object JSON, updated the transport matrix to allow Mihomo's explicitly warned XHTTP degradation while keeping sing-box unsupported, and matched Concord's canonical lowercase display label in warning assertions | `74cea960`, `14643090`, `36a23281` | Maintainer focused verification pending |


| 2026-12-19 | Phase 5 | Matched Mihomo's XHTTP `queryInHeader` default to Xray by emitting `x-padding-header: X-Padding` only when the imported profile omits an explicit header | `373cda19` | Runtime validation succeeded with a manually supplied X-Padding header; adapter regression pending |

| 2026-12-19 | Phase 5 | Added adapter regressions proving Mihomo supplies the `X-Padding` default for `queryInHeader` and preserves an explicitly configured custom header | `ead0bc86` | Maintainer's focused test and formatting verification pending |

| 2026-12-19 | Phase 5 | Added conservative procfs recovery for loopback cores whose active state file is missing: require Proxyctl argv0, a canonical executable directly under the managed core tree, a matching start-time/executable identity, and a private runtime active-config argument; TUN lifecycle markers suppress this scan. Stop every verified orphan before removing referenced configs | `23058778` | Focused orphan-recovery and false-positive tests pending |

| 2026-12-19 | Phase 5 | Added regressions for missing activation state, already-removed config files, and unrelated processes that lack either the managed executable or Proxyctl argv0 marker | `75aa50fa` | Maintainer formatting and focused lifecycle verification pending |

| 2026-12-19 | Phase 5 | Fixed the orphan-recovery compile error by owning the core-directory name before moving the executable path into the candidate record; removed an unnecessary mutable binding in the process fixture | `6203aa01`, `d99b1c4b` | Maintainer formatting and focused recovery tests pending |

| 2026-12-19 | Phase 5 | Fixed the false-positive recovery fixture's `Text file busy` race by reusing its already-running test executable instead of copying over it for a second child | `7d3771db` | Focused recovery regression rerun pending |

| 2026-12-19 | Phase 5 | Managed core setup/update now performs per-core orphan recovery under the activation lock before replacing that core; unrelated orphaned cores are not stopped | `f0794222` | Targeted regression added to prove selected-core isolation; local test pending |
| 2026-12-19 | Phase 5 | Added regression coverage for updating one core while a different core has an orphaned process; only the selected core's orphan should be stopped and its config removed | `b540eee9` | Local test/format verification pending |

| 2026-12-19 | Phase 5 | Per-core update recovery now refuses to scan or signal processes while any TUN session, handoff, manifest, or transaction-journal marker exists | `19906e23` | Regression verifies the TUN-owned process and config remain untouched; local test pending |
| 2026-12-19 | Phase 5 | Added regression coverage that per-core update recovery defers to the generation-bound TUN lifecycle whenever TUN state is present | `ecae53a3` | Local test/format verification pending |

| 2026-12-19 | Phase 5 | Fixed the remaining orphan-recovery test fixture call to pass the required core name after the helper became core-specific, resolving the reported `E0061` compile error | `ab62a2e2` | Focused updater and lifecycle tests pending |

| 2026-12-19 | Phase 5 | `proxyctl status` now performs a read-only procfs scan when loopback activation state is absent and reports verified orphaned managed cores without signalling them or removing runtime configs | `834d5dcc`, `94ffefa3` | Read-only status regression pending |
| 2026-12-19 | Phase 5 | Added regression coverage proving status detects an orphaned managed process while leaving its process and runtime config untouched | `6d053cb2` | Maintainer focused test and formatting verification pending |

| 2026-12-19 | Phase 5 | Status now treats a not-yet-created managed-core directory as an empty inventory instead of failing; filesystem errors other than NotFound remain visible | `e2b832e3`, `a873dad1` | Missing-directory regression pending |
| 2026-12-19 | Phase 5 | Added regression coverage for status before any managed core has been installed | `d6997ea6` | Focused tests pending |
