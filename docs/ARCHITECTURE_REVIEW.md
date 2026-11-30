# Architecture and SOLID review

> Review date: 2026-11-28
> Scope: current `main` source after architecture refactor Phase 2, plus current import changes
> Method: static source/module-boundary review and local verification on CachyOS
> Verification: formatting, 787 library tests, 11 import end-to-end tests, one core-launcher integration test, strict Clippy, release binary build, and `git diff --check` passed. One opt-in native-core validation test was ignored because the three managed core binaries are not installed. No privileged TUN host test was run.

## Executive assessment

The current architecture is a sound foundation for adding cores and protocols without rewriting benchmark orchestration or CLI handlers. The strongest improvement is the adapter boundary: each core owns its native schema and capability profile, while shared normalization owns protocol semantics and compatibility outcomes. Benchmark options, probe scheduling, sample persistence, process identity, CLI dispatch, and TUN journal validation now have clearer homes.

The project does not need a general-purpose dependency-injection framework. The existing static adapter dispatch is explicit, cheap, and appropriate for three compile-time core implementations. Add interfaces only when there is a second implementation, a real substitution point, or a deterministic test seam.

No critical SOLID violation was found that justifies a broad rewrite before real-network validation. The remaining items below are targeted maintainability improvements, not blockers to the current verified behavior.

## SOLID review

### Single Responsibility

**Good boundaries**
- `CoreAdapter` implementations own sing-box, Xray, and Mihomo serialization and native validation.
- Shared adapter modules separate protocol, TLS, transport, options, capabilities, and XHTTP normalization.
- `services/benchmark/options.rs`, `probes.rs`, and `samples.rs` separate settings, bounded probes, and persistence/sample bookkeeping from the main orchestration.
- `services/activation/identity.rs` owns process identity and pidfd operations; TUN-only runtime helpers are isolated.
- `updates/release.rs`, `artifact.rs`, and `installer.rs` separate release selection, artifact verification/download, and executable replacement.
- `tun/journal.rs` separates journal invariants and recovery planning from private file operations.

**Remaining concentration points**
1. `database/nodes.rs` owns node CRUD, schema initialization/migration, benchmark run/sample persistence, history retention, and deletion state. This is the clearest remaining SRP concern. A future behavior-preserving extraction should move benchmark persistence into a sibling database module while keeping a single database handle/transaction boundary.
2. `tun/manifest_store.rs` owns lifecycle manifest persistence, while `tun/journal_store.rs` owns the generation-scoped write-ahead operation journal. Both reuse `tun/manifest_fs.rs` for private ownership, permissions, no-follow opens, atomic replacement, and directory fsync. The existing ManifestStore journal methods remain compatibility delegates while callers migrate to the dedicated store.
3. `cli/mod.rs` still combines Clap command definitions with shell-completion generation/install helpers and interactive prompts. Parsing definitions can remain centralized; completion installation and prompt workflows should move to a focused CLI support module when touched next.
4. `services/activation.rs` still owns the activation orchestration, runtime lock/state persistence, and process launch/stop flow. These are related lifecycle responsibilities, but state serialization and atomic state-file operations are a plausible future extraction if the module grows further.

### Open/Closed

- Adding a new core currently requires a new adapter implementation and explicit updates to `CoreId`/adapter dispatch and core metadata. That is a small, visible compile-time change rather than a hidden runtime registry. This is acceptable for the current fixed core set; avoid a dynamic plugin registry unless third-party core plugins become a real requirement.
- Adding protocol semantics is correctly centered in the normalized domain model and shared capability/normalization logic, with per-core support decisions in adapter profiles.
- Adding benchmark metrics still touches the metric enum, settings/measurement persistence, reporting/sorting, and CLI display metadata. This is expected for a cross-cutting persisted feature; future metrics should use a documented conformance checklist so no layer is missed.

### Liskov Substitution

- The three adapters implement one contract and expose the same compatibility/configuration operations while preserving core-specific support outcomes.
- Unsupported or invalid combinations are explicit rather than silently emitted as partial configs.
- Keep adapter contract tests parameterized across all adapters wherever semantics are shared; retain core-specific native config tests for genuinely different schemas.

### Interface Segregation

- `CoreAdapter` is intentionally broad because each managed core currently participates in check, benchmark, loopback activation, and the gated TUN config contract. It is not yet worth splitting into several capability traits: all current adapters implement these operations and the extra trait-object plumbing would add complexity without a real optional implementation.
- Revisit this only if a future core genuinely lacks one operation or if optional features become independently installable.

### Dependency Inversion

- Services depend on domain types and explicit adapters rather than native JSON/YAML structures.
- The updater and process runner use concrete implementations, but there is no demonstrated need for replaceable HTTP/process backends across production targets today.
- For deterministic testing, prefer narrow ports around the exact external effect (for example, a release source or process launcher) only when tests currently need brittle global state or expensive real dependencies. Do not introduce interfaces that simply duplicate every method on a concrete struct.

## Reliability and safety review

- The shared bounded process runner centralizes deadlines and caps captured output; it explicitly supervises the direct child only. Callers must not assume arbitrary descendant process-tree termination.
- Updater metadata/artifact requests have explicit time and byte limits; staged executable validation uses the bounded runner.
- Benchmark process startup/readiness, child cleanup, HTTP request deadlines, response caps, sample status mapping, and bounded concurrency have distinct test seams.
- The HTTP measurement client is cohesive as one benchmark transport component. Its latency/download/upload methods share endpoint validation, local proxy configuration, deadlines, and failure classification; splitting it merely to reduce line count would weaken cohesion.
- The TUN implementation has advanced beyond the earlier offline scaffolding: new sessions use the single-executable privileged native supervisor, persistent generation-owned TUN devices, journaled kernel transactions, exact core process identity, end-to-end readiness, cleanup and recovery. The CLI exposes explicit `tun start`/`tun stop` operations. It remains experimental until the maintainer validates real traffic, DNS, firewall preservation, crash recovery, shutdown and cleanup on the target host; unit tests are not sufficient to mark it stable.
- Existing Xray transfer behavior is a regression baseline and should not be refactored during unrelated architecture work.

## Prioritized follow-up

| Priority | Area | Recommended action | Timing |
|---|---|---|---|
| P1 | Database | **Completed 2026-11-17:** benchmark run/sample/history persistence moved to `database/benchmarks.rs`; public API, schema, and transaction behavior preserved | Verified by user-run checks pending |
| P2 | TUN host validation | Validate the implemented native supervisor and journaled kernel lifecycle against the real-host matrix; retain experimental status until accepted | Before marking TUN stable |
| P2 | CLI | Move completion generation/installation and interactive prompts out of command-definition module | When next changing CLI completion/setup |
| P3 | Activation | Consider extracting persisted runtime-state encoding/atomic writes if more activation features are added | Before expanding activation |
| P3 | Benchmark | Keep current HTTP client cohesive; split only if a new transport backend or independent measurement policy is introduced | No immediate change |
| P3 | Adapters | Keep static dispatch; add conformance tests/checklist for every new core/protocol capability | Ongoing |

## Recommended next work

1. Finish the current import compatibility hardening and local verification; preserve the explicit twenty-two-protocol model and separate share-link/native-only protocol scope and per-core rejection semantics.
2. Complete the separate user-run real-world benchmark comparison using the validation runbook.
3. Have the maintainer perform the native TUN real-host validation matrix before TUN is considered stable.
4. Move shell-completion installation/generation and interactive prompts out of `cli/mod.rs` when that CLI support area is next changed.
5. Keep activation runtime-state extraction deferred until activation grows; do not broaden the current database refactor.

## Non-goals

- No broad rewrite, generic plugin architecture, async-runtime migration, or dependency-injection framework.
- No benchmark transport rewrite based only on file size.
- No TUN host mutation is performed as part of this architecture review or ordinary verification; explicit TUN operations exist but remain experimental pending maintainer validation.
- No weakening of compatibility checks or secret masking.


## TUN integration review checkpoint — superseded 2026-11-28

The 2026-11-20 checkpoint below described an earlier draft state and is superseded by the current native supervisor implementation. It is retained as historical review context, not as a statement of current activation wiring.

### Current implementation status

- New TUN sessions are started by the single-executable privileged native supervisor, not the retired helper/systemd startup path.
- sing-box, Xray and Mihomo native configurations use the generation-owned persistent TUN device.
- The supervisor owns the direct core child, validates executable/process identity, captures a host baseline, applies journaled kernel changes, gates Running on readiness, and performs journaled cleanup/recovery.
- Legacy helper/broker/systemd modules remain for compatibility and exact legacy-session recovery only.
- Real-host validation remains outstanding. In particular, test IPv4/IPv6 dataplane traffic, DNS and firewall preservation, core/supervisor crashes, abrupt termination, reboot/shutdown and compare-and-delete behavior before marking TUN stable.

Static source review and offline tests cannot establish that the host's network stack is safe under every failure mode. The maintainer will perform the explicit host-validation stage after import compatibility work.
