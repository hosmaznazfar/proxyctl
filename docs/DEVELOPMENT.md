# Development and verification policy

## Strict rule: verification is local only

Proxyctl does not use GitHub Actions for continuous integration. All formatting, linting, tests, packaging checks, and release-readiness verification are performed locally by the maintainer.

- Do not create, restore, enable, dispatch, trigger, or run GitHub Actions workflows for CI.
- Do not inspect, poll, monitor, or report GitHub Actions run/job/check results as part of development work.
- Do not add CI workflows or CI triggers for pushes, pull requests, schedules, or manual dispatch.
- Do not make a source change contingent on a GitHub-hosted CI result. The maintainer runs the checks locally and reports the results.
- Keep release automation separate from CI. The release workflow may package and publish an explicitly tagged release, but must not run formatting, Clippy, tests, or other CI/quality gates on GitHub.
- When documenting verification, distinguish checks actually run locally by the maintainer from checks not yet run. Never imply that a remote workflow passed.

This is a project-level, strict instruction and takes precedence over generic repository automation conventions.

## Source modularity boundaries

The source tree keeps orchestration facades thin and groups implementation by responsibility:

- `src/cli/` owns command dispatch and handlers; root-level `cli_commands`, `cli_presentation`, `cli_support` and `cli_table` modules separate command definitions, rendering, shared helpers and tables.
- `src/cores/adapters/contract.rs` defines adapter contracts; `shared/` contains focused protocol, transport, TLS, option and capability conversion helpers.
- `src/services/benchmark/context.rs` owns shared benchmark execution context; probes and samples remain separate.
- `src/parser/structured/` separates common extraction from sing-box and Xray JSON decoding; `src/parser/mihomo/` separates YAML mechanics, limits, common normalization and proxy mapping.
- `src/tun/readiness/` separates listener, evidence, traffic, routing, SOCKS and orchestration checks.
- `src/services/activation/` separates process identity, state, host utilities, TUN runtime and TUN handoff/recovery coordination from the activation facade.

Prefer direct sibling-module imports over facade re-exports for internal dependencies when that avoids dependency cycles. Keep public re-exports at module boundaries for stable callers. Run `cgr sync` and `cgr cycles` after structural changes; zero import cycles is a required architecture check, not a substitute for behavior tests.

## Local verification

Run the relevant checks from the repository root on the maintainer's machine. The standard Rust quality checks are:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo build --release --bins
```

Run packaging and privileged/network namespace checks locally when the change affects those areas. TUN activation must remain gated unless its specific safety and host-validation requirements are satisfied. Do not substitute a successful compile or unit-test run for privileged integration or real-host validation.


## Local code-intelligence tools

Two local code-graph tools are available to accelerate repository exploration and
change-impact analysis. They are optional developer tools; neither is required
to build or run Proxyctl, and neither replaces source inspection, compiler
diagnostics, or tests.

### CodeGraph Rust (cgr)

cgr is the primary tool for Rust symbol-level navigation and impact analysis.
Its local index currently contains approximately 3,365 nodes and 14,144 edges.

From the repository root:

~~~sh
cgr sync
cgr status --verify --strict
cgr explore "TUN activation lifecycle"
cgr query mihomo --kind function --json
cgr callers parse_profile_detailed
cgr impact LifecycleCoordinator --depth 2
cgr affected src/parser/mihomo.rs --json
~~~

Use query and explore to locate relevant symbols, callers to trace upstream
callers, impact to inspect a symbol's dependency neighborhood, and affected
to identify potentially affected tests and files after a change. Refresh the
graph with cgr sync after meaningful source changes before relying on results.

The project-local .cgr/ index is excluded through .git/info/exclude; it is
machine-local and must not be committed.

### Graphify

Graphify provides a broader code relationship graph and is useful for
architectural exploration, high-connectivity symbols, and query-driven
discovery. The current Proxyctl index is **code-only**: Markdown documentation
is not indexed, and this extraction mode does not make external model/API
calls. Its graph is stored outside the repository at:

~/.local/share/proxyctl-graphs/graphify/graphify-out/graph.json

Refresh it from the repository root:

~~~sh
graphify extract . --code-only --max-workers 3 --no-cluster \
  --out ~/.local/share/proxyctl-graphs/graphify
~~~

Query the graph:

~~~sh
graphify query "TUN lifecycle architecture" \
  --graph ~/.local/share/proxyctl-graphs/graphify/graphify-out/graph.json
graphify god-nodes --top 12 --json \
  --graph ~/.local/share/proxyctl-graphs/graphify/graphify-out/graph.json
~~~

Use Graphify to discover architectural areas and likely central components;
then use cgr and direct source/document inspection to verify exact call paths
and behavior. Refresh Graphify after substantial code changes. Documentation
questions must still be answered by reading the Markdown files directly.

### Recommended workflow

1. Search with cgr for exact Rust symbols, callers, and affected tests.
2. Use Graphify when a broader architectural view or relationship discovery
   would help.
3. Read the actual implementation and relevant design/requirements documents.
4. Make the smallest coherent change and update the affected documentation.
5. Run applicable local verification commands and report which checks
   actually ran. Never treat a graph result as proof of correctness.

Both tools are local indexes, not autonomous coding agents. They do not modify
Proxyctl source code as part of indexing. GitNexus is not part of the current
tooling setup; it was evaluated but not retained. Do not assume it is installed.
