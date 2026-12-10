# Real-world benchmark validation runbook

> Status: user-run validation in progress
> Scope: real URLs and explicitly selected stored proxy nodes
> Safety: this document does not authorize automatic tests, core activation, TUN, or system network changes by Proxyctl

## Import readiness context

The importer-library integration is complete: Proxyctl delegates import parsing to the shared `proxy-importers` registry, and parser implementations are maintained in that separate repository. The user's real-world test set has achieved approximately 95% successful file imports across the tested importer files, including comparisons with v2rayN and Throne. Treat this as an observed sample result, not a universal compatibility claim.

Remaining importer compatibility work includes NPVS/NPVT generation and unlock edge cases, broader real-world `.ovpn` verification, and individual files that failed in the test set. These are importer-hardening tasks; they do not imply that the library integration itself is incomplete. Keep exact failing fixtures and redacted failure reasons as regression cases. A successful parse/import is still distinct from successful operation on a particular core.

## 1. Offline verification gate

Before comparing real network performance, run:

```fish
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

The ordinary test suite must remain offline. Do not launch managed proxy cores or contact public measurement endpoints during these checks.

Confirm the intended nodes and managed core installations:

```fish
proxyctl list
proxyctl cores
proxyctl config
```

Use only Proxyctl-managed core binaries. Do not start Throne, v2rayN, or V2rayA at the same time as a Proxyctl-managed core during a comparison. Do not use TUN mode; TUN activation is implemented but remains experimental pending maintainer real-host validation; do not use TUN mode during benchmark comparisons.

## 2. Endpoint selection and measurement profiles

Current defaults:

- Real latency: `https://www.google.com/generate_204`
- Download: `https://cachefly.cachefly.net/10mb.test`
- Upload: `https://speed.cloudflare.com/__up`

The selected endpoint URLs are persisted in benchmark settings. They may disclose ordinary connection metadata such as source IP and request timing. Use endpoints whose terms and telemetry you accept. Do not put credentials or secret tokens in command-line URLs.

| Setting | Quick (default) | Accurate |
|---|---:|---:|
| Download streams | 1 | 3 concurrent |
| Aggregate download cap | 1 MiB | 8 MiB |
| Download time budget | 5 seconds | 20 seconds |
| Warm-up | None | Best-effort 64 KiB, excluded from timing |
| Upload | 1 MiB, sequential | Same |

Download cap can be overridden with `--download-max-bytes` (hard maximum 32 MiB). Upload can be overridden with `--upload-bytes` (hard maximum 1 MiB). The upload measurement requires the complete synthetic request body and a successful HTTP response; partial uploads are not scored. Real latency and direct TCP each collect three independent samples; download and upload each collect two independent samples. Every outcome is retained. Quick partial downloads are marked partial; Accurate marks each incomplete transfer as failed and still runs the second independent sample.

Use the same endpoint URLs, payload sizes, profile, and timeout values for every client in a comparison. Do not assume unrelated speed-test services produce directly comparable results. A custom upload URL must accept the documented HTTP POST body and return a successful HTTP status.

## 3. Verify the profiles on a known-good node

First verify Quick through each compatible core:

```fish
proxyctl test --node NODE_ID --all-cores --profile quick
```

Then verify Accurate download independently of the latency gate:

```fish
proxyctl test --node NODE_ID --all-cores --profile accurate --download-only
```

Metric-only download/upload modes intentionally bypass the full-mode latency gate. This is useful when validating throughput profile behavior separately from latency reliability. Start with one known-good node and avoid running other proxy clients or speed tests concurrently.

For a focused per-core check:

```fish
proxyctl test --node NODE_ID --core xray --download-only --profile accurate
```

After download profile verification, test upload independently:

```fish
proxyctl test --node NODE_ID --all-cores --upload-only
```

Upload settings are currently the same for Quick and Accurate. Intermittent upload failures should be retained as failures; do not treat them as zero throughput or relax the success criteria.

In full mode, throughput is gated on at least one successful real-latency sample for that node/core pair. If all latency attempts fail, use the metric-only commands above to isolate throughput.

## 4. Same-node comparison with Throne and v2rayN

Choose a small representative set of nodes that are confirmed working in each client. Use the same imported link, measurement endpoint, profile-equivalent payload size, and timeout limits wherever each client allows them.

1. Run only one client/core at a time. Ensure no duplicate core or competing speed test is active.
2. Use equivalent protocol/inbound settings where possible; Proxyctl defaults to a local SOCKS5 measurement inbound. Its HTTP alternative is selected with `--proxy-type http`.
3. Alternate client order between repetitions (for example Proxyctl → Throne → v2rayN, then v2rayN → Proxyctl → Throne).
4. Repeat at different times if possible; record network conditions and endpoint.
5. Compare successful-attempt measurements and inspect individual sample statuses and transferred bytes. Do not compare a failed or latency-gated throughput result as a measured zero.
6. Do not change Proxyctl defaults based on a single run.

Example Proxyctl commands:

```fish
# Quick, all cores
proxyctl test --node NODE_ID --all-cores --profile quick

# Accurate download, all cores
proxyctl test --node NODE_ID --all-cores --profile accurate --download-only

# Upload-only, all cores
proxyctl test --node NODE_ID --all-cores --upload-only
```

## 5. Inspect and preserve results

```fish
proxyctl report --history
proxyctl report --compare
proxyctl report --verbose
```

Proxyctl retains at most the latest three finalized histories per node/core target. Export or record results externally before additional runs if older comparison data must be preserved.

## 6. Stop conditions

Stop testing and retain the report if any of the following occurs:

- a managed core does not stop cleanly;
- system connectivity is disrupted;
- an unexpected system proxy, DNS, route, firewall, or TUN change is observed;
- the benchmark repeatedly times out or produces incomplete transfers;
- the endpoint rejects the request or its behavior is unclear.

Do not attempt to repair system networking by running more benchmark commands. The benchmark is not intended to mutate system networking.


### Accurate download retry policy

Quick accepts a useful partial download after one attempt. Accurate collects two independent download samples; each receives the full configured byte cap and duration, and an incomplete transfer is recorded as a failed sample without suppressing the second sample. Latency and TCP-connect collect three independent samples; upload collects two. Attempt history records every sample actually made.


## 7. Collector pool scoring

The Telegram collector runs the Accurate full-metric benchmark across all installed managed cores. For each node/core pair it requires a successful real-latency, download, and upload result. It converts each metric to a percentile rank across the measured node/core candidates (lower latency is better; higher download/upload is better), then scores the pair as 40% latency, 30% download, and 30% upload. Each node is represented by its best complete compatible core; a node is not penalized merely because another core cannot import or run it. The collector retains the top configured pool size (30 by default). A node with no complete metric set is not treated as a measured zero.
## 2026-12-07 — Mihomo benchmark readiness

Mihomo's batch listeners can accept local connections before the compatible outbound provider has completed initialization. The benchmark process now waits two seconds after all configured listeners open before issuing probes. Mihomo latency is measured with curl's time-to-first-byte through the local SOCKS5/HTTP listener; other cores retain the ureq latency path, with curl as a fallback for incomplete responses. This avoids counting the short provider-initialization window as a node failure.

Live validation on Telegram candidate #15: direct TCP ping was about 127 ms; Mihomo real latency samples were about 543–623 ms. Its CacheFly download timed out and its Cloudflare upload response was incomplete; repeating those throughput requests manually through a normal Mihomo session also failed, so the node's throughput failure is retained as a real result. The normal Proxyctl Xray session was restored afterward and Telegram API / t.me requests returned HTTP 302 through it.

Proxyctl validation after the change: 770 tests passed, strict Clippy passed, and the release binary was rebuilt. Local commit: `7d6e69a` (`Fix Mihomo benchmark readiness and latency probes`).
