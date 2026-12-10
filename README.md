# proxyctl

**A practical, lightweight proxy manager and benchmark CLI written in Rust.**

Manage proxy nodes in one place, test them through sing-box, Xray, and Mihomo, compare real latency and transfer performance, and activate a selected node through a private local proxy listener.

**Languages:** English · [فارسی](README.fa.md) · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

---

## What can it do?

- **Manage nodes:** add links, import files, search, inspect, remove, and restore entries.
- **Use multiple cores:** work with managed installations of sing-box, Xray, and Mihomo.
- **Measure performance:** test latency, download, and upload separately or together.
- **Compare results:** review the latest measurements, history, and per-core comparisons.
- **Keep control local:** no GUI, tray application, or always-on system daemon is required.
- **Protect local data:** credentials are masked in normal output; the database and runtime files are stored with private permissions.

## Quick start

### 1. Build from source

You need a Rust toolchain compatible with the project's `rust-toolchain.toml`.

```sh
git clone https://github.com/hosmaznazfar/proxyctl.git
cd proxyctl
cargo build --release
```

The executable is created at `target/release/proxyctl`. You can run it directly or place it somewhere in your `PATH`.

### 2. Install the supported proxy cores

```sh
proxyctl setup
```

Or install only the core you plan to use:

```sh
proxyctl setup --core sing-box
proxyctl setup --core xray
proxyctl setup --core mihomo
```

Proxyctl downloads official release assets, verifies the published SHA-256 digest, checks the executable, and stores managed cores in its own data directory. It does not replace system-installed cores.

### 3. Add and inspect nodes

```sh
proxyctl add "vless://..."
proxyctl import ~/Documents/servers.txt
proxyctl list
proxyctl show 1
```

Imported source files are read-only. Normal output masks credentials.

### 4. Test and compare

```sh
proxyctl test --node 1 --all-cores
proxyctl report
proxyctl report --history
proxyctl report --compare
```

Use `proxyctl test --help` to see the available profiles and metric-specific options.

### 5. Activate a node

```sh
proxyctl use 1 --core sing-box
proxyctl status
proxyctl stop
```

The ordinary mode exposes a local SOCKS5 + HTTP listener on `127.0.0.1:10909` by default. Configure individual applications to use that listener if needed.

## Safety and network behavior

- Ordinary activation is unprivileged and limited to Proxyctl's loopback listener.
- It does **not** enable the operating system's system proxy or change DNS, routes, or firewall rules.
- Proxyctl manages only its own core processes and managed binaries.
- TUN is an explicit, experimental mode. It requires elevated authorization and is **not production-ready** until the documented host and cleanup validation is complete. Do not enable it unless you understand the risks and have reviewed the TUN documentation.

## Documentation

| Guide | What it covers |
|---|---|
| [Development policy](docs/DEVELOPMENT.md) | Local-only formatting, linting, testing, and release verification |
| [Real-world benchmark validation](docs/BENCHMARK_REAL_WORLD_VALIDATION.md) | Safe, repeatable measurements with real proxy nodes |
| [TUN design](docs/TUN_DESIGN.md) | TUN architecture, lifecycle, limitations, and validation |
| [Command help](#quick-start) | Start with `proxyctl --help` and each command's `--help` |

## Development

The project uses local verification. GitHub Actions CI must not be added or used for formatting, linting, tests, or release-readiness checks. Run the checks on your machine:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo build --release --bins
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the full policy.

## Project status

Node management, core installation, benchmarking, reporting, history, pruning, shell completion, and ordinary loopback activation are implemented. Linux TUN support is experimental and still requires real-host validation. Read the relevant documentation before using network-affecting features.

## License

This public repository revision does not currently include a license file or declare a package license. Until the maintainer publishes one, do not assume the code is available for reuse or redistribution.
