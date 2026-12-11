# proxyctl

**A lightweight CLI for managing proxy nodes and measuring real-world performance.**

proxyctl keeps proxy configurations in one place, tests nodes with sing-box, Xray, and Mihomo, and compares latency, download, and upload results. It also provides a local SOCKS5/HTTP proxy for applications you choose to configure.

**Read this page in:** English · [فارسی](README.fa.md) · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

## Highlights

- **Import and organize nodes** from share links, subscriptions, and supported configuration files.
- **Use multiple proxy cores**: sing-box, Xray, and Mihomo.
- **Measure more than ping** with real-latency, download, and upload tests.
- **Compare results** across cores and review per-node history.
- **Run a local proxy** without changing system-wide proxy, DNS, routes, or firewall settings in ordinary mode.

## Quick start

### Requirements

- Rust toolchain compatible with the repository's `rust-toolchain.toml` (the package currently requires Rust 1.100 or newer).
- Both repositories checked out next to each other. Proxyctl currently uses the sibling path dependency `../proxy-importers`.

### 1. Clone and build

Run these commands from the same parent directory:

```sh
git clone https://github.com/hosmaznazfar/proxyctl.git
git clone https://github.com/hosmaznazfar/proxy-importers.git
cd proxyctl
cargo build --release
```

The executable is created at `target/release/proxyctl`. Copy it to a directory in your `PATH` to use the `proxyctl` command shown below. If you do not install it, invoke it as `./target/release/proxyctl` from the repository root.

### 2. Install managed proxy cores

Install all supported cores:

```sh
proxyctl setup
```

Or install only one:

```sh
proxyctl setup --core sing-box
proxyctl setup --core xray
proxyctl setup --core mihomo
```

proxyctl downloads official release artifacts, verifies their published SHA-256 digests, and stores managed binaries in its own data directory. It does not replace system-installed cores.

### 3. Add and inspect nodes

Add a share link:

```sh
proxyctl add "vless://..."
```

Or import a file:

```sh
proxyctl import ~/Documents/servers.txt
proxyctl import ~/Documents/profile.json
proxyctl import ~/Documents/config.yaml
```

Browse and inspect your nodes:

```sh
proxyctl list
proxyctl show 1
```

Imported source files are read-only. Credentials are masked in normal command output.

### 4. Test and compare

```sh
proxyctl test --node 1 --all-cores
proxyctl report
proxyctl report --history
proxyctl report --compare
```

Use `proxyctl test --help` to see profiles, endpoints, and measurement options. Download and upload measurements use real network requests; choose endpoints whose terms and telemetry you accept.

### 5. Use a node

```sh
proxyctl use 1 --core sing-box
proxyctl status
proxyctl stop
```

Ordinary mode listens on loopback at `127.0.0.1:10909` by default, providing SOCKS5 and HTTP proxy access. Configure only the applications you want to send through it.

## Import compatibility

The shared [proxy-importers library](https://github.com/hosmaznazfar/proxy-importers) owns format detection, parsing, normalization, and import diagnostics. Proxyctl delegates to that library; the two projects are maintained separately.

| Input | Coverage |
|---|---|
| Proxy share links | Common schemes including VLESS, VMess, Trojan, Shadowsocks, Hysteria/Hysteria2, TUIC, AnyTLS, SOCKS, HTTP(S), WireGuard, Naive, SSH, Mieru, Snell, and ShadowTLS |
| Text and Base64 subscriptions | Supported URI lists and recognized encoded payloads |
| sing-box / Xray JSON | Recognized proxy outbounds |
| SIP008 JSON | Shadowsocks entries |
| Mihomo / Clash YAML | Recognized `proxies[]` entries |
| OpenVPN, WireGuard, AmneziaWG | Supported configuration forms, with format-specific limitations |
| Mobile app exports | Selected cleartext or unlocked variants, including common `.nvpm`, `.nvpt`, and `.hc` cases |

Compatibility is format- and generation-specific. Some protected or device-bound mobile exports, NPVS/NPVT variants, and individual real-world files remain incomplete; broader real-world `.ovpn` validation is also ongoing. In the current manually tested sample, approximately 95% of importer files were imported successfully. This is an observed sample result, not a guarantee for every file or application version.

Importing a node does not guarantee that every proxy core can run it. Profile-level settings such as routing, DNS policy, inbounds, listeners, groups, and providers are not automatically converted into standalone nodes. See the [full format matrix](docs/IMPORT_FORMATS.md) and [importer integration notes](docs/IMPORTER_LIBRARY.md).

## Network and system behavior

Ordinary mode is designed to stay local:

- It does not require administrator privileges.
- It does not enable the operating system's system proxy.
- It does not change system DNS settings, network routes, or firewall rules.
- It manages only proxyctl's own core processes and managed binaries.

**TUN is experimental and separate from ordinary mode.** It requires explicit activation and elevated permissions. It is not presented as production-ready; review the TUN documentation and limitations before using it.

## Help and project status

```sh
proxyctl --help
proxyctl import --help
proxyctl setup --help
proxyctl test --help
proxyctl use --help
```

The node-management, core-installation, testing, reporting, history, and ordinary local-proxy workflows are implemented. TUN remains experimental and requires further real-host validation.

Report bugs and request features in [GitHub Issues](https://github.com/hosmaznazfar/proxyctl/issues).

## License

The package metadata declares MIT, but this repository currently has no `LICENSE` file. Until the license text is added to the repository, consult the maintainers before relying on redistribution permissions.
