# proxyctl

**A lightweight command-line tool for managing proxy nodes and measuring how they perform.**

proxyctl keeps your nodes in one place, tests them with sing-box, Xray, and Mihomo, and helps you compare latency, download, and upload results before choosing a node.

**Read this page in:** English · [فارسی](README.fa.md) · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

---

## What you can do

- **Manage nodes:** add share links, import supported files, search, inspect, and remove entries.
- **Use different proxy cores:** test with managed installations of sing-box, Xray, and Mihomo.
- **Measure real performance:** run latency, download, and upload tests.
- **Compare results:** review recent measurements, history, and per-core results.
- **Use a local proxy:** activate a node for applications you configure to use the local listener.

## Import formats and file types

The current Proxyctl CLI import documentation covers these inputs:

| File or input | Supported content |
|---|---|
| Plain text (`.txt` or another text filename) | One supported proxy URI per line |
| Base64 text subscription | Decodes when the result clearly matches a supported URL list, JSON profile, or Mihomo YAML profile |
| sing-box JSON (`.json`) | Recognized proxy entries in `outbounds[]` |
| Xray JSON (`.json`) | Recognized proxy entries in `outbounds[]` |
| Mihomo / Clash YAML (`.yaml`, `.yml`) | Recognized proxy entries in `proxies[]` |

The documented share-link schemes are **VLESS, VMess, Trojan, Shadowsocks SIP002, and Hysteria2**.

A configuration may contain more than proxy endpoints. Routing rules, DNS policy, inbounds, listeners, groups, and other profile-level settings are not automatically converted into standalone nodes. A parsed node may also be incompatible with a particular proxy core; parsing and per-core compatibility are separate checks.

The separate [proxy-importers Rust library](https://github.com/hosmaznazfar/proxy-importers) includes an OpenVPN profile importer for `.ovpn` files, enabled by its `ovpn` feature. This library support is separate from the current Proxyctl CLI import contract; the CLI does not currently advertise `.ovpn` file import.

Application-specific formats such as NPVS/NPVT, HTTP Injector (`.ehi`), HTTP Custom (`.hc`), TLS Tunnel (`.tls`), Dark Tunnel (`.dark`), and ZIVPN (`.ziv`) are not claimed as supported by the current public Proxyctl CLI importer. Check the [detailed format matrix](docs/IMPORT_FORMATS.md) for the boundary between CLI and library support.

## Get started

### 1. Build proxyctl

Install a Rust toolchain compatible with the project's `rust-toolchain.toml`, then run:

```sh
git clone https://github.com/hosmaznazfar/proxyctl.git
cd proxyctl
cargo build --release
```

The executable is created at `target/release/proxyctl`. Run it from that directory, or copy it to a directory in your `PATH`.

### 2. Install a proxy core

Install all supported managed cores:

```sh
proxyctl setup
```

Or choose one:

```sh
proxyctl setup --core sing-box
proxyctl setup --core xray
proxyctl setup --core mihomo
```

proxyctl downloads official release files, verifies their published SHA-256 digest, and stores managed cores in its own data directory. It does not replace system-installed cores.

### 3. Add and inspect nodes

Add a share link:

```sh
proxyctl add "vless://..."
```

Or import a supported file:

```sh
proxyctl import ~/Documents/servers.txt
proxyctl import ~/Documents/profile.json
proxyctl import ~/Documents/config.yaml
```

Then browse and inspect your collection:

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

Use `proxyctl test --help` to see the available test profiles and options.

### 5. Connect an application

```sh
proxyctl use 1 --core sing-box
proxyctl status
proxyctl stop
```

The ordinary mode provides local SOCKS5 and HTTP proxy listeners on `127.0.0.1:10909` by default. Configure only the applications you want to use that proxy.

## What changes on your system?

The ordinary mode is designed to stay local:

- It does not require administrator privileges.
- It does not enable the operating system's system proxy.
- It does not change DNS settings, network routes, or firewall rules.
- It manages only proxyctl's own core processes and managed binaries.

**TUN is experimental.** It is a separate, explicit mode that requires elevated permissions. It is not presented as production-ready; review its limitations before enabling it.

## Help

```sh
proxyctl --help
proxyctl import --help
proxyctl setup --help
proxyctl test --help
proxyctl use --help
```

For bugs or feature requests, use the repository's [Issues](https://github.com/hosmaznazfar/proxyctl/issues).

## Project status

The core workflow—node management, managed core installation, testing, reports, history, and ordinary local proxy activation—is implemented. TUN remains experimental and requires further real-host validation.

## License

This repository currently has no published license file or package license declaration. Until a license is added, do not assume that reuse or redistribution is permitted.
