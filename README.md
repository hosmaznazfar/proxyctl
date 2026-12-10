# proxyctl

**A lightweight command-line tool for managing proxy nodes and measuring how they perform.**

proxyctl keeps your nodes in one place, tests them with sing-box, Xray, and Mihomo, and lets you compare latency, download, and upload results before choosing a node.

**Read this page in:** English · [فارسی](README.fa.md) · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

---

## What you can do

- **Keep nodes organized.** Add a share link, import a file, search your collection, and inspect or remove entries.
- **Test with different cores.** Use managed installations of sing-box, Xray, and Mihomo.
- **Measure more than ping.** Run latency, download, and upload tests.
- **Compare results.** Review recent measurements, history, and per-core results.
- **Use a local proxy.** Activate a node for applications that you configure to use the local listener.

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

### 3. Add your nodes

Add a share link:

```sh
proxyctl add "vless://..."
```

Or import a text file:

```sh
proxyctl import ~/Documents/servers.txt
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

Activate a node, check its status, and stop it when you are finished:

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

**TUN is experimental.** It is a separate, explicit mode that requires elevated permissions. It is not presented as production-ready; do not enable it unless you understand the risks and have reviewed its limitations.

## Help

You can get command-specific help at any time:

```sh
proxyctl --help
proxyctl setup --help
proxyctl import --help
proxyctl test --help
proxyctl use --help
```

For bugs or feature requests, use the repository's [Issues](https://github.com/hosmaznazfar/proxyctl/issues).

## Project status

The core workflow—node management, managed core installation, testing, reports, history, and ordinary local proxy activation—is implemented. TUN remains experimental and requires further real-host validation.

## License

This repository currently has no published license file or package license declaration. Until a license is added, do not assume that reuse or redistribution is permitted.
