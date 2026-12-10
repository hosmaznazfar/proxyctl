# proxyctl

**一款使用 Rust 编写的轻量、实用的代理管理与性能测试命令行工具。**

proxyctl 可以集中管理代理节点，通过 sing-box、Xray 和 Mihomo 测试节点，比较延迟、下载和上传性能，并通过本地代理监听地址启用选定节点。

**语言：** [English](README.md) · [فارسی](README.fa.md) · [Русский](README.ru.md) · 简体中文

---

## 功能一览

- **节点管理：** 添加链接、导入文件、搜索、查看、删除和恢复节点。
- **多核心支持：** 使用由 proxyctl 管理的 sing-box、Xray 和 Mihomo。
- **性能测试：** 单独或组合测试延迟、下载和上传。
- **结果比较：** 查看最新测量结果、历史记录以及不同核心之间的比较。
- **本地控制：** 无需图形界面、系统托盘程序或常驻系统服务。
- **数据保护：** 普通输出会隐藏凭据；数据库和运行时文件使用私有权限保存。

## 快速开始

### 1. 从源码构建

需要安装与项目 `rust-toolchain.toml` 兼容的 Rust 工具链。

```sh
git clone https://github.com/hosmaznazfar/proxyctl.git
cd proxyctl
cargo build --release
```

可执行文件位于 `target/release/proxyctl`。可以直接运行，也可以将其放入 `PATH` 中的目录。

### 2. 安装支持的代理核心

```sh
proxyctl setup
```

也可以只安装需要的核心：

```sh
proxyctl setup --core sing-box
proxyctl setup --core xray
proxyctl setup --core mihomo
```

Proxyctl 从官方 Release 下载文件，验证发布方提供的 SHA-256 摘要，检查可执行文件，并将核心保存在自己的数据目录中。不会替换系统已安装的核心。

### 3. 添加并查看节点

```sh
proxyctl add "vless://..."
proxyctl import ~/Documents/servers.txt
proxyctl list
proxyctl show 1
```

导入的源文件只会被读取，不会被修改。普通输出会隐藏凭据。

### 4. 测试与比较

```sh
proxyctl test --node 1 --all-cores
proxyctl report
proxyctl report --history
proxyctl report --compare
```

运行 `proxyctl test --help` 可查看测试配置和单项指标选项。

### 5. 启用节点

```sh
proxyctl use 1 --core sing-box
proxyctl status
proxyctl stop
```

普通模式默认在 `127.0.0.1:10909` 提供本地 SOCKS5 和 HTTP 代理监听。需要时，可将应用程序配置为使用该地址。

## 安全与网络行为

- 普通模式无需管理员权限，仅使用 Proxyctl 自己的本地监听地址。
- 不会启用操作系统全局代理，也不会修改 DNS、路由或防火墙规则。
- 只管理 Proxyctl 自己的进程和托管核心。
- TUN 是需要显式启用的实验性模式，需要提升权限，**目前尚未达到生产环境可用状态**。在真实主机验证和资源清理验证完成前，请勿启用。使用前请阅读 TUN 文档并了解相关风险。

## 文档

| 指南 | 内容 |
|---|---|
| [开发与验证政策](docs/DEVELOPMENT.md) | 本地格式检查、Clippy、测试和发布验证 |
| [真实环境基准测试验证](docs/BENCHMARK_REAL_WORLD_VALIDATION.md) | 使用真实代理节点进行安全、可重复的测量 |
| [TUN 设计](docs/TUN_DESIGN.md) | TUN 架构、生命周期、限制和验证要求 |

## 开发

项目验证在本地完成。不得添加或运行 GitHub Actions CI 来执行格式检查、静态分析、测试或发布就绪检查。请在本机运行：

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo build --release --bins
```

完整规则见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)。

## 项目状态

节点管理、核心安装、基准测试、报告、历史记录、节点清理、Shell 补全和普通本地代理模式均已实现。Linux TUN 支持仍处于实验阶段，尚需真实主机验证。使用会影响网络的功能前，请先阅读对应文档。

## 许可证

当前公开版本的仓库尚未包含许可证文件，软件包元数据中也没有声明许可证。在维护者正式发布许可证之前，请不要默认代码可以被复用或重新分发。
