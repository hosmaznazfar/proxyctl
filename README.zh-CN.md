# proxyctl

**一款轻量级命令行工具，用于管理代理节点并测试实际连接表现。**

proxyctl 可以集中管理代理节点，使用 sing-box、Xray 和 Mihomo 进行测试，并比较延迟、下载速度和上传速度。

**阅读其他语言版本：** [English](README.md) · [فارسی](README.fa.md) · [Русский](README.ru.md) · 简体中文

---

## 支持哪些导入格式和文件？

当前 Proxyctl CLI 导入文档列出了以下输入：

| 文件或输入 | 支持的内容 |
|---|---|
| 文本文件（例如 `.txt`） | 每行一个受支持的代理链接 |
| Base64 文本订阅 | 仅当解码结果明确是链接列表、JSON 配置或 Mihomo YAML 时才解码 |
| sing-box JSON | `outbounds[]` 中可识别的代理节点 |
| Xray JSON | `outbounds[]` 中可识别的代理节点 |
| Mihomo / Clash YAML | `proxies[]` 中可识别的代理节点 |

当前文档列出的分享链接协议为 **VLESS、VMess、Trojan、Shadowsocks SIP002 和 Hysteria2**。

配置文件还可能包含路由、DNS、inbounds、代理组及其他配置级设置。这些内容不会自动转换为独立节点。成功解析也不代表该节点一定能被每一种代理核心使用。

独立的 [proxy-importers Rust 库](https://github.com/hosmaznazfar/proxy-importers) 还提供通过 `ovpn` feature 启用的 OpenVPN `.ovpn` 导入器。但这并不意味着该格式已经集成到当前 Proxyctl CLI 中。

NPVS/NPVT、HTTP Injector（`.ehi`）、HTTP Custom（`.hc`）、TLS Tunnel（`.tls`）、Dark Tunnel（`.dark`）和 ZIVPN（`.ziv`）等应用专用格式，目前尚未列为当前公开 CLI 导入器支持的格式。请查看[详细格式说明](docs/IMPORT_FORMATS.md)。

## 快速开始

### 1. 构建

安装与项目 `rust-toolchain.toml` 兼容的 Rust 工具链：

```sh
git clone https://github.com/hosmaznazfar/proxyctl.git
cd proxyctl
cargo build --release
```

可执行文件位于 `target/release/proxyctl`。

### 2. 安装代理核心

```sh
proxyctl setup
```

也可以选择单个核心：

```sh
proxyctl setup --core sing-box
proxyctl setup --core xray
proxyctl setup --core mihomo
```

### 3. 添加和导入节点

```sh
proxyctl add "vless://..."
proxyctl import ~/Documents/servers.txt
proxyctl import ~/Documents/profile.json
proxyctl import ~/Documents/config.yaml
proxyctl list
proxyctl show 1
```

导入不会修改源文件，普通命令输出会隐藏凭据。

### 4. 测试和比较

```sh
proxyctl test --node 1 --all-cores
proxyctl report
proxyctl report --history
proxyctl report --compare
```

### 5. 连接应用

```sh
proxyctl use 1 --core sing-box
proxyctl status
proxyctl stop
```

普通模式默认在 `127.0.0.1:10909` 提供本地 SOCKS5 和 HTTP 代理。只需将需要代理的应用配置为使用该地址。

## 网络行为与安全

普通模式不需要管理员权限，不会启用系统全局代理，也不会修改 DNS、路由或防火墙规则。

**TUN 模式仍处于实验阶段**，需要显式启用和更高权限。启用前请了解其限制和风险。

## 帮助与项目状态

```sh
proxyctl --help
proxyctl import --help
proxyctl test --help
```

节点管理、核心安装、测试、报告和普通本地代理流程已实现。TUN 仍是实验性功能。

## 许可证

当前仓库尚未发布许可证文件，软件包元数据中也没有声明许可证。在维护者正式添加许可证之前，请不要默认代码可以被复用或重新分发。
