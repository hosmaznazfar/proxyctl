# proxyctl

**一款轻量级命令行工具，用于管理代理节点并测试实际连接表现。**

proxyctl 可以集中管理代理节点，使用 sing-box、Xray 和 Mihomo 进行测试，并在选择节点前比较延迟、下载速度和上传速度。

**阅读其他语言版本：** [English](README.md) · [فارسی](README.fa.md) · [Русский](README.ru.md) · 简体中文

---

## 可以用它做什么？

- **管理节点：** 添加分享链接、导入文件、搜索、查看和删除节点。
- **使用不同核心：** 通过 proxyctl 管理的 sing-box、Xray 和 Mihomo 安装版本进行测试。
- **不只测试 ping：** 测量延迟、下载和上传表现。
- **比较结果：** 查看最近测试、历史记录以及不同核心的测试结果。
- **连接本地代理：** 启用节点后，让指定应用连接本地代理监听地址。

## 快速开始

### 1. 构建 proxyctl

安装与项目 `rust-toolchain.toml` 兼容的 Rust 工具链，然后运行：

```sh
git clone https://github.com/hosmaznazfar/proxyctl.git
cd proxyctl
cargo build --release
```

可执行文件会生成在 `target/release/proxyctl`。你可以直接运行，也可以将它复制到 `PATH` 中的目录。

### 2. 安装代理核心

安装所有受支持的核心：

```sh
proxyctl setup
```

也可以只选择一个：

```sh
proxyctl setup --core sing-box
proxyctl setup --core xray
proxyctl setup --core mihomo
```

proxyctl 从官方 Release 下载文件，验证发布的 SHA-256 摘要，并将托管核心保存在自己的数据目录中。它不会替换系统已安装的核心。

### 3. 添加节点

添加分享链接：

```sh
proxyctl add "vless://..."
```

或导入文本文件：

```sh
proxyctl import ~/Documents/servers.txt
```

查看节点列表和详情：

```sh
proxyctl list
proxyctl show 1
```

导入过程只读取源文件，不会修改它。普通命令输出会隐藏凭据。

### 4. 测试并比较

```sh
proxyctl test --node 1 --all-cores
proxyctl report
proxyctl report --history
proxyctl report --compare
```

运行 `proxyctl test --help` 可以查看可用的测试配置和选项。

### 5. 让应用使用代理

启用节点、查看状态，并在使用完毕后停止：

```sh
proxyctl use 1 --core sing-box
proxyctl status
proxyctl stop
```

普通模式默认在 `127.0.0.1:10909` 提供本地 SOCKS5 和 HTTP 代理监听。只需将确实需要代理的应用配置为使用该地址。

## 对系统有什么影响？

普通模式以本地运行作为设计目标：

- 不需要管理员权限。
- 不会启用操作系统的全局代理。
- 不会修改 DNS 设置、网络路由或防火墙规则。
- 只管理 proxyctl 自己的进程和托管核心。

**TUN 模式仍处于实验阶段。** 它需要单独显式启用和更高权限，目前不应视为可用于生产环境的功能。使用前请了解其限制和风险。

## 命令帮助

可以随时查看命令帮助：

```sh
proxyctl --help
proxyctl setup --help
proxyctl import --help
proxyctl test --help
proxyctl use --help
```

欢迎通过项目的 [Issues](https://github.com/hosmaznazfar/proxyctl/issues) 提交问题或功能建议。

## 项目状态

节点管理、核心安装、测试、报告、历史记录和普通本地代理模式已实现。TUN 支持仍是实验性功能，需要在真实主机上进一步验证。

## 许可证

当前仓库尚未发布许可证文件，软件包元数据中也没有声明许可证。在维护者正式添加许可证之前，请不要默认代码可以被复用或重新分发。
