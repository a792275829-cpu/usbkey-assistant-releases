# USBKey 助手

在 Apple 芯片 Mac 上使用 USBKey，查看设备和证书状态，并在受支持的网页中完成证书登录和签名。

[**下载 macOS 安装包**](https://github.com/a792275829-cpu/usbkey-assistant-releases/releases/latest) · [版本记录](CHANGELOG.md)

需要 **Apple 芯片 Mac（M1 或更新系列）**、**macOS 12 或更高版本**，以及 **飞天 FT3000GM USBKey**。

## 下载与安装

1. 打开[最新发行版](https://github.com/a792275829-cpu/usbkey-assistant-releases/releases/latest)，在 **Assets** 中下载 `USBKeyAssistant-<版本>-apple-silicon.dmg`。
2. 打开 DMG，把应用拖入「应用程序」，然后推出磁盘映像。
3. 从「应用程序」打开助手，插入 USBKey，确认设备、证书和本地服务状态正常后，再从助手打开登录页。

当前安装包未经 Apple 公证。如果 macOS 提示无法验证开发者，确认安装包来自本仓库并完成下方校验后，可到「系统设置 → 隐私与安全性」查看是否有「仍要打开」选项。macOS 12 的入口在「系统偏好设置 → 安全性与隐私 → 通用」。[Apple 支持说明](https://support.apple.com/zh-cn/102445)

已安装 **1.1.18 或更早版本**的用户，请先退出旧版，再按上述步骤用新镜像手动升级。新版可通过应用菜单中的「检查更新…」获取后续版本。

需要校验安装包时，将同一发行版中的 `.dmg` 和对应的 `.dmg.sha256` 下载到同一文件夹。在该目录的终端中运行以下命令，把 `<版本>` 换成实际版本号。输出 `OK` 表示校验通过。

```sh
shasum -a 256 -c 'USBKeyAssistant-<版本>-apple-silicon.dmg.sha256'
```

## 开发资料

项目由 Swift 原生界面、Rust 后端和 C 硬件协议组成。应用运行和打包使用原生组件，Node.js 仅用于开发测试。

### 当前支持

- Apple 芯片 Mac，构建部署目标为 macOS 12.0。
- FT3000GM HID 设备、公有证书枚举、多设备选择、证书持有者与到期时间显示。
- 受保护 PIN 认证及硬件 RSA-2048 签名/解密；私钥保留在 USBKey 内。
- 与现有网站调用兼容的 JSON-RPC、分离式 CMS 签名和 AES-CBC 数字信封。
- 仅监听本机的 HTTPS/WSS 服务、Origin 与子协议限制、设备拔插通知。
- Swift 管理已保存的证书密码；Rust 管理认证租约、缓存失效、硬件进程超时与回收。
- GitHub Releases 更新检查、下载及 SHA-256 校验。

只实现现有业务需要的接口，不代表兼容原厂所有设备或所有中间件接口。

### 构建应用

需要 Xcode 命令行工具和 Rust/Cargo。Rust 依赖版本已锁定，首次构建需要下载依赖并编译静态链接的 OpenSSL。

```sh
SKIP_PACKAGE=1 make app
make package
```

应用产物在 `build/release/`，对外发布的安装镜像是 `dist/<名称>-<版本>-apple-silicon.dmg`（拖拽安装），默认只生成镜像；如需本地调试旧安装器，可使用 `BUILD_PKG=1 make package` 额外生成 `.pkg`，不会上传发布。构建会检查 Apple 芯片架构、系统动态库依赖、第三方许可证，以及包内不存在 Python/Node/JavaScript 运行时。构建不会安装应用、改变系统证书信任或发布 GitHub Release。

构建所需的数据文件只有 `vendor/netca/netca-trust.sqlite`（60 KB，随仓库提交）。逆向分析与取证产物放在本地 `work/`，不纳入版本库，构建也不再依赖它，详见 [work/README.md](work/README.md)。

### 开发与验证

```sh
make test
make test-assistant-layout
make test-assistant-restart
```

开发测试仅额外需要 Node.js，作为 TLS/WebSocket 测试客户端；硬件桩由 Swift 编译。项目已删除 Python 脚本及旧 JavaScript 后端，证书、CMS 和信封兼容性通过固定测试样本与系统 OpenSSL 验证。构建和发布辅助工具统一在 `scripts/ProjectTools.swift`。

准备本地 TLS 证书后，可独立启动 Rust 桥：

```sh
make tls
make bridge
```

该命令会枚举实际设备。独立运行时未连接 Swift 钥匙串管道，保存密码功能需要通过主应用使用。TLS 信任与实物验证流程见 [安装说明](docs/INSTALL_APPLE_SILICON.md)。

各版本的离线、实物和安装验证范围见[更新日志](CHANGELOG.md)。

实现边界与迁移记录见 [Rust 后端说明](docs/RUST_TRANSPORT.md)，发布流程见 [更新说明](docs/GITHUB_UPDATES.md)。

### 项目目录

- `app/`：Swift 应用及系统集成。
- `rust-transport/`：Rust 网络服务与业务后端。
- `src/`：C 硬件协议和探测工具。
- `scripts/`：构建、发布及开发测试入口。
- `tests/`：Swift 测试、测试支持和固定兼容样本。
- `packaging/`：安装、桌面入口迁移和卸载。
- `docs/`：当前协议、运行及发布说明；`docs/archive/` 保留历史分析。

`make clean` 清理本地产生的构建文件和 Rust 缓存，保留历史发布基线、TLS 配置及取证材料。
