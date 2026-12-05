# SrunFusion macOS 原生客户端（v1.0.0）

**面向 macOS 13+（Apple Silicon M 系列 + Intel Universal2）的零臃肿原生深澜校园网客户端**

- **极低资源占用架构**：与 Windows `SrunFusion` 保持同一设计原则——**Rust 静态核心 (`libsrunfusion_core.a` + 复用 `srun-vpn-core`) + 纯 Apple SwiftUI / AppKit 原生界面**，无 Electron、无 WebView / Chromium、无第三方 Swift 依赖包、无常驻 root/系统内核驱动。
- **完整三合一功能**：
  1. **有线 PPPoE（S4 动态编码 + 校园校时偏移）**：通过系统 `scutil --nc` 调用 macOS 原生 PPPoE 服务，零临时进程残留。
  2. **无线 DHCP + `{SRBX1}` Portal**：使用 macOS `IP_BOUND_IF` 将认证请求固定到物理 Wi-Fi 网卡，安全上下线并自动防串网。
  3. **校外 VPN（用户态 `smoltcp` + PAC 自动分流）**：支持「保持公网访问」智能分流（自动备份并保留 Clash / Surge / 系统现有代理，异常退出重启自动恢复）与「仅校园内网」模式，支持短信二次验证。
- **原生体验与凭据安全**：浅色 / 深色 / 跟随系统、`NSVisualEffectView` 毛玻璃背景与自定义壁纸透明度、菜单栏驻留、连接监控 60s 实时速率曲线、导出脱敏日志，凭据由 **macOS 钥匙串（Keychain）** 加密保存。

> [!NOTE]
> 当前版本已在 GitHub Actions `macos-latest`（Apple Silicon）官方云端环境中完成 **Rust 单元测试、SwiftUI + AppKit Universal2 编译、CLI 自检、`lipo` 校验与 ad-hoc 签名打包**。由于开发者暂缺实体 Mac 校园网实机，无线/PPPoE 校园内网联调欢迎社区实机验证与反馈。

## 使用提示

1. **下载挂载**：从 Release 下载 `SrunFusion_1.0.0_macos_universal.dmg`，将 `SrunFusion.app` 拖入 `Applications`。
2. **首次打开（Ad-hoc 未公证签名放行）**：若 macOS 提示“无法验证开发者”，可执行一次：
   ```sh
   xattr -cr /Applications/SrunFusion.app
   ```
   或在「系统设置 → 隐私与安全性」中点击“仍要打开”。
3. **校外 VPN（可选依赖）**：校园网有线/无线认证**零额外依赖**；如需启用「校外 VPN」兼容旧版服务端 TLS 1.1 通道，请安装 Homebrew OpenSSL 3：
   ```sh
   brew install openssl@3
   ```
4. **有线 PPPoE 准备**：请先在 macOS「系统设置 → 网络 → 添加服务 → 接口选择 PPPoE」中创建一个宽带连接（默认名称建议 `srun-pppoe`），然后在客户端直接填入校园网学号与密码即可由 `SrunFusion` 自动执行校园校时与 `{S4}` 编码拨号。

## 从源码构建 Universal2 `.app` 与 `.dmg`

环境要求：macOS 13+、Xcode Command Line Tools（`swiftc`、`lipo`、`codesign`、`hdiutil`）、Rust 1.91+（含 `aarch64-apple-darwin` 与 `x86_64-apple-darwin` target）。

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
bash macos-client/srunfusion/scripts/build-macos-app.sh 1.0.0
```

产物位于 `macos-client/srunfusion/dist/SrunFusion_1.0.0_macos_universal.dmg`。

## 开源协议与署名声明

本项目采用 **CC BY-NC-SA 4.0** 协议开源：**禁止任何形式的商业用途**，引用、分发或二次开发须保留原作者署名（`shiran / shiranzby`）与原仓库地址（`https://github.com/shiranzby/SrunFusion`）。
