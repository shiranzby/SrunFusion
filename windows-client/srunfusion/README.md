# SrunFusion v1.0.0 · Windows

由 **shiran** 维护，使用 Rust、Win32 和 Direct2D 实现的深澜校园网桌面客户端（默认面向南昌航空大学），支持有线 PPPoE、无线 DHCP + Portal 与校外 VPN，并提供连接监控、脱敏日志导出与系统托盘驻留。

## 使用说明

下载单文件 `SrunFusion_1.0.0_windows_x64.exe`（可重命名为 `SrunFusion.exe`）双击即可运行；纯原生 Rust + Schannel，无需额外运行时或解压。「高级设置 → 关于」可查看程序版本与项目资料。默认使用内建图标，也可在外观设置中选用自定义图标（说明见 [图标说明](docs/ICON-SOURCE.md)）。

- **有线 PPPoE**：网线直连校园网后选择「PPPoE 有线」，输入账号、密码，客户端根据校准时间编码 S4 账号并通过 Windows RAS 拨号；存在多个宽带连接条目时可在设置中指定。
- **无线 DHCP + Portal**：选择「DHCP 无线」并选定无线网卡与校园 SSID，获取 IPv4 后按绑定网卡提交 `{SRBX1}` Portal 认证，断开时自动注销会话。
- **校外 VPN**：使用校园 VPN 账号与验证码登录，支持「保持公网访问」与「仅校园内网」分流模式，并自动识别上游路由器已接入校园网的环境。

配置默认保存在 `%APPDATA%\SrunFusion`，已记住的密码使用 Windows DPAPI 加密保护。

## 从源码构建

需要 Windows x64、Rust 1.91+、MSVC C++ 工具链及 Windows SDK：

```powershell
# 运行工作区单元测试与静态校验
cargo test --workspace --offline --locked

# 构建发行版 EXE（位于 target\release\SrunFusion.exe）
cargo build --release --locked
```

> 若仓库位于含非 ASCII 字符的路径下，建议通过 `--target-dir "$env:TEMP\srunfusion-target"` 将 Cargo 中间产物放在纯 ASCII 路径下，并在完成后清理。详见 [离线验证与打包说明](docs/OFFLINE-DELIVERY.md)、[版本说明](docs/FUSION-PROGRESS.md) 与 [CC BY-NC-SA 4.0 协议](LICENSE)。
