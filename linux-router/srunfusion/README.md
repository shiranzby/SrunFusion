# Linux / OpenWrt 路由器端（`v1.0.0`）

提供 **Go 原生零 Python 版（`v1.0.0`，推荐）** 与 **Python 版（`v1.0.0`）** 两套功能一致的实现，以及统一的 OpenWrt **LuCI Web 控制面板（`luci-app-srunfusion 1.0.0-1`）**。

## 版本与形态

| 交付形态 | 版本 | 说明 |
| --- | --- | --- |
| **Go 原生零 Python 版** | `v1.0.0` / IPK `1.0.0-1` | 纯 Go 标准库、`CGO_ENABLED=0` 静态 ELF；支持有线 PPPoE、无线 DHCP + Portal、多链路聚合、IPv6、中文终端菜单及全部 LuCI CLI 接口，目标路由器**无需安装 Python** |
| **Python 通用版** | `v1.0.0` / IPK `1.0.0-1` | 模块化源码 `src/srunfusion*.py`，可构建为全架构通用单文件与 `all` 架构 IPK |
| **OpenWrt LuCI 界面** | `1.0.0-1` (`all`) | 「服务 → SrunFusion 校园网」，优先调用 `/usr/bin/srunfusion`，仅当不存在原生二进制时回退 Python |

## 核心功能

- **有线 PPPoE**：开机前自动向校园时间源校时（不可达时自动用 SRUN3 临时会话取时，再切回 S4 正式拨号）；支持单口多账号拨号、`auto` 载波口自动识别（含 USB 转 RJ45）与双物理网口独立拨号。
- **无线 DHCP + Portal**：OpenWrt netifd 模式复用系统 STA 与 DHCP，通用 Linux 模式自主管理私有 `wpa_supplicant` 与 `udhcpc`/`dhclient`（若发现外部控制 socket 则安全复用）；支持全射频信道探测、指定信道/严格锁频、同 SSID 下 BSSID 粘性与失败冷却。
- **多链路聚合与 IPv6**：支持双有线、以及「有线 + 无线」同时连接下的按连接负载均衡（`balanced` / `equal` / `round_robin` / `primary`）；支持 IPv6 PD 前缀下发与无 PD 时自动回退 ULA + NAT66（按 MAC 白名单放行）。
- **LuCI 三标签页设计**：
  - **校园网络**：桌面端左右分栏独立配置无线/有线认证与高级选项，移动端自动切换双按钮模式；底部提供全局多链路聚合、IPv6 与时间设置折叠区。
  - **连接监控**：统一展示无线与有线运行态、活动「认证会话」及实时速率/累计流量（1/3/5/10 秒刷新）。
  - **连接日志**：汇总拨号日志、运行态诊断事件与系统日志，自动脱敏凭据。

## 构建与测试

在 `linux-router/srunfusion` 目录执行：

```sh
# Go 原生版：静态检查 + 单元测试 + 14 平台静态 ELF 交叉编译
(cd native && go vet ./... && go test -count=1 ./...)
python3 tools/build-srunfusion-native.py --jobs 4

# 构建 Go 原生零 Python OpenWrt IPK（按设备架构选择，如 aarch64_cortex-a53 / mipsel_24kc / x86_64）
python3 packaging/openwrt/build-ipk.py --runtime native --architecture aarch64_cortex-a53 --skip-build

# 构建 Python v1.0.0 单文件版及 all 架构 IPK
python3 tools/build-srunfusion-release.py
python3 packaging/openwrt/build-ipk.py --runtime python --skip-build

# 全量回归测试（Python 核心逻辑 + Go 编译对照 + IPK 结构校验）
python3 -m unittest discover -s tests -q
```

## 延伸阅读

- [Go 原生版使用与交叉编译说明](native/README.md)
- [OpenWrt IPK 与 LuCI 打包/安装指南](packaging/openwrt/README.md)
- [SrunFusion v1.0.0 命令行与系统配置详解](docs/SRUNFUSION_USER_GUIDE.md)
