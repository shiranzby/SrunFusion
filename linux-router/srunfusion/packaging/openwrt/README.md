# OpenWrt IPK 与 LuCI 打包及安装说明

本目录脚本 `build-ipk.py` 使用与 OpenWrt `ipkg-build` 一致的 `debian-binary` + `data.tar.gz` + `control.tar.gz` 离线生成 `srunfusion` 与 `luci-app-srunfusion` 安装包，默认优先构建 **Go 原生零 Python 版**，同时保留 **Python 全架构版** 构建选项。

## 两种运行时版本对比

| 包名 / 运行时 | 架构 | IPK 版本 | Depends 依赖 | 内置主程序 |
| --- | --- | --- | --- | --- |
| **`srunfusion`（Go 原生版，默认/推荐）** | 按目标 CPU，如 `aarch64_cortex-a53`、`mipsel_24kc`、`x86_64` | `1.0.0-1` | `ppp, ppp-mod-pppoe, curl`（**无 Python**） | `/usr/bin/srunfusion`（`v1.0.0` 静态 ELF） |
| **`srunfusion`（Python 通用版）** | `all` | `1.0.0-1` | `python3-light, ppp, ppp-mod-pppoe, curl` | `/usr/bin/srunfusion.py`（`v1.0.0`） |
| **`luci-app-srunfusion`** | `all` | `1.0.0-1` | `luci-base, luci-compat, luci-lib-nixio, luci-lib-jsonc, srunfusion` | LuCI 控制器与模板（优先调用 `/usr/bin/srunfusion`） |

> OpenWrt 25.12 起转向 `apk` 包格式，以下 `opkg` `.ipk` 安装包适用于使用 `opkg` 的 OpenWrt 版本（例如 21.02 / 22.03 / 23.05 / 24.10）。

## 构建命令

在 `linux-router/srunfusion` 目录执行：

### 1. 构建 Go 原生零 Python 版（推荐）

```sh
# 交叉编译静态 ELF（如仅构建特定目标可加 --targets linux-arm64）
python3 tools/build-srunfusion-native.py --jobs 4

# 按目标路由器 opkg 架构打 IPK（以 aarch64_cortex-a53 为例）
python3 packaging/openwrt/build-ipk.py --runtime native --architecture aarch64_cortex-a53 --skip-build
```

支持的 OpenWrt 架构映射见 `build-ipk.py` 中的 `NATIVE_ARCH_TARGETS`（如 `aarch64_cortex-a53`、`aarch64_generic`、`mipsel_24kc`、`mips_24kc`、`arm_cortex-a7_neon-vfpv4`、`x86_64`、`riscv64_riscv64` 等）。

### 2. 构建 Python `all` 架构兼容版

```sh
python3 tools/build-srunfusion-release.py
python3 packaging/openwrt/build-ipk.py --runtime python --skip-build
```

构建结果统一输出在 `packaging/openwrt/dist/`。

## 路由器安装与服务启停

先备份现有配置，再安装两份 IPK：

```sh
cp -p /etc/srunfusion/config.json /tmp/srunfusion-config.json 2>/dev/null || true
opkg install /tmp/SrunFusion_1.0.0-1_aarch64_cortex-a53.ipk /tmp/SrunFusion_1.0.0-1_luci_all.ipk
```

包内分别注册两个 procd 服务（安装过程不会自动开启或破坏现役 `/etc/init.d/srunfusion`）：

- **无线守护服务**：`/etc/init.d/srunfusion-wifi`（运行 `wifi-daemon`，管理 `/etc/srunfusion/wifi.json` 及 `95-srunfusion-lease` udhcpc 租约钩子；需固件具备 `iw`、`wpa_cli`、`ubus`）。
- **有线守护服务**：`/etc/init.d/srunfusion-pppoe`（运行 `daemon`，管理 `/etc/srunfusion/config.json`）。

按需手动启用服务：

```sh
# 启用无线认证服务
/etc/init.d/srunfusion-wifi enable
/etc/init.d/srunfusion-wifi start

# 确认无旧版独立 /etc/init.d/srunfusion 冲突后，启用包内置有线认证服务
/etc/init.d/srunfusion-pppoe enable
/etc/init.d/srunfusion-pppoe start
```

> 若设备此前通过老式单文件菜单安装过 `/etc/init.d/srunfusion` 或 `/etc/init.d/srun-pppoe`，需先将其停止、禁用并移出 `/etc/init.d/`，再启用 `srunfusion-pppoe`，以免两个有线守护进程同时拨号冲突。

## LuCI 控制页面

安装后进入 OpenWrt Web 后台 **「服务 → SrunFusion 校园网」**：

1. **校园网络**：桌面端左侧配置无线认证（自动优先可扫到校园 SSID 的 2.4 GHz STA 接口，支持主动扫描射频信道与信号强度展示、支持锁定信道），右侧配置有线 PPPoE（支持双物理网口独立线路）；底部折叠「全局高级设置」支持开启「无线 + 有线」或双口多链路聚合、IPv6 PD/NAT66 与校园时间源设置。
2. **连接监控**：统一展示无线/有线运行态及活动「认证会话」流量速率。
3. **连接日志**：汇总拨号日志、运行态诊断事件与系统日志并自动脱敏凭据。

## 卸载与回退

配置文件 `/etc/srunfusion/` 已列入 `/lib/upgrade/keep.d/srunfusion`，卸载软件不会清除配置：

```sh
/etc/init.d/srunfusion-wifi stop 2>/dev/null || true
/etc/init.d/srunfusion-wifi disable 2>/dev/null || true
/etc/init.d/srunfusion-pppoe stop 2>/dev/null || true
/etc/init.d/srunfusion-pppoe disable 2>/dev/null || true
opkg remove luci-app-srunfusion srunfusion
```
