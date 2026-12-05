# SrunFusion Go 原生版（`v1.0.0`）

纯 Go 标准库实现，关闭 CGO（`CGO_ENABLED=0`、`netgo,osusergo`）编译为无外部动态库依赖的静态 ELF 单文件。路由器或 Linux 主机**无需 Python、pip、Go 或 C 编译器**，拷贝对应架构的单一可执行文件即可运行完整功能。

## 支持能力与功能对齐

已完整包含 SrunFusion 路由器端的全部核心能力：

- **有线 PPPoE 管理**：校园取时 + SRUN3 临时取时引导 + S4 多账号拨号、按连接负载均衡（`iptables` / `nft` 双后端）、`dnsmasq` 校园 DNS 保护、IPv6 PD / ULA NAT66 共享、中文交互式终端配置菜单与监控面板。
- **无线 DHCP + Portal（`portal.go` / `wifi.go` / `wireless.go`）**：`{SRBX1}` Portal 客户端（纯 Go `SO_BINDTODEVICE` + 源 IPv4 绑定 HTTP/HTTPS，无需 `curl`）、同名 SSID 状态机、射频硬件信道探测（`wifi-channels`）、QSDK STA 优化与 `WirelessIPv6Bridge`。
- **多链路聚合 & LuCI 配置 CLI（`settings_cli.go`）**：支持双有线、有线+无线聚合（保留无线路由单元 `240..254`）；完整响应 LuCI JSON stdin 子命令（`wifi-save`、`wifi-check`、`wifi-credential-save`、`wifi-status`、`wifi-channels`、`wifi-daemon`、`pppoe-check`、`pppoe-interface-save`、`pppoe-account-save`、`preferences-save`）。

## 运行路径约定

程序会根据自身可执行文件名自动选择默认配置与运行时路径，也可随时通过 `--config` 与 `--runtime` 参数覆盖：

| 调用方式 | 配置文件目录 | 运行时目录 | 适用场景 |
| --- | --- | --- | --- |
| 作为 **`/usr/bin/srunfusion`**（OpenWrt IPK 安装或设置 `SRUNFUSION_OPENWRT_PATHS=1`） | `/etc/srunfusion/config.json`<br>`/etc/srunfusion/wifi.json` | `/var/run/srunfusion/`<br>`/var/run/srunfusion-wifi/` | 与 OpenWrt LuCI、init.d（`srunfusion-pppoe` / `srunfusion-wifi`）无缝配合 |
| 作为独立 **`SrunFusion`** 上传手工测试 | `/etc/srunfusion/config.json`<br>`/etc/srunfusion/wifi.json` | `/var/run/srunfusion/`<br>`/var/run/srunfusion-wifi/` | 与既有配置完全隔离，避免测试阶段影响现役服务 |

## 常用命令

```sh
chmod 755 SrunFusion
./SrunFusion version         # 查看版本、架构与 python_required: false
./SrunFusion doctor          # 只读检查固件 pppd、插件、防火墙、iw、odhcp6c 等依赖
./SrunFusion wifi-channels   # 探测各无线射频接口与实际支持信道
./SrunFusion resource-probe  # 查看进程内存占用（VmRSS）与堆状态
./SrunFusion                 # 无参数进入中文交互式主菜单
```

- `install` / `connect` / `stop` / `restart` / `uninstall`：管理独立原生 procd 服务。
- `daemon` / `wifi-daemon`：前台运行有线或无线守护进程（供 procd 托管）。

## 固件系统要求

无需 Python 不代表无需内核与网络底座，运行对应模式时固件仍需提供：

- **有线 PPPoE**：`pppd`、`rp-pppoe.so`/`pppoe.so` 插件、内核 PPP/macvlan 支持。
- **均衡与共享**：`iptables`/`iptables-restore` 或 `nft` + conntrack；IPv6 共享需 `odhcp6c`、`odhcpd`、`uci`、`ubus`；DNS 保护复用 `dnsmasq`。
- **无线模式**：`iw`、`wpa_cli`（`wpad` 或独立 `wpa-cli`）、`ubus`（OpenWrt）或 `wpa_supplicant` + `udhcpc`/`dhclient`（通用 Linux）。

## 编译与交叉构建

```sh
# 1. 运行 Go 静态检查与全部单元测试
cd linux-router/srunfusion/native
go vet ./...
go test -count=1 ./...

# 2. 在 linux-router/srunfusion 目录交叉编译全部 14 个架构
cd ..
python3 tools/build-srunfusion-native.py --jobs 4
```

交叉编译产物输出至 `dist/SrunFusion-Native-1.0.0/<target>/SrunFusion`，覆盖 `linux-arm64`、`linux-mipsle-softfloat`、`linux-mips-softfloat`、`linux-arm-5/6/7`、`linux-amd64`、`linux-386`、`linux-mips64/64le`、`linux-ppc64le`、`linux-riscv64`、`linux-loong64`、`linux-s390x`（其中 Loong64 仅支持新世界 ABI）。辅助识别脚本 [select-architecture.sh](select-architecture.sh) 可按 `uname -m` 与字节序辅助匹配产物文件名。
