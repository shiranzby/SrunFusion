<div align="center">

# SrunFusion 全平台校园网客户端

**面向深澜校园网的 `SrunFusion` 全平台开源接入套件**<br>
Windows 原生桌面端（Rust + Direct2D）<br>
macOS 原生桌面端（Rust + SwiftUI/AppKit Universal2）<br>
Linux / OpenWrt Go 版 · Python 版<br>
OpenWrt LuCI 控制面板

[![Version](https://img.shields.io/badge/release-v1.0.3-0078D4?style=flat-square)](https://github.com/shiranzby/SrunFusion/releases/tag/v1.0.3)
[![License: CC BY-NC-SA 4.0](https://img.shields.io/badge/license-CC%20BY--NC--SA%204.0-D97706?style=flat-square)](LICENSE)<br>
[![Windows](https://img.shields.io/badge/Windows-Rust%20%2B%20Direct2D-0078D4?style=flat-square)](windows-client/srunfusion/README.md)
[![macOS](https://img.shields.io/badge/macOS-Universal2%20SwiftUI-111827?style=flat-square)](macos-client/srunfusion/README.md)
[![OpenWrt Go](https://img.shields.io/badge/OpenWrt%20%2F%20Linux-Go%20Zero--Python-00ADD8?style=flat-square)](linux-router/srunfusion/native/README.md)
[![Python 3](https://img.shields.io/badge/Linux%20%2F%20all%20arch-Python%203.10%2B-3776AB?style=flat-square)](linux-router/srunfusion/README.md)

**[🌐 在线交互预览](https://shiranzby.github.io/SrunFusion/)**

</div>

---

## 一、版本总览

| 平台与形态 | 程序 / Release 版本 | OpenWrt IPK 版本 | 运行依赖与产物规模 | 核心定位 |
| --- | --- | --- | --- | --- |
| **Windows 桌面端 (`SrunFusion`)** | `v1.0.0` | — | Windows 10/11 **x64**（`2.16 MB`）& **ARM64**（`1.86 MB`）免安装绿色单文件，零外部运行库 | Rust + Win32 + Direct2D 原生客户端，支持有线 PPPoE、无线 DHCP + Portal、校外 VPN、实时流量曲线与自定义主题壁纸 |
| **macOS 桌面端 (`SrunFusion`)** | `v1.0.0` | — | macOS 13+ Apple Silicon & Intel Universal2（`SrunFusion_1.0.0_macos_universal.dmg` **`3.41 MB`** / `.app` `8.3 MB`；校外 VPN 另按需 `brew install openssl@3`） | Rust 静态核心 + 纯 SwiftUI / AppKit 原生渲染，复用核心协议栈与 Keychain 加密，**已在 GitHub Actions `macos-latest` 完成实机编译与全部核心单测，待校内实体 Mac 联调** |
| **Linux / OpenWrt · Go 原生版（推荐）** | `v1.0.3` | `1.0.3-1`（按 CPU 架构） | **零 Python**；固件仅需 `ppp`、`ppp-mod-pppoe`、`curl`（无线另需 `iw`、`wpa_cli`、`ubus`） | 纯 Go 标准库 `CGO_ENABLED=0` 静态 ELF 单文件（覆盖 14 架构），低内存占用（约 6–11 MB RSS），完整支持有线、无线、双链路聚合与 LuCI 控制 |
| **Linux / OpenWrt · Python 通用版** | `v1.0.3` | `1.0.3-1`（`all` 全架构） | `python3-light`、`ppp`、`ppp-mod-pppoe`、`curl` | 单文件通用 Python 3 实现及全架构兼容 IPK，与 Go 原生版共用完全一致的配置 schema 与 LuCI 前端 |
| **OpenWrt Web 界面 (`luci-app-srunfusion`)** | `v1.0.3` | `1.0.3-1`（`all`） | `luci-base`、`luci-compat`、`luci-lib-nixio`、`luci-lib-jsonc`、`srunfusion` | 「服务 → SrunFusion 校园网」响应式三标签页，自动优先调用 `/usr/bin/srunfusion` 原生内核，仅缺失时回退 Python |

---

## 二、为什么选择 `SrunFusion`？（对比某高校官方客户端体系）

某高校常规接入校园网与校外内网时，通常需同时部署两套独立闭源软件：**深澜（Srun）官方认证客户端（Electron 封装）** 与 **深信服 EasyConnect VPN 客户端（内核虚拟网卡驱动 + 常驻系统服务）**。`SrunFusion` 基于原生系统工程重构整套协议栈：

| 对比维度 | `SrunFusion`（Windows `v1.0.0` · Rust 原生） | 某高校官方深澜认证客户端 | 官方深信服 EasyConnect VPN |
| --- | --- | --- | --- |
| **UI 引擎与技术栈** | **Rust + Win32 API + Direct2D 硬件渲染 + Schannel**；原生直绘，零 Electron / WebView2 / Chromium | **Electron（Chromium + Node.js）封装**：内置完整 Chromium 与 Node 运行时 | 内嵌 Web 容器 + 多组件守护进程混合架构 |
| **进程数与实测资源占用** | **单进程轻量化**：x64 **`2.16 MB`**（ARM64 **`1.86 MB`**）；实测空载/主界面仅 **1 进程、Private Bytes `2.18 MB`、Working Set `7.87–7.89 MB`、4 线程、104 句柄、待机 CPU `0%`** | **Electron 多进程架构**：主进程 + GPU + Renderer 并行，解压体积 **150–300+ MB**，常驻内存普遍 **150–350+ MB**（体量与内存开销较原生方案高数十倍） | UI 进程与多后台守护服务联动，常规内存及存储开销远高于单文件原生端 |
| **网络策略（是否阻断外网/代理）** | **不阻断其他网络连接**：基于用户态 `smoltcp` + 局部 PAC 租约，默认「保持公网访问」仅校内域名/IP 走隧道；完整保留公网直连与 Clash 等本地代理并备份原有代理，异常重启自动复原；另提供可选「仅校园内网」 | 仅覆盖校内门户认证，无校外 VPN 分流能力 | **强制全局路由接管与 DNS 劫持，阻断其他网络连接**：连接后常阻断公网直连、局域网通信及 Clash/系统代理；异常断开易残留路由/DNS 导致全网断流 |
| **后台驻留与系统侵入性** | **免安装、免管理员权限、零开机服务、零内核虚拟网卡驱动**：退出即完全释放进程与内存 | 需安装驻留本地目录，仅覆盖校内场景 | **强制注册多个开机自启 `SYSTEM` 高权限服务**（如 `SangforCSClient`、`SangforPromoteService`、`SangforPWEx` 等）及虚拟网卡驱动；关窗后长期驻留且卸载易留残余 |
| **Windows ARM64 与跨平台覆盖** | 原生提供 **Windows x64 (`2.16 MB`)**、**Windows ARM64 (`1.86 MB`, `PE 0xAA64`)**、**macOS Universal2 (`3.41 MB`)** 与 **OpenWrt/Linux Go 路由器端** | 缺乏原生 Windows ARM64 轻量化支持，无路由器端形态 | 强依赖内核驱动，Windows ARM64 设备易因驱动不兼容无法安装或报错 |
| **认证整合与校园校时** | 单窗口集成 **PPPoE S4（HTTP/NTP 自动校时）**、**无线 DHCP + `{SRBX1}` Portal（`IP_UNICAST_IF` 物理网卡绑定）** 及上游校园路由识别 | 有线/无线/VPN 割裂，无内置校时纠偏与上游环境避让 | 仅覆盖校外 VPN，不处理校内认证 |
| **可观测性与隐私安全** | **源码开放可审计（CC BY-NC-SA 4.0）**：1s 采样 60s 速率曲线、连通性自检与**脱敏日志导出**；凭据由 **DPAPI / Keychain** 本机加密保存 | 闭源黑盒，无速率曲线与可导出脱敏日志 | 闭源黑盒 + 高权限 `SYSTEM` 常驻服务 |

---

## 三、核心功能详解

### 1. Windows 桌面端（`SrunFusion v1.0.0`）
- **双模校园认证（「校园网」页）**：集成有线 PPPoE（校时 + S4 动态编码 + Windows RAS 拨号）与无线 DHCP + `{SRBX1}` Portal（物理无线网卡源地址绑定 + 安全下线），支持连通性即时校验。
- **校外 VPN（「校外 VPN」页）**：内建用户态 `smoltcp` 隧道，支持「保持公网访问（PAC 分流）」与「仅校园内网」切换，自动识别上游校园直连环境并备份恢复系统代理。
- **监控与日志（「连接监控」&「连接日志」页）**：1 秒采样绘制近 60 秒下行/上传曲线、峰值与耗时统计，支持按来源/级别检索与脱敏日志导出。
- **原生渲染与安全（「高级设置」页）**：Win32 + Direct2D 云母质感卡片、浅/深/系统主题、自定义壁纸透明蒙层、自定义图标、托盘驻留及 Windows DPAPI 凭据加密。

### 2. macOS 桌面端（`SrunFusion v1.0.0` · Universal2）
- **轻量原生架构**：Rust 静态核心（`srunfusion_core` + `srun-vpn-core`）搭配纯 SwiftUI / AppKit 渲染，零 Electron / Chromium，`.dmg` 仅 **`3.41 MB`**（Universal2 `.app` `8.3 MB`），无常驻 root 服务。
- **系统网络协同**：`scutil --nc` 调用原生 PPPoE 服务，BSD `IP_BOUND_IF` 绑定物理 Wi-Fi 接口，`getifaddrs`/`if_data` 零子进程速率采样（隐藏至菜单栏自动降频）。
- **安全与代理托管**：凭据存入 **macOS Keychain**，VPN 通过 `networksetup` 备份/恢复既有代理并在异常重启时自动复原；支持 `SMAppService` 登录启动与 `NSVisualEffectView` 毛玻璃。
- **验证边界**：已在 GitHub Actions `macos-latest` 通过全量 Rust 单测、Universal2 编译、`lipo` 与 ad-hoc 签名验证；待校内实体 Mac 联调，详见 [macos-client/srunfusion/README.md](macos-client/srunfusion/README.md)。

### 3. Linux / OpenWrt 路由器端（`Go 原生零 Python` & `Python 通用版`）
- **有线 PPPoE 多拨与校时**：支持校园 HTTP Date / NTP 校时与 SRUN3 临时拨号取时回退；支持 `auto` 网口感应、单口多拨及双物理网口聚合。
- **无线 Portal 与全射频扫描**：支持 OpenWrt netifd 协同及独立 `wpa_supplicant` + DHCP 托管；支持全频段扫描、信道锁定、BSSID 粘性与连续失败冷却。
- **多链路聚合与 IPv6**：支持双有线及「无线 + 有线」按连接负载均衡（`balanced` / `equal` / `round_robin` / `primary`）、校园 IPv6 PD 下发（无 PD 回退 ULA + NAT66）与 MAC 白名单。
- **透明代理与 DNS 共存**：多线分类链自动跳过 Fake-IP 网段（`198.18.0.0/15`）并仅占用 `0x00ff0000` 标记位段（与外部代理 `/0xffff` 掩码按位共存，`fwmark` 冲突预检直接定位规则行）；支持「仅校内域名分流（`campus_only`）」与可选的 **OpenClash / Mihomo 受管钩子同步**（`nameserver-policy` / `fake-ip-filter` / 校内 `DIRECT` 规则，独立于订阅 YAML、停用自动回滚且不改动 `/etc/init.d/openclash`）；LuCI 内置只读共存诊断。若终端自身运行本地 Mihomo/Clash 客户端或离开路由器直连校园网，客户端自身仍需配置校内 `nameserver-policy` / `fake-ip-filter`。
- **OpenWrt LuCI（`luci-app-srunfusion`）**：桌面端无线/有线双栏并排 + 全局高级折叠抽屉，移动端自动切换双按钮视图；实时监测会话速率与脱敏诊断日志。

---

## 四、界面样式预览

> 点击顶部 **[在线交互预览](https://shiranzby.github.io/SrunFusion/)** 或在本地打开 [docs/index.html](docs/index.html)，可直接切换浅色/深色主题、模拟认证连接、查看实时流量曲线及桌面/390px 移动端布局。

### 1. Windows 桌面端（`SrunFusion v1.0.0` · 浅色 / 深色对比）

<table>
  <tr>
    <th width="50%">校园网认证（Win32 + Direct2D · 浅色模式）</th>
    <th width="50%">校园网认证（Win32 + Direct2D · 深色模式）</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/win-campus-light.png" alt="Windows 校园网认证浅色界面" width="100%" /></td>
    <td><img src="docs/screenshots/win-campus-dark.png" alt="Windows 校园网认证深色界面" width="100%" /></td>
  </tr>
  <tr>
    <th>连接监控与 60 秒速率曲线（浅色模式）</th>
    <th>连接监控与 60 秒速率曲线（深色模式）</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/win-monitor-light.png" alt="Windows 连接监控浅色界面" width="100%" /></td>
    <td><img src="docs/screenshots/win-monitor-dark.png" alt="Windows 连接监控深色界面" width="100%" /></td>
  </tr>
  <tr>
    <th>校外 VPN 分流与多网环境识别（浅色模式）</th>
    <th>高级设置与壁纸玻璃透明蒙层（深色模式）</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/win-vpn-light.png" alt="Windows 校外 VPN 界面" width="100%" /></td>
    <td><img src="docs/screenshots/win-settings-dark.png" alt="Windows 高级设置与透明蒙层" width="100%" /></td>
  </tr>
</table>

### 2. OpenWrt LuCI Web · 桌面端（`luci-app-srunfusion 1.0.0-1`）

<table>
  <tr>
    <th width="50%">校园网络（无线 / 有线左右分栏 + 底部全局折叠栏）</th>
    <th width="50%">展开高级设置（全射频信道探测 / 双口聚合 / 多链路）</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/luci-network-desktop.png" alt="LuCI 校园网络桌面端" width="100%" /></td>
    <td><img src="docs/screenshots/luci-network-advanced.png" alt="LuCI 高级设置展开桌面端" width="100%" /></td>
  </tr>
  <tr>
    <th>连接监控（无线 + 有线运行态 + 活动认证会话表）</th>
    <th>连接日志（最近 500 条脱敏运行态 + 拨号汇总）</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/luci-monitor-desktop.png" alt="LuCI 连接监控桌面端" width="100%" /></td>
    <td><img src="docs/screenshots/luci-logs-desktop.png" alt="LuCI 连接日志桌面端" width="100%" /></td>
  </tr>
</table>

### 3. OpenWrt LuCI Web · 移动端（390px 自适应三合一总览）

<table>
  <tr>
    <th width="33%">校园网络（无线 / 有线按钮切换）</th>
    <th width="33%">连接监控（单列聚焦已连接会话）</th>
    <th width="33%">连接日志（标题栏右置刷新按钮）</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/luci-mobile-network.png" alt="LuCI 移动端校园网络" width="100%" /></td>
    <td><img src="docs/screenshots/luci-mobile-monitor.png" alt="LuCI 移动端连接监控" width="100%" /></td>
    <td><img src="docs/screenshots/luci-mobile-logs.png" alt="LuCI 移动端连接日志" width="100%" /></td>
  </tr>
</table>

---

## 五、`v1.0.0` Release 发行包选择指南

本地完整发布归档位于 [`outputs/release-v1.0.0/`](outputs/release-v1.0.0/RELEASE_NOTES.md)（上传 GitHub Release 时直接附带以下文件及 `SHA256SUMS.txt`）：

| 适用环境 | Release 文件名 | 说明 |
| --- | --- | --- |
| **Windows 10/11 x64** | `SrunFusion_1.0.0_windows_x64.exe` | 独立绿色单文件 EXE（`2.16 MB`），双击即用（纯原生 Rust + Schannel，无需额外运行时或解压） |
| **Windows 11 ARM64 (骁龙 X / Surface)** | `SrunFusion_1.0.0_windows_arm64.exe` | 原生 ARM64 单文件 EXE（`1.86 MB`，`PE 0xAA64`；已在 GitHub Actions `windows-11-arm` 实机通过单测与发布编译；校外 VPN 需同目录配备 ARM64 OpenSSL 3 DLL） |
| **macOS 13+ (M 系列 & Intel)** | `SrunFusion_1.0.0_macos_universal.dmg` | Apple Silicon + Intel Universal2 磁盘镜像（`3.41 MB`；SwiftUI/AppKit + Rust 原生渲染，校外 VPN 按需配 `brew install openssl@3`） |
| **OpenWrt Web 界面（必选）** | `SrunFusion_1.0.0-1_luci_all.ipk` | LuCI 响应式界面，配合下方任意一个 `srunfusion_*.ipk` 安装 |
| **OpenWrt ARM64 路由器** | `SrunFusion_1.0.0-1_aarch64_cortex-a53.ipk` | **Go 原生零 Python 版**（适用高通 IPQ60xx / MT798x 等 ARM64 设备） |
| **OpenWrt MIPSEL 路由器** | `SrunFusion_1.0.0-1_mipsel_24kc.ipk` | **Go 原生零 Python 版**（适用 MT7621 / 小米 R3G 等小端 MIPS 设备） |
| **OpenWrt ARMv7 路由器** | `SrunFusion_1.0.0-1_arm_cortex-a7_neon-vfpv4.ipk` | **Go 原生零 Python 版**（适用 IPQ40xx / BCM 等 ARMv7 设备） |
| **OpenWrt x86_64 软路由** | `SrunFusion_1.0.0-1_x86_64.ipk` | **Go 原生零 Python 版**（适用 x86_64 物理机 / PVE / ESXi 虚拟机） |
| **OpenWrt 其他架构（Python 版）** | `SrunFusion_1.0.0-1_python_all.ipk` | **Python 通用版**（依赖固件已安装 `python3-light`） |
| **通用 Linux / 路由器独立单文件** | `SrunFusion_1.0.0_linux_arm64.tar.gz`<br>`SrunFusion_1.0.0_linux_amd64.tar.gz`<br>`SrunFusion_1.0.0_linux_mipsle-softfloat.tar.gz`<br>`SrunFusion_1.0.0_linux_arm-7.tar.gz`<br>`SrunFusion_1.0.0_linux_riscv64.tar.gz` | **Go 原生静态 ELF** 单文件压缩包，解压授予执行权限 `./SrunFusion` 即可交互配置与托管运行 |
| **全架构 Linux Python 单文件** | `SrunFusion_1.0.0_linux_python.py` | **Python 3 通用单文件**，支持任意装有 Python 3.8+ 的 Linux 发行版或路由器 |
| **完整性校验** | `SHA256SUMS.txt` | 所有 `v1.0.0` 发行产物的 SHA-256 校验清单 |

---

## 六、路由器端：Go 原生零 Python 版 vs Python 版

| 对比维度 | Go 原生版（`v1.0.0`，推荐） | Python 通用版（`v1.0.0`） |
| --- | --- | --- |
| **运行时依赖** | **无需 Python / pip / CGO**，单文件静态 ELF | 需要路由器安装 `python3-light` 等组件 |
| **常驻内存占用** | 实测低内存（约 6–11 MB RSS），适合 128 MB 小内存路由 | 受 Python 解释器开销影响通常偏高 |
| **功能对等性** | 有线 PPPoE + 无线 DHCP/Portal + 双口/混合聚合 + IPv6 + LuCI 全命令 100% 对等 | 全部功能一致，共享 `/etc/srunfusion/*.json` 配置 |
| **适用平台** | 交叉编译覆盖 14 个 Linux 架构 | 任意已装 Python 3 的架构（`all`） |

### 透明代理（OpenClash / Passwall / MosDNS）深度共存与平滑迁移

- **防火墙自愈与防冲突**：自动跳过 Fake-IP（`198.18.0.0/15`）、注册 OpenWrt `firewall.include` 响应 `firewall restart` 毫秒级自愈（`reconcile-firewall` / `SIGUSR1`），支持 `routing.passthrough_marks`（如 `0x162/0xffff`）、`routing.extra_excluded_cidrs` 与可选 `dns.hijack_lan_dns`（仅对 LAN 硬编码 `:53` 做本机 `dnsmasq` 重定向，绝不改写 WAN 出站 DNS）。
- **OpenClash 钩子与终态覆写（按需开启、可回滚）**：支持受管同步 `openclash_custom_domain_dns_policy.list` / `openclash_custom_fake_filter.list` / `openclash_custom_rules.list`，以及 `openclash_custom_overwrite.sh` fail-closed 原地 `Value` Ruby 覆写（锁定 `default-nameserver` / `proxy-server-nameserver` 为校内 DNS、可选安全移除 `fake-ip-filter` 中的 `geosite:cn`，全程 `sh -n` 校验与 CAS 回滚）。
- **多插件 DNS 污染只读诊断**：`srunfusion doctor` 与 LuCI 同步检测 `openclash.@dns_servers` 残余公网 DNS、`/tmp/dnsmasq.d/*.conf` 外部上游、`turboacc.dns_caching`、`mosdns` / `shadowsocksr` / `passwall` 及 `fwmark` 冲突。
- **旧版 `srun71` 平滑迁移**：内置 `srunfusion migrate-srun71 --dry-run [--openclash-preset]`，无损转换 `/etc/srun71/config.json`、清理旧默认 `8.8.8.8` 并完整保留 `/etc/srun71/` 作为冷备；详见 [路由器详细使用与迁移手册](linux-router/srunfusion/docs/SRUNFUSION_USER_GUIDE.md)。

---

## 七、快速安装与源码构建

### OpenWrt 快速安装（以 ARM64 Go 原生版为例）

```sh
# 1. 上传 SrunFusion_1.0.0-1_aarch64_cortex-a53.ipk 与 SrunFusion_1.0.0-1_luci_all.ipk 到路由器 /tmp
opkg update
opkg install /tmp/SrunFusion_1.0.0-1_aarch64_cortex-a53.ipk /tmp/SrunFusion_1.0.0-1_luci_all.ipk

# 2. 按需启用守护进程，或直接在 LuCI「服务 → SrunFusion 校园网」页面图形化配置
/etc/init.d/srunfusion-pppoe enable && /etc/init.d/srunfusion-pppoe start
/etc/init.d/srunfusion-wifi enable  && /etc/init.d/srunfusion-wifi start
```

> 通用 Linux 单文件使用可运行 `chmod +x SrunFusion && ./SrunFusion` 进入中文交互主菜单，详见 [Go 原生版说明](linux-router/srunfusion/native/README.md) 与 [OpenWrt 打包安装手册](linux-router/srunfusion/packaging/openwrt/README.md)。

### 从源码构建与验证

#### 1. Windows 客户端（Rust 1.91+ / MSVC / Windows SDK，支持 x64 & ARM64）

```powershell
cd windows-client/srunfusion
cargo test --workspace --offline --locked
cargo build --release --locked
# 若需构建 Windows ARM64 原生版：
# rustup target add aarch64-pc-windows-msvc
# cargo build --release --locked --target aarch64-pc-windows-msvc
```

> 若仓库路径包含非 ASCII 字符，请附加 `--target-dir "$env:TEMP\srunfusion-target"`。详见 [windows-client/srunfusion/README.md](windows-client/srunfusion/README.md)。

#### 2. macOS 桌面端（macOS 13+ / Xcode CLT / Rust 1.91+）

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo test --manifest-path windows-client/srunfusion/vpn-core/Cargo.toml
cargo test --manifest-path macos-client/srunfusion/core/Cargo.toml
bash macos-client/srunfusion/scripts/build-macos-app.sh 1.0.0
```

> 产物生成于 `macos-client/srunfusion/dist/SrunFusion_1.0.0_macos_universal.dmg`。详见 [macos-client/srunfusion/README.md](macos-client/srunfusion/README.md)。

#### 3. Linux / OpenWrt 路由器端（Go 1.24+ / Python 3.10+）

```sh
cd linux-router/srunfusion

# Go 原生版静态检查、单测与 14 架构交叉编译
(cd native && go vet ./... && go test -count=1 ./...)
python3 tools/build-srunfusion-native.py --jobs 4

# 构建 Go 原生零 Python OpenWrt IPK（按设备架构指定）
python3 packaging/openwrt/build-ipk.py --runtime native --architecture aarch64_cortex-a53 --skip-build

# 构建 Python 单文件与 all 架构 IPK
python3 tools/build-srunfusion-release.py
python3 packaging/openwrt/build-ipk.py --runtime python --skip-build

# 全量集成回归测试（Python + Go + IPK 结构验证）
python3 -m unittest discover -s tests -q
```

---

## 八、仓库目录结构

```text
SrunFusion/
├─ .github/workflows/
│  ├─ macos-build.yml                      # GitHub Actions macOS Universal2 编译测试工作流
│  └─ windows-arm64-build.yml              # GitHub Actions Windows ARM64 原生编译测试工作流
├─ LICENSE                                 # CC BY-NC-SA 4.0 许可协议（非商用 · 须署名 · 同协议共享）
├─ README.md                               # 项目总览、对比分析、截图展示与 Release 导引
├─ docs/                                   # GitHub Pages 静态零后端预览站
│  ├─ index.html                           # Windows + OpenWrt LuCI 交互式网页预览
│  └─ screenshots/                         # README 展示截图 (Windows 浅/深 + LuCI 桌面/移动端)
├─ outputs/
│  └─ release-v1.0.0/                      # v1.0.0 Release 二进制、DMG、IPK、校验清单与发布说明（git 忽略，本地汇总）
├─ windows-client/
│  └─ srunfusion/                          # Windows 客户端源码 (Rust + Direct2D, v1.0.0)
│     ├─ README.md                         # Windows 构建与交付说明
│     ├─ Cargo.toml / Cargo.lock
│     ├─ src/                              # 主程序与 Win32/Direct2D/认证/VPN 实现
│     ├─ vpn-core/                         # 跨平台校外 VPN 独立核心 crate (Windows + macOS)
│     ├─ checks/                           # Rust 校验与快照测试
│     ├─ scripts/                          # 验证与打包辅助脚本
│     └─ docs/                             # 图标、版本与离线交付文档
├─ macos-client/
│  └─ srunfusion/                          # macOS 客户端源码 (Rust + SwiftUI/AppKit Universal2, v1.0.0)
│     ├─ README.md                         # macOS 架构与使用说明
│     ├─ core/                             # srunfusion_core 静态库 + C ABI 头文件 + CLI
│     ├─ app/                              # 纯原生 SwiftUI + AppKit 界面与 Keychain 托管
│     └─ scripts/build-macos-app.sh        # Universal2 .app 与 .dmg 一键编译打包脚本
└─ linux-router/
   └─ srunfusion/                    # Linux / OpenWrt 源码 (Go + Python + LuCI, v1.0.0)
      ├─ README.md                         # 路由器端架构、构建与测试说明
      ├─ native/                           # Go 原生版 v1.0.0 (纯标准库，零 CGO)
      │  └─ README.md                      # Go 原生单文件使用与编译指南
      ├─ src/                              # Python 版 v1.0.0 模块化源码
      ├─ tests/                            # Python + Go + IPK 打包集成测试套件
      ├─ packaging/
      │  └─ openwrt/                       # OpenWrt IPK 打包脚本与 LuCI 包文件
      │     ├─ README.md                   # Go 原生 / Python IPK 构建与安装手册
      │     ├─ build-ipk.py                # 一键生成 srunfusion 与 luci-app-srunfusion IPK
      │     └─ packages/                   # srunfusion 与 luci-app-srunfusion 打包骨架
      ├─ tools/
      │  ├─ build-srunfusion-native.py           # 14 架构静态 ELF 交叉编译脚本
      │  └─ build-srunfusion-release.py        # Python 单文件打包脚本
      └─ docs/
         └─ SRUNFUSION_USER_GUIDE.md         # 命令行与路由器详细使用手册
```

---

## 九、开源协议与非商业声明

本项目基于 [**CC BY-NC-SA 4.0（署名-非商业性使用-相同方式共享 4.0 国际许可协议）**](LICENSE) 开放源代码。使用、复制、修改、二次开发或分发本项目（含源码、发行二进制及衍生版本），必须严格遵守以下条款：

1. **严禁商业用途（NonCommercial）**：禁止将本项目源码、编译产物、界面样式或任何衍生版本用于商业盈利（包括但不限于有偿出售软件/下载链接、淘宝/闲鱼等平台售卖预刷路由器或客户端、提供付费代装/代配置服务、集成进闭源或商业产品等）。
2. **必须显著署名（Attribution）**：任何引用、分发或二次开发均须在项目说明（README）、软件「关于」页及发布说明的醒目位置保留原作者署名（**`shiran / shiranzby`**）与原仓库地址（**`https://github.com/shiranzby/SrunFusion`**），并如实标明所作修改。
3. **相同方式共享（ShareAlike）**：任何二次开发或衍生作品公开发布时，必须继续以 **`CC BY-NC-SA 4.0`** 协议完整开放全部源码，不得转为闭源或变更为商业/更宽松协议。
4. **免责与合规**：本软件按“现状（AS IS）”提供，作者不承担任何因使用本软件引起的网络异常或连带责任；请在遵守所在高校网络管理规定的前提下仅用于个人学习与合规接入。

> [!IMPORTANT]
> 完整中英文约束条款与官方协议链接请参见根目录 [LICENSE](LICENSE)。欢迎个人用户与技术爱好者在遵循上述条款的前提下学习交流与提交 PR。
