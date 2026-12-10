# SrunFusion v1.0.0 单文件版使用说明

面向 Linux / OpenWrt 的有线 PPPoE 接入和独立无线 DHCP + Portal 接入。迁移、分发只需一个 `SrunFusion_1.0.0_linux_python.py`，菜单、监控、自启动安装和运行逻辑均内置。无线服务不会覆盖现役有线 PPPoE 配置。

## 第一次使用

把 `SrunFusion_1.0.0_linux_python.py` 上传到路由器，例如 `/root/SrunFusion_1.0.0_linux_python.py`，通过 SSH 执行：

```sh
python3 /root/SrunFusion_1.0.0_linux_python.py
```

无参数直接进入保留 7.0d 操作习惯的主菜单：

```text
1) 启动连接
2) 断开连接
3) 账号连接配置
4) 查看日志
5) 监控面板
6) 安装开机自启
7) 卸载服务
8) 设置时间
9) 重新连接
0) 退出
```

新设备先选 **3 账号连接配置** 添加账号、选择负载均衡与 IPv6 共享方式，再选 **6** 安装自启。物理 WAN、LAN 接口及网段放在负载均衡的高级接口配置中。

服务已安装时，菜单 **6** 是幂等操作，只检查或启用自启。需要启动已停止的服务可选菜单 **1**。更新脚本使用显式 `install` 命令。

## 安装后的唯一入口

```sh
python3 /root/srunfusion/srunfusion.py
```

此路径是设备上唯一现役 Python 脚本。账号和偏好保存在私有 `/etc/srunfusion/config.json`，不会写入分发脚本。

## 有线 PPPoE

有线主线继续由 Python v1.0.0 管理，支持多账号 PPP 会话、按连接分流、校园 DNS、IPv6 PD/NAT66、菜单和 procd 自启动。无线服务和 LuCI 不会自动停用现役有线入口。

每个 PPPoE 账号可以在配置中指定 `physical_interface`。省略该字段或设为空时，
账号继承顶层 `physical_interface`，兼容旧配置；填写 `eth0`、`eth1` 等接口名后，
该账号会在对应物理接口上创建自己的 macvlan 和 PPP 会话。`auto` 继续按当前有
载波的接口自动选择。启用多个物理接口前应分别确认载波、协商速率和对端交换端口，
再进行真实拨号验收。

双 PPP 会话提供独立的 PPP 出口和按连接分流能力。它不会自动把单个 TCP 连接的
吞吐相加，能否获得总吞吐提升取决于连接数量、路由策略、对端服务和两条链路的
实际协商速率。

## 无线配置

无线配置文件为 `/etc/srunfusion/wifi.json`。配置分为两种模式：

- `network` 非空时，表示 OpenWrt netifd DHCP 逻辑接口。netifd 负责 STA 和 DHCP，Srun 负责 BSSID、租约、Portal 和校园资源状态。
- `network` 为空且 `interface` 已指定时，表示普通 Linux 专用 STA。Srun 会在 `/var/run/srunfusion-wifi/<interface>/` 生成自己的配置，启动自己的 `wpa_supplicant`，关联完成后启动一个 `dhclient` 或 `udhcpc`。

普通 Linux 示例：

```json
{
  "network": "",
  "interface": "wlan0",
  "ssid": "NCHU_Wireless",
  "preferred_bssid": "",
  "runtime_dir": "/var/run/srunfusion-wifi",
  "portal_url": "http://10.1.88.4",
  "ac_id": "auto",
  "username": "<SRUN_USERNAME>",
  "password": "<SRUN_PASSWORD>",
  "resource_url": "http://web.nchu.edu.cn/",
  "resource_marker": "",
  "reconnect_delay": 3,
  "failure_cooldown": 30,
  "dhcp_timeout": 20
}
```

配置和启动：

```sh
python3 /root/SrunFusion_1.0.0_linux_python.py wifi-config --config /etc/srunfusion/wifi.json
python3 /root/SrunFusion_1.0.0_linux_python.py wifi-check --config /etc/srunfusion/wifi.json
python3 /root/SrunFusion_1.0.0_linux_python.py wifi-daemon --config /etc/srunfusion/wifi.json
```

服务按以下顺序确认无线状态：

```text
扫描同名 SSID
  → 选择 BSSID 和频率
  → 确认关联
  → 确认 IPv4 租约与网关
  → Portal 登录和在线状态
  → 校园资源探测
```

`associated` 只代表已经关联，`leased` 代表已经取得有效 IPv4，`online` 代表 Portal 已确认。没有租约时不会提交 Portal。

首次确认关联后会立即固定当前 BSSID。断线后默认等待 3 秒，失败 BSSID 冷却 30 秒。异步扫描会等待新结果出现或达到 8 秒上限。当前 BSSID 仍可用时会优先保持，只有当前 AP 不可用、DHCP 超时或被冷却后才切换同名 AP。普通 Linux 发现外部 `wpa_cli` 控制 socket 时会复用外部 supplicant，不启动第二个 supplicant，也不停止外部网络管理器。

## 无线状态和停止

```sh
python3 /root/SrunFusion_1.0.0_linux_python.py wifi-status
cat /var/run/srunfusion-wifi/status.json
iw dev wlan0 link
ip -4 addr show dev wlan0
ip -4 route show dev wlan0
```

停止服务会注销本进程拥有的 Portal 会话，停止本进程启动的 DHCP 和 supplicant，并删除本进程创建的运行文件。OpenWrt netifd 模式只恢复本服务修改的 BSSID，并把 DHCP 生命周期交还给 netifd。

## 自动取时和认证

```text
开机启动同一脚本
  → 尝试可达的校园时间源
  → 无通路时，主账号以 SRUN3 建立临时 PPP
  → 绑定临时 PPP 取得真实 SNTP / HTTP Date 并校时
  → 停止临时会话，以 S4 启动正式账号
```

默认校园时间源：

```text
ntp://10.1.1.1
http://10.1.88.4/
ntp://10.1.88.4
```

`ntp://` 使用 SNTP，`http://` 读取服务器实际返回的 HTTP Date。临时会话没有取到有效时间时明确等待，不把保存的旧时间当作本次校时成功。

## 负载均衡、IPv6 和 DNS

负载均衡、IPv6 共享、校园 DNS 保护和恢复默认设置仍由主菜单 **3** 管理。账号、接口、路由和 DNS 配置不会因为新增无线服务自动改变。每个 PPPoE profile 可以设置独立的 `physical_interface`，留空时继承顶层接口，适合两个物理网口分别建立 PPP 会话。

IPv6 共享优先使用校园下发的 PD。没有 PD 时可以使用已配置的 ULA + NAT66 方案，但单机窄范围验通不能替代多设备自动下发验收。

校园 DNS 默认把 `nchu.edu.cn` 及其子域名定向到 `10.1.1.1`，默认全局上游仅保留 `10.1.1.1`（避免校园网封锁外部明文 53 端口导致 `8.8.8.8` 超时）。

### 与 OpenClash / Passwall / MosDNS 等透明代理共存

1. **Fake-IP 自动跳过与外部代理透传（`extra_excluded_cidrs` / `passthrough_marks`）**：
   - 多线分类链（iptables `SF_MARK` / nftables `classify`）默认跳过 `198.18.0.0/15`（RFC2544 / Mihomo / sing-box Fake-IP 网段），避免透明代理 `REDIRECT` / `TPROXY` 连接被打上多线 `CONNMARK`。
   - 可在 `routing.extra_excluded_cidrs` 追加内网组网或旁路网段（如 ZeroTier / Tailscale / EasyTier 子网，同时在 `openclash_direct_rules` 开启时自动同步 `IP-CIDR,...,DIRECT,no-resolve`），以及在 `routing.passthrough_marks` 配置外部代理标记掩码（例如 `"0x162/0xffff"`），命中的报文直接 `RETURN` 放行，消除 Real-IP TPROXY 竞争。
2. **`fwmark` 位段隔离（`0x00ff0000`）与防火墙自愈**：
   - SrunFusion 仅占用连接标记的 `0x00ff0000` 位段。若外部代理插件（如 `luci-app-openclash`）添加了无掩码的 `ip rule add fwmark 0x162 table 354`（内核默认掩码 `0xffffffff`），预检会拒绝激活并输出冲突规则原文；请将外部代理的 `fwmark` 规则限定为非重叠掩码（如 `0x162/0xffff`）即可零冲突按位共存。
   - **防火墙自愈**：`Owner` 幂等判断已校验内核规则链/nft 表真实存在，且打包脚本自动注册 UCI `firewall.srunfusion` include（调用 `srunfusion reconcile-firewall` 向守护进程发送 `SIGUSR1`），外部插件（如 TurboACC / OpenClash）执行 `/etc/init.d/firewall restart` 后无需重启 SrunFusion 即可秒级无感自愈 LAN NAT 与多线规则。
3. **仅校内域名分流（`campus_only`）与 LAN 硬编码 `:53` 兜底（`hijack_lan_dns`）**：
   - 使用 OpenClash（接管 `dnsmasq` 上游至 `127.0.0.1#7874`）或 MosDNS 时，可在终端菜单 **DNS 配置 → 7) 仅校内域名分流开关**、LuCI **全局高级设置 → 校园 DNS 与代理共存** 或配置中设置 `"campus_only": true`（或显式 `"servers": []`），`srunfusion-dns.conf` 仅写入 `server=/<校内域名>/10.1.1.1` 与 `rebind-domain-ok`，不再写入全局 `server=` 行。
   - 若局域网子设备（电视、手机 App、IoT）写死了 `8.8.8.8:53` 等外部 DNS，可按需开启可选开关 `"dns.hijack_lan_dns": true`（在 `nat PREROUTING` 尾部追加 `REDIRECT --to-ports 53` 至本机 `dnsmasq`，自动排除路由器本机、校内 DNS 与 `extra_excluded_cidrs`，且绝不盲目改写 WAN `OUTPUT :53` 避免外网 DNS 污染）。
4. **OpenClash / Mihomo 受管钩子与终态覆写（默认关闭，按需开启）**：
   - **`.list` 钩子同步（`"openclash_sync": true`，菜单 `DNS → 8)`）**：以 `# BEGIN SRUNFUSION MANAGED` / `# END SRUNFUSION MANAGED` 受管区块安全写入 `/etc/openclash/custom/openclash_custom_domain_dns_policy.list`、`openclash_custom_fake_filter.list` 及可选 `openclash_custom_rules.list`（`"openclash_direct_rules": true`；可选 `"openclash_edu_fallback": true` 追加 `+.edu.cn`），并通过 `/var/run/srunfusion/openclash.json` CAS 快照管理 UCI 开关回滚。
   - **终态覆写同步（`"openclash_overwrite_sync": true`，菜单 `DNS → 9)`）**：在已有的 `/etc/openclash/custom/openclash_custom_overwrite.sh` 最后一个顶层 `exit 0` 前插入受管区块：
     - `"openclash_enforce_bootstrap_dns": true`（默认随终态覆写开启）：强制锁定 `dns.default-nameserver` 与 `dns.proxy-server-nameserver` 为 `[<campus_server>]`，防止更换订阅后公共引导 DNS 在校园网丢包；
     - `"openclash_strip_geosite_cn": false`（可选开启，建议配合 OpenClash `enable_meta_sniffer=1`）：安全移除 OpenClash 自动注入的 `fake-ip-filter` 中 `geosite:cn`，解决 `ssl.gstatic.com` / `fonts.gstatic.com` 绕过 Fake-IP 误走国内 CDN 超时的问题；
     - 严格 Fail-Closed：在 `write_ruby_part` 下直接原地修改 OpenClash 内存中的 `Value` Hash（`threads.each(&:join); threads.clear; yaml_file_path='$_sf_cfg'; if Value.is_a?(Hash); sf_val = Value; ...; end; nil`），带完整 `nil`/`is_a?` 防护、独立 `ruby -ryaml` 兜底、`sh -n` 语法校验与 `0755` 权限保持；脚本缺失、非 Ruby 覆写脚本或存在前置 `exit` 时拒绝改动；停用或清理时自动摘除受管区块并保留用户自定义行。不修改 `/etc/init.d/openclash`，同步后请按需重启 OpenClash 生效。
5. **多插件 DNS 污染源只读诊断（`doctor` & LuCI）**：
   - 执行 `srunfusion doctor`（Go 与 Python 均支持）或在 LuCI「校园 DNS 与代理共存」卡片查看只读诊断：自动扫描 `openclash.@dns_servers` 残余公网 DNS、`/tmp/dnsmasq.d/*.conf`（排除 `srunfusion-dns.conf`）非校内全局上游、`turboacc.config.dns_caching`（pdnsd）、`mosdns` / `shadowsocksr` / `passwall` / `passwall2` 启用状态、`fwmark` 冲突及 `enable_meta_sniffer` 建议。
6. **路由器本机 `OUTPUT` 与客户端代理边界**：`SF_MARK` 仅挂载在 `PREROUTING -i <lan> -s <lan_subnet>` 负责局域网转发流量多线均衡，不拦截路由器本机 `OUTPUT` 进程。若终端自身运行独立 Mihomo/Clash 客户端（如浏览器插件内嵌核心、Sparkle / Clash Verge）或离开路由器直连校园网，客户端自身仍需维护对应校内域名的 `nameserver-policy` 与 `fake-ip-filter`。

### 从旧版 `srun71` 平滑迁移至 `SrunFusion`（零删旧配置、可秒级回退）

若路由器当前运行旧版 `srun71`（`/etc/srun71/config.json`），可使用内置的 `migrate-srun71` 命令完成无损迁移（**绝不修改或删除 `/etc/srun71/`，完整保留作为冷备**）：

```sh
# 1. 只读预检（不写盘，输出迁移变更项与 OpenClash 推荐参数预览，且绝不回显密码）
srunfusion migrate-srun71 --source /etc/srun71/config.json --config /etc/srunfusion/config.json --dry-run

# 2. 正式生成新配置（保留全部账号/密码/unit/weight/mac/ipv6/routing/time，并自动清理旧默认 8.8.8.8）
#    如路由器同时运行 OpenClash，可附加 --openclash-preset 一键启用推荐共存参数：
srunfusion migrate-srun71 --source /etc/srun71/config.json --config /etc/srunfusion/config.json --openclash-preset

# 3. 切流前只读诊断（不中断现役 srun71 连接）
srunfusion doctor

# 4. 切流窗口（停旧启新，建议在本地 LAN SSH 终端执行）
/etc/init.d/srun71-pppoe stop && /etc/init.d/srun71-pppoe disable
/etc/init.d/srunfusion-pppoe enable && /etc/init.d/srunfusion-pppoe start

# 5. 如需回退至旧版 srun71（/etc/srun71 原封未动）
/etc/init.d/srunfusion-pppoe stop && /etc/init.d/srun71-pppoe start
```

## OpenWrt IPK 与 LuCI

推荐构建 **Go 原生零 Python 版**（例如 `aarch64_cortex-a53`、`mipsel_24kc`、`x86_64`），也可构建 **Python v1.0.0 `all` 架构版**：

```sh
# Go 原生零 Python IPK（推荐）
python3 tools/build-srunfusion-native.py
python3 packaging/openwrt/build-ipk.py --runtime native --architecture aarch64_cortex-a53 --skip-build

# Python 全架构兼容 IPK
python3 tools/build-srunfusion-release.py
python3 packaging/openwrt/build-ipk.py --runtime python --skip-build
```

安装前备份现有配置：

```sh
cp -p /etc/srunfusion/config.json /tmp/srunfusion-config.json
opkg install /tmp/SrunFusion_1.0.0-1_aarch64_cortex-a53.ipk
opkg install /tmp/SrunFusion_1.0.0-1_luci_all.ipk
```

LuCI 页面提供「校园网络」「连接监控」「连接日志」三个入口，统一支持有线 PPPoE（含双物理口多拨）与无线 DHCP + Portal（含射频支持信道探测、SSID 扫描优选与无线+有线多链路聚合）。Go 原生版无需 `python3-light`，无线管控需要固件提供 `iw`、`wpa_cli`、`ubus` 和 DHCP 客户端。安装包不会覆盖现役 `/etc/init.d/srunfusion` 或 `/etc/init.d/srun-pppoe`。

无线服务需要显式启动：

```sh
/etc/init.d/srunfusion-wifi enable
/etc/init.d/srunfusion-wifi start
```

### LuCI 三页结构说明

- **校园网络**：桌面端左右分栏同时展示无线认证（DHCP + Portal）与有线认证（PPPoE），各自折叠对应高级设置；移动端提供简洁的双按钮切换器；页面底部集成全局多链路聚合、IPv6、时间同步与校园 DNS / 代理共存折叠设置。
- **连接监控**：统一展示无线与有线连接运行状态、活动「认证会话」流量与在线时长，支持 1/3/5/10 秒自动刷新（默认 3 秒）。
- **连接日志**：汇总拨号日志、运行态诊断事件与相关系统日志（已脱敏，最多显示最近 500 条），标题栏内置日志刷新按钮。

以上配置继续使用 `/etc/srunfusion/config.json` 与 `/etc/srunfusion/wifi.json`，空密码提交保留已有凭据。

## 更新与恢复

```sh
python3 /root/SrunFusion_1.0.0_linux_python.py install
python3 /root/srunfusion/srunfusion.py rollback
```

更新会保存安装前文件和服务状态。失败时恢复安装前文件和服务状态。
