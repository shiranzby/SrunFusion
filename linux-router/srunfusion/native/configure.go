package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var campusTimeSources = []string{"ntp://10.1.1.1", "http://10.1.88.4/", "ntp://10.1.88.4"}
var defaultDNSServers = []string{"10.1.1.1"}
var policyLabels = map[string]string{"round_robin": "轮询", "equal": "线路均分", "balanced": "按权重分配", "primary": "主线优先 / 故障切换"}
var ipv6Labels = map[string]string{"off": "关闭", "auto": "自动选择（优先公网前缀，无前缀时共享出口）", "pd": "仅使用可分发公网前缀", "nat66": "共享路由器的公网 IPv6 出口"}

type configUI struct {
	Ask      func(string) (string, error)
	Password func(string) (string, error)
	Out      io.Writer
	Devices  func() []M
}

func defaultConfigUI() configUI {
	return configUI{consoleAsk, consolePassword, os.Stdout, listConfigDevices}
}
func configuredTimeSources(c *Config) []string {
	sources := stringList(c.Time["sources"])
	if len(sources) == 0 {
		return append([]string(nil), campusTimeSources...)
	}
	return sources
}
func configDefaultsDNS() M {
	return M{"enabled": true, "campus_only": false, "servers": append([]string(nil), defaultDNSServers...), "campus_enabled": true, "campus_server": "10.1.1.1", "campus_domains": []string{"nchu.edu.cn"}}
}
func profileDisplay(c *Config, id string) string {
	for i, p := range c.Profiles {
		if p.ID == id {
			return DisplayAccount(p, i+1)
		}
	}
	return "未选择"
}
func listConfigDevices() []M {
	data, err := os.ReadFile("/tmp/dhcp.leases")
	if err != nil {
		return nil
	}
	rows := []M{}
	indices := map[string]int{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 {
			label := fields[3]
			if label == "*" {
				label = fields[2]
			}
			mac := strings.ToLower(fields[1])
			row := M{"mac": mac, "ipv4": fields[2], "label": label}
			if index, exists := indices[mac]; exists {
				rows[index] = row
			} else {
				indices[mac] = len(rows)
				rows = append(rows, row)
			}
		}
	}
	return rows
}
func configHeader(c *Config, title string, out io.Writer) {
	fmt.Fprintf(out, "\n========== %s ==========\n当前配置（保存不会立即重拨）:\n", title)
	if len(c.Profiles) == 0 {
		fmt.Fprintln(out, "  账号: 尚未添加")
	}
	for i, p := range c.Profiles {
		state := "停用"
		if p.Enabled {
			state = "启用"
		}
		fmt.Fprintf(out, "  %s  权重%d  %s\n", DisplayAccount(p, i+1), p.Weight, state)
	}
	fmt.Fprintf(out, "  负载均衡: %s / %s\n", enabledLabel(boolean(c.Routing, "enabled", false)), policyLabels[text(c.Routing, "policy", "balanced")])
	mode := text(c.IPv6, "mode", "off")
	fmt.Fprintln(out, "  IPv6共享: "+ipv6Labels[mode])
	if mode != "off" {
		fmt.Fprintf(out, "  IPv6出口: %s / 自动下发%s\n", profileDisplay(c, text(c.IPv6, "upstream_profile", "")), enabledLabel(boolean(c.IPv6, "configure_lan", false)))
	}
	devices := []string{}
	for _, row := range objectList(c.IPv6["devices"]) {
		if boolean(row, "allowed", true) {
			devices = append(devices, cleanText(text(row, "label", text(row, "ipv4", text(row, "mac", "")))))
		}
	}
	if len(devices) == 0 {
		devices = []string{"无"}
	}
	fmt.Fprintln(out, "  已选设备: "+strings.Join(devices, "；"))
	dnsSummary := ""
	if servers, campusOnly, err := dnsEffectiveServers(c.DNS); err == nil {
		if campusOnly {
			dnsSummary = "仅校内域名分流（兼容 OpenClash/MosDNS）"
		} else {
			dnsSummary = strings.Join(servers, ", ")
		}
	} else {
		dnsSummary = strings.Join(defaultDNSServers, ", ")
	}
	fmt.Fprintf(out, "  DNS配置: %s / %s\n", enabledLabel(boolean(c.DNS, "enabled", false)), dnsSummary)
	domains := stringList(c.DNS["campus_domains"])
	if len(domains) == 0 {
		domains = []string{"nchu.edu.cn"}
	}
	protection := enabledLabel(boolean(c.DNS, "campus_enabled", true))
	if !boolean(c.DNS, "enabled", false) {
		protection = "随本服务DNS配置关闭"
	}
	fmt.Fprintf(out, "  校园DNS保护: %s / %s → %s\n", protection, strings.Join(domains, ", "), text(c.DNS, "campus_server", "10.1.1.1"))
	ocSummary := "关闭"
	ocTags := []string{}
	if boolean(c.DNS, "openclash_sync", false) {
		ocTags = append(ocTags, "policy+fake-ip")
		if boolean(c.DNS, "openclash_direct_rules", true) {
			ocTags = append(ocTags, "校内直连")
		}
		if boolean(c.DNS, "openclash_edu_fallback", false) {
			ocTags = append(ocTags, "+.edu.cn")
		}
	}
	if boolean(c.DNS, "openclash_overwrite_sync", false) {
		ocTags = append(ocTags, "终态覆写")
		if boolean(c.DNS, "openclash_enforce_bootstrap_dns", true) {
			ocTags = append(ocTags, "锁引导DNS")
		}
		if boolean(c.DNS, "openclash_strip_geosite_cn", false) {
			ocTags = append(ocTags, "去geosite:cn")
		}
	}
	if len(ocTags) > 0 {
		ocSummary = "开启（" + strings.Join(ocTags, " / ") + "）"
	}
	fmt.Fprintln(out, "  OpenClash共存: "+ocSummary)
	sources := configuredTimeSources(c)
	mode = "自定义取时"
	if strings.Join(sources, "\x00") == strings.Join(campusTimeSources, "\x00") {
		mode = "自动校园取时"
	}
	fmt.Fprintln(out, "  取时方式: "+mode)
	fmt.Fprintln(out, "  时间源: "+strings.Join(sources, ", "))
	fmt.Fprintln(out, "----------------------------------------")
}
func configClone(c *Config) (*Config, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var result Config
	err = json.Unmarshal(data, &result)
	return &result, err
}
func selectProfile(c *Config, ui configUI, prompt string) (int, error) {
	if len(c.Profiles) == 0 {
		fmt.Fprintln(ui.Out, "尚未添加账号。")
		return -1, nil
	}
	answer, err := ui.Ask(prompt)
	if err != nil {
		return -1, err
	}
	if answer == "" || answer == "0" {
		return -1, nil
	}
	index, err := strconv.Atoi(answer)
	if err != nil || index < 1 || index > len(c.Profiles) {
		return -1, errors.New("请选择列表中的账号编号")
	}
	return index - 1, nil
}
func repairConfigUpstream(c *Config) {
	if len(c.IPv6) == 0 {
		return
	}
	id := text(c.IPv6, "upstream_profile", "")
	for _, p := range c.Profiles {
		if p.ID == id && p.Enabled {
			return
		}
	}
	for _, p := range c.Profiles {
		if p.Enabled {
			c.IPv6["upstream_profile"] = p.ID
			return
		}
	}
	c.IPv6["upstream_profile"] = ""
	c.IPv6["mode"] = "off"
	c.IPv6["configure_lan"] = false
}
func accountSettings(c *Config, choice string, ui configUI) error {
	titles := map[string]string{"1": "添加账号", "2": "修改账号", "3": "停用 / 启用账号", "4": "删除账号"}
	configHeader(c, titles[choice], ui.Out)
	if choice == "1" {
		username, err := ui.Ask("校园账号（保留原有域后缀，留空取消）: ")
		if err != nil || username == "" {
			return err
		}
		alias, err := ui.Ask("备注别名（可留空）: ")
		if err != nil {
			return err
		}
		password, err := ui.Password("密码（不显示）: ")
		if err != nil {
			return err
		}
		ids := map[string]bool{}
		units := map[int]bool{}
		for _, p := range c.Profiles {
			ids[p.ID] = true
			units[p.Unit] = true
		}
		n := len(c.Profiles) + 1
		for ids[fmt.Sprintf("account%d", n)] {
			n++
		}
		unit := 10
		for units[unit] && unit < 255 {
			unit++
		}
		if unit > 254 {
			return errors.New("没有可用的账号接口编号")
		}
		c.Profiles = append(c.Profiles, Profile{ID: fmt.Sprintf("account%d", n), Label: fmt.Sprintf("账号%d", len(c.Profiles)+1), Alias: alias, Username: username, Password: password, Unit: unit, Weight: 1, Enabled: true, IPv6Enabled: true})
		return nil
	}
	index, err := selectProfile(c, ui, "请选择账号编号（0返回）: ")
	if err != nil || index < 0 {
		return err
	}
	p := &c.Profiles[index]
	name := DisplayAccount(*p, index+1)
	switch choice {
	case "2":
		fmt.Fprintln(ui.Out, "正在修改"+name+"；密码不回显，留空保留。")
		username, e := ui.Ask("新校园账号（留空保留）: ")
		if e != nil {
			return e
		}
		alias, e := ui.Ask("备注别名（留空保留，输入 - 清除）: ")
		if e != nil {
			return e
		}
		password, e := ui.Password("新密码（留空保留）: ")
		if e != nil {
			return e
		}
		weight, e := ui.Ask(fmt.Sprintf("负载权重 [%d]: ", p.Weight))
		if e != nil {
			return e
		}
		if username != "" {
			p.Username = username
		}
		if alias != "" {
			p.Alias = alias
			if alias == "-" {
				p.Alias = ""
			}
		}
		if password != "" {
			p.Password = password
		}
		if weight != "" {
			p.Weight, e = strconv.Atoi(weight)
			if e != nil {
				return errors.New("请输入有效负载权重")
			}
		}
	case "3":
		verb := "启用"
		if p.Enabled {
			verb = "停用"
		}
		answer, e := ui.Ask("确认" + verb + name + "？[y/N]: ")
		if e != nil {
			return e
		}
		if strings.ToLower(answer) == "y" {
			p.Enabled = !p.Enabled
			repairConfigUpstream(c)
		}
	case "4":
		answer, e := ui.Ask("确认删除" + name + "？输入 yes 确认: ")
		if e != nil {
			return e
		}
		if answer == "yes" {
			c.Profiles = append(c.Profiles[:index], c.Profiles[index+1:]...)
			repairConfigUpstream(c)
		}
	}
	return nil
}
func loadBalanceSettings(c *Config, ui configUI) error {
	configHeader(c, "负载均衡", ui.Out)
	fmt.Fprintln(ui.Out, "按新连接分配IPv4出口；已经建立的连接保持原出口。\n单条连接不叠加带宽；IPv6出口由“IPv6共享”单独选择。\n1) 轮询：新连接依次分配到在线账号\n2) 线路均分：各在线账号按相同概率分配新连接\n3) 按权重分配：使用各账号设置的负载权重\n4) 主线优先：优先首个在线账号，故障时切换\n5) 开启 / 关闭负载均衡\n6) 高级接口配置\n0) 返回")
	choice, err := ui.Ask("请选择: ")
	if err != nil {
		return err
	}
	if p, ok := map[string]string{"1": "round_robin", "2": "equal", "3": "balanced", "4": "primary"}[choice]; ok {
		c.Routing["policy"] = p
		c.Routing["enabled"] = true
	} else if choice == "5" {
		answer, e := ui.Ask("启用负载均衡？[Y/n]: ")
		if e != nil {
			return e
		}
		c.Routing["enabled"] = strings.ToLower(answer) != "n"
	} else if choice == "6" {
		fmt.Fprintf(ui.Out, "当前WAN接口: %s\n当前LAN接口: %s\n当前LAN网段: %s\n", c.PhysicalInterface, text(c.Routing, "lan_interface", "br-lan"), text(c.Routing, "lan_network", "192.168.6.0/24"))
		answer, e := ui.Ask("物理WAN接口（留空保留）: ")
		if e != nil {
			return e
		}
		if answer != "" {
			c.PhysicalInterface = answer
		}
		answer, e = ui.Ask("LAN接口（留空保留）: ")
		if e != nil {
			return e
		}
		if answer != "" {
			c.Routing["lan_interface"] = answer
		}
		answer, e = ui.Ask("LAN网段（留空保留）: ")
		if e != nil {
			return e
		}
		if answer != "" {
			if ip, _, e := net.ParseCIDR(answer); e != nil || ip.To4() == nil {
				return errors.New("请输入有效LAN IPv4网段")
			}
			c.Routing["lan_network"] = answer
		}
	}
	return nil
}
func ipv6Settings(c *Config, ui configUI) error {
	configHeader(c, "IPv6共享", ui.Out)
	fmt.Fprintln(ui.Out, "把指定账号的IPv6网络共享给选中的设备。\n1) 自动选择（推荐）：先尝试公网前缀，没有时共享路由器出口\n2) 仅公网前缀：校园网未提供可分发前缀时不共享\n3) 共享出口：选中设备共用该账号的公网IPv6（NAT66）\n4) 关闭共享\n0) 返回")
	choice, err := ui.Ask("请选择（留空保留当前模式）: ")
	if err != nil || choice == "0" {
		return err
	}
	if choice != "" {
		mode, ok := map[string]string{"1": "auto", "2": "pd", "3": "nat66", "4": "off"}[choice]
		if !ok {
			return errors.New("请选择列表中的IPv6模式")
		}
		c.IPv6["mode"] = mode
	}
	if text(c.IPv6, "mode", "off") == "off" {
		fmt.Fprintln(ui.Out, "IPv6共享已设为关闭；保存后重新连接生效。")
		return nil
	}
	index, err := selectProfile(c, ui, "请选择IPv6出口账号编号（留空保留）: ")
	if err != nil {
		return err
	}
	if index >= 0 {
		if !c.Profiles[index].Enabled {
			return errors.New("请选择已启用的账号作为IPv6出口")
		}
		c.IPv6["upstream_profile"] = c.Profiles[index].ID
	}
	repairConfigUpstream(c)
	if text(c.IPv6, "upstream_profile", "") == "" {
		return errors.New("请先添加并启用账号")
	}
	rows := ui.Devices()
	selected := map[string]bool{}
	for _, row := range objectList(c.IPv6["devices"]) {
		if boolean(row, "allowed", true) {
			selected[strings.ToLower(text(row, "mac", ""))] = true
		}
	}
	fmt.Fprintln(ui.Out, "\n请选择允许使用IPv6的设备:")
	for i, row := range rows {
		mark := ""
		if selected[strings.ToLower(text(row, "mac", ""))] {
			mark = "已选"
		}
		fmt.Fprintf(ui.Out, "%d) %s  %s  %s  %s\n", i+1, cleanText(text(row, "label", text(row, "ipv4", ""))), text(row, "ipv4", ""), text(row, "mac", ""), mark)
	}
	if len(rows) == 0 {
		fmt.Fprintln(ui.Out, "暂无在线DHCP设备；留空可保留原来的设备选择。")
	}
	answer, err := ui.Ask("设备编号，逗号分隔（留空保留，0清空）: ")
	if err != nil {
		return err
	}
	if answer == "0" {
		c.IPv6["devices"] = []M{}
	} else if answer != "" {
		chosen := map[int]bool{}
		for _, v := range splitWords(answer) {
			index, e := strconv.Atoi(v)
			if e != nil || index < 1 || index > len(rows) {
				return errors.New("请选择列表中的设备编号")
			}
			chosen[index-1] = true
		}
		devices := []M{}
		for i, row := range rows {
			if chosen[i] {
				copy := M{}
				for k, v := range row {
					copy[k] = v
				}
				copy["allowed"] = true
				devices = append(devices, copy)
			}
		}
		c.IPv6["devices"] = devices
	}
	current := boolean(c.IPv6, "configure_lan", true)
	hint := "y/N"
	if current {
		hint = "Y/n"
	}
	answer, err = ui.Ask("自动为选中设备配置IPv6网络？[" + hint + "]: ")
	if err != nil {
		return err
	}
	if answer != "" {
		current = strings.ToLower(answer) == "y"
	}
	c.IPv6["configure_lan"] = current
	if text(c.IPv6, "lan_interface", "") == "" {
		c.IPv6["lan_interface"] = text(c.Routing, "lan_interface", "br-lan")
	}
	if text(c.IPv6, "ula_prefix", "") == "" {
		c.IPv6["ula_prefix"] = "fd71:7171:1::/64"
	}
	return nil
}
func timeSettings(c *Config, ui configUI) error {
	return timeSourceSettings(c, ui, false)
}
func timeSourceSettings(c *Config, ui configUI, campusDefault bool) error {
	configHeader(c, "时间源配置", ui.Out)
	fmt.Fprintln(ui.Out, "1) 自动校园取时（默认）\n2) 自定义时间源\n0) 返回")
	prompt := "请选择: "
	if campusDefault {
		prompt = "请选择 [1]: "
	}
	choice, err := ui.Ask(prompt)
	if err != nil {
		return err
	}
	if choice == "1" || (choice == "" && campusDefault) {
		c.Time["sources"] = append([]string(nil), campusTimeSources...)
	} else if choice == "2" {
		sources, e := ui.Ask("NTP/HTTP来源，逗号或空格分隔（留空保留）: ")
		if e != nil {
			return e
		}
		if sources != "" {
			c.Time["sources"] = splitWords(sources)
		}
	}
	if text(c.Time, "bootstrap_protocol", "") == "" {
		c.Time["bootstrap_protocol"] = "srun3"
	}
	return nil
}
func splitWords(value string) []string { return strings.Fields(strings.ReplaceAll(value, ",", " ")) }
func uniqueWords(value string) []string {
	result := []string{}
	seen := map[string]bool{}
	for _, v := range splitWords(value) {
		if !seen[v] {
			seen[v] = true
			result = append(result, v)
		}
	}
	return result
}

var campusDomainPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func dnsSettings(c *Config, ui configUI) error {
	configHeader(c, "DNS配置", ui.Out)
	fmt.Fprintln(ui.Out, "普通DNS不要求10.1.1.1排在第一；校园域名由校园DNS定向解析。\n校园网外网53端口常被阻断，默认仅保留10.1.1.1；如使用 OpenClash/MosDNS 建议开启“仅校内域名分流”。\n1) 启用本服务的DNS配置\n2) 由原系统管理DNS\n3) 自定义普通上游DNS服务器\n4) 校园内网保护开关\n5) 校园域名与DNS服务器\n6) 恢复默认DNS\n7) 仅校内域名分流开关（兼容 OpenClash/MosDNS）\n8) OpenClash 共存同步开关（nameserver-policy / fake-ip-filter / 校内直连）\n9) OpenClash 终态覆写开关（openclash_custom_overwrite.sh：锁引导DNS / 去 geosite:cn）\n0) 返回")
	choice, err := ui.Ask("请选择: ")
	if err != nil {
		return err
	}
	switch choice {
	case "1":
		c.DNS["enabled"] = true
	case "2":
		c.DNS["enabled"] = false
	case "3":
		answer, e := ui.Ask("DNS服务器IP，逗号或空格分隔（留空保留）: ")
		if e != nil {
			return e
		}
		if answer != "" {
			servers := uniqueWords(answer)
			for _, server := range servers {
				if net.ParseIP(server) == nil {
					return errors.New("请输入有效DNS服务器IP")
				}
			}
			c.DNS["servers"] = servers
			c.DNS["campus_only"] = false
			c.DNS["enabled"] = true
		}
	case "4":
		answer, e := ui.Ask("启用校园内网DNS保护？[Y/n]: ")
		if e != nil {
			return e
		}
		c.DNS["campus_enabled"] = strings.ToLower(answer) != "n"
	case "5":
		answer, e := ui.Ask("校园域名，逗号或空格分隔（留空保留）: ")
		if e != nil {
			return e
		}
		if answer != "" {
			domains := uniqueWords(strings.ToLower(answer))
			for i, domain := range domains {
				domains[i] = strings.Trim(domain, ".")
				if !campusDomainPattern.MatchString(domains[i]) {
					return errors.New("请输入有效校园域名，不包含协议或路径")
				}
			}
			c.DNS["campus_domains"] = domains
		}
		answer, e = ui.Ask("校园DNS服务器IP（留空保留）: ")
		if e != nil {
			return e
		}
		if answer != "" {
			if net.ParseIP(answer) == nil {
				return errors.New("请输入有效校园DNS服务器IP")
			}
			c.DNS["campus_server"] = answer
		}
	case "6":
		for key, value := range configDefaultsDNS() {
			c.DNS[key] = value
		}
	case "7":
		answer, e := ui.Ask("启用仅校内域名分流（不覆盖全局上游，兼容 OpenClash/MosDNS）？[Y/n]: ")
		if e != nil {
			return e
		}
		campusOnly := strings.ToLower(answer) != "n"
		c.DNS["campus_only"] = campusOnly
		if campusOnly {
			c.DNS["enabled"] = true
			c.DNS["campus_enabled"] = true
		} else if len(stringList(c.DNS["servers"])) == 0 {
			c.DNS["servers"] = append([]string(nil), defaultDNSServers...)
		}
	case "8":
		answer, e := ui.Ask("启用 OpenClash 校园共存同步（受管区块，停用自动回滚）？[y/N]: ")
		if e != nil {
			return e
		}
		enabled := strings.ToLower(answer) == "y"
		c.DNS["openclash_sync"] = enabled
		if enabled {
			directAns, e := ui.Ask("同时同步校内直连规则（openclash_custom_rules.list）？[Y/n]: ")
			if e != nil {
				return e
			}
			c.DNS["openclash_direct_rules"] = strings.ToLower(directAns) != "n"
			eduAns, e := ui.Ask("附带 +.edu.cn 教育网兜底分流？[y/N]: ")
			if e != nil {
				return e
			}
			c.DNS["openclash_edu_fallback"] = strings.ToLower(eduAns) == "y"
		}
	case "9":
		answer, e := ui.Ask("启用 OpenClash 终态覆写同步（openclash_custom_overwrite.sh，sh -n 校验，停用自动回滚）？[y/N]: ")
		if e != nil {
			return e
		}
		enabled := strings.ToLower(answer) == "y"
		c.DNS["openclash_overwrite_sync"] = enabled
		if enabled {
			bootAns, e := ui.Ask("锁定 default-nameserver 与 proxy-server-nameserver 为校内 DNS？[Y/n]: ")
			if e != nil {
				return e
			}
			c.DNS["openclash_enforce_bootstrap_dns"] = strings.ToLower(bootAns) != "n"
			stripAns, e := ui.Ask("从 fake-ip-filter 移除 geosite:cn（建议配合 Meta Sniffer）？[y/N]: ")
			if e != nil {
				return e
			}
			c.DNS["openclash_strip_geosite_cn"] = strings.ToLower(stripAns) == "y"
		}
	}
	return nil
}
func restoreSettings(c *Config, ui configUI) error {
	configHeader(c, "恢复默认设置", ui.Out)
	fmt.Fprintln(ui.Out, "将恢复负载均衡、IPv6共享、时间源和DNS偏好；IPv6共享默认关闭。\n保留全部账号、备注、启停状态及当前WAN/LAN接口和网段，不立即重拨。")
	answer, err := ui.Ask("输入 yes 恢复默认设置，其他输入取消: ")
	if err != nil || answer != "yes" {
		return err
	}
	routing := c.Routing
	ipv6 := c.IPv6
	c.Routing = M{"enabled": true, "policy": "balanced", "lan_interface": text(routing, "lan_interface", "br-lan"), "lan_network": text(routing, "lan_network", "192.168.6.0/24")}
	c.Time = M{"sources": append([]string(nil), campusTimeSources...), "bootstrap_protocol": "srun3", "refresh_seconds": 1800}
	c.DNS = configDefaultsDNS()
	upstream := ""
	if len(c.Profiles) > 0 {
		upstream = c.Profiles[0].ID
	}
	c.IPv6 = M{"mode": "off", "configure_lan": false, "devices": []M{}, "lan_interface": text(ipv6, "lan_interface", text(routing, "lan_interface", "br-lan")), "lan_uci_section": text(ipv6, "lan_uci_section", "lan"), "ula_prefix": text(ipv6, "ula_prefix", "fd71:7171:1::/64"), "upstream_profile": upstream}
	return nil
}
func Configure(configPath string) error { return configureWithUI(configPath, defaultConfigUI()) }
func configureWithUI(configPath string, ui configUI) error {
	c, err := LoadConfig(configPath)
	if !Exists(configPath) {
		c = DefaultConfig()
		for _, key := range []string{"network.wan.device", "network.wan.ifname"} {
			if value, e := Run("uci", "-q", "get", key); e == nil {
				value = strings.TrimSpace(value)
				if interfaceName.MatchString(value) && Exists("/sys/class/net/"+value) {
					c.PhysicalInterface = value
					break
				}
			}
		}
		err = nil
	}
	if err != nil {
		return err
	}
	if c.Time == nil {
		c.Time = M{}
	}
	if c.Routing == nil {
		c.Routing = M{}
	}
	if c.IPv6 == nil {
		c.IPv6 = M{}
	}
	if c.DNS == nil {
		c.DNS = M{}
	}
	if len(c.Routing) == 0 {
		c.Routing = M{"enabled": true, "policy": "balanced", "lan_interface": "br-lan", "lan_network": "192.168.6.0/24"}
		if result, e := Run("ip", "-4", "-o", "addr", "show", "dev", "br-lan"); e == nil {
			for _, word := range strings.Fields(result) {
				if ip, network, e := net.ParseCIDR(word); e == nil && ip.To4() != nil {
					c.Routing["lan_network"] = network.String()
					break
				}
			}
		}
	}
	for {
		configHeader(c, "Srun "+Version+" 账号连接配置", ui.Out)
		fmt.Fprintln(ui.Out, "1) 添加账号\n2) 修改账号\n3) 停用 / 启用账号\n4) 删除账号\n5) 负载均衡\n6) IPv6共享\n7) 时间源配置\n8) DNS配置\n9) 恢复默认设置\n0) 保存退出")
		choice, e := ui.Ask("请选择: ")
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		if choice == "0" {
			fmt.Fprintln(ui.Out, "配置已保存；连接设置改动请返回主菜单选择 9) 重新连接后生效。")
			return nil
		}
		candidate, e := configClone(c)
		if e != nil {
			return e
		}
		switch choice {
		case "1", "2", "3", "4":
			e = accountSettings(candidate, choice, ui)
		case "5":
			e = loadBalanceSettings(candidate, ui)
		case "6":
			e = ipv6Settings(candidate, ui)
		case "7":
			e = timeSettings(candidate, ui)
		case "8":
			e = dnsSettings(candidate, ui)
		case "9":
			e = restoreSettings(candidate, ui)
		default:
			fmt.Fprintln(ui.Out, "请选择列表中的选项。")
			continue
		}
		if e == io.EOF {
			return nil
		}
		if e == nil {
			old, _ := json.Marshal(c)
			fresh, _ := json.Marshal(candidate)
			if string(old) != string(fresh) {
				e = SaveConfig(configPath, candidate)
				if e == nil {
					c = candidate
					fmt.Fprintln(ui.Out, "设置已保存，当前网络保持；连接设置在重新连接后生效。")
				}
			}
		}
		if e != nil {
			fmt.Fprintln(ui.Out, "设置未保存："+e.Error())
		}
	}
}
