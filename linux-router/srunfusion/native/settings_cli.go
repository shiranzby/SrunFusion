package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const settingsInputLimit = 16384

var (
	profilePolicyIDRe = regexp.MustCompile(`^[a-zA-Z0-9_]{0,10}$`)
	lanUCISectionRe   = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
	resourceURLRe     = regexp.MustCompile(`(?i)^https?://[A-Za-z0-9_.:-]+(?::[0-9]{1,5})?(?:/.*)?$`)
	timeSourceURLRe   = regexp.MustCompile(`^(?:ntp|https?)://[A-Za-z0-9_.:-]+(?::[0-9]{1,5})?(?:/[\x21-\x7e]*)?$`)
)

func readSettingsInput(r io.Reader) (M, error) {
	payload, err := io.ReadAll(io.LimitReader(r, settingsInputLimit+1))
	if err != nil {
		return nil, errors.New("无法读取配置输入")
	}
	if len(payload) > settingsInputLimit {
		return nil, errors.New("配置内容过大")
	}
	var data M
	if err := json.Unmarshal(payload, &data); err != nil {
		return nil, errors.New("无效的 JSON 配置")
	}
	if data == nil {
		return nil, errors.New("配置应为 JSON 对象")
	}
	return data, nil
}

func loadConfigForEdit(path string) (*Config, error) {
	if !Exists(path) {
		return DefaultConfig(), nil
	}
	return LoadConfig(path)
}

func detectLANSubnet() string {
	out, err := Run("ip", "-4", "-o", "addr", "show", "dev", "br-lan")
	if err == nil {
		for _, word := range strings.Fields(out) {
			if strings.Contains(word, "/") && strings.Count(word, ".") == 3 {
				if p, pErr := netip.ParsePrefix(word); pErr == nil {
					return p.Masked().String()
				}
			}
		}
	}
	return "192.168.6.0/24"
}

func ConfigureWifi(path string) error {
	existing, err := LoadWifiConfig(path, true)
	if err != nil {
		existing = M{}
	}
	reader := bufio.NewReader(os.Stdin)
	prompt := func(label, key, def string) string {
		current := text(existing, key, def)
		if _, ok := existing[key]; !ok {
			current = def
		}
		fmt.Printf("%s [%s]：", label, current)
		line, _ := reader.ReadString('\n')
		entered := strings.TrimRight(line, "\r\n")
		if entered == "-" {
			return ""
		}
		if entered == "" {
			return current
		}
		return entered
	}
	cfg := M{
		"network":          prompt("OpenWrt DHCP 逻辑接口，普通 Linux 留空", "network", ""),
		"interface":        prompt("专用 STA 设备名，OpenWrt 可留空自动识别", "interface", ""),
		"ssid":             prompt("校园 Wi-Fi SSID", "ssid", "NCHU_Wireless"),
		"preferred_bssid":  prompt("首选 BSSID，可留空", "preferred_bssid", ""),
		"runtime_dir":      prompt("普通 Linux 运行目录", "runtime_dir", WifiRuntimeRoot),
		"portal_url":       prompt("Portal 源地址", "portal_url", "http://10.1.88.4"),
		"ac_id":            prompt("AC ID", "ac_id", "auto"),
		"resource_url":     prompt("校园资源探测地址，可留空", "resource_url", ""),
		"resource_marker":  prompt("校园资源页面应包含的文字，可留空", "resource_marker", ""),
		"reconnect_delay":  prompt("断线后重连间隔（秒）", "reconnect_delay", fmt.Sprint(DefaultReconnectDelay)),
		"failure_cooldown": prompt("失败 BSSID 冷却时间（秒）", "failure_cooldown", fmt.Sprint(DefaultFailureCooldown)),
		"dhcp_timeout":     prompt("关联后等待 DHCP（秒）", "dhcp_timeout", fmt.Sprint(defaultDHCPTimeoutSec)),
	}
	fmt.Print("认证账号来源（independent/pppoe_profile，回车保留原值）：")
	srcLine, _ := reader.ReadString('\n')
	src := strings.TrimSpace(srcLine)
	if src == "" {
		src = text(existing, "credential_source", "independent")
	}
	cfg["credential_source"] = src

	fmt.Print("引用的有线账号 ID（引用模式必填，回车保留原值）：")
	profLine, _ := reader.ReadString('\n')
	prof := strings.TrimSpace(profLine)
	if prof == "" {
		prof = text(existing, "credential_profile", "")
	}
	cfg["credential_profile"] = prof

	if src == "pppoe_profile" {
		cfg["username"] = ""
		cfg["password"] = ""
	} else {
		fmt.Print("认证账号（独立模式，回车保留原值）：")
		userLine, _ := reader.ReadString('\n')
		user := strings.TrimSpace(userLine)
		if user == "" {
			user = text(existing, "username", "")
		}
		cfg["username"] = user

		passLine, err := consolePassword("认证密码（独立模式，回车保留原值）：")
		if err != nil {
			return err
		}
		pass := strings.TrimRight(passLine, "\r\n")
		if pass == "" {
			pass = text(existing, "password", "")
		}
		cfg["password"] = pass
	}
	if _, ok := existing["reconnect_enabled"]; ok {
		cfg["reconnect_enabled"] = boolean(existing, "reconnect_enabled", true)
	}
	if _, ok := existing["ipv6_enabled"]; ok {
		cfg["ipv6_enabled"] = boolean(existing, "ipv6_enabled", true)
	}
	normalized, err := NormalizeWifiConfig(cfg)
	if err != nil {
		return err
	}
	return WriteJSON(path, normalized)
}

func runPPPoECheck(path string) error {
	c, err := loadConfigForEdit(path)
	if err != nil {
		return err
	}
	for _, p := range c.Profiles {
		if p.Enabled {
			return nil
		}
	}
	return errors.New("请先在有线账号连接配置中启用 PPPoE 账号")
}

func runPPPoEInterfaceSave(path string, r io.Reader) error {
	settings, err := readSettingsInput(r)
	if err != nil {
		return err
	}
	c, err := loadConfigForEdit(path)
	if err != nil {
		return err
	}
	phyRaw, exists := settings["physical_interface"]
	phy, ok := phyRaw.(string)
	if !exists || !ok {
		return errors.New("物理接口名称无效")
	}
	c.PhysicalInterface = phy
	return SaveConfig(path, c)
}

func runPPPoEAccountSave(path string, r io.Reader) error {
	settings, err := readSettingsInput(r)
	if err != nil {
		return err
	}
	profileID := ""
	if raw, exists := settings["profile_id"]; exists && raw != nil {
		s, ok := raw.(string)
		if !ok {
			return errors.New("有线账号配置 ID 无效")
		}
		profileID = s
	}
	createProfile := profileID == "__new__"
	if profileID != "" && !createProfile && !idPattern.MatchString(profileID) {
		return errors.New("有线账号配置 ID 无效")
	}

	c, err := loadConfigForEdit(path)
	if err != nil {
		return err
	}

	username := ""
	if raw, exists := settings["username"]; exists {
		s, ok := raw.(string)
		if !ok || strings.ContainsRune(s, 0) || len(s) > 200 {
			return errors.New("有线认证账号格式无效")
		}
		username = s
	}
	password := ""
	if raw, exists := settings["password"]; exists {
		s, ok := raw.(string)
		if !ok || strings.ContainsRune(s, 0) || len(s) > 200 {
			return errors.New("有线认证密码格式无效")
		}
		password = s
	}

	var profileIdx = -1
	for i := range c.Profiles {
		if c.Profiles[i].ID == profileID {
			profileIdx = i
			break
		}
	}
	if profileIdx < 0 && profileID == "" && len(c.Profiles) > 0 {
		profileIdx = 0
		profileID = c.Profiles[0].ID
	}
	if profileIdx < 0 && profileID != "" && !createProfile {
		return errors.New("有线账号配置不存在")
	}
	if profileIdx < 0 && (len(c.Profiles) == 0 || createProfile) {
		var label string
		if createProfile && len(c.Profiles) > 0 {
			usedIDs := map[string]bool{}
			for _, item := range c.Profiles {
				usedIDs[item.ID] = true
			}
			num := 2
			for usedIDs[fmt.Sprintf("account%d", num)] {
				num++
			}
			profileID = fmt.Sprintf("account%d", num)
			label = fmt.Sprintf("账号%d", len(c.Profiles)+1)
		} else {
			if createProfile || profileID == "" {
				profileID = "primary"
			}
			label = "主线路"
		}
		usedUnits := map[int]bool{}
		for _, item := range c.Profiles {
			usedUnits[item.Unit] = true
		}
		unit := -1
		for cand := 10; cand < 255; cand++ {
			if !usedUnits[cand] {
				unit = cand
				break
			}
		}
		if unit < 0 {
			return errors.New("没有可用的 PPPoE 会话编号")
		}
		if username == "" || password == "" {
			return errors.New("新建有线账号时必须填写账号和密码")
		}
		c.Profiles = append(c.Profiles, Profile{
			ID:          profileID,
			Label:       label,
			Username:    username,
			Password:    password,
			Enabled:     true,
			IPv6Enabled: true,
			Unit:        unit,
			Weight:      1,
		})
		profileIdx = len(c.Profiles) - 1
	}

	profile := &c.Profiles[profileIdx]
	if username != "" {
		profile.Username = username
	}
	if password != "" {
		profile.Password = password
	}
	if rawAlias, exists := settings["alias"]; exists {
		alias, ok := rawAlias.(string)
		trimmed := strings.TrimSpace(alias)
		if !ok || len([]rune(trimmed)) > 64 || strings.IndexFunc(alias, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return errors.New("有线线路备注格式无效")
		}
		profile.Alias = trimmed
	}
	if rawWeight, exists := settings["weight"]; exists && rawWeight != nil && strings.TrimSpace(fmt.Sprint(rawWeight)) != "" {
		if _, isBool := rawWeight.(bool); isBool {
			return errors.New("有线线路权重格式无效")
		}
		var weight int
		switch w := rawWeight.(type) {
		case float64:
			if w != float64(int(w)) {
				return errors.New("有线线路权重格式无效")
			}
			weight = int(w)
		case string:
			parsed, err := strconv.Atoi(strings.TrimSpace(w))
			if err != nil {
				return errors.New("有线线路权重格式无效")
			}
			weight = parsed
		default:
			return errors.New("有线线路权重格式无效")
		}
		if weight < 1 || weight > 256 {
			return errors.New("有线线路权重须在 1 到 256 之间")
		}
		profile.Weight = weight
	}
	if rawEnabled, exists := settings["enabled"]; exists {
		if b, ok := rawEnabled.(bool); ok {
			profile.Enabled = b
		} else if rawEnabled == nil {
			profile.Enabled = false
		} else {
			profile.Enabled = true
		}
	}
	if rawRes, exists := settings["resource_url"]; exists {
		rurl, ok := rawRes.(string)
		if !ok || strings.ContainsRune(rurl, 0) || len(rurl) > 256 {
			return errors.New("校园资源探测地址格式无效")
		}
		cleaned := strings.TrimSpace(rurl)
		if cleaned != "" && !resourceURLRe.MatchString(cleaned) {
			return errors.New("校园资源探测地址格式无效")
		}
		c.ResourceURL = cleaned
	}
	if rawPhy, exists := settings["physical_interface"]; exists && rawPhy != nil {
		phy, ok := rawPhy.(string)
		if !ok {
			return errors.New("有线物理接口格式无效")
		}
		c.PhysicalInterface = phy
	}
	if rawProfPhy, exists := settings["profile_physical_interface"]; exists && rawProfPhy != nil {
		phy, ok := rawProfPhy.(string)
		if !ok {
			return errors.New("账号物理接口格式无效")
		}
		profile.PhysicalInterface = phy
	}
	if rawPolicy, exists := settings["connection_policy"]; exists && rawPolicy != nil {
		policyMode, ok := rawPolicy.(string)
		if !ok || (policyMode != "single" && policyMode != "both") {
			return errors.New("连接策略无效")
		}
		policy := M{}
		for k, v := range c.ConnectionPolicy {
			policy[k] = v
		}
		policy["mode"] = policyMode
		for _, pair := range [][2]string{{"wired_profile", "wired_profile"}, {"wireless_profile", "wireless_profile"}} {
			if rawVal, ok := settings[pair[0]]; ok && rawVal != nil {
				val, isStr := rawVal.(string)
				if !isStr || !profilePolicyIDRe.MatchString(val) {
					return errors.New("连接策略账号配置无效")
				}
				policy[pair[1]] = val
			}
		}
		c.ConnectionPolicy = policy
	}
	if c.Routing == nil {
		c.Routing = M{}
	}
	if _, ok := c.Routing["enabled"]; !ok {
		c.Routing["enabled"] = true
	}
	if text(c.Routing, "policy", "") == "" {
		c.Routing["policy"] = "balanced"
	}
	if text(c.Routing, "lan_interface", "") == "" {
		c.Routing["lan_interface"] = "br-lan"
	}
	if text(c.Routing, "lan_network", "") == "" {
		c.Routing["lan_network"] = detectLANSubnet()
	}
	if len(c.IPv6) == 0 {
		c.IPv6 = M{
			"mode":            "auto",
			"upstream_profile": profileID,
			"lan_interface":   "br-lan",
			"lan_uci_section": "lan",
			"ula_prefix":      "fd71:7171:1::/64",
			"pd_hint":         "auto",
			"pd_timeout":      12,
			"configure_lan":   true,
			"devices":         []any{},
		}
	}
	c.ConnectionMode = "pppoe"
	return SaveConfig(path, c)
}

func runPreferencesSave(path string, r io.Reader) error {
	settings, err := readSettingsInput(r)
	if err != nil {
		return err
	}
	c, err := loadConfigForEdit(path)
	if err != nil {
		return err
	}
	existingPolicy := c.ConnectionPolicy
	policyMode := text(existingPolicy, "mode", "single")
	if raw, exists := settings["connection_policy"]; exists {
		s, ok := raw.(string)
		if !ok || (s != "single" && s != "both") {
			return errors.New("连接策略无效")
		}
		policyMode = s
	}
	policy := M{}
	for k, v := range existingPolicy {
		policy[k] = v
	}
	policy["mode"] = policyMode
	for _, pair := range [][2]string{{"wired_profile", "wired_profile"}, {"wireless_profile", "wireless_profile"}} {
		val := text(policy, pair[1], "")
		if raw, exists := settings[pair[0]]; exists {
			s, ok := raw.(string)
			if !ok {
				return errors.New("连接策略账号配置无效")
			}
			val = s
		}
		if !profilePolicyIDRe.MatchString(val) {
			return errors.New("连接策略账号配置无效")
		}
		policy[pair[1]] = val
	}
	if rawAgg, exists := settings["connection_policy_aggregate"]; exists {
		if b, ok := rawAgg.(bool); ok {
			policy["aggregate"] = b
		} else {
			policy["aggregate"] = rawAgg != nil
		}
	}
	c.ConnectionPolicy = policy

	routingCfg := M{}
	for k, v := range c.Routing {
		routingCfg[k] = v
	}
	if boolean(policy, "aggregate", false) {
		routingCfg["enabled"] = true
		if text(routingCfg, "lan_interface", "") == "" {
			routingCfg["lan_interface"] = "br-lan"
		}
		if text(routingCfg, "lan_network", "") == "" {
			routingCfg["lan_network"] = detectLANSubnet()
		}
	}
	if rawRP, exists := settings["routing_policy"]; exists {
		rp, _ := rawRP.(string)
		if rp != "" {
			if !validPolicy(rp) {
				return errors.New("多链路负载均衡策略无效")
			}
			routingCfg["policy"] = rp
		}
	}
	if rawWW, exists := settings["routing_wireless_weight"]; exists && rawWW != nil && strings.TrimSpace(fmt.Sprint(rawWW)) != "" {
		if _, isBool := rawWW.(bool); isBool {
			return errors.New("无线链路权重格式无效")
		}
		var ww int
		switch v := rawWW.(type) {
		case float64:
			if v != float64(int(v)) {
				return errors.New("无线链路权重格式无效")
			}
			ww = int(v)
		case string:
			parsed, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return errors.New("无线链路权重格式无效")
			}
			ww = parsed
		default:
			return errors.New("无线链路权重格式无效")
		}
		if ww < 1 || ww > 256 {
			return errors.New("无线链路权重须在 1 到 256 之间")
		}
		routingCfg["wireless_weight"] = ww
	}
	if rawExtra, exists := settings["routing_extra_excluded_cidrs"]; exists {
		var items []string
		switch v := rawExtra.(type) {
		case string:
			items = uniqueWords(v)
		case []any:
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return errors.New("自定义绕行网段格式无效")
				}
				items = append(items, s)
			}
		default:
			return errors.New("自定义绕行网段格式无效")
		}
		parsed, err := parseExtraExcludedCIDRs(M{"extra_excluded_cidrs": items})
		if err != nil {
			return errors.New("自定义绕行网段格式无效：" + err.Error())
		}
		if parsed == nil {
			parsed = []string{}
		}
		routingCfg["extra_excluded_cidrs"] = parsed
	}
	if rawMarks, exists := settings["routing_passthrough_marks"]; exists {
		var items []string
		switch v := rawMarks.(type) {
		case string:
			items = uniqueWords(v)
		case []any:
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return errors.New("外部代理透传标记格式无效")
				}
				items = append(items, s)
			}
		default:
			return errors.New("外部代理透传标记格式无效")
		}
		parsed, err := parsePassthroughMarks(M{"passthrough_marks": items})
		if err != nil {
			return errors.New("外部代理透传标记格式无效：" + err.Error())
		}
		normalized := make([]string, 0, len(parsed))
		for _, pm := range parsed {
			normalized = append(normalized, pm.iptablesExpr())
		}
		routingCfg["passthrough_marks"] = normalized
	}
	if len(routingCfg) > 0 {
		c.Routing = routingCfg
	}
	if rawRes, exists := settings["resource_url"]; exists {
		rurl := ""
		if rawRes != nil {
			rurl = strings.TrimSpace(fmt.Sprint(rawRes))
		}
		c.ResourceURL = rurl
	}

	currentIPv6 := M{}
	for k, v := range c.IPv6 {
		currentIPv6[k] = v
	}
	mode := text(currentIPv6, "mode", "auto")
	if rawMode, exists := settings["ipv6_mode"]; exists {
		s, ok := rawMode.(string)
		if !ok || (s != "off" && s != "auto" && s != "pd" && s != "nat66") {
			return errors.New("IPv6 模式无效")
		}
		mode = s
	}
	if mode != "off" {
		currentIPv6["preferred_mode"] = mode
	}
	if rawEnabled, exists := settings["ipv6_enabled"]; exists {
		var enabled bool
		if b, ok := rawEnabled.(bool); ok {
			enabled = b
		} else {
			enabled = rawEnabled != nil
		}
		currentIPv6["enabled"] = enabled
		if !enabled {
			if prev := text(currentIPv6, "mode", ""); prev != "" && prev != "off" {
				currentIPv6["preferred_mode"] = prev
			}
			mode = "off"
		} else if mode == "off" {
			pref := text(currentIPv6, "preferred_mode", "auto")
			if pref != "auto" && pref != "pd" && pref != "nat66" {
				pref = "auto"
			}
			mode = pref
		}
		for i := range c.Profiles {
			c.Profiles[i].IPv6Enabled = enabled
		}
	} else {
		currentIPv6["enabled"] = mode != "off"
	}
	currentIPv6["mode"] = mode
	confLAN := boolean(currentIPv6, "configure_lan", true)
	if rawCL, exists := settings["ipv6_configure_lan"]; exists {
		if b, ok := rawCL.(bool); ok {
			confLAN = b
		} else {
			confLAN = rawCL != nil
		}
	}
	currentIPv6["configure_lan"] = confLAN
	allowAll := boolean(currentIPv6, "allow_all", false)
	if rawAA, exists := settings["ipv6_allow_all"]; exists {
		if b, ok := rawAA.(bool); ok {
			allowAll = b
		} else {
			allowAll = rawAA != nil
		}
	}
	currentIPv6["allow_all"] = allowAll

	for _, pair := range [][2]string{
		{"lan_interface", "br-lan"},
		{"lan_uci_section", "lan"},
		{"ula_prefix", "fd71:7171:1::/64"},
		{"pd_hint", "auto"},
	} {
		key, def := pair[0], pair[1]
		val := text(currentIPv6, key, def)
		if raw, exists := settings[key]; exists {
			s, ok := raw.(string)
			if !ok {
				return errors.New("IPv6 配置格式无效")
			}
			val = s
		}
		if strings.ContainsRune(val, 0) || len(val) > 128 {
			return errors.New("IPv6 配置格式无效")
		}
		switch key {
		case "lan_interface":
			if !ifacePattern.MatchString(val) {
				return errors.New("LAN 接口格式无效")
			}
		case "lan_uci_section":
			if !lanUCISectionRe.MatchString(val) {
				return errors.New("LAN UCI 节名格式无效")
			}
		case "ula_prefix":
			pref, err := netip.ParsePrefix(val)
			if err != nil || !pref.Addr().Is6() {
				return errors.New("ULA 前缀格式无效")
			}
			if pref.Bits() > 64 {
				return errors.New("ULA 前缀长度必须不大于 /64")
			}
			val = pref.Masked().String()
		case "pd_hint":
			if val != "auto" && val != "60" && val != "64" {
				return errors.New("IPv6 PD 前缀长度提示无效")
			}
		}
		currentIPv6[key] = val
	}

	pdTimeout := int(number(currentIPv6, "pd_timeout", 12))
	if rawTimeout, exists := settings["pd_timeout"]; exists {
		switch v := rawTimeout.(type) {
		case float64:
			if v != float64(int(v)) {
				return errors.New("IPv6 PD 超时格式无效")
			}
			pdTimeout = int(v)
		case string:
			parsed, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return errors.New("IPv6 PD 超时格式无效")
			}
			pdTimeout = parsed
		default:
			return errors.New("IPv6 PD 超时格式无效")
		}
	}
	if pdTimeout < 1 || pdTimeout > 3600 {
		return errors.New("IPv6 PD 超时超出范围")
	}
	currentIPv6["pd_timeout"] = pdTimeout
	if _, exists := currentIPv6["upstream_profile"]; !exists {
		currentIPv6["upstream_profile"] = ""
	}
	if _, exists := currentIPv6["devices"]; !exists {
		currentIPv6["devices"] = []any{}
	}

	timeCfg := M{}
	for k, v := range c.Time {
		timeCfg[k] = v
	}
	var sources []string
	if rawSources, exists := settings["time_sources"]; exists {
		switch s := rawSources.(type) {
		case string:
			cleaned := strings.ReplaceAll(s, ",", " ")
			fields := strings.Fields(cleaned)
			if len(fields) == 0 {
				sources = append([]string{}, DefaultSources...)
			} else {
				sources = fields
			}
		case []any:
			for _, item := range s {
				str, ok := item.(string)
				if !ok {
					return errors.New("时间源格式无效")
				}
				sources = append(sources, str)
			}
		default:
			return errors.New("时间源格式无效")
		}
	} else if curList := stringList(timeCfg["sources"]); len(curList) > 0 {
		sources = curList
	} else {
		sources = append([]string{}, DefaultSources...)
	}
	if len(sources) == 0 {
		return errors.New("时间源格式无效")
	}
	for _, src := range sources {
		if !timeSourceURLRe.MatchString(src) {
			return errors.New("时间源格式无效")
		}
	}
	timeCfg["sources"] = sources

	protocol := text(timeCfg, "bootstrap_protocol", "srun3")
	if rawProto, exists := settings["time_bootstrap_protocol"]; exists {
		s, ok := rawProto.(string)
		if !ok || (s != "srun3" && s != "off") {
			return errors.New("认证前取时方式无效")
		}
		protocol = s
	} else if protocol != "srun3" && protocol != "off" {
		return errors.New("认证前取时方式无效")
	}
	timeCfg["bootstrap_protocol"] = protocol
	if _, exists := timeCfg["refresh_seconds"]; !exists {
		timeCfg["refresh_seconds"] = 1800
	}

	hasDNSUpdate := false
	for _, k := range []string{
		"dns_enabled", "dns_campus_only", "dns_servers",
		"dns_campus_enabled", "dns_campus_server", "dns_campus_domains",
		"dns_hijack_lan_dns",
		"dns_openclash_sync", "dns_openclash_direct_rules", "dns_openclash_edu_fallback",
		"dns_openclash_overwrite_sync", "dns_openclash_enforce_bootstrap_dns", "dns_openclash_strip_geosite_cn",
	} {
		if _, exists := settings[k]; exists {
			hasDNSUpdate = true
			break
		}
	}
	if hasDNSUpdate {
		dnsCfg := M{}
		for k, v := range c.DNS {
			dnsCfg[k] = v
		}
		if raw, exists := settings["dns_enabled"]; exists {
			if b, ok := raw.(bool); ok {
				dnsCfg["enabled"] = b
			} else {
				dnsCfg["enabled"] = raw != nil
			}
		} else if _, exists := dnsCfg["enabled"]; !exists {
			dnsCfg["enabled"] = true
		}
		if raw, exists := settings["dns_campus_enabled"]; exists {
			if b, ok := raw.(bool); ok {
				dnsCfg["campus_enabled"] = b
			} else {
				dnsCfg["campus_enabled"] = raw != nil
			}
		} else if _, exists := dnsCfg["campus_enabled"]; !exists {
			dnsCfg["campus_enabled"] = true
		}
		if raw, exists := settings["dns_campus_only"]; exists {
			campusOnly := false
			if b, ok := raw.(bool); ok {
				campusOnly = b
			} else {
				campusOnly = raw != nil
			}
			dnsCfg["campus_only"] = campusOnly
			if campusOnly {
				dnsCfg["campus_enabled"] = true
			}
		}
		if raw, exists := settings["dns_servers"]; exists {
			var servers []string
			switch v := raw.(type) {
			case string:
				servers = uniqueWords(v)
			case []any:
				seen := map[string]bool{}
				for _, item := range v {
					s, ok := item.(string)
					if !ok {
						return errors.New("DNS 上游服务器格式无效")
					}
					s = strings.TrimSpace(s)
					if s != "" && !seen[s] {
						seen[s] = true
						servers = append(servers, s)
					}
				}
			default:
				return errors.New("DNS 上游服务器格式无效")
			}
			for _, s := range servers {
				if net.ParseIP(s) == nil {
					return errors.New("DNS 上游服务器 IP 格式无效")
				}
			}
			dnsCfg["servers"] = servers
		}
		if raw, exists := settings["dns_campus_server"]; exists {
			s, ok := raw.(string)
			if !ok {
				return errors.New("校内 DNS 服务器格式无效")
			}
			s = strings.TrimSpace(s)
			if s == "" {
				s = "10.1.1.1"
			}
			if net.ParseIP(s) == nil {
				return errors.New("校内 DNS 服务器 IP 格式无效")
			}
			dnsCfg["campus_server"] = s
		}
		if raw, exists := settings["dns_campus_domains"]; exists {
			var domains []string
			switch v := raw.(type) {
			case string:
				domains = uniqueWords(strings.ToLower(v))
			case []any:
				seen := map[string]bool{}
				for _, item := range v {
					s, ok := item.(string)
					if !ok {
						return errors.New("校内域名格式无效")
					}
					s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
					if s != "" && !seen[s] {
						seen[s] = true
						domains = append(domains, s)
					}
				}
			default:
				return errors.New("校内域名格式无效")
			}
			if len(domains) == 0 {
				domains = []string{"nchu.edu.cn"}
			}
			for i, d := range domains {
				d = strings.Trim(d, ".")
				if !campusDomainPattern.MatchString(d) {
					return errors.New("校内域名格式无效")
				}
				domains[i] = d
			}
			dnsCfg["campus_domains"] = domains
		}
		for _, pair := range [][2]string{
			{"dns_hijack_lan_dns", "hijack_lan_dns"},
			{"dns_openclash_sync", "openclash_sync"},
			{"dns_openclash_direct_rules", "openclash_direct_rules"},
			{"dns_openclash_edu_fallback", "openclash_edu_fallback"},
			{"dns_openclash_overwrite_sync", "openclash_overwrite_sync"},
			{"dns_openclash_enforce_bootstrap_dns", "openclash_enforce_bootstrap_dns"},
			{"dns_openclash_strip_geosite_cn", "openclash_strip_geosite_cn"},
		} {
			if raw, exists := settings[pair[0]]; exists {
				if b, ok := raw.(bool); ok {
					dnsCfg[pair[1]] = b
				} else {
					dnsCfg[pair[1]] = raw != nil
				}
			}
		}
		if boolean(dnsCfg, "enabled", false) {
			if _, _, err := dnsBody(dnsCfg); err != nil {
				return errors.New("DNS 配置无效：" + err.Error())
			}
		} else if boolean(dnsCfg, "openclash_sync", false) || boolean(dnsCfg, "openclash_overwrite_sync", false) {
			if _, _, err := openclashValidatedCampus(dnsCfg); err != nil {
				return errors.New("OpenClash 校园配置无效：" + err.Error())
			}
		}
		c.DNS = dnsCfg
	}

	c.Time = timeCfg
	c.IPv6 = currentIPv6
	return SaveConfig(path, c)
}
