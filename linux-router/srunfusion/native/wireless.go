package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	arphrdIEEE80211       = "801"
	wirelessSettleSec     = 2.0
	wirelessHealthySec    = 20.0
	wirelessAttemptSec    = 10.0
	wirelessScanMaxWait   = 8.0
	wirelessPollInterval  = 1 * time.Second
	defaultDHCPTimeoutSec = 20.0
)

var (
	networkNameRe = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
	acIDValueRe   = regexp.MustCompile(`^(?:auto|[0-9]{1,5})$`)
	iwDBmRe       = regexp.MustCompile(`(-?[0-9]+(?:\.[0-9]+)?)\s*dBm`)
	linkUpFlagsRe = regexp.MustCompile(`<[^>]*\bUP\b[^>]*>`)
	inetAddrRe    = regexp.MustCompile(`\binet ([0-9.]+)/`)
	defaultViaRe  = regexp.MustCompile(`(?m)^default via ([0-9.]+)\b`)
	inet6AddrRe   = regexp.MustCompile(`(?i)\binet6\s+([0-9a-f:]+/\d+)`)
	v6DefaultRe   = regexp.MustCompile(`(?im)^\s*default(?:\s|$)`)
	v6ViaRe       = regexp.MustCompile(`(?i)\bvia\s+([0-9a-f:]+)\b`)
	ipTypeManaged = regexp.MustCompile(`(?m)^\s*type managed\s*$`)
)

type StationError string

func (e StationError) Error() string { return string(e) }

type CmdRunner func(args []string) (string, error)

func systemStationCmd(args []string) (string, error) {
	if len(args) == 0 {
		return "", StationError("missing_command")
	}
	out, err := runCommandBudget(args, "", 3*time.Second)
	if err != nil {
		if _, lookErr := exec.LookPath(args[0]); lookErr != nil {
			return "", StationError("missing_" + args[0])
		}
		return "", StationError("failed_" + args[0])
	}
	return out, nil
}

func validHTTPURL(value string, originOnly bool) bool {
	_, _, _, req, err := SplitHTTPURL(value)
	if err != nil {
		return false
	}
	return !originOnly || req == "/"
}

func wifiDefaultsMap() M {
	return M{
		"interface":          "",
		"network":            "",
		"ssid":               "NCHU_Wireless",
		"preferred_bssid":    "",
		"preferred_channel":  "",
		"runtime_dir":        WifiRuntimeRoot,
		"portal_url":         "http://10.1.88.4",
		"ac_id":              "auto",
		"username":           "",
		"password":           "",
		"credential_source":  "independent",
		"credential_profile": "",
		"connection_mode":    "wifi",
		"ipv6_enabled":       true,
		"reconnect_enabled":  true,
		"channel_strict":     false,
		"allow_shared_radio": false,
		"resource_url":       "http://web.nchu.edu.cn/",
		"resource_marker":    "",
		"reconnect_delay":    DefaultReconnectDelay,
		"failure_cooldown":   DefaultFailureCooldown,
		"dhcp_timeout":       defaultDHCPTimeoutSec,
	}
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 32 {
			return true
		}
	}
	return false
}

func NormalizeWifiConfig(data M) (M, error) {
	if data == nil {
		return nil, errors.New("无线配置应为 JSON 对象")
	}
	defaults := wifiDefaultsMap()
	config := M{}
	for key, def := range defaults {
		raw, exists := data[key]
		if !exists {
			raw = def
		}
		switch key {
		case "reconnect_enabled", "ipv6_enabled", "channel_strict", "allow_shared_radio":
			b, ok := raw.(bool)
			if !ok {
				return nil, errors.New("无线布尔配置格式错误: " + key)
			}
			config[key] = b
		case "reconnect_delay", "failure_cooldown", "dhcp_timeout":
			val := number(M{key: raw}, key, -1)
			if raw == nil || val <= 0 || val > 3600 {
				if val == -1 && raw != nil {
					if _, isBool := raw.(bool); isBool {
						return nil, errors.New("无线重连参数格式错误")
					}
				}
				if raw != nil {
					s := strings.TrimSpace(fmt.Sprint(raw))
					parsed, err := strconv.ParseFloat(s, 64)
					if err != nil {
						return nil, errors.New("无线重连参数格式错误")
					}
					val = parsed
				}
			}
			if val <= 0 || val > 3600 {
				return nil, errors.New("无线重连参数超出范围")
			}
			config[key] = val
		default:
			s, ok := raw.(string)
			if !ok || strings.ContainsRune(s, 0) || len(s) > 1024 {
				return nil, errors.New("无效的无线配置字段 " + key)
			}
			config[key] = s
		}
	}
	iface := text(config, "interface", "")
	network := text(config, "network", "")
	ssid := text(config, "ssid", "")
	if (iface == "" && network == "") || (iface != "" && !ifacePattern.MatchString(iface)) {
		return nil, errors.New("请设置专用 STA 接口或 OpenWrt DHCP 逻辑接口")
	}
	if network != "" && !networkNameRe.MatchString(network) {
		return nil, errors.New("无效的 OpenWrt DHCP 逻辑接口名")
	}
	if ssid == "" || len([]byte(ssid)) > 32 || hasControlRune(ssid) {
		return nil, errors.New("无线 SSID 应为 1 至 32 字节")
	}
	if pref := text(config, "preferred_bssid", ""); pref != "" && NormalizeBSSID(pref) == "" {
		return nil, errors.New("无效的首选 BSSID")
	}
	chs, _, err := ParsePreferredChannels(text(config, "preferred_channel", ""))
	if err != nil {
		return nil, err
	}
	if len(chs) > 0 {
		parts := make([]string, len(chs))
		for i, ch := range chs {
			parts[i] = strconv.Itoa(ch)
		}
		config["preferred_channel"] = strings.Join(parts, ",")
	} else {
		config["preferred_channel"] = ""
	}
	runtimeDir := text(config, "runtime_dir", "")
	absRuntime := strings.HasPrefix(runtimeDir, "/") || filepath.IsAbs(runtimeDir)
	hasDotPart := false
	for _, part := range strings.FieldsFunc(runtimeDir, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == "." || part == ".." {
			hasDotPart = true
			break
		}
	}
	if !absRuntime || hasControlRune(runtimeDir) || hasDotPart {
		return nil, errors.New("无线运行目录必须是绝对路径")
	}
	if !validHTTPURL(text(config, "portal_url", ""), true) {
		return nil, errors.New("请填写 HTTP 或 HTTPS Portal 源地址")
	}
	if !acIDValueRe.MatchString(text(config, "ac_id", "")) {
		return nil, errors.New("AC ID 应为 auto 或数字")
	}
	connMode := text(config, "connection_mode", "")
	if connMode != "wifi" && connMode != "pppoe" {
		return nil, errors.New("无线接入方式无效")
	}
	source := text(config, "credential_source", "")
	profile := text(config, "credential_profile", "")
	if source != "independent" && source != "pppoe_profile" {
		return nil, errors.New("无线认证账号来源无效")
	}
	if source == "pppoe_profile" {
		if !idPattern.MatchString(profile) {
			return nil, errors.New("请指定有效的有线账号配置")
		}
	} else if strings.TrimSpace(text(config, "username", "")) == "" || text(config, "password", "") == "" {
		return nil, errors.New("请填写无线认证账号和密码")
	}
	if rurl := text(config, "resource_url", ""); rurl != "" && !validHTTPURL(rurl, false) {
		return nil, errors.New("请填写有效的校园资源 HTTP 或 HTTPS 地址")
	}
	return config, nil
}

func LoadWifiConfig(path string, missingOK bool) (M, error) {
	var data M
	err := ReadJSON(path, &data)
	if err != nil {
		if os.IsNotExist(err) {
			if missingOK {
				return M{}, nil
			}
			return nil, errors.New("请先执行 wifi-config 配置无线接入")
		}
		return nil, errors.New("无线配置格式错误")
	}
	if data == nil {
		return nil, errors.New("无线配置格式错误")
	}
	return NormalizeWifiConfig(data)
}

func ResolveWifiCredentials(config M, pppoePath string) (M, error) {
	resolved := M{}
	for k, v := range config {
		resolved[k] = v
	}
	if text(config, "credential_source", "independent") != "pppoe_profile" {
		return resolved, nil
	}
	profileID := text(config, "credential_profile", "")
	pppoe, err := LoadConfig(pppoePath)
	if err != nil {
		if !Exists(pppoePath) {
			return nil, errors.New("无线引用的有线账号配置不存在")
		}
		return nil, errors.New("无法读取无线引用的有线账号配置")
	}
	var matched *Profile
	for i := range pppoe.Profiles {
		if pppoe.Profiles[i].ID == profileID {
			matched = &pppoe.Profiles[i]
			break
		}
	}
	if matched == nil {
		return nil, errors.New("无线引用的有线账号配置不存在")
	}
	if !matched.Enabled {
		return nil, errors.New("无线引用的有线账号配置未启用")
	}
	if strings.TrimSpace(matched.Username) == "" || matched.Password == "" {
		return nil, errors.New("无线引用的有线账号凭据不完整")
	}
	resolved["username"] = matched.Username
	resolved["password"] = matched.Password
	return resolved, nil
}

func LoadWifiRuntimeConfig(path, pppoePath string) (M, error) {
	cfg, err := LoadWifiConfig(path, false)
	if err != nil {
		return nil, err
	}
	return ResolveWifiCredentials(cfg, pppoePath)
}

func ProbeWifiCapabilities(run CmdRunner) M {
	if run == nil {
		run = systemStationCmd
	}
	radios := M{}
	interfaces := M{}
	devOut, err := run([]string{"iw", "dev"})
	if err != nil {
		return M{"radios": radios, "interfaces": interfaces}
	}
	currentPhy := ""
	currentIface := ""
	for _, raw := range strings.Split(devOut, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "phy#") {
			currentPhy = "phy" + strings.TrimSpace(line[4:])
			if _, ok := radios[currentPhy]; !ok {
				radios[currentPhy] = M{
					"phy":          currentPhy,
					"interfaces":   []M{},
					"bands":        []string{},
					"channels":     []int{},
					"frequencies":  []int{},
					"channel_list": []PhyChannel{},
				}
			}
			currentIface = ""
		} else if strings.HasPrefix(line, "Interface ") && currentPhy != "" {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				currentIface = fields[1]
				ifaceInfo := M{
					"name": currentIface,
					"phy":  currentPhy,
					"type": "",
					"ssid": "",
				}
				radio := radios[currentPhy].(M)
				list := radio["interfaces"].([]M)
				radio["interfaces"] = append(list, ifaceInfo)
				interfaces[currentIface] = ifaceInfo
			}
		} else if currentIface != "" {
			ifaceInfo := interfaces[currentIface].(M)
			if strings.HasPrefix(line, "type ") {
				ifaceInfo["type"] = strings.TrimSpace(line[5:])
			} else if strings.HasPrefix(line, "ssid ") {
				ifaceInfo["ssid"] = strings.TrimSpace(line[5:])
			}
		}
	}
	for phyName, val := range radios {
		radio := val.(M)
		infoOut, err := run([]string{"iw", "phy", phyName, "info"})
		if err != nil {
			infoOut = ""
		}
		rows := ParseIwPhyChannels(infoOut)
		chs := make([]int, len(rows))
		freqs := make([]int, len(rows))
		bandSet := map[string]bool{}
		bands := []string{}
		for i, r := range rows {
			chs[i] = r.Channel
			freqs[i] = r.Freq
			if !bandSet[r.Band] {
				bandSet[r.Band] = true
				bands = append(bands, r.Band)
			}
		}
		radio["channel_list"] = rows
		radio["channels"] = chs
		radio["frequencies"] = freqs
		radio["bands"] = bands
	}
	for _, val := range interfaces {
		ifaceInfo := val.(M)
		phy := text(ifaceInfo, "phy", "")
		if rVal, ok := radios[phy]; ok {
			radio := rVal.(M)
			ifaceInfo["bands"] = radio["bands"]
			ifaceInfo["channels"] = radio["channels"]
			ifaceInfo["frequencies"] = radio["frequencies"]
			ifaceInfo["channel_list"] = radio["channel_list"]
		} else {
			ifaceInfo["bands"] = []string{}
			ifaceInfo["channels"] = []int{}
			ifaceInfo["frequencies"] = []int{}
			ifaceInfo["channel_list"] = []PhyChannel{}
		}
	}
	return M{"radios": radios, "interfaces": interfaces}
}

func bandRank(band string) int {
	switch strings.ToLower(strings.TrimSpace(band)) {
	case "2.4 ghz", "2.4g", "2g", "11g", "11ng", "11axg":
		return 0
	case "5 ghz", "5g", "11a", "11na", "11ac", "11axa":
		return 1
	case "6 ghz", "6g":
		return 2
	default:
		return 3
	}
}

func ProbeSSIDVisibility(interfaces []string, ssid string, run CmdRunner) map[string]M {
	if run == nil {
		run = systemStationCmd
	}
	if ssid == "" {
		ssid = "NCHU_Wireless"
	}
	results := map[string]M{}
	for _, rawName := range interfaces {
		ifname := strings.TrimSpace(rawName)
		if ifname == "" || !ifacePattern.MatchString(ifname) {
			continue
		}
		var bestSig *float64
		canScan := false
		scanned := false
		if linkOut, err := run([]string{"iw", "dev", ifname, "link"}); err == nil {
			if link := ParseIwLink(linkOut); link != nil && link.SSID == ssid {
				canScan = true
				scanned = true
				if link.HasSignal {
					v := link.SignalDBm
					bestSig = &v
				}
			}
		}
		for _, ctrlDir := range []string{"/var/run/wpa_supplicant-" + ifname, "/var/run/wpa_supplicant/" + ifname, "/var/run/wpa_supplicant"} {
			scanOut, err := defaultWpaCtrl(ctrlDir, ifname, []string{"scan_results"})
			if err != nil {
				scanOut, err = run([]string{"wpa_cli", "-p", ctrlDir, "-i", ifname, "scan_results"})
			}
			if err != nil {
				continue
			}
			lines := strings.Split(scanOut, "\n")
			if len(lines) > 1 {
				for _, line := range lines[1:] {
					if strings.TrimSpace(line) == "" {
						continue
					}
					scanned = true
					parts := strings.SplitN(strings.TrimRight(line, "\r"), "\t", 5)
					if len(parts) == 5 && parts[4] == ssid {
						canScan = true
						if sig, err := strconv.ParseFloat(parts[2], 64); err == nil {
							if bestSig == nil || sig > *bestSig {
								v := sig
								bestSig = &v
							}
						}
					}
				}
			}
			break
		}
		if dumpOut, err := run([]string{"iw", "dev", ifname, "scan", "dump"}); err == nil && dumpOut != "" {
			var curSig *float64
			curSSID := ""
			hasSSID := false
			for _, raw := range strings.Split(dumpOut, "\n") {
				line := strings.TrimRight(raw, "\r")
				stripped := strings.TrimSpace(line)
				if strings.HasPrefix(line, "BSS ") {
					if hasSSID && curSSID == ssid {
						canScan = true
						if curSig != nil && (bestSig == nil || *curSig > *bestSig) {
							v := *curSig
							bestSig = &v
						}
					}
					curSig = nil
					curSSID = ""
					hasSSID = false
				} else if strings.HasPrefix(stripped, "signal:") {
					if m := iwDBmRe.FindStringSubmatch(stripped); m != nil {
						if sig, err := strconv.ParseFloat(m[1], 64); err == nil {
							v := sig
							curSig = &v
						}
					}
				} else if strings.HasPrefix(stripped, "SSID:") {
					scanned = true
					hasSSID = true
					curSSID = strings.TrimSpace(stripped[5:])
				}
			}
			if hasSSID && curSSID == ssid {
				canScan = true
				if curSig != nil && (bestSig == nil || *curSig > *bestSig) {
					v := *curSig
					bestSig = &v
				}
			}
		}
		entry := M{"can_scan_ssid": canScan, "scanned": scanned}
		if bestSig != nil {
			entry["signal_dbm"] = *bestSig
		} else {
			entry["signal_dbm"] = nil
		}
		results[ifname] = entry
	}
	return results
}

func SelectDefaultWifiInterface(candidates []M, ssid string) M {
	var rows []M
	for _, item := range candidates {
		if item != nil && text(item, "name", "") != "" {
			rows = append(rows, item)
		}
	}
	if len(rows) == 0 {
		return nil
	}
	type sortKey struct {
		canScan   int
		band      int
		conflicts int
		dhcpBound int
		negSig    float64
		runtime   int
		name      string
	}
	keyFor := func(item M) sortKey {
		bands := stringList(item["bands"])
		band := text(item, "band", "")
		if band == "" && len(bands) > 0 {
			band = bands[0]
		}
		if band == "" {
			if chs, ok := item["channels"].([]int); ok && len(chs) > 0 {
				if chs[0] <= 14 {
					band = "2.4 GHz"
				} else if chs[0] < 200 {
					band = "5 GHz"
				} else {
					band = "6 GHz"
				}
			}
		}
		canScan := boolean(item, "can_scan_ssid", false)
		if !canScan && ssid != "" && text(item, "ssid", "") == ssid && boolean(item, "runtime", false) {
			canScan = true
		}
		conflicts := false
		if list, ok := item["conflicts"].([]any); ok && len(list) > 0 {
			conflicts = true
		} else if sl, ok := item["conflicts"].([]string); ok && len(sl) > 0 {
			conflicts = true
		}
		dhcpBound := text(item, "network", "") != "" && text(item, "proto", "dhcp") == "dhcp"
		sig := number(item, "signal_dbm", -999.0)
		btoi := func(b bool) int {
			if b {
				return 0
			}
			return 1
		}
		btoiInv := func(b bool) int {
			if b {
				return 1
			}
			return 0
		}
		return sortKey{
			canScan:   btoi(canScan),
			band:      bandRank(band),
			conflicts: btoiInv(conflicts),
			dhcpBound: btoi(dhcpBound),
			negSig:    -sig,
			runtime:   btoi(boolean(item, "runtime", false)),
			name:      text(item, "name", ""),
		}
	}
	less := func(a, b sortKey) bool {
		if a.canScan != b.canScan {
			return a.canScan < b.canScan
		}
		if a.band != b.band {
			return a.band < b.band
		}
		if a.conflicts != b.conflicts {
			return a.conflicts < b.conflicts
		}
		if a.dhcpBound != b.dhcpBound {
			return a.dhcpBound < b.dhcpBound
		}
		if a.negSig != b.negSig {
			return a.negSig < b.negSig
		}
		if a.runtime != b.runtime {
			return a.runtime < b.runtime
		}
		return a.name < b.name
	}
	best := rows[0]
	bestKey := keyFor(best)
	for _, r := range rows[1:] {
		k := keyFor(r)
		if less(k, bestKey) {
			best = r
			bestKey = k
		}
	}
	return best
}

func ValidateWifiChannelCapability(cfg M, caps M) error {
	chs, _, err := ParsePreferredChannels(text(cfg, "preferred_channel", ""))
	if err != nil || len(chs) == 0 {
		return err
	}
	if caps == nil {
		if !Exists("/sys/class/net") {
			return nil
		}
		caps = ProbeWifiCapabilities(nil)
	}
	ifaces := object(caps["interfaces"])
	iface := text(cfg, "interface", "")
	if iface == "" {
		return nil
	}
	ifaceMap, ok := ifaces[iface].(M)
	if !ok {
		return nil
	}
	supported, _ := ifaceMap["channels"].([]int)
	if len(supported) == 0 {
		return nil
	}
	supSet := map[int]bool{}
	for _, s := range supported {
		supSet[s] = true
	}
	var unsupported []string
	for _, ch := range chs {
		if !supSet[ch] {
			unsupported = append(unsupported, strconv.Itoa(ch))
		}
	}
	if len(unsupported) > 0 {
		supText := make([]string, len(supported))
		for i, ch := range supported {
			supText[i] = strconv.Itoa(ch)
		}
		phy := text(ifaceMap, "phy", iface)
		return fmt.Errorf("接口 %s（%s）不支持指定信道 %s；当前支持信道：%s",
			iface, phy, strings.Join(unsupported, ","), strings.Join(supText, ","))
	}
	return nil
}

func SaveWifiSettings(path string, settings M, probe func() M, selector func() M) error {
	if settings == nil {
		return errors.New("无线配置应为 JSON 对象")
	}
	existing, err := LoadWifiConfig(path, true)
	if err != nil {
		existing = M{}
	}
	merged := M{}
	for k, v := range existing {
		merged[k] = v
	}
	for k, v := range settings {
		merged[k] = v
	}
	source := text(merged, "credential_source", text(existing, "credential_source", "independent"))
	if source == "" {
		source = "independent"
	}
	mode := text(merged, "connection_mode", text(existing, "connection_mode", "wifi"))
	if mode == "" {
		mode = "wifi"
	}
	if mode != "wifi" && mode != "pppoe" {
		return errors.New("无线接入方式无效")
	}
	merged["credential_source"] = source
	if _, ok := merged["credential_profile"]; !ok {
		merged["credential_profile"] = text(existing, "credential_profile", "")
	}
	merged["connection_mode"] = mode

	if source == "pppoe_profile" {
		merged["username"] = ""
		merged["password"] = ""
	} else {
		if text(merged, "username", "") == "" {
			merged["username"] = text(existing, "username", "")
		}
		if text(merged, "password", "") == "" {
			merged["password"] = text(existing, "password", "")
		}
	}

	var caps M
	rawIface := strings.TrimSpace(text(merged, "interface", ""))
	rawNetwork := strings.TrimSpace(text(merged, "network", ""))
	if rawIface == "auto" || (rawIface == "" && rawNetwork == "") {
		targetSSID := strings.TrimSpace(text(merged, "ssid", "NCHU_Wireless"))
		if targetSSID == "" {
			targetSSID = "NCHU_Wireless"
		}
		var chosen M
		if selector != nil {
			chosen = selector()
		}
		if chosen == nil && Exists("/sys/class/net") {
			if probe != nil {
				caps = probe()
			} else {
				caps = ProbeWifiCapabilities(nil)
			}
			ifaces := object(caps["interfaces"])
			var managed []M
			var names []string
			for _, val := range ifaces {
				if info, ok := val.(M); ok && text(info, "type", "") == "managed" {
					managed = append(managed, info)
					names = append(names, text(info, "name", ""))
				}
			}
			vis := ProbeSSIDVisibility(names, targetSSID, nil)
			var cands []M
			for _, item := range managed {
				entry := M{}
				for k, v := range item {
					entry[k] = v
				}
				if v, ok := vis[text(item, "name", "")]; ok {
					entry["can_scan_ssid"] = boolean(v, "can_scan_ssid", false)
					entry["signal_dbm"] = v["signal_dbm"]
				}
				cands = append(cands, entry)
			}
			chosen = SelectDefaultWifiInterface(cands, targetSSID)
		}
		if chosen != nil && text(chosen, "name", "") != "" {
			merged["interface"] = text(chosen, "name", "")
			if rawNetwork == "" && text(chosen, "network", "") != "" {
				merged["network"] = text(chosen, "network", "")
			}
		} else if rawIface == "auto" {
			merged["interface"] = ""
			if rawNetwork == "" {
				return errors.New("当前未发现可用于校园认证的 Wi-Fi STA 接口，请先在「网络 → 无线」创建校园 STA 或手动填写接口名")
			}
		}
	}

	normalized, err := NormalizeWifiConfig(merged)
	if err != nil {
		return err
	}
	if text(normalized, "preferred_channel", "") != "" {
		if caps == nil {
			if probe != nil {
				caps = probe()
			} else if Exists("/sys/class/net") {
				caps = ProbeWifiCapabilities(nil)
			}
		}
		if err := ValidateWifiChannelCapability(normalized, caps); err != nil {
			return err
		}
	}
	return WriteJSON(path, normalized)
}

func SaveWifiCredentials(path string, settings M) error {
	if settings == nil {
		return errors.New("无线认证设置应为 JSON 对象")
	}
	existing, err := LoadWifiConfig(path, false)
	if err != nil {
		return err
	}
	merged := M{}
	for k, v := range existing {
		merged[k] = v
	}
	source := text(existing, "credential_source", "independent")
	if v, ok := settings["credential_source"]; ok {
		s, isStr := v.(string)
		if !isStr || (s != "independent" && s != "pppoe_profile") {
			return errors.New("无线认证账号来源无效")
		}
		source = s
	}
	profile := text(existing, "credential_profile", "")
	if v, ok := settings["credential_profile"]; ok {
		s, isStr := v.(string)
		if !isStr || strings.ContainsRune(s, 0) || len(s) > 1024 {
			return errors.New("无线引用的有线账号配置无效")
		}
		profile = s
	}
	username := ""
	if v, ok := settings["username"]; ok {
		s, isStr := v.(string)
		if !isStr || strings.ContainsRune(s, 0) || len(s) > 1024 {
			return errors.New("无线认证账号格式无效")
		}
		username = s
	}
	password := ""
	if v, ok := settings["password"]; ok {
		s, isStr := v.(string)
		if !isStr || strings.ContainsRune(s, 0) || len(s) > 1024 {
			return errors.New("无线认证密码格式无效")
		}
		password = s
	}
	merged["credential_source"] = source
	merged["credential_profile"] = profile
	merged["connection_mode"] = "wifi"
	if source == "pppoe_profile" {
		merged["username"] = ""
		merged["password"] = ""
	} else {
		if username != "" {
			merged["username"] = username
		}
		if password != "" {
			merged["password"] = password
		}
	}
	normalized, err := NormalizeWifiConfig(merged)
	if err != nil {
		return err
	}
	return WriteJSON(path, normalized)
}

func wifiIPv6Rows(val any) []string {
	var items []any
	switch x := val.(type) {
	case map[string]any:
		items = []any{x}
	case []any:
		items = x
	default:
		return []string{}
	}
	rows := []string{}
	for _, raw := range items {
		var addr, mask string
		switch item := raw.(type) {
		case string:
			a, m, _ := strings.Cut(item, "/")
			addr, mask = strings.TrimSpace(a), strings.TrimSpace(m)
		case map[string]any:
			addr = strings.TrimSpace(text(item, "address", text(item, "ip", "")))
			if v, ok := item["mask"]; ok && v != nil {
				mask = strings.TrimSpace(fmt.Sprint(v))
			} else if v, ok := item["prefix-length"]; ok && v != nil {
				mask = strings.TrimSpace(fmt.Sprint(v))
			}
		default:
			continue
		}
		if addr == "" || !strings.Contains(addr, ":") {
			continue
		}
		if mask != "" {
			rows = append(rows, addr+"/"+mask)
		} else {
			rows = append(rows, addr)
		}
	}
	return rows
}

func wifiIPv6Snapshot(netMap M) M {
	if netMap == nil {
		return M{
			"ipv6":               "",
			"ipv6_addresses":     []string{},
			"ipv6_prefixes":      []string{},
			"ipv6_gateway":       "",
			"ipv6_default_route": false,
			"ipv6_state":         "unavailable",
		}
	}
	addrRaw := netMap["ipv6-address"]
	if addrRaw == nil {
		addrRaw = netMap["ipv6_address"]
	}
	addresses := wifiIPv6Rows(addrRaw)
	prefRaw := netMap["ipv6-prefix"]
	if prefRaw == nil {
		prefRaw = netMap["ipv6_prefix"]
	}
	prefixes := wifiIPv6Rows(prefRaw)

	var routeRaw any
	for _, k := range []string{"route6", "ipv6-route", "ipv6_route", "route"} {
		if v := netMap[k]; v != nil {
			routeRaw = v
			break
		}
	}
	routes := objectList(routeRaw)
	if m, ok := routeRaw.(map[string]any); ok {
		routes = []M{m}
	}
	defaultRoute := false
	gateway := ""
	for _, route := range routes {
		target := strings.TrimSpace(text(route, "target", text(route, "address", "")))
		mask := ""
		if v, ok := route["mask"]; ok && v != nil {
			mask = strings.TrimSpace(fmt.Sprint(v))
		} else if v, ok := route["prefix-length"]; ok && v != nil {
			mask = strings.TrimSpace(fmt.Sprint(v))
		}
		if (target == "" || target == "::" || target == "0:0:0:0:0:0:0:0") && (mask == "" || mask == "0") {
			defaultRoute = true
			gateway = strings.TrimSpace(text(route, "nexthop", text(route, "next-hop", "")))
			break
		}
	}
	selected := ""
	for _, a := range addresses {
		if !strings.HasPrefix(strings.ToLower(a), "fe80:") {
			selected = a
			break
		}
	}
	if selected == "" && len(addresses) > 0 {
		selected = addresses[0]
	}
	state := "unavailable"
	if selected != "" && defaultRoute {
		state = "ready"
	} else if selected != "" {
		state = "address_only"
	}
	selectedIP, _, _ := strings.Cut(selected, "/")
	return M{
		"ipv6":               selectedIP,
		"ipv6_addresses":     addresses,
		"ipv6_prefixes":      prefixes,
		"ipv6_gateway":       gateway,
		"ipv6_default_route": defaultRoute,
		"ipv6_state":         state,
	}
}

func wiredIPv6ServiceActive(pppoeStatusPath string) bool {
	lockPath := filepath.Join(filepath.Dir(pppoeStatusPath), "manager.lock")
	if Exists(lockPath) {
		held, err := IsLockHeldByOther(lockPath)
		if err != nil || !held {
			return false
		}
	}
	var state M
	if err := ReadJSON(pppoeStatusPath, &state); err != nil || state == nil {
		return false
	}
	st := text(state, "state", "")
	if st != "online" && st != "degraded" {
		return false
	}
	for _, row := range objectList(state["sessions"]) {
		if boolean(row, "up", false) {
			return true
		}
	}
	return false
}

func readIPv6Owner(path string) string {
	var data M
	if ReadJSON(path, &data) != nil {
		return ""
	}
	return text(data, "owner", "")
}

func writeIPv6Owner(path, owner string) {
	if owner == "" {
		_ = removeOwnedFile(path)
		return
	}
	_ = WriteJSON(path, M{"owner": owner, "pid": os.Getpid()})
}

type WirelessIPv6Bridge struct {
	Manager       *IPv6Manager
	PPPoEStatus   string
	OwnerPath     string
	Clock         func() float64
	Active        bool
	lastSignature string
	lastApplyAt   float64
	lastResult    M
	WiredActiveFn func(string) bool
}

func NewWirelessIPv6Bridge(runtimeDir, pppoeConfigPath, pppoeStatusPath string, clock func() float64) *WirelessIPv6Bridge {
	if clock == nil {
		clock = Mono
	}
	pppoe, err := LoadConfig(pppoeConfigPath)
	ipv6 := M{"mode": "auto", "configure_lan": true}
	if err == nil && len(pppoe.IPv6) > 0 {
		ipv6 = M{}
		for k, v := range pppoe.IPv6 {
			ipv6[k] = v
		}
	}
	cfg := DefaultConfig()
	cfg.IPv6 = ipv6
	if err == nil && len(pppoe.Routing) > 0 {
		cfg.Routing = pppoe.Routing
	}
	return &WirelessIPv6Bridge{
		Manager:       NewIPv6Manager(cfg, filepath.Join(runtimeDir, "ipv6")),
		PPPoEStatus:   pppoeStatusPath,
		OwnerPath:     filepath.Join(filepath.Dir(pppoeStatusPath), "ipv6-owner.json"),
		Clock:         clock,
		WiredActiveFn: wiredIPv6ServiceActive,
	}
}

func (b *WirelessIPv6Bridge) releaseWirelessOnly() {
	if !b.Active {
		return
	}
	_ = b.Manager.Cleanup()
	if readIPv6Owner(b.OwnerPath) == "wireless" {
		writeIPv6Owner(b.OwnerPath, "")
	}
	b.Active = false
	b.lastSignature = ""
	b.lastResult = nil
}

func (b *WirelessIPv6Bridge) Update(status M) M {
	wiredCheck := b.WiredActiveFn
	if wiredCheck == nil {
		wiredCheck = wiredIPv6ServiceActive
	}
	if wiredCheck(b.PPPoEStatus) {
		b.releaseWirelessOnly()
		return M{"state": "owned_by_wired", "mode": "wired"}
	}
	if text(status, "state", "") != "online" {
		b.releaseWirelessOnly()
		return M{"state": "waiting_wireless", "mode": "wireless"}
	}
	if text(status, "ipv6_state", "") != "ready" {
		b.releaseWirelessOnly()
		return M{"state": "waiting_ipv6", "mode": "wireless"}
	}
	iface := text(status, "interface", "")
	if iface == "" {
		return M{"state": "waiting_interface", "mode": "wireless"}
	}
	session := Session{
		ID:          "wireless",
		Kind:        "wireless",
		Unit:        250,
		Interface:   iface,
		IPv6:        text(status, "ipv6", ""),
		IPv6Enabled: true,
		Up:          true,
	}
	gw := text(status, "ipv6_gateway", "")
	pdToken := b.Manager.PDToken([]Session{session})
	signature := iface + "|" + session.IPv6 + "|" + gw + "|" + pdToken
	now := b.Clock()
	needsRetry := b.lastResult != nil && text(b.lastResult, "state", "") != "applied" && now-b.lastApplyAt >= 10.0

	var result M
	if signature == b.lastSignature && b.lastResult != nil && !needsRetry {
		result = b.lastResult
	} else {
		writeIPv6Owner(b.OwnerPath, "wireless")
		res, err := b.Manager.Apply([]Session{session})
		if err != nil {
			result = M{"state": "error", "errors": []string{err.Error()}, "plan": M{}}
		} else {
			result = res
		}
		b.lastSignature = signature
		b.lastApplyAt = now
		b.lastResult = result
	}
	st := text(result, "state", "pending")
	b.Active = st == "applied" || st == "partial"
	plan := object(result["plan"])
	mode := text(plan, "effective_mode", text(plan, "mode", "auto"))
	return M{"state": st, "mode": mode, "errors": result["errors"]}
}

func (b *WirelessIPv6Bridge) Stop() {
	b.releaseWirelessOnly()
}

type dhcpReq struct {
	Interface string
	IfIndex   int
	BSSID     string
	Nonce     string
	HasNonce  bool
}

type trackedProcess interface {
	Exited() bool
	TerminateWait(timeout time.Duration)
}

type osTrackedProc struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func startTrackedProcess(argv []string) (*osTrackedProc, error) {
	if len(argv) == 0 {
		return nil, errors.New("missing command")
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &osTrackedProc{cmd: cmd, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *osTrackedProc) Exited() bool {
	if p == nil {
		return true
	}
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *osTrackedProc) TerminateWait(timeout time.Duration) {
	if p == nil || p.Exited() || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
		return
	case <-time.After(timeout):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}

type LinuxStation struct {
	Config             M
	RunCmd             CmdRunner
	WpaCtrlFn          func(ctrlDir, iface string, args []string) (string, error)
	IfIndexFn          func(string) (int, error)
	PauseFn            func(time.Duration)
	StartProcFn        func([]string) (trackedProcess, error)
	WhichFn            func(string) bool
	Clock              func() float64
	RandomHexFn        func(int) string
	DHCPRuntime        string
	SysClass           string
	Interface          string
	Index              int
	Profile            string
	ControlDir         string
	PassiveControl     bool
	OriginalPin        string
	Pin                string
	StickyPin          string
	DHCPRequest        *dhcpReq
	Runtime            string
	OwnedSupplicant    trackedProcess
	ExternalSupplicant bool
	IPv6Status         M
	OwnedDHCP          trackedProcess
	OwnedDHCPKind      string
	OriginalLinkUp     *bool
	ScanStartedAt      *float64
	ScanBaseline       string
	HasScanBaseline    bool
	PreferredFreqs     []int
	ChannelStrict      bool
}

func NewLinuxStation(config M) *LinuxStation {
	_, freqs, _ := ParsePreferredChannels(text(config, "preferred_channel", ""))
	return &LinuxStation{
		Config:    config,
		RunCmd:    systemStationCmd,
		WpaCtrlFn: defaultWpaCtrl,
		IfIndexFn: func(name string) (int, error) {
			raw, err := os.ReadFile(filepath.Join("/sys/class/net", name, "ifindex"))
			if err == nil {
				if idx, err2 := strconv.Atoi(strings.TrimSpace(string(raw))); err2 == nil {
					return idx, nil
				}
			}
			ifi, err := net.InterfaceByName(name)
			if err != nil {
				return 0, err
			}
			return ifi.Index, nil
		},
		PauseFn: time.Sleep,
		StartProcFn: func(argv []string) (trackedProcess, error) {
			p, err := startTrackedProcess(argv)
			if err != nil {
				if errors.Is(err, exec.ErrNotFound) {
					return nil, StationError("missing_" + argv[0])
				}
				return nil, err
			}
			return p, nil
		},
		WhichFn: func(bin string) bool {
			_, err := exec.LookPath(bin)
			return err == nil
		},
		Clock: Mono,
		RandomHexFn: func(n int) string {
			b := make([]byte, n)
			_, _ = rand.Read(b)
			return hex.EncodeToString(b)
		},
		DHCPRuntime:    filepath.Join(WifiRuntimeRoot, "dhcp"),
		SysClass:       "/sys/class/net",
		IPv6Status:     wifiIPv6Snapshot(nil),
		PreferredFreqs: freqs,
		ChannelStrict:  boolean(config, "channel_strict", false),
	}
}

func (s *LinuxStation) linuxRuntime() (string, error) {
	if s.Runtime == "" {
		root := text(s.Config, "runtime_dir", WifiRuntimeRoot)
		s.Runtime = filepath.Join(root, s.Interface)
		if err := os.MkdirAll(s.Runtime, 0700); err != nil {
			return "", err
		}
	}
	return s.Runtime, nil
}

func (s *LinuxStation) linkWasUp() (bool, error) {
	out, err := s.RunCmd([]string{"ip", "link", "show", "dev", s.Interface})
	if err != nil {
		return false, err
	}
	return linkUpFlagsRe.MatchString(out), nil
}

func (s *LinuxStation) writeLinuxSupplicantConfig() (string, string, error) {
	rt, err := s.linuxRuntime()
	if err != nil {
		return "", "", err
	}
	ctrl := filepath.Join(rt, "ctrl")
	if err := os.MkdirAll(ctrl, 0700); err != nil {
		return "", "", err
	}
	var freqs []int
	if s.ChannelStrict && len(s.PreferredFreqs) > 0 {
		freqs = s.PreferredFreqs
	}
	block, err := WpaNetworkBlock(text(s.Config, "ssid", ""), "", freqs)
	if err != nil {
		return "", "", err
	}
	cfgPath := filepath.Join(rt, "wpa_supplicant.conf")
	body := "ctrl_interface=" + ctrl + "\nupdate_config=0\nap_scan=1\n" + block
	if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
		return "", "", err
	}
	return cfgPath, ctrl, nil
}

func (s *LinuxStation) startLinuxSupplicant() error {
	if text(s.Config, "network", "") != "" || s.OwnedSupplicant != nil {
		return nil
	}
	if err := s.assertDedicated(s.Interface); err != nil {
		return err
	}
	wasUp, err := s.linkWasUp()
	if err != nil {
		return err
	}
	s.OriginalLinkUp = &wasUp
	if !wasUp {
		if _, err := s.RunCmd([]string{"ip", "link", "set", "dev", s.Interface, "up"}); err != nil {
			return err
		}
	}
	cfgPath, ctrl, err := s.writeLinuxSupplicantConfig()
	if err != nil {
		return err
	}
	proc, err := s.StartProcFn([]string{"wpa_supplicant", "-Dnl80211", "-i", s.Interface, "-c", cfgPath})
	if err != nil {
		return err
	}
	s.OwnedSupplicant = proc
	s.ControlDir = ctrl
	deadline := s.Clock() + 10.0
	for s.Clock() < deadline {
		if s.OwnedSupplicant.Exited() {
			s.stopLinuxProcesses()
			return StationError("wpa_supplicant_exited")
		}
		ok, err := s.controlReady()
		if err != nil {
			s.stopLinuxProcesses()
			return err
		}
		if ok {
			return nil
		}
		s.PauseFn(100 * time.Millisecond)
	}
	s.stopLinuxProcesses()
	return StationError("wpa_control_timeout")
}

func (s *LinuxStation) writeDHCPScript() (string, error) {
	rt, err := s.linuxRuntime()
	if err != nil {
		return "", err
	}
	script := filepath.Join(rt, "udhcpc.script")
	lease := filepath.Join(rt, "lease")
	defaultScript := "/usr/share/udhcpc/default.script"
	body := `#!/bin/sh
mask_to_prefix() {
  case "$1" in
    255.255.255.255) echo 32 ;; 255.255.255.254) echo 31 ;; 255.255.255.252) echo 30 ;;
    255.255.255.248) echo 29 ;; 255.255.255.240) echo 28 ;; 255.255.255.224) echo 27 ;;
    255.255.255.192) echo 26 ;; 255.255.255.128) echo 25 ;; 255.255.255.0) echo 24 ;;
    255.255.254.0) echo 23 ;; 255.255.252.0) echo 22 ;; 255.255.248.0) echo 21 ;;
    255.255.240.0) echo 20 ;; 255.255.224.0) echo 19 ;; 255.255.192.0) echo 18 ;;
    255.255.128.0) echo 17 ;; 255.255.0.0) echo 16 ;; 255.254.0.0) echo 15 ;;
    255.252.0.0) echo 14 ;; 255.248.0.0) echo 13 ;; 255.240.0.0) echo 12 ;;
    255.224.0.0) echo 11 ;; 255.192.0.0) echo 10 ;; 255.128.0.0) echo 9 ;;
    255.0.0.0) echo 8 ;; *) echo 24 ;;
  esac
}
case "$1" in
  deconfig)
    ip -4 addr flush dev "$interface" scope global 2>/dev/null || true
    rm -f ` + shellQuote(lease) + `
    ;;
  bound|renew)
    printf "%s\n" "$ip" "$subnet" "$router" > ` + shellQuote(lease) + `
    other_default=$(ip -4 route show default 2>/dev/null | grep -Ev " dev ${interface}( |$)" | head -n 1)
    if [ -n "$other_default" ] || [ ! -x "` + defaultScript + `" ]; then
      prefix="${mask:-}"
      case "$prefix" in ""|*[!0-9]*) prefix=$(mask_to_prefix "$subnet") ;; esac
      ip -4 addr replace "$ip/$prefix" dev "$interface"
      gw="${router%% *}"
      if [ -n "$gw" ]; then
        ip -4 route replace default via "$gw" dev "$interface" metric 600
      fi
    else
      "` + defaultScript + `" "$@"
    fi
    ;;
esac
`
	if err := os.WriteFile(script, []byte(body), 0700); err != nil {
		return "", err
	}
	return script, nil
}

func (s *LinuxStation) startLinuxDHCP() error {
	if text(s.Config, "network", "") != "" {
		return nil
	}
	if s.ExternalSupplicant && s.OwnedSupplicant == nil {
		return nil
	}
	if s.OwnedDHCP != nil && !s.OwnedDHCP.Exited() {
		return nil
	}
	s.OwnedDHCP = nil
	rt, err := s.linuxRuntime()
	if err != nil {
		return err
	}
	pidPath := filepath.Join(rt, "dhcp.pid")
	leasePath := filepath.Join(rt, "dhclient.leases")
	var cmd []string
	var kind string
	if s.WhichFn("dhclient") {
		cmd = []string{"dhclient", "-4", "-d", "-pf", pidPath, "-lf", leasePath, s.Interface}
		kind = "dhclient"
	} else if s.WhichFn("udhcpc") {
		script, err := s.writeDHCPScript()
		if err != nil {
			return err
		}
		cmd = []string{"udhcpc", "-f", "-i", s.Interface, "-p", pidPath, "-s", script}
		kind = "udhcpc"
	} else {
		return StationError("missing_dhcp_client")
	}
	proc, err := s.StartProcFn(cmd)
	if err != nil {
		return StationError("missing_" + kind)
	}
	s.OwnedDHCP = proc
	s.OwnedDHCPKind = kind
	return nil
}

func (s *LinuxStation) ensureDHCP(iface string, link *LinkInfo) (bool, error) {
	if text(s.Config, "network", "") != "" {
		return false, nil
	}
	if iface != s.Interface || link == nil || link.BSSID == "" {
		return false, StationError("dedicated_dhcp_interface_changed")
	}
	if err := s.assertDedicated(iface); err != nil {
		return false, err
	}
	if err := s.startLinuxDHCP(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *LinuxStation) stopOwnedDHCP() bool {
	proc := s.OwnedDHCP
	kind := s.OwnedDHCPKind
	owned := proc != nil || kind != ""
	s.OwnedDHCP = nil
	s.OwnedDHCPKind = ""
	if proc != nil {
		proc.TerminateWait(3 * time.Second)
	}
	if s.Interface != "" && kind == "dhclient" {
		rt, _ := s.linuxRuntime()
		_, _ = s.RunCmd([]string{"dhclient", "-r", "-pf", filepath.Join(rt, "dhcp.pid"), s.Interface})
	}
	if s.Interface != "" && owned {
		if _, err := s.RunCmd([]string{"ip", "-4", "addr", "flush", "dev", s.Interface, "scope", "global"}); err == nil {
			return true
		}
	}
	return false
}

func (s *LinuxStation) stopLinuxProcesses() {
	if text(s.Config, "network", "") != "" {
		return
	}
	s.stopOwnedDHCP()
	if s.OwnedSupplicant != nil {
		s.OwnedSupplicant.TerminateWait(3 * time.Second)
		s.OwnedSupplicant = nil
	}
	if s.OriginalLinkUp != nil && !*s.OriginalLinkUp && s.Interface != "" {
		_, _ = s.RunCmd([]string{"ip", "link", "set", "dev", s.Interface, "down"})
	}
	s.OriginalLinkUp = nil
	s.ExternalSupplicant = false
	s.ScanStartedAt = nil
	s.ScanBaseline = ""
	s.HasScanBaseline = false
	if s.Runtime != "" {
		for _, name := range []string{"wpa_supplicant.conf", "udhcpc.script", "lease", "dhclient.leases", "dhcp.pid"} {
			_ = os.Remove(filepath.Join(s.Runtime, name))
		}
		_ = os.Remove(filepath.Join(s.Runtime, "ctrl"))
		_ = os.Remove(s.Runtime)
		s.Runtime = ""
	}
}

func (s *LinuxStation) ubus(obj string) (M, error) {
	raw, err := s.RunCmd([]string{"ubus", "call", obj, "status"})
	if err != nil {
		return nil, StationError("openwrt_network_unavailable")
	}
	var out M
	if json.Unmarshal([]byte(raw), &out) != nil || out == nil {
		return nil, StationError("openwrt_network_unavailable")
	}
	return out, nil
}

func (s *LinuxStation) uciWirelessMatches(name string, netMap M) ([]string, error) {
	raw, err := s.RunCmd([]string{"uci", "show", "wireless"})
	if err != nil {
		return nil, nil
	}
	type secEntry struct {
		kind string
		opts map[string]string
	}
	sections := map[string]*secEntry{}
	var order []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "=") {
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		parts := strings.Split(k, ".")
		if len(parts) < 2 || parts[0] != "wireless" {
			continue
		}
		sec := parts[1]
		if _, ok := sections[sec]; !ok {
			sections[sec] = &secEntry{opts: map[string]string{}}
			order = append(order, sec)
		}
		val := strings.TrimSpace(v)
		if len(val) >= 2 && ((val[0] == '\'' && val[len(val)-1] == '\'') || (val[0] == '"' && val[len(val)-1] == '"')) {
			val = val[1 : len(val)-1]
		}
		if len(parts) == 2 {
			sections[sec].kind = val
		} else if len(parts) >= 3 {
			sections[sec].opts[parts[2]] = val
		}
	}
	var matches []string
	targetSSID := text(s.Config, "ssid", "")
	for _, sec := range order {
		entry := sections[sec]
		if entry.kind != "wifi-iface" || entry.opts["disabled"] == "1" {
			continue
		}
		var networks []string
		for _, tok := range strings.Fields(entry.opts["network"]) {
			tok = strings.Trim(tok, "'\"")
			if tok != "" {
				networks = append(networks, tok)
			}
		}
		contains := false
		for _, n := range networks {
			if n == name {
				contains = true
				break
			}
		}
		if contains {
			mode := entry.opts["mode"]
			if (mode != "sta" && mode != "station") || entry.opts["ssid"] != targetSSID || len(networks) != 1 || networks[0] != name {
				return nil, StationError("openwrt_station_mismatch")
			}
			cand := entry.opts["ifname"]
			if cand == "" {
				cand = text(netMap, "l3_device", text(netMap, "device", ""))
			}
			matches = append(matches, cand)
		}
	}
	return matches, nil
}

func (s *LinuxStation) managedDevice() (string, M, error) {
	name := text(s.Config, "network", "")
	if name == "" {
		return text(s.Config, "interface", ""), nil, nil
	}
	netMap, err := s.ubus("network.interface." + name)
	if err != nil {
		return "", nil, err
	}
	if text(netMap, "proto", "") != "dhcp" {
		return "", nil, StationError("openwrt_network_not_dhcp")
	}
	radios, err := s.ubus("network.wireless")
	if err != nil {
		return "", nil, err
	}
	var matches []string
	targetSSID := text(s.Config, "ssid", "")
	if len(radios) == 0 {
		matches, err = s.uciWirelessMatches(name, netMap)
		if err != nil {
			return "", nil, err
		}
	} else {
		for _, rVal := range radios {
			radio := object(rVal)
			for _, item := range objectList(radio["interfaces"]) {
				cfg := object(item["config"])
				if boolean(item, "disabled", false) || boolean(cfg, "disabled", false) {
					continue
				}
				networks := stringList(cfg["network"])
				found := false
				for _, n := range networks {
					if n == name {
						found = true
						break
					}
				}
				if found {
					mode := text(cfg, "mode", "")
					if (mode != "sta" && mode != "station") || text(cfg, "ssid", "") != targetSSID || len(networks) != 1 || networks[0] != name {
						return "", nil, StationError("openwrt_station_mismatch")
					}
					matches = append(matches, text(item, "ifname", ""))
				}
			}
		}
	}
	if len(matches) != 1 || !ifacePattern.MatchString(matches[0]) {
		return "", nil, StationError("openwrt_station_unavailable")
	}
	iface := matches[0]
	if cfgIface := text(s.Config, "interface", ""); cfgIface != "" && cfgIface != iface {
		return "", nil, StationError("openwrt_station_mismatch")
	}
	return iface, netMap, nil
}

func (s *LinuxStation) isQSDKParent(iface, candidate string) bool {
	if !ifacePattern.MatchString(candidate) {
		return false
	}
	parentRaw, err := os.ReadFile(filepath.Join(s.SysClass, iface, "parent"))
	if err != nil || strings.TrimSpace(string(parentRaw)) != candidate {
		return false
	}
	typeRaw, err := os.ReadFile(filepath.Join(s.SysClass, candidate, "type"))
	if err != nil || strings.TrimSpace(string(typeRaw)) != arphrdIEEE80211 {
		return false
	}
	_, err = os.Lstat(filepath.Join(s.SysClass, candidate, "parent"))
	return os.IsNotExist(err)
}

func (s *LinuxStation) assertDedicated(iface string) error {
	devOut, err := s.RunCmd([]string{"iw", "dev"})
	if err != nil {
		return err
	}
	var currentPhy []string
	contains := func(list []string, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}
	for _, raw := range strings.Split(devOut, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.HasPrefix(line, "phy#") {
			if contains(currentPhy, iface) {
				break
			}
			currentPhy = nil
		} else if strings.HasPrefix(strings.TrimSpace(line), "Interface ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				currentPhy = append(currentPhy, fields[1])
			}
		}
	}
	if !contains(currentPhy, iface) {
		return StationError("station_interface_unavailable")
	}
	if !boolean(s.Config, "allow_shared_radio", false) && (len(currentPhy) != 1 || currentPhy[0] != iface) {
		var siblings []string
		for _, name := range currentPhy {
			if name != iface {
				siblings = append(siblings, name)
			}
		}
		if len(siblings) != 1 || !s.isQSDKParent(iface, siblings[0]) {
			return StationError("radio_shared_with_other_interface")
		}
	}
	info, err := s.RunCmd([]string{"iw", "dev", iface, "info"})
	if err != nil {
		return err
	}
	if !ipTypeManaged.MatchString(info) {
		return StationError("station_interface_not_managed")
	}
	return nil
}

func (s *LinuxStation) wpa(args ...string) (string, error) {
	if s.WpaCtrlFn != nil {
		if out, err := s.WpaCtrlFn(s.ControlDir, s.Interface, args); err == nil {
			return strings.TrimRight(out, "\r\n"), nil
		}
	}
	cmd := []string{"wpa_cli", "-i", s.Interface}
	if s.ControlDir != "" {
		cmd = append(cmd, "-p", s.ControlDir)
	}
	cmd = append(cmd, args...)
	out, err := s.RunCmd(cmd)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(out, "\r\n"), nil
}

func (s *LinuxStation) controlReady() (bool, error) {
	out, err := s.wpa("ping")
	if err != nil {
		if err.Error() == "missing_wpa_cli" {
			return false, err
		}
		return false, nil
	}
	return out == "PONG", nil
}

func (s *LinuxStation) findControl() error {
	hyphenDir := "/var/run/wpa_supplicant-" + s.Interface
	nestedDir := "/var/run/wpa_supplicant/" + s.Interface
	defaultDir := "/var/run/wpa_supplicant"
	var candidates []string
	if text(s.Config, "network", "") != "" {
		candidates = []string{nestedDir, defaultDir, hyphenDir, ""}
	} else if s.OwnedSupplicant != nil && s.Runtime != "" {
		candidates = []string{filepath.Join(s.Runtime, "ctrl"), "", defaultDir, nestedDir, hyphenDir}
	} else {
		candidates = []string{"", defaultDir, nestedDir, hyphenDir}
	}
	prev := s.ControlDir
	var missingErr error
	for _, cand := range candidates {
		s.ControlDir = cand
		ok, err := s.controlReady()
		if err != nil {
			missingErr = err
			continue
		}
		if ok {
			return nil
		}
	}
	s.ControlDir = prev
	if missingErr != nil {
		return missingErr
	}
	return StationError("wpa_control_unavailable")
}

func (s *LinuxStation) profileState() (string, string, error) {
	out, err := s.wpa("list_networks")
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(out, "\n")
	if len(lines) > 0 {
		lines = lines[1:]
	}
	targetSSID := text(s.Config, "ssid", "")
	var matching [][]string
	var current [][]string
	for _, line := range lines {
		row := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(row) < 4 {
			continue
		}
		if _, err := strconv.Atoi(row[0]); err != nil {
			continue
		}
		if row[1] == targetSSID && !strings.Contains(row[3], "[DISABLED]") {
			matching = append(matching, row)
			if strings.Contains(row[3], "[CURRENT]") {
				current = append(current, row)
			}
		}
	}
	var chosen []string
	if len(current) == 1 {
		chosen = current[0]
	} else if len(matching) == 1 {
		chosen = matching[0]
	} else {
		return "", "", StationError("station_requires_one_enabled_ssid")
	}
	return chosen[0], NormalizeBSSID(chosen[2]), nil
}

func (s *LinuxStation) selectInterface(iface string, index int) error {
	if err := s.RestorePin(); err != nil {
		return err
	}
	if err := s.assertDedicated(iface); err != nil {
		return err
	}
	s.Interface = iface
	s.Index = index
	s.ScanStartedAt = nil
	s.ScanBaseline = ""
	s.HasScanBaseline = false
	s.ExternalSupplicant = false
	s.PassiveControl = false
	err := s.findControl()
	if err != nil {
		if text(s.Config, "network", "") != "" && (err.Error() == "wpa_control_unavailable" || err.Error() == "missing_wpa_cli") {
			s.PassiveControl = true
			s.Profile = "passive"
			s.OriginalPin = ""
			s.Pin = ""
			s.StickyPin = ""
			return nil
		}
		if text(s.Config, "network", "") != "" || err.Error() != "wpa_control_unavailable" {
			return err
		}
		if err := s.startLinuxSupplicant(); err != nil {
			return err
		}
	} else if text(s.Config, "network", "") == "" {
		s.ExternalSupplicant = true
	}
	prof, pin, err := s.profileState()
	if err != nil {
		return err
	}
	s.Profile = prof
	s.OriginalPin = pin
	s.Pin = pin
	s.StickyPin = pin
	return nil
}

func (s *LinuxStation) verifyProfile() error {
	if s.PassiveControl {
		if err := s.findControl(); err == nil {
			if prof, pin, perr := s.profileState(); perr == nil {
				s.PassiveControl = false
				s.Profile = prof
				s.OriginalPin = pin
				s.Pin = pin
				s.StickyPin = pin
			}
		}
		return nil
	}
	prof, pin, err := s.profileState()
	if err != nil {
		return err
	}
	if prof != s.Profile {
		s.Profile = ""
		return StationError("station_profile_changed")
	}
	if s.Pin != pin {
		if s.StickyPin != "" {
			res, err := s.wpa("bssid", s.Profile, s.StickyPin)
			if err != nil || res != "OK" {
				return StationError("bssid_pin_failed")
			}
			s.Pin = s.StickyPin
		} else {
			s.Pin = pin
		}
	}
	return nil
}

func parseKVStatus(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(strings.TrimRight(line, "\r"), "=")
		if ok {
			out[k] = v
		}
	}
	return out
}

func (s *LinuxStation) Snapshot() (string, *LinkInfo, LeaseInfo, error) {
	iface, netMap, err := s.managedDevice()
	if err != nil {
		return "", nil, LeaseInfo{}, err
	}
	index, err := s.IfIndexFn(iface)
	if err != nil {
		return "", nil, LeaseInfo{}, StationError("station_interface_unavailable")
	}
	if iface != s.Interface || index != s.Index || s.Profile == "" {
		if err := s.selectInterface(iface, index); err != nil {
			return "", nil, LeaseInfo{}, err
		}
	} else {
		if err := s.verifyProfile(); err != nil {
			return "", nil, LeaseInfo{}, err
		}
	}
	observed, err := s.RunCmd([]string{"iw", "dev", iface, "link"})
	if err != nil {
		return "", nil, LeaseInfo{}, err
	}
	link := ParseIwLink(observed)
	if link == nil && !strings.Contains(observed, "Not connected.") {
		return "", nil, LeaseInfo{}, StationError("association_observation_pending")
	}
	if link == nil || link.SSID != text(s.Config, "ssid", "") {
		return iface, nil, LeaseInfo{}, nil
	}
	if !s.PassiveControl {
		statusText, err := s.wpa("status")
		if err != nil {
			if err := s.findControl(); err != nil {
				if text(s.Config, "network", "") != "" && (err.Error() == "wpa_control_unavailable" || err.Error() == "missing_wpa_cli") {
					s.PassiveControl = true
					s.Profile = "passive"
				} else {
					return "", nil, LeaseInfo{}, err
				}
			} else {
				statusText, err = s.wpa("status")
				if err != nil {
					return "", nil, LeaseInfo{}, err
				}
			}
		}
		if !s.PassiveControl {
			sup := parseKVStatus(statusText)
			if id, ok := sup["id"]; ok && id != s.Profile {
				if err := s.selectInterface(iface, index); err != nil {
					return "", nil, LeaseInfo{}, err
				}
			}
			if !s.PassiveControl && (sup["wpa_state"] != "COMPLETED" || sup["id"] != s.Profile || NormalizeBSSID(sup["bssid"]) != link.BSSID) {
				return "", nil, LeaseInfo{}, StationError("association_observation_pending")
			}
		}
	}
	link.Interface = iface
	link.IfIndex = index

	var ipv4, gateway string
	ipv6Enabled := boolean(s.Config, "ipv6_enabled", true)
	if netMap != nil {
		if !boolean(netMap, "up", false) || text(netMap, "l3_device", "") != iface {
			if ipv6Enabled {
				s.IPv6Status = wifiIPv6Snapshot(netMap)
			} else {
				s.IPv6Status = wifiIPv6Snapshot(nil)
			}
			return iface, link, LeaseInfo{}, nil
		}
		rows := objectList(netMap["ipv4-address"])
		if len(rows) > 0 {
			ipv4 = text(rows[0], "address", "")
		}
		for _, route := range objectList(netMap["route"]) {
			target := text(route, "target", "")
			mask := number(route, "mask", -1)
			if target == "0.0.0.0" && mask == 0 {
				gateway = text(route, "nexthop", "")
				break
			}
		}
		if ipv6Enabled {
			s.IPv6Status = wifiIPv6Snapshot(netMap)
		} else {
			s.IPv6Status = wifiIPv6Snapshot(nil)
		}
	} else {
		if _, err := s.ensureDHCP(iface, link); err != nil {
			return "", nil, LeaseInfo{}, err
		}
		addrs, err := s.RunCmd([]string{"ip", "-4", "-o", "addr", "show", "dev", iface, "scope", "global", "dynamic"})
		if err != nil {
			return "", nil, LeaseInfo{}, err
		}
		ipm := inetAddrRe.FindStringSubmatch(addrs)
		if ipm == nil && s.OwnedDHCPKind == "udhcpc" {
			addrs, err = s.RunCmd([]string{"ip", "-4", "-o", "addr", "show", "dev", iface, "scope", "global"})
			if err != nil {
				return "", nil, LeaseInfo{}, err
			}
			ipm = inetAddrRe.FindStringSubmatch(addrs)
		}
		routes, err := s.RunCmd([]string{"ip", "-4", "route", "show", "table", "all", "dev", iface})
		if err != nil {
			return "", nil, LeaseInfo{}, err
		}
		if ipm != nil {
			ipv4 = ipm[1]
		}
		if v := defaultViaRe.FindStringSubmatch(routes); v != nil {
			gateway = v[1]
		}
		if !ipv6Enabled {
			s.IPv6Status = wifiIPv6Snapshot(nil)
		} else {
			v6AddrsOut, err1 := s.RunCmd([]string{"ip", "-6", "-o", "addr", "show", "dev", iface, "scope", "global"})
			v6RoutesOut, err2 := s.RunCmd([]string{"ip", "-6", "route", "show", "table", "all", "dev", iface})
			if err1 != nil || err2 != nil {
				s.IPv6Status = wifiIPv6Snapshot(nil)
			} else {
				addrRows := []string{}
				for _, row := range strings.Split(v6AddrsOut, "\n") {
					if strings.Contains(row, "tentative") || strings.Contains(row, "dadfailed") {
						continue
					}
					if m := inet6AddrRe.FindStringSubmatch(row); m != nil {
						addrRows = append(addrRows, m[1])
					}
				}
				defaultRoute := false
				v6GW := ""
				for _, row := range strings.Split(v6RoutesOut, "\n") {
					if v6DefaultRe.MatchString(row) {
						defaultRoute = true
						if m := v6ViaRe.FindStringSubmatch(row); m != nil {
							v6GW = m[1]
						}
						break
					}
				}
				selected := ""
				for _, r := range addrRows {
					if !strings.HasPrefix(strings.ToLower(r), "fe80:") {
						selected = r
						break
					}
				}
				state := "unavailable"
				if selected != "" && defaultRoute {
					state = "ready"
				} else if selected != "" {
					state = "address_only"
				}
				selIP, _, _ := strings.Cut(selected, "/")
				s.IPv6Status = M{
					"ipv6":               selIP,
					"ipv6_addresses":     addrRows,
					"ipv6_prefixes":      []string{},
					"ipv6_gateway":       v6GW,
					"ipv6_default_route": defaultRoute,
					"ipv6_state":         state,
				}
			}
		}
	}
	lease := LeaseInfo{IPv4: ipv4, Gateway: gateway}
	if !LeaseReady(lease) {
		lease = LeaseInfo{}
	}
	return iface, link, lease, nil
}

func (s *LinuxStation) Candidates() ([]ScanCandidate, error) {
	if err := s.verifyProfile(); err != nil {
		return nil, err
	}
	if s.PassiveControl {
		return nil, nil
	}
	out, err := s.wpa("scan_results")
	if err != nil {
		return nil, err
	}
	lines := strings.Split(out, "\n")
	if len(lines) > 0 {
		lines = lines[1:]
	}
	targetSSID := text(s.Config, "ssid", "")
	var items []ScanCandidate
	for _, line := range lines {
		row := strings.SplitN(strings.TrimRight(line, "\r"), "\t", 5)
		if len(row) != 5 || row[4] != targetSSID {
			continue
		}
		bssid := NormalizeBSSID(row[0])
		if bssid == "" {
			continue
		}
		freq, err1 := strconv.Atoi(row[1])
		sig, err2 := strconv.ParseFloat(row[2], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if s.OriginalPin == "" || s.OriginalPin == bssid {
			items = append(items, ScanCandidate{SSID: targetSSID, BSSID: bssid, Freq: freq, SignalDBm: sig})
		}
	}
	return items, nil
}

func (s *LinuxStation) Scan() error {
	if err := s.verifyProfile(); err != nil {
		return err
	}
	if s.PassiveControl {
		return nil
	}
	if err := s.assertDedicated(s.Interface); err != nil {
		return err
	}
	if base, err := s.wpa("scan_results"); err == nil {
		s.ScanBaseline = base
		s.HasScanBaseline = true
	} else {
		s.ScanBaseline = ""
		s.HasScanBaseline = false
	}
	var res string
	var err error
	if s.ChannelStrict && len(s.PreferredFreqs) > 0 {
		parts := make([]string, len(s.PreferredFreqs))
		for i, f := range s.PreferredFreqs {
			parts[i] = strconv.Itoa(f)
		}
		res, err = s.wpa("scan", "freq="+strings.Join(parts, ","))
	} else {
		res, err = s.wpa("scan")
	}
	if err != nil {
		return err
	}
	if strings.HasPrefix(res, "FAIL") && res != "FAIL-BUSY" {
		return StationError("scan_failed")
	}
	now := s.Clock()
	s.ScanStartedAt = &now
	return nil
}

func (s *LinuxStation) ScanReady() bool {
	if s.ScanStartedAt == nil {
		return true
	}
	current, err := s.wpa("scan_results")
	if err != nil {
		return true
	}
	if !s.HasScanBaseline || current != s.ScanBaseline {
		s.ScanStartedAt = nil
		s.ScanBaseline = ""
		s.HasScanBaseline = false
		return true
	}
	if s.Clock()-*s.ScanStartedAt >= wirelessScanMaxWait {
		s.ScanStartedAt = nil
		s.ScanBaseline = ""
		s.HasScanBaseline = false
		return true
	}
	return false
}

func (s *LinuxStation) PinAP(bssid string, reconnect bool, freq int) error {
	if err := s.verifyProfile(); err != nil {
		return err
	}
	if s.PassiveControl {
		return nil
	}
	if s.OriginalPin != "" && s.OriginalPin != bssid {
		return StationError("station_has_fixed_bssid")
	}
	if s.Pin != bssid || reconnect {
		if err := s.assertDedicated(s.Interface); err != nil {
			return err
		}
	}
	if s.Pin != bssid {
		res, err := s.wpa("bssid", s.Profile, bssid)
		if err != nil || res != "OK" {
			return StationError("bssid_pin_failed")
		}
		s.Pin = bssid
		s.StickyPin = bssid
	}
	if reconnect && freq > 0 {
		scanRes, err := s.wpa("scan", "freq="+strconv.Itoa(freq))
		if err != nil {
			return err
		}
		if strings.HasPrefix(scanRes, "FAIL") && scanRes != "FAIL-BUSY" {
			return StationError("scan_failed")
		}
		if scanRes == "OK" {
			for i := 0; i < 8; i++ {
				stText, err := s.wpa("status")
				if err != nil {
					break
				}
				if !strings.Contains(stText, "wpa_state=SCANNING") {
					break
				}
				s.PauseFn(250 * time.Millisecond)
			}
		}
	}
	if reconnect {
		stText, _ := s.wpa("status")
		sup := parseKVStatus(stText)
		if sup["wpa_state"] == "COMPLETED" && NormalizeBSSID(sup["bssid"]) == bssid {
			return nil
		}
		res, err := s.wpa("reassociate")
		if err != nil || res != "OK" {
			return StationError("reassociate_failed")
		}
	}
	return nil
}

func (s *LinuxStation) RefreshDHCP(iface string, link *LinkInfo) error {
	network := text(s.Config, "network", "")
	if network == "" {
		if s.ExternalSupplicant {
			return nil
		}
		if err := s.assertDedicated(iface); err != nil {
			return err
		}
		cleared := s.stopOwnedDHCP()
		if err := s.startLinuxDHCP(); err != nil {
			return err
		}
		if cleared {
			s.DHCPRequest = &dhcpReq{Interface: iface, IfIndex: link.IfIndex, BSSID: link.BSSID}
		}
		return nil
	}
	observed, netMap, err := s.managedDevice()
	if err != nil {
		return err
	}
	index, err := s.IfIndexFn(iface)
	if err != nil {
		return StationError("dedicated_dhcp_interface_changed")
	}
	linkOut, err := s.RunCmd([]string{"iw", "dev", iface, "link"})
	if err != nil {
		return StationError("dedicated_dhcp_interface_changed")
	}
	actual := ParseIwLink(linkOut)
	devName := text(netMap, "device", iface)
	if devName == "" {
		devName = iface
	}
	if netMap == nil || observed != iface || text(netMap, "l3_device", "") != iface ||
		devName != iface || index != link.IfIndex || actual == nil ||
		actual.SSID != text(s.Config, "ssid", "") || actual.BSSID != link.BSSID {
		return StationError("dedicated_dhcp_interface_changed")
	}
	if err := s.assertDedicated(iface); err != nil {
		return err
	}
	nonce := s.RandomHexFn(12)
	reqPath := filepath.Join(s.DHCPRuntime, network+".request")
	if err := os.MkdirAll(s.DHCPRuntime, 0700); err != nil {
		return StationError("dhcp_observation_unavailable")
	}
	if err := os.WriteFile(reqPath, []byte(fmt.Sprintf("%s %s %d %s\n", nonce, iface, index, link.BSSID)), 0600); err != nil {
		return StationError("dhcp_observation_unavailable")
	}
	s.DHCPRequest = &dhcpReq{Interface: iface, IfIndex: index, BSSID: link.BSSID, Nonce: nonce, HasNonce: true}
	if _, err := s.RunCmd([]string{"ubus", "call", "network.interface." + network, "renew"}); err != nil {
		s.ClearDHCPRequest()
		return err
	}
	return nil
}

func (s *LinuxStation) DHCPConfirmed(iface string, link *LinkInfo, lease LeaseInfo) bool {
	if s.DHCPRequest == nil || s.DHCPRequest.Interface != iface || s.DHCPRequest.IfIndex != link.IfIndex || s.DHCPRequest.BSSID != link.BSSID {
		return false
	}
	if !s.DHCPRequest.HasNonce {
		return true
	}
	network := text(s.Config, "network", "")
	raw, err := os.ReadFile(filepath.Join(s.DHCPRuntime, network+".lease"))
	if err != nil {
		return false
	}
	fields := strings.Fields(string(raw))
	want := []string{s.DHCPRequest.Nonce, iface, strconv.Itoa(link.IfIndex), link.BSSID, lease.IPv4}
	if len(fields) != len(want) {
		return false
	}
	for i := range want {
		if fields[i] != want[i] {
			return false
		}
	}
	return true
}

func (s *LinuxStation) ClearDHCPRequest() {
	req := s.DHCPRequest
	s.DHCPRequest = nil
	if req != nil && req.HasNonce {
		network := text(s.Config, "network", "")
		_ = os.Remove(filepath.Join(s.DHCPRuntime, network+".request"))
		_ = os.Remove(filepath.Join(s.DHCPRuntime, network+".lease"))
	}
}

func (s *LinuxStation) RestorePin() error {
	if s.Profile != "" && s.Pin != s.OriginalPin {
		idx, err := s.IfIndexFn(s.Interface)
		if err != nil || idx != s.Index {
			s.Profile = ""
			return nil
		}
		prof, pin, err := s.profileState()
		if err != nil {
			s.Profile = ""
			return err
		}
		if prof == s.Profile && pin == s.Pin {
			original := s.OriginalPin
			if original == "" {
				original = "00:00:00:00:00:00"
			}
			res, err := s.wpa("bssid", s.Profile, original)
			if err != nil || res != "OK" {
				s.Profile = ""
				return StationError("bssid_restore_failed")
			}
			s.Pin = s.OriginalPin
			s.StickyPin = s.OriginalPin
		}
	}
	s.Profile = ""
	return nil
}

func (s *LinuxStation) Stop() error {
	err := s.RestorePin()
	s.ClearDHCPRequest()
	s.stopLinuxProcesses()
	return err
}

func (s *LinuxStation) GetIPv6Status() M {
	return s.IPv6Status
}

type StationDriver interface {
	Snapshot() (string, *LinkInfo, LeaseInfo, error)
	Candidates() ([]ScanCandidate, error)
	Scan() error
	ScanReady() bool
	PinAP(bssid string, reconnect bool, freq int) error
	RefreshDHCP(iface string, link *LinkInfo) error
	DHCPConfirmed(iface string, link *LinkInfo, lease LeaseInfo) bool
	ClearDHCPRequest()
	RestorePin() error
	Stop() error
	GetIPv6Status() M
}

type WirelessPortal interface {
	Online(link PortalLink) (bool, error)
	Authenticate(link PortalLink, stillCurrent func() bool) (string, error)
	Logout(link PortalLink, acID string) error
	ResourceReady(link PortalLink) (bool, error)
}

type wifiAssociation struct {
	Interface string
	IfIndex   int
	BSSID     string
}

type wifiLastLease struct {
	Generation int
	Interface  string
	IfIndex    int
	IPv4       string
}

type wifiAttempt struct {
	BSSID    string
	Deadline float64
}

type wifiOwnedLogin struct {
	Generation  int
	Interface   string
	IfIndex     int
	BSSID       string
	IPv4        string
	Gateway     string
	ACID        string
}

type WirelessManager struct {
	Config            M
	Station           StationDriver
	Portal            WirelessPortal
	Clock             func() float64
	ReconnectDelay    float64
	ReconnectEnabled  bool
	FailureCooldown   float64
	DHCPTimeout       float64
	PreferredFreqs    []int
	ChannelStrict     bool
	Session           *WifiSession
	Association       *wifiAssociation
	AssocStarted      float64
	AssocGeneration   int
	LeaseDeadline     float64
	LastLease         *wifiLastLease
	LeaseGap          bool
	RefreshRequested  bool
	DHCPError         string
	PinSet            bool
	PinRetryAt        float64
	PinError          string
	ObsFailedAt       *float64
	PreviousAP        *LinkInfo
	Attempt           *wifiAttempt
	ScanRequestedAt   *float64
	ReconnectAt       float64
	PortalAt          float64
	OwnedLogin        *wifiOwnedLogin
	Detail            string
	Resource          string
}

func NewWirelessManager(config M, station StationDriver, portal WirelessPortal, clock func() float64) *WirelessManager {
	if station == nil {
		station = NewLinuxStation(config)
	}
	if portal == nil {
		portal = NewPortalClient(
			text(config, "portal_url", "http://10.1.88.4"),
			text(config, "username", ""),
			text(config, "password", ""),
			text(config, "ac_id", "auto"),
			text(config, "resource_url", ""),
			text(config, "resource_marker", ""),
			nil,
		)
	}
	if clock == nil {
		clock = Mono
	}
	_, freqs, _ := ParsePreferredChannels(text(config, "preferred_channel", ""))
	resState := "disabled"
	if text(config, "resource_url", "") != "" {
		resState = "waiting"
	}
	return &WirelessManager{
		Config:           config,
		Station:          station,
		Portal:           portal,
		Clock:            clock,
		ReconnectDelay:   number(config, "reconnect_delay", DefaultReconnectDelay),
		ReconnectEnabled: boolean(config, "reconnect_enabled", true),
		FailureCooldown:  number(config, "failure_cooldown", DefaultFailureCooldown),
		DHCPTimeout:      number(config, "dhcp_timeout", defaultDHCPTimeoutSec),
		PreferredFreqs:   freqs,
		ChannelStrict:    boolean(config, "channel_strict", false),
		Detail:           "starting",
		Resource:         resState,
	}
}

func (m *WirelessManager) currentMatches(iface string, ifIndex int, bssid, ipv4, gw string) bool {
	curIface, link, lease, err := m.Station.Snapshot()
	if err != nil || link == nil {
		return false
	}
	return curIface == iface && link.IfIndex == ifIndex && link.BSSID == bssid &&
		lease.IPv4 == ipv4 && lease.Gateway == gw
}

func (m *WirelessManager) requestScan(now float64) bool {
	if m.ScanRequestedAt != nil {
		return true
	}
	if err := m.Station.Scan(); err != nil {
		m.Detail = err.Error()
		delay := m.ReconnectDelay
		if m.Session != nil {
			delay = m.Session.ReconnectDelay
		}
		m.ReconnectAt = now + delay
		return false
	}
	t := now
	m.ScanRequestedAt = &t
	delay := m.ReconnectDelay
	if m.Session != nil {
		delay = m.Session.ReconnectDelay
	}
	m.ReconnectAt = now + delay
	return true
}

func (m *WirelessManager) recover(now float64) error {
	sess := m.Session
	if !boolean(m.Config, "reconnect_enabled", true) || !m.ReconnectEnabled {
		m.Detail = "reconnect_disabled"
		return nil
	}
	if m.Attempt != nil {
		if now < m.Attempt.Deadline {
			m.Detail = "associating"
			return nil
		}
		_ = sess.MarkAttempt(m.Attempt.BSSID, now)
		m.Attempt = nil
		m.ScanRequestedAt = nil
		m.ReconnectAt = now + sess.ReconnectDelay
	}
	m.Detail = "waiting_to_reconnect"
	if now < m.ReconnectAt || !sess.ReconnectDue(now) {
		return nil
	}
	if m.ScanRequestedAt == nil {
		if m.requestScan(now) {
			m.Detail = "scanning_same_ssid"
		}
		return nil
	}
	if !m.Station.ScanReady() {
		m.Detail = "scanning_same_ssid"
		m.ReconnectAt = now + sess.ReconnectDelay
		return nil
	}
	blocked := sess.BlockedBSSIDs(now)
	cands, err := m.Station.Candidates()
	if err != nil {
		return err
	}
	if m.PreviousAP != nil && !blocked[m.PreviousAP.BSSID] {
		for _, c := range cands {
			if c.BSSID == m.PreviousAP.BSSID {
				allowed := len(m.PreferredFreqs) == 0
				for _, f := range m.PreferredFreqs {
					if f == c.Freq {
						allowed = true
						break
					}
				}
				if allowed {
					cands = []ScanCandidate{c}
				}
				break
			}
		}
	}
	plan := sess.ReconnectPlan(cands, now)
	if plan == nil {
		return nil
	}
	if plan.Action == "scan" {
		m.ScanRequestedAt = nil
		if m.requestScan(now) {
			m.Detail = "scanning_same_ssid"
		}
		return nil
	}
	if err := m.Station.PinAP(plan.BSSID, true, plan.Freq); err != nil {
		_ = sess.MarkAttempt(plan.BSSID, now)
		m.ScanRequestedAt = nil
		m.ReconnectAt = now + sess.ReconnectDelay
		return err
	}
	m.Attempt = &wifiAttempt{BSSID: plan.BSSID, Deadline: now + wirelessAttemptSec}
	m.Detail = "associating"
	return nil
}

func (m *WirelessManager) checkPortal(link *LinkInfo, lease LeaseInfo) {
	sess := m.Session
	gen := sess.Generation
	pLink := PortalLink{Interface: link.Interface, IPv4: lease.IPv4}
	result := false
	stillCurrent := func() bool {
		return m.currentMatches(link.Interface, link.IfIndex, link.BSSID, lease.IPv4, lease.Gateway)
	}
	on, err := m.Portal.Online(pLink)
	if err != nil {
		m.Detail = err.Error()
	} else {
		if !on {
			acID, authErr := m.Portal.Authenticate(pLink, stillCurrent)
			if authErr != nil {
				err = authErr
				m.Detail = authErr.Error()
			} else {
				m.OwnedLogin = &wifiOwnedLogin{
					Generation: m.AssocGeneration,
					Interface:  link.Interface,
					IfIndex:    link.IfIndex,
					BSSID:      link.BSSID,
					IPv4:       lease.IPv4,
					Gateway:    lease.Gateway,
					ACID:       acID,
				}
				on, err = m.Portal.Online(pLink)
				if err != nil {
					m.Detail = err.Error()
				} else {
					result = on
				}
			}
		} else {
			result = true
		}
		if err == nil && (on || m.Detail == "" || m.Detail == "starting" || m.Detail == "portal_pending" || m.Detail == "authenticated" || m.Detail == "awaiting_dhcp" || m.Detail == "awaiting_fresh_dhcp" || m.Detail == "stabilizing_association") {
			if result {
				m.Detail = "authenticated"
			} else {
				m.Detail = "portal_pending"
			}
		}
	}
	if err == nil && !result && m.Detail != "credentials_rejected" && m.Detail != "account_in_use" && m.Detail != "login_rejected" {
		m.Detail = "portal_pending"
	}
	retryDelay := 12.0
	if m.Detail == "credentials_rejected" || m.Detail == "account_in_use" {
		retryDelay = 60.0
	}
	nextDelay := retryDelay
	if result {
		nextDelay = 30.0
	}
	m.PortalAt = m.Clock() + nextDelay
	if !stillCurrent() {
		sess.ObserveLoss(m.Clock(), "link_changed")
		m.Detail = "link_changed"
		m.PortalAt = 0
		if m.Resource != "disabled" {
			m.Resource = "waiting"
		}
		return
	}
	sess.ObservePortal(gen, result, m.Clock())
	if !result {
		if m.Resource != "disabled" {
			m.Resource = "waiting"
		}
		return
	}
	if text(m.Config, "resource_url", "") != "" {
		ready, err := m.Portal.ResourceReady(pLink)
		if err == nil && ready {
			m.Resource = "reachable"
		} else {
			m.Resource = "unreachable"
		}
		if !stillCurrent() {
			sess.ObserveLoss(m.Clock(), "link_changed")
			m.Resource = "waiting"
			m.Detail = "link_changed"
		}
	}
}

func (m *WirelessManager) setAssociation(assoc *wifiAssociation, now float64) {
	same := (m.Association == nil && assoc == nil) ||
		(m.Association != nil && assoc != nil && *m.Association == *assoc)
	if same {
		return
	}
	if m.Association != nil && m.Attempt == nil && now-m.AssocStarted < wirelessHealthySec && m.Session != nil {
		_ = m.Session.MarkAttempt(m.Association.BSSID, now)
	}
	m.Station.ClearDHCPRequest()
	m.Association = assoc
	m.AssocGeneration++
	m.AssocStarted = now
	m.ScanRequestedAt = nil
	if assoc == nil && m.Session != nil && m.ReconnectEnabled && boolean(m.Config, "reconnect_enabled", true) {
		m.requestScan(now)
	}
	m.LeaseDeadline = now + m.DHCPTimeout
	m.LeaseGap = false
	m.RefreshRequested = false
	m.PinSet = false
	m.DHCPError = ""
	m.PinError = ""
	m.PinRetryAt = 0
	m.PortalAt = 0
	if m.Resource != "disabled" {
		m.Resource = "waiting"
	}
}

func (m *WirelessManager) holdAP(bssid string, now float64) {
	if m.PinSet || now < m.PinRetryAt {
		return
	}
	if err := m.Station.PinAP(bssid, false, 0); err != nil {
		m.PinRetryAt = now + wirelessHealthySec
		m.PinError = err.Error()
		return
	}
	m.PinSet = true
	m.PinError = ""
}

func (m *WirelessManager) freshLease(iface string, link *LinkInfo, lease LeaseInfo) LeaseInfo {
	if !LeaseReady(lease) {
		m.LeaseGap = true
		return LeaseInfo{}
	}
	gen := m.AssocGeneration
	if m.LastLease != nil && m.LastLease.Generation != gen &&
		m.LastLease.Interface == iface && m.LastLease.IfIndex == link.IfIndex && m.LastLease.IPv4 == lease.IPv4 {
		if !m.LeaseGap && !m.Station.DHCPConfirmed(iface, link, lease) {
			if !m.RefreshRequested {
				m.RefreshRequested = true
				if err := m.Station.RefreshDHCP(iface, link); err != nil {
					m.DHCPError = err.Error()
				}
			}
			return LeaseInfo{}
		}
	}
	m.Station.ClearDHCPRequest()
	m.LastLease = &wifiLastLease{Generation: gen, Interface: iface, IfIndex: link.IfIndex, IPv4: lease.IPv4}
	m.DHCPError = ""
	return lease
}

func (m *WirelessManager) Poll() M {
	now := m.Clock()
	iface, link, lease, err := m.Station.Snapshot()
	if err != nil {
		if m.ObsFailedAt == nil {
			t := now
			m.ObsFailedAt = &t
		}
		if m.Session != nil && now-*m.ObsFailedAt >= m.ReconnectDelay {
			m.setAssociation(nil, now)
			m.Session.ObserveLoss(*m.ObsFailedAt, "link_lost")
		}
		m.Detail = err.Error()
		return m.Status()
	}
	if m.ObsFailedAt != nil && m.Session != nil && m.Session.State == "online" {
		if m.PinError != "" {
			m.Detail = m.PinError
		} else {
			m.Detail = "authenticated"
		}
	}
	m.ObsFailedAt = nil
	if m.Session == nil || m.Session.Interface != iface {
		m.setAssociation(nil, now)
		sess, err := NewWifiSession(
			text(m.Config, "ssid", ""),
			iface,
			text(m.Config, "preferred_bssid", ""),
			m.ReconnectDelay,
			m.FailureCooldown,
			DefaultFailureLimit,
			m.Clock,
			m.PreferredFreqs,
			m.ChannelStrict,
		)
		if err != nil {
			m.Detail = err.Error()
			return m.Status()
		}
		m.Session = sess
		m.PreviousAP = nil
		m.Attempt = nil
		m.LastLease = nil
		m.ReconnectAt = 0
	}
	sess := m.Session
	var assoc *wifiAssociation
	if link != nil {
		blocked := sess.BlockedBSSIDs(now)
		expected := m.Attempt == nil || link.BSSID == m.Attempt.BSSID
		if !blocked[link.BSSID] && expected {
			assoc = &wifiAssociation{Interface: iface, IfIndex: link.IfIndex, BSSID: link.BSSID}
		}
	}
	m.setAssociation(assoc, now)
	if m.Association == nil {
		sess.ObserveLoss(now, "link_lost")
		if err := m.recover(now); err != nil {
			m.Detail = err.Error()
		}
		return m.Status()
	}
	if !LeaseReady(lease) {
		m.LeaseGap = true
	}
	if now-m.AssocStarted < wirelessSettleSec {
		m.holdAP(link.BSSID, now)
		sess.ObserveLink(link, nil, now)
		m.Detail = "stabilizing_association"
		return m.Status()
	}
	m.holdAP(link.BSSID, now)
	observedLease := lease
	lease = m.freshLease(iface, link, lease)
	gen := sess.Generation
	if sess.HasLease && !LeaseReady(lease) {
		m.LeaseDeadline = now + m.DHCPTimeout
	}
	sess.ObserveLink(link, &lease, now)
	if sess.Generation != gen {
		m.PortalAt = 0
		if m.Resource != "disabled" {
			m.Resource = "waiting"
		}
	}
	linkCopy := *link
	m.PreviousAP = &linkCopy
	m.Attempt = nil
	if LeaseReady(lease) && now-m.AssocStarted >= wirelessHealthySec {
		sess.MarkSuccess(link.BSSID)
	}
	if !LeaseReady(lease) {
		if m.DHCPError != "" {
			m.Detail = m.DHCPError
		} else if LeaseReady(observedLease) {
			m.Detail = "awaiting_fresh_dhcp"
		} else {
			m.Detail = "awaiting_dhcp"
		}
		if now >= m.LeaseDeadline {
			m.setAssociation(nil, now)
			_ = sess.CoolDown(link.BSSID, now)
			sess.ObserveLoss(now, "link_lost")
			m.ReconnectAt = now + sess.ReconnectDelay
			m.Detail = "dhcp_timeout"
		}
	} else if now >= m.PortalAt {
		m.checkPortal(link, lease)
	}
	if sess.State == "online" && m.PinError != "" {
		m.Detail = m.PinError
	}
	return m.Status()
}

func (m *WirelessManager) Status() M {
	sess := m.Session
	ipv6 := m.Station.GetIPv6Status()
	if ipv6 == nil {
		ipv6 = wifiIPv6Snapshot(nil)
	}
	state := "waiting"
	iface := text(m.Config, "interface", "")
	bssid := ""
	var freq any
	var sig any
	ipv4 := ""
	gw := ""
	if sess != nil {
		state = sess.State
		iface = sess.Interface
		if sess.Identity != nil {
			bssid = sess.BSSID
			if sess.HasFreq {
				freq = sess.Freq
			}
			if sess.HasSignal {
				sig = sess.SignalDBm
			}
		}
		ipv4 = sess.Lease.IPv4
		gw = sess.Lease.Gateway
	}
	return M{
		"state":              state,
		"detail":             m.Detail,
		"interface":          iface,
		"network":            text(m.Config, "network", ""),
		"ssid":               text(m.Config, "ssid", ""),
		"bssid":              bssid,
		"frequency":          freq,
		"signal_dbm":         sig,
		"ipv4":               ipv4,
		"gateway":            gw,
		"resource":           m.Resource,
		"ipv6":               text(ipv6, "ipv6", ""),
		"ipv6_addresses":     ipv6["ipv6_addresses"],
		"ipv6_prefixes":      ipv6["ipv6_prefixes"],
		"ipv6_gateway":       text(ipv6, "ipv6_gateway", ""),
		"ipv6_default_route": boolean(ipv6, "ipv6_default_route", false),
		"ipv6_state":         text(ipv6, "ipv6_state", "unavailable"),
	}
}

func (m *WirelessManager) Stop() M {
	m.Detail = "stopped"
	if m.OwnedLogin != nil {
		ol := m.OwnedLogin
		if ol.Generation == m.AssocGeneration && m.currentMatches(ol.Interface, ol.IfIndex, ol.BSSID, ol.IPv4, ol.Gateway) {
			if err := m.Portal.Logout(PortalLink{Interface: ol.Interface, IPv4: ol.IPv4}, ol.ACID); err != nil {
				m.Detail = "logout_unconfirmed"
			}
		} else {
			m.Detail = "link_changed_before_logout"
		}
	}
	if err := m.Station.Stop(); err != nil {
		m.Detail = "bssid_restore_failed"
	}
	st := m.Status()
	st["state"] = "stopped"
	st["ipv4"] = ""
	st["bssid"] = ""
	st["signal_dbm"] = nil
	st["frequency"] = nil
	st["gateway"] = ""
	st["resource"] = "disabled"
	st["ipv6"] = ""
	st["ipv6_addresses"] = []string{}
	st["ipv6_prefixes"] = []string{}
	st["ipv6_gateway"] = ""
	st["ipv6_default_route"] = false
	st["ipv6_state"] = "unavailable"
	return st
}

func WirelessStatus(runtimeDir string) M {
	stopped := M{"state": "stopped", "detail": "stopped"}
	var status M
	if err := ReadJSON(filepath.Join(runtimeDir, "status.json"), &status); err != nil || status == nil {
		return stopped
	}
	if text(status, "state", "") == "stopped" || !Exists("/proc") {
		return status
	}
	held, err := IsLockHeldByOther(filepath.Join(runtimeDir, "manager.lock"))
	if err != nil {
		return stopped
	}
	if held {
		return status
	}
	return M{"state": "stopped", "detail": "service_inactive"}
}

func WirelessDaemon(configPath, pppoeConfigPath, runtimeDir, pppoeRuntimeDir string) error {
	if !RootUser() {
		return errors.New("无线服务需要 Linux / OpenWrt root 权限")
	}
	cfg, err := LoadWifiRuntimeConfig(configPath, pppoeConfigPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(runtimeDir, 0700); err != nil {
		return err
	}
	lock, err := LockManager(filepath.Join(runtimeDir, "manager.lock"))
	if err != nil {
		return errors.New("无线服务已经运行")
	}
	defer lock.Close()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)

	manager := NewWirelessManager(cfg, nil, nil, nil)
	bridge := NewWirelessIPv6Bridge(runtimeDir, pppoeConfigPath, filepath.Join(pppoeRuntimeDir, "status.json"), nil)
	statusPath := filepath.Join(runtimeDir, "status.json")
	pid := os.Getpid()

	writeWithShare := func(st M) M {
		st["ipv6_share"] = bridge.Update(st)
		st["pid"] = pid
		return st
	}
	prev := writeWithShare(manager.Status())
	_ = WriteJSON(statusPath, prev)
	prevBytes, _ := json.Marshal(prev)

	ticker := time.NewTicker(wirelessPollInterval)
	defer ticker.Stop()

	defer func() {
		bridge.Stop()
		stopped := manager.Stop()
		stopped["pid"] = pid
		_ = WriteJSON(statusPath, stopped)
	}()

	for {
		select {
		case <-signals:
			return nil
		case <-ticker.C:
			curr := writeWithShare(manager.Poll())
			currBytes, _ := json.Marshal(curr)
			if string(currBytes) != string(prevBytes) {
				_ = WriteJSON(statusPath, curr)
				prevBytes = currBytes
			}
		}
	}
}
