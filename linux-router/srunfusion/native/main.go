package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

func output(v any) { b, _ := json.Marshal(v); fmt.Println(string(b)) }
func main() {
	applyInvocationDefaults(os.Args[0])
	configureLocalTime()
	// This controller does not proxy browser/download payloads. Keep an explicit
	// soft memory budget on low-RAM devices; it is not a hard process limit.
	debug.SetMemoryLimit(24 << 20)
	if e := mainAction(os.Args[1:]); e != nil {
		output(M{"state": "error", "message": e.Error()})
		os.Exit(1)
	}
}
func mainAction(args []string) error {
	path := ""
	runtimeOverride := ""
	action := "menu"
	rest := []string{}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config", "--runtime":
			if i+1 >= len(args) {
				return errors.New("缺少路径参数")
			}
			key := args[i]
			i++
			if key == "--config" {
				path = args[i]
			} else {
				runtimeOverride = args[i]
			}
		default:
			rest = append(rest, args[i])
		}
	}
	if len(rest) > 0 {
		action = rest[0]
		rest = rest[1:]
	}
	wifiPath := WifiConfigPath
	wifiRuntime := WifiRuntimeRoot
	if path != "" {
		wifiPath = path
	} else {
		path = ConfigPath
	}
	if runtimeOverride != "" {
		if action == "wifi-daemon" || action == "wifi-status" {
			WifiRuntimeRoot = runtimeOverride
			wifiRuntime = runtimeOverride
		} else {
			RuntimeRoot = runtimeOverride
			WifiRuntimeRoot = runtimeOverride
			wifiRuntime = runtimeOverride
		}
	}
	switch action {
	case "--help", "-h", "help":
		fmt.Println("SrunFusion v" + Version + " 原生单文件，无需Python\n无参数进入菜单；config | monitor | time-menu | logs | doctor | status | install | uninstall | connect | stop | restart | rollback | daemon | reconcile-firewall | devices | ipv6-plan | import-legacy | migrate-srun71 | pd-callback\nwifi-config | wifi-check | wifi-save | wifi-credential-save | wifi-status | wifi-channels | wifi-daemon | pppoe-check | pppoe-interface-save | pppoe-account-save | preferences-save\n--config 路径 --runtime 目录")
		return nil
	case "wifi-config":
		return ConfigureWifi(wifiPath)
	case "wifi-check":
		_, e := LoadWifiRuntimeConfig(wifiPath, ConfigPath)
		return e
	case "wifi-save":
		settings, e := readSettingsInput(os.Stdin)
		if e != nil {
			return e
		}
		return SaveWifiSettings(wifiPath, settings, nil, nil)
	case "wifi-credential-save":
		settings, e := readSettingsInput(os.Stdin)
		if e != nil {
			return e
		}
		return SaveWifiCredentials(wifiPath, settings)
	case "wifi-status":
		output(WirelessStatus(wifiRuntime))
		return nil
	case "wifi-channels":
		output(ProbeWifiCapabilities(nil))
		return nil
	case "wifi-daemon":
		return WirelessDaemon(wifiPath, ConfigPath, wifiRuntime, RuntimeRoot)
	case "pppoe-check":
		return runPPPoECheck(path)
	case "pppoe-interface-save":
		return runPPPoEInterfaceSave(path, os.Stdin)
	case "pppoe-account-save":
		return runPPPoEAccountSave(path, os.Stdin)
	case "preferences-save":
		return runPreferencesSave(path, os.Stdin)
	case "version", "--version":
		output(M{"version": Version, "os": runtime.GOOS, "arch": runtime.GOARCH, "go": runtime.Version(), "python_required": false})
		return nil
	case "pd-callback":
		return PDCallback(rest)
	case "reconcile-firewall":
		output(ReconcileFirewallSignal(RuntimeRoot))
		return nil
	case "service-recover":
		if len(rest) != 2 {
			return errors.New("恢复参数无效")
		}
		seconds, e := strconv.Atoi(rest[1])
		if e != nil || seconds < 0 {
			return errors.New("恢复等待参数无效")
		}
		return RecoverInstall(rest[0], time.Duration(seconds)*time.Second)
	case "menu":
		return Menu(path)
	case "config", "reconfig":
		return Configure(path)
	case "monitor":
		return Monitor(path)
	case "time-menu":
		return TimeMenu(path)
	case "devices":
		rows := listConfigDevices()
		if rows == nil {
			rows = []M{}
		}
		output(rows)
		return nil
	case "import-legacy":
		if e := ImportLegacy("/root/srun/srun.conf", path); e != nil {
			return e
		}
		output(M{"state": "imported", "config": path, "credentials_hidden": true})
		return nil
	case "migrate-srun71":
		report, e := runMigrateSrun71(path, rest)
		if e != nil {
			return e
		}
		output(report)
		return nil
	case "ipv6-plan":
		c, e := LoadConfig(path)
		if e != nil {
			return e
		}
		var state struct {
			Sessions []Session `json:"sessions"`
		}
		_ = ReadJSON(RuntimeRoot+"/status.json", &state)
		plan, e := NativeIPv6Plan(c, state.Sessions)
		if e == nil {
			output(plan)
		}
		return e
	case "ipv6-cleanup":
		c, e := LoadConfig(path)
		if e != nil {
			c = DefaultConfig()
		}
		if e := NewIPv6Manager(c, RuntimeRoot).Cleanup(); e != nil {
			return e
		}
		wifiIPv6Dir := filepath.Join(WifiRuntimeRoot, "ipv6")
		if Exists(filepath.Join(wifiIPv6Dir, "ipv6-resources.json")) || Exists(filepath.Join(wifiIPv6Dir, "ipv6-plan.json")) {
			_ = NewIPv6Manager(c, wifiIPv6Dir).Cleanup()
		}
		_ = removeOwnedFile(filepath.Join(RuntimeRoot, "ipv6-owner.json"))
		output(M{"state": "cleaned"})
		return nil
	case "status":
		state, e := PublicSnapshot(path)
		if e != nil {
			return e
		}
		output(state)
		return nil
	case "doctor":
		c, e := LoadConfig(path)
		if e != nil {
			c = DefaultConfig()
		}
		output(Doctor(c))
		return nil
	case "time":
		v, e := SynchronizeNow(path)
		if e == nil {
			output(v)
		}
		return e
	case "time-probe":
		c, e := LoadConfig(path)
		if e != nil {
			return e
		}
		v, e := Synchronize(c, RuntimeRoot, "", "", false)
		if e == nil {
			output(v)
		}
		return e
	case "logs":
		return ShowLogs(path)
	case "install", "uninstall", "connect", "stop", "restart", "enable", "disable", "rollback":
		v, e := ServiceAction(action, path, true)
		if e == nil {
			output(v)
		}
		return e
	case "resource-probe":
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		rss := M{}
		b, _ := os.ReadFile("/proc/self/status")
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "VmRSS:") || strings.HasPrefix(line, "VmSize:") || strings.HasPrefix(line, "Threads:") {
				p := strings.SplitN(line, ":", 2)
				rss[p[0]] = strings.TrimSpace(p[1])
			}
		}
		output(M{"go_heap_alloc": stats.HeapAlloc, "go_sys_bytes": stats.Sys, "process": rss, "python_required": false})
		return nil
	case "daemon":
		if !RootUser() {
			return errors.New("后台服务需要Linux root权限")
		}
		c, e := LoadConfig(path)
		if e != nil {
			return e
		}
		if e = nativePreflight(c); e != nil {
			return e
		}
		if e = os.MkdirAll(RuntimeRoot, 0700); e != nil {
			return e
		}
		lock, e := LockManager(RuntimeRoot + "/manager.lock")
		if e != nil {
			return errors.New("原生管理器已运行或无法取得锁")
		}
		defer lock.Close()
		return NewManager(c, RuntimeRoot).Daemon()
	default:
		return fmt.Errorf("未知操作，请使用 --help")
	}
}

func ShowLogs(path string) error {
	c, e := LoadConfig(path)
	if e != nil {
		if Exists(path) {
			return e
		}
		c = DefaultConfig()
	}
	found := false
	authField := regexp.MustCompile(`(?i)\b(user|password|name)\b`)
	for i, p := range c.Profiles {
		b, e := os.ReadFile(RuntimeRoot + "/" + p.ID + "/pppd.log")
		if e != nil {
			continue
		}
		found = true
		fmt.Println("\n--- " + DisplayAccount(p, i+1) + " ---")
		lines := strings.Split(string(b), "\n")
		if len(lines) > 30 {
			lines = lines[len(lines)-30:]
		}
		for _, line := range lines {
			if authField.MatchString(line) {
				line = "[认证字段已隐藏]"
			}
			line = strings.ReplaceAll(strings.ReplaceAll(line, p.Username, "[隐藏]"), p.Password, "[隐藏]")
			fmt.Println(cleanText(line))
		}
	}
	if !found {
		fmt.Println("暂无拨号日志。")
	}
	return nil
}
