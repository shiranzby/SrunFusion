package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func executablePath() string { p, _ := os.Executable(); p, _ = filepath.EvalSymlinks(p); return p }
func serviceFlags() (bool, bool) {
	if !Exists(ServicePath) {
		return false, false
	}
	_, e := Run(ServicePath, "enabled")
	_, r := Run(ServicePath, "status")
	return e == nil, r == nil
}
func ServiceStatus(configPath string) M {
	enabled, running := serviceFlags()
	target := filepath.Join(InstallRoot, BinaryName)
	body, _ := os.ReadFile(ServicePath)
	return M{"installed": Exists(target) && (strings.Contains(string(body), target+" daemon") || strings.Contains(string(body), shellQuote(target)+" daemon")), "enabled": enabled, "running": running, "script": target, "config": configPath}
}
func nativeInit(target, config, runtime string) string {
	return "#!/bin/sh /etc/rc.common\n# srunfusion owned service\nSTART=99\nSTOP=10\nUSE_PROCD=1\nstart_service() {\n procd_open_instance\n procd_set_param command " + shellQuote(target) + " daemon --config " + shellQuote(config) + " --runtime " + shellQuote(runtime) + "\n procd_set_param respawn 10 60 5\n procd_set_param term_timeout 60\n procd_set_param stdout 1\n procd_set_param stderr 1\n procd_close_instance\n}\n"
}
func shellQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", "'\\''") + "'" }

var serviceCall = func(action string) (string, error) {
	return runCommandBudget([]string{ServicePath, action}, "", 75*time.Second)
}

func nativeOnline(state M, c *Config, started float64, target string) bool {
	if text(state, "state", "") != "online" || number(state, "updated_monotonic", 0) < started || !boolean(object(state["time"]), "synchronized", false) {
		return false
	}
	pid := int(number(state, "pid", 0))
	if pid <= 1 {
		return false
	}
	raw, e := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if e != nil {
		return false
	}
	args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
	if len(args) < 2 || args[0] != target || args[1] != "daemon" {
		return false
	}
	enabled := map[string]bool{}
	for _, p := range c.Profiles {
		if p.Enabled {
			enabled[p.ID] = true
		}
	}
	rows := objectList(state["sessions"])
	if len(rows) != len(enabled) {
		return false
	}
	for _, r := range rows {
		if !enabled[text(r, "id", "")] || !boolean(r, "up", false) {
			return false
		}
		delete(enabled, text(r, "id", ""))
	}
	if len(enabled) != 0 {
		return false
	}
	if boolean(c.Routing, "enabled", false) && (text(object(state["routing"]), "state", "") != "applied" || !boolean(object(state["routing"]), "load_balance", false)) {
		return false
	}
	if boolean(c.DNS, "enabled", false) && text(object(state["dns"]), "state", "") != "applied" {
		return false
	}
	ipv6Mode := text(c.IPv6, "mode", "off")
	if ipv6Mode != "off" {
		ipv6State := text(object(state["ipv6"]), "state", "")
		if ipv6State != "applied" && !(ipv6Mode == "auto" && ipv6State == "pending_upstream_ipv6") {
			return false
		}
	}
	return true
}
func writeExecutable(path string, b []byte, mode os.FileMode) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	tmp := path + ".new"
	if e := os.WriteFile(tmp, b, mode); e != nil {
		return e
	}
	if e := os.Chmod(tmp, mode); e != nil {
		return e
	}
	return os.Rename(tmp, path)
}
func Doctor(c *Config) M {
	resolvedInterfaces := map[string]bool{}
	var primaryResolved string
	for _, p := range c.Profiles {
		if !p.Enabled {
			continue
		}
		phy := ResolveProfilePhysicalInterface(p, c, "")
		resolvedInterfaces[phy] = true
		if primaryResolved == "" {
			primaryResolved = phy
		}
	}
	if primaryResolved == "" {
		primaryResolved = ResolvePhysicalInterface(c.PhysicalInterface, c.PhysicalInterface, "")
		resolvedInterfaces[primaryResolved] = true
	}
	report := M{"version": Version, "python_required": false, "root": RootUser(), "physical_interface": primaryResolved, "capabilities": M{}}
	cap := object(report["capabilities"])
	missing := []string{}
	for _, n := range []string{"ip", "pppd"} {
		_, e := exec.LookPath(n)
		cap[n] = e == nil
		if e != nil {
			missing = append(missing, n)
		}
	}
	allPhysicalPresent := true
	for phy := range resolvedInterfaces {
		if !Exists("/sys/class/net/" + phy) {
			allPhysicalPresent = false
			break
		}
	}
	cap["physical_interface"] = allPhysicalPresent
	_, plugin, e := DiscoverPPP()
	cap["pppoe_plugin"] = e == nil
	if e == nil {
		cap["plugin_path"] = plugin
	} else {
		missing = append(missing, "pppd-pppoe-plugin")
	}
	cap["procd"] = Exists("/etc/rc.common")
	for _, n := range []string{"iptables", "iptables-restore", "ip6tables", "nft", "dnsmasq", "odhcp6c", "uci", "ubus"} {
		_, e := exec.LookPath(n)
		cap[n] = e == nil
	}
	backend := text(c.Routing, "backend", "auto")
	if backend == "auto" {
		if cap["nft"] == true && Exists("/sbin/fw4") {
			backend = "nft"
		} else {
			backend = "iptables"
		}
	}
	report["firewall_backend"] = backend
	if boolean(c.Routing, "enabled", false) {
		forward, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
		cap["ipv4_forwarding"] = strings.TrimSpace(string(forward)) == "1"
		if cap["ipv4_forwarding"] != true {
			missing = append(missing, "ipv4-forwarding")
		}
		if backend == "nft" {
			if cap["nft"] != true {
				missing = append(missing, "nft")
			}
		} else {
			if cap["iptables"] != true || cap["iptables-restore"] != true {
				missing = append(missing, "iptables/iptables-restore")
			}
		}
	}
	if boolean(c.DNS, "enabled", false) && cap["dnsmasq"] != true {
		missing = append(missing, "dnsmasq")
	}
	ipv6Mode := text(c.IPv6, "mode", "off")
	if ipv6Mode != "off" {
		required := []string{"uci", "ubus"}
		if ipv6Mode == "auto" || ipv6Mode == "pd" {
			required = append([]string{"odhcp6c"}, required...)
		}
		for _, n := range required {
			if cap[n] != true {
				missing = append(missing, n)
			}
		}
		if !Exists("/etc/init.d/odhcpd") {
			missing = append(missing, "odhcpd")
		}
	}
	report["openclash"] = InspectOpenClash(c)
	report["missing"] = missing
	report["ready"] = len(missing) == 0 && cap["physical_interface"] == true && RootUser()
	return report
}
func nativePreflight(c *Config) error {
	d := Doctor(c)
	if !boolean(d, "ready", false) {
		return errors.New("所选功能依赖不完整，请先运行 doctor 查看缺项")
	}
	enabled := false
	for _, p := range c.Profiles {
		if !p.Enabled {
			continue
		}
		enabled = true
		// A fresh native deployment must never adopt somebody else's live PPP.
		if Exists("/sys/class/net/ppp"+strconv.Itoa(p.Unit)) && !Exists(RuntimeRoot+"/"+p.ID+"/owner.json") {
			return errors.New("账号接口正由其他程序使用；请先按迁移步骤切换，现有连接保持")
		}
	}
	if !enabled {
		return errors.New("请先添加至少一个启用账号")
	}
	return nil
}
func ServiceAction(action, configPath string, start bool) (M, error) {
	if action == "status" {
		return ServiceStatus(configPath), nil
	}
	serviceSnapshot.at = -10
	if !RootUser() {
		return nil, errors.New("此操作需要root权限")
	}
	if action == "connect" {
		action = "start"
	}
	if action == "start" && !Exists(ServicePath) {
		action = "install"
	}
	if action == "install" {
		c, e := LoadConfig(configPath)
		if e != nil {
			return nil, e
		}
		if e = nativePreflight(c); e != nil {
			return nil, e
		}
		source := executablePath()
		data, e := os.ReadFile(source)
		if e != nil {
			return nil, errors.New("读取当前程序失败")
		}
		target := filepath.Join(InstallRoot, BinaryName)
		old, _ := os.ReadFile(target)
		oldInit, _ := os.ReadFile(ServicePath)
		enabled, running := serviceFlags()
		bRoot := backupRoot()
		backup := filepath.Join(bRoot, "backup-"+time.Now().Format("20060102-150405")+"-"+strconv.FormatInt(time.Now().UnixNano()%1000000, 10))
		if e = os.MkdirAll(backup, 0700); e != nil {
			return nil, e
		}
		if len(old) > 0 {
			if e = os.WriteFile(backup+"/SrunFusion", old, 0700); e != nil {
				return nil, e
			}
		}
		if len(oldInit) > 0 {
			if e = os.WriteFile(backup+"/init", oldInit, 0700); e != nil {
				return nil, e
			}
		}
		if e = WriteJSON(backup+"/flags.json", M{"enabled": enabled, "running": running, "config": configPath, "install_root": InstallRoot, "binary_name": BinaryName, "service_path": ServicePath, "runtime": RuntimeRoot, "script_existed": len(old) > 0, "init_existed": len(oldInit) > 0}); e != nil {
			return nil, e
		}
		guard, e := StartBackground(source, []string{"service-recover", backup, strconv.Itoa(240 + 35*len(c.Profiles))})
		if e != nil {
			return nil, errors.New("无法建立安装恢复守卫，现有服务保持")
		}
		cancelGuard := false
		defer func() {
			if cancelGuard {
				_ = guard.Kill()
				_, _ = guard.Wait()
			}
		}()
		if running && start {
			if _, e = serviceCall("stop"); e != nil {
				cancelGuard = true
				return nil, e
			}
		}
		restore := func(cause error) error {
			recoveryError := restoreNativeBackup(backup)
			cancelGuard = recoveryError == nil
			return errors.Join(cause, recoveryError)
		}
		if e = writeExecutable(target, data, 0700); e != nil {
			return nil, restore(e)
		}
		if e = writeExecutable(ServicePath, []byte(nativeInit(target, configPath, RuntimeRoot)), 0755); e != nil {
			return nil, restore(e)
		}
		if _, e = serviceCall("enable"); e != nil {
			return nil, restore(e)
		}
		if start {
			started := Mono()
			_ = os.Remove(RuntimeRoot + "/status.json")
			if _, e = serviceCall("start"); e != nil {
				return nil, restore(e)
			}
			until := time.Now().Add(time.Duration(120+35*len(c.Profiles)) * time.Second)
			ready := false
			for time.Now().Before(until) {
				var state M
				if ReadJSON(RuntimeRoot+"/status.json", &state) == nil && nativeOnline(state, c, started, target) {
					ready = true
					break
				}
				time.Sleep(time.Second)
			}
			if !ready {
				return nil, restore(errors.New("原生服务未完成全部已启用功能上线"))
			}
		}
		_ = WriteJSON(filepath.Join(backupRoot(), "service-backup.json"), M{"path": backup})
		if e = WriteJSON(backup+"/committed.json", M{"committed": true}); e != nil {
			return nil, restore(e)
		}
		cancelGuard = true
		h := sha256.Sum256(data)
		result := ServiceStatus(configPath)
		result["sha256"] = hex.EncodeToString(h[:])
		result["state"] = "installed"
		result["backup"] = backup
		return result, nil
	}
	if action == "rollback" {
		var pointer M
		if ReadJSON(filepath.Join(backupRoot(), "service-backup.json"), &pointer) != nil {
			return nil, errors.New("尚无回退快照")
		}
		backup := text(pointer, "path", "")
		abs, _ := filepath.Abs(backup)
		base, _ := filepath.Abs(backupRoot())
		if !strings.HasPrefix(abs, base+string(os.PathSeparator)) {
			return nil, errors.New("回退快照路径无效")
		}
		if e := restoreNativeBackup(backup); e != nil {
			return nil, e
		}
		result := ServiceStatus(configPath)
		result["state"] = "rolled_back"
		return result, nil
	}
	if action == "uninstall" {
		_, e := serviceCall("stop")
		if e != nil {
			return nil, e
		}
		_, _ = serviceCall("disable")
		e = os.Remove(ServicePath)
		return M{"state": "uninstalled", "script_kept": true, "config_kept": true}, e
	}
	if action != "start" && action != "stop" && action != "restart" && action != "enable" && action != "disable" {
		return nil, errors.New("未知服务操作")
	}
	if !Exists(ServicePath) {
		return nil, errors.New("尚未安装原生服务")
	}
	_, e := serviceCall(action)
	result := ServiceStatus(configPath)
	result["state"] = action
	return result, e
}

var serviceSnapshot = struct {
	key   string
	at    float64
	flags M
}{at: -10}

func snapshotServiceStatus(configPath string) M {
	key := ServicePath + "\x00" + InstallRoot + "\x00" + configPath
	now := Mono()
	if serviceSnapshot.key != key || now-serviceSnapshot.at >= 5 || serviceSnapshot.flags == nil {
		serviceSnapshot.key, serviceSnapshot.at = key, now
		serviceSnapshot.flags = ServiceStatus(configPath)
	}
	return serviceSnapshot.flags
}
func PublicSnapshot(configPath string) (M, error) {
	c, e := LoadConfig(configPath)
	if e != nil {
		if os.IsNotExist(e) || !Exists(configPath) {
			c = DefaultConfig()
		} else {
			return nil, e
		}
	}
	state := M{}
	_ = ReadJSON(RuntimeRoot+"/status.json", &state)
	flags := snapshotServiceStatus(configPath)
	state["service_running"] = flags["running"]
	state["autostart_enabled"] = flags["enabled"]
	state["physical_interface"] = c.PhysicalInterface
	state["runtime_dir"] = RuntimeRoot
	names := map[string]string{}
	for i, p := range c.Profiles {
		names[p.ID] = DisplayAccount(p, i+1)
	}
	rows := objectList(state["sessions"])
	if len(rows) == 0 {
		for _, p := range c.Profiles {
			rows = append(rows, M{"id": p.ID, "up": false, "enabled": p.Enabled, "interface": fmt.Sprintf("ppp%d", p.Unit)})
		}
	}
	for _, r := range rows {
		name, ok := names[text(r, "id", "")]
		if !ok {
			name = "未保存账号"
		}
		r["display_name"] = name
	}
	state["sessions"] = rows
	state["time_config"] = c.Time
	return state, nil
}

func restoreNativeBackup(backup string) error {
	var flags M
	if e := ReadJSON(backup+"/flags.json", &flags); e != nil {
		return e
	}
	root := text(flags, "install_root", InstallRoot)
	servicePath := text(flags, "service_path", ServicePath)
	abs, _ := filepath.Abs(backup)
	base, _ := filepath.Abs(root)
	if !strings.HasPrefix(abs, base+string(os.PathSeparator)) {
		return errors.New("恢复快照路径无效")
	}
	callService := func(action string) (string, error) {
		if servicePath == ServicePath {
			return serviceCall(action)
		}
		return runCommandBudget([]string{servicePath, action}, "", 75*time.Second)
	}
	if Exists(servicePath) {
		if _, e := callService("stop"); e != nil {
			return errors.New("候选服务尚未停止，未覆盖运行中的程序")
		}
	}
	target := filepath.Join(root, text(flags, "binary_name", BinaryName))
	if boolean(flags, "script_existed", false) {
		b, e := os.ReadFile(backup + "/SrunFusion")
		if e != nil {
			return e
		}
		if e = writeExecutable(target, b, 0700); e != nil {
			return e
		}
	} else {
		if e := os.Remove(target); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	if boolean(flags, "init_existed", false) {
		b, e := os.ReadFile(backup + "/init")
		if e != nil {
			return e
		}
		if e = writeExecutable(servicePath, b, 0755); e != nil {
			return e
		}
		action := "disable"
		if boolean(flags, "enabled", false) {
			action = "enable"
		}
		if _, e = callService(action); e != nil {
			return e
		}
		if boolean(flags, "running", false) {
			if _, e = callService("start"); e != nil {
				return e
			}
		}
	} else if Exists(servicePath) {
		if _, e := callService("disable"); e != nil {
			return e
		}
		if e := os.Remove(servicePath); e != nil {
			return e
		}
	}
	return WriteJSON(backup+"/recovered.json", M{"recovered": true})
}
func RecoverInstall(backup string, delay time.Duration) error {
	time.Sleep(delay)
	if Exists(backup+"/committed.json") || Exists(backup+"/recovered.json") {
		return nil
	}
	return restoreNativeBackup(backup)
}
