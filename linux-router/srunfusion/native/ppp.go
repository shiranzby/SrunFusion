package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A session owns only its private macvlan, options and exact pppd incarnation.
// Existing ppp0 or another application's unit is never stopped or adopted.
type PPPSession struct {
	Profile                                                       Profile
	Physical, Runtime, Encoding                                   string
	Device, Interface, Directory, OptionsPath, LogPath, OwnerPath string
	PPPD, Plugin                                                  string
	PID                                                           int
	StartTicks                                                    string
	State, ErrorCode, IPv6Index                                   string
	Created, IPv6Ready                                            bool
	ActualEncoding                                                string
	ActualIPv6                                                    bool
	IPv6SetupError                                                string
	IPv6Addresses                                                 []string
	process                                                       *os.Process
	command                                                       func(...string) (string, error)
	read                                                          func(string) ([]byte, error)
	exists                                                        func(string) bool
	discover                                                      func() (string, string, error)
	spawn                                                         func(string, []string) (*os.Process, error)
	signal                                                        func(int, int) error
	sleep                                                         func(time.Duration)
}

type pppOwner struct {
	ID         string `json:"id"`
	PID        int    `json:"pid"`
	StartTicks string `json:"start_ticks"`
	Device     string `json:"device"`
	Interface  string `json:"ifname"`
	Encoding   string `json:"encoding"`
	IPv6       bool   `json:"ipv6_enabled"`
	IPv6Index  string `json:"ipv6_setup_ifindex,omitempty"`
	IPv6Ready  bool   `json:"ipv6_setup_complete"`
	IPv6Error  string `json:"ipv6_setup_error,omitempty"`
}

func NewPPPSession(p Profile, phy, runtime, encoding string) *PPPSession {
	directory := filepath.Join(runtime, p.ID)
	return &PPPSession{Profile: p, Physical: phy, Runtime: runtime, Encoding: encoding,
		Device: "sf_" + p.ID, Interface: "ppp" + strconv.Itoa(p.Unit), Directory: directory,
		OptionsPath: filepath.Join(directory, "options"), LogPath: filepath.Join(directory, "pppd.log"),
		OwnerPath: filepath.Join(directory, "owner.json"), State: "stopped",
		command: Run, read: os.ReadFile, exists: Exists, discover: DiscoverPPP,
		spawn: StartBackground, signal: SignalPID, sleep: time.Sleep}
}

// OpenWrt packages place plugins in a pppd-version directory. Never assume 2.4.7.
func DiscoverPPP() (string, string, error) {
	pppd, err := exec.LookPath("pppd")
	if err != nil {
		return "", "", errors.New("缺少系统 PPPoE 拨号程序 pppd")
	}
	pppd, _ = filepath.Abs(pppd)
	version := ""
	if output, err := Run(pppd, "--version"); err == nil {
		version = regexp.MustCompile(`\b[0-9]+\.[0-9]+\.[0-9]+\b`).FindString(output)
	}
	dirs := []string{}
	if version != "" {
		for _, base := range []string{"/usr/lib/pppd", "/usr/lib64/pppd", "/lib/pppd"} {
			dirs = append(dirs, filepath.Join(base, version))
		}
	}
	for _, pattern := range []string{"/usr/lib/pppd/*", "/usr/lib64/pppd/*", "/lib/pppd/*"} {
		matches, _ := filepath.Glob(pattern)
		sort.Strings(matches)
		dirs = append(dirs, matches...)
	}
	dirs = append(dirs, "/usr/lib/pppd", "/usr/lib64/pppd", "/lib/pppd")
	for _, dir := range dirs {
		if version != "" && filepath.Base(dir) != version && regexp.MustCompile(`^[0-9]+\.`).MatchString(filepath.Base(dir)) {
			continue
		}
		for _, name := range []string{"rp-pppoe.so", "pppoe.so"} {
			path := filepath.Join(dir, name)
			if info, err := os.Stat(path); err == nil && !info.IsDir() {
				return pppd, path, nil
			}
		}
	}
	return "", "", errors.New("缺少与系统 pppd 匹配的 PPPoE 插件")
}

func procIsZombie(data []byte) bool {
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return false
	}
	fields := strings.Fields(string(data[end+1:]))
	return len(fields) > 0 && fields[0] == "Z"
}

func procStartTicks(data []byte) (string, error) {
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return "", errors.New("进程身份不可读")
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) <= 19 || fields[0] == "Z" {
		return "", errors.New("进程身份不可读")
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", errors.New("进程身份不可读")
	}
	return fields[19], nil
}

func (p *PPPSession) isZombie(pid int) bool {
	data, err := p.read(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	return procIsZombie(data)
}

func (p *PPPSession) ticks(pid int) string {
	data, err := p.read(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	value, _ := procStartTicks(data)
	return value
}

func pppCommandMatches(data []byte, executable, options string) bool {
	args := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
	if len(args) < 3 || filepath.Clean(args[0]) != filepath.Clean(executable) {
		return false
	}
	for i := 1; i+1 < len(args); i++ {
		if args[i] == "file" && args[i+1] == options {
			return true
		}
	}
	return false
}

func (p *PPPSession) matches() bool {
	if p.PID <= 1 || p.StartTicks == "" || p.ticks(p.PID) != p.StartTicks {
		return false
	}
	data, err := p.read(fmt.Sprintf("/proc/%d/cmdline", p.PID))
	return err == nil && pppCommandMatches(data, p.PPPD, p.OptionsPath)
}

func (p *PPPSession) zombie() bool {
	data, err := p.read(fmt.Sprintf("/proc/%d/stat", p.PID))
	if err != nil {
		return false
	}
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return false
	}
	fields := strings.Fields(string(data[end+1:]))
	return len(fields) > 0 && fields[0] == "Z"
}

func (p *PPPSession) ownedLink() bool {
	address, err := p.read("/sys/class/net/" + p.Device + "/address")
	if err != nil {
		return false
	}
	parent, err := p.read("/sys/class/net/" + p.Device + "/iflink")
	if err != nil {
		return false
	}
	index, err := p.read("/sys/class/net/" + p.Physical + "/ifindex")
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(string(address)), p.Profile.MAC) && strings.TrimSpace(string(parent)) == strings.TrimSpace(string(index))
}

func (p *PPPSession) restore() error {
	if !p.exists(p.OwnerPath) {
		return nil
	}
	var owner pppOwner
	if err := ReadJSON(p.OwnerPath, &owner); err != nil {
		return errors.New("会话所有权记录不可读")
	}
	if owner.ID != p.Profile.ID || owner.Device != p.Device || owner.Interface != p.Interface || owner.PID <= 1 || owner.StartTicks == "" {
		return errors.New("会话所有权冲突")
	}
	if owner.Encoding != "s4" && owner.Encoding != "srun3" && owner.Encoding != "raw" {
		return errors.New("会话所有权编码无效")
	}
	p.PID, p.StartTicks, p.ActualEncoding, p.ActualIPv6 = owner.PID, owner.StartTicks, owner.Encoding, owner.IPv6
	p.IPv6Index, p.IPv6Ready = owner.IPv6Index, owner.IPv6Ready
	p.IPv6SetupError = owner.IPv6Error
	p.Created = p.ownedLink()
	return nil
}

func (p *PPPSession) saveOwner() error {
	return WriteJSON(p.OwnerPath, pppOwner{ID: p.Profile.ID, PID: p.PID, StartTicks: p.StartTicks, Device: p.Device,
		Interface: p.Interface, Encoding: p.ActualEncoding, IPv6: p.ActualIPv6, IPv6Index: p.IPv6Index, IPv6Ready: p.IPv6Ready, IPv6Error: p.IPv6SetupError})
}

func pppQuote(value []byte) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, b := range value {
		if b >= 32 && b <= 126 && b != '"' && b != '\\' {
			out.WriteByte(b)
		} else {
			fmt.Fprintf(&out, "\\%03o", b)
		}
	}
	out.WriteByte('"')
	return out.String()
}

func (p *PPPSession) options(now time.Time) (string, error) {
	encoded, err := EncodeUsername(p.Profile.Username, p.Encoding, now)
	if err != nil {
		return "", err
	}
	protocol := []string{"plugin " + p.Plugin, p.Device, "rp_pppoe_service srun-pppoe", "noauth", "hide-password",
		"unit " + strconv.Itoa(p.Profile.Unit), "linkname srunfusion_" + p.Profile.ID, "nodefaultroute", "noipdefault",
		"nopersist", "maxfail 1", "mru 1492", "mtu 1492", "noaccomp", "nopcomp"}
	if p.Profile.IPv6Enabled {
		protocol = append(protocol, "+ipv6", "ipv6cp-use-ipaddr")
	} else {
		protocol = append(protocol, "noipv6")
	}
	protocol = append(protocol, "lcp-echo-interval 10", "lcp-echo-failure 3", "nodetach",
		"ip-up-script /bin/true", "ip-down-script /bin/true", "ipv6-up-script /bin/true", "ipv6-down-script /bin/true",
		"user "+pppQuote(encoded), "password "+pppQuote([]byte(p.Profile.Password)), "logfile "+p.LogPath)
	return strings.Join(protocol, "\n") + "\n", nil
}

var pppdPidDir = "/var/run/pppd"

func ensurePPPDRunDir(dir string) {
	parent := filepath.Dir(dir)
	if info, err := os.Stat(parent); err == nil && info.IsDir() {
		_ = os.MkdirAll(dir, 0755)
	}
}

func privateFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(data)
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func (p *PPPSession) Start() (err error) {
	if !p.Profile.Enabled {
		p.State = "disabled"
		return nil
	}
	defer func() {
		if err != nil {
			p.State = "failed"
			if p.ErrorCode == "" {
				p.ErrorCode = "start_failed"
			}
		}
	}()
	p.PPPD, p.Plugin, err = p.discover()
	if err != nil {
		return err
	}
	if err = p.restore(); err != nil {
		return err
	}
	if p.matches() {
		if p.ActualEncoding == p.Encoding && p.ActualIPv6 == p.Profile.IPv6Enabled {
			return nil
		}
		if err = p.Stop(); err != nil {
			return err
		}
	}
	if p.PID > 1 && p.exists(fmt.Sprintf("/proc/%d", p.PID)) {
		if p.isZombie(p.PID) {
			if p.process != nil {
				_, _ = p.process.Wait()
				p.process = nil
			}
		} else {
			return errors.New("拨号进程身份冲突，保持原连接")
		}
	}
	if p.Created {
		if err = p.cleanup(); err != nil {
			return err
		}
	}
	if !p.exists("/sys/class/net/" + p.Physical) {
		return errors.New("配置的物理接口不存在")
	}
	if p.exists("/sys/class/net/"+p.Interface) || p.exists("/sys/class/net/"+p.Device) {
		p.ErrorCode = "interface_in_use"
		return errors.New("拨号接口已被其他会话使用")
	}
	if err = os.MkdirAll(p.Directory, 0700); err != nil {
		return err
	}
	if err = os.Chmod(p.Directory, 0700); err != nil {
		return err
	}
	if _, err = p.command("ip", "link", "add", "link", p.Physical, "name", p.Device, "address", p.Profile.MAC, "type", "macvlan", "mode", "private"); err != nil {
		return err
	}
	p.Created = true
	failed := true
	defer func() {
		if failed && (p.PID == 0 || !p.exists(fmt.Sprintf("/proc/%d", p.PID))) {
			_ = p.cleanup()
		}
	}()
	if _, err = p.command("ip", "link", "set", p.Device, "up"); err != nil {
		return err
	}
	options, err := p.options(time.Now())
	if err != nil {
		return err
	}
	if err = privateFile(p.OptionsPath, []byte(options)); err != nil {
		return err
	}
	if err = privateFile(p.LogPath, nil); err != nil {
		return err
	}
	ensurePPPDRunDir(pppdPidDir)
	p.process, err = p.spawn(p.PPPD, []string{"file", p.OptionsPath})
	if err != nil {
		return errors.New("pppd启动失败")
	}
	p.PID = p.process.Pid
	for n := 0; n < 10; n++ {
		p.StartTicks = p.ticks(p.PID)
		if p.StartTicks != "" {
			break
		}
		p.sleep(10 * time.Millisecond)
	}
	if p.StartTicks == "" {
		// This handle was created by this call, so it is safe to retire even
		// if /proc could not provide a durable identity for future adoption.
		_ = p.process.Kill()
		_, _ = p.process.Wait()
		p.process = nil
		p.PID = 0
		return errors.New("无法记录拨号进程身份")
	}
	p.ActualEncoding, p.ActualIPv6 = p.Encoding, p.Profile.IPv6Enabled
	p.IPv6Index, p.IPv6Ready = "", false
	p.IPv6SetupError = ""
	if err = p.saveOwner(); err != nil {
		_ = p.Stop()
		return err
	}
	p.State, p.ErrorCode = "starting", ""
	failed = false
	return nil
}

var ipv4PeerPattern = regexp.MustCompile(`\binet ([0-9.]+)(?:/[0-9]+)?\s+peer ([0-9.]+)`)
var ipv6AddressPattern = regexp.MustCompile(`\binet6 ([0-9a-fA-F:]+)/[0-9]+`)

func (p *PPPSession) pollIPv6() string {
	if !p.ActualIPv6 {
		return ""
	}
	if !p.matches() || !p.ownedLink() {
		p.IPv6SetupError = "ipv6_ownership_unverified"
		return ""
	}
	index, err := p.read("/sys/class/net/" + p.Interface + "/ifindex")
	if err != nil {
		p.IPv6SetupError = "ipv6_interface_unavailable"
		return ""
	}
	if p.IPv6Index != strings.TrimSpace(string(index)) {
		p.IPv6Index, p.IPv6Ready = strings.TrimSpace(string(index)), false
		p.IPv6SetupError = ""
		_, first := p.command("sysctl", "-w", "net.ipv6.conf."+p.Interface+".accept_ra=2")
		_, second := p.command("sysctl", "-w", "net.ipv6.conf."+p.Interface+".autoconf=1")
		p.IPv6Ready = first == nil && second == nil
		if !p.IPv6Ready {
			p.IPv6SetupError = "ipv6_sysctl_failed"
		}
		if err = p.saveOwner(); err != nil && p.IPv6SetupError == "" {
			p.IPv6SetupError = "ipv6_state_record_failed"
		}
	}
	output, err := p.command("ip", "-6", "-o", "addr", "show", "dev", p.Interface, "scope", "global")
	if err != nil {
		if p.IPv6SetupError == "" {
			p.IPv6SetupError = "ipv6_address_query_failed"
		}
		return ""
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "tentative") || strings.Contains(line, "dadfailed") {
			continue
		}
		match := ipv6AddressPattern.FindStringSubmatch(line)
		if len(match) < 2 {
			continue
		}
		address := net.ParseIP(match[1])
		if address != nil && address.To4() == nil && address[0]&0xe0 == 0x20 {
			value := address.String()
			found := false
			for _, existing := range p.IPv6Addresses {
				if existing == value {
					found = true
					break
				}
			}
			if !found {
				p.IPv6Addresses = append(p.IPv6Addresses, value)
			}
		}
	}
	if len(p.IPv6Addresses) > 0 {
		return p.IPv6Addresses[0]
	}
	return ""
}

func (p *PPPSession) Poll() Session {
	p.IPv6Addresses = []string{}
	row := Session{ID: p.Profile.ID, Label: p.Profile.Label, Interface: p.Interface, PID: p.PID, Weight: p.Profile.Weight, Enabled: p.Profile.Enabled, State: p.State,
		Device: p.Device, IfName: p.Interface, Encoding: p.ActualEncoding, RequestedEncoding: p.Encoding, IPv6Enabled: p.Profile.IPv6Enabled, IPv6Addresses: []string{}}
	if p.ActualEncoding != "" {
		row.IPv6Enabled = p.ActualIPv6
	}
	if p.matches() {
		output, err := p.command("ip", "-4", "-o", "addr", "show", "dev", p.Interface)
		if err == nil {
			match := ipv4PeerPattern.FindStringSubmatch(output)
			if len(match) > 2 && net.ParseIP(match[1]) != nil && net.ParseIP(match[2]) != nil {
				row.IPv4, row.Peer = match[1], match[2]
				row.Up, row.Authenticated = true, true
				p.State = "authenticated"
				row.IPv6 = p.pollIPv6()
			} else {
				p.State = "starting"
			}
		}
	} else if p.PID > 1 {
		p.State = "failed"
		p.ErrorCode = "process_exited"
		if p.exists(fmt.Sprintf("/proc/%d", p.PID)) && !p.zombie() {
			p.ErrorCode = "ownership_lost"
		}
	}
	row.State = p.State
	row.Addr, row.ErrorCode = row.IPv4, p.ErrorCode
	row.IPv6SetupComplete, row.IPv6SetupError = p.IPv6Ready, p.IPv6SetupError
	row.IPv6Addresses = append(row.IPv6Addresses, p.IPv6Addresses...)
	return row
}

func (p *PPPSession) cleanup() error {
	if p.Created && p.exists("/sys/class/net/"+p.Device) {
		if !p.ownedLink() || p.exists("/sys/class/net/"+p.Interface) {
			return errors.New("会话网卡所有权冲突，未删除")
		}
		if _, err := p.command("ip", "link", "delete", p.Device); err != nil {
			return err
		}
	}
	p.Created = false
	for _, path := range []string{p.OptionsPath, p.LogPath, p.OwnerPath} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Remove(p.Directory); err != nil && !os.IsNotExist(err) {
		entries, readErr := os.ReadDir(p.Directory)
		if readErr == nil && len(entries) > 0 {
			return nil
		}
		return err
	}
	return nil
}

func (p *PPPSession) Stop() (err error) {
	defer func() {
		if err != nil {
			p.State = "failed"
			p.ErrorCode = "cleanup_failed"
		}
	}()
	if p.PPPD == "" {
		p.PPPD, p.Plugin, _ = p.discover()
	}
	if p.PID == 0 {
		if err = p.restore(); err != nil {
			return err
		}
	}
	if p.PID > 1 && p.exists(fmt.Sprintf("/proc/%d", p.PID)) && !p.zombie() {
		if !p.matches() {
			return errors.New("拨号进程所有权不匹配，未停止其他连接")
		}
		if err = p.signal(p.PID, 15); err != nil {
			return err
		}
		until := time.Now().Add(5 * time.Second)
		for p.matches() && !p.zombie() && time.Now().Before(until) {
			p.sleep(100 * time.Millisecond)
		}
		if p.matches() && !p.zombie() {
			if err = p.signal(p.PID, 9); err != nil {
				return err
			}
			p.sleep(100 * time.Millisecond)
		}
		if p.matches() && !p.zombie() {
			return errors.New("拨号进程停止超时")
		}
	}
	if p.process != nil {
		_, _ = p.process.Wait()
		p.process = nil
	}
	if err = p.cleanup(); err != nil {
		return err
	}
	p.PID = 0
	p.StartTicks = ""
	p.State, p.ErrorCode = "stopped", ""
	return nil
}
