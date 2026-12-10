package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type M = map[string]any

const Version = "1.0.4"

var ConfigPath = "/etc/srunfusion/config.json"
var RuntimeRoot = "/var/run/srunfusion"
var WifiConfigPath = "/etc/srunfusion/wifi.json"
var WifiRuntimeRoot = "/var/run/srunfusion-wifi"
var InstallRoot = "/root/srunfusion"
var ServicePath = "/etc/init.d/srunfusion"
var BinaryName = "SrunFusion"

func backupRoot() string {
	if InstallRoot == "/usr/bin" {
		return "/etc/srunfusion/backups"
	}
	return InstallRoot
}

func applyInvocationDefaults(argv0 string) {
	base := filepath.Base(argv0)
	if base == "srunfusion" || base == "SrunFusion" || os.Getenv("SRUNFUSION_OPENWRT_PATHS") == "1" {
		ConfigPath = "/etc/srunfusion/config.json"
		RuntimeRoot = "/var/run/srunfusion"
		WifiConfigPath = "/etc/srunfusion/wifi.json"
		WifiRuntimeRoot = "/var/run/srunfusion-wifi"
		InstallRoot = "/usr/bin"
		ServicePath = "/etc/init.d/srunfusion-pppoe"
		BinaryName = "srunfusion"
	}
}

type Config struct {
	Version           string    `json:"version"`
	PhysicalInterface string    `json:"physical_interface"`
	Profiles          []Profile `json:"profiles"`
	Time              M         `json:"time"`
	Routing           M         `json:"routing"`
	IPv6              M         `json:"ipv6"`
	DNS               M         `json:"dns"`
	ConnectionMode    string    `json:"connection_mode,omitempty"`
	ConnectionPolicy  M         `json:"connection_policy,omitempty"`
	ResourceURL       string    `json:"resource_url,omitempty"`
	ResourceMarker    string    `json:"resource_marker,omitempty"`
	Raw               M         `json:"-"`
}
type Profile struct {
	ID                string `json:"id"`
	Label             string `json:"label"`
	Alias             string `json:"alias,omitempty"`
	Username          string `json:"username"`
	Password          string `json:"password"`
	MAC               string `json:"mac"`
	PhysicalInterface string `json:"physical_interface,omitempty"`
	Unit              int    `json:"unit"`
	Weight            int    `json:"weight"`
	Enabled           bool   `json:"enabled"`
	IPv6Enabled       bool   `json:"ipv6_enabled"`
	Encoding          string `json:"encoding,omitempty"`
	Raw               M      `json:"-"`
}
type Session struct {
	ID                string   `json:"id"`
	Label             string   `json:"label"`
	Kind              string   `json:"kind,omitempty"`
	Unit              int      `json:"unit,omitempty"`
	Interface         string   `json:"interface"`
	IPv4              string   `json:"ipv4"`
	Peer              string   `json:"peer"`
	IPv6              string   `json:"ipv6"`
	State             string   `json:"state"`
	PID               int      `json:"pid"`
	Weight            int      `json:"weight"`
	Enabled           bool     `json:"enabled"`
	Up                bool     `json:"up"`
	Authenticated     bool     `json:"authenticated"`
	ErrorCode         string   `json:"error_code,omitempty"`
	Device            string   `json:"device"`
	IfName            string   `json:"ifname"`
	Addr              string   `json:"addr"`
	Encoding          string   `json:"encoding,omitempty"`
	RequestedEncoding string   `json:"requested_encoding"`
	IPv6Enabled       bool     `json:"ipv6_enabled"`
	IPv6Addresses     []string `json:"ipv6_addresses"`
	IPv6SetupComplete bool     `json:"ipv6_setup_complete"`
	IPv6SetupError    string   `json:"ipv6_setup_error,omitempty"`
}

func (p *Profile) UnmarshalJSON(b []byte) error {
	type plain Profile
	v := plain{Enabled: true, IPv6Enabled: true, Weight: 1}
	if err := json.Unmarshal(b, &v); err != nil {
		return errors.New("账号配置格式无效")
	}
	*p = Profile(v)
	if err := json.Unmarshal(b, &p.Raw); err != nil {
		return err
	}
	for _, key := range []string{"enabled", "ipv6_enabled", "weight", "unit", "alias", "label"} {
		if value, supplied := p.Raw[key]; supplied && value == nil {
			return errors.New("账号配置字段类型无效")
		}
	}
	return nil
}
func (p Profile) MarshalJSON() ([]byte, error) {
	type plain Profile
	b, err := json.Marshal(plain(p))
	if err != nil {
		return nil, err
	}
	raw := M{}
	for k, v := range p.Raw {
		raw[k] = v
	}
	v := M{}
	_ = json.Unmarshal(b, &v)
	// Optional fields must clear old values when a remark or interface is removed.
	delete(raw, "alias")
	delete(raw, "encoding")
	delete(raw, "physical_interface")
	for k, x := range v {
		raw[k] = x
	}
	return json.Marshal(raw)
}
func (c *Config) UnmarshalJSON(b []byte) error {
	type plain Config
	v := plain{PhysicalInterface: "eth0", Profiles: []Profile{}}
	if err := json.Unmarshal(b, &v); err != nil {
		return errors.New("配置格式无效")
	}
	*c = Config(v)
	if err := json.Unmarshal(b, &c.Raw); err != nil {
		return err
	}
	for _, section := range []string{"time", "routing", "ipv6", "dns", "connection_policy"} {
		if value, supplied := c.Raw[section]; supplied {
			if _, ok := value.(map[string]any); !ok {
				return errors.New("配置分区须为对象")
			}
		}
	}
	return nil
}
func (c Config) MarshalJSON() ([]byte, error) {
	type plain Config
	b, err := json.Marshal(plain(c))
	if err != nil {
		return nil, err
	}
	v := M{}
	_ = json.Unmarshal(b, &v)
	raw := M{}
	for k, x := range c.Raw {
		raw[k] = x
	}
	for _, key := range []string{"connection_mode", "connection_policy", "resource_url", "resource_marker"} {
		delete(raw, key)
	}
	for k, x := range v {
		raw[k] = x
	}
	return json.Marshal(raw)
}
func DefaultConfig() *Config {
	return &Config{Version: "1.0", PhysicalInterface: "eth0", Profiles: []Profile{}, Time: M{}, Routing: M{}, IPv6: M{},
		DNS: M{"enabled": true, "campus_only": false, "servers": []string{"10.1.1.1"}, "campus_enabled": true, "campus_server": "10.1.1.1", "campus_domains": []string{"nchu.edu.cn"}}}
}

var ifacePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$`)
var idPattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,10}$`)

func ValidateConfig(c *Config) error {
	if c.Version != "1.0" && c.Version != "7.1" {
		return errors.New("配置版本须为 1.0 或 7.1")
	}
	if c.PhysicalInterface != "auto" && !ifacePattern.MatchString(c.PhysicalInterface) {
		return errors.New("物理接口名称无效")
	}
	ids, units, macs := map[string]bool{}, map[int]bool{}, map[string]bool{}
	for i := range c.Profiles {
		p := &c.Profiles[i]
		if !idPattern.MatchString(p.ID) || ids[p.ID] || p.Unit < 1 || p.Unit > 254 || units[p.Unit] {
			return errors.New("账号标识或接口编号无效或重复")
		}
		if p.Username == "" || p.Password == "" || len([]byte(p.Username)) > 200 || len([]byte(p.Password)) > 200 || strings.ContainsAny(p.Username, "\r\n\x00") || strings.ContainsRune(p.Password, 0) {
			return errors.New("账号认证信息无效")
		}
		if p.Weight < 1 || p.Weight > 256 {
			return errors.New("账号权重须为1至256")
		}
		if len([]rune(p.Alias)) > 64 || strings.IndexFunc(p.Alias, unicode.IsControl) >= 0 {
			return errors.New("备注须为64字内单行文字")
		}
		if p.PhysicalInterface != "" && p.PhysicalInterface != "auto" && !ifacePattern.MatchString(p.PhysicalInterface) {
			return errors.New("账号物理接口名称无效")
		}
		macPhy := c.PhysicalInterface
		if p.PhysicalInterface != "" {
			macPhy = p.PhysicalInterface
		}
		if p.MAC == "" {
			p.MAC = ProfileMAC(p.ID, macPhy)
		}
		mac, err := net.ParseMAC(p.MAC)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" || macs[mac.String()] {
			return errors.New("账号虚拟网卡MAC无效或重复")
		}
		p.MAC = mac.String()
		if _, supplied := p.Raw["label"]; p.Label == "" && !supplied {
			p.Label = p.ID
		}
		if p.Encoding != "" && p.Encoding != "s4" && p.Encoding != "srun3" && p.Encoding != "raw" {
			return errors.New("认证编码无效")
		}
		ids[p.ID] = true
		units[p.Unit] = true
		macs[p.MAC] = true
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
	policy := text(c.Routing, "policy", "balanced")
	if policy != "balanced" && policy != "equal" && policy != "round_robin" && policy != "primary" {
		return errors.New("负载均衡策略无效")
	}
	mode := text(c.IPv6, "mode", "off")
	if mode != "off" && mode != "auto" && mode != "pd" && mode != "nat66" {
		return errors.New("IPv6共享模式无效")
	}
	if c.ConnectionMode != "" && c.ConnectionMode != "pppoe" && c.ConnectionMode != "wifi" {
		return errors.New("连接模式无效")
	}
	if len(c.ConnectionPolicy) > 0 {
		cmode := text(c.ConnectionPolicy, "mode", "single")
		if cmode != "single" && cmode != "both" {
			return errors.New("连接策略无效")
		}
		for _, k := range []string{"wired_profile", "wireless_profile"} {
			if val := text(c.ConnectionPolicy, k, ""); val != "" && !idPattern.MatchString(val) {
				return errors.New("连接策略账号配置无效")
			}
		}
	}
	if c.ResourceURL != "" && !regexp.MustCompile(`(?i)^https?://[A-Za-z0-9_.:-]+(?::[0-9]{1,5})?(?:/.*)?$`).MatchString(c.ResourceURL) {
		return errors.New("校园资源探测地址格式无效")
	}
	return nil
}
func ResolvePhysicalInterface(value, fallback, sysClass string) string {
	if value != "auto" {
		return value
	}
	if sysClass == "" {
		sysClass = "/sys/class/net"
	}
	entries, err := os.ReadDir(sysClass)
	type candidate struct {
		rank int
		name string
	}
	var candidates []candidate
	if err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if name == "lo" || !ifacePattern.MatchString(name) {
				continue
			}
			skip := false
			for _, prefix := range []string{
				"br", "ppp", "wl", "wlan", "ath", "wifi", "soc",
				"sit", "tunl", "ip6tnl", "gre", "gretap", "ip6gre", "erspan",
				"dummy", "ifb", "teql", "bond", "ipsecdummy", "ipsec",
				"tun", "tap", "docker", "veth", "sf_", "sr71_", "snat_", "srtm",
			} {
				if strings.HasPrefix(name, prefix) {
					skip = true
					break
				}
			}
			if skip {
				continue
			}
			if _, wErr := os.Lstat(filepath.Join(sysClass, name, "wireless")); wErr == nil {
				continue
			}
			if _, pErr := os.Lstat(filepath.Join(sysClass, name, "parent")); pErr == nil {
				continue
			}
			if rawType, tErr := os.ReadFile(filepath.Join(sysClass, name, "type")); tErr == nil {
				if strings.TrimSpace(string(rawType)) != "1" {
					continue
				}
			}
			if _, masterErr := os.Lstat(filepath.Join(sysClass, name, "master")); masterErr == nil {
				continue
			}
			hasCarrier := false
			if raw, e := os.ReadFile(filepath.Join(sysClass, name, "carrier")); e == nil {
				hasCarrier = strings.TrimSpace(string(raw)) == "1"
			}
			isUp := false
			if raw, e := os.ReadFile(filepath.Join(sysClass, name, "operstate")); e == nil {
				isUp = strings.TrimSpace(string(raw)) == "up"
			}
			if hasCarrier {
				candidates = append(candidates, candidate{0, name})
			} else if isUp {
				candidates = append(candidates, candidate{1, name})
			}
		}
	}
	if len(candidates) > 0 {
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].rank != candidates[j].rank {
				return candidates[i].rank < candidates[j].rank
			}
			return candidates[i].name < candidates[j].name
		})
		return candidates[0].name
	}
	if fallback != "" && fallback != "auto" && ifacePattern.MatchString(fallback) {
		return fallback
	}
	return "eth0"
}

func ResolveProfilePhysicalInterface(p Profile, c *Config, sysClass string) string {
	configured := p.PhysicalInterface
	if configured == "" {
		configured = c.PhysicalInterface
	}
	if configured == "" {
		configured = "eth0"
	}
	fallback := c.PhysicalInterface
	if fallback == "" {
		fallback = "eth0"
	}
	return ResolvePhysicalInterface(configured, fallback, sysClass)
}

func ProfileMAC(id, phy string) string {
	h := sha256.Sum256([]byte(phy + ":" + id))
	h[0] = (h[0] | 2) & 254
	return net.HardwareAddr(h[:6]).String()
}
func DisplayAccount(p Profile, index int) string {
	clean := func(s string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, s)
	}
	s := fmt.Sprintf("账号%d: %s", index, clean(p.Username))
	if p.Alias != "" {
		s += "（" + clean(p.Alias) + "）"
	}
	return s
}
func LoadConfig(path string) (*Config, error) {
	c := DefaultConfig()
	if err := ReadJSON(path, c); err != nil {
		return nil, errors.New("无法读取账号配置，请先配置账号")
	}
	if err := ValidateConfig(c); err != nil {
		return nil, err
	}
	return c, nil
}
func SaveConfig(path string, c *Config) error {
	if err := ValidateConfig(c); err != nil {
		return err
	}
	return WriteJSON(path, c)
}
func ReadJSON(path string, out any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return json.NewDecoder(io.LimitReader(f, 2<<20)).Decode(out)
}
func WriteJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".srun-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer os.Remove(temp)
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(temp, path)
}
func Exists(path string) bool { _, err := os.Stat(path); return err == nil }
func Mono() float64 {
	data, e := os.ReadFile("/proc/uptime")
	if e == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if v, err := strconv.ParseFloat(fields[0], 64); err == nil {
				return v
			}
		}
	}
	return float64(time.Now().UnixNano()) / 1e9
}
func text(m M, key, fallback string) string {
	if s, ok := m[key].(string); ok {
		return s
	}
	return fallback
}
func number(m M, key string, fallback float64) float64 {
	switch v := m[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case json.Number:
		if f, e := v.Float64(); e == nil {
			return f
		}
	case string:
		if f, e := strconv.ParseFloat(v, 64); e == nil {
			return f
		}
	}
	return fallback
}
func boolean(m M, key string, fallback bool) bool {
	if v, ok := m[key].(bool); ok {
		return v
	}
	return fallback
}
func stringList(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		r := []string{}
		for _, v := range x {
			if s, ok := v.(string); ok {
				r = append(r, s)
			}
		}
		return r
	case string:
		return strings.Fields(strings.ReplaceAll(x, ",", " "))
	}
	return nil
}
func object(v any) M {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m
	}
	return M{}
}
func objectList(v any) []M {
	switch x := v.(type) {
	case []M:
		return x
	case []any:
		r := []M{}
		for _, v := range x {
			r = append(r, object(v))
		}
		return r
	}
	return nil
}

var RunCommand = runCommand

func Run(args ...string) (string, error)                    { return RunCommand(args, "") }
func RunInput(input string, args ...string) (string, error) { return RunCommand(args, input) }
func runCommand(args []string, input string) (string, error) {
	return runCommandBudget(args, input, 20*time.Second)
}
func runCommandBudget(args []string, input string, budget time.Duration) (string, error) {
	if len(args) == 0 {
		return "", errors.New("缺少系统命令")
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("系统操作 %s 失败", filepath.Base(args[0]))
	}
	return out.String(), nil
}
func EncodeUsername(username, mode string, now time.Time) ([]byte, error) {
	if mode == "raw" {
		return []byte(username), nil
	}
	parts := strings.SplitN(username, "@", 2)
	account := parts[0]
	tail := ""
	if len(parts) == 2 {
		tail = "@" + parts[1]
	}
	switch mode {
	case "s4":
		seconds := now.Hour()*3600 + now.Minute()*60 + now.Second()
		sum := seconds
		var shifted strings.Builder
		for _, r := range account {
			sum += int(r)
			fmt.Fprintf(&shifted, "%02x", int(r)+4)
		}
		return latin1Bytes(fmt.Sprintf("{S4}%x\r\n%s%s", sum, shifted.String(), tail))
	case "srun3":
		buf := []byte("{SRUN3}\r\n")
		for _, r := range account {
			if r+4 > 255 {
				return nil, errors.New("账号不支持该认证编码")
			}
			buf = append(buf, byte(r+4))
		}
		tailBytes, err := latin1Bytes(tail)
		if err != nil {
			return nil, err
		}
		buf = append(buf, tailBytes...)
		return buf, nil
	}
	return nil, errors.New("未知认证编码")
}

func latin1Bytes(value string) ([]byte, error) {
	result := make([]byte, 0, len(value))
	for _, r := range value {
		if r > 255 {
			return nil, errors.New("账号不支持该认证编码")
		}
		result = append(result, byte(r))
	}
	return result, nil
}
