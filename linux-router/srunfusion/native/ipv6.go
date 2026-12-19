package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const nativeIPv6Table = "18660"
const nativeIPv6LocalPriority = "12650"
const nativeIPv6Priority = "12660"
const nativeDefaultULA = "fd71:7171:1::/64"

type pdLease struct {
	Prefix    string  `json:"prefix"`
	Source    string  `json:"source"`
	Interface string  `json:"interface"`
	Valid     float64 `json:"valid"`
	Preferred float64 `json:"preferred"`
}
type pdProcess struct {
	PID        int      `json:"pid"`
	StartTicks string   `json:"start_ticks"`
	Command    []string `json:"command"`
	Interface  string   `json:"interface"`
	ID         string   `json:"id"`
	StateFile  string   `json:"state_file"`
	PIDFile    string   `json:"pidfile"`
}
type uciValue struct {
	Values []string `json:"values"`
	List   bool     `json:"list"`
}
type ipv6Journal struct {
	Mode         string               `json:"mode"`
	Prefix       string               `json:"prefix"`
	Interface    string               `json:"interface"`
	LAN          string               `json:"lan"`
	Signature    string               `json:"signature"`
	LANOld       map[string]*uciValue `json:"lan_old,omitempty"`
	LANOwned     map[string]string    `json:"lan_owned,omitempty"`
	LANRestoring map[string]bool      `json:"lan_restoring,omitempty"`
	Applied      bool                 `json:"applied"`
}
type IPv6Manager struct {
	Config     *Config
	Runtime    string
	Owner      resourceOwner
	Journal    ipv6Journal
	Executable string
	Spawn      func(string, []string) (*os.Process, error)
	Identity   func(int) ([]string, string, error)
	Signal     func(int, int) error
}

func NewIPv6Manager(c *Config, runtime string) *IPv6Manager {
	entry, _ := os.Executable()
	v := &IPv6Manager{Config: c, Runtime: runtime, Owner: newResourceOwner(filepath.Join(runtime, "ipv6-resources.json")), Executable: entry, Spawn: StartBackground, Identity: pdIdentity, Signal: SignalPID}
	_ = ReadJSON(filepath.Join(runtime, "ipv6-plan.json"), &v.Journal)
	return v
}
func pdIdentity(pid int) ([]string, string, error) {
	raw, e := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if e != nil {
		return nil, "", e
	}
	stat, e := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if e != nil {
		return nil, "", e
	}
	at := strings.LastIndex(string(stat), ")")
	if at < 0 {
		return nil, "", errors.New("invalid process identity")
	}
	fields := strings.Fields(string(stat)[at+1:])
	if len(fields) < 20 || fields[0] == "Z" {
		return nil, "", errors.New("short process identity")
	}
	return strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00"), fields[19], nil
}
func PDCallback(args []string) error {
	path := os.Getenv("SRUNFUSION_PD_STATE")
	if path == "" {
		path = os.Getenv("SRUNFUSION_LEGACY_PD_STATE")
	}
	if path == "" || !filepath.IsAbs(path) || !strings.HasPrefix(filepath.Base(path), "pd-") {
		return errors.New("missing native PD callback path")
	}
	iface, reason := "", ""
	if len(args) > 0 {
		iface = args[0]
	}
	if len(args) > 1 {
		reason = args[1]
	}
	valid := os.Getenv("VALID")
	if _, ok := os.LookupEnv("VALID"); !ok {
		valid = os.Getenv("VALID_LIFETIME")
	}
	preferred := os.Getenv("PREFERRED")
	if _, ok := os.LookupEnv("PREFERRED"); !ok {
		preferred = os.Getenv("PREFERRED_LIFETIME")
	}
	return WriteJSON(path, M{"updated": time.Now().Unix(), "monotonic": Mono(), "interface": iface, "reason": reason, "prefixes": os.Getenv("PREFIXES"), "address": os.Getenv("ADDRESSES"), "valid": valid, "preferred": preferred})
}
func validPDPrefix(value string) (netip.Prefix, bool) {
	p, e := netip.ParsePrefix(value)
	if e != nil || !p.Addr().Is6() || p.Bits() > 64 || p.Addr().IsPrivate() || !p.Addr().IsGlobalUnicast() {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}
func (v *IPv6Manager) delegated(s Session) *pdLease {
	raw, e := Run("ubus", "call", "network.interface", "dump")
	if e == nil {
		dump := decodeObject(raw)
		for _, row := range objectList(dump["interface"]) {
			if text(row, "interface", "") != s.Interface && text(row, "device", "") != s.Interface && text(row, "l3_device", "") != s.Interface {
				continue
			}
			for _, key := range []string{"ipv6-prefix", "ipv6_prefix", "delegated-prefixes", "delegated_prefixes"} {
				for _, item := range objectList(row[key]) {
					address := text(item, "address", text(item, "prefix", ""))
					if !strings.Contains(address, "/") {
						address += fmt.Sprintf("/%d", int(number(item, "mask", number(item, "prefix-length", 128))))
					}
					p, ok := validPDPrefix(address)
					if ok && number(item, "valid", 1) > 0 {
						return &pdLease{p.String(), "netifd", s.Interface, number(item, "valid", 0), number(item, "preferred", 0)}
					}
				}
			}
		}
	}
	var event M
	if ReadJSON(filepath.Join(v.Runtime, "pd-"+s.ID+".json"), &event) != nil {
		return nil
	}
	if iface := text(event, "interface", ""); iface != "" && iface != s.Interface {
		return nil
	}
	reason := text(event, "reason", "")
	if reason == "unbound" || reason == "stopped" {
		return nil
	}
	elapsed := Mono() - number(event, "monotonic", Mono())
	if elapsed < 0 {
		return nil
	}
	if value, ok := event["valid"]; ok && strings.TrimSpace(fmt.Sprint(value)) != "" && number(event, "valid", 0) <= elapsed {
		return nil
	}
	for _, value := range strings.Fields(text(event, "prefixes", "")) {
		fields := strings.Split(value, ",")
		p, ok := validPDPrefix(fields[0])
		if !ok {
			continue
		}
		valid, preferred := number(event, "valid", 0), number(event, "preferred", 0)
		if len(fields) > 2 {
			valid, _ = strconv.ParseFloat(fields[2], 64)
		}
		if len(fields) > 1 {
			preferred, _ = strconv.ParseFloat(fields[1], 64)
		}
		if valid <= elapsed {
			continue
		}
		return &pdLease{p.String(), "odhcp6c", s.Interface, valid - elapsed, preferred - elapsed}
	}
	return nil
}
func (v *IPv6Manager) pdAlive(p pdProcess) bool {
	args, ticks, e := v.Identity(p.PID)
	return e == nil && ticks == p.StartTicks && strings.Join(args, "\x00") == strings.Join(p.Command, "\x00")
}
func pdShellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
func (v *IPv6Manager) ensurePD(s Session) (pdProcess, error) {
	path := filepath.Join(v.Runtime, "odhcp6c-"+s.ID+".json")
	var old pdProcess
	if ReadJSON(path, &old) == nil && old.Interface == s.Interface && v.pdAlive(old) {
		return old, nil
	}
	if old.PID > 0 && v.pdAlive(old) {
		_ = v.Signal(old.PID, 15)
		until := time.Now().Add(2 * time.Second)
		for v.pdAlive(old) && time.Now().Before(until) {
			time.Sleep(20 * time.Millisecond)
		}
		if v.pdAlive(old) {
			_ = v.Signal(old.PID, 9)
			killUntil := time.Now().Add(500 * time.Millisecond)
			for v.pdAlive(old) && time.Now().Before(killUntil) {
				time.Sleep(20 * time.Millisecond)
			}
		}
	}
	state := filepath.Join(v.Runtime, "pd-"+s.ID+".json")
	_ = removeOwnedFile(state)
	callback := filepath.Join(v.Runtime, "pd-callback")
	if e := atomicNetworkFile(callback, []byte("#!/bin/sh\nexec "+pdShellQuote(v.Executable)+" pd-callback \"$@\"\n"), 0700); e != nil {
		return pdProcess{}, e
	}
	hint := text(v.Config.IPv6, "pd_hint", "auto")
	if hint == "auto" {
		hint = "0"
	}
	if hint != "0" && hint != "60" && hint != "64" {
		return pdProcess{}, errors.New("unsupported PD prefix hint")
	}
	pidfile := filepath.Join(v.Runtime, "odhcp6c-"+s.ID+".pid")
	args := []string{"SRUNFUSION_PD_STATE=" + state, "odhcp6c", "-s", callback, "-P", hint, "-N", "try", "-t", strconv.Itoa(int(number(v.Config.IPv6, "pd_timeout", 12))), "-p", pidfile, s.Interface}
	process, e := v.Spawn("env", args)
	if e != nil {
		return pdProcess{}, e
	}
	var command []string
	var ticks string
	for i := 0; i < 100; i++ {
		command, ticks, e = v.Identity(process.Pid)
		if e == nil && len(command) > 0 && filepath.Base(command[0]) == "odhcp6c" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if e != nil || len(command) == 0 || filepath.Base(command[0]) != "odhcp6c" {
		_ = process.Kill()
		_, _ = process.Wait()
		return pdProcess{}, errors.New("PD client did not start")
	}
	owner := pdProcess{process.Pid, ticks, command, s.Interface, s.ID, state, pidfile}
	if e = WriteJSON(path, owner); e != nil {
		_ = v.Signal(process.Pid, 15)
		go func() { _, _ = process.Wait() }()
		return pdProcess{}, e
	}
	go func() { _, _ = process.Wait() }()
	return owner, nil
}
func (v *IPv6Manager) stopPD(keep string) error {
	return v.stopPDWhere(func(owner pdProcess) bool { return owner.ID != keep })
}
func (v *IPv6Manager) stopPDByID(id string) error {
	if id == "" {
		return nil
	}
	return v.stopPDWhere(func(owner pdProcess) bool { return owner.ID == id })
}
func (v *IPv6Manager) stopPDWhere(match func(pdProcess) bool) error {
	entries, e := os.ReadDir(v.Runtime)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "odhcp6c-") || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(v.Runtime, entry.Name())
		var owner pdProcess
		if e = ReadJSON(path, &owner); e != nil {
			return e
		}
		if !match(owner) {
			continue
		}
		if v.pdAlive(owner) {
			if e = v.Signal(owner.PID, 15); e != nil {
				return e
			}
			until := time.Now().Add(2 * time.Second)
			for v.pdAlive(owner) && time.Now().Before(until) {
				time.Sleep(20 * time.Millisecond)
			}
			if v.pdAlive(owner) {
				_ = v.Signal(owner.PID, 9)
				killUntil := time.Now().Add(500 * time.Millisecond)
				for v.pdAlive(owner) && time.Now().Before(killUntil) {
					time.Sleep(20 * time.Millisecond)
				}
			}
			if v.pdAlive(owner) {
				return errors.New("owned PD client did not stop")
			}
		}
		for _, p := range []string{path, owner.StateFile, owner.PIDFile} {
			if p != "" && filepath.Dir(p) == filepath.Clean(v.Runtime) {
				_ = removeOwnedFile(p)
			}
		}
	}
	return nil
}
func (v *IPv6Manager) allowedDevices() ([]M, error) {
	result := []M{}
	network, err := netip.ParsePrefix(text(v.Config.IPv6, "ula_prefix", nativeDefaultULA))
	if err != nil || !network.Addr().Is6() || network.Bits() > 64 {
		return nil, errors.New("invalid IPv6 shared prefix")
	}
	network = network.Masked()
	for _, row := range objectList(v.Config.IPv6["devices"]) {
		if !boolean(row, "allowed", false) {
			continue
		}
		value := text(row, "mac", "")
		if !regexp.MustCompile(`(?i)^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$`).MatchString(value) {
			continue
		}
		mac, _ := net.ParseMAC(value)
		var address netip.Addr
		if configured := text(row, "ipv6", ""); configured != "" {
			address, err = netip.ParseAddr(strings.Split(configured, "/")[0])
			if err != nil || !address.Is6() || !network.Contains(address) {
				continue
			}
		} else {
			raw := network.Addr().As16()
			raw[8] = mac[0] ^ 2
			raw[9] = mac[1]
			raw[10] = mac[2]
			raw[11] = 0xff
			raw[12] = 0xfe
			raw[13] = mac[3]
			raw[14] = mac[4]
			raw[15] = mac[5]
			address = netip.AddrFrom16(raw)
		}
		item := M{}
		for key, value := range row {
			item[key] = value
		}
		item["mac"] = mac.String()
		item["ula"] = address.String() + "/128"
		result = append(result, item)
	}
	return result, nil
}
func (v *IPv6Manager) allowedMACs() ([]string, error) {
	devices, err := v.allowedDevices()
	if err != nil {
		return nil, err
	}
	result := []string{}
	seen := map[string]bool{}
	for _, device := range devices {
		mac := text(device, "mac", "")
		if !seen[mac] {
			result = append(result, mac)
			seen[mac] = true
		}
	}
	return result, nil
}
func firstLANPrefix(p netip.Prefix) netip.Prefix { return netip.PrefixFrom(p.Masked().Addr(), 64) }
func (v *IPv6Manager) globalIPv6(s Session) bool {
	if a, e := netip.ParseAddr(strings.Split(s.IPv6, "/")[0]); e == nil && a.Is6() && a.IsGlobalUnicast() && !a.IsPrivate() {
		return true
	}
	raw, e := Run("ip", "-6", "-o", "addr", "show", "dev", s.Interface, "scope", "global")
	if e != nil {
		return false
	}
	for _, word := range strings.Fields(raw) {
		if p, e := netip.ParsePrefix(word); e == nil && p.Addr().Is6() && p.Addr().IsGlobalUnicast() && !p.Addr().IsPrivate() {
			return true
		}
	}
	return false
}
func isLocalPrefixMainRule(line, prefix string) bool {
	fields := strings.Fields(line)
	var hasFrom, hasTo, hasMain bool
	for i := 0; i+1 < len(fields); i++ {
		switch fields[i] {
		case "from":
			if fields[i+1] == prefix {
				hasFrom = true
			}
		case "to":
			if fields[i+1] == prefix {
				hasTo = true
			}
		case "lookup":
			if fields[i+1] == "main" {
				hasMain = true
			}
		}
	}
	return hasFrom && hasTo && hasMain
}

func isOwnSourcePolicyRule(line, prefix string) bool {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, nativeIPv6Priority+":") {
		return false
	}
	fields := strings.Fields(trimmed)
	var hasFrom, hasLookup, hasTo bool
	for i := 0; i+1 < len(fields); i++ {
		switch fields[i] {
		case "from":
			if fields[i+1] == prefix {
				hasFrom = true
			}
		case "lookup":
			if fields[i+1] == nativeIPv6Table {
				hasLookup = true
			}
		case "to":
			hasTo = true
		}
	}
	return hasFrom && hasLookup && !hasTo
}

func (v *IPv6Manager) ipv6Route(prefix, lan string, s Session) error {
	rules, e := Run("ip", "-6", "rule", "show")
	if e != nil {
		return e
	}
	routes, e := Run("ip", "-6", "route", "show", "table", "all")
	if e != nil {
		return e
	}
	owned := false
	for _, resource := range v.Owner.Log.Resources {
		if resource.Group == "route" {
			owned = true
		}
	}
	localRulePresent := false
	sourceRulePresent := false
	for _, line := range strings.Split(rules, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if isLocalPrefixMainRule(trimmed, prefix) {
			if strings.HasPrefix(trimmed, nativeIPv6LocalPriority+":") {
				localRulePresent = true
			}
			continue
		}
		if strings.HasPrefix(trimmed, nativeIPv6LocalPriority+":") {
			if !owned {
				return errors.New("native IPv6 policy table or priority is occupied")
			}
			continue
		}
		if strings.HasPrefix(trimmed, nativeIPv6Priority+":") {
			if isOwnSourcePolicyRule(trimmed, prefix) {
				sourceRulePresent = true
				continue
			}
			if !owned {
				return errors.New("native IPv6 policy table or priority is occupied")
			}
			continue
		}
		if strings.Contains(trimmed, "from "+prefix) {
			return errors.New("another IPv6 sharing policy already owns this LAN prefix")
		}
		if !owned && strings.Contains(trimmed, "lookup "+nativeIPv6Table) {
			return errors.New("native IPv6 policy table or priority is occupied")
		}
	}
	if !owned && !sourceRulePresent && strings.Contains(routes, "table "+nativeIPv6Table) {
		return errors.New("native IPv6 policy table or priority is occupied")
	}
	if !owned && sourceRulePresent && strings.Contains(routes, "table "+nativeIPv6Table) {
		_, _ = Run("ip", "-6", "route", "flush", "table", nativeIPv6Table)
	}
	pairs := [][2][]string{
		{{"ip", "-6", "route", "add", "table", nativeIPv6Table, prefix, "dev", lan}, {"ip", "-6", "route", "del", "table", nativeIPv6Table, prefix, "dev", lan}},
		{{"ip", "-6", "route", "add", "table", nativeIPv6Table, "default", "dev", s.Interface}, {"ip", "-6", "route", "del", "table", nativeIPv6Table, "default", "dev", s.Interface}},
	}
	if !localRulePresent {
		pairs = append(pairs, [2][]string{
			{"ip", "-6", "rule", "add", "priority", nativeIPv6LocalPriority, "from", prefix, "to", prefix, "lookup", "main"},
			{"ip", "-6", "rule", "del", "priority", nativeIPv6LocalPriority, "from", prefix, "to", prefix, "lookup", "main"},
		})
	}
	sourceDel := []string{"ip", "-6", "rule", "del", "priority", nativeIPv6Priority, "from", prefix, "lookup", nativeIPv6Table}
	if !sourceRulePresent {
		pairs = append(pairs, [2][]string{
			{"ip", "-6", "rule", "add", "priority", nativeIPv6Priority, "from", prefix, "lookup", nativeIPv6Table},
			sourceDel,
		})
	} else if !v.Owner.has(sourceDel) {
		v.Owner.Log.Resources = append(v.Owner.Log.Resources, ownedResource{"route", sourceDel})
		if e = v.Owner.save(); e != nil {
			return e
		}
	}
	for _, pair := range pairs {
		if e = v.Owner.own("route", pair[0], pair[1]); e != nil {
			return e
		}
	}
	return nil
}
func (v *IPv6Manager) ip6tables(s Session, prefix, lan, mode string, macs []string, allowAll bool) error {
	chains := [][2]string{{"filter", "SF_FWD6"}, {"mangle", "SF_MSS6"}}
	if mode == "nat66" {
		chains = append(chains, [2]string{"nat", "SF_NAT6"})
	}
	for _, row := range chains {
		del := []string{"ip6tables", "-w", "-t", row[0], "-X", row[1]}
		if !v.Owner.has(del) {
			if _, e := Run("ip6tables", "-w", "-t", row[0], "-S", row[1]); e == nil {
				return errors.New("IPv6 chain exists without native ownership")
			}
		}
		if e := v.Owner.own("firewall", []string{"ip6tables", "-w", "-t", row[0], "-N", row[1]}, del); e != nil {
			return e
		}
	}
	filter := []string{"*filter", "-F SF_FWD6", fmt.Sprintf("-A SF_FWD6 -i %s -o %s -d %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", s.Interface, lan, prefix)}
	if allowAll {
		filter = append(filter, fmt.Sprintf("-A SF_FWD6 -i %s -o %s -s %s -j ACCEPT", lan, s.Interface, prefix), "COMMIT", "")
	} else {
		for _, mac := range macs {
			filter = append(filter, fmt.Sprintf("-A SF_FWD6 -i %s -o %s -s %s -m mac --mac-source %s -j ACCEPT", lan, s.Interface, prefix, mac))
		}
		filter = append(filter, fmt.Sprintf("-A SF_FWD6 -i %s -o %s -s %s -j DROP", lan, s.Interface, prefix), "COMMIT", "")
	}
	if _, e := RunInput(strings.Join(filter, "\n"), "ip6tables-restore", "--noflush"); e != nil {
		return e
	}
	mss := fmt.Sprintf("*mangle\n-F SF_MSS6\n-A SF_MSS6 -i %s -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n-A SF_MSS6 -i %s -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\nCOMMIT\n", lan, s.Interface, s.Interface, lan)
	if _, e := RunInput(mss, "ip6tables-restore", "--noflush"); e != nil {
		return e
	}
	hooks := []struct{ table, parent, chain string }{{"filter", "FORWARD", "SF_FWD6"}, {"mangle", "FORWARD", "SF_MSS6"}}
	if mode == "nat66" {
		nat := fmt.Sprintf("*nat\n-F SF_NAT6\n-A SF_NAT6 -s %s -o %s -j MASQUERADE\nCOMMIT\n", prefix, s.Interface)
		if _, e := RunInput(nat, "ip6tables-restore", "--noflush"); e != nil {
			return e
		}
		hooks = append(hooks, struct{ table, parent, chain string }{"nat", "POSTROUTING", "SF_NAT6"})
	}
	for _, h := range hooks {
		a := []string{"ip6tables", "-w", "-t", h.table, "-I", h.parent, "1", "-m", "comment", "--comment", "srunfusion:ipv6", "-j", h.chain}
		d := []string{"ip6tables", "-w", "-t", h.table, "-D", h.parent, "-m", "comment", "--comment", "srunfusion:ipv6", "-j", h.chain}
		if e := v.Owner.own("firewall", a, d); e != nil {
			return e
		}
	}
	return nil
}
func (v *IPv6Manager) nft6(s Session, prefix, lan, mode string, macs []string, allowAll bool) error {
	del := []string{"nft", "delete", "table", "inet", "srunfusion6"}
	owned := v.Owner.has(del)
	if !owned {
		if _, e := Run("nft", "list", "table", "inet", "srunfusion6"); e == nil {
			return errors.New("IPv6 nft table exists without native ownership")
		}
	}
	script := ""
	if owned {
		script = "add table inet srunfusion6\ndelete table inet srunfusion6\n"
	}
	script += "add table inet srunfusion6\nadd chain inet srunfusion6 forward { type filter hook forward priority -20; policy accept; }\n"
	script += fmt.Sprintf("add rule inet srunfusion6 forward iifname %q oifname %q ip6 daddr %s ct state { established, related } accept\n", s.Interface, lan, prefix)
	if allowAll {
		script += fmt.Sprintf("add rule inet srunfusion6 forward iifname %q oifname %q ip6 saddr %s accept\n", lan, s.Interface, prefix)
	} else {
		for _, mac := range macs {
			script += fmt.Sprintf("add rule inet srunfusion6 forward iifname %q oifname %q ip6 saddr %s ether saddr %s accept\n", lan, s.Interface, prefix, mac)
		}
		script += fmt.Sprintf("add rule inet srunfusion6 forward iifname %q oifname %q ip6 saddr %s drop\n", lan, s.Interface, prefix)
	}
	script += "add chain inet srunfusion6 mss { type filter hook forward priority mangle; policy accept; }\n"
	for _, pair := range [][2]string{{lan, s.Interface}, {s.Interface, lan}} {
		script += fmt.Sprintf("add rule inet srunfusion6 mss iifname %q oifname %q meta nfproto ipv6 tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu\n", pair[0], pair[1])
	}
	if mode == "nat66" {
		script += "add chain inet srunfusion6 postrouting { type nat hook postrouting priority srcnat; policy accept; }\n"
		script += fmt.Sprintf("add rule inet srunfusion6 postrouting ip6 saddr %s oifname %q masquerade\n", prefix, s.Interface)
	}
	if _, e := RunInput(script, "nft", "-f", "-"); e != nil {
		return e
	}
	if !owned {
		v.Owner.Log.Resources = append(v.Owner.Log.Resources, ownedResource{"firewall", del})
		if e := v.Owner.save(); e != nil {
			return e
		}
	}
	if _, e := Run("nft", "list", "chain", "inet", "fw4", "forward"); e == nil {
		if allowAll {
			rule := fmt.Sprintf("iifname %q oifname %q ip6 saddr %s accept", lan, s.Interface, prefix)
			if e = nftOwnedForward(&v.Owner, "ipv6:all", rule); e != nil {
				return e
			}
		} else {
			for _, mac := range macs {
				rule := fmt.Sprintf("iifname %q oifname %q ip6 saddr %s ether saddr %s accept", lan, s.Interface, prefix, mac)
				if e = nftOwnedForward(&v.Owner, "ipv6:"+mac, rule); e != nil {
					return e
				}
			}
		}
		reply := fmt.Sprintf("iifname %q oifname %q ip6 daddr %s ct state { established, related } accept", s.Interface, lan, prefix)
		if e = nftOwnedForward(&v.Owner, "ipv6:return", reply); e != nil {
			return e
		}
	}
	return nil
}
func uciWords(line string) []string {
	result := []string{}
	var b strings.Builder
	quote := rune(0)
	escape := false
	started := false
	for _, r := range line {
		if escape {
			b.WriteRune(r)
			escape = false
			started = true
			continue
		}
		if r == '\\' && quote != '\'' {
			escape = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
			started = true
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			started = true
			continue
		}
		if r == ' ' || r == '\t' {
			if started {
				result = append(result, b.String())
				b.Reset()
				started = false
			}
			continue
		}
		b.WriteRune(r)
		started = true
	}
	if started {
		result = append(result, b.String())
	}
	return result
}
func uciSnapshot(raw, section, option string) *uciValue {
	current := ""
	var value *uciValue
	for _, line := range strings.Split(raw, "\n") {
		words := uciWords(strings.TrimSpace(line))
		if len(words) == 0 {
			continue
		}
		if words[0] == "config" {
			current = ""
			if len(words) > 2 {
				current = words[2]
			}
		} else if current == section && len(words) > 2 && words[1] == option && (words[0] == "option" || words[0] == "list") {
			if value == nil {
				value = &uciValue{List: words[0] == "list"}
			}
			value.Values = append(value.Values, words[2])
		}
	}
	return value
}

// lanRAOptions lists the dhcp.<lan> options SrunFusion owns. odhcpd otherwise
// advertises the router's own ULA/link-local as IPv6 DNS even when nothing
// answers DNS on br-lan IPv6; an explicit dhcp.<lan>.dns keeps RA RDNSS on.
func lanRAOptions(hasExplicitDNS bool) [][2]string {
	pairs := [][2]string{{"ra", "server"}, {"dhcpv6", "server"}, {"ra_management", "1"}, {"ra_default", "1"}, {"dns_service", "0"}}
	if !hasExplicitDNS {
		pairs = append(pairs, [2]string{"ra_dns", "0"})
	}
	return pairs
}
func uciMatchesValue(current, target *uciValue) bool {
	if current == nil || target == nil {
		return current == target
	}
	if current.List != target.List || len(current.Values) != len(target.Values) {
		return false
	}
	for i := range current.Values {
		if current.Values[i] != target.Values[i] {
			return false
		}
	}
	return true
}
func (v *IPv6Manager) applyUCIRestore(key string, old *uciValue) error {
	if _, e := Run("uci", "-q", "delete", key); e != nil {
		return e
	}
	if old != nil && len(old.Values) > 0 {
		for _, value := range old.Values {
			action := "set"
			if old.List {
				action = "add_list"
			}
			if _, e := Run("uci", action, key+"="+value); e != nil {
				if v.Journal.LANRestoring == nil {
					v.Journal.LANRestoring = map[string]bool{}
				}
				v.Journal.LANRestoring[key] = true
				_ = WriteJSON(filepath.Join(v.Runtime, "ipv6-plan.json"), v.Journal)
				return e
			}
		}
	}
	delete(v.Journal.LANRestoring, key)
	return nil
}
func (v *IPv6Manager) shouldRestoreUCI(key string, current *uciValue, owned string, old *uciValue) bool {
	if v.Journal.LANRestoring[key] {
		return !uciMatchesValue(current, old)
	}
	return current != nil && !current.List && len(current.Values) == 1 && current.Values[0] == owned
}
func (v *IPv6Manager) configureRA(reconcileOnly bool) error {
	section := text(v.Config.IPv6, "lan_uci_section", "lan")
	if !regexp.MustCompile(`^[A-Za-z0-9_]+$`).MatchString(section) {
		return errors.New("invalid LAN UCI section")
	}
	raw, e := Run("uci", "-q", "export", "dhcp")
	if e != nil {
		return e
	}
	if v.Journal.LANOld == nil {
		v.Journal.LANOld = map[string]*uciValue{}
	}
	if v.Journal.LANOwned == nil {
		v.Journal.LANOwned = map[string]string{}
	}
	pairs := lanRAOptions(uciSnapshot(raw, section, "dns") != nil)
	want := make(map[string]string, len(pairs))
	for _, pair := range pairs {
		want["dhcp."+section+"."+pair[0]] = pair[1]
	}
	var stale []string
	for key := range v.Journal.LANOwned {
		if _, ok := want[key]; !ok {
			stale = append(stale, key)
		}
	}
	var toSet [][2]string
	if reconcileOnly {
		for _, pair := range pairs {
			key := "dhcp." + section + "." + pair[0]
			if v.Journal.LANOwned[key] != pair[1] {
				toSet = append(toSet, pair)
			}
		}
		if len(stale) == 0 && len(toSet) == 0 {
			return nil
		}
	} else {
		toSet = pairs
	}
	for _, key := range stale {
		parts := strings.SplitN(key, ".", 3)
		if len(parts) == 3 && parts[0] == "dhcp" {
			current := uciSnapshot(raw, parts[1], parts[2])
			if v.shouldRestoreUCI(key, current, v.Journal.LANOwned[key], v.Journal.LANOld[key]) {
				if e = v.applyUCIRestore(key, v.Journal.LANOld[key]); e != nil {
					return e
				}
			}
		}
		delete(v.Journal.LANOld, key)
		delete(v.Journal.LANOwned, key)
		delete(v.Journal.LANRestoring, key)
	}
	for _, pair := range toSet {
		key := "dhcp." + section + "." + pair[0]
		if _, ok := v.Journal.LANOld[key]; !ok {
			v.Journal.LANOld[key] = uciSnapshot(raw, section, pair[0])
		}
		v.Journal.LANOwned[key] = pair[1]
	}
	if e = WriteJSON(filepath.Join(v.Runtime, "ipv6-plan.json"), v.Journal); e != nil {
		return e
	}
	for _, pair := range toSet {
		if _, e = Run("uci", "set", "dhcp."+section+"."+pair[0]+"="+pair[1]); e != nil {
			return e
		}
	}
	if _, e = Run("uci", "commit", "dhcp"); e != nil {
		return e
	}
	if _, e = Run("/etc/init.d/odhcpd", "reload"); e != nil {
		return e
	}
	if text(v.Config.IPv6, "lan_notify", "odhcpd_only") == "ubus_reload" {
		_, e = Run("ubus", "call", "network", "reload")
	}
	return e
}
func (v *IPv6Manager) restoreRA() error {
	if len(v.Journal.LANOld) == 0 {
		return nil
	}
	raw, e := Run("uci", "-q", "export", "dhcp")
	if e != nil {
		return e
	}
	for key, old := range v.Journal.LANOld {
		parts := strings.SplitN(key, ".", 3)
		if len(parts) != 3 || parts[0] != "dhcp" {
			continue
		}
		current := uciSnapshot(raw, parts[1], parts[2])
		if !v.shouldRestoreUCI(key, current, v.Journal.LANOwned[key], old) {
			continue
		}
		if e = v.applyUCIRestore(key, old); e != nil {
			return e
		}
	}
	if _, e := Run("uci", "commit", "dhcp"); e != nil {
		return e
	}
	if _, e := Run("/etc/init.d/odhcpd", "reload"); e != nil {
		return e
	}
	if text(v.Config.IPv6, "lan_notify", "odhcpd_only") == "ubus_reload" {
		_, e := Run("ubus", "call", "network", "reload")
		return e
	}
	return nil
}
func (v *IPv6Manager) clearDistribution() error {
	if e := v.Owner.remove(""); e != nil {
		return e
	}
	if e := v.restoreRA(); e != nil {
		return e
	}
	v.Journal = ipv6Journal{}
	return removeOwnedFile(filepath.Join(v.Runtime, "ipv6-plan.json"))
}
func (v *IPv6Manager) Apply(sessions []Session) (M, error) {
	mode := text(v.Config.IPv6, "mode", "off")
	if mode != "off" && mode != "auto" && mode != "pd" && mode != "nat66" {
		return nil, errors.New("unknown IPv6 mode")
	}
	if mode == "off" {
		if e := v.Cleanup(); e != nil {
			return nil, e
		}
		return M{"state": "off", "plan": M{"mode": mode, "effective_mode": "off"}}, nil
	}
	var upstream *Session
	wanted := text(v.Config.IPv6, "upstream_profile", "")
	for i := range sessions {
		if !sessions[i].Up {
			continue
		}
		if upstream == nil {
			upstream = &sessions[i]
		}
		if sessions[i].ID == wanted {
			upstream = &sessions[i]
			break
		}
	}
	if upstream == nil {
		if e := v.Cleanup(); e != nil {
			return nil, e
		}
		return M{"state": "waiting_upstream", "plan": M{"mode": mode}}, nil
	}
	s := *upstream
	if !interfaceName.MatchString(s.Interface) {
		return nil, errors.New("invalid IPv6 upstream")
	}
	if e := v.stopPD(s.ID); e != nil {
		return nil, e
	}
	enabled := true
	for _, p := range v.Config.Profiles {
		if p.ID == s.ID {
			enabled = p.IPv6Enabled
		}
	}
	var pd *pdLease
	if mode == "auto" || mode == "pd" {
		pd = v.delegated(s)
	}
	var probeError string
	if enabled && (mode == "auto" || mode == "pd") && (pd == nil || pd.Source != "netifd") {
		if _, e := v.ensurePD(s); e != nil {
			probeError = e.Error()
		}
		pd = v.delegated(s)
	}
	effective := mode
	if pd != nil {
		effective = "pd"
	} else if mode == "auto" {
		effective = "nat66"
	}
	plan := M{"mode": mode, "effective_mode": effective, "upstream": s, "pd_verified": pd != nil, "lan_ra_configured": false}
	if probeError != "" {
		plan["pd_client_error"] = probeError
	}
	if effective == "pd" && pd == nil {
		if len(v.Owner.Log.Resources) > 0 {
			if e := v.clearDistribution(); e != nil {
				return nil, e
			}
		}
		return M{"state": "pending_pd", "plan": plan}, nil
	}
	if !v.globalIPv6(s) {
		if len(v.Owner.Log.Resources) > 0 {
			if e := v.clearDistribution(); e != nil {
				return nil, e
			}
		}
		return M{"state": "pending_upstream_ipv6", "plan": plan}, nil
	}
	lan := text(v.Config.IPv6, "lan_interface", "br-lan")
	if !interfaceName.MatchString(lan) {
		return nil, errors.New("invalid IPv6 LAN interface")
	}
	prefix, e := netip.ParsePrefix(text(v.Config.IPv6, "ula_prefix", nativeDefaultULA))
	if e != nil || !prefix.Addr().Is6() || prefix.Bits() > 64 {
		return nil, errors.New("IPv6 LAN prefix must be /64 or shorter")
	}
	prefix = firstLANPrefix(prefix)
	if pd != nil {
		prefix = firstLANPrefix(mustPrefix(pd.Prefix))
		plan["pd"] = pd
	}
	prefix = prefix.Masked()
	macs, e := v.allowedMACs()
	if e != nil {
		return nil, e
	}
	backend, e := networkBackend(v.Config.Routing)
	if e != nil {
		return nil, e
	}
	allowAll := boolean(v.Config.IPv6, "allow_all", false)
	ifindex, _ := os.ReadFile(filepath.Join("/sys/class/net", s.Interface, "ifindex"))
	signature := fmt.Sprint(effective, "|", prefix, "|", lan, "|", s.Interface, "|", s.PID, "|", strings.TrimSpace(string(ifindex)), "|", backend, "|", allowAll, "|", macs, "|", boolean(v.Config.IPv6, "configure_lan", false), "|", text(v.Config.IPv6, "lan_uci_section", "lan"), "|no_auto_ip6_dns|local_return_v2")
	plan["prefix"] = prefix.String()
	plan["allow_all"] = allowAll
	plan["devices"], _ = v.allowedDevices()
	plan["backend"] = backend
	if v.Journal.Applied && v.Journal.Signature == signature {
		if boolean(v.Config.IPv6, "configure_lan", false) {
			if e = v.configureRA(true); e != nil {
				return nil, e
			}
			plan["lan_ra_configured"] = true
		}
		return M{"state": "applied", "plan": plan}, nil
	}
	if len(v.Owner.Log.Resources) > 0 || v.Journal.Signature != "" {
		if e = v.clearDistribution(); e != nil {
			return nil, e
		}
	}
	v.Journal = ipv6Journal{Mode: effective, Prefix: prefix.String(), Interface: s.Interface, LAN: lan, Signature: signature}
	if e = WriteJSON(filepath.Join(v.Runtime, "ipv6-plan.json"), v.Journal); e != nil {
		return nil, e
	}
	address := prefix.Addr().Next().String() + "/64"
	existing, e := Run("ip", "-6", "addr", "show", "dev", lan)
	if e != nil {
		return nil, e
	}
	if !strings.Contains(existing, address) {
		if e = v.Owner.own("address", []string{"ip", "-6", "addr", "add", address, "dev", lan}, []string{"ip", "-6", "addr", "del", address, "dev", lan}); e != nil {
			return nil, e
		}
	}
	if e = v.ipv6Route(prefix.String(), lan, s); e != nil {
		return nil, e
	}
	if backend == "nft" {
		e = v.nft6(s, prefix.String(), lan, effective, macs, allowAll)
	} else {
		e = v.ip6tables(s, prefix.String(), lan, effective, macs, allowAll)
	}
	if e != nil {
		return nil, e
	}
	if boolean(v.Config.IPv6, "configure_lan", false) {
		if e = v.configureRA(false); e != nil {
			return nil, e
		}
		plan["lan_ra_configured"] = true
	}
	v.Journal.Applied = true
	if e = WriteJSON(filepath.Join(v.Runtime, "ipv6-plan.json"), v.Journal); e != nil {
		return nil, e
	}
	return M{"state": "applied", "plan": plan}, nil
}
func mustPrefix(s string) netip.Prefix { p, _ := netip.ParsePrefix(s); return p }
func (v *IPv6Manager) StopUpstream(id string) error {
	return v.stopPDByID(id)
}

func (v *IPv6Manager) PDToken(sessions []Session) string {
	var parts []string
	for _, s := range sessions {
		raw, err := os.ReadFile(filepath.Join(v.Runtime, "pd-"+s.ID+".json"))
		if err == nil {
			parts = append(parts, s.ID+":"+string(raw))
		}
	}
	return strings.Join(parts, "|")
}

func (v *IPv6Manager) Cleanup() error {
	if e := v.stopPD(""); e != nil {
		return e
	}
	if e := v.clearDistribution(); e != nil {
		return e
	}
	_ = removeOwnedFile(filepath.Join(v.Runtime, "pd-callback"))
	return nil
}

// NativeIPv6Plan inspects existing leases and describes distribution without
// starting a DHCP client, writing callbacks, or changing routes/firewall/UCI.
func NativeIPv6Plan(c *Config, sessions []Session) (M, error) {
	v := NewIPv6Manager(c, RuntimeRoot)
	mode := text(c.IPv6, "mode", "off")
	if mode != "off" && mode != "auto" && mode != "pd" && mode != "nat66" {
		return nil, errors.New("unknown IPv6 mode")
	}
	lan := text(c.IPv6, "lan_interface", "br-lan")
	if !interfaceName.MatchString(lan) {
		return nil, errors.New("invalid IPv6 LAN interface")
	}
	macs, e := v.allowedMACs()
	if e != nil {
		return nil, e
	}
	backend, e := networkBackend(c.Routing)
	if e != nil {
		return nil, e
	}
	devices, _ := v.allowedDevices()
	plan := M{"mode": mode, "apply": mode != "off", "lan_interface": lan, "devices": devices, "backend": backend, "commands": [][]string{}, "warnings": []string{}, "claims": M{"pd_verified": false, "lan_ra_configured": false, "mac_is_not_strong_identity": true}}
	if mode == "off" {
		plan["effective_mode"] = "off"
		return plan, nil
	}
	var upstream *Session
	wanted := text(c.IPv6, "upstream_profile", "")
	for i := range sessions {
		if !sessions[i].Up {
			continue
		}
		if upstream == nil {
			upstream = &sessions[i]
		}
		if sessions[i].ID == wanted {
			upstream = &sessions[i]
			break
		}
	}
	if upstream == nil {
		plan["warnings"] = []string{"No selected online PPP session"}
		return plan, nil
	}
	s := *upstream
	plan["upstream"] = s
	var pd *pdLease
	if mode == "auto" || mode == "pd" {
		pd = v.delegated(s)
	}
	effective := mode
	if pd != nil {
		effective = "pd"
		plan["pd"] = pd
		object(plan["claims"])["pd_verified"] = true
	} else if mode == "auto" {
		effective = "nat66"
		plan["warnings"] = []string{"No delegated prefix found; automatic mode falls back to NAT66"}
	}
	plan["effective_mode"] = effective
	if pd == nil && (mode == "auto" || mode == "pd") {
		hint := text(c.IPv6, "pd_hint", "auto")
		if hint == "auto" {
			hint = "0"
		}
		plan["pd_probe"] = M{"command": []string{"odhcp6c", "-s", filepath.Join(v.Runtime, "pd-callback"), "-P", hint, "-N", "try", s.Interface}, "callback_entry": v.Executable + " pd-callback", "started": false}
	}
	if mode == "pd" && pd == nil {
		return plan, nil
	}
	p, e := netip.ParsePrefix(text(c.IPv6, "ula_prefix", nativeDefaultULA))
	if e != nil || !p.Addr().Is6() || p.Bits() > 64 {
		return nil, errors.New("IPv6 LAN prefix must be /64 or shorter")
	}
	p = firstLANPrefix(p)
	if pd != nil {
		p = firstLANPrefix(mustPrefix(pd.Prefix))
	}
	p = p.Masked()
	allowAll := boolean(c.IPv6, "allow_all", false)
	plan["prefix"] = p.String()
	plan["allow_all"] = allowAll
	plan["routing"] = M{"table": nativeIPv6Table, "local_priority": nativeIPv6LocalPriority, "priority": nativeIPv6Priority, "source_prefix": p.String(), "lan_interface": lan, "output_interface": s.Interface}
	plan["firewall"] = M{"source_prefix": p.String(), "allow_all": allowAll, "allow_macs": macs, "deny_unselected": !allowAll, "masquerade": effective == "nat66", "tcp_mss": "clamp-to-pmtu", "native_table": "srunfusion6", "legacy_chains": []string{"SF_FWD6", "SF_MSS6", "SF_NAT6"}}
	commands := [][]string{
		{"ip", "-6", "addr", "add", p.Addr().Next().String() + "/64", "dev", lan},
		{"ip", "-6", "route", "add", "table", nativeIPv6Table, p.String(), "dev", lan},
		{"ip", "-6", "route", "add", "table", nativeIPv6Table, "default", "dev", s.Interface},
		{"ip", "-6", "rule", "add", "priority", nativeIPv6LocalPriority, "from", p.String(), "to", p.String(), "lookup", "main"},
		{"ip", "-6", "rule", "add", "priority", nativeIPv6Priority, "from", p.String(), "lookup", nativeIPv6Table},
	}
	if boolean(c.IPv6, "configure_lan", false) {
		section := text(c.IPv6, "lan_uci_section", "lan")
		for _, pair := range lanRAOptions(false) {
			commands = append(commands, []string{"uci", "set", "dhcp." + section + "." + pair[0] + "=" + pair[1]})
		}
		commands = append(commands, []string{"uci", "commit", "dhcp"}, []string{"/etc/init.d/odhcpd", "reload"})
	}
	plan["commands"] = commands
	return plan, nil
}
