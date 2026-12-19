package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const nativeMarkMask = "0x00ff0000"

var interfaceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$`)

type ownedResource struct {
	Group  string   `json:"group"`
	Delete []string `json:"delete"`
}
type resourceLog struct {
	Resources []ownedResource `json:"resources"`
	Sessions  []Session       `json:"sessions,omitempty"`
	Backend   string          `json:"backend,omitempty"`
}
type resourceOwner struct {
	Path string
	Log  resourceLog
}

func newResourceOwner(path string) resourceOwner {
	o := resourceOwner{Path: path}
	_ = ReadJSON(path, &o.Log)
	return o
}
func (o *resourceOwner) save() error { return WriteJSON(o.Path, o.Log) }
func (o *resourceOwner) has(del []string) bool {
	key := strings.Join(del, "\x00")
	for _, r := range o.Log.Resources {
		if strings.Join(r.Delete, "\x00") == key {
			return true
		}
	}
	return false
}
func resourcePresentInKernel(del []string) bool {
	if len(del) > 0 && (del[0] == "iptables" || del[0] == "ip6tables") {
		if j := indexOf(del, "-X"); j >= 0 {
			probe := append([]string{}, del...)
			probe[j] = "-S"
			_, err := Run(probe...)
			return err == nil
		}
		if j := indexOf(del, "-D"); j >= 0 {
			probe := append([]string{}, del...)
			probe[j] = "-C"
			_, err := Run(probe...)
			return err == nil
		}
	}
	return true
}
func (o *resourceOwner) own(group string, add, del []string) error {
	if o.has(del) {
		if resourcePresentInKernel(del) {
			return nil
		}
		_, err := Run(add...)
		return err
	}
	if _, err := Run(add...); err != nil {
		return err
	}
	o.Log.Resources = append(o.Log.Resources, ownedResource{group, del})
	return o.save()
}
func (o *resourceOwner) remove(group string) error {
	var failures []error
	for i := len(o.Log.Resources) - 1; i >= 0; i-- {
		r := o.Log.Resources[i]
		if group != "" && r.Group != group && !strings.HasPrefix(r.Group, group+":") {
			continue
		}
		absent := false
		if len(r.Delete) > 0 && (r.Delete[0] == "iptables" || r.Delete[0] == "ip6tables") {
			if j := indexOf(r.Delete, "-X"); j >= 0 {
				probe := append([]string{}, r.Delete...)
				probe[j] = "-S"
				if output, e := Run(probe...); e != nil {
					if !missingNetworkResource(output) {
						failures = append(failures, e)
						continue
					}
					absent = true
				} else {
					flush := append([]string{}, r.Delete...)
					flush[j] = "-F"
					if _, e = Run(flush...); e != nil {
						failures = append(failures, e)
						continue
					}
				}
			}
			if j := indexOf(r.Delete, "-D"); j >= 0 {
				probe := append([]string{}, r.Delete...)
				probe[j] = "-C"
				output, e := Run(probe...)
				if e != nil && !missingNetworkResource(output) {
					failures = append(failures, e)
					continue
				}
				absent = e != nil
			}
		}
		if len(r.Delete) > 3 && r.Delete[0] == "ip" && indexOf(r.Delete, "dev") >= 0 {
			j := indexOf(r.Delete, "dev")
			if j+1 < len(r.Delete) && !Exists("/sys/class/net/"+r.Delete[j+1]) {
				absent = true
			}
		}
		if len(r.Delete) > 3 && r.Delete[0] == "nft" && r.Delete[1] == "delete" {
			if r.Delete[2] == "table" && len(r.Delete) >= 5 {
				output, err := Run("nft", "list", "table", r.Delete[3], r.Delete[4])
				if err != nil && !missingNetworkResource(output) {
					failures = append(failures, err)
					continue
				}
				absent = err != nil
			}
			if r.Delete[2] == "rule" && len(r.Delete) >= 8 {
				raw, err := Run("nft", "-a", "list", "chain", r.Delete[3], r.Delete[4], r.Delete[5])
				if err != nil && !missingNetworkResource(raw) {
					failures = append(failures, err)
					continue
				}
				absent = true
				if err == nil {
					for _, line := range strings.Split(raw, "\n") {
						if regexp.MustCompile(`# handle `+regexp.QuoteMeta(r.Delete[7])+`(?:\s|$)`).MatchString(line) && strings.Contains(line, `"srunfusion:`+r.Group+":") {
							absent = false
						}
					}
				}
			}
		}
		if !absent {
			if output, e := Run(r.Delete...); e != nil && !missingNetworkResource(output) {
				failures = append(failures, e)
				continue
			}
		}
		o.Log.Resources = append(o.Log.Resources[:i], o.Log.Resources[i+1:]...)
		if e := o.save(); e != nil {
			failures = append(failures, e)
		}
	}
	return errors.Join(failures...)
}
func missingNetworkResource(raw string) bool {
	raw = strings.ToLower(raw)
	for _, s := range []string{"no such process", "no such file", "does not exist", "cannot find device", "no chain/target/match", "bad rule (does a matching"} {
		if strings.Contains(raw, s) {
			return true
		}
	}
	return false
}
func indexOf(values []string, want string) int {
	for i, v := range values {
		if v == want {
			return i
		}
	}
	return -1
}
func markFor(s Session) string {
	u, err := sessionUnit(s)
	if err != nil {
		return fmt.Sprintf("0x%08x", 1<<16)
	}
	return fmt.Sprintf("0x%08x", (u+1)<<16)
}
func markMatch(s Session) string { return markFor(s) + "/" + nativeMarkMask }
func sessionUnit(s Session) (int, error) {
	if s.Kind == "wireless" {
		if !interfaceName.MatchString(s.Interface) {
			return 0, errors.New("invalid wireless interface")
		}
		u := s.Unit
		if u == 0 {
			u = 250
		}
		if u < 240 || u > 254 {
			return 0, errors.New("wireless unit out of range")
		}
		return u, nil
	}
	if !regexp.MustCompile(`^ppp[0-9]{1,3}$`).MatchString(s.Interface) {
		return 0, errors.New("invalid managed PPP interface")
	}
	n, _ := strconv.Atoi(s.Interface[3:])
	if n < 1 || n > 254 {
		return 0, errors.New("PPP unit out of range")
	}
	return n, nil
}
func networkBackend(options M) (string, error) {
	b := text(options, "backend", "auto")
	if b == "iptables" || b == "nft" {
		return b, nil
	}
	if b != "auto" {
		return "", errors.New("unknown firewall backend")
	}
	if Exists("/sbin/fw4") {
		if _, e := Run("nft", "--version"); e == nil {
			return "nft", nil
		}
	}
	if _, e := Run("nft", "list", "table", "inet", "fw4"); e == nil {
		return "nft", nil
	}
	return "iptables", nil
}
func activeSessions(rows []Session) ([]Session, error) {
	result := []Session{}
	seen := map[string]bool{}
	for _, s := range rows {
		if !s.Up {
			continue
		}
		if _, e := sessionUnit(s); e != nil {
			return nil, e
		}
		if s.ID == "" || net.ParseIP(s.IPv4) == nil || net.ParseIP(s.IPv4).To4() == nil || net.ParseIP(s.Peer) == nil || net.ParseIP(s.Peer).To4() == nil {
			return nil, errors.New("active PPP has invalid IPv4 identity")
		}
		for _, v := range []string{"i:" + s.ID, "d:" + s.Interface, "a:" + s.IPv4} {
			if seen[v] {
				return nil, errors.New("duplicate active PPP identity")
			}
			seen[v] = true
		}
		if s.Weight < 1 {
			s.Weight = 1
		}
		result = append(result, s)
	}
	return result, nil
}

type NetworkManager struct {
	Config  *Config
	Runtime string
	Owner   resourceOwner
}

func NewNetworkManager(c *Config, runtime string) *NetworkManager {
	return &NetworkManager{c, runtime, newResourceOwner(filepath.Join(runtime, "network.json"))}
}
var openclashUnmasked0x162Re = regexp.MustCompile(`(?i)^([0-9]+):\s+from\s+all\s+fwmark\s+0x0*162(?:/0x0*ffffffff)?\s+lookup\s+354(?:\s|$)`)
var openclashMasked0x162Re = regexp.MustCompile(`(?i)\bfwmark\s+0x0*162/0x0*ffff\s+lookup\s+354(?:\s|$)`)

func hasPassthroughMark(routing M, wantVal, wantMask uint32) bool {
	marks, err := parsePassthroughMarks(routing)
	if err != nil {
		return false
	}
	for _, m := range marks {
		if m.Value == (wantVal&wantMask) && m.Mask == wantMask {
			return true
		}
	}
	return false
}

func normalizeOpenClashUnmaskedFwmark(c *Config, rulesV4 string) bool {
	if c == nil || (!boolean(c.DNS, "openclash_sync", false) && !boolean(c.DNS, "openclash_overwrite_sync", false)) {
		return false
	}
	if !hasPassthroughMark(c.Routing, 0x162, 0xffff) {
		return false
	}
	normalizeFamily := func(family, raw string) bool {
		changed := false
		hasMasked := openclashMasked0x162Re.MatchString(raw)
		for _, line := range strings.Split(raw, "\n") {
			m := openclashUnmasked0x162Re.FindStringSubmatch(strings.TrimSpace(line))
			if m == nil {
				continue
			}
			pref := m[1]
			if _, err := Run("ip", family, "rule", "del", "pref", pref, "fwmark", "0x162", "lookup", "354"); err != nil {
				_, _ = Run("ip", family, "rule", "del", "fwmark", "0x162", "lookup", "354")
			}
			if !hasMasked {
				if _, err := Run("ip", family, "rule", "add", "pref", pref, "fwmark", "0x162/0xffff", "lookup", "354"); err == nil {
					hasMasked = true
				}
			}
			changed = true
		}
		return changed
	}
	changedV4 := normalizeFamily("-4", rulesV4)
	if rulesV6, err := Run("ip", "-6", "rule", "show"); err == nil && rulesV6 != "" {
		normalizeFamily("-6", rulesV6)
	}
	return changedV4
}

func (n *NetworkManager) preflight(sessions []Session, full bool) error {
	rules, e := Run("ip", "-4", "rule", "show")
	if e != nil {
		return e
	}
	if full && normalizeOpenClashUnmaskedFwmark(n.Config, rules) {
		if refreshed, err := Run("ip", "-4", "rule", "show"); err == nil {
			rules = refreshed
		}
	}
	routes, e := Run("ip", "-4", "route", "show", "table", "all")
	if e != nil {
		return e
	}
	for _, s := range sessions {
		u, _ := sessionUnit(s)
		table := strconv.Itoa(18100 + u)
		owned := false
		for _, r := range n.Owner.Log.Resources {
			if strings.HasPrefix(r.Group, "source:") && len(r.Delete) >= 5 && r.Delete[0] == "ip" && r.Delete[1] == "-4" && (r.Delete[len(r.Delete)-1] == table || (len(r.Delete) >= 6 && r.Delete[4] == "table" && r.Delete[5] == table)) {
				owned = true
			}
		}
		if !owned && (regexp.MustCompile(`\b(?:table|lookup)\s+`+table+`\b`).MatchString(rules+"\n"+routes) || regexp.MustCompile(fmt.Sprintf(`(?m)^(%d|%d):`, 12000+u, 13000+u)).MatchString(rules)) {
			return errors.New("native routing table or rule priority already in use")
		}
	}
	if full {
		for _, line := range strings.Split(rules, "\n") {
			m := regexp.MustCompile(`fwmark\s+(0x[0-9a-f]+|[0-9]+)(?:/(0x[0-9a-f]+|[0-9]+))?`).FindStringSubmatch(strings.ToLower(line))
			if m == nil {
				continue
			}
			mask := uint64(0xffffffff)
			if m[2] != "" {
				mask, _ = strconv.ParseUint(m[2], 0, 32)
			}
			owned := false
			for _, r := range n.Owner.Log.Resources {
				if indexOf(r.Delete, "fwmark") >= 0 && strings.HasPrefix(strings.TrimSpace(line), r.Delete[5]+":") {
					owned = true
				}
			}
			if mask&0x00ff0000 != 0 && !owned {
				ruleLine := strings.TrimSpace(line)
				if m[2] == "" {
					return fmt.Errorf("another service owns overlapping connection marks (reserved 0x00ff0000): %q; unmasked fwmark defaults to /0xffffffff — restrict external proxy plugins (e.g. OpenClash/Passwall) to /0xffff or stop the conflicting service before native activation", ruleLine)
				}
				return fmt.Errorf("another service owns overlapping connection marks (reserved 0x00ff0000): %q; stop the conflicting service or restrict its fwmark mask outside 0x00ff0000 before native activation", ruleLine)
			}
		}
	}
	return nil
}
func (n *NetworkManager) source(s Session, full bool) error {
	u, _ := sessionUnit(s)
	table := strconv.Itoa(18100 + u)
	group := "source:" + s.ID
	for _, pair := range [][2][]string{
		{{"ip", "-4", "route", "add", "table", table, s.Peer + "/32", "dev", s.Interface, "scope", "link"}, {"ip", "-4", "route", "del", "table", table, s.Peer + "/32", "dev", s.Interface}},
		{{"ip", "-4", "route", "add", "table", table, "default", "via", s.Peer, "dev", s.Interface, "src", s.IPv4}, {"ip", "-4", "route", "del", "table", table, "default", "via", s.Peer, "dev", s.Interface}},
		{{"ip", "-4", "rule", "add", "priority", strconv.Itoa(12000 + u), "from", s.IPv4 + "/32", "lookup", table}, {"ip", "-4", "rule", "del", "priority", strconv.Itoa(12000 + u), "from", s.IPv4 + "/32", "lookup", table}},
	} {
		if e := n.Owner.own(group, pair[0], pair[1]); e != nil {
			return e
		}
	}
	route, e := Run("ip", "-4", "route", "get", "1.1.1.1", "from", s.IPv4)
	if e != nil {
		return e
	}
	if !regexp.MustCompile(`\bdev\s+` + regexp.QuoteMeta(s.Interface) + `(?:\s|$)`).MatchString(route) {
		return errors.New("source routing selected a different interface")
	}
	if full {
		add := []string{"ip", "-4", "rule", "add", "priority", strconv.Itoa(13000 + u), "fwmark", markMatch(s), "lookup", table}
		del := append([]string{}, add...)
		del[3] = "del"
		return n.Owner.own("mark:"+s.ID, add, del)
	}
	return nil
}
func validPolicy(p string) bool {
	return p == "balanced" || p == "equal" || p == "round_robin" || p == "primary"
}

var campusNATNetworks = []string{"10.1.1.1/32", "10.1.87.0/24", "10.1.88.0/24", "10.1.89.0/24"}
var excludedIPv4 = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4"}

type passthroughMark struct {
	Value uint32
	Mask  uint32
}

func (p passthroughMark) iptablesExpr() string {
	return fmt.Sprintf("0x%x/0x%x", p.Value, p.Mask)
}

func (p passthroughMark) nftExpr() string {
	return fmt.Sprintf("meta mark & 0x%x == 0x%x", p.Mask, p.Value)
}

func parseExtraExcludedCIDRs(routing M) ([]string, error) {
	raw, exists := routing["extra_excluded_cidrs"]
	if !exists || raw == nil {
		return nil, nil
	}
	items := stringList(raw)
	result := []string{}
	seen := map[string]bool{}
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		ip, network, err := net.ParseCIDR(item)
		if err != nil || ip.To4() == nil {
			return nil, fmt.Errorf("invalid routing.extra_excluded_cidrs entry %q", item)
		}
		cidr := network.String()
		if !seen[cidr] {
			seen[cidr] = true
			result = append(result, cidr)
		}
	}
	return result, nil
}

func parsePassthroughMarks(routing M) ([]passthroughMark, error) {
	raw, exists := routing["passthrough_marks"]
	if !exists || raw == nil {
		return nil, nil
	}
	items := stringList(raw)
	result := []passthroughMark{}
	seen := map[string]bool{}
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.Split(item, "/")
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid routing.passthrough_marks entry %q: require value/mask (e.g. 0x162/0xffff)", item)
		}
		val, err1 := strconv.ParseUint(strings.TrimSpace(parts[0]), 0, 32)
		mask, err2 := strconv.ParseUint(strings.TrimSpace(parts[1]), 0, 32)
		if err1 != nil || err2 != nil || mask == 0 {
			return nil, fmt.Errorf("invalid routing.passthrough_marks entry %q", item)
		}
		if mask&0x00ff0000 != 0 {
			return nil, fmt.Errorf("routing.passthrough_marks entry %q overlaps srunfusion reserved mark mask 0x00ff0000", item)
		}
		pm := passthroughMark{Value: uint32(val & mask), Mask: uint32(mask)}
		key := pm.iptablesExpr()
		if !seen[key] {
			seen[key] = true
			result = append(result, pm)
		}
	}
	return result, nil
}

func iptablesClassifier(sessions []Session, policy, network string) string {
	return iptablesClassifierWithOptions(sessions, policy, network, nil, nil)
}

func iptablesClassifierWithOptions(sessions []Session, policy, network string, extraExcluded []string, passthrough []passthroughMark) string {
	lines := []string{"*mangle", "-F SF_MARK"}
	allExcluded := append([]string{network}, excludedIPv4...)
	allExcluded = append(allExcluded, extraExcluded...)
	seenCIDR := map[string]bool{}
	for _, subnet := range allExcluded {
		if seenCIDR[subnet] {
			continue
		}
		seenCIDR[subnet] = true
		lines = append(lines, "-A SF_MARK -d "+subnet+" -j RETURN")
	}
	for _, pm := range passthrough {
		lines = append(lines, "-A SF_MARK -m mark --mark "+pm.iptablesExpr()+" -j RETURN")
	}
	lines = append(lines, "-A SF_MARK -j CONNMARK --restore-mark --nfmask "+nativeMarkMask+" --ctmask "+nativeMarkMask)
	for _, s := range sessions {
		lines = append(lines, "-A SF_MARK -m mark --mark "+markMatch(s)+" -j RETURN")
	}
	lines = append(lines, "-A SF_MARK -m mark ! --mark 0/"+nativeMarkMask+" -j DROP", "-A SF_MARK -m conntrack ! --ctstate NEW -j RETURN")
	selected := sessions
	if policy == "primary" && len(selected) > 1 {
		selected = selected[:1]
	}
	remaining := 0
	for _, s := range selected {
		if policy == "balanced" {
			remaining += s.Weight
		} else {
			remaining++
		}
	}
	for i, s := range selected {
		selector := ""
		weight := 1
		if policy == "balanced" {
			weight = s.Weight
		}
		if i < len(selected)-1 {
			if policy == "round_robin" {
				selector = fmt.Sprintf(" -m statistic --mode nth --every %d --packet 0", len(selected)-i)
			} else {
				selector = fmt.Sprintf(" -m statistic --mode random --probability %.11f", float64(weight)/float64(remaining))
			}
		}
		lines = append(lines, fmt.Sprintf("-A SF_MARK -m mark --mark 0/%s%s -j MARK --set-xmark %s", nativeMarkMask, selector, markMatch(s)))
		remaining -= weight
	}
	if len(selected) == 0 {
		lines = append(lines, "-A SF_MARK -j DROP")
	} else {
		lines = append(lines, "-A SF_MARK -j CONNMARK --save-mark --nfmask "+nativeMarkMask+" --ctmask "+nativeMarkMask)
	}
	return strings.Join(append(lines, "COMMIT", ""), "\n")
}
func iptablesDNSHijack(subnet, campusServer string, passthrough []passthroughMark) string {
	lines := []string{"*nat", "-F SF_DNS", "-A SF_DNS -d " + subnet + " -j RETURN"}
	if ip := net.ParseIP(strings.TrimSpace(campusServer)); ip != nil && ip.To4() != nil {
		lines = append(lines, "-A SF_DNS -d "+ip.To4().String()+"/32 -j RETURN")
	}
	lines = append(lines,
		"-A SF_DNS -d 127.0.0.0/8 -j RETURN",
		"-A SF_DNS -d 198.18.0.0/15 -j RETURN",
	)
	for _, pm := range passthrough {
		lines = append(lines, "-A SF_DNS -m mark --mark "+pm.iptablesExpr()+" -j RETURN")
	}
	lines = append(lines,
		"-A SF_DNS -p udp --dport 53 -j REDIRECT --to-ports 53",
		"-A SF_DNS -p tcp --dport 53 -j REDIRECT --to-ports 53",
		"COMMIT", "",
	)
	return strings.Join(lines, "\n")
}

func (n *NetworkManager) iptables(sessions []Session, policy, lan, subnet string, extraExcluded []string, passthrough []passthroughMark) error {
	for _, v := range [][2]string{{"mangle", "SF_MARK"}, {"nat", "SF_NAT"}} {
		del := []string{"iptables", "-w", "-t", v[0], "-X", v[1]}
		if !n.Owner.has(del) {
			if _, e := Run("iptables", "-w", "-t", v[0], "-S", v[1]); e == nil {
				return errors.New("native chain exists without ownership")
			}
		}
		if e := n.Owner.own("firewall", []string{"iptables", "-w", "-t", v[0], "-N", v[1]}, del); e != nil {
			return e
		}
	}
	nat := []string{"*nat", "-F SF_NAT"}
	all := append([]Session{}, sessions...)
	for _, old := range n.Owner.Log.Sessions {
		found := false
		for _, s := range all {
			if s.Interface == old.Interface {
				found = true
			}
		}
		if !found {
			all = append(all, old)
		}
	}
	for _, s := range all {
		nat = append(nat, "-A SF_NAT -o "+s.Interface+" -m mark --mark "+markMatch(s)+" -j MASQUERADE")
		for _, cidr := range campusNATNetworks {
			nat = append(nat, "-A SF_NAT -d "+cidr+" -o "+s.Interface+" -m mark --mark 0/"+nativeMarkMask+" -j MASQUERADE")
		}
	}
	if _, e := RunInput(strings.Join(append(nat, "COMMIT", ""), "\n"), "iptables-restore", "--noflush"); e != nil {
		return e
	}
	if _, e := RunInput(iptablesClassifierWithOptions(sessions, policy, subnet, extraExcluded, passthrough), "iptables-restore", "--noflush"); e != nil {
		return e
	}
	for _, v := range []struct {
		table, chain string
		args         []string
	}{{"nat", "POSTROUTING", []string{"-s", subnet, "-m", "comment", "--comment", "srunfusion:owned", "-j", "SF_NAT"}}, {"mangle", "PREROUTING", []string{"-i", lan, "-s", subnet, "-m", "comment", "--comment", "srunfusion:owned", "-j", "SF_MARK"}}} {
		a := append([]string{"iptables", "-w", "-t", v.table, "-A", v.chain}, v.args...)
		d := append([]string{"iptables", "-w", "-t", v.table, "-D", v.chain}, v.args...)
		if e := n.Owner.own("firewall", a, d); e != nil {
			return e
		}
	}
	if boolean(n.Config.DNS, "hijack_lan_dns", false) {
		delChain := []string{"iptables", "-w", "-t", "nat", "-X", "SF_DNS"}
		if !n.Owner.has(delChain) {
			if _, e := Run("iptables", "-w", "-t", "nat", "-S", "SF_DNS"); e == nil {
				return errors.New("native DNS hijack chain exists without ownership")
			}
		}
		if e := n.Owner.own("dns_hijack", []string{"iptables", "-w", "-t", "nat", "-N", "SF_DNS"}, delChain); e != nil {
			return e
		}
		campusServer := text(n.Config.DNS, "campus_server", "10.1.1.1")
		if _, e := RunInput(iptablesDNSHijack(subnet, campusServer, passthrough), "iptables-restore", "--noflush"); e != nil {
			return e
		}
		jumpArgs := []string{"-i", lan, "-s", subnet, "-m", "comment", "--comment", "srunfusion:owned", "-j", "SF_DNS"}
		addJump := append([]string{"iptables", "-w", "-t", "nat", "-A", "PREROUTING"}, jumpArgs...)
		delJump := append([]string{"iptables", "-w", "-t", "nat", "-D", "PREROUTING"}, jumpArgs...)
		if e := n.Owner.own("dns_hijack", addJump, delJump); e != nil {
			return e
		}
	} else {
		if e := n.Owner.remove("dns_hijack"); e != nil {
			return e
		}
	}
	for _, s := range sessions {
		for _, direction := range []string{"-i", "-o"} {
			args := []string{direction, s.Interface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "srunfusion:owned", "-j", "TCPMSS", "--clamp-mss-to-pmtu"}
			a := append([]string{"iptables", "-w", "-t", "mangle", "-A", "FORWARD"}, args...)
			d := append([]string{"iptables", "-w", "-t", "mangle", "-D", "FORWARD"}, args...)
			if e := n.Owner.own("mss:"+s.ID, a, d); e != nil {
				return e
			}
		}
		for _, args := range [][]string{{"-i", lan, "-o", s.Interface, "-s", subnet, "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED"}, {"-i", s.Interface, "-o", lan, "-d", subnet, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED"}} {
			args = append(args, "-m", "comment", "--comment", "srunfusion:owned", "-j", "ACCEPT")
			a := append([]string{"iptables", "-w", "-t", "filter", "-I", "FORWARD", "1"}, args...)
			d := append([]string{"iptables", "-w", "-t", "filter", "-D", "FORWARD"}, args...)
			if e := n.Owner.own("forward:"+s.ID, a, d); e != nil {
				return e
			}
		}
	}
	return nil
}
func nftClassifier(sessions []Session, policy, lan, subnet string) string {
	return nftClassifierWithOptions(sessions, policy, lan, subnet, nil, nil)
}

func nftClassifierWithOptions(sessions []Session, policy, lan, subnet string, extraExcluded []string, passthrough []passthroughMark) string {
	var b strings.Builder
	selected := sessions
	if policy == "primary" && len(selected) > 1 {
		selected = selected[:1]
	}
	for i, s := range selected {
		mark := markFor(s)
		fmt.Fprintf(&b, "add chain inet srunfusion mark_%d\n", i)
		fmt.Fprintf(&b, "add rule inet srunfusion mark_%d meta mark set meta mark & 0xff00ffff | %s\n", i, mark)
		fmt.Fprintf(&b, "add rule inet srunfusion mark_%d ct mark set ct mark & 0xff00ffff | %s\n", i, mark)
	}
	b.WriteString("add chain inet srunfusion classify\n")
	allExcluded := append([]string{subnet}, excludedIPv4...)
	allExcluded = append(allExcluded, extraExcluded...)
	seenCIDR := map[string]bool{}
	for _, cidr := range allExcluded {
		if seenCIDR[cidr] {
			continue
		}
		seenCIDR[cidr] = true
		fmt.Fprintf(&b, "add rule inet srunfusion classify ip daddr %s return\n", cidr)
	}
	for _, pm := range passthrough {
		fmt.Fprintf(&b, "add rule inet srunfusion classify %s return\n", pm.nftExpr())
	}
	for _, s := range sessions {
		mark := markFor(s)
		fmt.Fprintf(&b, "add rule inet srunfusion classify ct mark & 0x00ff0000 == %s meta mark set meta mark & 0xff00ffff | %s return\n", mark, mark)
	}
	b.WriteString("add rule inet srunfusion classify ct mark & 0x00ff0000 != 0 drop\nadd rule inet srunfusion classify ct state != new return\n")
	if len(selected) == 0 {
		b.WriteString("add rule inet srunfusion classify drop\n")
	} else {
		total := 0
		for _, s := range selected {
			if policy == "balanced" {
				total += s.Weight
			} else {
				total++
			}
		}
		mode := "random"
		if policy == "round_robin" {
			mode = "inc"
		}
		fmt.Fprintf(&b, "add rule inet srunfusion classify numgen %s mod %d vmap { ", mode, total)
		offset := 0
		for i, s := range selected {
			if i > 0 {
				b.WriteString(", ")
			}
			w := 1
			if policy == "balanced" {
				w = s.Weight
			}
			if w == 1 {
				fmt.Fprintf(&b, "%d : jump mark_%d", offset, i)
			} else {
				fmt.Fprintf(&b, "%d-%d : jump mark_%d", offset, offset+w-1, i)
			}
			offset += w
		}
		b.WriteString(" }\n")
	}
	fmt.Fprintf(&b, "add chain inet srunfusion prerouting { type filter hook prerouting priority mangle; policy accept; }\nadd rule inet srunfusion prerouting iifname %q ip saddr %s jump classify\n", lan, subnet)
	return b.String()
}
func (n *NetworkManager) nft(sessions []Session, policy, lan, subnet string, extraExcluded []string, passthrough []passthroughMark) error {
	del := []string{"nft", "delete", "table", "inet", "srunfusion"}
	owned := n.Owner.has(del)
	if !owned {
		if _, e := Run("nft", "list", "table", "inet", "srunfusion"); e == nil {
			return errors.New("native nft table exists without ownership")
		}
	}
	script := ""
	if owned {
		script = "add table inet srunfusion\ndelete table inet srunfusion\n"
	}
	script += "add table inet srunfusion\n" + nftClassifierWithOptions(sessions, policy, lan, subnet, extraExcluded, passthrough)
	script += "add chain inet srunfusion postrouting { type nat hook postrouting priority srcnat; policy accept; }\nadd chain inet srunfusion mss { type filter hook forward priority mangle; policy accept; }\n"
	if boolean(n.Config.DNS, "hijack_lan_dns", false) {
		script += "add chain inet srunfusion dns_hijack { type nat hook prerouting priority dstnat + 5; policy accept; }\n"
		script += fmt.Sprintf("add rule inet srunfusion dns_hijack iifname != %q return\n", lan)
		script += fmt.Sprintf("add rule inet srunfusion dns_hijack ip saddr != %s return\n", subnet)
		script += fmt.Sprintf("add rule inet srunfusion dns_hijack ip daddr %s return\n", subnet)
		if ip := net.ParseIP(strings.TrimSpace(text(n.Config.DNS, "campus_server", "10.1.1.1"))); ip != nil && ip.To4() != nil {
			script += fmt.Sprintf("add rule inet srunfusion dns_hijack ip daddr %s/32 return\n", ip.To4().String())
		}
		script += "add rule inet srunfusion dns_hijack ip daddr 127.0.0.0/8 return\n"
		script += "add rule inet srunfusion dns_hijack ip daddr 198.18.0.0/15 return\n"
		for _, pm := range passthrough {
			script += fmt.Sprintf("add rule inet srunfusion dns_hijack %s return\n", pm.nftExpr())
		}
		script += "add rule inet srunfusion dns_hijack meta l4proto { udp, tcp } th dport 53 redirect to :53\n"
	}
	for _, s := range sessions {
		script += fmt.Sprintf("add rule inet srunfusion postrouting ip saddr %s oifname %q meta mark & 0x00ff0000 == %s masquerade\n", subnet, s.Interface, markFor(s))
		for _, cidr := range campusNATNetworks {
			script += fmt.Sprintf("add rule inet srunfusion postrouting ip saddr %s ip daddr %s oifname %q meta mark & 0x00ff0000 == 0 masquerade\n", subnet, cidr, s.Interface)
		}
		for _, pair := range [][2]string{{lan, s.Interface}, {s.Interface, lan}} {
			script += fmt.Sprintf("add rule inet srunfusion mss iifname %q oifname %q meta nfproto ipv4 tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu\n", pair[0], pair[1])
		}
	}
	if _, e := RunInput(script, "nft", "-f", "-"); e != nil {
		return e
	}
	if !owned {
		n.Owner.Log.Resources = append(n.Owner.Log.Resources, ownedResource{"firewall", del})
		if e := n.Owner.save(); e != nil {
			return e
		}
	}
	// fw4 drops unzoned PPP interfaces; insert only owned, exact LAN/PPP grants.
	if _, e := Run("nft", "list", "chain", "inet", "fw4", "forward"); e == nil {
		for _, s := range sessions {
			for direction, rule := range []string{fmt.Sprintf("iifname %q oifname %q ip saddr %s ct state { new, established, related } accept", lan, s.Interface, subnet), fmt.Sprintf("iifname %q oifname %q ip daddr %s ct state { established, related } accept", s.Interface, lan, subnet)} {
				if e := nftOwnedForward(&n.Owner, "forward:"+s.ID+":"+strconv.Itoa(direction), rule); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
func nftOwnedForward(owner *resourceOwner, group, rule string) error {
	comment := "srunfusion:" + group + ":" + hashBytes([]byte(rule))[:16]
	raw, e := Run("nft", "-a", "list", "chain", "inet", "fw4", "forward")
	if e != nil {
		return e
	}
	find := func(out string) string {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, strconv.Quote(comment)) {
				m := regexp.MustCompile(`# handle ([0-9]+)`).FindStringSubmatch(line)
				if m != nil {
					return m[1]
				}
			}
		}
		return ""
	}
	handle := find(raw)
	if handle == "" {
		// Replace a changed owned grant in this direction; a same-length new
		// subnet or interface must neither reuse nor leave the old permission.
		if e = owner.remove(group); e != nil {
			return e
		}
		if _, e = RunInput("insert rule inet fw4 forward "+rule+" comment "+strconv.Quote(comment)+"\n", "nft", "-f", "-"); e != nil {
			return e
		}
		raw, e = Run("nft", "-a", "list", "chain", "inet", "fw4", "forward")
		if e != nil {
			return e
		}
		handle = find(raw)
		if handle == "" {
			return errors.New("nft forwarding ownership handle unavailable")
		}
	}
	del := []string{"nft", "delete", "rule", "inet", "fw4", "forward", "handle", handle}
	if !owner.has(del) {
		owner.Log.Resources = append(owner.Log.Resources, ownedResource{group, del})
		return owner.save()
	}
	return nil
}
func (n *NetworkManager) Apply(rows []Session, full bool) (M, error) {
	if full && !boolean(n.Config.Routing, "enabled", false) {
		return nil, errors.New("enable native LAN routing explicitly")
	}
	policy := text(n.Config.Routing, "policy", "balanced")
	if !validPolicy(policy) {
		return nil, errors.New("unknown load balancing policy")
	}
	lan := text(n.Config.Routing, "lan_interface", "br-lan")
	subnet := text(n.Config.Routing, "lan_network", "192.168.6.0/24")
	if !interfaceName.MatchString(lan) {
		return nil, errors.New("invalid LAN interface")
	}
	if _, _, e := net.ParseCIDR(subnet); e != nil {
		return nil, e
	}
	extraExcluded, e := parseExtraExcludedCIDRs(n.Config.Routing)
	if e != nil {
		return nil, e
	}
	passthrough, e := parsePassthroughMarks(n.Config.Routing)
	if e != nil {
		return nil, e
	}
	sessions, e := activeSessions(rows)
	if e != nil {
		return nil, e
	}
	backend, e := networkBackend(n.Config.Routing)
	if e != nil {
		return nil, e
	}
	if n.Owner.Log.Backend != "" && n.Owner.Log.Backend != backend {
		return nil, errors.New("clean native resources before changing firewall backend")
	}
	if e = n.preflight(sessions, full); e != nil {
		return nil, e
	}
	old := n.Owner.Log.Sessions
	keepID := map[string]bool{}
	for _, s := range sessions {
		keepID[s.ID] = true
	}
	for _, p := range old {
		if keepID[p.ID] {
			continue
		}
		for _, s := range sessions {
			if s.Interface == p.Interface {
				for _, group := range []string{"source:", "mark:", "forward:", "mss:"} {
					if e = n.Owner.remove(group + p.ID); e != nil {
						return nil, e
					}
				}
				break
			}
		}
	}
	for _, s := range sessions {
		for _, p := range old {
			if p.ID == s.ID && (p.IPv4 != s.IPv4 || p.Peer != s.Peer || p.Interface != s.Interface) {
				if e = n.Owner.remove("source:" + p.ID); e != nil {
					return nil, e
				}
				if e = n.Owner.remove("mark:" + p.ID); e != nil {
					return nil, e
				}
				for _, group := range []string{"forward:", "mss:"} {
					if e = n.Owner.remove(group + p.ID); e != nil {
						return nil, e
					}
				}
			}
		}
		if e = n.source(s, full); e != nil {
			return nil, e
		}
	}
	if full {
		if backend == "nft" {
			e = n.nft(sessions, policy, lan, subnet, extraExcluded, passthrough)
		} else {
			e = n.iptables(sessions, policy, lan, subnet, extraExcluded, passthrough)
		}
	} else {
		e = n.Owner.remove("firewall")
		if e == nil {
			e = n.Owner.remove("dns_hijack")
		}
	}
	if e != nil {
		return nil, e
	}
	keep := map[string]bool{}
	for _, s := range sessions {
		keep[s.ID] = true
	}
	for _, p := range old {
		if !keep[p.ID] {
			for _, g := range []string{"source:", "mark:", "forward:", "mss:"} {
				if e = n.Owner.remove(g + p.ID); e != nil {
					return nil, e
				}
			}
		}
	}
	if !full {
		for _, s := range sessions {
			for _, g := range []string{"mark:", "forward:", "mss:"} {
				if e = n.Owner.remove(g + s.ID); e != nil {
					return nil, e
				}
			}
		}
	}
	n.Owner.Log.Sessions = sessions
	n.Owner.Log.Backend = backend
	if e = n.Owner.save(); e != nil {
		return nil, e
	}
	ids := []string{}
	for _, s := range sessions {
		ids = append(ids, s.ID)
	}
	return M{"state": "applied", "active": ids, "load_balance": full, "policy": policy, "backend": backend}, nil
}
func (n *NetworkManager) FirewallIntact() bool {
	hasFirewall := false
	for _, r := range n.Owner.Log.Resources {
		if r.Group == "firewall" || r.Group == "dns_hijack" || strings.HasPrefix(r.Group, "forward:") || strings.HasPrefix(r.Group, "mss:") {
			hasFirewall = true
			break
		}
	}
	if !hasFirewall {
		return true
	}
	if n.Owner.Log.Backend == "nft" {
		if _, err := Run("nft", "list", "table", "inet", "srunfusion"); err != nil {
			return false
		}
		var forwardRaw string
		forwardLoaded := false
		for _, r := range n.Owner.Log.Resources {
			if len(r.Delete) >= 8 && r.Delete[0] == "nft" && r.Delete[2] == "rule" && r.Delete[4] == "fw4" && r.Delete[5] == "forward" {
				if !forwardLoaded {
					raw, err := Run("nft", "-a", "list", "chain", "inet", "fw4", "forward")
					if err != nil {
						return false
					}
					forwardRaw = raw
					forwardLoaded = true
				}
				if !strings.Contains(forwardRaw, `"srunfusion:`+r.Group+":") {
					return false
				}
			}
		}
		return true
	}
	for _, r := range n.Owner.Log.Resources {
		if len(r.Delete) > 0 && (r.Delete[0] == "iptables" || r.Delete[0] == "ip6tables") {
			if !resourcePresentInKernel(r.Delete) {
				return false
			}
		}
	}
	return true
}

var (
	firewallProcRoot = "/proc"
	signalFirewallFn = signalFirewallReconcile
)

// ReconcileFirewallSignal wakes a live SrunFusion daemon via SIGUSR1 so it
// restores any firewall rules wiped by an external firewall reload without
// touching PPPoE sessions or other plugins' chains.
func ReconcileFirewallSignal(runtime string) M {
	var status M
	if err := ReadJSON(filepath.Join(runtime, "status.json"), &status); err != nil {
		return M{"state": "not_running"}
	}
	pid := int(number(status, "pid", 0))
	if pid <= 1 {
		return M{"state": "not_running"}
	}
	cmdlineBytes, err := os.ReadFile(filepath.Join(firewallProcRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return M{"state": "not_running", "pid": pid}
	}
	cmdline := strings.ToLower(strings.ReplaceAll(string(cmdlineBytes), "\x00", " "))
	if !strings.Contains(cmdline, "srunfusion") {
		return M{"state": "not_running", "pid": pid}
	}
	if err := signalFirewallFn(pid); err != nil {
		return M{"state": "error", "pid": pid, "error": err.Error()}
	}
	return M{"state": "signaled", "pid": pid}
}

func (n *NetworkManager) Cleanup() error {
	if e := n.Owner.remove(""); e != nil {
		return e
	}
	n.Owner.Log = resourceLog{}
	if e := n.Owner.save(); e != nil {
		return e
	}
	return nil
}

// Keep JSON decoding available to the IPv6/DNS ownership helpers without shell tools.
func decodeObject(raw string) M { var value M; _ = json.Unmarshal([]byte(raw), &value); return value }
func removeOwnedFile(path string) error {
	e := os.Remove(path)
	if os.IsNotExist(e) {
		return nil
	}
	return e
}
