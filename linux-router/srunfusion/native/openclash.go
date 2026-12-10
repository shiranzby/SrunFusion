package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	openclashBeginMarker = "# BEGIN SRUNFUSION MANAGED"
	openclashEndMarker   = "# END SRUNFUSION MANAGED"
	defaultOpenClashDir  = "/etc/openclash/custom"
)

type openclashFileOwner struct {
	Existed bool   `json:"existed"`
	LastSHA string `json:"last_sha256"`
}

type openclashJournal struct {
	Version      int                           `json:"version"`
	CustomDir    string                        `json:"custom_dir"`
	Section      string                        `json:"section"`
	Files        map[string]openclashFileOwner `json:"files,omitempty"`
	UCIOld       map[string]*uciValue          `json:"uci_old,omitempty"`
	UCIOwned     map[string]string             `json:"uci_owned,omitempty"`
	UCIRestoring map[string]bool               `json:"uci_restoring,omitempty"`
}

var (
	openclashPolicyKeyRe  = regexp.MustCompile(`^\s*['"]?([^'":#\s]+)['"]?\s*:`)
	openclashRulesHdrRe   = regexp.MustCompile(`^rules:\s*(?:#.*)?$`)
	openclashTopKeyRe     = regexp.MustCompile(`^[A-Za-z0-9_-]+\s*:`)
	openclashRuleItemRe   = regexp.MustCompile(`^(\s*)-\s*(.+?)\s*$`)
	openclashDomainValRe  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	openclashFwmarkLineRe = regexp.MustCompile(`fwmark\s+(0x[0-9a-f]+|[0-9]+)(?:/(0x[0-9a-f]+|[0-9]+))?`)
)

func openclashValidatedCampus(options M) (string, []string, error) {
	server := strings.TrimSpace(text(options, "campus_server", "10.1.1.1"))
	if net.ParseIP(server) == nil {
		return "", nil, errors.New("invalid campus DNS server")
	}
	rawDomains := stringList(options["campus_domains"])
	if len(rawDomains) == 0 {
		rawDomains = []string{"nchu.edu.cn"}
	}
	domains := []string{}
	seen := map[string]bool{}
	for _, domain := range rawDomains {
		domain = strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
		if !openclashDomainValRe.MatchString(domain) {
			return "", nil, errors.New("invalid campus DNS domain")
		}
		if !seen[domain] {
			seen[domain] = true
			domains = append(domains, domain)
		}
	}
	return server, domains, nil
}

func stripManagedBlock(content string) (string, bool, error) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	if normalized == "" {
		return "", false, nil
	}
	lines := strings.Split(normalized, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	out := make([]string, 0, len(lines))
	inBlock := false
	hadBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == openclashBeginMarker {
			if inBlock {
				return "", false, errors.New("malformed SrunFusion managed block: nested begin marker")
			}
			if hadBlock {
				return "", false, errors.New("malformed SrunFusion managed block: duplicate managed block")
			}
			inBlock = true
			hadBlock = true
			continue
		}
		if trimmed == openclashEndMarker {
			if !inBlock {
				return "", false, errors.New("malformed SrunFusion managed block: unexpected end marker")
			}
			inBlock = false
			continue
		}
		if !inBlock {
			out = append(out, line)
		}
	}
	if inBlock {
		return "", false, errors.New("malformed SrunFusion managed block: missing end marker")
	}
	if len(out) == 0 {
		return "", hadBlock, nil
	}
	return strings.Join(out, "\n") + "\n", hadBlock, nil
}

func renderOpenClashNamePolicy(existing string, domains []string, campusServer string, eduFallback bool) (string, error) {
	cleaned, _, err := stripManagedBlock(existing)
	if err != nil {
		return "", err
	}
	existingKeys := map[string]bool{}
	for _, line := range strings.Split(cleaned, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := openclashPolicyKeyRe.FindStringSubmatch(line); m != nil {
			existingKeys[strings.ToLower(m[1])] = true
		}
	}
	type pair struct{ k, v string }
	candidates := []pair{
		{"*.lan", "127.0.0.1:53"},
		{"*.local", "127.0.0.1:53"},
	}
	for _, domain := range domains {
		candidates = append(candidates, pair{"+." + domain, campusServer})
	}
	if eduFallback {
		candidates = append(candidates, pair{"+.edu.cn", campusServer})
	}
	seen := map[string]bool{}
	managed := []string{}
	for _, item := range candidates {
		keyLower := strings.ToLower(item.k)
		if seen[keyLower] || existingKeys[keyLower] {
			continue
		}
		seen[keyLower] = true
		managed = append(managed, fmt.Sprintf("'%s': '%s'", item.k, item.v))
	}
	if len(managed) == 0 {
		return cleaned, nil
	}
	block := openclashBeginMarker + "\n" + strings.Join(managed, "\n") + "\n" + openclashEndMarker + "\n"
	if cleaned == "" {
		return block, nil
	}
	if !strings.HasSuffix(cleaned, "\n") {
		cleaned += "\n"
	}
	return cleaned + block, nil
}

func normalizeFakeFilterToken(line string) string {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return ""
	}
	if strings.HasPrefix(s, "- ") {
		s = strings.TrimSpace(s[2:])
	}
	if idx := strings.Index(s, " #"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	s = strings.Trim(s, `"'`)
	return strings.ToLower(strings.TrimSpace(s))
}

func renderOpenClashFakeFilter(existing string, domains []string, eduFallback bool) (string, error) {
	cleaned, _, err := stripManagedBlock(existing)
	if err != nil {
		return "", err
	}
	existingSet := map[string]bool{}
	for _, line := range strings.Split(cleaned, "\n") {
		if tok := normalizeFakeFilterToken(line); tok != "" {
			existingSet[tok] = true
		}
	}
	candidates := make([]string, 0, len(domains)+1)
	for _, domain := range domains {
		candidates = append(candidates, "+."+domain)
	}
	if eduFallback {
		candidates = append(candidates, "+.edu.cn")
	}
	seen := map[string]bool{}
	managed := []string{}
	for _, item := range candidates {
		lower := strings.ToLower(item)
		if seen[lower] || existingSet[lower] {
			continue
		}
		seen[lower] = true
		managed = append(managed, item)
	}
	if len(managed) == 0 {
		return cleaned, nil
	}
	block := openclashBeginMarker + "\n" + strings.Join(managed, "\n") + "\n" + openclashEndMarker + "\n"
	if cleaned == "" {
		return block, nil
	}
	if !strings.HasSuffix(cleaned, "\n") {
		cleaned += "\n"
	}
	return cleaned + block, nil
}

func renderOpenClashDirectRules(existing string, domains []string, campusServer string, eduFallback bool, extraCIDRs ...string) (string, error) {
	cleaned, _, err := stripManagedBlock(existing)
	if err != nil {
		return "", err
	}
	candidates := make([]string, 0, len(domains)+len(extraCIDRs)+2)
	for _, domain := range domains {
		candidates = append(candidates, "DOMAIN-SUFFIX,"+domain+",DIRECT")
	}
	if eduFallback {
		candidates = append(candidates, "DOMAIN-SUFFIX,edu.cn,DIRECT")
	}
	ip := net.ParseIP(campusServer)
	if ip != nil && ip.To4() != nil {
		candidates = append(candidates, "IP-CIDR,"+ip.To4().String()+"/32,DIRECT,no-resolve")
	} else if ip != nil {
		candidates = append(candidates, "IP-CIDR6,"+ip.String()+"/128,DIRECT,no-resolve")
	}
	for _, cidr := range extraCIDRs {
		if parsedIP, network, perr := net.ParseCIDR(strings.TrimSpace(cidr)); perr == nil && parsedIP.To4() != nil {
			candidates = append(candidates, "IP-CIDR,"+network.String()+",DIRECT,no-resolve")
		}
	}

	if strings.TrimSpace(cleaned) == "" {
		seen := map[string]bool{}
		lines := []string{"rules:", openclashBeginMarker}
		for _, rule := range candidates {
			low := strings.ToLower(rule)
			if !seen[low] {
				seen[low] = true
				lines = append(lines, "- "+rule)
			}
		}
		lines = append(lines, openclashEndMarker)
		return strings.Join(lines, "\n") + "\n", nil
	}

	rawLines := strings.Split(strings.TrimSuffix(cleaned, "\n"), "\n")
	rulesIdx := -1
	for i, line := range rawLines {
		if openclashRulesHdrRe.MatchString(line) {
			rulesIdx = i
			break
		}
	}
	if rulesIdx < 0 {
		return "", errors.New("openclash_custom_rules.list has no top-level rules: section")
	}

	indent := ""
	indentSet := false
	existingRules := map[string]bool{}
	for i := rulesIdx + 1; i < len(rawLines); i++ {
		line := rawLines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if openclashTopKeyRe.MatchString(line) {
			break
		}
		if m := openclashRuleItemRe.FindStringSubmatch(line); m != nil {
			if !indentSet {
				indent = m[1]
				indentSet = true
			}
			ruleText := m[2]
			if idx := strings.Index(ruleText, " #"); idx >= 0 {
				ruleText = strings.TrimSpace(ruleText[:idx])
			}
			ruleText = strings.Trim(ruleText, `"'`)
			existingRules[strings.ToLower(strings.TrimSpace(ruleText))] = true
		}
	}

	seen := map[string]bool{}
	managed := []string{}
	for _, rule := range candidates {
		low := strings.ToLower(rule)
		if seen[low] || existingRules[low] {
			continue
		}
		seen[low] = true
		managed = append(managed, indent+"- "+rule)
	}
	if len(managed) == 0 {
		return cleaned, nil
	}

	block := make([]string, 0, len(managed)+2)
	block = append(block, indent+openclashBeginMarker)
	block = append(block, managed...)
	block = append(block, indent+openclashEndMarker)

	result := make([]string, 0, len(rawLines)+len(block))
	result = append(result, rawLines[:rulesIdx+1]...)
	result = append(result, block...)
	result = append(result, rawLines[rulesIdx+1:]...)
	return strings.Join(result, "\n") + "\n", nil
}

func openclashConfigSection(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		words := uciWords(strings.TrimSpace(line))
		if len(words) >= 3 && words[0] == "config" && words[1] == "openclash" {
			return words[2]
		}
	}
	return ""
}

func openclashCustomDir(options M) string {
	if dir := strings.TrimSpace(text(options, "openclash_dir", "")); dir != "" {
		return filepath.Clean(dir)
	}
	return defaultOpenClashDir
}

func shouldRestoreOpenClashUCI(journal *openclashJournal, key string, current *uciValue, owned string, old *uciValue) bool {
	if journal.UCIRestoring[key] {
		return !uciMatchesValue(current, old)
	}
	return current != nil && !current.List && len(current.Values) == 1 && current.Values[0] == owned
}

func applyOpenClashUCIRestore(journal *openclashJournal, journalPath, key string, old *uciValue) error {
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
				if journal.UCIRestoring == nil {
					journal.UCIRestoring = map[string]bool{}
				}
				journal.UCIRestoring[key] = true
				_ = WriteJSON(journalPath, journal)
				return e
			}
		}
	}
	delete(journal.UCIRestoring, key)
	return nil
}

func cleanupOpenClashFile(path string, owner openclashFileOwner) (bool, error) {
	rawBytes, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	cleaned, hadBlock, err := stripManagedBlock(string(rawBytes))
	if err != nil {
		return false, err
	}
	if !hadBlock {
		return false, nil
	}
	trimmed := strings.TrimSpace(cleaned)
	if !owner.Existed && (trimmed == "" || trimmed == "rules:") {
		if err := removeOwnedFile(path); err != nil {
			return false, err
		}
		return true, nil
	}
	if err := atomicNetworkFile(path, []byte(cleaned), 0644); err != nil {
		return false, err
	}
	return true, nil
}

func ApplyOpenClash(c *Config, runtime string) (M, error) {
	if !boolean(c.DNS, "openclash_sync", false) {
		if err := CleanupOpenClash(c, runtime); err != nil {
			return nil, err
		}
		return M{"state": "disabled"}, nil
	}

	rawUCI, err := Run("uci", "-q", "export", "openclash")
	if err != nil {
		return M{"state": "not_installed"}, nil
	}
	section := openclashConfigSection(rawUCI)
	if section == "" {
		return M{"state": "not_installed"}, nil
	}
	customDir := openclashCustomDir(c.DNS)
	if !Exists(customDir) && customDir == defaultOpenClashDir {
		return M{"state": "not_installed"}, nil
	}

	campusServer, domains, err := openclashValidatedCampus(c.DNS)
	if err != nil {
		return nil, err
	}
	eduFallback := boolean(c.DNS, "openclash_edu_fallback", false)
	directRules := boolean(c.DNS, "openclash_direct_rules", true)

	journalPath := filepath.Join(runtime, "openclash.json")
	journal := openclashJournal{
		Version:      1,
		CustomDir:    customDir,
		Section:      section,
		Files:        map[string]openclashFileOwner{},
		UCIOld:       map[string]*uciValue{},
		UCIOwned:     map[string]string{},
		UCIRestoring: map[string]bool{},
	}
	var prev openclashJournal
	if ReadJSON(journalPath, &prev) == nil && prev.Version == 1 {
		if prev.Files != nil {
			journal.Files = prev.Files
		}
		if prev.UCIOld != nil {
			journal.UCIOld = prev.UCIOld
		}
		if prev.UCIOwned != nil {
			journal.UCIOwned = prev.UCIOwned
		}
		if prev.UCIRestoring != nil {
			journal.UCIRestoring = prev.UCIRestoring
		}
	}

	policyPath := filepath.Join(customDir, "openclash_custom_domain_dns_policy.list")
	fakePath := filepath.Join(customDir, "openclash_custom_fake_filter.list")
	rulesPath := filepath.Join(customDir, "openclash_custom_rules.list")

	type filePlan struct {
		path    string
		content string
		existed bool
		changed bool
	}
	plans := []filePlan{}

	prepareFile := func(path string, render func(string) (string, error)) error {
		existed := Exists(path)
		existing := ""
		if existed {
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				return rerr
			}
			existing = string(b)
		}
		rendered, rerr := render(existing)
		if rerr != nil {
			return rerr
		}
		plans = append(plans, filePlan{
			path:    path,
			content: rendered,
			existed: existed,
			changed: !existed || rendered != existing,
		})
		return nil
	}

	if err := prepareFile(policyPath, func(existing string) (string, error) {
		return renderOpenClashNamePolicy(existing, domains, campusServer, eduFallback)
	}); err != nil {
		return nil, err
	}
	if err := prepareFile(fakePath, func(existing string) (string, error) {
		return renderOpenClashFakeFilter(existing, domains, eduFallback)
	}); err != nil {
		return nil, err
	}
	if directRules {
		extraCIDRs, _ := parseExtraExcludedCIDRs(c.Routing)
		if err := prepareFile(rulesPath, func(existing string) (string, error) {
			return renderOpenClashDirectRules(existing, domains, campusServer, eduFallback, extraCIDRs...)
		}); err != nil {
			return nil, err
		}
	}

	changed := false
	wantedFiles := map[string]bool{}
	for _, p := range plans {
		wantedFiles[p.path] = true
		if _, tracked := journal.Files[p.path]; !tracked {
			journal.Files[p.path] = openclashFileOwner{Existed: p.existed}
		}
	}
	for path, owner := range journal.Files {
		if wantedFiles[path] {
			continue
		}
		removedChange, cerr := cleanupOpenClashFile(path, owner)
		if cerr != nil {
			return nil, cerr
		}
		if removedChange {
			changed = true
		}
		delete(journal.Files, path)
	}

	wantUCI := [][2]string{
		{"custom_name_policy", "1"},
		{"custom_fakeip_filter", "1"},
	}
	if directRules {
		wantUCI = append(wantUCI, [2]string{"enable_custom_clash_rules", "1"})
	}
	wantMap := map[string]string{}
	for _, pair := range wantUCI {
		wantMap["openclash."+section+"."+pair[0]] = pair[1]
	}

	uciMutated := false
	staleKeys := []string{}
	for key := range journal.UCIOwned {
		if _, ok := wantMap[key]; !ok {
			staleKeys = append(staleKeys, key)
		}
	}
	sort.Strings(staleKeys)
	for _, key := range staleKeys {
		parts := strings.SplitN(key, ".", 3)
		if len(parts) == 3 && parts[0] == "openclash" {
			current := uciSnapshot(rawUCI, parts[1], parts[2])
			if shouldRestoreOpenClashUCI(&journal, key, current, journal.UCIOwned[key], journal.UCIOld[key]) {
				if err := applyOpenClashUCIRestore(&journal, journalPath, key, journal.UCIOld[key]); err != nil {
					return nil, err
				}
				uciMutated = true
			}
		}
		delete(journal.UCIOld, key)
		delete(journal.UCIOwned, key)
		delete(journal.UCIRestoring, key)
	}

	toSet := [][2]string{}
	for _, pair := range wantUCI {
		key := "openclash." + section + "." + pair[0]
		current := uciSnapshot(rawUCI, section, pair[0])
		if _, ok := journal.UCIOld[key]; !ok {
			journal.UCIOld[key] = current
		}
		journal.UCIOwned[key] = pair[1]
		if current == nil || current.List || len(current.Values) != 1 || current.Values[0] != pair[1] {
			toSet = append(toSet, pair)
		}
	}

	// Persist journal before mutating external files/UCI so a mid-flight crash remains cleanly recoverable.
	if err := WriteJSON(journalPath, journal); err != nil {
		return nil, err
	}

	for _, p := range plans {
		if p.changed {
			if err := atomicNetworkFile(p.path, []byte(p.content), 0644); err != nil {
				return nil, err
			}
			changed = true
		}
		owner := journal.Files[p.path]
		owner.LastSHA = hashBytes([]byte(p.content))
		journal.Files[p.path] = owner
	}
	for _, pair := range toSet {
		if _, err := Run("uci", "set", "openclash."+section+"."+pair[0]+"="+pair[1]); err != nil {
			return nil, err
		}
		uciMutated = true
	}
	if uciMutated {
		if _, err := Run("uci", "commit", "openclash"); err != nil {
			return nil, err
		}
		changed = true
	}
	if err := WriteJSON(journalPath, journal); err != nil {
		return nil, err
	}

	managedFiles := make([]string, 0, len(plans))
	for _, p := range plans {
		managedFiles = append(managedFiles, p.path)
	}
	return M{
		"state":           "applied",
		"changed":         changed,
		"reload_required": changed,
		"direct_rules":    directRules,
		"edu_fallback":    eduFallback,
		"files":           managedFiles,
	}, nil
}

func CleanupOpenClash(c *Config, runtime string) error {
	journalPath := filepath.Join(runtime, "openclash.json")
	var journal openclashJournal
	if err := ReadJSON(journalPath, &journal); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	fileKeys := make([]string, 0, len(journal.Files))
	for path := range journal.Files {
		fileKeys = append(fileKeys, path)
	}
	sort.Strings(fileKeys)
	for _, path := range fileKeys {
		if _, err := cleanupOpenClashFile(path, journal.Files[path]); err != nil {
			return err
		}
		delete(journal.Files, path)
	}

	if len(journal.UCIOwned) > 0 || len(journal.UCIRestoring) > 0 {
		rawUCI, err := Run("uci", "-q", "export", "openclash")
		if err == nil {
			keys := make([]string, 0, len(journal.UCIOwned))
			for key := range journal.UCIOwned {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			uciMutated := false
			for _, key := range keys {
				parts := strings.SplitN(key, ".", 3)
				if len(parts) == 3 && parts[0] == "openclash" {
					current := uciSnapshot(rawUCI, parts[1], parts[2])
					if shouldRestoreOpenClashUCI(&journal, key, current, journal.UCIOwned[key], journal.UCIOld[key]) {
						if err := applyOpenClashUCIRestore(&journal, journalPath, key, journal.UCIOld[key]); err != nil {
							return err
						}
						uciMutated = true
					}
				}
				delete(journal.UCIOld, key)
				delete(journal.UCIOwned, key)
				delete(journal.UCIRestoring, key)
			}
			if uciMutated {
				if _, err := Run("uci", "commit", "openclash"); err != nil {
					return err
				}
			}
		} else {
			journal.UCIOld = nil
			journal.UCIOwned = nil
			journal.UCIRestoring = nil
		}
	}
	return removeOwnedFile(journalPath)
}

var openclashOwnRuleRe = regexp.MustCompile(`^(11[0-2][0-9]{2}|13[0-2][0-9]{2}):.*\bfwmark\s+(?:0x[0-9a-f]+|[0-9]+)/0x0*ff0000\b.*\blookup\s+(17[1-3][0-9]{2}|18[1-3][0-9]{2})\b`)

func detectFwmarkConflicts(rules string) []string {
	conflicts := []string{}
	for _, line := range strings.Split(rules, "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if openclashOwnRuleRe.MatchString(lower) {
			continue
		}
		m := openclashFwmarkLineRe.FindStringSubmatch(lower)
		if m == nil {
			continue
		}
		mask := uint64(0xffffffff)
		if m[2] != "" {
			mask, _ = strconv.ParseUint(m[2], 0, 32)
		}
		if mask&0x00ff0000 != 0 {
			conflicts = append(conflicts, trimmed)
		}
	}
	return conflicts
}

// InspectOpenClash performs read-only coexistence diagnostics without modifying
// any OpenClash configuration or init script.
func InspectOpenClash(c *Config) M {
	_, campusOnly, _ := dnsEffectiveServers(c.DNS)
	report := M{
		"installed":                 false,
		"sync_enabled":              boolean(c.DNS, "openclash_sync", false),
		"direct_rules_enabled":      boolean(c.DNS, "openclash_direct_rules", true),
		"edu_fallback_enabled":      boolean(c.DNS, "openclash_edu_fallback", false),
		"campus_only":               campusOnly,
		"custom_name_policy":        "",
		"custom_fakeip_filter":      "",
		"enable_custom_clash_rules": "",
		"enable_meta_sniffer":       "",
		"fwmark_conflicts":          []string{},
		"warnings":                  []string{},
	}
	warnings := []string{}
	if rawUCI, err := Run("uci", "-q", "export", "openclash"); err == nil {
		if section := openclashConfigSection(rawUCI); section != "" {
			report["installed"] = true
			readOpt := func(opt string) string {
				v := uciSnapshot(rawUCI, section, opt)
				if v != nil && len(v.Values) > 0 {
					return v.Values[0]
				}
				return ""
			}
			cnp := readOpt("custom_name_policy")
			cff := readOpt("custom_fakeip_filter")
			ecr := readOpt("enable_custom_clash_rules")
			sniffer := readOpt("enable_meta_sniffer")
			report["custom_name_policy"] = cnp
			report["custom_fakeip_filter"] = cff
			report["enable_custom_clash_rules"] = ecr
			report["enable_meta_sniffer"] = sniffer
			if boolean(c.DNS, "enabled", false) && !campusOnly {
				warnings = append(warnings, "检测到 OpenClash：建议开启“仅校内域名分流（campus_only）”，避免与代理 DNS 抢答")
			}
			if sniffer != "1" {
				warnings = append(warnings, "建议在 OpenClash 中开启域名嗅探（enable_meta_sniffer=1）提升 Fake-IP / 直连分流准确度")
			}
		}
	}
	if rules, err := Run("ip", "-4", "rule", "show"); err == nil {
		conflicts := detectFwmarkConflicts(rules)
		report["fwmark_conflicts"] = conflicts
		if len(conflicts) > 0 {
			warnings = append(warnings, "检测到与 0x00ff0000 重叠的 fwmark 规则，请确认外部代理掩码限定为 /0xffff")
		}
	}
	report["warnings"] = warnings
	return report
}
