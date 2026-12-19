package main

import (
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
)

const (
	openclashBeginMarker = "# BEGIN SRUNFUSION MANAGED"
	openclashEndMarker   = "# END SRUNFUSION MANAGED"
	defaultOpenClashDir  = "/etc/openclash/custom"
)

type openclashFileOwner struct {
	Existed bool   `json:"existed"`
	LastSHA string `json:"last_sha256"`
	Mode    uint32 `json:"mode,omitempty"`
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
	openclashDomainValRe    = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	openclashFwmarkLineRe   = regexp.MustCompile(`fwmark\s+(0x[0-9a-f]+|[0-9]+)(?:/(0x[0-9a-f]+|[0-9]+))?`)
	openclashOverwriteRubyRe = regexp.MustCompile(`(?:ruby\.sh|ruby_edit|ruby_delete|write_ruby_part)`)
	openclashTopExitRe      = regexp.MustCompile(`^exit(?:\s+([0-9]+))?(?:\s*#.*)?$`)
	openclashTopExit0Re     = regexp.MustCompile(`^exit\s+0(?:\s*#.*)?$`)
	shellSyntaxCheck        = defaultShellSyntaxCheck
)

func defaultShellSyntaxCheck(path string) error {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		return nil
	}
	out, err := exec.Command(shPath, "-n", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("shell syntax validation failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func atomicCheckedFile(path string, data []byte, mode os.FileMode, validate func(string) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	temp := path + ".native-new"
	if err := os.WriteFile(temp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(temp, mode); err != nil {
		_ = os.Remove(temp)
		return err
	}
	if validate != nil {
		if err := validate(temp); err != nil {
			_ = os.Remove(temp)
			return err
		}
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return nil
}

func renderOpenClashOverwriteScript(existing, campusServer string, enforceBootstrap, stripGeositeCN bool) (string, error) {
	cleaned, _, err := stripManagedBlock(existing)
	if err != nil {
		return "", err
	}
	if !openclashOverwriteRubyRe.MatchString(cleaned) {
		return "", errors.New("openclash_custom_overwrite.sh does not appear to be an OpenClash ruby overwrite script")
	}
	if !enforceBootstrap && !stripGeositeCN {
		return cleaned, nil
	}
	if enforceBootstrap && net.ParseIP(strings.TrimSpace(campusServer)) == nil {
		return "", errors.New("invalid campus DNS server")
	}
	campusServer = strings.TrimSpace(campusServer)

	rubyParts := []string{"sf_val['dns'] = {} unless sf_val['dns'].is_a?(Hash)"}
	if enforceBootstrap {
		rubyParts = append(rubyParts,
			fmt.Sprintf("sf_val['dns']['default-nameserver'] = ['%s']", campusServer),
			fmt.Sprintf("sf_val['dns']['proxy-server-nameserver'] = ['%s']", campusServer),
		)
	}
	if stripGeositeCN {
		rubyParts = append(rubyParts, "_f = sf_val['dns']['fake-ip-filter']; _f.delete('geosite:cn') if _f.is_a?(Array)")
	}
	rubyExpr := strings.Join(rubyParts, "; ")

	blockLines := []string{
		openclashBeginMarker,
		`if [ -n "${CONFIG_FILE:-$1}" ]; then`,
		`	_sf_cfg="${CONFIG_FILE:-$1}"`,
		fmt.Sprintf(`	_sf_rb="%s"`, rubyExpr),
		`	if command -v write_ruby_part >/dev/null 2>&1; then`,
		`		write_ruby_part "threads.each(&:join); threads.clear; yaml_file_path='$_sf_cfg'; if Value.is_a?(Hash); sf_val = Value; $_sf_rb; end; nil"`,
		`	elif command -v ruby >/dev/null 2>&1; then`,
		`		ruby -ryaml -e "p = ARGV[0]; sf_val = YAML.load_file(p); sf_val = {} unless sf_val.is_a?(Hash); $_sf_rb; File.open(p, 'w') { |f| YAML.dump(sf_val, f) }" "$_sf_cfg"`,
		`	fi`,
		`fi`,
		openclashEndMarker,
	}

	rawLines := strings.Split(strings.TrimSuffix(cleaned, "\n"), "\n")
	exitIdxs := []int{}
	for i, line := range rawLines {
		if line != strings.TrimLeft(line, " \t") {
			continue
		}
		if openclashTopExitRe.MatchString(line) {
			exitIdxs = append(exitIdxs, i)
		}
	}
	if len(exitIdxs) > 0 {
		lastIdx := exitIdxs[len(exitIdxs)-1]
		if len(exitIdxs) > 1 || !openclashTopExit0Re.MatchString(rawLines[lastIdx]) {
			return "", errors.New("openclash_custom_overwrite.sh contains an earlier or non-zero top-level exit; refusing to insert managed block")
		}
		result := make([]string, 0, len(rawLines)+len(blockLines))
		result = append(result, rawLines[:lastIdx]...)
		result = append(result, blockLines...)
		result = append(result, rawLines[lastIdx:]...)
		return strings.Join(result, "\n") + "\n", nil
	}
	result := append(rawLines, blockLines...)
	return strings.Join(result, "\n") + "\n", nil
}

func renderOpenClashFirewallRulesScript(existing string) (string, error) {
	cleaned, _, err := stripManagedBlock(existing)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(cleaned) == "" {
		cleaned = "#!/bin/sh\nexit 0\n"
	}
	blockLines := []string{
		openclashBeginMarker,
		`for _sf_ipver in -4 -6; do`,
		`	ip $_sf_ipver rule show 2>/dev/null | while IFS= read -r _sf_line; do`,
		`		case "$_sf_line" in`,
		`			*"fwmark 0x162 lookup 354"*)`,
		`				_sf_pref="${_sf_line%%:*}"`,
		`				ip $_sf_ipver rule del pref "$_sf_pref" fwmark 0x162 lookup 354 2>/dev/null || ip $_sf_ipver rule del fwmark 0x162 lookup 354 2>/dev/null || true`,
		`				if ! ip $_sf_ipver rule show 2>/dev/null | grep -Fq "fwmark 0x162/0xffff lookup 354"; then`,
		`					ip $_sf_ipver rule add pref "${_sf_pref:-12009}" fwmark 0x162/0xffff lookup 354 2>/dev/null || ip $_sf_ipver rule add pref 12009 fwmark 0x162/0xffff lookup 354 2>/dev/null || true`,
		`				fi`,
		`				;;`,
		`		esac`,
		`	done`,
		`done`,
		openclashEndMarker,
	}
	rawLines := strings.Split(strings.TrimSuffix(cleaned, "\n"), "\n")
	exitIdxs := []int{}
	for i, line := range rawLines {
		if line != strings.TrimLeft(line, " \t") {
			continue
		}
		if openclashTopExitRe.MatchString(line) {
			exitIdxs = append(exitIdxs, i)
		}
	}
	if len(exitIdxs) > 0 {
		lastIdx := exitIdxs[len(exitIdxs)-1]
		if len(exitIdxs) > 1 || !openclashTopExit0Re.MatchString(rawLines[lastIdx]) {
			return "", errors.New("openclash_custom_firewall_rules.sh contains an earlier or non-zero top-level exit; refusing to insert managed block")
		}
		result := make([]string, 0, len(rawLines)+len(blockLines))
		result = append(result, rawLines[:lastIdx]...)
		result = append(result, blockLines...)
		result = append(result, rawLines[lastIdx:]...)
		return strings.Join(result, "\n") + "\n", nil
	}
	result := append(rawLines, blockLines...)
	return strings.Join(result, "\n") + "\n", nil
}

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
	if !owner.Existed && (trimmed == "" || trimmed == "rules:" || trimmed == "#!/bin/sh\nexit 0") {
		if err := removeOwnedFile(path); err != nil {
			return false, err
		}
		return true, nil
	}
	mode := os.FileMode(0644)
	if owner.Mode != 0 {
		mode = os.FileMode(owner.Mode)
	}
	var validator func(string) error
	if strings.HasSuffix(path, ".sh") {
		validator = shellSyntaxCheck
	}
	if err := atomicCheckedFile(path, []byte(cleaned), mode, validator); err != nil {
		return false, err
	}
	return true, nil
}

func ApplyOpenClash(c *Config, runtime string) (M, error) {
	syncLists := boolean(c.DNS, "openclash_sync", false)
	syncOverwrite := boolean(c.DNS, "openclash_overwrite_sync", false)
	if !syncLists && !syncOverwrite {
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
	enforceBootstrap := boolean(c.DNS, "openclash_enforce_bootstrap_dns", true)
	stripGeositeCN := boolean(c.DNS, "openclash_strip_geosite_cn", false)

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
	overwritePath := filepath.Join(customDir, "openclash_custom_overwrite.sh")
	firewallRulesPath := filepath.Join(customDir, "openclash_custom_firewall_rules.sh")

	type filePlan struct {
		path     string
		content  string
		existed  bool
		changed  bool
		mode     os.FileMode
		validate func(string) error
	}
	plans := []filePlan{}

	prepareFile := func(path string, mode os.FileMode, mustExist bool, validate func(string) error, render func(string) (string, error)) error {
		existed := Exists(path)
		if mustExist && !existed {
			return fmt.Errorf("%s not found; refusing to create overwrite script from scratch", filepath.Base(path))
		}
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
			path:     path,
			content:  rendered,
			existed:  existed,
			changed:  !existed || rendered != existing,
			mode:     mode,
			validate: validate,
		})
		return nil
	}

	if syncLists {
		if err := prepareFile(policyPath, 0644, false, nil, func(existing string) (string, error) {
			return renderOpenClashNamePolicy(existing, domains, campusServer, eduFallback)
		}); err != nil {
			return nil, err
		}
		if err := prepareFile(fakePath, 0644, false, nil, func(existing string) (string, error) {
			return renderOpenClashFakeFilter(existing, domains, eduFallback)
		}); err != nil {
			return nil, err
		}
		if directRules {
			extraCIDRs, _ := parseExtraExcludedCIDRs(c.Routing)
			if err := prepareFile(rulesPath, 0644, false, nil, func(existing string) (string, error) {
				return renderOpenClashDirectRules(existing, domains, campusServer, eduFallback, extraCIDRs...)
			}); err != nil {
				return nil, err
			}
		}
	}
	if syncOverwrite {
		if err := prepareFile(overwritePath, 0755, true, shellSyntaxCheck, func(existing string) (string, error) {
			return renderOpenClashOverwriteScript(existing, campusServer, enforceBootstrap, stripGeositeCN)
		}); err != nil {
			return nil, err
		}
	}
	if syncLists || (syncOverwrite && Exists(firewallRulesPath)) {
		if err := prepareFile(firewallRulesPath, 0755, false, shellSyntaxCheck, func(existing string) (string, error) {
			return renderOpenClashFirewallRulesScript(existing)
		}); err != nil {
			return nil, err
		}
	}

	changed := false
	wantedFiles := map[string]bool{}
	for _, p := range plans {
		wantedFiles[p.path] = true
		if _, tracked := journal.Files[p.path]; !tracked {
			journal.Files[p.path] = openclashFileOwner{Existed: p.existed, Mode: uint32(p.mode)}
		} else {
			owner := journal.Files[p.path]
			owner.Mode = uint32(p.mode)
			journal.Files[p.path] = owner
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

	wantUCI := [][2]string{}
	if syncLists {
		wantUCI = append(wantUCI,
			[2]string{"custom_name_policy", "1"},
			[2]string{"custom_fakeip_filter", "1"},
		)
		if directRules {
			wantUCI = append(wantUCI, [2]string{"enable_custom_clash_rules", "1"})
		}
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
			if err := atomicCheckedFile(p.path, []byte(p.content), p.mode, p.validate); err != nil {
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
		"state":                 "applied",
		"changed":               changed,
		"reload_required":       changed,
		"direct_rules":          syncLists && directRules,
		"edu_fallback":          syncLists && eduFallback,
		"overwrite_sync":        syncOverwrite,
		"enforce_bootstrap_dns": syncOverwrite && enforceBootstrap,
		"strip_geosite_cn":      syncOverwrite && stripGeositeCN,
		"files":                 managedFiles,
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

func detectOpenClashPublicDNSServers(rawUCI, campusServer string) []string {
	result := []string{}
	seen := map[string]bool{}
	inDNS := false
	enabled := true
	ip := ""
	flush := func() {
		if inDNS && enabled && ip != "" && ip != campusServer && ip != "127.0.0.1" && ip != "::1" && !seen[ip] {
			seen[ip] = true
			result = append(result, ip)
		}
		inDNS = false
		enabled = true
		ip = ""
	}
	for _, line := range strings.Split(rawUCI, "\n") {
		words := uciWords(strings.TrimSpace(line))
		if len(words) == 0 {
			continue
		}
		if words[0] == "config" {
			flush()
			if len(words) >= 2 && words[1] == "dns_servers" {
				inDNS = true
			}
			continue
		}
		if inDNS && words[0] == "option" && len(words) >= 3 {
			switch words[1] {
			case "enabled":
				enabled = words[2] != "0"
			case "ip":
				ip = strings.TrimSpace(words[2])
			}
		}
	}
	flush()
	sort.Strings(result)
	return result
}

func detectExternalDnsmasqConflicts(snippetDir, campusServer string) []string {
	entries, err := os.ReadDir(snippetDir)
	if err != nil {
		return []string{}
	}
	conflicts := []string{}
	seen := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".conf") || name == "srunfusion-dns.conf" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(snippetDir, name))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "server=") {
				continue
			}
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "server="))
			if val == "" || strings.HasPrefix(val, "/") {
				continue
			}
			host := strings.SplitN(val, "#", 2)[0]
			if host == "127.0.0.1" || host == "::1" || host == campusServer {
				continue
			}
			item := name + ": server=" + val
			if !seen[item] {
				seen[item] = true
				conflicts = append(conflicts, item)
			}
		}
	}
	sort.Strings(conflicts)
	return conflicts
}

func uciPackageEnabled(rawUCI string, optionNames ...string) bool {
	for _, line := range strings.Split(rawUCI, "\n") {
		words := uciWords(strings.TrimSpace(line))
		if len(words) < 3 || words[0] != "option" {
			continue
		}
		for _, opt := range optionNames {
			if words[1] == opt {
				v := strings.ToLower(strings.TrimSpace(words[2]))
				if v != "" && v != "0" && v != "nil" && v != "false" && v != "off" {
					return true
				}
			}
		}
	}
	return false
}

// InspectOpenClash performs read-only coexistence diagnostics without modifying
// any OpenClash, dnsmasq, TurboACC, or proxy plugin configuration.
func InspectOpenClash(c *Config) M {
	_, campusOnly, _ := dnsEffectiveServers(c.DNS)
	campusServer := strings.TrimSpace(text(c.DNS, "campus_server", "10.1.1.1"))
	customDir := openclashCustomDir(c.DNS)
	overwritePath := filepath.Join(customDir, "openclash_custom_overwrite.sh")
	overwriteExists := Exists(overwritePath)
	overwriteSynced := false
	if overwriteExists {
		if raw, err := os.ReadFile(overwritePath); err == nil {
			overwriteSynced = strings.Contains(string(raw), openclashBeginMarker)
		}
	}
	fwRulesPath := filepath.Join(customDir, "openclash_custom_firewall_rules.sh")
	fwRulesSynced := false
	if Exists(fwRulesPath) {
		if raw, err := os.ReadFile(fwRulesPath); err == nil {
			fwRulesSynced = strings.Contains(string(raw), openclashBeginMarker)
		}
	}
	overwriteSyncEnabled := boolean(c.DNS, "openclash_overwrite_sync", false)
	enforceBootstrapDNS := boolean(c.DNS, "openclash_enforce_bootstrap_dns", true)
	bootstrapMitigated := overwriteSyncEnabled && enforceBootstrapDNS && overwriteSynced

	report := M{
		"installed":                 false,
		"sync_enabled":              boolean(c.DNS, "openclash_sync", false),
		"direct_rules_enabled":      boolean(c.DNS, "openclash_direct_rules", true),
		"edu_fallback_enabled":      boolean(c.DNS, "openclash_edu_fallback", false),
		"overwrite_sync_enabled":    overwriteSyncEnabled,
		"enforce_bootstrap_dns":     enforceBootstrapDNS,
		"bootstrap_dns_mitigated":   bootstrapMitigated,
		"strip_geosite_cn":          boolean(c.DNS, "openclash_strip_geosite_cn", false),
		"overwrite_exists":          overwriteExists,
		"overwrite_synced":          overwriteSynced,
		"firewall_rules_synced":     fwRulesSynced,
		"campus_only":               campusOnly,
		"custom_name_policy":        "",
		"custom_fakeip_filter":      "",
		"enable_custom_clash_rules": "",
		"enable_meta_sniffer":       "",
		"openclash_public_dns":      []string{},
		"dnsmasq_conflicts":         []string{},
		"turboacc_dns_caching":      false,
		"other_dns_plugins":         []string{},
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
			pubDNS := detectOpenClashPublicDNSServers(rawUCI, campusServer)
			report["openclash_public_dns"] = pubDNS
			if len(pubDNS) > 0 && !bootstrapMitigated {
				warnings = append(warnings, "OpenClash @dns_servers 存在启用的外部公共 DNS（"+strings.Join(pubDNS, ", ")+"），校园网可能阻断或超时；建议关闭或启用终态覆写锁定 Bootstrap DNS")
			}
			if boolean(c.DNS, "enabled", false) && !campusOnly {
				warnings = append(warnings, "检测到 OpenClash：建议开启“仅校内域名分流（campus_only）”，避免与代理 DNS 抢答")
			}
			if sniffer != "1" {
				if boolean(c.DNS, "openclash_strip_geosite_cn", false) {
					warnings = append(warnings, "已勾选移除 geosite:cn，但 OpenClash 未开启 enable_meta_sniffer=1，强烈建议开启域名嗅探防止国内流量误走代理")
				} else {
					warnings = append(warnings, "建议在 OpenClash 中开启域名嗅探（enable_meta_sniffer=1）提升 Fake-IP / 直连分流准确度")
				}
			}
		}
	}

	snippetDir := text(c.DNS, "snippet_dir", "")
	if snippetDir == "" {
		if discovered := discoverLoadedSnippetDir(); discovered != "" {
			snippetDir = discovered
		} else {
			snippetDir = "/tmp/dnsmasq.d"
		}
	}
	dnsmasqConflicts := detectExternalDnsmasqConflicts(snippetDir, campusServer)
	report["dnsmasq_conflicts"] = dnsmasqConflicts
	if len(dnsmasqConflicts) > 0 {
		warnings = append(warnings, "dnsmasq 片段目录存在其他全局上游（"+strings.Join(dnsmasqConflicts, "；")+"），可能引发校园网超时或 DNS 抢答污染")
	}

	if rawTurbo, err := Run("uci", "-q", "export", "turboacc"); err == nil && uciPackageEnabled(rawTurbo, "dns_caching") {
		report["turboacc_dns_caching"] = true
		warnings = append(warnings, "检测到 TurboACC 已开启 dns_caching（pdnsd/上游缓存），校园网下易写入不可达公网 DNS，建议关闭")
	}

	otherPlugins := []string{}
	for _, spec := range []struct {
		pkg  string
		opts []string
	}{
		{"mosdns", []string{"enabled"}},
		{"shadowsocksr", []string{"global_server"}},
		{"passwall", []string{"enabled"}},
		{"passwall2", []string{"enabled"}},
	} {
		if rawPkg, err := Run("uci", "-q", "export", spec.pkg); err == nil && uciPackageEnabled(rawPkg, spec.opts...) {
			otherPlugins = append(otherPlugins, spec.pkg)
		}
	}
	report["other_dns_plugins"] = otherPlugins
	if len(otherPlugins) > 0 {
		warnings = append(warnings, "检测到其他已启用的代理/DNS 插件（"+strings.Join(otherPlugins, ", ")+"），请避免多套插件同时接管 dnsmasq 或 :53 端口")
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
