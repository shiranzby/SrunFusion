package main

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type fakeOpenClashUCI struct {
	installed bool
	section   string
	values    map[string]string
	extraUCI  string
	packages  map[string]string
	commits   int
	rulesOut  string
}

func (f *fakeOpenClashUCI) export() string {
	var b strings.Builder
	b.WriteString("package openclash\n\n")
	b.WriteString("config openclash '" + f.section + "'\n")
	keys := make([]string, 0, len(f.values))
	for k := range f.values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString("\toption " + k + " '" + f.values[k] + "'\n")
	}
	if f.extraUCI != "" {
		b.WriteString("\n")
		b.WriteString(f.extraUCI)
		if !strings.HasSuffix(f.extraUCI, "\n") {
			b.WriteString("\n")
		}
	}
	return b.String()
}

func (f *fakeOpenClashUCI) install(t *testing.T) {
	t.Helper()
	prev := RunCommand
	RunCommand = func(args []string, input string) (string, error) {
		key := strings.Join(args, " ")
		if key == "uci -q export openclash" {
			if !f.installed {
				return "", errors.New("uci: Entry not found")
			}
			return f.export(), nil
		}
		if len(args) == 4 && args[0] == "uci" && args[1] == "-q" && args[2] == "export" {
			if body, ok := f.packages[args[3]]; ok {
				return body, nil
			}
			return "", errors.New("uci: Entry not found")
		}
		if len(args) == 3 && args[0] == "uci" && args[1] == "set" {
			k, v, ok := strings.Cut(args[2], "=")
			if ok && strings.HasPrefix(k, "openclash."+f.section+".") {
				f.values[strings.TrimPrefix(k, "openclash."+f.section+".")] = v
				return "", nil
			}
		}
		if len(args) == 3 && args[0] == "uci" && args[1] == "-q" && args[2] == "delete" {
			return "", nil
		}
		if len(args) == 4 && args[0] == "uci" && args[1] == "-q" && args[2] == "delete" {
			k := args[3]
			if strings.HasPrefix(k, "openclash."+f.section+".") {
				delete(f.values, strings.TrimPrefix(k, "openclash."+f.section+"."))
			}
			return "", nil
		}
		if key == "uci commit openclash" {
			f.commits++
			return "", nil
		}
		if key == "ip -4 rule show" {
			return f.rulesOut, nil
		}
		return "", nil
	}
	t.Cleanup(func() { RunCommand = prev })
}

func TestOpenClashDisabledOrNotInstalledNeverTouchesFilesOrUCI(t *testing.T) {
	customDir := t.TempDir()
	runtime := filepath.Join(t.TempDir(), "run")
	fake := &fakeOpenClashUCI{installed: true, section: "config", values: map[string]string{"custom_name_policy": "0"}}
	fake.install(t)

	c := DefaultConfig()
	c.DNS["openclash_sync"] = false
	c.DNS["openclash_dir"] = customDir
	res, err := ApplyOpenClash(c, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if text(res, "state", "") != "disabled" || fake.commits != 0 {
		t.Fatalf("unexpected disabled apply: %+v commits=%d", res, fake.commits)
	}
	entries, _ := os.ReadDir(customDir)
	if len(entries) != 0 {
		t.Fatalf("disabled sync created files: %v", entries)
	}

	fake.installed = false
	c.DNS["openclash_sync"] = true
	res, err = ApplyOpenClash(c, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if text(res, "state", "") != "not_installed" || fake.commits != 0 {
		t.Fatalf("unexpected not_installed apply: %+v commits=%d", res, fake.commits)
	}
}

func TestOpenClashSyncIdempotentPreservesUserEntriesAndRollsBackCleanly(t *testing.T) {
	customDir := t.TempDir()
	runtime := filepath.Join(t.TempDir(), "run")
	fake := &fakeOpenClashUCI{
		installed: true,
		section:   "config",
		values: map[string]string{
			"custom_name_policy":        "0",
			"custom_fakeip_filter":      "0",
			"enable_custom_clash_rules": "0",
			"enable_meta_sniffer":       "1",
		},
	}
	fake.install(t)

	policyPath := filepath.Join(customDir, "openclash_custom_domain_dns_policy.list")
	fakePath := filepath.Join(customDir, "openclash_custom_fake_filter.list")
	rulesPath := filepath.Join(customDir, "openclash_custom_rules.list")

	if err := os.WriteFile(policyPath, []byte("# user policy\n'*.lan': '192.168.1.1:53'\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakePath, []byte("*.lan\n+.custom.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesPath, []byte("script:\nrules:\n  - DOMAIN-SUFFIX,user.example,DIRECT\n"), 0644); err != nil {
		t.Fatal(err)
	}

	c := DefaultConfig()
	c.Routing["extra_excluded_cidrs"] = []string{"100.35.0.0/16"}
	c.DNS = M{
		"enabled":                true,
		"campus_only":            true,
		"campus_enabled":         true,
		"campus_server":          "10.1.1.1",
		"campus_domains":         []string{"nchu.edu.cn", "campus.local"},
		"openclash_sync":         true,
		"openclash_direct_rules": true,
		"openclash_edu_fallback": true,
		"openclash_dir":          customDir,
	}

	res, err := ApplyOpenClash(c, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if text(res, "state", "") != "applied" || !boolean(res, "changed", false) || fake.commits != 1 {
		t.Fatalf("unexpected first apply: %+v commits=%d", res, fake.commits)
	}

	policyRaw, _ := os.ReadFile(policyPath)
	policyText := string(policyRaw)
	if strings.Count(policyText, "'*.lan':") != 1 {
		t.Fatalf("duplicate *.lan key in nameserver-policy:\n%s", policyText)
	}
	for _, want := range []string{"'*.local': '127.0.0.1:53'", "'+.nchu.edu.cn': '10.1.1.1'", "'+.campus.local': '10.1.1.1'", "'+.edu.cn': '10.1.1.1'"} {
		if !strings.Contains(policyText, want) {
			t.Fatalf("missing %s in policy:\n%s", want, policyText)
		}
	}

	fakeRaw, _ := os.ReadFile(fakePath)
	fakeText := string(fakeRaw)
	if !strings.Contains(fakeText, "+.custom.example\n") || !strings.Contains(fakeText, "+.nchu.edu.cn\n") || !strings.Contains(fakeText, "+.edu.cn\n") {
		t.Fatalf("unexpected fake filter:\n%s", fakeText)
	}

	rulesRaw, _ := os.ReadFile(rulesPath)
	rulesText := string(rulesRaw)
	for _, want := range []string{"  - DOMAIN-SUFFIX,nchu.edu.cn,DIRECT\n", "  - DOMAIN-SUFFIX,campus.local,DIRECT\n", "  - DOMAIN-SUFFIX,edu.cn,DIRECT\n", "  - IP-CIDR,10.1.1.1/32,DIRECT,no-resolve\n", "  - IP-CIDR,100.35.0.0/16,DIRECT,no-resolve\n", "  - DOMAIN-SUFFIX,user.example,DIRECT\n"} {
		if !strings.Contains(rulesText, want) {
			t.Fatalf("missing indented rule %q in:\n%s", want, rulesText)
		}
	}
	if fake.values["custom_name_policy"] != "1" || fake.values["custom_fakeip_filter"] != "1" || fake.values["enable_custom_clash_rules"] != "1" {
		t.Fatalf("UCI values not set: %+v", fake.values)
	}

	// Second apply must be strictly idempotent (no file/UCI rewrite).
	res2, err := ApplyOpenClash(c, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if boolean(res2, "changed", true) || fake.commits != 1 {
		t.Fatalf("second apply was not idempotent: %+v commits=%d", res2, fake.commits)
	}

	// Disabling direct rules rolls back only custom_rules + enable_custom_clash_rules.
	c.DNS["openclash_direct_rules"] = false
	if _, err := ApplyOpenClash(c, runtime); err != nil {
		t.Fatal(err)
	}
	rulesAfter, _ := os.ReadFile(rulesPath)
	if strings.Contains(string(rulesAfter), openclashBeginMarker) || !strings.Contains(string(rulesAfter), "user.example") {
		t.Fatalf("direct rules rollback failed:\n%s", string(rulesAfter))
	}
	if fake.values["enable_custom_clash_rules"] != "0" || fake.values["custom_name_policy"] != "1" {
		t.Fatalf("unexpected partial UCI rollback: %+v", fake.values)
	}

	// External edit to non-managed content + external UCI change must be preserved on cleanup.
	if err := os.WriteFile(policyPath, []byte(policyText+"# extra user note\n"), 0644); err != nil {
		t.Fatal(err)
	}
	fake.values["custom_fakeip_filter"] = "custom_external"
	if err := CleanupOpenClash(c, runtime); err != nil {
		t.Fatal(err)
	}
	policyCleaned, _ := os.ReadFile(policyPath)
	if strings.Contains(string(policyCleaned), openclashBeginMarker) || !strings.Contains(string(policyCleaned), "# extra user note") || !strings.Contains(string(policyCleaned), "'*.lan': '192.168.1.1:53'") {
		t.Fatalf("cleanup damaged user policy:\n%s", string(policyCleaned))
	}
	if fake.values["custom_name_policy"] != "0" || fake.values["custom_fakeip_filter"] != "custom_external" {
		t.Fatalf("CAS UCI cleanup failed: %+v", fake.values)
	}
	if Exists(filepath.Join(runtime, "openclash.json")) {
		t.Fatal("openclash.json journal left behind")
	}
}

func TestOpenClashNewlyCreatedFilesRemovedOnRollback(t *testing.T) {
	customDir := t.TempDir()
	runtime := filepath.Join(t.TempDir(), "run")
	fake := &fakeOpenClashUCI{installed: true, section: "config", values: map[string]string{}}
	fake.install(t)

	c := DefaultConfig()
	c.Routing["extra_excluded_cidrs"] = []string{"100.35.0.0/16"}
	c.DNS = M{"enabled": false, "openclash_sync": true, "openclash_dir": customDir}
	res, err := ApplyDNS(c, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if text(res, "state", "") != "preserved" || text(object(res["openclash"]), "state", "") != "applied" {
		t.Fatalf("ApplyDNS should sync OpenClash even when dnsmasq is preserved: %+v", res)
	}
	if err := CleanupDNS(c, runtime); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(customDir)
	if len(entries) != 0 {
		t.Fatalf("newly created OpenClash files left behind after rollback: %v", entries)
	}
	if _, exists := fake.values["custom_name_policy"]; exists {
		t.Fatalf("UCI key not deleted on rollback when originally absent: %+v", fake.values)
	}
}

func TestOpenClashRejectsMalformedMarkersWithoutMutation(t *testing.T) {
	customDir := t.TempDir()
	runtime := filepath.Join(t.TempDir(), "run")
	fake := &fakeOpenClashUCI{installed: true, section: "config", values: map[string]string{}}
	fake.install(t)

	policyPath := filepath.Join(customDir, "openclash_custom_domain_dns_policy.list")
	broken := "# BEGIN SRUNFUSION MANAGED\n'+.nchu.edu.cn': '10.1.1.1'\n"
	if err := os.WriteFile(policyPath, []byte(broken), 0644); err != nil {
		t.Fatal(err)
	}
	c := DefaultConfig()
	c.Routing["extra_excluded_cidrs"] = []string{"100.35.0.0/16"}
	c.DNS = M{"enabled": false, "openclash_sync": true, "openclash_dir": customDir}
	if _, err := ApplyOpenClash(c, runtime); err == nil {
		t.Fatal("malformed managed block was accepted")
	}
	after, _ := os.ReadFile(policyPath)
	if string(after) != broken || fake.commits != 0 {
		t.Fatal("malformed file or UCI mutated on error")
	}
}

func TestOpenClashInspectDetectsConflictsAndSkipsOwnRules(t *testing.T) {
	fake := &fakeOpenClashUCI{
		installed: true,
		section:   "config",
		values: map[string]string{
			"custom_name_policy":  "1",
			"enable_meta_sniffer": "0",
		},
		rulesOut: "13010: from all fwmark 0xb0000/0xff0000 lookup 18110\n32765: from all fwmark 0x162 lookup 354\n32766: from all fwmark 0x163/0xffff lookup 355\n",
	}
	fake.install(t)

	c := DefaultConfig()
	c.DNS["enabled"] = true
	c.DNS["campus_only"] = false
	report := InspectOpenClash(c)
	if !boolean(report, "installed", false) {
		t.Fatalf("expected installed=true: %+v", report)
	}
	conflicts := stringList(report["fwmark_conflicts"])
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "fwmark 0x162 lookup 354") {
		t.Fatalf("unexpected fwmark conflicts (own/masked rules must be ignored): %+v", conflicts)
	}
	warnings := strings.Join(stringList(report["warnings"]), "\n")
	if !strings.Contains(warnings, "campus_only") || !strings.Contains(warnings, "enable_meta_sniffer") || !strings.Contains(warnings, "/0xffff") {
		t.Fatalf("missing expected coexistence warnings: %s", warnings)
	}
}

func TestOpenClashOverwriteSyncIdempotentPreservesUserLinesAndRollsBack(t *testing.T) {
	customDir := t.TempDir()
	runtime := filepath.Join(t.TempDir(), "run")
	fake := &fakeOpenClashUCI{
		installed: true,
		section:   "config",
		values:    map[string]string{"enable_meta_sniffer": "1"},
	}
	fake.install(t)

	prevCheck := shellSyntaxCheck
	checks := 0
	shellSyntaxCheck = func(path string) error {
		checks++
		return nil
	}
	t.Cleanup(func() { shellSyntaxCheck = prevCheck })

	overwritePath := filepath.Join(customDir, "openclash_custom_overwrite.sh")
	origScript := "#!/bin/sh\n. /usr/share/openclash/ruby.sh\n. /usr/share/openclash/log.sh\n\nCONFIG_FILE=\"$1\"\nruby_edit \"$CONFIG_FILE\" \"['user']\" \"'keep'\"\nexit 0\n"
	if err := os.WriteFile(overwritePath, []byte(origScript), 0755); err != nil {
		t.Fatal(err)
	}

	c := DefaultConfig()
	c.DNS = M{
		"enabled":                         false,
		"campus_server":                   "10.1.1.1",
		"campus_domains":                  []string{"nchu.edu.cn"},
		"openclash_sync":                  false,
		"openclash_overwrite_sync":        true,
		"openclash_enforce_bootstrap_dns": true,
		"openclash_strip_geosite_cn":      true,
		"openclash_dir":                   customDir,
	}

	res, err := ApplyOpenClash(c, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if text(res, "state", "") != "applied" || !boolean(res, "changed", false) || !boolean(res, "overwrite_sync", false) {
		t.Fatalf("unexpected overwrite apply result: %+v", res)
	}
	if checks != 1 || fake.commits != 0 {
		t.Fatalf("expected 1 sh -n check and 0 UCI commits for overwrite-only mode; checks=%d commits=%d", checks, fake.commits)
	}

	raw, _ := os.ReadFile(overwritePath)
	body := string(raw)
	beginIdx := strings.Index(body, openclashBeginMarker)
	endIdx := strings.Index(body, openclashEndMarker)
	exitIdx := strings.LastIndex(body, "\nexit 0\n")
	if beginIdx < 0 || endIdx <= beginIdx || exitIdx <= endIdx {
		t.Fatalf("managed block not placed strictly before final exit 0:\n%s", body)
	}
	for _, want := range []string{
		"ruby_edit \"$CONFIG_FILE\" \"['user']\" \"'keep'\"",
		`write_ruby_part "threads.each(&:join); threads.clear; yaml_file_path='$_sf_cfg'; if Value.is_a?(Hash); sf_val = Value; $_sf_rb; end; nil"`,
		"sf_val['dns'] = {} unless sf_val['dns'].is_a?(Hash);",
		"sf_val['dns']['default-nameserver'] = ['10.1.1.1'];",
		"sf_val['dns']['proxy-server-nameserver'] = ['10.1.1.1'];",
		"_f.delete('geosite:cn') if _f.is_a?(Array)",
		"ruby -ryaml",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing expected overwrite snippet %q:\n%s", want, body)
		}
	}
	// Regression guard simulating /etc/init.d/openclash:3616-3618 grep + sed pipeline:
	// 1. Must contain yaml_file_path='...' so grep matches it;
	// 2. Must NOT end in " end" so sed 's/ end$//' never strips the if-block's closing end;
	// 3. Must mutate in-memory Value without YAML.load_file or File.open.
	var writeRubyPayload string
	var sfRbExpr string
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, `_sf_rb="`) && strings.HasSuffix(trimmed, `"`) {
			sfRbExpr = strings.TrimSuffix(strings.TrimPrefix(trimmed, `_sf_rb="`), `"`)
		}
		if strings.HasPrefix(trimmed, `write_ruby_part "`) && strings.HasSuffix(trimmed, `"`) {
			writeRubyPayload = strings.TrimSuffix(strings.TrimPrefix(trimmed, `write_ruby_part "`), `"`)
		}
	}
	if writeRubyPayload == "" || sfRbExpr == "" {
		t.Fatalf("failed to extract _sf_rb or write_ruby_part payload:\n%s", body)
	}
	expanded := strings.ReplaceAll(strings.ReplaceAll(writeRubyPayload, "$_sf_cfg", "/tmp/config.yaml"), "$_sf_rb", sfRbExpr)
	if !strings.Contains(expanded, "yaml_file_path='/tmp/config.yaml'") {
		t.Fatalf("openclash grep filter would drop line (missing yaml_file_path): %s", expanded)
	}
	if strings.Contains(expanded, "YAML.load_file") || strings.Contains(expanded, "File.open") {
		t.Fatalf("write_ruby_part branch must not reload/write file independently: %s", expanded)
	}
	// Simulate sed "s/^threads << Thread.new do //;s/ end$//"
	sedOut := strings.TrimPrefix(expanded, "threads << Thread.new do ")
	sedOut = strings.TrimSuffix(sedOut, " end")
	if !strings.HasSuffix(sedOut, "; end; nil") {
		t.Fatalf("openclash sed stripped closing end or payload malformed: %s", sedOut)
	}

	// Second apply must be strictly idempotent.
	res2, err := ApplyOpenClash(c, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if boolean(res2, "changed", true) || checks != 1 {
		t.Fatalf("overwrite apply was not idempotent: %+v checks=%d", res2, checks)
	}

	// Disabling overwrite sync rolls back cleanly and preserves user edits.
	userEdited := strings.Replace(body, "ruby_edit \"$CONFIG_FILE\" \"['user']\" \"'keep'\"\n", "ruby_edit \"$CONFIG_FILE\" \"['user']\" \"'keep'\"\n# user-kept-line\n", 1)
	if err := os.WriteFile(overwritePath, []byte(userEdited), 0755); err != nil {
		t.Fatal(err)
	}
	c.DNS["openclash_overwrite_sync"] = false
	res3, err := ApplyOpenClash(c, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if text(res3, "state", "") != "disabled" {
		t.Fatalf("expected disabled after toggle off: %+v", res3)
	}
	cleanedRaw, _ := os.ReadFile(overwritePath)
	cleaned := string(cleanedRaw)
	if strings.Contains(cleaned, openclashBeginMarker) || !strings.Contains(cleaned, "# user-kept-line") || !strings.HasSuffix(cleaned, "exit 0\n") {
		t.Fatalf("overwrite rollback damaged user script:\n%s", cleaned)
	}
	if Exists(filepath.Join(runtime, "openclash.json")) {
		t.Fatal("openclash.json journal left behind after overwrite cleanup")
	}
}

func TestOpenClashOverwriteFailClosedCases(t *testing.T) {
	customDir := t.TempDir()
	runtime := filepath.Join(t.TempDir(), "run")
	fake := &fakeOpenClashUCI{installed: true, section: "config", values: map[string]string{}}
	fake.install(t)

	prevCheck := shellSyntaxCheck
	checkErr := error(nil)
	shellSyntaxCheck = func(path string) error { return checkErr }
	t.Cleanup(func() { shellSyntaxCheck = prevCheck })

	c := DefaultConfig()
	c.DNS = M{
		"enabled":                         false,
		"campus_server":                   "10.1.1.1",
		"openclash_overwrite_sync":        true,
		"openclash_enforce_bootstrap_dns": true,
		"openclash_dir":                   customDir,
	}

	// 1. Missing overwrite script -> fail-closed (never creates it).
	if _, err := ApplyOpenClash(c, runtime); err == nil {
		t.Fatal("expected fail-closed error when openclash_custom_overwrite.sh is missing")
	}
	overwritePath := filepath.Join(customDir, "openclash_custom_overwrite.sh")
	if Exists(overwritePath) {
		t.Fatal("fail-closed created openclash_custom_overwrite.sh")
	}

	// 2. Script without ruby.sh / ruby_edit -> fail-closed.
	nonRuby := "#!/bin/sh\necho custom\nexit 0\n"
	if err := os.WriteFile(overwritePath, []byte(nonRuby), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyOpenClash(c, runtime); err == nil {
		t.Fatal("expected fail-closed error for script without ruby.sh/ruby_edit")
	}
	if after, _ := os.ReadFile(overwritePath); string(after) != nonRuby {
		t.Fatal("non-ruby script mutated on error")
	}

	// 3. Script with earlier top-level exit before final exit 0 -> fail-closed.
	earlyExit := "#!/bin/sh\n. /usr/share/openclash/ruby.sh\nexit 1\nexit 0\n"
	if err := os.WriteFile(overwritePath, []byte(earlyExit), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyOpenClash(c, runtime); err == nil {
		t.Fatal("expected fail-closed error for script with early top-level exit")
	}
	if after, _ := os.ReadFile(overwritePath); string(after) != earlyExit {
		t.Fatal("early-exit script mutated on error")
	}

	// 4. Failing sh -n check -> leaves original file completely untouched.
	validScript := "#!/bin/sh\n. /usr/share/openclash/ruby.sh\nexit 0\n"
	if err := os.WriteFile(overwritePath, []byte(validScript), 0755); err != nil {
		t.Fatal(err)
	}
	checkErr = errors.New("syntax error")
	if _, err := ApplyOpenClash(c, runtime); err == nil {
		t.Fatal("expected error when sh -n check fails")
	}
	if after, _ := os.ReadFile(overwritePath); string(after) != validScript {
		t.Fatal("original script was overwritten despite sh -n failure")
	}
}

func TestOpenClashInspectMultiPluginDNSPollutionDiagnostics(t *testing.T) {
	customDir := t.TempDir()
	snippetDir := t.TempDir()
	overwritePath := filepath.Join(customDir, "openclash_custom_overwrite.sh")
	if err := os.WriteFile(overwritePath, []byte("#!/bin/sh\n# BEGIN SRUNFUSION MANAGED\n# END SRUNFUSION MANAGED\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snippetDir, "srunfusion-dns.conf"), []byte("server=8.8.8.8\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snippetDir, "dnsmasq-ssrplus.conf"), []byte("server=/example.com/127.0.0.1#5335\nserver=127.0.0.1#5335\nserver=114.114.114.114\n"), 0644); err != nil {
		t.Fatal(err)
	}

	fake := &fakeOpenClashUCI{
		installed: true,
		section:   "config",
		values: map[string]string{
			"custom_name_policy":  "1",
			"enable_meta_sniffer": "0",
		},
		extraUCI: "config dns_servers\n\toption enabled '1'\n\toption ip '114.114.114.114'\n\nconfig dns_servers\n\toption enabled '0'\n\toption ip '8.8.8.8'\n\nconfig dns_servers\n\toption enabled '1'\n\toption ip '10.1.1.1'\n",
		packages: map[string]string{
			"turboacc":     "package turboacc\nconfig turboacc 'config'\n\toption dns_caching '1'\n",
			"mosdns":       "package mosdns\nconfig mosdns 'config'\n\toption enabled '1'\n",
			"shadowsocksr": "package shadowsocksr\nconfig global\n\toption global_server 'cfg012345'\n",
			"passwall":     "package passwall\nconfig global\n\toption enabled '0'\n",
		},
	}
	fake.install(t)

	c := DefaultConfig()
	c.DNS = M{
		"enabled":                    true,
		"campus_only":                true,
		"campus_server":              "10.1.1.1",
		"openclash_overwrite_sync":   true,
		"openclash_strip_geosite_cn": true,
		"openclash_dir":              customDir,
		"snippet_dir":                snippetDir,
	}
	report := InspectOpenClash(c)
	if !boolean(report, "overwrite_exists", false) || !boolean(report, "overwrite_synced", false) {
		t.Fatalf("expected overwrite_exists & overwrite_synced true: %+v", report)
	}
	pubDNS := stringList(report["openclash_public_dns"])
	if len(pubDNS) != 1 || pubDNS[0] != "114.114.114.114" {
		t.Fatalf("unexpected openclash_public_dns: %+v", pubDNS)
	}
	conflicts := stringList(report["dnsmasq_conflicts"])
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "dnsmasq-ssrplus.conf: server=114.114.114.114") {
		t.Fatalf("unexpected dnsmasq_conflicts: %+v", conflicts)
	}
	if !boolean(report, "turboacc_dns_caching", false) {
		t.Fatalf("expected turboacc_dns_caching=true: %+v", report)
	}
	plugins := stringList(report["other_dns_plugins"])
	if len(plugins) != 2 || plugins[0] != "mosdns" || plugins[1] != "shadowsocksr" {
		t.Fatalf("unexpected other_dns_plugins: %+v", plugins)
	}
	warnings := strings.Join(stringList(report["warnings"]), "\n")
	for _, want := range []string{"114.114.114.114", "geosite:cn", "TurboACC", "mosdns, shadowsocksr"} {
		if !strings.Contains(warnings, want) {
			t.Fatalf("missing warning fragment %q in:\n%s", want, warnings)
		}
	}
	if !boolean(report, "bootstrap_dns_mitigated", false) {
		t.Fatalf("expected bootstrap_dns_mitigated=true when overwrite synced + enforce bootstrap: %+v", report)
	}
	if strings.Contains(warnings, "OpenClash @dns_servers") {
		t.Fatalf("contradictory @dns_servers warning emitted despite synced bootstrap overwrite:\n%s", warnings)
	}

	// When overwrite_synced is false, the @dns_servers warning MUST still be emitted.
	_ = os.Remove(overwritePath)
	reportUnmitigated := InspectOpenClash(c)
	if boolean(reportUnmitigated, "bootstrap_dns_mitigated", true) {
		t.Fatalf("expected bootstrap_dns_mitigated=false when overwrite script missing")
	}
	if !strings.Contains(strings.Join(stringList(reportUnmitigated["warnings"]), "\n"), "OpenClash @dns_servers") {
		t.Fatalf("expected @dns_servers warning when overwrite is not synced: %+v", reportUnmitigated["warnings"])
	}
}

func TestOpenClashSyncNormalizesFwmarkInCustomFirewallRulesAndCleansUp(t *testing.T) {
	customDir := t.TempDir()
	runtimeDir := t.TempDir()
	fwPath := filepath.Join(customDir, "openclash_custom_firewall_rules.sh")
	origUserScript := "#!/bin/sh\n# user custom rule\necho keep-me >/dev/null\nexit 0\n"
	if err := os.WriteFile(fwPath, []byte(origUserScript), 0755); err != nil {
		t.Fatal(err)
	}
	fake := &fakeOpenClashUCI{installed: true, section: "config", values: map[string]string{}}
	fake.install(t)

	c := DefaultConfig()
	c.DNS = M{
		"openclash_sync": true,
		"campus_server":  "10.1.1.1",
		"campus_domains": []string{"nchu.edu.cn"},
		"openclash_dir":  customDir,
	}
	res, err := ApplyOpenClash(c, runtimeDir)
	if err != nil || text(res, "state", "") != "applied" {
		t.Fatalf("ApplyOpenClash failed: %v %+v", err, res)
	}
	afterBytes, err := os.ReadFile(fwPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)
	for _, want := range []string{
		"echo keep-me >/dev/null",
		openclashBeginMarker,
		"fwmark 0x162 lookup 354",
		"fwmark 0x162/0xffff lookup 354",
		openclashEndMarker,
	} {
		if !strings.Contains(after, want) {
			t.Fatalf("firewall rules script missing %q:\n%s", want, after)
		}
	}
	if strings.Index(after, openclashEndMarker) > strings.LastIndex(after, "exit 0") {
		t.Fatalf("managed block placed after exit 0:\n%s", after)
	}
	report := InspectOpenClash(c)
	if !boolean(report, "firewall_rules_synced", false) {
		t.Fatalf("expected firewall_rules_synced=true: %+v", report)
	}
	if err := CleanupOpenClash(c, runtimeDir); err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(fwPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != origUserScript {
		t.Fatalf("cleanup did not losslessly restore user firewall rules:\ngot:\n%s\nwant:\n%s", string(restored), origUserScript)
	}
}
