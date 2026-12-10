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
