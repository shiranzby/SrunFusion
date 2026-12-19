package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSettingsCLIWorkflowsMatchPython(t *testing.T) {
	dir := t.TempDir()
	wifiPath := filepath.Join(dir, "wifi.json")
	pppoePath := filepath.Join(dir, "config.json")

	// 1. wifi-save creates config, preserves blanks on update, rejects invalid without touching file.
	err := SaveWifiSettings(wifiPath, M{
		"network":    "campus_wifi",
		"ssid":       "校园网",
		"username":   "test-user",
		"password":   "example ' $ password",
		"portal_url": "http://10.1.88.4",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWifiRuntimeConfig(wifiPath, pppoePath); err != nil {
		t.Fatal(err)
	}
	err = SaveWifiSettings(wifiPath, M{
		"preferred_bssid": "02:00:00:00:00:01",
		"username":        "",
		"password":        "",
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(wifiPath)
	var savedWifi M
	_ = json.Unmarshal(before, &savedWifi)
	if text(savedWifi, "username", "") != "test-user" || text(savedWifi, "password", "") != "example ' $ password" {
		t.Fatalf("blanks overwrote saved credentials: %+v", savedWifi)
	}
	if err := SaveWifiSettings(wifiPath, M{"preferred_bssid": "invalid"}, nil, nil); err == nil {
		t.Fatal("expected invalid BSSID error")
	}
	after, _ := os.ReadFile(wifiPath)
	if !bytes.Equal(before, after) {
		t.Fatal("invalid wifi-save modified config file")
	}

	// 2. pppoe-account-save: primary creation, dual port __new__, alias/weight/enabled/resource_url.
	payload1, _ := json.Marshal(M{
		"username":                   "campus-user-1",
		"password":                   "campus-password-1",
		"physical_interface":         "auto",
		"profile_physical_interface": "eth0",
		"alias":                      "墙口1",
		"weight":                     2,
		"enabled":                    true,
		"resource_url":               "http://web.nchu.edu.cn/",
	})
	if err := runPPPoEAccountSave(pppoePath, bytes.NewReader(payload1)); err != nil {
		t.Fatal(err)
	}
	payload2, _ := json.Marshal(M{
		"profile_id":                 "__new__",
		"username":                   "campus-user-2",
		"password":                   "campus-password-2",
		"profile_physical_interface": "eth3",
		"alias":                      "墙口2",
		"weight":                     3,
		"enabled":                    true,
	})
	if err := runPPPoEAccountSave(pppoePath, bytes.NewReader(payload2)); err != nil {
		t.Fatal(err)
	}
	if err := runPPPoECheck(pppoePath); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(pppoePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Profiles) != 2 || cfg.Profiles[0].PhysicalInterface != "eth0" || cfg.Profiles[1].ID != "account2" || cfg.Profiles[1].PhysicalInterface != "eth3" || cfg.Profiles[1].Weight != 3 || cfg.ResourceURL != "http://web.nchu.edu.cn/" {
		t.Fatalf("unexpected dual-port saved config: %+v", cfg)
	}

	// Reject bad weight without leaking password or altering file.
	cfgBefore, _ := os.ReadFile(pppoePath)
	badPayload, _ := json.Marshal(M{"profile_id": "account2", "weight": 999, "password": "secret"})
	if err := runPPPoEAccountSave(pppoePath, bytes.NewReader(badPayload)); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("bad weight error check failed: %v", err)
	}
	cfgAfter, _ := os.ReadFile(pppoePath)
	if !bytes.Equal(cfgBefore, cfgAfter) {
		t.Fatal("failed pppoe-account-save altered config")
	}

	// 3. preferences-save: aggregation, IPv6, empty time_sources -> defaults.
	prefPayload, _ := json.Marshal(M{
		"connection_policy":           "both",
		"connection_policy_aggregate": true,
		"wired_profile":               "primary",
		"wireless_profile":            "wireless",
		"routing_policy":              "balanced",
		"routing_wireless_weight":     4,
		"ipv6_mode":                   "auto",
		"ipv6_configure_lan":          true,
		"ipv6_allow_all":              true,
		"lan_interface":               "br-lan",
		"lan_uci_section":             "lan",
		"ula_prefix":                  "fd71:7171:1::/64",
		"pd_hint":                     "auto",
		"pd_timeout":                  "12",
		"time_sources":                "",
		"time_bootstrap_protocol":     "srun3",
	})
	if err := runPreferencesSave(pppoePath, bytes.NewReader(prefPayload)); err != nil {
		t.Fatal(err)
	}
	cfg2, err := LoadConfig(pppoePath)
	if err != nil {
		t.Fatal(err)
	}
	if text(cfg2.ConnectionPolicy, "mode", "") != "both" || !boolean(cfg2.ConnectionPolicy, "aggregate", false) {
		t.Fatalf("connection_policy mismatch: %+v", cfg2.ConnectionPolicy)
	}
	if int(number(cfg2.Routing, "wireless_weight", 0)) != 4 || len(stringList(cfg2.Time["sources"])) != 3 {
		t.Fatalf("routing/time mismatch: routing=%+v time=%+v", cfg2.Routing, cfg2.Time)
	}
	if !boolean(cfg2.IPv6, "allow_all", false) {
		t.Fatalf("ipv6 allow_all not persisted: %+v", cfg2.IPv6)
	}

	// Master IPv6 off disables ipv6.mode and all wired profile ipv6_enabled; re-enabling restores mode & profiles.
	offPayload, _ := json.Marshal(M{"ipv6_enabled": false})
	if err := runPreferencesSave(pppoePath, bytes.NewReader(offPayload)); err != nil {
		t.Fatal(err)
	}
	cfgOff, err := LoadConfig(pppoePath)
	if err != nil {
		t.Fatal(err)
	}
	if text(cfgOff.IPv6, "mode", "") != "off" || boolean(cfgOff.IPv6, "enabled", true) {
		t.Fatalf("master IPv6 off did not disable mode: %+v", cfgOff.IPv6)
	}
	for _, p := range cfgOff.Profiles {
		if p.IPv6Enabled {
			t.Fatalf("master IPv6 off left profile %s ipv6_enabled=true", p.ID)
		}
	}
	onPayload, _ := json.Marshal(M{"ipv6_enabled": true})
	if err := runPreferencesSave(pppoePath, bytes.NewReader(onPayload)); err != nil {
		t.Fatal(err)
	}
	cfgOn, err := LoadConfig(pppoePath)
	if err != nil {
		t.Fatal(err)
	}
	if text(cfgOn.IPv6, "mode", "") != "auto" || !boolean(cfgOn.IPv6, "enabled", false) {
		t.Fatalf("master IPv6 on did not restore preferred mode: %+v", cfgOn.IPv6)
	}
	for _, p := range cfgOn.Profiles {
		if !p.IPv6Enabled {
			t.Fatalf("master IPv6 on did not re-enable profile %s ipv6_enabled", p.ID)
		}
	}

	// 4. wifi-credential-save with pppoe_profile clears password in wifi.json and resolves at runtime.
	if err := SaveWifiCredentials(wifiPath, M{"credential_source": "pppoe_profile", "credential_profile": "primary"}); err != nil {
		t.Fatal(err)
	}
	rawWifi, _ := os.ReadFile(wifiPath)
	if strings.Contains(string(rawWifi), "campus-password-1") {
		t.Fatal("wifi.json must never store referenced pppoe_profile password")
	}
	resolved, err := LoadWifiRuntimeConfig(wifiPath, pppoePath)
	if err != nil || text(resolved, "username", "") != "campus-user-1" || text(resolved, "password", "") != "campus-password-1" {
		t.Fatalf("failed resolving pppoe credential reference: %+v (%v)", resolved, err)
	}

	// 5. preferences-save: campus_only DNS coexistence settings, Phase 1 routing guards, and validation.
	dnsPref, _ := json.Marshal(M{
		"routing_extra_excluded_cidrs": "100.35.0.0/16, 10.88.88.0/24",
		"routing_passthrough_marks":    "0x162/0xffff",
		"dns_enabled":                  true,
		"dns_campus_only":              true,
		"dns_servers":                  "",
		"dns_campus_server":            "10.1.1.1",
		"dns_campus_domains":           "nchu.edu.cn, campus.local",
		"dns_hijack_lan_dns":                  true,
		"dns_openclash_sync":                  true,
		"dns_openclash_direct_rules":          false,
		"dns_openclash_edu_fallback":          true,
		"dns_openclash_overwrite_sync":        true,
		"dns_openclash_enforce_bootstrap_dns": true,
		"dns_openclash_strip_geosite_cn":      true,
	})
	if err := runPreferencesSave(pppoePath, bytes.NewReader(dnsPref)); err != nil {
		t.Fatal(err)
	}
	cfg3, err := LoadConfig(pppoePath)
	if err != nil {
		t.Fatal(err)
	}
	if !boolean(cfg3.DNS, "campus_only", false) || !boolean(cfg3.DNS, "campus_enabled", false) || !boolean(cfg3.DNS, "hijack_lan_dns", false) || !boolean(cfg3.DNS, "openclash_sync", false) || boolean(cfg3.DNS, "openclash_direct_rules", true) || !boolean(cfg3.DNS, "openclash_edu_fallback", false) || !boolean(cfg3.DNS, "openclash_overwrite_sync", false) || !boolean(cfg3.DNS, "openclash_enforce_bootstrap_dns", false) || !boolean(cfg3.DNS, "openclash_strip_geosite_cn", false) {
		t.Fatalf("dns coexistence flags not persisted: %+v", cfg3.DNS)
	}
	if got := stringList(cfg3.Routing["extra_excluded_cidrs"]); len(got) != 2 || got[0] != "100.35.0.0/16" {
		t.Fatalf("routing extra_excluded_cidrs mismatch: %+v", cfg3.Routing)
	}
	if got := stringList(cfg3.Routing["passthrough_marks"]); len(got) != 1 || got[0] != "0x162/0xffff" {
		t.Fatalf("routing passthrough_marks mismatch: %+v", cfg3.Routing)
	}
	badMark, _ := json.Marshal(M{"routing_passthrough_marks": "0x10000/0xff0000"})
	if err := runPreferencesSave(pppoePath, bytes.NewReader(badMark)); err == nil {
		t.Fatal("accepted overlapping passthrough mark in preferences-save")
	}
	if got := stringList(cfg3.DNS["campus_domains"]); len(got) != 2 || got[1] != "campus.local" {
		t.Fatalf("dns campus_domains mismatch: %+v", cfg3.DNS)
	}
	badDNS, _ := json.Marshal(M{"dns_enabled": true, "dns_campus_only": false, "dns_servers": "not-an-ip"})
	if err := runPreferencesSave(pppoePath, bytes.NewReader(badDNS)); err == nil {
		t.Fatal("accepted invalid DNS server in preferences-save")
	}
}
