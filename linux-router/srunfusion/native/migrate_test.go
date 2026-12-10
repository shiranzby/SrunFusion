package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleLegacySrun71Config(t *testing.T, dir string) (string, []byte) {
	t.Helper()
	legacy := M{
		"version":            "7.1",
		"physical_interface": "eth0",
		"profiles": []M{
			{
				"id":           "primary",
				"label":        "主账号",
				"alias":        "宿舍主力",
				"username":     "20230001@stu.nchu.edu.cn",
				"password":     "super-secret-pass-71",
				"unit":         10,
				"weight":       2,
				"mac":          "02:11:22:33:44:55",
				"enabled":      true,
				"ipv6_enabled": true,
			},
			{
				"id":           "backup",
				"label":        "副账号",
				"username":     "20230002@stu.nchu.edu.cn",
				"password":     "backup-secret-pass-71",
				"unit":         11,
				"weight":       1,
				"mac":          "02:11:22:33:44:66",
				"enabled":      false,
				"ipv6_enabled": false,
			},
		},
		"time": M{
			"sources":            []string{"ntp://10.1.1.1", "http://10.1.88.4/"},
			"bootstrap_protocol": "srun3",
			"refresh_seconds":    1800,
		},
		"routing": M{
			"enabled":       true,
			"policy":        "balanced",
			"lan_interface": "br-lan",
			"lan_network":   "192.168.6.0/24",
		},
		"dns": M{
			"enabled":        true,
			"servers":        []string{"10.1.1.1", "8.8.8.8"},
			"campus_enabled": true,
			"campus_server":  "10.1.1.1",
			"campus_domains": []string{"nchu.edu.cn"},
		},
		"ipv6": M{
			"mode":             "auto",
			"upstream_profile": "primary",
			"lan_interface":    "br-lan",
			"configure_lan":    true,
		},
	}
	raw, err := json.MarshalIndent(legacy, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "srun71", "config.json")
	if err := os.MkdirAll(filepath.Dir(src), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return src, raw
}

func TestMigrateSrun71DryRunAndSafeWritePreservesSourceAndHidesCredentials(t *testing.T) {
	dir := t.TempDir()
	src, origBytes := sampleLegacySrun71Config(t, dir)
	if err := os.WriteFile(filepath.Join(filepath.Dir(src), "wifi.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "srunfusion", "config.json")

	// 1. Dry-run must not write target and must never leak credentials.
	dry, err := MigrateSrun71(src, dst, true, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if text(dry, "state", "") != "dry_run" || Exists(dst) {
		t.Fatalf("dry-run should not write target: %+v", dry)
	}
	if !boolean(dry, "legacy_wifi_config_detected", false) || !boolean(dry, "source_preserved", false) {
		t.Fatalf("expected legacy wifi hint and source_preserved: %+v", dry)
	}
	dryJSON, _ := json.Marshal(dry)
	for _, secret := range []string{"super-secret-pass-71", "backup-secret-pass-71", "20230001@stu.nchu.edu.cn"} {
		if strings.Contains(string(dryJSON), secret) {
			t.Fatalf("migration report leaked credential %q: %s", secret, string(dryJSON))
		}
	}

	// 2. Real migration converts 7.1 -> 1.0, cleans 8.8.8.8, preserves all accounts & source file.
	res, err := MigrateSrun71(src, dst, false, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if text(res, "state", "") != "migrated" || !Exists(dst) {
		t.Fatalf("expected migrated target: %+v", res)
	}
	srcAfter, _ := os.ReadFile(src)
	if string(srcAfter) != string(origBytes) {
		t.Fatal("legacy srun71 source file was modified or deleted")
	}

	migrated, err := LoadConfig(dst)
	if err != nil {
		t.Fatal(err)
	}
	if migrated.Version != "1.0" || len(migrated.Profiles) != 2 {
		t.Fatalf("unexpected migrated header/profiles: %+v", migrated)
	}
	if migrated.Profiles[0].Password != "super-secret-pass-71" || migrated.Profiles[0].Unit != 10 || migrated.Profiles[0].Weight != 2 || migrated.Profiles[0].MAC != "02:11:22:33:44:55" || migrated.Profiles[0].Alias != "宿舍主力" {
		t.Fatalf("profile fields not preserved: %+v", migrated.Profiles[0])
	}
	servers := stringList(migrated.DNS["servers"])
	if len(servers) != 1 || servers[0] != "10.1.1.1" {
		t.Fatalf("expected 8.8.8.8 stripped leaving 10.1.1.1, got: %+v", servers)
	}
	if boolean(migrated.DNS, "openclash_sync", false) || boolean(migrated.DNS, "openclash_overwrite_sync", false) {
		t.Fatalf("non-preset migration must keep openclash hooks disabled by default: %+v", migrated.DNS)
	}

	// 3. Refuses to overwrite existing target without --force.
	if _, err := MigrateSrun71(src, dst, false, true, false); err == nil {
		t.Fatal("expected refusal to overwrite existing target without force")
	}
}

func TestMigrateSrun71OpenClashPresetAppliesSafeDefaults(t *testing.T) {
	dir := t.TempDir()
	src, _ := sampleLegacySrun71Config(t, dir)
	dst := filepath.Join(dir, "srunfusion", "config.json")

	res, err := runMigrateSrun71(dst, []string{"--source", src, "--openclash-preset"})
	if err != nil {
		t.Fatal(err)
	}
	if text(res, "state", "") != "migrated" || !boolean(res, "openclash_preset", false) {
		t.Fatalf("unexpected preset migration result: %+v", res)
	}
	migrated, err := LoadConfig(dst)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"enabled", "campus_only", "campus_enabled",
		"openclash_sync", "openclash_direct_rules",
		"openclash_overwrite_sync", "openclash_enforce_bootstrap_dns", "openclash_strip_geosite_cn",
	} {
		if !boolean(migrated.DNS, key, false) {
			t.Fatalf("expected dns.%s=true under --openclash-preset: %+v", key, migrated.DNS)
		}
	}
	if len(stringList(migrated.DNS["servers"])) != 0 {
		t.Fatalf("expected empty dns.servers under campus_only preset: %+v", migrated.DNS)
	}
	marks := stringList(migrated.Routing["passthrough_marks"])
	if len(marks) != 1 || marks[0] != "0x162/0xffff" {
		t.Fatalf("expected passthrough_marks=[0x162/0xffff], got: %+v", marks)
	}
	rawDst, _ := os.ReadFile(dst)
	for _, privateName := range []string{"shyvps", "tianrunyi"} {
		if strings.Contains(strings.ToLower(string(rawDst)), privateName) {
			t.Fatalf("preset leaked private domain %s", privateName)
		}
	}
}
