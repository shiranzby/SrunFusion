package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func nativeFixture() *Config {
	c := DefaultConfig()
	c.Profiles = []Profile{{ID: "primary", Username: "12345@stu.nchu.edu.cn", Password: "test-secret.", Unit: 10, Weight: 1, Enabled: true, IPv6Enabled: true}}
	return c
}
func TestEncodingMatchesPythonReference(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 34, 56, 0, time.UTC)
	got, e := EncodeUsername("12345@stu.nchu.edu.cn", "s4", now)
	if e != nil {
		t.Fatal(e)
	}
	seconds := 12*3600 + 34*60 + 56 + 49 + 50 + 51 + 52 + 53
	expected := "{S4}" + fmtHex(seconds) + "\r\n3536373839@stu.nchu.edu.cn"
	if string(got) != expected {
		t.Fatalf("encoding differs: %q", got)
	}
	raw, _ := EncodeUsername("123@tail", "srun3", now)
	if string(raw) != "{SRUN3}\r\n567@tail" {
		t.Fatal("SRUN3 differs")
	}
}
func fmtHex(n int) string {
	const digits = "0123456789abcdef"
	out := ""
	for n > 0 {
		out = string(digits[n%16]) + out
		n /= 16
	}
	return out
}
func TestConfigPreservesUnknownFieldsAndDefaults(t *testing.T) {
	raw := `{"version":"7.1","physical_interface":"eth0","custom":{"keep":true},"profiles":[{"id":"one","username":"acct","password":"test.","unit":10,"extra":"keep"}],"time":{},"routing":{},"ipv6":{},"dns":{}}`
	var c Config
	if e := json.Unmarshal([]byte(raw), &c); e != nil {
		t.Fatal(e)
	}
	if e := ValidateConfig(&c); e != nil {
		t.Fatal(e)
	}
	if !c.Profiles[0].Enabled || !c.Profiles[0].IPv6Enabled || c.Profiles[0].Weight != 1 {
		t.Fatal("old configuration defaults changed")
	}
	c.Profiles[0].Alias = "宿舍"
	path := filepath.Join(t.TempDir(), "config.json")
	if e := SaveConfig(path, &c); e != nil {
		t.Fatal(e)
	}
	loaded, e := LoadConfig(path)
	if e != nil {
		t.Fatal(e)
	}
	if loaded.Profiles[0].Raw["extra"] != "keep" || object(loaded.Raw["custom"])["keep"] != true {
		t.Fatal("extension fields lost")
	}
	loaded.Profiles[0].Alias = ""
	if e = SaveConfig(path, loaded); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "宿舍") {
		t.Fatal("cleared alias restored")
	}
	if DisplayAccount(c.Profiles[0], 1) != "账号1: acct（宿舍）" {
		t.Fatal("account display differs")
	}
}
func TestProfileIdentityStableAndInvalidCredentialsPrivate(t *testing.T) {
	c := nativeFixture()
	if e := ValidateConfig(c); e != nil {
		t.Fatal(e)
	}
	mac := c.Profiles[0].MAC
	c.Profiles[0].Alias = "备注"
	_ = ValidateConfig(c)
	if c.Profiles[0].MAC != mac {
		t.Fatal("remark changed MAC")
	}
	c.Profiles[0].Password = "\x00private"
	e := ValidateConfig(c)
	if e == nil || strings.Contains(e.Error(), "private") {
		t.Fatal("unsafe error")
	}
}
func TestPOSIXRouterTimezoneAndS4LocalSeconds(t *testing.T) {
	location, ok := parseRouterZone("CST-8")
	if !ok {
		t.Fatal("OpenWrt TZ unsupported")
	}
	stamp := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC).In(location)
	if stamp.Hour() != 8 {
		t.Fatal("timezone reversed")
	}
	a, _ := EncodeUsername("123@x", "s4", stamp)
	b, _ := EncodeUsername("123@x", "s4", time.Date(2026, 11, 10, 8, 0, 0, 0, time.UTC))
	if !reflect.DeepEqual(a, b) {
		t.Fatal("S4 lost router local timezone")
	}
}
