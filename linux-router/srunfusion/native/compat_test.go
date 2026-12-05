package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyCLIImportMatchesPythonAndNeverOverwrites(t *testing.T) {
	oldRun := RunCommand
	defer func() { RunCommand = oldRun }()
	RunCommand = func(args []string, input string) (string, error) { return "inet 192.168.9.1/24", nil }
	dir := t.TempDir()
	source, destination := filepath.Join(dir, "legacy.conf"), filepath.Join(dir, "config.json")
	encoded := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
	_ = os.WriteFile(source, []byte("USR="+encoded("synthetic@cmcc")+"\nPWD="+encoded("synthetic.")+"\nPHY=eth1\nNTP_SERVERS=10.1.88.4,10.1.1.1\nDNS1=10.1.1.1\nDNS2=10.1.1.1\n"), 0600)
	if e := ImportLegacy(source, destination); e != nil {
		t.Fatal(e)
	}
	c, e := LoadConfig(destination)
	if e != nil || c.Profiles[0].Username != "synthetic@cmcc" || c.Profiles[0].Password != "synthetic." || c.PhysicalInterface != "eth1" || text(c.Routing, "policy", "") != "primary" || text(c.Routing, "lan_network", "") != "192.168.9.0/24" || len(stringList(c.DNS["servers"])) != 1 {
		t.Fatal("legacy behavior differs", e)
	}
	before, _ := os.ReadFile(destination)
	if e := ImportLegacy(source, destination); e == nil {
		t.Fatal("existing configuration overwritten")
	}
	after, _ := os.ReadFile(destination)
	if string(before) != string(after) {
		t.Fatal("existing configuration changed")
	}
}

func TestPythonNullConfigurationFieldsRemainInvalid(t *testing.T) {
	for _, fragment := range []string{`"enabled":null`, `"ipv6_enabled":null`, `"weight":null`, `"alias":null`, `"label":null`} {
		var c Config
		data := `{"version":"7.1","profiles":[{"id":"a","username":"synthetic","password":"synthetic.","unit":10,` + fragment + `}]}`
		if e := json.Unmarshal([]byte(data), &c); e == nil {
			t.Fatalf("Python-invalid field accepted: %s", fragment)
		}
	}
	for _, section := range []string{"time", "routing", "ipv6", "dns"} {
		var c Config
		if e := json.Unmarshal([]byte(`{"version":"7.1","`+section+`":null}`), &c); e == nil {
			t.Fatalf("Python-invalid section accepted: %s", section)
		}
	}
}
