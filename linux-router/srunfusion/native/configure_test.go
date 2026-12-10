package main

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func testConfig(t *testing.T) (*Config, string) {
	t.Helper()
	c := DefaultConfig()
	c.Profiles = []Profile{{ID: "primary", Label: "主线路", Username: "user-one", Alias: "宿舍", Password: "never-print-one", Unit: 10, Weight: 2, Enabled: true, IPv6Enabled: true}, {ID: "secondary", Username: "user-two", Password: "never-print-two", Unit: 11, Weight: 1, Enabled: true, IPv6Enabled: true}}
	c.Routing = M{"enabled": true, "policy": "balanced", "lan_interface": "br-home", "lan_network": "192.168.9.0/24"}
	c.IPv6 = M{"mode": "auto", "configure_lan": true, "upstream_profile": "primary", "lan_interface": "br-home", "ula_prefix": "fd71:7171:1::/64", "devices": []M{{"label": "MyPC", "mac": "02:00:00:00:00:01", "ipv4": "192.168.9.2", "allowed": true}}}
	c.Time = M{"sources": append([]string(nil), campusTimeSources...)}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	return c, path
}
func configAnswers(values []string) func(string) (string, error) {
	index := 0
	return func(prompt string) (string, error) {
		if index >= len(values) {
			return "", io.EOF
		}
		value := values[index]
		index++
		return value, nil
	}
}
func runConfigTest(t *testing.T, path string, answers, passwords []string) (*Config, string) {
	t.Helper()
	var output bytes.Buffer
	ui := configUI{Ask: configAnswers(answers), Password: configAnswers(passwords), Out: &output, Devices: func() []M {
		return []M{{"label": "MyPC", "mac": "02:00:00:00:00:01", "ipv4": "192.168.9.2"}, {"label": "Phone", "mac": "02:00:00:00:00:02", "ipv4": "192.168.9.3"}}
	}}
	if err := configureWithUI(path, ui); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return c, output.String()
}
func TestConfigurationHeadersAndRowsShowUsernameAliasWithoutPasswords(t *testing.T) {
	_, path := testConfig(t)
	_, value := runConfigTest(t, path, []string{"0"}, nil)
	for _, want := range []string{"账号连接配置", "账号1: user-one（宿舍）", "账号2: user-two", "当前配置", "负载均衡:", "IPv6共享:", "校园DNS保护:", "1) 添加账号\n2) 修改账号\n3) 停用 / 启用账号\n4) 删除账号"} {
		if !strings.Contains(value, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, hidden := range []string{"never-print", "secondary", "导入旧账号"} {
		if strings.Contains(value, hidden) {
			t.Errorf("unexpected %s", hidden)
		}
	}
}
func TestConfigureAccountCRUDPreservesStableIdentity(t *testing.T) {
	before, path := testConfig(t)
	c, _ := runConfigTest(t, path, []string{"1", "third-user", "第三账号", "2", "2", "", "新备注", "3", "3", "2", "y", "4", "3", "yes", "0"}, []string{"third-password", ""})
	if len(c.Profiles) != 2 {
		t.Fatal("delete did not remove third account")
	}
	if c.Profiles[1].Enabled || c.Profiles[1].Weight != 3 || c.Profiles[1].Alias != "新备注" {
		t.Fatalf("account edits: %+v", c.Profiles[1])
	}
	for i := range c.Profiles {
		if c.Profiles[i].ID != before.Profiles[i].ID || c.Profiles[i].Unit != before.Profiles[i].Unit || c.Profiles[i].MAC != before.Profiles[i].MAC || c.Profiles[i].Password != before.Profiles[i].Password {
			t.Fatal("stable account binding changed")
		}
	}
}
func TestConfigureAddsAutomaticIdentityAndClearsAlias(t *testing.T) {
	_, path := testConfig(t)
	c, _ := runConfigTest(t, path, []string{"1", "third-user", "third", "2", "1", "", "-", "", "0"}, []string{"third-password", ""})
	if c.Profiles[2].ID != "account3" || c.Profiles[2].Unit != 12 {
		t.Fatal("no automatic identity")
	}
	if c.Profiles[0].Alias != "" {
		t.Fatal("remark clear failed")
	}
}
func TestIPv6OffSkipsAllDevicePrompts(t *testing.T) {
	_, path := testConfig(t)
	c, value := runConfigTest(t, path, []string{"6", "4", "0"}, nil)
	if text(c.IPv6, "mode", "") != "off" {
		t.Fatal("off not saved")
	}
	if strings.Contains(value, "请选择允许使用IPv6的设备") {
		t.Fatal("off asks for devices")
	}
}
func TestIPv6ChoicesUseNumbersAndPreserveAdvancedValues(t *testing.T) {
	_, path := testConfig(t)
	c, value := runConfigTest(t, path, []string{"6", "1", "2", "2", "", "0"}, nil)
	if text(c.IPv6, "upstream_profile", "") != "secondary" || text(c.IPv6, "lan_interface", "") != "br-home" || !boolean(c.IPv6, "configure_lan", false) {
		t.Fatal("IPv6 selection changed wrong fields")
	}
	rows := objectList(c.IPv6["devices"])
	if len(rows) != 1 || text(rows[0], "label", "") != "Phone" {
		t.Fatal("device choice not saved")
	}
	if !strings.Contains(value, "已选") {
		t.Fatal("no current selected state")
	}
}
func TestInvalidIPv6DeviceDoesNotSavePartialChanges(t *testing.T) {
	before, path := testConfig(t)
	c, value := runConfigTest(t, path, []string{"6", "3", "2", "99", "0"}, nil)
	a, _ := json.Marshal(before)
	b, _ := json.Marshal(c)
	if string(a) != string(b) {
		t.Fatal("partially saved invalid config")
	}
	if !strings.Contains(value, "设置未保存") {
		t.Fatal("no invalid selection message")
	}
}
func TestFourPoliciesAndCampusDNSSettings(t *testing.T) {
	_, path := testConfig(t)
	c, value := runConfigTest(t, path, []string{"5", "1", "8", "3", "8.8.8.8,10.1.1.1", "8", "4", "n", "8", "5", "nchu.edu.cn internal.example", "10.1.88.4", "0"}, nil)
	if text(c.Routing, "policy", "") != "round_robin" {
		t.Fatal("policy not saved")
	}
	if !reflect.DeepEqual(stringList(c.DNS["servers"]), []string{"8.8.8.8", "10.1.1.1"}) {
		t.Fatal("forced DNS order")
	}
	if boolean(c.DNS, "campus_enabled", true) || text(c.DNS, "campus_server", "") != "10.1.88.4" {
		t.Fatal("campus DNS advanced settings lost")
	}
	if !strings.Contains(value, "单条连接不叠加带宽") {
		t.Fatal("missing policy semantics")
	}
}
func TestRestoreDefaultsKeepsAccountsStateWeightsAndLAN(t *testing.T) {
	before, path := testConfig(t)
	before.Profiles[1].Enabled = false
	if err := SaveConfig(path, before); err != nil {
		t.Fatal(err)
	}
	c, _ := runConfigTest(t, path, []string{"9", "yes", "0"}, nil)
	beforeProfiles, _ := json.Marshal(before.Profiles)
	afterProfiles, _ := json.Marshal(c.Profiles)
	if string(beforeProfiles) != string(afterProfiles) {
		t.Fatal("restoring preferences changed accounts")
	}
	if c.PhysicalInterface != before.PhysicalInterface || text(c.Routing, "lan_interface", "") != "br-home" || text(c.Routing, "lan_network", "") != "192.168.9.0/24" {
		t.Fatal("LAN details lost")
	}
	if text(c.IPv6, "mode", "") != "off" || !boolean(c.DNS, "campus_enabled", false) {
		t.Fatal("defaults not restored")
	}
}
func TestLocalDNSRestoreKeepsIPv6AndProfiles(t *testing.T) {
	before, path := testConfig(t)
	before.DNS["snippet_dir"] = "/custom/dnsmasq.d"
	before.DNS["private_setting"] = M{"preserve": true}
	if err := SaveConfig(path, before); err != nil {
		t.Fatal(err)
	}
	c, _ := runConfigTest(t, path, []string{"8", "6", "0"}, nil)
	beforeProfiles, _ := json.Marshal(before.Profiles)
	afterProfiles, _ := json.Marshal(c.Profiles)
	if string(beforeProfiles) != string(afterProfiles) {
		t.Fatal("DNS changed accounts")
	}
	a, _ := json.Marshal(c.IPv6)
	b, _ := json.Marshal(before.IPv6)
	if string(a) != string(b) {
		t.Fatal("DNS changed IPv6")
	}
	if text(c.DNS, "snippet_dir", "") != "/custom/dnsmasq.d" || !boolean(object(c.DNS["private_setting"]), "preserve", false) {
		t.Fatal("DNS local restore removed advanced fields")
	}
}

func TestConfigurationTimeBlankKeepsCustomSource(t *testing.T) {
	c, path := testConfig(t)
	c.Time["sources"] = []string{"ntp://custom.example"}
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	after, _ := runConfigTest(t, path, []string{"7", "", "0"}, nil)
	if got := stringList(after.Time["sources"]); len(got) != 1 || got[0] != "ntp://custom.example" {
		t.Fatal("blank configuration choice reset custom source")
	}
}

func TestTimeMenuBlankDefaultsToCampusSource(t *testing.T) {
	c, _ := testConfig(t)
	c.Time["sources"] = []string{"ntp://custom.example"}
	ui := configUI{Ask: configAnswers([]string{""}), Out: io.Discard}
	if err := timeSourceSettings(c, ui, true); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stringList(c.Time["sources"]), campusTimeSources) {
		t.Fatal("time-page default differs from Python")
	}
}

func TestConfigureDNSCampusOnlyMenuToggle(t *testing.T) {
	_, path := testConfig(t)
	c, out := runConfigTest(t, path, []string{"8", "7", "y", "0"}, nil)
	if !boolean(c.DNS, "campus_only", false) || !boolean(c.DNS, "enabled", false) || !boolean(c.DNS, "campus_enabled", false) {
		t.Fatalf("campus_only not enabled via menu: %+v", c.DNS)
	}
	if !strings.Contains(out, "仅校内域名分流") {
		t.Fatalf("missing campus_only summary in menu output: %s", out)
	}
	c2, _ := runConfigTest(t, path, []string{"8", "7", "n", "0"}, nil)
	if boolean(c2.DNS, "campus_only", true) {
		t.Fatalf("campus_only not disabled via menu: %+v", c2.DNS)
	}
	c3, out3 := runConfigTest(t, path, []string{"8", "8", "y", "n", "y", "0"}, nil)
	if !boolean(c3.DNS, "openclash_sync", false) || boolean(c3.DNS, "openclash_direct_rules", true) || !boolean(c3.DNS, "openclash_edu_fallback", false) {
		t.Fatalf("openclash menu options mismatch: %+v", c3.DNS)
	}
	if !strings.Contains(out3, "OpenClash共存: 开启") {
		t.Fatalf("missing OpenClash summary in menu output: %s", out3)
	}
	c4, out4 := runConfigTest(t, path, []string{"8", "9", "y", "y", "y", "0"}, nil)
	if !boolean(c4.DNS, "openclash_overwrite_sync", false) || !boolean(c4.DNS, "openclash_enforce_bootstrap_dns", false) || !boolean(c4.DNS, "openclash_strip_geosite_cn", false) {
		t.Fatalf("openclash overwrite menu options mismatch: %+v", c4.DNS)
	}
	if !strings.Contains(out4, "终态覆写") || !strings.Contains(out4, "去geosite:cn") {
		t.Fatalf("missing overwrite summary tags in menu output: %s", out4)
	}
}
