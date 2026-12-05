package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ipv6Fixture(t *testing.T) (*IPv6Manager, *nativeNetKernel) {
	k := newNativeKernel(t)
	c := DefaultConfig()
	c.Routing = M{"backend": "iptables"}
	c.IPv6 = M{"mode": "auto", "ula_prefix": "fd71:7171:1::/64", "devices": []M{{"mac": "46:c2:ba:55:bf:f5", "allowed": true}}}
	v := NewIPv6Manager(c, t.TempDir())
	v.Spawn = func(string, []string) (*os.Process, error) { return nil, errors.New("test no PD process") }
	return v, k
}
func TestNativeIPv6PPP64IsNeverClaimedAsDelegatedPrefix(t *testing.T) {
	v, _ := ipv6Fixture(t)
	RunCommand = func(args []string, input string) (string, error) {
		return `{"interface":[{"l3_device":"ppp10","ipv6-address":[{"address":"2409:100::1","mask":64}]}]}`, nil
	}
	if v.delegated(Session{ID: "a", Interface: "ppp10"}) != nil {
		t.Fatal("PPP address was incorrectly treated as PD")
	}
}
func TestNativeIPv6ReadsOnlyMatchingRealPD(t *testing.T) {
	v, _ := ipv6Fixture(t)
	RunCommand = func(args []string, input string) (string, error) {
		return `{"interface":[{"l3_device":"ppp11","ipv6-prefix":[{"address":"2409:200::","mask":56,"valid":100}]},{"l3_device":"ppp10","ipv6-prefix":[{"address":"2409:300::","mask":56,"valid":100}]}]}`, nil
	}
	p := v.delegated(Session{ID: "a", Interface: "ppp10"})
	if p == nil || p.Prefix != "2409:300::/56" || p.Source != "netifd" {
		t.Fatal(p)
	}
}
func TestNativeIPv6CallbackStringLifetimeValidExpiredAndUnbound(t *testing.T) {
	v, _ := ipv6Fixture(t)
	RunCommand = func(args []string, input string) (string, error) { return "", errors.New("no netifd") }
	path := filepath.Join(v.Runtime, "pd-a.json")
	event := M{"interface": "ppp10", "reason": "bound", "prefixes": "2409:400::/56,60,120", "valid": "120", "preferred": "60", "monotonic": Mono()}
	if e := WriteJSON(path, event); e != nil {
		t.Fatal(e)
	}
	s := Session{ID: "a", Interface: "ppp10"}
	if v.delegated(s) == nil {
		t.Fatal("live string-lifetime callback ignored")
	}
	event["monotonic"] = Mono() - 130
	_ = WriteJSON(path, event)
	if v.delegated(s) != nil {
		t.Fatal("expired callback accepted")
	}
	event["monotonic"] = Mono()
	event["reason"] = "unbound"
	_ = WriteJSON(path, event)
	if v.delegated(s) != nil {
		t.Fatal("unbound callback accepted")
	}
}
func TestNativePDCallbackDispatchWritesOneJSONWithoutConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pd-a.json")
	t.Setenv("SRUNFUSION_PD_STATE", path)
	t.Setenv("PREFIXES", "2409:500::/56,60,120")
	t.Setenv("VALID", "120")
	if e := PDCallback([]string{"ppp10", "bound"}); e != nil {
		t.Fatal(e)
	}
	var event M
	if ReadJSON(path, &event) != nil || text(event, "interface", "") != "ppp10" || text(event, "valid", "") != "120" {
		t.Fatal(event)
	}
}
func TestNativeNAT66OwnsMACAdmissionSourceLookupAndMSS(t *testing.T) {
	v, k := ipv6Fixture(t)
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	state, e := v.Apply([]Session{s})
	if e != nil {
		t.Fatal(e)
	}
	if state["state"] != "applied" || text(object(state["plan"]), "effective_mode", "") != "nat66" {
		t.Fatal(state)
	}
	payload := strings.Join(k.Inputs, "\n")
	for _, want := range []string{"--mac-source 46:c2:ba:55:bf:f5", "-s fd71:7171:1::/64 -j DROP", "-o ppp10 -j MASQUERADE", "TCPMSS"} {
		if !strings.Contains(payload, want) {
			t.Fatal("missing", want, payload)
		}
	}
	found := false
	for _, args := range k.Calls {
		if strings.Contains(strings.Join(args, " "), "rule add priority 12660 from fd71:7171:1::/64 lookup 18660") {
			found = true
		}
	}
	if !found {
		t.Fatal("NAT66 source policy missing")
	}
	before := len(k.Inputs)
	if _, e = v.Apply([]Session{s}); e != nil {
		t.Fatal(e)
	}
	if len(k.Inputs) != before {
		t.Fatal("stable plan recreated firewall")
	}
}
func TestNativePDOnlyDoesNotSilentlyFallBackToNAT66(t *testing.T) {
	v, k := ipv6Fixture(t)
	v.Config.IPv6["mode"] = "pd"
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	state, e := v.Apply([]Session{s})
	if e != nil {
		t.Fatal(e)
	}
	if state["state"] != "pending_pd" || len(k.Inputs) > 0 {
		t.Fatal(state, k.Inputs)
	}
}
func TestNativeIPv6RejectsExistingPythonPrefixPolicy(t *testing.T) {
	v, _ := ipv6Fixture(t)
	previous := RunCommand
	RunCommand = func(args []string, input string) (string, error) {
		if strings.Join(args, " ") == "ip -6 rule show" {
			return "10660: from fd71:7171:1::/64 lookup 17160", nil
		}
		return previous(args, input)
	}
	if e := v.ipv6Route("fd71:7171:1::/64", netSessions()[0]); e == nil {
		t.Fatal("overlapping old IPv6 policy accepted")
	}
}
func TestNativeUCISnapshotRetainsListAndQuotedValues(t *testing.T) {
	raw := "config dhcp 'lan'\n list ra 'server'\n list ra 'hybrid mode'\n option dhcpv6 'disabled'\nconfig dhcp 'guest'\n option ra 'relay'\n"
	value := uciSnapshot(raw, "lan", "ra")
	if value == nil || !value.List || len(value.Values) != 2 || value.Values[1] != "hybrid mode" {
		t.Fatal(value)
	}
}
func TestNativeRARollbackPreservesAdministratorChange(t *testing.T) {
	v, k := ipv6Fixture(t)
	v.Journal.LANOld = map[string]*uciValue{"dhcp.lan.ra": {Values: []string{"relay"}}}
	v.Journal.LANOwned = map[string]string{"dhcp.lan.ra": "server"}
	previous := RunCommand
	RunCommand = func(args []string, input string) (string, error) {
		if strings.Join(args, " ") == "uci -q get dhcp.lan.ra" {
			return "hybrid", nil
		}
		return previous(args, input)
	}
	if e := v.restoreRA(); e != nil {
		t.Fatal(e)
	}
	for _, args := range k.Calls {
		if len(args) > 1 && args[0] == "uci" && (args[1] == "set" || args[1] == "delete" || args[1] == "add_list") {
			t.Fatal("external RA edit overwritten", args)
		}
	}
}
func TestNativeIPv6RecreatedSameNamePPPRestoresRoute(t *testing.T) {
	v, k := ipv6Fixture(t)
	s := netSessions()[0]
	s.PID = 100
	s.IPv6 = "2409:100::1"
	if _, e := v.Apply([]Session{s}); e != nil {
		t.Fatal(e)
	}
	k.Calls = nil
	s.PID = 101
	s.IPv6 = "2409:100::2"
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	found := false
	for _, args := range k.Calls {
		if strings.Join(args, " ") == "ip -6 route add table 18660 default dev ppp10" {
			found = true
		}
	}
	if !found {
		t.Fatal("recreated PPP left IPv6 route missing while claiming applied")
	}
}
func TestNativeIPv6PlanIsReadOnlyAndDescribesNAT66(t *testing.T) {
	v, k := ipv6Fixture(t)
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	plan, e := NativeIPv6Plan(v.Config, []Session{s})
	if e != nil {
		t.Fatal(e)
	}
	if text(plan, "effective_mode", "") != "nat66" || !boolean(object(plan["firewall"]), "masquerade", false) || plan["pd_probe"] == nil {
		t.Fatal(plan)
	}
	for _, args := range k.Calls {
		for _, verb := range []string{"add", "set", "reload", "-N", "-I", "-A"} {
			if indexOf(args, verb) >= 0 {
				t.Fatal("plan mutated network", args)
			}
		}
	}
	if len(k.Inputs) > 0 {
		t.Fatal("plan submitted a firewall transaction")
	}
}
func TestNativeBackendMissingULAMatchesPythonModuleDefault(t *testing.T) {
	v, _ := ipv6Fixture(t)
	delete(v.Config.IPv6, "ula_prefix")
	v.Config.IPv6["devices"] = []M{}
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	plan, e := NativeIPv6Plan(v.Config, []Session{s})
	if e != nil {
		t.Fatal(e)
	}
	if text(plan, "prefix", "") != "fd71:7171:1::/64" {
		t.Fatal("backend fallback differs from Python", plan)
	}
	state, e := v.Apply([]Session{s})
	if e != nil || text(object(state["plan"]), "prefix", "") != "fd71:7171:1::/64" {
		t.Fatal(state, e)
	}
}
func TestNativeDeviceExplicitIPv6AndAdmissionMatchPythonFilter(t *testing.T) {
	v, _ := ipv6Fixture(t)
	v.Config.IPv6["devices"] = []M{
		{"mac": "00:11:22:33:44:01", "allowed": true, "ipv6": "fd71:7171:1::123/128"},
		{"mac": "00:11:22:33:44:02", "allowed": true, "ipv6": "fd71:7171:2::123"},
		{"mac": "00:11:22:33:44:03", "allowed": true, "ipv6": "invalid"},
		{"mac": "00:11:22:33:44:04", "ipv6": "fd71:7171:1::4"},
		{"mac": "00:11:22:33:44:05", "allowed": "true"},
		{"mac": "00:11:22:33:44:06", "allowed": false},
		{"mac": "00:11:22:33:44:07", "allowed": true},
		{"mac": "00-11-22-33-44-08", "allowed": true},
	}
	devices, e := v.allowedDevices()
	if e != nil {
		t.Fatal(e)
	}
	if len(devices) != 2 || text(devices[0], "ula", "") != "fd71:7171:1::123/128" || text(devices[1], "ula", "") != "fd71:7171:1:0:211:22ff:fe33:4407/128" {
		t.Fatal(devices)
	}
	macs, e := v.allowedMACs()
	if e != nil || len(macs) != 2 {
		t.Fatal(macs, e)
	}
}
