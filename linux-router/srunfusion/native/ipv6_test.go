package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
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
	if e := v.ipv6Route("fd71:7171:1::/64", "br-lan", netSessions()[0]); e == nil {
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
		if strings.Join(args, " ") == "uci -q export dhcp" {
			return "package dhcp\n\nconfig dhcp 'lan'\n\toption ra 'hybrid'\n", nil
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

// fakeUCI serves the dhcp package from values; *.dns keys render as lists.
func fakeUCI(t *testing.T, values map[string]string) map[string]string {
	previous := RunCommand
	RunCommand = func(args []string, input string) (string, error) {
		if len(args) < 3 || args[0] != "uci" {
			return previous(args, input)
		}
		_, _ = previous(args, input)
		switch {
		case strings.Join(args, " ") == "uci -q export dhcp":
			sections := map[string][]string{}
			var order []string
			for key, value := range values {
				parts := strings.SplitN(key, ".", 3)
				if len(parts) != 3 || parts[0] != "dhcp" {
					continue
				}
				if _, ok := sections[parts[1]]; !ok {
					order = append(order, parts[1])
				}
				kind := "option"
				if parts[2] == "dns" {
					kind = "list"
				}
				sections[parts[1]] = append(sections[parts[1]], "\t"+kind+" "+parts[2]+" '"+value+"'\n")
			}
			out := "package dhcp\n"
			for _, section := range order {
				out += "\nconfig dhcp '" + section + "'\n" + strings.Join(sections[section], "")
			}
			return out, nil
		case args[1] == "set" || args[1] == "add_list":
			pair := strings.SplitN(args[2], "=", 2)
			values[pair[0]] = pair[1]
		case args[1] == "-q" && args[2] == "get":
			if value, ok := values[args[3]]; ok {
				return value + "\n", nil
			}
			return "", errors.New("uci: Entry not found")
		case args[1] == "-q" && args[2] == "delete":
			delete(values, args[3])
		}
		return "", nil
	}
	t.Cleanup(func() { RunCommand = previous })
	return values
}
func assertUCI(t *testing.T, got map[string]string, want map[string]string) {
	t.Helper()
	for key, value := range want {
		if got[key] != value {
			t.Fatalf("%s = %q, want %q; uci %v", key, got[key], value, got)
		}
	}
}
func TestNativeLANRAStopsAutomaticRouterDNSAndRestoresIt(t *testing.T) {
	v, _ := ipv6Fixture(t)
	v.Config.IPv6["configure_lan"] = true
	uci := fakeUCI(t, map[string]string{"dhcp.lan.ra": "hybrid"})
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	assertUCI(t, uci, map[string]string{"dhcp.lan.ra": "server", "dhcp.lan.dhcpv6": "server", "dhcp.lan.dns_service": "0", "dhcp.lan.ra_dns": "0"})
	uci["dhcp.lan.dns_service"] = "1"
	if e := v.Cleanup(); e != nil {
		t.Fatal(e)
	}
	if want := map[string]string{"dhcp.lan.ra": "hybrid", "dhcp.lan.dns_service": "1"}; !reflect.DeepEqual(uci, want) {
		t.Fatal("cleanup did not CAS-restore LAN DNS options", uci)
	}
}
func TestNativeLANRAKeepsExplicitDNSAdvertised(t *testing.T) {
	v, _ := ipv6Fixture(t)
	v.Config.IPv6["configure_lan"] = true
	uci := fakeUCI(t, map[string]string{"dhcp.lan.dns": "fd00::53", "dhcp.lan.ra_dns": "1"})
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	assertUCI(t, uci, map[string]string{"dhcp.lan.dns_service": "0", "dhcp.lan.ra_dns": "1", "dhcp.lan.dns": "fd00::53"})
	if e := v.Cleanup(); e != nil {
		t.Fatal(e)
	}
	if want := map[string]string{"dhcp.lan.dns": "fd00::53", "dhcp.lan.ra_dns": "1"}; !reflect.DeepEqual(uci, want) {
		t.Fatal("cleanup changed administrator DNS options", uci)
	}
}
func TestNativeLANRAUpgradeFromLegacyPlanAppliesDNSGuard(t *testing.T) {
	v, _ := ipv6Fixture(t)
	v.Config.IPv6["configure_lan"] = true
	legacy := map[string]string{"dhcp.lan.ra": "server", "dhcp.lan.dhcpv6": "server", "dhcp.lan.ra_management": "1", "dhcp.lan.ra_default": "1"}
	uci := fakeUCI(t, map[string]string{})
	old := map[string]*uciValue{}
	for key, value := range legacy {
		uci[key] = value
		old[key] = nil
	}
	// The v1.0.0 signature had no LAN section or DNS guard component.
	signature := fmt.Sprint("nat66", "|", "fd71:7171:1::/64", "|", "ppp10", "|", 0, "|", "", "|", "iptables", "|", []string{"46:c2:ba:55:bf:f5"}, "|", true)
	journal := ipv6Journal{Mode: "nat66", Prefix: "fd71:7171:1::/64", Interface: "ppp10", LAN: "br-lan", Signature: signature, LANOld: old, LANOwned: legacy, Applied: true}
	if e := WriteJSON(filepath.Join(v.Runtime, "ipv6-plan.json"), journal); e != nil {
		t.Fatal(e)
	}
	upgraded := NewIPv6Manager(v.Config, v.Runtime)
	upgraded.Spawn = v.Spawn
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	if state, e := upgraded.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	assertUCI(t, uci, map[string]string{"dhcp.lan.ra": "server", "dhcp.lan.dns_service": "0", "dhcp.lan.ra_dns": "0"})
	if e := upgraded.Cleanup(); e != nil {
		t.Fatal(e)
	}
	if len(uci) != 0 {
		t.Fatal("cleanup left owned LAN options", uci)
	}
}
func TestNativeIPv6PlanDescribesLANDNSGuardWithoutUCICalls(t *testing.T) {
	v, k := ipv6Fixture(t)
	v.Config.IPv6["configure_lan"] = true
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	plan, e := NativeIPv6Plan(v.Config, []Session{s})
	if e != nil {
		t.Fatal(e)
	}
	commands := map[string]bool{}
	for _, args := range plan["commands"].([][]string) {
		commands[strings.Join(args, " ")] = true
	}
	for _, want := range []string{"uci set dhcp.lan.ra=server", "uci set dhcp.lan.dns_service=0", "uci set dhcp.lan.ra_dns=0"} {
		if !commands[want] {
			t.Fatal("plan misses", want, plan["commands"])
		}
	}
	for _, args := range k.Calls {
		if args[0] == "uci" {
			t.Fatal("plan touched UCI", args)
		}
	}
}
func TestNativeLANRAReconcilesDynamicExplicitDNSTransitions(t *testing.T) {
	v, k := ipv6Fixture(t)
	v.Config.IPv6["configure_lan"] = true
	uci := fakeUCI(t, map[string]string{})
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	assertUCI(t, uci, map[string]string{"dhcp.lan.dns_service": "0", "dhcp.lan.ra_dns": "0"})
	beforeReloads := len(k.Calls)
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	for _, args := range k.Calls[beforeReloads:] {
		if strings.Join(args, " ") == "/etc/init.d/odhcpd reload" {
			t.Fatal("steady-state apply reloaded odhcpd unnecessarily")
		}
	}
	// Transition 1: explicit DNS added under the same IPv6 signature restores ra_dns.
	uci["dhcp.lan.dns"] = "fd00::53"
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	if _, exists := uci["dhcp.lan.ra_dns"]; exists {
		t.Fatal("ra_dns=0 was not restored when explicit dns was added", uci)
	}
	assertUCI(t, uci, map[string]string{"dhcp.lan.dns_service": "0", "dhcp.lan.dns": "fd00::53"})
	// Transition 2: explicit DNS removed under the same signature re-applies ra_dns=0.
	delete(uci, "dhcp.lan.dns")
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	assertUCI(t, uci, map[string]string{"dhcp.lan.dns_service": "0", "dhcp.lan.ra_dns": "0"})
	if e := v.Cleanup(); e != nil {
		t.Fatal(e)
	}
	if len(uci) != 0 {
		t.Fatal("cleanup left owned options after transitions", uci)
	}
}
func TestNativeLANRANonDefaultSectionLeavesLanUntouched(t *testing.T) {
	v, _ := ipv6Fixture(t)
	v.Config.IPv6["configure_lan"] = true
	v.Config.IPv6["lan_uci_section"] = "guest"
	uci := fakeUCI(t, map[string]string{"dhcp.lan.ra": "relay", "dhcp.guest.ra": "disabled"})
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	assertUCI(t, uci, map[string]string{"dhcp.lan.ra": "relay", "dhcp.guest.ra": "server", "dhcp.guest.dns_service": "0", "dhcp.guest.ra_dns": "0"})
	if _, exists := uci["dhcp.lan.dns_service"]; exists {
		t.Fatal("default lan section was modified", uci)
	}
	if e := v.Cleanup(); e != nil {
		t.Fatal(e)
	}
	if want := map[string]string{"dhcp.lan.ra": "relay", "dhcp.guest.ra": "disabled"}; !reflect.DeepEqual(uci, want) {
		t.Fatal("cleanup did not restore non-default section", uci)
	}
}
func TestNativeLANRARestoreFailurePreservesJournalForRetry(t *testing.T) {
	v, _ := ipv6Fixture(t)
	v.Config.IPv6["configure_lan"] = true
	uci := fakeUCI(t, map[string]string{})
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	uci["dhcp.lan.dns"] = "fd00::53"
	failDelete := true
	base := RunCommand
	RunCommand = func(args []string, input string) (string, error) {
		if failDelete && strings.Join(args, " ") == "uci -q delete dhcp.lan.ra_dns" {
			return "", errors.New("uci lock error")
		}
		return base(args, input)
	}
	if _, e := v.Apply([]Session{s}); e == nil {
		t.Fatal("expected error when uci delete fails")
	}
	if v.Journal.LANOwned["dhcp.lan.ra_dns"] != "0" {
		t.Fatal("failed restore dropped ra_dns ownership", v.Journal.LANOwned)
	}
	failDelete = false
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	if _, exists := uci["dhcp.lan.ra_dns"]; exists {
		t.Fatal("retry did not restore ra_dns", uci)
	}
	if _, owned := v.Journal.LANOwned["dhcp.lan.ra_dns"]; owned {
		t.Fatal("successful retry kept stale ownership", v.Journal.LANOwned)
	}
}
func TestNativeCleanupFailingUCIExportPreservesJournalForRetry(t *testing.T) {
	v, _ := ipv6Fixture(t)
	v.Config.IPv6["configure_lan"] = true
	uci := fakeUCI(t, map[string]string{})
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	failExport := true
	base := RunCommand
	RunCommand = func(args []string, input string) (string, error) {
		if failExport && strings.Join(args, " ") == "uci -q export dhcp" {
			return "", errors.New("uci I/O error")
		}
		return base(args, input)
	}
	if e := v.Cleanup(); e == nil {
		t.Fatal("expected cleanup error when uci export fails")
	}
	if len(v.Journal.LANOld) == 0 {
		t.Fatal("cleanup cleared journal after uci export failure")
	}
	failExport = false
	if e := v.Cleanup(); e != nil {
		t.Fatal(e)
	}
	if len(uci) != 0 {
		t.Fatal("retry cleanup left owned options", uci)
	}
}
func TestNativeCleanupPartialListRestoreCompletesOnRetry(t *testing.T) {
	v, _ := ipv6Fixture(t)
	v.Config.IPv6["configure_lan"] = true
	lists := map[string][]string{"dhcp.lan.ra_dns": {"fd00::1", "fd00::2"}}
	scalars := map[string]string{}
	failSecond := true
	addCount := 0
	previous := RunCommand
	RunCommand = func(args []string, input string) (string, error) {
		if len(args) < 3 || args[0] != "uci" {
			return previous(args, input)
		}
		_, _ = previous(args, input)
		switch {
		case strings.Join(args, " ") == "uci -q export dhcp":
			out := "package dhcp\n\nconfig dhcp 'lan'\n"
			for key, vals := range lists {
				for _, val := range vals {
					out += "\tlist " + strings.TrimPrefix(key, "dhcp.lan.") + " '" + val + "'\n"
				}
			}
			for key, val := range scalars {
				out += "\toption " + strings.TrimPrefix(key, "dhcp.lan.") + " '" + val + "'\n"
			}
			return out, nil
		case args[1] == "set":
			pair := strings.SplitN(args[2], "=", 2)
			delete(lists, pair[0])
			scalars[pair[0]] = pair[1]
		case args[1] == "add_list":
			pair := strings.SplitN(args[2], "=", 2)
			if pair[0] == "dhcp.lan.ra_dns" {
				addCount++
				if failSecond && addCount == 2 {
					return "", errors.New("uci write error")
				}
			}
			delete(scalars, pair[0])
			lists[pair[0]] = append(lists[pair[0]], pair[1])
		case args[1] == "-q" && args[2] == "delete":
			delete(scalars, args[3])
			delete(lists, args[3])
		}
		return "", nil
	}
	t.Cleanup(func() { RunCommand = previous })
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	if state, e := v.Apply([]Session{s}); e != nil || state["state"] != "applied" {
		t.Fatal(state, e)
	}
	if scalars["dhcp.lan.ra_dns"] != "0" {
		t.Fatal("apply did not set ra_dns=0", scalars)
	}
	if e := v.Cleanup(); e == nil {
		t.Fatal("expected cleanup error on second add_list")
	}
	if !reflect.DeepEqual(lists["dhcp.lan.ra_dns"], []string{"fd00::1"}) {
		t.Fatal("expected partial list after failed restore", lists)
	}
	failSecond = false
	restarted := NewIPv6Manager(v.Config, v.Runtime)
	restarted.Spawn = v.Spawn
	if e := restarted.Cleanup(); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(lists["dhcp.lan.ra_dns"], []string{"fd00::1", "fd00::2"}) {
		t.Fatal("retry did not restore complete list", lists)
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

func TestNativeIPv6InstallsLocalReturnRuleAndConnectedLANRoute(t *testing.T) {
	v, k := ipv6Fixture(t)
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	plan, e := NativeIPv6Plan(v.Config, []Session{s})
	if e != nil {
		t.Fatal(e)
	}
	planCmds := []string{}
	for _, cmd := range plan["commands"].([][]string) {
		planCmds = append(planCmds, strings.Join(cmd, " "))
	}
	joinedPlan := strings.Join(planCmds, "\n")
	for _, want := range []string{
		"ip -6 route add table 18660 fd71:7171:1::/64 dev br-lan",
		"ip -6 rule add priority 12650 from fd71:7171:1::/64 to fd71:7171:1::/64 lookup main",
	} {
		if !strings.Contains(joinedPlan, want) {
			t.Fatalf("plan missing %q:\n%s", want, joinedPlan)
		}
	}
	state, e := v.Apply([]Session{s})
	if e != nil || state["state"] != "applied" {
		t.Fatalf("apply failed: %v %+v", e, state)
	}
	var sawConnected, sawLocalRule bool
	for _, args := range k.Calls {
		line := strings.Join(args, " ")
		if line == "ip -6 route add table 18660 fd71:7171:1::/64 dev br-lan" {
			sawConnected = true
		}
		if line == "ip -6 rule add priority 12650 from fd71:7171:1::/64 to fd71:7171:1::/64 lookup main" {
			sawLocalRule = true
		}
	}
	if !sawConnected || !sawLocalRule {
		t.Fatalf("missing local return routing: connected=%v localRule=%v", sawConnected, sawLocalRule)
	}
	if !v.Owner.has([]string{"ip", "-6", "route", "del", "table", "18660", "fd71:7171:1::/64", "dev", "br-lan"}) {
		t.Fatalf("connected LAN route not tracked in resource owner: %+v", v.Owner.Log.Resources)
	}
	if !v.Owner.has([]string{"ip", "-6", "rule", "del", "priority", "12650", "from", "fd71:7171:1::/64", "to", "fd71:7171:1::/64", "lookup", "main"}) {
		t.Fatalf("local return rule not tracked in resource owner: %+v", v.Owner.Log.Resources)
	}
	k.Calls = nil
	if e := v.Cleanup(); e != nil {
		t.Fatal(e)
	}
	var delLocalRule bool
	for _, args := range k.Calls {
		line := strings.Join(args, " ")
		if line == "ip -6 rule del priority 12650 from fd71:7171:1::/64 to fd71:7171:1::/64 lookup main" {
			delLocalRule = true
		}
	}
	if !delLocalRule || len(v.Owner.Log.Resources) != 0 {
		t.Fatalf("cleanup missed local return routing: delLocalRule=%v remaining=%+v", delLocalRule, v.Owner.Log.Resources)
	}
}

func TestNativeIPv6CoexistsWithPreexistingLocalReturnRuleAndRecoversStaleOwnRule(t *testing.T) {
	v, k := ipv6Fixture(t)
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	previous := RunCommand
	RunCommand = func(args []string, input string) (string, error) {
		if strings.Join(args, " ") == "ip -6 rule show" {
			return "12650:\tfrom fd71:7171:1::/64 to fd71:7171:1::/64 lookup main\n12660:\tfrom fd71:7171:1::/64 lookup 18660\n", nil
		}
		if strings.Join(args, " ") == "ip -6 route show table all" {
			return "default dev ppp10 table 18660 metric 1024\n", nil
		}
		return previous(args, input)
	}
	state, e := v.Apply([]Session{s})
	if e != nil || state["state"] != "applied" {
		t.Fatalf("expected coexistence/self-heal with existing 12650/12660, got err=%v state=%+v", e, state)
	}
	for _, args := range k.Calls {
		if strings.Join(args, " ") == "ip -6 rule add priority 12650 from fd71:7171:1::/64 to fd71:7171:1::/64 lookup main" {
			t.Fatal("duplicated external 12650 rule")
		}
	}
	k.Calls = nil
	if e := v.Cleanup(); e != nil {
		t.Fatal(e)
	}
	for _, args := range k.Calls {
		if strings.Join(args, " ") == "ip -6 rule del priority 12650 from fd71:7171:1::/64 to fd71:7171:1::/64 lookup main" {
			t.Fatal("deleted external admin 12650 rule on cleanup")
		}
	}
}

func TestNativeIPv6AllowAllAcceptsWholeLANPrefixInIP6TablesAndNFT(t *testing.T) {
	v, k := ipv6Fixture(t)
	v.Config.IPv6["allow_all"] = true
	v.Config.IPv6["devices"] = []M{}
	s := netSessions()[0]
	s.IPv6 = "2409:100::1"
	plan, e := NativeIPv6Plan(v.Config, []Session{s})
	if e != nil {
		t.Fatal(e)
	}
	fw := object(plan["firewall"])
	if !boolean(fw, "allow_all", false) || boolean(fw, "deny_unselected", true) || text(fw, "native_table", "") != "srunfusion6" {
		t.Fatalf("unexpected allow_all firewall plan: %+v", fw)
	}
	state, e := v.Apply([]Session{s})
	if e != nil || state["state"] != "applied" {
		t.Fatalf("ip6tables allow_all failed: %v %+v", e, state)
	}
	payload := strings.Join(k.Inputs, "\n")
	if !strings.Contains(payload, "-A SF_FWD6 -i br-lan -o ppp10 -s fd71:7171:1::/64 -j ACCEPT") || strings.Contains(payload, "-j DROP") {
		t.Fatalf("unexpected SF_FWD6 allow_all payload:\n%s", payload)
	}

	v2, k2 := ipv6Fixture(t)
	v2.Config.IPv6["allow_all"] = true
	v2.Config.IPv6["devices"] = []M{}
	v2.Config.Routing = M{"backend": "nft"}
	tableCreated := false
	prev := RunCommand
	RunCommand = func(args []string, input string) (string, error) {
		if strings.Join(args, " ") == "nft -f -" && strings.Contains(input, "add table inet srunfusion6") {
			tableCreated = true
		}
		if strings.Join(args, " ") == "nft list table inet srunfusion6" {
			if !tableCreated {
				return "Error: No such file or directory", errors.New("no such table")
			}
			return "table inet srunfusion6 {}", nil
		}
		if strings.Join(args, " ") == "nft list chain inet fw4 forward" {
			return "Error: No such file or directory", errors.New("no fw4")
		}
		return prev(args, input)
	}
	if _, e := v2.Apply([]Session{s}); e != nil {
		t.Fatalf("nft allow_all failed: %v", e)
	}
	nftPayload := strings.Join(k2.Inputs, "\n")
	if !strings.Contains(nftPayload, `add rule inet srunfusion6 forward iifname "br-lan" oifname "ppp10" ip6 saddr fd71:7171:1::/64 accept`) || strings.Contains(nftPayload, " drop\n") {
		t.Fatalf("unexpected nft allow_all payload:\n%s", nftPayload)
	}
	k2.Calls = nil
	if e := v2.Cleanup(); e != nil {
		t.Fatal(e)
	}
	deletedTable := false
	for _, args := range k2.Calls {
		if strings.Join(args, " ") == "nft delete table inet srunfusion6" {
			deletedTable = true
		}
	}
	if !deletedTable {
		t.Fatalf("nft cleanup did not delete inet srunfusion6: %+v", k2.Calls)
	}
}
