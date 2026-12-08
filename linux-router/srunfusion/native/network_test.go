package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

type nativeNetKernel struct {
	Calls   [][]string
	Inputs  []string
	Rules   string
	Chains  map[string]bool
	Sources map[string]string
	Tables  map[string]string
}

func (k *nativeNetKernel) run(args []string, input string) (string, error) {
	k.Calls = append(k.Calls, append([]string{}, args...))
	if input != "" {
		k.Inputs = append(k.Inputs, input)
	}
	key := strings.Join(args, " ")
	if key == "ip -4 rule show" {
		return k.Rules, nil
	}
	if key == "ip -4 route show table all" {
		return "default dev eth0 table main", nil
	}
	if strings.HasPrefix(key, "ip -4 route add table ") && indexOf(args, "default") >= 0 {
		k.Tables[args[5]] = args[indexOf(args, "dev")+1]
	}
	if strings.HasPrefix(key, "ip -4 rule add ") && indexOf(args, "from") >= 0 {
		k.Sources[args[indexOf(args, "from")+1]] = args[len(args)-1]
	}
	if strings.HasPrefix(key, "ip -4 route get ") {
		src := args[len(args)-1]
		return "1.1.1.1 dev " + k.Tables[k.Sources[src+"/32"]], nil
	}
	if len(args) > 0 && (args[0] == "iptables" || args[0] == "ip6tables") {
		if at := indexOf(args, "-S"); at >= 0 {
			if !k.Chains[args[at+1]] {
				return "No chain/target/match by that name", errors.New("not found")
			}
		}
		if at := indexOf(args, "-N"); at >= 0 {
			k.Chains[args[at+1]] = true
		}
		if at := indexOf(args, "-X"); at >= 0 {
			delete(k.Chains, args[at+1])
		}
	}
	if len(args) > 0 && args[0] == "nft" && input == "" {
		return "No such file or directory", errors.New("not found")
	}
	return "", nil
}
func newNativeKernel(t *testing.T) *nativeNetKernel {
	k := &nativeNetKernel{Chains: map[string]bool{}, Sources: map[string]string{}, Tables: map[string]string{}}
	previous := RunCommand
	RunCommand = k.run
	t.Cleanup(func() { RunCommand = previous })
	return k
}
func netSessions() []Session {
	return []Session{{ID: "a", Interface: "ppp10", IPv4: "10.31.1.2", Peer: "10.31.0.1", Weight: 3, Up: true}, {ID: "b", Interface: "ppp11", IPv4: "10.31.1.3", Peer: "10.31.0.1", Weight: 1, Up: true}}
}
func TestNativeClassifierStrategiesAndConnectionStickiness(t *testing.T) {
	rows := netSessions()
	for _, policy := range []string{"balanced", "equal", "round_robin", "primary"} {
		rule := iptablesClassifier(rows, policy, "192.168.6.0/24")
		if strings.Index(rule, "--restore-mark") > strings.Index(rule, "! --ctstate NEW") {
			t.Fatal("sticky restore must precede new classification")
		}
		if !strings.Contains(rule, "-m mark ! --mark 0/0x00ff0000 -j DROP") {
			t.Fatal("offline marks must drop")
		}
		switch policy {
		case "balanced":
			if !strings.Contains(rule, "--probability 0.75000000000") {
				t.Fatal(rule)
			}
		case "equal":
			if !strings.Contains(rule, "--probability 0.50000000000") {
				t.Fatal(rule)
			}
		case "round_robin":
			if !strings.Contains(rule, "--every 2 --packet 0") {
				t.Fatal(rule)
			}
		case "primary":
			if strings.Contains(rule, "--set-xmark 0x000c0000") {
				t.Fatal("secondary selected")
			}
		}
	}
}
func TestNativeSourceTablesAndOwnershipNeverFlushGlobalState(t *testing.T) {
	k := newNativeKernel(t)
	c := DefaultConfig()
	c.Routing = M{"enabled": true, "backend": "iptables"}
	n := NewNetworkManager(c, t.TempDir())
	if _, e := n.Apply(netSessions(), true); e != nil {
		t.Fatal(e)
	}
	for _, unit := range []int{10, 11} {
		if _, ok := k.Tables[fmt.Sprint(18100+unit)]; !ok {
			t.Fatal("missing native source table")
		}
	}
	if e := n.Cleanup(); e != nil {
		t.Fatal(e)
	}
	for _, args := range k.Calls {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "SR71") || joined == "iptables -F" || strings.Contains(joined, "conntrack -F") {
			t.Fatal("global/legacy mutation", joined)
		}
	}
}
func TestNativeRefusesPythonOverlappingMarksBeforeMutation(t *testing.T) {
	k := newNativeKernel(t)
	k.Rules = "11010: from all fwmark 0xb0000/0xff0000 lookup 17110\n"
	c := DefaultConfig()
	c.Routing = M{"enabled": true, "backend": "iptables"}
	_, e := NewNetworkManager(c, t.TempDir()).Apply(netSessions(), true)
	if e == nil {
		t.Fatal("accepted active Python marks")
	}
	for _, args := range k.Calls {
		if indexOf(args, "add") >= 0 || indexOf(args, "-N") >= 0 {
			t.Fatal("mutated before conflict check")
		}
	}
}
func TestNativeNFTUsesSeparateTableAndFourRealSelectors(t *testing.T) {
	for _, policy := range []string{"balanced", "equal", "round_robin", "primary"} {
		body := nftClassifier(netSessions(), policy, "br-lan", "192.168.6.0/24")
		if !strings.Contains(body, "srunfusion") || !strings.Contains(body, "ct mark set") || !strings.Contains(body, "ct state != new return") {
			t.Fatal(body)
		}
		if policy == "round_robin" && !strings.Contains(body, "numgen inc mod 2 vmap") {
			t.Fatal(body)
		}
		if policy == "balanced" && !strings.Contains(body, "0-2 : jump mark_0") {
			t.Fatal(body)
		}
		if policy == "equal" && !strings.Contains(body, "numgen random mod 2 vmap") {
			t.Fatal(body)
		}
		if strings.Contains(body, "| (ct mark") || strings.Contains(body, "| (meta mark") || strings.Contains(body, "| numgen") {
			t.Fatal("non-constant bitwise or expression in nftables rules: " + body)
		}
	}
}
func TestNativeOfflineEntryRetainsDropInsteadOfMovingToDefault(t *testing.T) {
	body := iptablesClassifier(nil, "round_robin", "192.168.6.0/24")
	if !strings.Contains(body, "-A SF_MARK -j DROP\nCOMMIT") || strings.Contains(body, "--set-xmark") {
		t.Fatal(body)
	}
}
func TestNativeReusedUnitClearsOldAccountResourcesBeforeNewSource(t *testing.T) {
	k := newNativeKernel(t)
	c := DefaultConfig()
	c.Routing = M{"enabled": true, "backend": "iptables"}
	n := NewNetworkManager(c, t.TempDir())
	rows := netSessions()
	if _, e := n.Apply(rows, true); e != nil {
		t.Fatal(e)
	}
	k.Calls = nil
	oldRun := RunCommand
	RunCommand = func(args []string, input string) (string, error) {
		if strings.Join(args, " ") == "ip -4 route show table all" {
			return "default dev ppp10 table 18110\ndefault dev ppp11 table 18111", nil
		}
		return oldRun(args, input)
	}
	rows[0].ID = "newaccount"
	rows[0].IPv4 = "10.31.1.9"
	if _, e := n.Apply(rows, true); e != nil {
		t.Fatal(e)
	}
	deleteAt, addAt := -1, -1
	for i, args := range k.Calls {
		key := strings.Join(args, " ")
		if strings.Contains(key, "rule del priority 12010") {
			deleteAt = i
		}
		if strings.Contains(key, "rule add priority 12010 from 10.31.1.9") {
			addAt = i
		}
	}
	if deleteAt < 0 || addAt < deleteAt {
		t.Fatal("reused unit was installed before old source cleanup", k.Calls)
	}
}
func TestNativeCleanupRetainsOwnershipOnInspectionPermissionError(t *testing.T) {
	newNativeKernel(t)
	o := newResourceOwner(t.TempDir() + "/owner.json")
	o.Log.Resources = []ownedResource{{"firewall", []string{"iptables", "-w", "-t", "filter", "-D", "FORWARD", "-j", "SF_TEST"}}}
	RunCommand = func(args []string, input string) (string, error) { return "Permission denied", errors.New("denied") }
	if e := o.remove(""); e == nil {
		t.Fatal("permission error treated as absent")
	}
	if len(o.Log.Resources) != 1 {
		t.Fatal("lost ownership despite failed inspection")
	}
}
func TestNativeFW4EqualLengthChangedRuleGetsDistinctOwnership(t *testing.T) {
	newNativeKernel(t)
	o := newResourceOwner(t.TempDir() + "/owner.json")
	first := `iifname "br-lan" oifname "ppp10" ip saddr 192.168.6.0/24 accept`
	second := strings.ReplaceAll(first, "192.168.6.0", "192.168.7.0")
	raw := ""
	inserts := 0
	RunCommand = func(args []string, input string) (string, error) {
		if input != "" {
			inserts++
			comment := strings.Split(strings.Split(input, " comment ")[1], "\n")[0]
			raw += input[:len(input)-1] + fmt.Sprintf(" # handle %d\n", inserts)
			_ = comment
		}
		return raw, nil
	}
	if e := nftOwnedForward(&o, "forward:a", first); e != nil {
		t.Fatal(e)
	}
	if e := nftOwnedForward(&o, "forward:a", second); e != nil {
		t.Fatal(e)
	}
	if inserts != 2 {
		t.Fatal("same-length rule silently reused old forwarding grant")
	}
}
func TestNativeNFTClampsBothTCPDirections(t *testing.T) {
	k := newNativeKernel(t)
	c := DefaultConfig()
	n := NewNetworkManager(c, t.TempDir())
	if e := n.nft(netSessions(), "balanced", "br-lan", "192.168.6.0/24"); e != nil {
		t.Fatal(e)
	}
	body := strings.Join(k.Inputs, "\n")
	for _, want := range []string{`mss iifname "br-lan" oifname "ppp10"`, `mss iifname "ppp10" oifname "br-lan"`} {
		if !strings.Contains(body, want) {
			t.Fatal("missing direction", want)
		}
	}
}

func TestNativeCampusNATMasqueradeAppliedToIPTablesAndNFT(t *testing.T) {
	k := newNativeKernel(t)
	c := DefaultConfig()
	n := NewNetworkManager(c, t.TempDir())
	if e := n.nft(netSessions(), "balanced", "br-lan", "192.168.6.0/24"); e != nil {
		t.Fatal(e)
	}
	nftBody := strings.Join(k.Inputs, "\n")
	if !strings.Contains(nftBody, "172.16.0.0/12") || !strings.Contains(nftBody, "masquerade") {
		t.Fatal("nft missing campus NAT masquerade rule")
	}

	k2 := newNativeKernel(t)
	n2 := NewNetworkManager(c, t.TempDir())
	if e := n2.iptables(netSessions(), "balanced", "br-lan", "192.168.6.0/24"); e != nil {
		t.Fatal(e)
	}
	iptBody := strings.Join(k2.Inputs, "\n")
	if !strings.Contains(iptBody, "172.16.0.0/12") || !strings.Contains(iptBody, "MASQUERADE") {
		t.Fatal("iptables missing campus NAT MASQUERADE rule")
	}
}

func TestNativeClassifierExcludesFakeIPRange(t *testing.T) {
	ipt := iptablesClassifier(netSessions(), "balanced", "192.168.6.0/24")
	fakeIPRule := "-A SF_MARK -d 198.18.0.0/15 -j RETURN"
	if !strings.Contains(ipt, fakeIPRule) {
		t.Fatalf("iptables classifier missing Fake-IP exclusion: %s", ipt)
	}
	if strings.Index(ipt, fakeIPRule) > strings.Index(ipt, "--restore-mark") {
		t.Fatalf("Fake-IP exclusion must precede CONNMARK restore: %s", ipt)
	}

	nft := nftClassifier(netSessions(), "balanced", "br-lan", "192.168.6.0/24")
	nftFakeIPRule := "add rule inet srunfusion classify ip daddr 198.18.0.0/15 return"
	if !strings.Contains(nft, nftFakeIPRule) {
		t.Fatalf("nft classifier missing Fake-IP exclusion: %s", nft)
	}
	if strings.Index(nft, nftFakeIPRule) > strings.Index(nft, "ct mark & 0x00ff0000") {
		t.Fatalf("nft Fake-IP exclusion must precede ct mark restore: %s", nft)
	}
}

func TestNativeFwmarkPreflightDiagnosticsAndOpenClashMaskCoexistence(t *testing.T) {
	k := newNativeKernel(t)
	k.Rules = "32765: from all fwmark 0x162 lookup 354\n"
	c := DefaultConfig()
	c.Routing = M{"enabled": true, "backend": "iptables"}
	_, err := NewNetworkManager(c, t.TempDir()).Apply(netSessions(), true)
	if err == nil {
		t.Fatal("accepted unmasked OpenClash fwmark rule")
	}
	msg := err.Error()
	if !strings.Contains(msg, "fwmark 0x162 lookup 354") || !strings.Contains(msg, "/0xffff") || !strings.Contains(msg, "0x00ff0000") {
		t.Fatalf("unmasked fwmark diagnostic missing rule or mask hint: %s", msg)
	}
	for _, args := range k.Calls {
		if indexOf(args, "add") >= 0 || indexOf(args, "-N") >= 0 {
			t.Fatal("mutated before unmasked fwmark conflict check")
		}
	}

	k2 := newNativeKernel(t)
	k2.Rules = "32765: from all fwmark 0x162/0xffff lookup 354\n"
	if _, err := NewNetworkManager(c, t.TempDir()).Apply(netSessions(), true); err != nil {
		t.Fatalf("rejected non-overlapping /0xffff OpenClash fwmark rule: %v", err)
	}
}
