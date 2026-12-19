package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestProbeWifiCapabilitiesSelectDefaultAndChannelValidation(t *testing.T) {
	run := func(args []string) (string, error) {
		key := strings.Join(args, " ")
		switch key {
		case "iw dev":
			return "phy#1\n\tInterface ath1\n\t\ttype managed\n\t\tssid NCHU_Wireless\nphy#2\n\tInterface ath2\n\t\ttype managed\n", nil
		case "iw phy phy1 info":
			return "\t\t* 2412 MHz [1] (20.0 dBm)\n\t\t* 2432 MHz [5] (20.0 dBm)\n", nil
		case "iw phy phy2 info":
			return "\t\t* 5745 MHz [149] (20.0 dBm)\n", nil
		default:
			return "", StationError("unexpected")
		}
	}
	caps := ProbeWifiCapabilities(run)
	ifaces := object(caps["interfaces"])
	if len(ifaces) != 2 {
		t.Fatalf("expected 2 interfaces, got %+v", caps)
	}
	ath1 := ifaces["ath1"].(M)
	ath2 := ifaces["ath2"].(M)
	chosen := SelectDefaultWifiInterface([]M{
		{"name": "ath2", "phy": "phy2", "bands": ath2["bands"], "channels": ath2["channels"], "can_scan_ssid": false},
		{"name": "ath1", "phy": "phy1", "bands": ath1["bands"], "channels": ath1["channels"], "can_scan_ssid": true, "signal_dbm": -62.0},
	}, "NCHU_Wireless")
	if chosen == nil || text(chosen, "name", "") != "ath1" {
		t.Fatalf("expected ath1 as default, got %+v", chosen)
	}

	if err := ValidateWifiChannelCapability(M{"interface": "ath1", "preferred_channel": "5"}, caps); err != nil {
		t.Fatalf("valid channel rejected: %v", err)
	}
	if err := ValidateWifiChannelCapability(M{"interface": "ath1", "preferred_channel": "149"}, caps); err == nil {
		t.Fatalf("unsupported 5G channel on 2.4G interface should fail")
	}
}

func TestLinuxStationPinAPOrderForQSDK(t *testing.T) {
	var calls []string
	statusCalls := 0
	cfg := M{"interface": "ath1", "network": "campus", "ssid": "NCHU_Wireless"}
	st := NewLinuxStation(cfg)
	st.Profile = "0"
	st.Interface = "ath1"
	st.PauseFn = func(time.Duration) {}
	st.RunCmd = func(args []string) (string, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.HasSuffix(joined, "list_networks") {
			return "network id / ssid / bssid / flags\n0\tNCHU_Wireless\tany\t[CURRENT]\n", nil
		}
		if joined == "iw dev" {
			return "phy#1\n\tInterface ath1\n", nil
		}
		if joined == "iw dev ath1 info" {
			return "\ttype managed\n", nil
		}
		if strings.Contains(joined, " bssid 0 ") || strings.Contains(joined, " scan freq=") {
			return "OK\n", nil
		}
		if strings.HasSuffix(joined, " status") {
			statusCalls++
			if statusCalls == 1 {
				return "wpa_state=SCANNING\n", nil
			}
			return "wpa_state=COMPLETED\nbssid=72:82:3d:6e:7a:58\n", nil
		}
		if strings.HasSuffix(joined, " reassociate") {
			return "OK\n", nil
		}
		return "", nil
	}

	if err := st.PinAP("72:82:3d:6e:7a:58", true, 2432); err != nil {
		t.Fatalf("PinAP error: %v", err)
	}
	wantOrder := []string{
		"bssid 0 72:82:3d:6e:7a:58",
		"scan freq=2432",
	}
	idx := 0
	for _, c := range calls {
		if idx < len(wantOrder) && strings.Contains(c, wantOrder[idx]) {
			idx++
		}
		if strings.HasSuffix(c, " reassociate") {
			t.Fatalf("should skip reassociate when already COMPLETED on target BSSID: %v", calls)
		}
	}
	if idx != len(wantOrder) {
		t.Fatalf("PinAP calls out of order: %v", calls)
	}
}

type fakeStation struct {
	iface      string
	link       *LinkInfo
	lease      LeaseInfo
	ipv6       M
	pinned     []string
	refreshed  int
	stopped    bool
	scanReady  bool
	candidates []ScanCandidate
}

func (f *fakeStation) Snapshot() (string, *LinkInfo, LeaseInfo, error) {
	return f.iface, f.link, f.lease, nil
}
func (f *fakeStation) Candidates() ([]ScanCandidate, error) { return f.candidates, nil }
func (f *fakeStation) Scan() error                          { return nil }
func (f *fakeStation) ScanReady() bool                      { return f.scanReady }
func (f *fakeStation) PinAP(bssid string, reconnect bool, freq int) error {
	f.pinned = append(f.pinned, bssid)
	return nil
}
func (f *fakeStation) RefreshDHCP(string, *LinkInfo) error                 { f.refreshed++; return nil }
func (f *fakeStation) DHCPConfirmed(string, *LinkInfo, LeaseInfo) bool     { return true }
func (f *fakeStation) ClearDHCPRequest()                                   {}
func (f *fakeStation) RestorePin() error                                   { return nil }
func (f *fakeStation) Stop() error                                         { f.stopped = true; return nil }
func (f *fakeStation) GetIPv6Status() M                                    { return f.ipv6 }

type fakePortal struct {
	online bool
	logout int
}

func (p *fakePortal) Online(PortalLink) (bool, error) { return p.online, nil }
func (p *fakePortal) Authenticate(PortalLink, func() bool) (string, error) {
	p.online = true
	return "1", nil
}
func (p *fakePortal) Logout(PortalLink, string) error {
	p.logout++
	p.online = false
	return nil
}
func (p *fakePortal) ResourceReady(PortalLink) (bool, error) { return true, nil }

func TestWirelessManagerOnlineAndStopLogout(t *testing.T) {
	now := 10.0
	clock := func() float64 { return now }
	cfg := M{
		"interface":         "ath1",
		"network":           "campus",
		"ssid":              "NCHU_Wireless",
		"resource_url":      "http://web.nchu.edu.cn/",
		"reconnect_enabled": true,
	}
	st := &fakeStation{
		iface: "ath1",
		link: &LinkInfo{
			BSSID:     "72:82:3d:6e:7a:58",
			SSID:      "NCHU_Wireless",
			Freq:      2432,
			SignalDBm: -64,
			HasSignal: true,
			Interface: "ath1",
			IfIndex:   10,
		},
		lease: LeaseInfo{IPv4: "10.86.10.2", Gateway: "10.86.10.1"},
		ipv6: M{
			"ipv6":               "2409:8738::1",
			"ipv6_addresses":     []string{"2409:8738::1/64"},
			"ipv6_prefixes":      []string{},
			"ipv6_gateway":       "fe80::1",
			"ipv6_default_route": true,
			"ipv6_state":         "ready",
		},
	}
	portal := &fakePortal{}
	mgr := NewWirelessManager(cfg, st, portal, clock)

	s1 := mgr.Poll()
	if text(s1, "detail", "") != "stabilizing_association" {
		t.Fatalf("expected stabilizing_association on first poll, got %+v", s1)
	}
	now += wirelessSettleSec + 0.5
	s2 := mgr.Poll()
	if text(s2, "state", "") != "online" || text(s2, "resource", "") != "reachable" {
		t.Fatalf("expected online + reachable, got %+v", s2)
	}
	stopped := mgr.Stop()
	if text(stopped, "state", "") != "stopped" || portal.logout != 1 || !st.stopped {
		t.Fatalf("expected clean logout on Stop, got %+v (logout=%d, stopped=%v)", stopped, portal.logout, st.stopped)
	}

	// Verify WirelessIPv6Bridge respects wired owner.
	dir := t.TempDir()
	bridge := NewWirelessIPv6Bridge(dir, filepath.Join(dir, "config.json"), filepath.Join(dir, "status.json"), clock)
	bridge.WiredActiveFn = func(string) bool { return true }
	share := bridge.Update(s2)
	if !reflect.DeepEqual(share, M{"state": "owned_by_wired", "mode": "wired"}) {
		t.Fatalf("expected owned_by_wired, got %+v", share)
	}
	_ = os.RemoveAll(dir)
}

func TestFormatWpaCtrlCommandUppercasesVerbOnly(t *testing.T) {
	if got := formatWpaCtrlCommand([]string{"ping"}); got != "PING" {
		t.Fatalf("got %q want PING", got)
	}
	if got := formatWpaCtrlCommand([]string{"scan", "freq=5765"}); got != "SCAN freq=5765" {
		t.Fatalf("got %q want SCAN freq=5765", got)
	}
	if got := formatWpaCtrlCommand([]string{"bssid", "0", "62:82:3d:6e:83:d7"}); got != "BSSID 0 62:82:3d:6e:83:d7" {
		t.Fatalf("got %q", got)
	}
}

func TestApplyWpaClientSocketPermsForUjailNonRootOwner(t *testing.T) {
	// 1. Different UID (e.g. root client -> network:network ujail wpa_supplicant): chown + 0600.
	var gotChown [2]int
	var gotMode os.FileMode
	applyWpaClientSocketPerms(
		"/tmp/sf-test.sock", 101, 101, 0, 0, true,
		func(_ string, uid, gid int) error { gotChown = [2]int{uid, gid}; return nil },
		func(_ string, m os.FileMode) error { gotMode = m; return nil },
	)
	if gotChown != [2]int{101, 101} || gotMode != 0600 {
		t.Fatalf("expected chown(101,101)+0600, got chown=%v mode=%o", gotChown, gotMode)
	}

	// 2. Different UID when chown fails (non-root caller without CAP_CHOWN): fallback 0666.
	gotMode = 0
	applyWpaClientSocketPerms(
		"/tmp/sf-test.sock", 101, 101, 1000, 1000, true,
		func(string, int, int) error { return os.ErrPermission },
		func(_ string, m os.FileMode) error { gotMode = m; return nil },
	)
	if gotMode != 0666 {
		t.Fatalf("expected 0666 fallback on chown error, got %o", gotMode)
	}

	// 3. Same UID/GID: skip chown, keep 0600.
	chownCalled := false
	gotMode = 0
	applyWpaClientSocketPerms(
		"/tmp/sf-test.sock", 0, 0, 0, 0, true,
		func(string, int, int) error { chownCalled = true; return nil },
		func(_ string, m os.FileMode) error { gotMode = m; return nil },
	)
	if chownCalled || gotMode != 0600 {
		t.Fatalf("expected no chown + 0600 for same owner, got chownCalled=%v mode=%o", chownCalled, gotMode)
	}
}

func TestLinuxStationUsesNativeWpaCtrlWithoutWpaCli(t *testing.T) {
	cfg := M{"interface": "wlan0", "network": "srun_wifi", "ssid": "NCHU_Wireless", "ipv6_enabled": false}
	st := NewLinuxStation(cfg)
	st.IfIndexFn = func(string) (int, error) { return 7, nil }
	st.WpaCtrlFn = func(ctrlDir, iface string, args []string) (string, error) {
		switch args[0] {
		case "ping":
			return "PONG", nil
		case "list_networks":
			return "network id / ssid / bssid / flags\n0\tNCHU_Wireless\tany\t[CURRENT]", nil
		case "status":
			return "bssid=62:82:3d:6e:83:d7\nssid=NCHU_Wireless\nid=0\nwpa_state=COMPLETED", nil
		default:
			return "OK", nil
		}
	}
	st.RunCmd = func(argv []string) (string, error) {
		if len(argv) > 0 && argv[0] == "wpa_cli" {
			return "", StationError("missing_wpa_cli")
		}
		joined := strings.Join(argv, " ")
		switch joined {
		case "ubus call network.interface.srun_wifi status":
			return `{"up":true,"proto":"dhcp","device":"wlan0","l3_device":"wlan0","ipv4-address":[{"address":"10.86.192.70","mask":20}],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"10.86.192.1"}]}`, nil
		case "ubus call network.wireless status":
			return `{"radio0":{"interfaces":[{"ifname":"wlan0","config":{"mode":"sta","ssid":"NCHU_Wireless","network":["srun_wifi"]}}]}}`, nil
		case "iw dev":
			return "phy#0\n\tInterface wlan0\n\t\ttype managed\n", nil
		case "iw dev wlan0 info":
			return "Interface wlan0\n\ttype managed\n", nil
		case "iw dev wlan0 link":
			return "Connected to 62:82:3d:6e:83:d7 (on wlan0)\n\tSSID: NCHU_Wireless\n\tfreq: 5765\n\tsignal: -75 dBm\n", nil
		}
		return "", fmt.Errorf("unexpected cmd: %s", joined)
	}
	iface, link, lease, err := st.Snapshot()
	if err != nil {
		t.Fatalf("expected native unixgram wpa ctrl to bypass missing wpa_cli, got %v", err)
	}
	if iface != "wlan0" || link == nil || link.BSSID != "62:82:3d:6e:83:d7" || lease.IPv4 != "10.86.192.70" || lease.Gateway != "10.86.192.1" {
		t.Fatalf("unexpected snapshot: iface=%s link=%+v lease=%+v", iface, link, lease)
	}
	if st.PassiveControl {
		t.Fatal("should not enter passive mode when native wpa ctrl succeeded")
	}
}

func TestLinuxStationNetifdPassiveFallbackWithoutWpaCliOrSocket(t *testing.T) {
	cfg := M{"interface": "wlan0", "network": "srun_wifi", "ssid": "NCHU_Wireless", "ipv6_enabled": false}
	st := NewLinuxStation(cfg)
	st.IfIndexFn = func(string) (int, error) { return 7, nil }
	st.WpaCtrlFn = func(string, string, []string) (string, error) {
		return "", StationError("wpa_control_unavailable")
	}
	st.RunCmd = func(argv []string) (string, error) {
		if len(argv) > 0 && argv[0] == "wpa_cli" {
			return "", StationError("missing_wpa_cli")
		}
		joined := strings.Join(argv, " ")
		switch joined {
		case "ubus call network.interface.srun_wifi status":
			return `{"up":true,"proto":"dhcp","device":"wlan0","l3_device":"wlan0","ipv4-address":[{"address":"10.86.192.70","mask":20}],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"10.86.192.1"}]}`, nil
		case "ubus call network.wireless status":
			return `{"radio0":{"interfaces":[{"ifname":"wlan0","config":{"mode":"sta","ssid":"NCHU_Wireless","network":["srun_wifi"]}}]}}`, nil
		case "iw dev":
			return "phy#0\n\tInterface wlan0\n\t\ttype managed\n", nil
		case "iw dev wlan0 info":
			return "Interface wlan0\n\ttype managed\n", nil
		case "iw dev wlan0 link":
			return "Connected to 62:82:3d:6e:83:d7 (on wlan0)\n\tSSID: NCHU_Wireless\n\tfreq: 5765\n\tsignal: -75 dBm\n", nil
		}
		return "", fmt.Errorf("unexpected cmd: %s", joined)
	}
	iface, link, lease, err := st.Snapshot()
	if err != nil {
		t.Fatalf("expected netifd passive fallback without wpa_cli/socket, got %v", err)
	}
	if !st.PassiveControl || iface != "wlan0" || link == nil || link.BSSID != "62:82:3d:6e:83:d7" || lease.IPv4 != "10.86.192.70" {
		t.Fatalf("unexpected passive snapshot: passive=%v iface=%s link=%+v lease=%+v", st.PassiveControl, iface, link, lease)
	}
	if err := st.Scan(); err != nil {
		t.Fatalf("passive Scan should be a safe no-op, got %v", err)
	}
	if err := st.PinAP("62:82:3d:6e:83:d7", false, 5765); err != nil {
		t.Fatalf("passive PinAP should be a safe no-op, got %v", err)
	}
}

func TestLinuxStationAllowSharedRadioOptIn(t *testing.T) {
	sharedIw := func(argv []string) (string, error) {
		switch strings.Join(argv, " ") {
		case "iw dev":
			return "phy#1\n\tInterface wlan1-ap\n\t\ttype AP\n\tInterface wlan1-sta\n\t\ttype managed\n", nil
		case "iw dev wlan1-sta info":
			return "Interface wlan1-sta\n\ttype managed\n", nil
		}
		return "", fmt.Errorf("unexpected cmd: %v", argv)
	}
	strict := NewLinuxStation(M{"interface": "wlan1-sta", "ssid": "NCHU_Wireless"})
	strict.RunCmd = sharedIw
	if err := strict.assertDedicated("wlan1-sta"); err == nil || err.Error() != "radio_shared_with_other_interface" {
		t.Fatalf("default strict mode must reject shared radio, got %v", err)
	}
	shared := NewLinuxStation(M{"interface": "wlan1-sta", "ssid": "NCHU_Wireless", "allow_shared_radio": true})
	shared.RunCmd = sharedIw
	if err := shared.assertDedicated("wlan1-sta"); err != nil {
		t.Fatalf("allow_shared_radio=true should permit managed STA on shared phy, got %v", err)
	}
}
