package main

import (
	"strings"
	"testing"
)

func TestWifiChannelParsingAndBandSelection(t *testing.T) {
	if f, err := ChannelToFreq(5); err != nil || f != 2432 {
		t.Fatalf("ChannelToFreq(5) = (%d, %v)", f, err)
	}
	if f, err := ChannelToFreq(149); err != nil || f != 5745 {
		t.Fatalf("ChannelToFreq(149) = (%d, %v)", f, err)
	}
	if ch, ok := FreqToChannel(5745); !ok || ch != 149 {
		t.Fatalf("FreqToChannel(5745) = (%d, %v)", ch, ok)
	}
	chs, freqs, err := ParsePreferredChannels("149， 5, 149")
	if err != nil {
		t.Fatal(err)
	}
	if len(chs) != 2 || chs[0] != 5 || chs[1] != 149 || freqs[0] != 2432 || freqs[1] != 5745 {
		t.Fatalf("unexpected channels/freqs: %v / %v", chs, freqs)
	}

	phyOut := `
			* 2412 MHz [1] (20.0 dBm)
			* 2432 MHz [5] (20.0 dBm)
			* 2467 MHz [12] (disabled)
			* 5260 MHz [52] (20.0 dBm) (radar detection, no IR)
	`
	parsed := ParseIwPhyChannels(phyOut)
	if len(parsed) != 3 {
		t.Fatalf("expected 3 enabled channels, got %d: %+v", len(parsed), parsed)
	}
	if parsed[0].Band != "2.4 GHz" || parsed[2].Band != "5 GHz" || !parsed[2].Radar || !parsed[2].NoIR {
		t.Fatalf("unexpected channel flags: %+v", parsed)
	}
}

func TestWifiSessionStickinessCooldownAndPreferredChannels(t *testing.T) {
	now := 100.0
	clock := func() float64 { return now }
	sess, err := NewWifiSession("NCHU_Wireless", "ath1", "", 3.0, 30.0, 2, clock, []int{5745}, true)
	if err != nil {
		t.Fatal(err)
	}
	link := &LinkInfo{
		BSSID:     "72:82:3D:6E:7A:58",
		SSID:      "NCHU_Wireless",
		Freq:      5745,
		SignalDBm: -55,
		HasSignal: true,
		Interface: "ath1",
		IfIndex:   12,
	}
	if st := sess.ObserveLink(link, &LeaseInfo{IPv4: "10.86.10.2", Gateway: "10.86.10.1"}, now); st != "leased" {
		t.Fatalf("expected leased, got %s", st)
	}
	gen := sess.Generation
	if !sess.ObservePortal(gen, true, now) || sess.State != "online" {
		t.Fatalf("expected online state")
	}

	now += 10
	sess.ObserveLoss(now, "link_lost")
	if sess.ReconnectDue(now) {
		t.Fatalf("should respect reconnect delay")
	}
	now += 4
	if !sess.ReconnectDue(now) {
		t.Fatalf("reconnect should be due")
	}
	cands := []ScanCandidate{
		{SSID: "NCHU_Wireless", BSSID: "12:82:3d:40:de:62", Freq: 2432, SignalDBm: -40},
		{SSID: "NCHU_Wireless", BSSID: "72:82:3d:6e:7a:58", Freq: 5745, SignalDBm: -68},
	}
	plan := sess.ReconnectPlan(cands, now)
	if plan == nil || plan.Action != "associate" || plan.Freq != 5745 || plan.BSSID != "72:82:3d:6e:7a:58" {
		t.Fatalf("strict channel plan mismatch: %+v", plan)
	}

	// Exceed failure limit -> cooled down -> triggers scan when no other 5 GHz candidate exists.
	_ = sess.MarkAttempt("72:82:3d:6e:7a:58", now)
	_ = sess.MarkAttempt("72:82:3d:6e:7a:58", now)
	plan2 := sess.ReconnectPlan(cands, now)
	if plan2 == nil || plan2.Action != "scan" {
		t.Fatalf("expected scan when only strict-freq BSSID is cooled down: %+v", plan2)
	}

	block, err := WpaNetworkBlock("NCHU_Wireless", "72:82:3D:6E:7A:58", []int{5745})
	if err != nil || !strings.Contains(block, "scan_freq=5745") || !strings.Contains(block, "bssid=72:82:3d:6e:7a:58") {
		t.Fatalf("unexpected wpa block: %q (%v)", block, err)
	}
}
