package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTerminalDiffOnlyChangesRows(t *testing.T) {
	r := lineRenderer{}
	first := r.update("固定标题\n时间: 12:00:00\n固定页脚", 80, 24, false)
	if !strings.Contains(first, "\x1b[2J") {
		t.Fatal("first paint should initialize screen")
	}
	second := r.update("固定标题\n时间: 12:00:01\n固定页脚", 80, 24, false)
	if second != "\x1b[2;1H时间: 12:00:01\x1b[K" {
		t.Fatalf("unexpected delta: %q", second)
	}
	if r.update("固定标题\n时间: 12:00:01\n固定页脚", 80, 24, false) != "" {
		t.Fatal("unchanged frame rewrote content")
	}
	if !strings.Contains(r.update("固定标题\n时间: 12:00:01", 60, 20, false), "\x1b[2J") {
		t.Fatal("resize must initialize new geometry")
	}
}
func TestTerminalDiffShortensAndRemovesLines(t *testing.T) {
	r := lineRenderer{}
	r.update("abcdefghi\nold row", 80, 24, false)
	if got := r.update("abc", 80, 24, false); got != "\x1b[1;1Habc\x1b[K\x1b[2;1H\x1b[K" {
		t.Fatalf("bad shortened frame: %q", got)
	}
}
func TestAutostartMenuPreservesExistingService(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		calls := []string{}
		var output bytes.Buffer
		err := ensureAutostart("/unused", func(string) (string, error) { t.Fatal("installed service asked to restart"); return "", nil }, &output, func(string) M { return M{"installed": true, "enabled": enabled, "running": true} }, func(action, path string, start bool) (M, error) { calls = append(calls, action); return M{}, nil })
		if err != nil {
			t.Fatal(err)
		}
		if enabled && len(calls) != 0 {
			t.Fatal("enabled service mutated")
		}
		if !enabled && (len(calls) != 1 || calls[0] != "enable") {
			t.Fatalf("disabled service actions: %v", calls)
		}
		if !strings.Contains(output.String(), "当前连接保持") {
			t.Fatal("missing connection status")
		}
	}
}
func TestAutostartFirstInstallUsesExplicitChoice(t *testing.T) {
	var called bool
	err := ensureAutostart("/unused", func(string) (string, error) { return "n", nil }, io.Discard, func(string) M { return M{} }, func(action, path string, start bool) (M, error) {
		called = true
		if action != "install" || start {
			t.Fatal("unexpected immediate restart")
		}
		return M{}, nil
	})
	if err != nil || !called {
		t.Fatal("install not submitted", err)
	}
}
func TestLivePageRestoresTerminalAndDoesNotClearEveryTick(t *testing.T) {
	input := make(chan inputLine)
	ticks := make(chan time.Time)
	interrupt := make(chan os.Signal)
	var out bytes.Buffer
	frame := 0
	draw := func() (string, error) { frame++; return "固定标题\n时钟: " + strings.Repeat("x", frame), nil }
	go func() { ticks <- time.Now(); input <- inputLine{"2", nil} }()
	choice, err := livePage(draw, input, &out, ticks, interrupt, func() (int, int) { return 80, 24 }, true)
	if err != nil || choice != "2" {
		t.Fatalf("choice %q error %v", choice, err)
	}
	value := out.String()
	if strings.Count(value, "\x1b[2J") != 1 || strings.Count(value, "固定标题") != 1 {
		t.Fatalf("unnecessary redraw: %q", value)
	}
	if !strings.HasSuffix(value, "\x1b[?25h\x1b[?1049l") {
		t.Fatal("cursor/alternate screen not restored")
	}
}
func TestTrafficCounterResetAndRecreate(t *testing.T) {
	tracker := trafficTracker{}
	start := time.Unix(100, 0)
	tracker.update(map[string]trafficCounter{"ppp10": {Index: 10, RX: 100, TX: 50}}, start)
	value := tracker.update(map[string]trafficCounter{"ppp10": {Index: 10, RX: 2100, TX: 1050}}, start.Add(2*time.Second))["ppp10"]
	if value.Down != 1000 || value.Up != 500 {
		t.Fatalf("bad rates: %+v", value)
	}
	value = tracker.update(map[string]trafficCounter{"ppp10": {Index: 11, RX: 999999, TX: 10000}}, start.Add(3*time.Second))["ppp10"]
	if value.Down != 0 || value.Up != 0 {
		t.Fatal("recreated netdev inherits old counters")
	}
	value = tracker.update(map[string]trafficCounter{"ppp10": {Index: 11}}, start.Add(4*time.Second))["ppp10"]
	if value.Down != 0 || value.Up != 0 {
		t.Fatal("counter reset underflow")
	}
}
func TestRenderMonitorAndTimeSources(t *testing.T) {
	c := DefaultConfig()
	snapshot := M{"state": "online", "service_running": true, "autostart_enabled": true, "time": M{"synchronized": true, "protocol": "SNTP"}, "sessions": []M{{"id": "primary", "display_name": "账号1: actual-user（备注）", "interface": "ppp10", "up": true, "ipv4": "10.31.0.31", "ipv6": "2001:db8::1", "uptime_seconds": 3723.0}}}
	value := renderMonitor(snapshot, map[string]trafficCounter{"ppp10": {RX: 2048, Down: 1024}}, time.Unix(100, 0))
	for _, want := range []string{"actual-user（备注）", "10.31.0.31", "2001:db8::1", "01:02:03", "1.00 KB/s"} {
		if !strings.Contains(value, want) {
			t.Errorf("missing %s", want)
		}
	}
	page := renderTimePage(c, M{"synchronized": true, "protocol": "SNTP", "source": "ntp://10.1.1.1"}, time.Date(2026, 11, 10, 9, 1, 2, 0, time.Local))
	for _, want := range []string{"2026-11-10 09:01:02", "自动校园取时", "最近取时来源: ntp://10.1.1.1", "校时状态: 已校准"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %s", want)
		}
	}
}
