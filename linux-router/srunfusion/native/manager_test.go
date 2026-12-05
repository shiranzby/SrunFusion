package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

type managerFakeSession struct {
	p                Profile
	mode             string
	events           *[]string
	started, stopped bool
	up               bool
}

func (s *managerFakeSession) Start() error {
	s.started = true
	*s.events = append(*s.events, "start:"+s.p.ID+":"+s.mode)
	return nil
}
func (s *managerFakeSession) Poll() Session {
	live := s.started && s.up && !s.stopped
	state := "starting"
	if live {
		state = "authenticated"
	}
	if s.stopped {
		state = "stopped"
	}
	return Session{ID: s.p.ID, Enabled: s.p.Enabled, Weight: s.p.Weight, Interface: fmt.Sprintf("ppp%d", s.p.Unit), IPv4: fmt.Sprintf("10.31.0.%d", s.p.Unit), Peer: "10.31.0.1", Up: live, Authenticated: live, State: state}
}
func (s *managerFakeSession) Stop() error {
	s.stopped = true
	*s.events = append(*s.events, "stop:"+s.p.ID+":"+s.mode)
	return nil
}

type managerFakeNetwork struct{ events *[]string }

func (n *managerFakeNetwork) Apply(rows []Session, full bool) (M, error) {
	*n.events = append(*n.events, fmt.Sprintf("network:%t:%d", full, len(rows)))
	return M{"load_balance": full}, nil
}
func (n *managerFakeNetwork) Cleanup() error {
	*n.events = append(*n.events, "network:cleanup")
	return nil
}

type managerFakeIPv6 struct{ calls int }

func (v *managerFakeIPv6) Apply([]Session) (M, error) { v.calls++; return M{"state": "applied"}, nil }
func (*managerFakeIPv6) Cleanup() error               { return nil }

func managerFixture(t *testing.T, outcomes []bool) (*Manager, *[]string) {
	t.Helper()
	events := []string{}
	c := DefaultConfig()
	c.Profiles = []Profile{testProfile("primary", 20), testProfile("secondary", 21)}
	c.Routing = M{"enabled": true}
	c.IPv6 = M{"mode": "off"}
	m := NewManager(c, t.TempDir())
	m.Network = &managerFakeNetwork{&events}
	m.IPv6 = &managerFakeIPv6{}
	m.write = func(string, any) error { return nil }
	m.command = func(...string) (string, error) { return "", nil }
	m.applyDNS = func(*Config, string) (M, error) { return M{"state": "applied"}, nil }
	m.cleanupDNS = func(*Config, string) error { return nil }
	m.synchronize = func(_ *Config, _ string, address, iface string, _ bool) (M, error) {
		ok := false
		if len(outcomes) > 0 {
			ok = outcomes[0]
			outcomes = outcomes[1:]
		}
		events = append(events, fmt.Sprintf("time:%s:%t", iface, ok))
		return M{"synchronized": ok}, nil
	}
	m.newSession = func(p Profile, phy, runtime, mode string) managedSession {
		return &managerFakeSession{p: p, mode: mode, events: &events, up: true}
	}
	m.waitTimeout = time.Millisecond
	m.sleep = func(time.Duration) {}
	return m, &events
}

func indexEvent(events []string, want string) int {
	for i, value := range events {
		if value == want {
			return i
		}
	}
	return -1
}

func TestManagerBootstrapRealTimeBeforeFormalS4(t *testing.T) {
	m, events := managerFixture(t, []bool{false, true})
	state, err := m.Start()
	if err != nil {
		t.Fatal(err)
	}
	wants := []string{"time::false", "start:primary:srun3", "network:false:1", "time:ppp20:true", "network:cleanup", "stop:primary:srun3", "start:primary:s4", "start:secondary:s4"}
	previous := -1
	for _, want := range wants {
		index := indexEvent(*events, want)
		if index <= previous {
			t.Fatalf("bad order at %s: %v", want, *events)
		}
		previous = index
	}
	if state["state"] != "online" || !m.TimeReady {
		t.Fatal("not online after verified clock")
	}
}

func TestManagerNeverStartsS4WithoutRealTimeAndCleansTemporary(t *testing.T) {
	m, events := managerFixture(t, []bool{false, false})
	state, err := m.Start()
	if err != nil {
		t.Fatal(err)
	}
	if state["state"] != "waiting_for_real_time" || m.TimeReady {
		t.Fatal("false ready")
	}
	for _, event := range *events {
		if strings.HasSuffix(event, ":s4") {
			t.Fatal("S4 attempted with invalid time")
		}
	}
	if indexEvent(*events, "stop:primary:srun3") < 0 || len(m.Sessions) != 0 {
		t.Fatal("temporary not cleaned")
	}
}

func TestManagerExistingTimeAvoidsTemporaryBootstrap(t *testing.T) {
	m, events := managerFixture(t, []bool{true})
	_, err := m.Start()
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range *events {
		if strings.HasSuffix(event, ":srun3") {
			t.Fatal("unneeded temporary")
		}
	}
}

func TestManagerRetriesOnlyFailedAccountAndPreservesOtherSession(t *testing.T) {
	m, events := managerFixture(t, []bool{true})
	_, err := m.Start()
	if err != nil {
		t.Fatal(err)
	}
	secondary := m.Sessions["secondary"]
	primary := m.Sessions["primary"].(*managerFakeSession)
	primary.up = false
	m.lastRetry["primary"] = 0
	if err = m.retrySessions(); err != nil {
		t.Fatal(err)
	}
	if m.Sessions["secondary"] != secondary {
		t.Fatal("healthy account replaced")
	}
	for _, event := range *events {
		if event == "stop:secondary:s4" {
			t.Fatal("healthy account stopped")
		}
	}
	if indexEvent(*events, "stop:primary:s4") < 0 {
		t.Fatal("failed account not retired")
	}
}

func TestManagerOwnDefaultUsesDistinctMetricAndExactDelete(t *testing.T) {
	m, _ := managerFixture(t, []bool{true})
	commands := [][]string{}
	m.command = func(args ...string) (string, error) { commands = append(commands, args); return "", nil }
	if err := m.setDefault([]Session{{Interface: "ppp20"}}); err != nil {
		t.Fatal(err)
	}
	if err := m.setDefault([]Session{{Interface: "ppp21"}}); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 3 {
		t.Fatal(commands)
	}
	if strings.Join(commands[1], " ") != "ip -4 route del default dev ppp20 metric 72" {
		t.Fatal(commands[1])
	}
	for _, args := range commands {
		if args[len(args)-1] != "72" {
			t.Fatal("touching Python-owned metric")
		}
	}
}

func TestManagerRechecksLiveIPv6LeaseWithoutRewritingIPv4(t *testing.T) {
	m, events := managerFixture(t, []bool{true})
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	v := m.IPv6.(*managerFakeIPv6)
	initialCalls := v.calls
	initialEvents := len(*events)
	m.lastIPv6Apply = Mono() - 31
	if err := m.reconcile(); err != nil {
		t.Fatal(err)
	}
	if v.calls != initialCalls+1 {
		t.Fatal("live IPv6 lease not periodically rechecked")
	}
	if len(*events) != initialEvents {
		t.Fatal("unchanged IPv4 routing was rewritten")
	}
}

func TestFailedPeriodicTimeRefreshWaitsNormalIntervalAndKeepsSessions(t *testing.T) {
	m, events := managerFixture(t, []bool{true, false, false})
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	primary, secondary := m.Sessions["primary"], m.Sessions["secondary"]
	before := len(*events)
	m.lastTimeSync = Mono() - 1801
	m.refreshTime()
	m.refreshTime() // The next daemon tick must not issue another failed query.
	queries := 0
	for _, event := range (*events)[before:] {
		if strings.HasPrefix(event, "time:") {
			queries++
		}
	}
	if queries != 1 {
		t.Fatalf("failed refresh retried immediately: %v", (*events)[before:])
	}
	if boolean(object(m.state["time"]), "synchronized", true) {
		t.Fatal("failure reported as successful synchronization")
	}
	if !m.TimeReady || m.Sessions["primary"] != primary || m.Sessions["secondary"] != secondary {
		t.Fatal("refresh failure disturbed authenticated sessions")
	}
	m.lastTimeSync = Mono() - 1801
	m.refreshTime()
	queries = 0
	for _, event := range (*events)[before:] {
		if strings.HasPrefix(event, "time:") {
			queries++
		}
	}
	if queries != 2 {
		t.Fatal("normal next refresh was suppressed")
	}
}
