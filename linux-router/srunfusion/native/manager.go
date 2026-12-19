package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type managedSession interface {
	Start() error
	Poll() Session
	Stop() error
}
type managedNetwork interface {
	Apply([]Session, bool) (M, error)
	Cleanup() error
}
type managedIPv6 interface {
	Apply([]Session) (M, error)
	Cleanup() error
}

type Manager struct {
	Config                           *Config
	Runtime                          string
	Sessions                         map[string]managedSession
	Network                          managedNetwork
	IPv6                             managedIPv6
	StopRequested                    bool
	state                            M
	TimeReady                        bool
	lastSignature, lastIPv6Signature string
	lastRoutingSignature             string
	lastIPv6Apply, lastTimeSync      float64
	lastDNSAttempt                   float64
	lastFirewallCheck                float64
	firewallReloadRequested          bool
	lastBootstrap                    float64
	lastResourceCheck                float64
	lastResourceState                string
	lastRetry                        map[string]float64
	defaultInterface                 string
	newSession                       func(Profile, string, string, string) managedSession
	synchronize                      func(*Config, string, string, string, bool) (M, error)
	applyDNS                         func(*Config, string) (M, error)
	cleanupDNS                       func(*Config, string) error
	wirelessStatusFn                 func() M
	probeResourceFn                  func(Session, string, string) (bool, error)
	command                          func(...string) (string, error)
	write                            func(string, any) error
	sleep                            func(time.Duration)
	waitTimeout                      time.Duration
	signals                          <-chan os.Signal
}

func (m *Manager) requested() bool {
	if m.signals != nil {
		select {
		case <-m.signals:
			m.StopRequested = true
		default:
		}
	}
	return m.StopRequested
}

func formalEncoding(profile Profile) string {
	if profile.Encoding != "" {
		return profile.Encoding
	}
	return "s4"
}

func NewManager(c *Config, runtime string) *Manager {
	manager := &Manager{Config: c, Runtime: runtime, Sessions: map[string]managedSession{},
		Network: NewNetworkManager(c, runtime), IPv6: NewIPv6Manager(c, runtime),
		state:     M{"version": Version, "state": "initializing", "time": M{}, "sessions": []Session{}},
		lastRetry: map[string]float64{}, synchronize: Synchronize, applyDNS: ApplyDNS, cleanupDNS: CleanupDNS,
		command: Run, write: WriteJSON, sleep: time.Sleep, waitTimeout: 30 * time.Second}
	manager.newSession = func(p Profile, phy, runtime, encoding string) managedSession {
		return NewPPPSession(p, phy, runtime, encoding)
	}
	manager.probeResourceFn = func(s Session, resourceURL, marker string) (bool, error) {
		client := NewPortalClient("http://10.1.88.4", "", "", "auto", resourceURL, marker, nil)
		return client.ResourceReady(PortalLink{Interface: s.Interface, IPv4: s.IPv4})
	}
	_ = ReadJSON(filepath.Join(runtime, "default-route.json"), &manager.defaultInterface)
	return manager
}

func (m *Manager) active() []Session {
	rows := []Session{}
	for _, profile := range m.Config.Profiles {
		if session := m.Sessions[profile.ID]; session != nil {
			row := session.Poll()
			if row.Up {
				rows = append(rows, row)
			}
		}
	}
	return rows
}

func (m *Manager) Status() M {
	rows := []Session{}
	for _, profile := range m.Config.Profiles {
		if session := m.Sessions[profile.ID]; session != nil {
			rows = append(rows, session.Poll())
		}
	}
	m.state["sessions"], m.state["pid"], m.state["updated_monotonic"] = rows, os.Getpid(), Mono()
	return m.state
}

func (m *Manager) publish() (M, error) {
	state := m.Status()
	if err := m.write(filepath.Join(m.Runtime, "status.json"), state); err != nil {
		return state, err
	}
	return state, nil
}

func (m *Manager) wait(session managedSession) (Session, error) {
	if err := session.Start(); err != nil {
		return session.Poll(), err
	}
	until := time.Now().Add(m.waitTimeout)
	for !m.requested() && time.Now().Before(until) {
		row := session.Poll()
		if row.Up || row.State == "failed" {
			return row, nil
		}
		m.sleep(250 * time.Millisecond)
	}
	return session.Poll(), nil
}

func (m *Manager) sync(address, iface string) bool {
	result, err := m.synchronize(m.Config, m.Runtime, address, iface, true)
	if result == nil {
		result = M{"synchronized": false, "state": "network_time_unavailable"}
	}
	m.state["time"] = result
	// Track the completed attempt, including failures. Otherwise an expired
	// refresh deadline retries every two seconds and can burden small routers.
	m.lastTimeSync = Mono()
	if err != nil || !boolean(result, "synchronized", false) {
		return false
	}
	return true
}

func (m *Manager) refreshTime() {
	if Mono()-m.lastTimeSync < number(m.Config.Time, "refresh_seconds", 1800) {
		return
	}
	active := m.active()
	if len(active) > 0 {
		m.sync(active[0].IPv4, active[0].Interface)
	}
}

func (m *Manager) bootstrap() (ready bool, err error) {
	m.lastBootstrap = Mono()
	m.state["state"] = "getting_network_time"
	_, _ = m.publish()
	if m.sync("", "") {
		m.TimeReady = true
		return true, nil
	}
	var primary *Profile
	for index := range m.Config.Profiles {
		if m.Config.Profiles[index].Enabled {
			primary = &m.Config.Profiles[index]
			break
		}
	}
	if primary == nil || text(m.Config.Time, "bootstrap_protocol", "srun3") != "srun3" {
		return false, nil
	}
	m.state["state"] = "wired_srun3_time_bootstrap"
	_, _ = m.publish()
	temporary := m.newSession(*primary, ResolveProfilePhysicalInterface(*primary, m.Config, ""), m.Runtime, "srun3")
	m.Sessions[primary.ID] = temporary
	// Always retire the temporary session before any formal S4 session starts.
	defer func() {
		cleanupErr := m.Network.Cleanup()
		stopErr := temporary.Stop()
		if cleanupErr != nil || stopErr != nil {
			ready = false
			m.TimeReady = false
			m.state["state"] = "bootstrap_cleanup_failed"
			err = errors.New("临时取时会话未能完整清理")
			return
		}
		delete(m.Sessions, primary.ID)
	}()
	row, waitErr := m.wait(temporary)
	if waitErr != nil || !row.Up {
		return false, nil
	}
	if _, err = m.Network.Apply([]Session{row}, false); err != nil {
		return false, err
	}
	ready = m.sync(row.IPv4, row.Interface)
	m.TimeReady = ready
	return ready, nil
}

func (m *Manager) Start() (M, error) {
	enabled := 0
	for _, p := range m.Config.Profiles {
		if p.Enabled {
			enabled++
		}
	}
	if enabled == 0 {
		return m.state, errors.New("请先添加至少一个启用账号")
	}
	if err := os.MkdirAll(m.Runtime, 0700); err != nil {
		return m.state, err
	}
	if !m.TimeReady {
		ready, err := m.bootstrap()
		if err != nil {
			return m.state, err
		}
		if !ready {
			m.state["state"] = "waiting_for_real_time"
			return m.publish()
		}
	}
	for _, profile := range m.Config.Profiles {
		if !profile.Enabled || m.requested() {
			continue
		}
		session := m.newSession(profile, ResolveProfilePhysicalInterface(profile, m.Config, ""), m.Runtime, formalEncoding(profile))
		m.Sessions[profile.ID] = session
		_, _ = m.wait(session)
		m.lastRetry[profile.ID] = Mono()
	}
	if err := m.reconcile(); err != nil {
		return m.state, err
	}
	return m.publish()
}

func (m *Manager) setDefault(rows []Session) error {
	if !boolean(m.Config.Routing, "enabled", false) {
		return nil
	}
	desired := ""
	if len(rows) > 0 {
		desired = rows[0].Interface
	}
	if m.defaultInterface != "" && m.defaultInterface != desired {
		if err := m.removeDefault(); err != nil {
			return err
		}
		m.defaultInterface = ""
	}
	if desired != "" {
		if _, err := m.command("ip", "-4", "route", "replace", "default", "dev", desired, "metric", "72"); err != nil {
			return errors.New("无法建立原生服务自有默认出口")
		}
		m.defaultInterface = desired
	}
	return m.write(filepath.Join(m.Runtime, "default-route.json"), m.defaultInterface)
}

func (m *Manager) removeDefault() error {
	if m.defaultInterface == "" {
		return nil
	}
	output, err := m.command("ip", "-4", "route", "del", "default", "dev", m.defaultInterface, "metric", "72")
	if err == nil {
		return nil
	}
	detail := strings.ToLower(output)
	for _, reason := range []string{"no such process", "cannot find device", "no such file"} {
		if strings.Contains(detail, reason) {
			return nil
		}
	}
	return errors.New("无法清理原生服务自有默认出口")
}

func (m *Manager) wirelessAggregateSession() *Session {
	if len(m.Config.ConnectionPolicy) == 0 {
		return nil
	}
	if text(m.Config.ConnectionPolicy, "mode", "single") != "both" || !boolean(m.Config.ConnectionPolicy, "aggregate", false) {
		return nil
	}
	var status M
	if m.wirelessStatusFn != nil {
		status = m.wirelessStatusFn()
	} else {
		_ = ReadJSON(filepath.Join(WifiRuntimeRoot, "status.json"), &status)
		if held, _ := IsLockHeldByOther(filepath.Join(WifiRuntimeRoot, "manager.lock")); !held && text(status, "state", "") != "stopped" {
			return nil
		}
	}
	if text(status, "state", "") != "online" {
		return nil
	}
	iface := text(status, "interface", "")
	ipv4 := text(status, "ipv4", "")
	gw := text(status, "gateway", "")
	if iface == "" || ipv4 == "" || gw == "" {
		return nil
	}
	if ip := net.ParseIP(ipv4); ip == nil || ip.To4() == nil {
		return nil
	}
	if ip := net.ParseIP(gw); ip == nil || ip.To4() == nil {
		return nil
	}
	weight := int(number(m.Config.Routing, "wireless_weight", 1))
	if weight < 1 {
		weight = 1
	} else if weight > 256 {
		weight = 256
	}
	return &Session{
		ID:        "wireless",
		Label:     "校园无线",
		Kind:      "wireless",
		Unit:      250,
		Interface: iface,
		IPv4:      ipv4,
		Peer:      gw,
		Weight:    weight,
		Enabled:   true,
		Up:        true,
	}
}

func (m *Manager) probeResource(active []Session) {
	url := strings.TrimSpace(m.Config.ResourceURL)
	if url == "" {
		m.lastResourceState = "disabled"
		m.state["resource"] = "disabled"
		return
	}
	if len(active) == 0 {
		m.lastResourceState = "disconnected"
		m.state["resource"] = "disconnected"
		return
	}
	now := Mono()
	if (m.lastResourceState == "reachable" || m.lastResourceState == "unreachable") && now-m.lastResourceCheck < 60 {
		return
	}
	if m.probeResourceFn == nil {
		return
	}
	ok, err := m.probeResourceFn(active[0], url, m.Config.ResourceMarker)
	if err == nil && ok {
		m.lastResourceState = "reachable"
	} else {
		m.lastResourceState = "unreachable"
	}
	m.lastResourceCheck = now
	m.state["resource"] = m.lastResourceState
}

func (m *Manager) routingSessions(active []Session) []Session {
	routingSessions := append([]Session{}, active...)
	if wl := m.wirelessAggregateSession(); wl != nil {
		routingSessions = append(routingSessions, *wl)
	}
	return routingSessions
}

func wirelessOwnerAlive(path string) bool {
	var data M
	if ReadJSON(path, &data) != nil || text(data, "owner", "") != "wireless" {
		return false
	}
	pid := int(number(data, "pid", 0))
	if pid <= 1 {
		return false
	}
	if stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
		if procIsZombie(stat) {
			return false
		}
		if cmd, cerr := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); cerr == nil {
			if !strings.Contains(strings.ToLower(string(cmd)), "srunfusion") {
				return false
			}
		}
		return true
	}
	proc, err := os.FindProcess(pid)
	return err == nil && proc.Signal(syscall.Signal(0)) == nil
}

func (m *Manager) reconcile() error {
	active := m.active()
	routingSessions := m.routingSessions(active)
	signatureBytes, _ := json.Marshal(active)
	signature := string(signatureBytes)
	routingBytes, _ := json.Marshal(routingSessions)
	routingSig := string(routingBytes)
	dnsPending := len(active) > 0 && (boolean(m.Config.DNS, "enabled", false) || boolean(m.Config.DNS, "openclash_sync", false) || boolean(m.Config.DNS, "openclash_overwrite_sync", false)) && text(object(m.state["dns"]), "state", "") != "applied" && text(object(m.state["dns"]), "state", "") != "preserved" && Mono()-m.lastDNSAttempt >= 10
	firewallStale := false
	if len(active) > 0 && boolean(m.Config.Routing, "enabled", false) && routingSig == m.lastRoutingSignature {
		if m.firewallReloadRequested || Mono()-m.lastFirewallCheck >= 15 {
			m.lastFirewallCheck = Mono()
			m.firewallReloadRequested = false
			if fw, ok := m.Network.(interface{ FirewallIntact() bool }); ok && !fw.FirewallIntact() {
				firewallStale = true
			}
		}
	}
	if routingSig != m.lastRoutingSignature || firewallStale {
		state, err := m.Network.Apply(routingSessions, boolean(m.Config.Routing, "enabled", false))
		if err != nil {
			m.state["routing"] = M{"state": "error", "error": err.Error()}
			return err
		}
		m.state["routing"] = state
		m.lastFirewallCheck = Mono()
		m.firewallReloadRequested = false
		if err = m.setDefault(active); err != nil {
			return err
		}
		if routingSig != m.lastRoutingSignature && len(active) > 0 {
			m.lastDNSAttempt = Mono()
			dns, err := m.applyDNS(m.Config, m.Runtime)
			if err != nil {
				m.state["dns"] = M{"state": "error", "error": err.Error()}
			} else {
				m.state["dns"] = dns
			}
		}
		m.lastSignature = signature
		m.lastRoutingSignature = routingSig
	} else if dnsPending {
		m.lastDNSAttempt = Mono()
		dns, err := m.applyDNS(m.Config, m.Runtime)
		if err != nil {
			m.state["dns"] = M{"state": "error", "error": err.Error()}
		} else {
			m.state["dns"] = dns
		}
	}
	m.probeResource(active)
	// PD callback state may change with an otherwise stable PPP interface.
	pd := []byte{}
	entries, _ := os.ReadDir(m.Runtime)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "pd-") || strings.HasPrefix(entry.Name(), "odhcp6c-") {
			if data, err := os.ReadFile(filepath.Join(m.Runtime, entry.Name())); err == nil {
				pd = append(pd, data...)
			}
		}
	}
	ipv6Signature := signature + string(pd)
	oldIPv6 := object(m.state["ipv6"])
	status := text(oldIPv6, "state", "")
	pending := strings.Contains(status, "pending") || status == "partial" || status == "waiting_upstream" || status == "error"
	if ipv6Signature != m.lastIPv6Signature || (pending && Mono()-m.lastIPv6Apply >= 10) || Mono()-m.lastIPv6Apply >= 30 {
		if text(m.Config.IPv6, "mode", "off") != "off" && len(active) > 0 && wirelessOwnerAlive(filepath.Join(m.Runtime, "ipv6-owner.json")) {
			m.state["state"] = "online"
			_, _ = m.publish()
			m.lastIPv6Apply = Mono()
			return nil
		}
		if text(m.Config.IPv6, "mode", "off") != "off" && len(active) > 0 {
			_ = m.write(filepath.Join(m.Runtime, "ipv6-owner.json"), M{"owner": "wired", "pid": os.Getpid()})
		}
		state, err := m.IPv6.Apply(active)
		if err != nil {
			m.state["ipv6"] = M{"state": "error", "error": err.Error()}
			m.lastIPv6Apply = Mono()
		} else {
			m.state["ipv6"] = state
			m.lastIPv6Signature, m.lastIPv6Apply = ipv6Signature, Mono()
		}
	}
	enabled := 0
	for _, p := range m.Config.Profiles {
		if p.Enabled {
			enabled++
		}
	}
	m.state["state"] = "degraded"
	if len(active) == enabled {
		m.state["state"] = "online"
	}
	return nil
}

func (m *Manager) retrySessions() error {
	for _, profile := range m.Config.Profiles {
		if !profile.Enabled || m.requested() {
			continue
		}
		session := m.Sessions[profile.ID]
		if session != nil && session.Poll().Up {
			continue
		}
		if Mono()-m.lastRetry[profile.ID] < 15 {
			continue
		}
		if session != nil {
			// Reconcile surviving connections before stopping only this account.
			if _, err := m.Network.Apply(m.routingSessions(m.active()), boolean(m.Config.Routing, "enabled", false)); err != nil {
				return err
			}
			m.lastRoutingSignature = ""
			if err := session.Stop(); err != nil {
				return err
			}
			delete(m.Sessions, profile.ID)
			if err := m.setDefault(m.active()); err != nil {
				return err
			}
		}
		next := m.newSession(profile, ResolveProfilePhysicalInterface(profile, m.Config, ""), m.Runtime, formalEncoding(profile))
		m.Sessions[profile.ID] = next
		_, _ = m.wait(next)
		m.lastRetry[profile.ID] = Mono()
	}
	return nil
}

func (m *Manager) Daemon() (err error) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	m.signals = signals
	defer signal.Stop(signals)
	fwSignals := make(chan os.Signal, 1)
	notifyFirewallReconcile(fwSignals)
	defer signal.Stop(fwSignals)
	defer func() {
		stopErr := m.Stop()
		if err == nil {
			err = stopErr
		}
	}()
	if _, startErr := m.Start(); startErr != nil {
		m.state["state"] = "degraded"
		m.state["last_error"] = startErr.Error()
		_, _ = m.publish()
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for !m.StopRequested {
		select {
		case <-signals:
			m.StopRequested = true
		case <-fwSignals:
			if m.TimeReady {
				m.firewallReloadRequested = true
				if err2 := m.reconcile(); err2 != nil {
					m.state["state"] = "degraded"
					m.state["last_error"] = err2.Error()
				}
				_, _ = m.publish()
			}
		case <-ticker.C:
			var tickErr error
			if !m.TimeReady {
				if Mono()-m.lastBootstrap >= 30 {
					_, tickErr = m.Start()
				}
			} else {
				tickErr = m.retrySessions()
				if err2 := m.reconcile(); err2 != nil && tickErr == nil {
					tickErr = err2
				}
				m.refreshTime()
			}
			if tickErr != nil {
				m.state["state"] = "degraded"
				m.state["last_error"] = tickErr.Error()
			} else {
				delete(m.state, "last_error")
			}
			_, _ = m.publish()
		}
	}
	return nil
}

func (m *Manager) Stop() error {
	var problems []string
	var ipv6Owner M
	ownerPath := filepath.Join(m.Runtime, "ipv6-owner.json")
	if ReadJSON(ownerPath, &ipv6Owner) == nil && text(ipv6Owner, "owner", "") == "wired" {
		_ = removeOwnedFile(ownerPath)
	}
	if err := m.IPv6.Cleanup(); err != nil {
		problems = append(problems, "IPv6")
	}
	if err := m.cleanupDNS(m.Config, m.Runtime); err != nil {
		problems = append(problems, "DNS")
	}
	if err := m.Network.Cleanup(); err != nil {
		problems = append(problems, "路由")
	}
	if m.defaultInterface != "" {
		if err := m.removeDefault(); err != nil {
			problems = append(problems, "默认出口")
		} else {
			m.defaultInterface = ""
			_ = m.write(filepath.Join(m.Runtime, "default-route.json"), "")
		}
	}
	for _, profile := range m.Config.Profiles {
		session := m.Sessions[profile.ID]
		if session == nil {
			session = m.newSession(profile, ResolveProfilePhysicalInterface(profile, m.Config, ""), m.Runtime, formalEncoding(profile))
		}
		if err := session.Stop(); err != nil {
			problems = append(problems, "自有会话")
			m.Sessions[profile.ID] = session
		} else {
			delete(m.Sessions, profile.ID)
		}
	}
	m.lastSignature, m.lastRoutingSignature, m.lastIPv6Signature = "", "", ""
	m.state["state"] = "stopped"
	if len(problems) > 0 {
		m.state["state"] = "cleanup_failed"
	}
	_, writeErr := m.publish()
	if len(problems) > 0 {
		return errors.New("未完成清理: " + strings.Join(problems, "、"))
	}
	return writeErr
}
