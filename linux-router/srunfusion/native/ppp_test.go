package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testProfile(id string, unit int) Profile {
	return Profile{ID: id, Label: id, Username: "student@example.edu", Password: "private.\"\\\n", MAC: "02:00:00:00:00:01", Unit: unit, Weight: 1, Enabled: true, IPv6Enabled: true}
}

func TestPPPOptionsKeepProtocolAndQuoteCredentials(t *testing.T) {
	p := NewPPPSession(testProfile("primary", 20), "eth0", t.TempDir(), "srun3")
	p.Plugin = "/usr/lib/pppd/2.5.2/pppoe.so"
	value, err := p.options(time.Date(2026, 11, 10, 1, 2, 3, 0, time.Local))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"plugin /usr/lib/pppd/2.5.2/pppoe.so", "sf_primary", "rp_pppoe_service srun-pppoe", "unit 20", "nodefaultroute", "hide-password", "ip-up-script /bin/true", `user "{SRUN3}\015\012wxyhirx@example.edu"`, `password "private.\042\134\012"`} {
		if !strings.Contains(value, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, forbidden := range []string{"defaultroute\n", "persist\n", "srun71_", "snat_"} {
		// nopersist and nodefaultroute are expected, so test individual lines.
		for _, line := range strings.Split(value, "\n") {
			if line == strings.TrimSpace(forbidden) {
				t.Fatalf("unexpected global action %q", line)
			}
		}
	}
}

func TestPPPCommandMatchesRequiresExactOptionsAndExecutable(t *testing.T) {
	args := []byte("/usr/sbin/pppd\x00file\x00/private/options\x00")
	if !pppCommandMatches(args, "/usr/sbin/pppd", "/private/options") {
		t.Fatal("expected exact match")
	}
	if pppCommandMatches(args, "/usr/sbin/pppd", "/other/options") || pppCommandMatches(args, "/usr/sbin/other", "/private/options") {
		t.Fatal("adopted foreign process")
	}
	if pppCommandMatches([]byte("/usr/sbin/pppd\x00/private/options\x00file\x00"), "/usr/sbin/pppd", "/private/options") {
		t.Fatal("options must follow file")
	}
}

func TestProcStartTicksHandlesSpaceAndParenthesisInComm(t *testing.T) {
	data := []byte("42 (ppp strange) daemon) S " + strings.Repeat("0 ", 18) + "123456 0")
	value, err := procStartTicks(data)
	if err != nil || value != "123456" {
		t.Fatalf("%q %v", value, err)
	}
	if _, err = procStartTicks([]byte("42 broken")); err == nil {
		t.Fatal("accepted truncated stat")
	}
}

func TestPPPRefusesForeignInterfaceBeforeMutation(t *testing.T) {
	p := NewPPPSession(testProfile("primary", 20), "eth0", t.TempDir(), "s4")
	p.discover = func() (string, string, error) { return "/usr/sbin/pppd", "/plugin", nil }
	p.exists = func(path string) bool { return path == "/sys/class/net/eth0" || path == "/sys/class/net/ppp20" }
	p.command = func(...string) (string, error) { t.Fatal("must not mutate system"); return "", nil }
	if err := p.Start(); err == nil || p.ErrorCode != "interface_in_use" {
		t.Fatal("foreign unit was accepted")
	}
}

func TestPPPStopDoesNotSignalReusedPID(t *testing.T) {
	p := NewPPPSession(testProfile("primary", 20), "eth0", t.TempDir(), "s4")
	p.PPPD = "/usr/sbin/pppd"
	p.PID = 42
	p.StartTicks = "111"
	p.read = func(path string) ([]byte, error) {
		if strings.HasSuffix(path, "/stat") {
			return []byte("42 (pppd) S " + strings.Repeat("0 ", 18) + "222 0"), nil
		}
		return nil, os.ErrNotExist
	}
	p.exists = func(path string) bool { return path == "/proc/42" }
	p.signal = func(int, int) error { t.Fatal("must not signal reused PID"); return nil }
	if err := p.Stop(); err == nil {
		t.Fatal("accepted ownership mismatch")
	}
}

func TestPPPPrivateFilesAndCleanupProtectOtherFiles(t *testing.T) {
	p := NewPPPSession(testProfile("primary", 20), "eth0", t.TempDir(), "s4")
	if err := os.MkdirAll(p.Directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := privateFile(p.OptionsPath, []byte("private options")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p.OptionsPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 && os.PathSeparator != '\\' {
		t.Fatal("credential options not private")
	}
	other := filepath.Join(p.Directory, "unrelated.txt")
	_ = os.WriteFile(other, []byte("keep"), 0600)
	if err := p.cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("deleted unrelated file")
	}
}

func TestPPPStopZombieIsReapedWithoutSignalling(t *testing.T) {
	p := NewPPPSession(testProfile("primary", 20), "eth0", t.TempDir(), "s4")
	p.PPPD = "/usr/sbin/pppd"
	p.PID = 42
	p.StartTicks = "111"
	p.read = func(path string) ([]byte, error) {
		if path == "/proc/42/stat" {
			return []byte("42 (pppd) Z " + strings.Repeat("0 ", 18) + "111 0"), nil
		}
		return nil, errors.New("absent")
	}
	p.exists = func(path string) bool { return path == "/proc/42" }
	p.signal = func(pid, sig int) error { return fmt.Errorf("zombie should not be signalled") }
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	if p.State != "stopped" {
		t.Fatal(p.State)
	}
}

func TestPPPStatusDistinguishesExitedProcessFromOwnershipLoss(t *testing.T) {
	p := NewPPPSession(testProfile("primary", 20), "eth0", t.TempDir(), "s4")
	p.PID = 42
	p.StartTicks = "111"
	p.PPPD = "/usr/sbin/pppd"
	p.read = func(string) ([]byte, error) { return nil, os.ErrNotExist }
	p.exists = func(string) bool { return false }
	exited := p.Poll()
	if exited.Up || exited.State != "failed" || exited.ErrorCode != "process_exited" {
		t.Fatal("exited process status differs")
	}
	p.exists = func(path string) bool { return path == "/proc/42" }
	lost := p.Poll()
	if lost.Up || lost.ErrorCode != "ownership_lost" {
		t.Fatal("foreign live process not distinguished")
	}
	if lost.Device != "sf_primary" || lost.IfName != "ppp20" || lost.RequestedEncoding != "s4" || lost.IPv6Addresses == nil {
		t.Fatal("diagnostic status fields absent")
	}
}

func TestPPPIPv6InitializationFailureRemainsVisibleWithoutLosingIPv4(t *testing.T) {
	p := NewPPPSession(testProfile("primary", 20), "eth0", t.TempDir(), "s4")
	_ = os.MkdirAll(p.Directory, 0700)
	p.PID = 42
	p.StartTicks = "111"
	p.PPPD = "/usr/sbin/pppd"
	p.ActualEncoding = "s4"
	p.ActualIPv6 = true
	p.read = func(path string) ([]byte, error) {
		switch path {
		case "/proc/42/stat":
			return []byte("42 (pppd) S " + strings.Repeat("0 ", 18) + "111 0"), nil
		case "/proc/42/cmdline":
			return []byte("/usr/sbin/pppd\x00file\x00" + p.OptionsPath + "\x00"), nil
		case "/sys/class/net/sf_primary/address":
			return []byte(p.Profile.MAC), nil
		case "/sys/class/net/sf_primary/iflink", "/sys/class/net/eth0/ifindex":
			return []byte("2"), nil
		case "/sys/class/net/ppp20/ifindex":
			return []byte("200"), nil
		}
		return nil, os.ErrNotExist
	}
	p.command = func(args ...string) (string, error) {
		if args[0] == "sysctl" {
			return "", errors.New("not available")
		}
		if args[1] == "-4" {
			return "20: ppp20 inet 10.31.0.20 peer 10.31.0.1/32 scope global", nil
		}
		return "20: ppp20 inet6 2409:1234::1/64 scope global\n20: ppp20 inet6 2409:1234::2/64 scope global\n20: ppp20 inet6 fe80::1/64 scope link", nil
	}
	row := p.Poll()
	if !row.Up || row.IPv4 != "10.31.0.20" || row.IPv6SetupComplete || row.IPv6SetupError != "ipv6_sysctl_failed" {
		t.Fatal("IPv6 initialization failure not distinct from PPP state")
	}
	if len(row.IPv6Addresses) != 2 || row.IPv6 != "2409:1234::1" || row.Encoding != "s4" {
		t.Fatal("address or encoding diagnostics lost")
	}
}

func TestPPPZombieStatTreatedAsExited(t *testing.T) {
	p := NewPPPSession(testProfile("primary", 20), "eth0", t.TempDir(), "s4")
	p.PID = 42
	p.StartTicks = "111"
	p.PPPD = "/usr/sbin/pppd"
	p.exists = func(path string) bool { return path == "/proc/42" }
	p.read = func(path string) ([]byte, error) {
		switch path {
		case "/proc/42/stat":
			return []byte("42 (pppd) Z " + strings.Repeat("0 ", 18) + "111 0"), nil
		case "/proc/42/cmdline":
			return []byte("/usr/sbin/pppd\x00file\x00" + p.OptionsPath + "\x00"), nil
		}
		return nil, os.ErrNotExist
	}
	row := p.Poll()
	if row.Up || row.State != "failed" || row.ErrorCode != "process_exited" {
		t.Fatalf("zombie process was treated as alive: %+v", row)
	}
}

func TestResolveProfilePhysicalInterfaceSupportsAutoAndOverride(t *testing.T) {
	sysClass := t.TempDir()
	for _, name := range []string{"lo", "sf_primary", "eth0", "eth1"} {
		if err := os.MkdirAll(filepath.Join(sysClass, name), 0755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.MkdirAll(filepath.Join(sysClass, "eth0", "master"), 0755)
	_ = os.WriteFile(filepath.Join(sysClass, "eth1", "carrier"), []byte("1\n"), 0644)
	_ = os.WriteFile(filepath.Join(sysClass, "eth1", "operstate"), []byte("up\n"), 0644)

	cfg := DefaultConfig()
	cfg.PhysicalInterface = "auto"
	p := testProfile("primary", 20)
	p.PhysicalInterface = "auto"
	if got := ResolveProfilePhysicalInterface(p, cfg, sysClass); got != "eth1" {
		t.Fatalf("got %q want eth1", got)
	}
	p.PhysicalInterface = "wan0"
	if got := ResolveProfilePhysicalInterface(p, cfg, sysClass); got != "wan0" {
		t.Fatalf("got %q want wan0", got)
	}

	_ = os.MkdirAll(filepath.Join(sysClass, "usb0"), 0755)
	_ = os.WriteFile(filepath.Join(sysClass, "usb0", "carrier"), []byte("1\n"), 0644)
	_ = os.WriteFile(filepath.Join(sysClass, "usb0", "type"), []byte("1\n"), 0644)
	_ = os.MkdirAll(filepath.Join(sysClass, "wifi0"), 0755)
	_ = os.WriteFile(filepath.Join(sysClass, "wifi0", "carrier"), []byte("1\n"), 0644)
	_ = os.WriteFile(filepath.Join(sysClass, "wifi0", "type"), []byte("801\n"), 0644)
	_ = os.RemoveAll(filepath.Join(sysClass, "eth1"))
	p.PhysicalInterface = "auto"
	if got := ResolveProfilePhysicalInterface(p, cfg, sysClass); got != "usb0" {
		t.Fatalf("got %q want usb0 (skipping wifi0)", got)
	}
}

func TestPPPStartCreatesMissingPPPDPidDir(t *testing.T) {
	pidDir := filepath.Join(t.TempDir(), "pppd")
	orig := pppdPidDir
	pppdPidDir = pidDir
	t.Cleanup(func() { pppdPidDir = orig })

	p := NewPPPSession(testProfile("primary", 20), "eth0", t.TempDir(), "s4")
	p.discover = func() (string, string, error) { return "/usr/sbin/pppd", "/usr/lib/pppd/2.5.2/rp-pppoe.so", nil }
	p.exists = func(path string) bool { return path == "/sys/class/net/eth0" }
	p.command = func(...string) (string, error) { return "", nil }
	p.sleep = func(time.Duration) {}
	var existedAtSpawn bool
	p.spawn = func(string, []string) (*os.Process, error) {
		info, err := os.Stat(pidDir)
		existedAtSpawn = err == nil && info.IsDir()
		return nil, errors.New("stop after spawn check")
	}
	_ = p.Start()
	if !existedAtSpawn {
		t.Fatalf("expected %s to exist before spawning pppd", pidDir)
	}
}
