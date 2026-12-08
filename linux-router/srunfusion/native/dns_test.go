package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeLoadedDNS(t *testing.T, directory string) {
	t.Helper()
	proc := t.TempDir()
	old := dnsProcRoot
	dnsProcRoot = proc
	t.Cleanup(func() { dnsProcRoot = old })
	config := filepath.Join(proc, "dnsmasq.conf")
	if e := os.WriteFile(config, []byte("conf-dir="+directory+",*.conf\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(proc, "123"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(proc, "123", "cmdline"), []byte(fmt.Sprintf("/usr/sbin/dnsmasq%c-C%c%s%c", 0, 0, config, 0)), 0600); e != nil {
		t.Fatal(e)
	}
}

func TestNativeDNSCampusDoesNotDependOnFirstPublicResolver(t *testing.T) {
	body, servers, e := dnsBody(M{"servers": []string{"8.8.8.8", "1.1.1.1"}, "campus_enabled": true})
	if e != nil {
		t.Fatal(e)
	}
	if servers[0] != "8.8.8.8" || !strings.Contains(string(body), "server=/nchu.edu.cn/10.1.1.1") || !strings.Contains(string(body), "rebind-domain-ok=/nchu.edu.cn/") {
		t.Fatal(string(body))
	}
}
func TestNativeDNSRejectsUnsafeDomainBeforeWriting(t *testing.T) {
	if _, _, e := dnsBody(M{"campus_domains": []string{"x\nserver=evil"}}); e == nil {
		t.Fatal("invalid domain accepted")
	}
}
func TestNativeDNSOwnershipAndIdempotentReload(t *testing.T) {
	newNativeKernel(t)
	calls := 0
	previous := RunCommand
	RunCommand = func(args []string, input string) (string, error) {
		if len(args) > 1 && args[0] == "/etc/init.d/dnsmasq" {
			calls++
		}
		return "", nil
	}
	defer func() { RunCommand = previous }()
	root := t.TempDir()
	fakeLoadedDNS(t, root)
	c := DefaultConfig()
	c.DNS = M{"enabled": true, "snippet_dir": root, "servers": []string{"8.8.8.8"}}
	runtime := filepath.Join(root, "run")
	if _, e := ApplyDNS(c, runtime); e != nil {
		t.Fatal(e)
	}
	if _, e := ApplyDNS(c, runtime); e != nil {
		t.Fatal(e)
	}
	if calls != 1 {
		t.Fatal("idempotent apply restarted DNS")
	}
	if e := CleanupDNS(c, runtime); e != nil {
		t.Fatal(e)
	}
	if calls != 2 {
		t.Fatal(calls)
	}
	if Exists(filepath.Join(root, "srunfusion-dns.conf")) {
		t.Fatal("owned file left behind")
	}
}
func TestNativeDNSPreservesExternalEdits(t *testing.T) {
	newNativeKernel(t)
	root := t.TempDir()
	fakeLoadedDNS(t, root)
	c := DefaultConfig()
	c.DNS["snippet_dir"] = root
	runtime := filepath.Join(root, "run")
	if _, e := ApplyDNS(c, runtime); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(root, "srunfusion-dns.conf")
	if e := os.WriteFile(path, []byte("# administrator change\n"), 0644); e != nil {
		t.Fatal(e)
	}
	if e := CleanupDNS(c, runtime); e == nil {
		t.Fatal("external edit removed")
	}
	if !Exists(path) {
		t.Fatal("external file deleted")
	}
}
func TestNativeDNSRefusesUnloadedSnippetBeforeWriteOrRestart(t *testing.T) {
	k := newNativeKernel(t)
	root := t.TempDir()
	fakeLoadedDNS(t, filepath.Join(root, "another-dir"))
	c := DefaultConfig()
	c.DNS["snippet_dir"] = root
	if _, e := ApplyDNS(c, filepath.Join(root, "run")); e == nil {
		t.Fatal("DNS claimed applied for an unloaded snippet")
	}
	if Exists(filepath.Join(root, "srunfusion-dns.conf")) || len(k.Calls) != 0 {
		t.Fatal("DNS changed before loaded-directory check")
	}
}

func TestNativeDNSDefaultOmitsUnreachablePublicResolver(t *testing.T) {
	body, servers, err := dnsBody(M{})
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 || servers[0] != "10.1.1.1" {
		t.Fatalf("unexpected default servers: %v", servers)
	}
	text := string(body)
	if !strings.Contains(text, "server=10.1.1.1\n") || strings.Contains(text, "8.8.8.8") {
		t.Fatalf("unexpected default DNS body: %s", text)
	}
	if !strings.Contains(text, "server=/nchu.edu.cn/10.1.1.1\n") {
		t.Fatalf("missing campus rule: %s", text)
	}
}

func TestNativeDNSCampusOnlyModeOmitsGlobalUpstreams(t *testing.T) {
	newNativeKernel(t)
	root := t.TempDir()
	fakeLoadedDNS(t, root)

	for _, tc := range []struct {
		name string
		dns  M
	}{
		{"explicit_campus_only_flag", M{"enabled": true, "campus_only": true, "servers": []string{"10.1.1.1"}, "campus_enabled": true, "snippet_dir": root}},
		{"explicit_empty_servers", M{"enabled": true, "servers": []string{}, "campus_enabled": true, "snippet_dir": root}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime := filepath.Join(root, tc.name)
			c := DefaultConfig()
			c.DNS = tc.dns
			res, err := ApplyDNS(c, runtime)
			if err != nil {
				t.Fatal(err)
			}
			if !boolean(res, "campus_only", false) || len(stringList(res["servers"])) != 0 {
				t.Fatalf("unexpected campus_only apply result: %+v", res)
			}
			raw, err := os.ReadFile(filepath.Join(root, "srunfusion-dns.conf"))
			if err != nil {
				t.Fatal(err)
			}
			body := string(raw)
			if strings.Contains(body, "server=10.1.1.1\n") || strings.Contains(body, "server=8.8.8.8\n") {
				t.Fatalf("campus_only leaked global server line: %s", body)
			}
			if !strings.Contains(body, "server=/nchu.edu.cn/10.1.1.1\n") || !strings.Contains(body, "rebind-domain-ok=/nchu.edu.cn/\n") {
				t.Fatalf("campus_only missing campus rules: %s", body)
			}
			if err := CleanupDNS(c, runtime); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNativeDNSCampusOnlyRejectsDisabledCampus(t *testing.T) {
	for _, opts := range []M{
		{"campus_only": true, "campus_enabled": false},
		{"servers": []string{}, "campus_enabled": false},
	} {
		if _, _, err := dnsBody(opts); err == nil {
			t.Fatalf("accepted invalid empty DNS config: %+v", opts)
		}
	}
}
