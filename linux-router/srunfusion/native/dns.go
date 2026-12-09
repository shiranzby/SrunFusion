package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Tests may supply a private proc tree; the running DNS process is otherwise
// inspected before accepting a snippet directory as actually loaded.
var dnsProcRoot = "/proc"

func dnsmasqConfigPaths(proc string) ([]string, error) {
	entries, e := os.ReadDir(proc)
	if e != nil {
		return nil, e
	}
	paths := []string{}
	for _, entry := range entries {
		if !regexp.MustCompile(`^[0-9]+$`).MatchString(entry.Name()) {
			continue
		}
		raw, e := os.ReadFile(filepath.Join(proc, entry.Name(), "cmdline"))
		if e != nil {
			continue
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		if len(args) == 0 || filepath.Base(args[0]) != "dnsmasq" {
			continue
		}
		hasConfFlag := false
		for i, arg := range args {
			if (arg == "-C" || arg == "--conf-file") && i+1 < len(args) {
				paths = append(paths, args[i+1])
				hasConfFlag = true
			} else if strings.HasPrefix(arg, "--conf-file=") {
				paths = append(paths, strings.TrimPrefix(arg, "--conf-file="))
				hasConfFlag = true
			} else if strings.HasPrefix(arg, "-C") && len(arg) > 2 {
				paths = append(paths, strings.TrimPrefix(arg, "-C"))
				hasConfFlag = true
			}
		}
		if !hasConfFlag {
			paths = append(paths, "/etc/dnsmasq.conf")
		}
	}
	return paths, nil
}
func dnsConfigSnippetDirs(path string, seen map[string]bool) []string {
	path = filepath.Clean(path)
	if seen[path] {
		return nil
	}
	seen[path] = true
	raw, e := os.ReadFile(path)
	if e != nil {
		return nil
	}
	var dirs []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "conf-dir=") {
			value := strings.SplitN(strings.TrimPrefix(line, "conf-dir="), ",", 2)[0]
			if value != "" {
				dirs = append(dirs, filepath.Clean(value))
			}
		} else if strings.HasPrefix(line, "conf-file=") {
			value := strings.TrimPrefix(line, "conf-file=")
			dirs = append(dirs, dnsConfigSnippetDirs(value, seen)...)
		}
	}
	return dirs
}
func dnsConfigLoadsDirectory(path, wanted string, seen map[string]bool) (bool, error) {
	wantedClean := filepath.Clean(wanted)
	for _, dir := range dnsConfigSnippetDirs(path, seen) {
		if dir == wantedClean {
			return true, nil
		}
	}
	return false, nil
}
func discoverLoadedSnippetDir() string {
	paths, e := dnsmasqConfigPaths(dnsProcRoot)
	if e != nil {
		return ""
	}
	for _, path := range paths {
		dirs := dnsConfigSnippetDirs(path, map[string]bool{})
		if len(dirs) > 0 {
			return dirs[0]
		}
	}
	return ""
}
func loadedSnippetDir(directory string) error {
	paths, e := dnsmasqConfigPaths(dnsProcRoot)
	if e != nil {
		return e
	}
	for _, path := range paths {
		ok, err := dnsConfigLoadsDirectory(path, directory, map[string]bool{})
		if err == nil && ok {
			return nil
		}
	}
	return errors.New("configured DNS snippet directory is not loaded by the running dnsmasq")
}

type dnsOwnership struct {
	Path   string `json:"path"`
	SHA    string `json:"sha256"`
	Loaded bool   `json:"loaded"`
}

func hashBytes(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func atomicNetworkFile(path string, data []byte, mode os.FileMode) error {
	if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
		return e
	}
	temp := path + ".native-new"
	if e := os.WriteFile(temp, data, mode); e != nil {
		return e
	}
	if e := os.Chmod(temp, mode); e != nil {
		return e
	}
	return os.Rename(temp, path)
}
func dnsEffectiveServers(options M) ([]string, bool, error) {
	campusEnabled := boolean(options, "campus_enabled", true)
	campusOnly := boolean(options, "campus_only", false)
	if campusOnly {
		if !campusEnabled {
			return nil, true, errors.New("campus_only DNS mode requires campus_enabled=true")
		}
		return []string{}, true, nil
	}
	rawServers, hasServers := options["servers"]
	if hasServers && rawServers != nil {
		servers := stringList(rawServers)
		if len(servers) == 0 {
			if campusEnabled {
				return []string{}, true, nil
			}
			return nil, false, errors.New("configure at least one DNS upstream or enable campus DNS")
		}
		return servers, false, nil
	}
	return []string{"10.1.1.1"}, false, nil
}
func dnsBody(options M) ([]byte, []string, error) {
	servers, _, err := dnsEffectiveServers(options)
	if err != nil {
		return nil, nil, err
	}
	var b strings.Builder
	b.WriteString("# srunfusion owned upstreams\n")
	for _, server := range servers {
		if net.ParseIP(server) == nil {
			return nil, nil, errors.New("invalid DNS upstream IP")
		}
		b.WriteString("server=" + server + "\n")
	}
	if boolean(options, "campus_enabled", true) {
		server := text(options, "campus_server", "10.1.1.1")
		if net.ParseIP(server) == nil {
			return nil, nil, errors.New("invalid campus DNS server")
		}
		domains := stringList(options["campus_domains"])
		if len(domains) == 0 {
			domains = []string{"nchu.edu.cn"}
		}
		pattern := regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
		for _, domain := range domains {
			if !pattern.MatchString(domain) {
				return nil, nil, errors.New("invalid campus DNS domain")
			}
			domain = strings.ToLower(domain)
			b.WriteString("server=/" + domain + "/" + server + "\nrebind-domain-ok=/" + domain + "/\n")
		}
	}
	return []byte(b.String()), servers, nil
}
func ApplyDNS(c *Config, runtime string) (M, error) {
	if !boolean(c.DNS, "enabled", false) {
		if e := cleanupDNSSnippet(c, runtime); e != nil {
			return nil, e
		}
		oc, e := ApplyOpenClash(c, runtime)
		if e != nil {
			return nil, e
		}
		res := M{"state": "preserved"}
		if text(oc, "state", "") != "disabled" {
			res["openclash"] = oc
		}
		return res, nil
	}
	data, servers, e := dnsBody(c.DNS)
	if e != nil {
		return nil, e
	}
	snippetDir := text(c.DNS, "snippet_dir", "")
	if snippetDir == "" {
		if discovered := discoverLoadedSnippetDir(); discovered != "" {
			snippetDir = discovered
		} else {
			snippetDir = "/tmp/dnsmasq.d"
		}
	}
	path := filepath.Join(snippetDir, "srunfusion-dns.conf")
	if e = loadedSnippetDir(filepath.Dir(path)); e != nil {
		return nil, e
	}
	journal := filepath.Join(runtime, "dns.json")
	var previous dnsOwnership
	_ = ReadJSON(journal, &previous)
	if previous.Path != "" && previous.Path != path {
		if e = cleanupDNSSnippet(c, runtime); e != nil {
			return nil, e
		}
		previous = dnsOwnership{}
	}
	if existing, err := os.ReadFile(path); err == nil {
		if previous.Path != path || hashBytes(existing) != previous.SHA {
			return nil, errors.New("DNS snippet exists without matching native ownership")
		}
		if string(existing) == string(data) && previous.Loaded {
			oc, e := ApplyOpenClash(c, runtime)
			if e != nil {
				return nil, e
			}
			res := M{"state": "applied", "servers": servers, "campus_enabled": boolean(c.DNS, "campus_enabled", true), "campus_only": len(servers) == 0}
			if text(oc, "state", "") != "disabled" {
				res["openclash"] = oc
			}
			return res, nil
		}
	}
	owner := dnsOwnership{Path: path, SHA: hashBytes(data)}
	if e = atomicNetworkFile(path, data, 0644); e != nil {
		return nil, e
	}
	if e = WriteJSON(journal, owner); e != nil {
		return nil, e
	}
	if _, e = Run("/etc/init.d/dnsmasq", "restart"); e != nil {
		return nil, e
	}
	owner.Loaded = true
	if e = WriteJSON(journal, owner); e != nil {
		return nil, e
	}
	oc, e := ApplyOpenClash(c, runtime)
	if e != nil {
		return nil, e
	}
	res := M{"state": "applied", "servers": servers, "campus_enabled": boolean(c.DNS, "campus_enabled", true), "campus_only": len(servers) == 0}
	if text(oc, "state", "") != "disabled" {
		res["openclash"] = oc
	}
	return res, nil
}
func cleanupDNSSnippet(c *Config, runtime string) error {
	journal := filepath.Join(runtime, "dns.json")
	var owner dnsOwnership
	if e := ReadJSON(journal, &owner); e != nil {
		if os.IsNotExist(e) {
			return nil
		}
		return e
	}
	if data, e := os.ReadFile(owner.Path); e == nil {
		if hashBytes(data) != owner.SHA {
			return errors.New("DNS snippet changed outside native service; preserved")
		}
		if e = removeOwnedFile(owner.Path); e != nil {
			return e
		}
		if _, e = Run("/etc/init.d/dnsmasq", "restart"); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	return removeOwnedFile(journal)
}
func CleanupDNS(c *Config, runtime string) error {
	var firstErr error
	if e := cleanupDNSSnippet(c, runtime); e != nil {
		firstErr = e
	}
	if e := CleanupOpenClash(c, runtime); e != nil && firstErr == nil {
		firstErr = e
	}
	return firstErr
}
