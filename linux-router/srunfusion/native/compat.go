package main

import (
	"encoding/base64"
	"errors"
	"net"
	"os"
	"strings"
	"unicode/utf8"
)

// Preserve the explicit legacy CLI; normal configuration never imports old
// credentials or changes an existing configuration implicitly.
func ImportLegacy(source, destination string) error {
	if Exists(destination) {
		return errors.New("新配置已存在，未覆盖")
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return errors.New("无法读取旧账号配置")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "USR", "PWD", "PHY", "NTP_SERVERS", "DNS1", "DNS2":
		default:
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), "\"'")
		if decoded, e := base64.StdEncoding.Strict().DecodeString(value); e == nil && utf8.Valid(decoded) {
			value = string(decoded)
		}
		fields[key] = value
	}
	c := DefaultConfig()
	if fields["PHY"] != "" {
		c.PhysicalInterface = fields["PHY"]
	}
	c.Profiles = []Profile{{ID: "primary", Label: "主线路", Username: fields["USR"], Password: fields["PWD"], Unit: 10, Weight: 1, Enabled: true, IPv6Enabled: true}}
	c.Time = M{"bootstrap_protocol": "srun3"}
	if fields["NTP_SERVERS"] != "" {
		c.Time["sources"] = strings.Fields(strings.ReplaceAll(fields["NTP_SERVERS"], ",", " "))
	}
	servers := []string{}
	for i, key := range []string{"DNS1", "DNS2"} {
		value := fields[key]
		if value == "" {
			value = []string{"10.1.1.1", "8.8.8.8"}[i]
		}
		if len(servers) == 0 || value != servers[0] {
			servers = append(servers, value)
		}
	}
	c.DNS = M{"enabled": true, "servers": servers}
	subnet := "192.168.6.0/24"
	if output, e := Run("ip", "-4", "-o", "addr", "show", "dev", "br-lan"); e == nil {
		for _, word := range strings.Fields(output) {
			if ip, network, e := net.ParseCIDR(word); e == nil && ip.To4() != nil {
				subnet = network.String()
				break
			}
		}
	}
	c.Routing = M{"enabled": true, "policy": "primary", "lan_interface": "br-lan", "lan_network": subnet}
	return SaveConfig(destination, c)
}
