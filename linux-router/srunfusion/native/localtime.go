package main

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// OpenWrt commonly supplies /etc/TZ with POSIX CST-8, not a zoneinfo file.
// Pure-Go programs must honor it explicitly, because S4 encodes local seconds.
func parseRouterZone(value string) (*time.Location, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, false
	}
	if location, e := time.LoadLocation(strings.TrimPrefix(value, ":")); e == nil {
		return location, true
	}
	re := regexp.MustCompile(`^([A-Za-z]{3,})([+-]?[0-9]{1,2})(?::([0-9]{2}))?$`)
	match := re.FindStringSubmatch(value)
	if len(match) == 0 {
		return nil, false
	}
	hour, _ := strconv.Atoi(match[2])
	minute := 0
	if match[3] != "" {
		minute, _ = strconv.Atoi(match[3])
	}
	if hour > 24 || hour < -24 || minute > 59 {
		return nil, false
	}
	offset := hour * 3600
	if strings.HasPrefix(match[2], "-") {
		offset -= minute * 60
	} else {
		offset += minute * 60
	}
	return time.FixedZone(match[1], -offset), true
}
func configureLocalTime() {
	if location, ok := parseRouterZone(os.Getenv("TZ")); ok {
		time.Local = location
		return
	}
	if raw, e := os.ReadFile("/etc/TZ"); e == nil {
		if location, ok := parseRouterZone(string(raw)); ok {
			time.Local = location
		}
	}
}
