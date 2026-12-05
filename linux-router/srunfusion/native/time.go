package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var DefaultSources = []string{"ntp://10.1.1.1", "http://10.1.88.4/", "ntp://10.1.88.4"}
var SetClock = SetSystemTime
var TimeRoute = func(host, bind string, budget time.Duration) (string, error) {
	return runCommandBudget([]string{"ip", "-4", "route", "get", host, "from", bind}, "", budget)
}

func reasonableTime(t time.Time) bool { return t.Year() >= 2020 && t.Year() < 2100 }
func timeDialer(bind string, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if bind != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(bind)}
	}
	return d
}
func QueryHTTPDate(source, bind string, timeout time.Duration) (time.Time, error) {
	return queryHTTPDateAt(source, bind, "", timeout)
}
func queryHTTPDateAt(source, bind, endpoint string, timeout time.Duration) (time.Time, error) {
	for _, r := range source {
		if r < 0x20 || r == 0x7f {
			return time.Time{}, errors.New("取时仅接受明确的HTTP(S)地址")
		}
	}
	u, e := url.Parse(source)
	if e != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return time.Time{}, errors.New("取时仅接受明确的HTTP(S)地址")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	address := u.Host
	if u.Port() == "" {
		defaultPort := "80"
		if u.Scheme == "https" {
			defaultPort = "443"
		}
		address = net.JoinHostPort(u.Hostname(), defaultPort)
	}
	if endpoint != "" {
		address = endpoint
	}
	start := time.Now()
	conn, e := timeDialer(bind, timeout).DialContext(ctx, "tcp", address)
	if e != nil {
		return time.Time{}, errors.New("HTTP取时未成功")
	}
	if u.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
		if e = tlsConn.HandshakeContext(ctx); e != nil {
			_ = conn.Close()
			return time.Time{}, errors.New("HTTPS取时握手失败")
		}
		conn = tlsConn
	}
	defer conn.Close()
	_ = conn.SetDeadline(start.Add(timeout))
	target := u.RequestURI()
	if target == "" {
		target = "/"
	}
	if _, e = fmt.Fprintf(conn, "HEAD %s HTTP/1.0\r\nHost: %s\r\nCache-Control: no-cache\r\nPragma: no-cache\r\nConnection: close\r\n\r\n", target, u.Host); e != nil {
		return time.Time{}, errors.New("HTTP取时发送失败")
	}
	reader := bufio.NewReader(io.LimitReader(conn, 16384))
	line, e := reader.ReadString('\n')
	fields := strings.Fields(line)
	if e != nil || len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return time.Time{}, errors.New("HTTP时间响应无效")
	}
	status, _ := strconv.Atoi(fields[1])
	if status < 200 || status >= 400 {
		return time.Time{}, errors.New("HTTP时间状态无效")
	}
	headers := map[string]string{}
	for {
		line, e = reader.ReadString('\n')
		if e != nil {
			return time.Time{}, errors.New("HTTP时间头不完整")
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if _, exists := headers[key]; exists && (key == "date" || key == "age") {
			return time.Time{}, errors.New("HTTP时间元数据重复")
		}
		headers[key] = strings.TrimSpace(value)
	}
	if value, supplied := headers["age"]; supplied {
		age, err := strconv.ParseUint(value, 10, 64)
		if err != nil || age != 0 {
			return time.Time{}, errors.New("时间源返回缓存结果")
		}
	}
	cache := strings.ToLower(headers["x-cache"] + " " + headers["cf-cache-status"])
	if strings.Contains(cache, "hit") || strings.Contains(cache, "stale") {
		return time.Time{}, errors.New("时间源返回缓存结果")
	}
	stamp, e := time.Parse("Mon, 02 Jan 2006 15:04:05 GMT", headers["date"])
	if e != nil || !reasonableTime(stamp) {
		return time.Time{}, errors.New("HTTP日期无效")
	}
	return stamp.Add(time.Since(start) / 2), nil
}
func ntpStamp(t time.Time) []byte {
	b := make([]byte, 8)
	seconds := uint64(t.Unix() + 2208988800)
	binary.BigEndian.PutUint32(b, uint32(seconds))
	binary.BigEndian.PutUint32(b[4:], uint32(uint64(t.Nanosecond())*(1<<32)/1e9))
	return b
}
func parseNTPStamp(b []byte) time.Time {
	s := uint64(binary.BigEndian.Uint32(b))
	if s < 2208988800 {
		s += 1 << 32
	}
	fraction := uint64(binary.BigEndian.Uint32(b[4:]))
	return time.Unix(int64(s)-2208988800, int64(fraction*1e9/(1<<32)))
}
func QuerySNTP(source, bind string, timeout time.Duration) (time.Time, error) {
	return querySNTPAt(source, bind, "", timeout)
}
func querySNTPAt(source, bind, endpoint string, timeout time.Duration) (time.Time, error) {
	deadline := time.Now().Add(timeout)
	host := strings.TrimPrefix(source, "ntp://")
	if strings.ContainsAny(host, "/ \t\r\n") {
		return time.Time{}, errors.New("NTP地址无效")
	}
	addr := host
	if _, _, e := net.SplitHostPort(host); e != nil {
		addr = net.JoinHostPort(strings.Trim(host, "[]"), "123")
	}
	if endpoint != "" {
		addr = endpoint
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := net.Dialer{Timeout: timeout}
	if bind != "" {
		d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(bind)}
	}
	conn, e := d.DialContext(ctx, "udp", addr)
	if e != nil {
		return time.Time{}, errors.New("NTP时间源无法连接")
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	request := make([]byte, 48)
	request[0] = 0x23
	t1 := time.Now()
	copy(request[40:], ntpStamp(t1))
	start := time.Now()
	if _, e = conn.Write(request); e != nil {
		return time.Time{}, errors.New("NTP发送失败")
	}
	raw := make([]byte, 1024)
	n, e := conn.Read(raw)
	if e != nil || n < 48 {
		return time.Time{}, errors.New("NTP无有效回应")
	}
	if raw[0]&7 != 4 || ((raw[0]>>3)&7 != 3 && (raw[0]>>3)&7 != 4) || raw[0]>>6 == 3 || raw[1] < 1 || raw[1] > 15 {
		return time.Time{}, errors.New("NTP状态无效")
	}
	if string(raw[24:32]) != string(request[40:48]) {
		return time.Time{}, errors.New("NTP响应不是本次请求")
	}
	if string(raw[32:40]) == string(make([]byte, 8)) || string(raw[40:48]) == string(make([]byte, 8)) {
		return time.Time{}, errors.New("NTP服务器时间戳为零")
	}
	t2, t3 := parseNTPStamp(raw[32:40]), parseNTPStamp(raw[40:48])
	if !reasonableTime(t2) || !reasonableTime(t3) || t3.Before(t2) {
		return time.Time{}, errors.New("NTP日期无效")
	}
	t4 := t1.Add(time.Since(start))
	offset := (t2.Sub(t1) + t3.Sub(t4)) / 2
	return t4.Add(offset), nil
}
func Synchronize(c *Config, runtime, bindAddress, iface string, apply bool) (M, error) {
	sources := stringList(c.Time["sources"])
	if len(sources) == 0 {
		sources = DefaultSources
	}
	deadline := time.Now().Add(time.Duration(number(c.Time, "total_timeout", 8) * float64(time.Second)))
	failures := []M{}
	for _, source := range sources {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		limit := time.Duration(number(c.Time, "source_timeout", 2) * float64(time.Second))
		if limit > remaining {
			limit = remaining
		}
		sourceDeadline := time.Now().Add(limit)
		endpoint := ""
		if bindAddress != "" && iface != "" {
			var e error
			endpoint, e = boundTimeEndpoint(source, bindAddress, iface, sourceDeadline)
			if e != nil {
				failures = append(failures, M{"source": source, "error": "source_route_mismatch"})
				continue
			}
		}
		limit = time.Until(sourceDeadline)
		if limit <= 0 {
			failures = append(failures, M{"source": source, "error": "time_budget_exhausted"})
			continue
		}
		protocol := "SNTP"
		var stamp time.Time
		var err error
		if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
			protocol = "HTTP Date"
			stamp, err = queryHTTPDateAt(source, bindAddress, endpoint, limit)
		} else {
			stamp, err = querySNTPAt(source, bindAddress, endpoint, limit)
		}
		offset := stamp.Sub(time.Now()).Seconds()
		if err == nil && apply {
			err = SetClock(stamp)
		}
		if err != nil {
			failures = append(failures, M{"source": source, "error": "query_or_clock_failed"})
			continue
		}
		state := "time_received_only"
		if apply {
			state = "synchronized"
		}
		result := M{"synchronized": apply, "queried": true, "state": state, "source": source, "protocol": protocol, "epoch": float64(stamp.UnixNano()) / 1e9, "offset_seconds": offset, "interface": iface, "source_ipv4": bindAddress, "saved_time_used": false}
		if err = WriteJSON(runtime+"/time-status.json", result); err != nil {
			return result, errors.New("校时结果无法保存")
		}
		return result, nil
	}
	result := M{"synchronized": false, "state": "network_time_unavailable", "errors": failures, "saved_time_used": false}
	_ = WriteJSON(runtime+"/time-status.json", result)
	return result, fmt.Errorf("未取得有效网络时间")
}

func boundTimeEndpoint(source, bind, iface string, deadline time.Time) (string, error) {
	host := strings.TrimPrefix(source, "ntp://")
	port := "123"
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		u, e := url.Parse(source)
		if e != nil || u.Hostname() == "" || u.User != nil {
			return "", errors.New("取时来源无效")
		}
		host, port = u.Hostname(), u.Port()
		if port == "" {
			if u.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
	} else if h, p, e := net.SplitHostPort(host); e == nil {
		host, port = h, p
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		ips, e := net.DefaultResolver.LookupIP(ctx, "ip4", host)
		if e != nil || len(ips) == 0 {
			return "", errors.New("取时来源无法解析IPv4")
		}
		ip = ips[0]
	}
	if ip.To4() == nil || time.Until(deadline) <= 0 {
		return "", errors.New("取时来源没有可用IPv4路径")
	}
	out, e := TimeRoute(ip.String(), bind, time.Until(deadline))
	if e != nil || !strings.Contains(" "+strings.Join(strings.Fields(out), " ")+" ", " dev "+iface+" ") {
		return "", errors.New("取时来源路由不匹配")
	}
	return net.JoinHostPort(ip.String(), port), nil
}
func SynchronizeNow(path string) (M, error) {
	c, e := LoadConfig(path)
	if e != nil {
		return nil, e
	}
	var state struct {
		Sessions []Session `json:"sessions"`
	}
	_ = ReadJSON(RuntimeRoot+"/status.json", &state)
	for _, s := range state.Sessions {
		if s.Up {
			return Synchronize(c, RuntimeRoot, s.IPv4, s.Interface, true)
		}
	}
	return Synchronize(c, RuntimeRoot, "", "", true)
}
