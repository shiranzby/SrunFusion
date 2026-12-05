package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	DefaultReconnectDelay   = 3.0
	DefaultFailureCooldown  = 30.0
	DefaultFailureLimit     = 3
	DefaultWirelessDHCPPoll = 20.0
)

var (
	bssidRe     = regexp.MustCompile(`^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$`)
	phyChanRe   = regexp.MustCompile(`^\s*\*\s*(\d+(?:\.\d+)?)\s+MHz\s+\[(\d+)\](.*)$`)
	maxDBmRe    = regexp.MustCompile(`\((-?[0-9]+(?:\.[0-9]+)?)\s+dBm\)`)
	connBSSIDRe = regexp.MustCompile(`Connected to ([0-9a-fA-F:]{17})`)
	channelTokRe = regexp.MustCompile(`^[0-9]{1,3}$`)
)

type PhyChannel struct {
	Channel int      `json:"channel"`
	Freq    int      `json:"freq"`
	Band    string   `json:"band"`
	MaxDBm  *float64 `json:"max_dbm"`
	Radar   bool     `json:"radar"`
	NoIR    bool     `json:"no_ir"`
}

type ScanCandidate struct {
	SSID      string  `json:"ssid,omitempty"`
	BSSID     string  `json:"bssid"`
	Freq      int     `json:"freq"`
	SignalDBm float64 `json:"signal_dbm"`
}

type LinkInfo struct {
	BSSID     string  `json:"bssid"`
	SSID      string  `json:"ssid,omitempty"`
	Freq      int     `json:"freq,omitempty"`
	SignalDBm float64 `json:"signal_dbm,omitempty"`
	HasSignal bool    `json:"-"`
	Interface string  `json:"interface,omitempty"`
	IfIndex   int     `json:"ifindex,omitempty"`
}

type LeaseInfo struct {
	IPv4    string `json:"ipv4"`
	Gateway string `json:"gateway"`
}

type ReconnectPlan struct {
	Action    string `json:"action"`
	Interface string `json:"interface"`
	SSID      string `json:"ssid"`
	BSSID     string `json:"bssid,omitempty"`
	Freq      int    `json:"freq,omitempty"`
}

type bssidFailure struct {
	Count int
	At    float64
}

func NormalizeBSSID(value string) string {
	v := strings.ToLower(strings.TrimSpace(value))
	if !bssidRe.MatchString(v) || v == "00:00:00:00:00:00" {
		return ""
	}
	firstByte, err := strconv.ParseUint(v[:2], 16, 8)
	if err != nil || firstByte&1 != 0 {
		return ""
	}
	return v
}

func ChannelToFreq(ch int) (int, error) {
	switch {
	case ch >= 1 && ch <= 13:
		return 2407 + 5*ch, nil
	case ch == 14:
		return 2484, nil
	case ch >= 32 && ch <= 177:
		return 5000 + 5*ch, nil
	default:
		return 0, fmt.Errorf("不支持的无线信道编号: %d", ch)
	}
}

func FreqToChannel(freq int) (int, bool) {
	switch {
	case freq >= 2412 && freq <= 2472 && (freq-2407)%5 == 0:
		return (freq - 2407) / 5, true
	case freq == 2484:
		return 14, true
	case freq >= 5160 && freq <= 5885 && (freq-5000)%5 == 0:
		return (freq - 5000) / 5, true
	case freq >= 5955 && freq <= 7115 && (freq-5950)%5 == 0:
		return (freq - 5950) / 5, true
	default:
		return 0, false
	}
}

func ParseIwPhyChannels(output string) []PhyChannel {
	channels := []PhyChannel{}
	seen := map[int]bool{}
	for _, raw := range strings.Split(output, "\n") {
		raw = strings.TrimRight(raw, "\r")
		m := phyChanRe.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		rest := m[3]
		lower := strings.ToLower(rest)
		if strings.Contains(lower, "(disabled)") {
			continue
		}
		freqFloat, err := strconv.ParseFloat(m[1], 64)
		ch, err2 := strconv.Atoi(m[2])
		freq := int(freqFloat)
		if err != nil || err2 != nil || seen[freq] {
			continue
		}
		seen[freq] = true
		var maxPtr *float64
		if dm := maxDBmRe.FindStringSubmatch(rest); dm != nil {
			if val, err := strconv.ParseFloat(dm[1], 64); err == nil && !math.IsNaN(val) && !math.IsInf(val, 0) {
				v := val
				maxPtr = &v
			}
		}
		band := "6 GHz"
		if freq < 3000 {
			band = "2.4 GHz"
		} else if freq < 5900 {
			band = "5 GHz"
		}
		channels = append(channels, PhyChannel{
			Channel: ch,
			Freq:    freq,
			Band:    band,
			MaxDBm:  maxPtr,
			Radar:   strings.Contains(lower, "radar detection"),
			NoIR:    strings.Contains(lower, "no ir") || strings.Contains(lower, "passive"),
		})
	}
	return channels
}

func ParsePreferredChannels(raw any) ([]int, []int, error) {
	if raw == nil {
		return nil, nil, nil
	}
	var tokens []string
	switch v := raw.(type) {
	case []int:
		for _, ch := range v {
			tokens = append(tokens, strconv.Itoa(ch))
		}
	case []string:
		for _, item := range v {
			if s := strings.TrimSpace(item); s != "" {
				tokens = append(tokens, s)
			}
		}
	case []any:
		for _, item := range v {
			if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
				tokens = append(tokens, s)
			}
		}
	default:
		text := strings.TrimSpace(fmt.Sprint(v))
		if text == "" || strings.EqualFold(text, "auto") {
			return nil, nil, nil
		}
		splitRe := regexp.MustCompile(`[\s,，]+`)
		for _, part := range splitRe.Split(text, -1) {
			if part != "" {
				tokens = append(tokens, part)
			}
		}
	}
	type pair struct{ ch, freq int }
	var pairs []pair
	seen := map[int]bool{}
	for _, tok := range tokens {
		if !channelTokRe.MatchString(tok) {
			return nil, nil, errors.New("无效的指定信道")
		}
		ch, err := strconv.Atoi(tok)
		if err != nil {
			return nil, nil, errors.New("无效的指定信道")
		}
		freq, err := ChannelToFreq(ch)
		if err != nil {
			return nil, nil, err
		}
		if !seen[ch] {
			seen[ch] = true
			pairs = append(pairs, pair{ch, freq})
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].ch < pairs[j].ch })
	chs := make([]int, len(pairs))
	freqs := make([]int, len(pairs))
	for i, p := range pairs {
		chs[i], freqs[i] = p.ch, p.freq
	}
	return chs, freqs, nil
}

func ParseIwScan(output, targetSSID string) []ScanCandidate {
	candidates := []ScanCandidate{}
	var curBSSID, curSSID string
	var curFreq int
	var hasFreq, hasSignal, inBSS bool
	var curSignal float64

	commit := func() {
		if !inBSS || curSSID != targetSSID {
			return
		}
		bssid := NormalizeBSSID(curBSSID)
		if bssid == "" || !hasFreq || !hasSignal {
			return
		}
		candidates = append(candidates, ScanCandidate{
			SSID:      targetSSID,
			BSSID:     bssid,
			Freq:      curFreq,
			SignalDBm: curSignal,
		})
	}

	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimLeft(strings.TrimRight(raw, "\r"), " \t")
		if strings.HasPrefix(line, "BSS ") {
			commit()
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				inBSS = true
				curBSSID, _, _ = strings.Cut(fields[1], "(")
				curSSID = ""
				curFreq = 0
				hasFreq = false
				hasSignal = false
				curSignal = 0
			} else {
				inBSS = false
			}
			continue
		}
		if !inBSS {
			continue
		}
		if strings.HasPrefix(line, "freq:") {
			if f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(line, "freq:")), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				curFreq = int(f)
				hasFreq = true
			}
		} else if strings.HasPrefix(line, "signal:") {
			fields := strings.Fields(strings.TrimPrefix(line, "signal:"))
			if len(fields) > 0 {
				if s, err := strconv.ParseFloat(fields[0], 64); err == nil && !math.IsNaN(s) && !math.IsInf(s, 0) {
					curSignal = s
					hasSignal = true
				}
			}
		} else if strings.HasPrefix(line, "SSID:") {
			curSSID = strings.TrimPrefix(strings.TrimPrefix(line, "SSID:"), " ")
		}
	}
	commit()
	return candidates
}

func ParseIwLink(output string) *LinkInfo {
	if strings.Contains(output, "Not connected.") {
		return nil
	}
	m := connBSSIDRe.FindStringSubmatch(output)
	if m == nil {
		return nil
	}
	bssid := NormalizeBSSID(m[1])
	if bssid == "" {
		return nil
	}
	res := &LinkInfo{BSSID: bssid}
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimLeft(strings.TrimRight(raw, "\r"), " \t")
		if strings.HasPrefix(line, "SSID:") {
			res.SSID = strings.TrimPrefix(strings.TrimPrefix(line, "SSID:"), " ")
		} else if strings.HasPrefix(line, "freq:") {
			if f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(line, "freq:")), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				res.Freq = int(f)
			}
		} else if strings.HasPrefix(line, "signal:") {
			fields := strings.Fields(strings.TrimPrefix(line, "signal:"))
			if len(fields) > 0 {
				if s, err := strconv.ParseFloat(fields[0], 64); err == nil && !math.IsNaN(s) && !math.IsInf(s, 0) {
					res.SignalDBm = s
					res.HasSignal = true
				}
			}
		}
	}
	return res
}

func isUsableClientIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4.IsUnspecified() || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() {
		return false
	}
	// 240.0.0.0/4 reserved
	if ip4[0]&0xf0 == 0xf0 {
		return false
	}
	return true
}

func LeaseReady(lease LeaseInfo) bool {
	addr := strings.TrimSpace(lease.IPv4)
	if addr == "" {
		return false
	}
	ip := net.ParseIP(addr)
	if ip == nil || !isUsableClientIPv4(ip) {
		return false
	}
	if gw := strings.TrimSpace(lease.Gateway); gw != "" {
		g := net.ParseIP(gw)
		if g == nil || g.To4() == nil {
			return false
		}
	}
	return true
}

func SelectCandidate(
	candidates []ScanCandidate,
	currentBSSID, preferredBSSID string,
	blockedBSSIDs map[string]bool,
	preferredFreqs []int,
	strictFreqs bool,
) *ScanCandidate {
	blocked := map[string]bool{}
	for b, on := range blockedBSSIDs {
		if on {
			if norm := NormalizeBSSID(b); norm != "" {
				blocked[norm] = true
			}
		}
	}
	usable := make([]ScanCandidate, 0, len(candidates))
	for _, c := range candidates {
		norm := NormalizeBSSID(c.BSSID)
		if norm == "" || blocked[norm] {
			continue
		}
		c.BSSID = norm
		usable = append(usable, c)
	}
	if len(preferredFreqs) > 0 {
		freqSet := map[int]bool{}
		for _, f := range preferredFreqs {
			if f > 0 {
				freqSet[f] = true
			}
		}
		matched := make([]ScanCandidate, 0, len(usable))
		for _, c := range usable {
			if freqSet[c.Freq] {
				matched = append(matched, c)
			}
		}
		if strictFreqs || len(matched) > 0 {
			usable = matched
		}
	}
	if len(usable) == 0 {
		return nil
	}
	for _, wanted := range []string{NormalizeBSSID(currentBSSID), NormalizeBSSID(preferredBSSID)} {
		if wanted == "" {
			continue
		}
		for _, c := range usable {
			if c.BSSID == wanted {
				copyItem := c
				return &copyItem
			}
		}
	}
	best := usable[0]
	for _, c := range usable[1:] {
		if c.SignalDBm > best.SignalDBm ||
			(c.SignalDBm == best.SignalDBm && (c.Freq < best.Freq || (c.Freq == best.Freq && c.BSSID < best.BSSID))) {
			best = c
		}
	}
	return &best
}

func WpaNetworkBlock(ssid, bssid string, frequencies []int) (string, error) {
	if ssid == "" || strings.ContainsRune(ssid, 0) {
		return "", errors.New("Invalid wireless SSID")
	}
	lines := []string{
		"network={",
		"    ssid=" + hex.EncodeToString([]byte(ssid)),
		"    key_mgmt=NONE",
	}
	normalized := NormalizeBSSID(bssid)
	if bssid != "" && normalized == "" {
		return "", errors.New("Invalid wireless BSSID")
	}
	if normalized != "" {
		lines = append(lines, "    bssid="+normalized)
	}
	freqSet := map[int]bool{}
	var uniq []int
	for _, f := range frequencies {
		if f > 0 && !freqSet[f] {
			freqSet[f] = true
			uniq = append(uniq, f)
		}
	}
	sort.Ints(uniq)
	if len(uniq) > 0 {
		parts := make([]string, len(uniq))
		for i, f := range uniq {
			parts[i] = strconv.Itoa(f)
		}
		lines = append(lines, "    scan_freq="+strings.Join(parts, " "))
	}
	lines = append(lines, "}")
	return strings.Join(lines, "\n") + "\n", nil
}

type WifiIdentity struct {
	Interface string
	IfIndex   int
	BSSID     string
	IPv4      string
	Gateway   string
}

type WifiSession struct {
	SSID            string
	Interface       string
	PreferredBSSID  string
	PreferredFreqs  []int
	StrictFreqs     bool
	ReconnectDelay  float64
	FailureCooldown float64
	FailureLimit    int
	Clock           func() float64

	State      string
	BSSID      string
	Freq       int
	HasFreq    bool
	SignalDBm  float64
	HasSignal  bool
	Lease      LeaseInfo
	HasLease   bool
	LastChange float64
	LastLoss   *float64
	Failures   map[string]bssidFailure
	Identity   *WifiIdentity
	Generation int
}

func NewWifiSession(
	ssid, iface, preferredBSSID string,
	reconnectDelay, failureCooldown float64,
	failureLimit int,
	clock func() float64,
	preferredFreqs []int,
	strictFreqs bool,
) (*WifiSession, error) {
	if ssid == "" || strings.ContainsRune(ssid, 0) {
		return nil, errors.New("Invalid wireless SSID")
	}
	if !ifacePattern.MatchString(iface) {
		return nil, errors.New("Invalid wireless interface")
	}
	normPref := NormalizeBSSID(preferredBSSID)
	if preferredBSSID != "" && normPref == "" {
		return nil, errors.New("Invalid preferred wireless BSSID")
	}
	if clock == nil {
		clock = Mono
	}
	if failureLimit < 1 {
		failureLimit = 1
	}
	if reconnectDelay < 0 {
		reconnectDelay = 0
	}
	if failureCooldown < 0 {
		failureCooldown = 0
	}
	freqSet := map[int]bool{}
	var uniqFreqs []int
	for _, f := range preferredFreqs {
		if f > 0 && !freqSet[f] {
			freqSet[f] = true
			uniqFreqs = append(uniqFreqs, f)
		}
	}
	sort.Ints(uniqFreqs)
	return &WifiSession{
		SSID:            ssid,
		Interface:       iface,
		PreferredBSSID:  normPref,
		PreferredFreqs:  uniqFreqs,
		StrictFreqs:     strictFreqs,
		ReconnectDelay:  reconnectDelay,
		FailureCooldown: failureCooldown,
		FailureLimit:    failureLimit,
		Clock:           clock,
		State:           "disconnected",
		LastChange:      clock(),
		Failures:        map[string]bssidFailure{},
	}, nil
}

func (w *WifiSession) setState(state string, now float64) {
	if w.State != state {
		w.State = state
		w.LastChange = now
	}
}

func (w *WifiSession) ObserveLink(link *LinkInfo, lease *LeaseInfo, now float64) string {
	if link == nil || link.SSID != w.SSID {
		w.ObserveLoss(now, "wrong_ssid")
		return w.State
	}
	bssid := NormalizeBSSID(link.BSSID)
	if bssid == "" {
		w.ObserveLoss(now, "missing_bssid")
		return w.State
	}
	w.BSSID = bssid
	if link.Freq > 0 {
		w.Freq = link.Freq
		w.HasFreq = true
	} else {
		w.Freq = 0
		w.HasFreq = false
	}
	w.SignalDBm = link.SignalDBm
	w.HasSignal = link.HasSignal

	w.Lease = LeaseInfo{}
	w.HasLease = false
	if lease != nil && LeaseReady(*lease) {
		w.Lease = LeaseInfo{IPv4: strings.TrimSpace(lease.IPv4), Gateway: strings.TrimSpace(lease.Gateway)}
		w.HasLease = true
	}
	nextID := WifiIdentity{
		Interface: w.Interface,
		IfIndex:   link.IfIndex,
		BSSID:     bssid,
		IPv4:      w.Lease.IPv4,
		Gateway:   w.Lease.Gateway,
	}
	changed := w.Identity == nil || *w.Identity != nextID
	if changed {
		copyID := nextID
		w.Identity = &copyID
		w.Generation++
	}
	if changed || w.State != "online" {
		if w.HasLease {
			w.setState("leased", now)
		} else {
			w.setState("associated", now)
		}
	}
	w.LastLoss = nil
	return w.State
}

func (w *WifiSession) ObserveLoss(now float64, reason string) M {
	if w.LastLoss == nil {
		v := now
		w.LastLoss = &v
	}
	if w.Identity != nil {
		w.Identity = nil
		w.Generation++
	}
	w.setState("degraded", now)
	w.Lease = LeaseInfo{}
	w.HasLease = false
	return M{"state": w.State, "reason": reason}
}

func (w *WifiSession) ObservePortal(generation int, online bool, now float64) bool {
	if generation != w.Generation || !w.HasLease {
		return false
	}
	if online {
		w.setState("online", now)
	} else {
		w.setState("leased", now)
	}
	return true
}

func (w *WifiSession) MarkAttempt(bssid string, now float64) error {
	key := NormalizeBSSID(bssid)
	if key == "" {
		return errors.New("Invalid attempt BSSID")
	}
	prev := w.Failures[key]
	count := prev.Count
	if count >= w.FailureLimit && now-prev.At >= w.FailureCooldown {
		count = 0
	}
	w.Failures[key] = bssidFailure{Count: count + 1, At: now}
	return nil
}

func (w *WifiSession) MarkSuccess(bssid string) {
	if key := NormalizeBSSID(bssid); key != "" {
		delete(w.Failures, key)
	}
}

func (w *WifiSession) CoolDown(bssid string, now float64) error {
	key := NormalizeBSSID(bssid)
	if key == "" {
		return errors.New("Invalid attempt BSSID")
	}
	w.Failures[key] = bssidFailure{Count: w.FailureLimit, At: now}
	return nil
}

func (w *WifiSession) BlockedBSSIDs(now float64) map[string]bool {
	blocked := map[string]bool{}
	for k, item := range w.Failures {
		if item.Count >= w.FailureLimit && now-item.At < w.FailureCooldown {
			blocked[k] = true
		}
	}
	return blocked
}

func (w *WifiSession) ReconnectDue(now float64) bool {
	if w.State != "degraded" && w.State != "disconnected" {
		return false
	}
	if w.LastLoss == nil {
		return true
	}
	return now-*w.LastLoss >= w.ReconnectDelay
}

func (w *WifiSession) ReconnectPlan(candidates []ScanCandidate, now float64) *ReconnectPlan {
	if !w.ReconnectDue(now) {
		return nil
	}
	usable := make([]ScanCandidate, 0, len(candidates))
	for _, item := range candidates {
		if item.SSID == "" || item.SSID == w.SSID {
			usable = append(usable, item)
		}
	}
	chosen := SelectCandidate(
		usable,
		w.BSSID,
		w.PreferredBSSID,
		w.BlockedBSSIDs(now),
		w.PreferredFreqs,
		w.StrictFreqs,
	)
	if chosen == nil {
		return &ReconnectPlan{Action: "scan", Interface: w.Interface, SSID: w.SSID}
	}
	return &ReconnectPlan{
		Action:    "associate",
		Interface: w.Interface,
		SSID:      w.SSID,
		BSSID:     chosen.BSSID,
		Freq:      chosen.Freq,
	}
}
