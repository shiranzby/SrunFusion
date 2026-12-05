package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	standardB64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	srunB64Alphabet     = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
	portalBodyLimit     = 128 * 1024
	portalHTTPTimeout   = 3 * time.Second
)

var (
	httpURLRe      = regexp.MustCompile(`(?i)^(https?)://([A-Za-z0-9][A-Za-z0-9.-]*)(?::([0-9]{1,5}))?([/?][\x21-\x7e]*)?$`)
	jsonpWrapperRe = regexp.MustCompile(`(?s)^jsonp\s*\((.*)\)\s*;?$`)
	acIDRe         = regexp.MustCompile(`\bac_id(?:["'])?\s*[:=]\s*["']?([0-9]{1,5})\b`)
	scriptTagRe    = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>`)
)

var restrictedPageMarkers = [][]byte{
	[]byte("访问受限"),
	[]byte("该业务仅限校园网内访问"),
	{0xb7, 0xc3, 0xce, 0xca, 0xca, 0xdc, 0xcf, 0xde},
	{0xb8, 0xc3, 0xd2, 0xb5, 0xce, 0xf1, 0xbd, 0xf6, 0xcf, 0xde, 0xd0, 0xa3, 0xd4, 0xb0, 0xcd, 0xf8, 0xc4, 0xda, 0xb7, 0xc3, 0xce, 0xca},
}

// PortalError represents a sanitized status code that never leaks request URLs or response bodies.
type PortalError string

func (e PortalError) Error() string { return string(e) }

func srunWords(data []byte) []uint32 {
	pad := (4 - len(data)%4) % 4
	buf := make([]byte, len(data)+pad)
	copy(buf, data)
	words := make([]uint32, len(buf)/4)
	for i := range words {
		words[i] = binary.LittleEndian.Uint32(buf[i*4 : i*4+4])
	}
	return words
}

// XEncode implements the Srun XXTEA-variant block encoding with custom Base64 alphabet.
func XEncode(data, key []byte) string {
	if len(data) == 0 {
		return ""
	}
	words := append(srunWords(data), uint32(len(data)))
	paddedKey := make([]byte, 16)
	copy(paddedKey, key)
	keyWords := srunWords(paddedKey)

	var total uint32
	length := len(words)
	z := words[length-1]
	rounds := 6 + 52/length
	for r := 0; r < rounds; r++ {
		total += 0x9e3779b9
		e := (total >> 2) & 3
		for i := 0; i < length; i++ {
			y := words[(i+1)%length]
			mixed := (z >> 5) ^ (y << 2)
			mixed += ((y >> 3) ^ (z << 4)) ^ (total ^ y)
			mixed += keyWords[(uint32(i)&3)^e] ^ z
			z = words[i] + mixed
			words[i] = z
		}
	}
	packed := make([]byte, len(words)*4)
	for i, w := range words {
		binary.LittleEndian.PutUint32(packed[i*4:i*4+4], w)
	}
	b64 := base64.StdEncoding.EncodeToString(packed)
	out := make([]byte, len(b64))
	for i := 0; i < len(b64); i++ {
		idx := strings.IndexByte(standardB64Alphabet, b64[i])
		if idx >= 0 {
			out[i] = srunB64Alphabet[idx]
		} else {
			out[i] = b64[i]
		}
	}
	return string(out)
}

type srunLoginInfo struct {
	Username string `json:"username"`
	Password string `json:"password"`
	IP       string `json:"ip"`
	ACID     string `json:"acid"`
	EncVer   string `json:"enc_ver"`
}

// LoginFields constructs the Srun portal query fields matching the Python and Windows clients.
func LoginFields(account, password, ip, acID, token string) map[string]string {
	var infoBuf bytes.Buffer
	enc := json.NewEncoder(&infoBuf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(srunLoginInfo{
		Username: account,
		Password: password,
		IP:       ip,
		ACID:     acID,
		EncVer:   "srun_bx1",
	})
	infoBytes := bytes.TrimSuffix(infoBuf.Bytes(), []byte("\n"))
	encoded := "{SRBX1}" + XEncode(infoBytes, []byte(token))

	mac := hmac.New(md5.New, []byte(token))
	mac.Write([]byte(password))
	digest := hex.EncodeToString(mac.Sum(nil))

	var chk strings.Builder
	for _, field := range []string{account, digest, acID, ip, "200", "1", encoded} {
		chk.WriteString(token)
		chk.WriteString(field)
	}
	sum := sha1.Sum([]byte(chk.String()))
	return map[string]string{
		"action":       "login",
		"username":     account,
		"password":     "{MD5}" + digest,
		"ac_id":        acID,
		"ip":           ip,
		"info":         encoded,
		"chksum":       hex.EncodeToString(sum[:]),
		"n":            "200",
		"type":         "1",
		"os":           "Linux",
		"name":         "linux",
		"double_stack": "0",
	}
}

// SplitHTTPURL validates an explicit ASCII HTTP/HTTPS URL and extracts scheme, host, port, and path.
func SplitHTTPURL(raw string) (scheme, host string, port int, path string, err error) {
	if strings.ContainsAny(raw, `#"\`) {
		return "", "", 0, "", errors.New("invalid_http_url")
	}
	m := httpURLRe.FindStringSubmatch(raw)
	if m == nil {
		return "", "", 0, "", errors.New("invalid_http_url")
	}
	scheme = strings.ToLower(m[1])
	host = m[2]
	if m[3] != "" {
		port, err = strconv.Atoi(m[3])
		if err != nil || port <= 0 || port > 65535 {
			return "", "", 0, "", errors.New("invalid_http_url")
		}
	}
	path = m[4]
	if path == "" {
		path = "/"
	} else if strings.HasPrefix(path, "?") {
		path = "/" + path
	}
	return scheme, host, port, path, nil
}

func isQuerySafeByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '.' || b == '_' || b == '~'
}

func encodePortalQuery(fields map[string]string) string {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	escape := func(val string) string {
		var b strings.Builder
		for i := 0; i < len(val); i++ {
			c := val[i]
			if isQuerySafeByte(c) {
				b.WriteByte(c)
			} else if c == ' ' {
				b.WriteByte('+')
			} else {
				fmt.Fprintf(&b, "%%%02X", c)
			}
		}
		return b.String()
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, escape(k)+"="+escape(fields[k]))
	}
	return strings.Join(parts, "&")
}

// BoundGet issues a single IPv4 HTTP/HTTPS GET request bound to iface and sourceIP without redirects.
func BoundGet(rawURL, iface, sourceIP string) (int, string, []byte, error) {
	if _, _, _, _, err := SplitHTTPURL(rawURL); err != nil {
		return 0, "", nil, PortalError("transport_unavailable")
	}
	parsedIP := net.ParseIP(strings.TrimSpace(sourceIP)).To4()
	if iface == "" || parsedIP == nil {
		return 0, "", nil, PortalError("transport_unavailable")
	}
	dialer := &net.Dialer{
		Timeout:   portalHTTPTimeout,
		LocalAddr: &net.TCPAddr{IP: parsedIP, Port: 0},
		Control:   BindToDeviceControl(iface),
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		DisableKeepAlives:     true,
		DisableCompression:    true,
		TLSHandshakeTimeout:   portalHTTPTimeout,
		ResponseHeaderTimeout: portalHTTPTimeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   portalHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, "", nil, PortalError("transport_unavailable")
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Connection", "close")
	req.Close = true

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", nil, PortalError("transport_unavailable")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, portalBodyLimit+1))
	if err != nil {
		return 0, "", nil, PortalError("transport_unavailable")
	}
	if len(body) > portalBodyLimit {
		return 0, "", nil, PortalError("response_too_large")
	}
	return resp.StatusCode, resp.Header.Get("Location"), body, nil
}

func decodePortalPayload(body []byte) (M, error) {
	cleaned := strings.TrimSpace(strings.TrimPrefix(string(body), "\xef\xbb\xbf"))
	if m := jsonpWrapperRe.FindStringSubmatch(cleaned); m != nil {
		cleaned = m[1]
	}
	var data M
	if err := json.Unmarshal([]byte(cleaned), &data); err != nil || data == nil {
		return nil, PortalError("invalid_response")
	}
	return data, nil
}

func sameAccount(actual, expected string) bool {
	aUser, aRealm, _ := strings.Cut(strings.TrimSpace(actual), "@")
	eUser, eRealm, _ := strings.Cut(strings.TrimSpace(expected), "@")
	return aUser == eUser && (aRealm == "" || eRealm == "" || strings.EqualFold(aRealm, eRealm))
}

type PortalLink struct {
	Interface string
	IPv4      string
}

type PortalGetFunc func(rawURL, iface, sourceIP string) (status int, location string, body []byte, err error)

type PortalClient struct {
	Origin         string
	Account        string
	Password       string
	ACID           string
	ResourceURL    string
	ResourceMarker string
	Get            PortalGetFunc
}

func NewPortalClient(origin, account, password, acID, resourceURL, resourceMarker string, getter PortalGetFunc) *PortalClient {
	if getter == nil {
		getter = BoundGet
	}
	if acID == "" {
		acID = "auto"
	}
	return &PortalClient{
		Origin:         strings.TrimRight(origin, "/"),
		Account:        strings.TrimSpace(account),
		Password:       password,
		ACID:           acID,
		ResourceURL:    strings.TrimSpace(resourceURL),
		ResourceMarker: resourceMarker,
		Get:            getter,
	}
}

func (c *PortalClient) getPath(path string, link PortalLink) (int, string, []byte, error) {
	return c.Get(c.Origin+path, link.Interface, link.IPv4)
}

func (c *PortalClient) getJSON(endpoint string, fields map[string]string, link PortalLink) (M, error) {
	params := make(map[string]string, len(fields)+2)
	for k, v := range fields {
		params[k] = v
	}
	params["callback"] = "jsonp"
	params["_"] = strconv.FormatInt(time.Now().UnixMilli(), 10)
	code, _, body, err := c.getPath("/cgi-bin/"+endpoint+"?"+encodePortalQuery(params), link)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, PortalError("unexpected_http_status")
	}
	return decodePortalPayload(body)
}

func (c *PortalClient) Online(link PortalLink) (bool, error) {
	result, err := c.getJSON("rad_user_info", map[string]string{"ip": link.IPv4}, link)
	if err != nil {
		return false, err
	}
	status := text(result, "error", "")
	if status == "not_online" || status == "not_online_error" {
		return false, nil
	}
	if status == "ok" {
		account := text(result, "user_name", text(result, "username", ""))
		if strings.TrimSpace(account) != "" {
			if sameAccount(account, c.Account) {
				return true, nil
			}
			return false, PortalError("other_account_online")
		}
	}
	return false, PortalError("online_status_unknown")
}

func (c *PortalClient) accessController(link PortalLink) string {
	if c.ACID != "auto" && c.ACID != "" {
		return c.ACID
	}
	for _, path := range []string{"/", "/srun_portal_pc?theme=pro"} {
		code, location, body, err := c.getPath(path, link)
		if err != nil {
			continue
		}
		if code < 400 {
			combined := location + "\n" + string(body)
			if m := acIDRe.FindStringSubmatch(combined); m != nil {
				return m[1]
			}
		}
	}
	return "1"
}

func (c *PortalClient) Authenticate(link PortalLink, stillCurrent func() bool) (string, error) {
	ip := link.IPv4
	acID := c.accessController(link)
	challenge, err := c.getJSON("get_challenge", map[string]string{"username": c.Account, "ip": ip}, link)
	if err != nil {
		return "", err
	}
	token := text(challenge, "challenge", "")
	if token == "" || len(token) > 256 {
		return "", PortalError("challenge_unavailable")
	}
	if clientIP := text(challenge, "client_ip", ip); clientIP != ip {
		return "", PortalError("portal_source_mismatch")
	}
	if stillCurrent != nil && !stillCurrent() {
		return "", PortalError("link_changed")
	}
	params := LoginFields(c.Account, c.Password, ip, acID, token)
	result, err := c.getJSON("srun_portal", params, link)
	if err != nil {
		return "", err
	}
	if text(result, "error", "") != "ok" {
		ecode := text(result, "ecode", "")
		sysmsg := text(result, "sysmsg", "")
		detail := ecode
		if detail == "" {
			detail = sysmsg
		}
		if detail == "" {
			detail = text(result, "error", "")
		}
		if strings.HasPrefix(detail, "E2553") || strings.Contains(sysmsg, "E2553") {
			return "", PortalError("credentials_rejected")
		}
		if strings.HasPrefix(detail, "E2620") || strings.Contains(sysmsg, "E2620") {
			return "", PortalError("account_in_use")
		}
		return "", PortalError("login_rejected")
	}
	return acID, nil
}

func (c *PortalClient) Logout(link PortalLink, acID string) error {
	result, err := c.getJSON("srun_portal", map[string]string{
		"action":   "logout",
		"username": c.Account,
		"ip":       link.IPv4,
		"ac_id":    acID,
	}, link)
	if err != nil {
		return err
	}
	status := text(result, "error", "")
	if status != "ok" && status != "not_online" && status != "not_online_error" {
		return PortalError("logout_unconfirmed")
	}
	return nil
}

func (c *PortalClient) ResourceReady(link PortalLink) (bool, error) {
	if c.ResourceURL == "" {
		return true, nil
	}
	status, _, body, err := c.Get(c.ResourceURL, link.Interface, link.IPv4)
	if err != nil {
		return false, err
	}
	visible := scriptTagRe.ReplaceAll(body, nil)
	if status < 200 || status >= 300 || len(body) == 0 || bytes.Contains(bytes.ToLower(visible), []byte("access denied")) {
		return false, nil
	}
	for _, marker := range restrictedPageMarkers {
		if bytes.Contains(visible, marker) {
			return false, nil
		}
	}
	if c.ResourceMarker == "" {
		return true, nil
	}
	return bytes.Contains(body, []byte(c.ResourceMarker)), nil
}
