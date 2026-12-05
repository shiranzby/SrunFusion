package main

import (
	"net/url"
	"strings"
	"testing"
)

func TestXEncodeAndLoginFieldsMatchPythonReference(t *testing.T) {
	if got := XEncode(nil, []byte("tok")); got != "" {
		t.Fatalf("empty XEncode = %q, want empty", got)
	}
	gotEnc := XEncode([]byte("hello&world<test>"), []byte("tok123456"))
	wantEnc := "6PPzEzVopeBEd7UTQvNhFnsIy7FPW/fg"
	if gotEnc != wantEnc {
		t.Fatalf("XEncode mismatch: got %q, want %q", gotEnc, wantEnc)
	}

	fields := LoginFields("u<1>@campus", "p&w<d>", "10.86.1.2", "1", "challenge_token_123")
	if fields["info"] != "{SRBX1}jMKYtQjrT1DVwPfItl4At2F2c9Y9vx03nLw4ZPJwABNMAokyptzenVXLxrMJ9l2G8leIjM2zlMngNSdGwaZ8hi8uJki/V9poSnr8GPiRd95GkJ726A42AyRP/uFvTdpeLOd4ev==" {
		t.Fatalf("info mismatch: %q", fields["info"])
	}
	if fields["password"] != "{MD5}b9894489438b6f23bee3c228c1e9d6d8" {
		t.Fatalf("password digest mismatch: %q", fields["password"])
	}
	if fields["chksum"] != "392d356397e718a759b14ea834da1061d0010b75" {
		t.Fatalf("chksum mismatch: %q", fields["chksum"])
	}
}

func TestPortalClientAuthenticateOnlineLogoutAndResourceReady(t *testing.T) {
	var seen []string
	var loggedIn bool
	client := NewPortalClient(
		"http://10.1.88.4",
		"test-user@nchu",
		"pass'word",
		"auto",
		"http://web.nchu.edu.cn/",
		"",
		func(rawURL, iface, sourceIP string) (int, string, []byte, error) {
			seen = append(seen, rawURL)
			if rawURL == "http://web.nchu.edu.cn/" {
				// Includes <script> with OnlyIntranet text which must be stripped before checking markers.
				return 200, "", []byte(`<html><head><script>var msg="该业务仅限校园网内访问";</script></head><body><h1>NCHU</h1></body></html>`), nil
			}
			u, err := url.Parse(rawURL)
			if err != nil {
				t.Fatal(err)
			}
			switch u.Path {
			case "/":
				return 302, "/srun_portal_pc?ac_id=7&theme=pro", nil, nil
			case "/cgi-bin/rad_user_info":
				if !loggedIn {
					return 200, "", []byte(`jsonp({"error":"not_online"})`), nil
				}
				return 200, "", []byte(`jsonp({"error":"ok","user_name":"test-user@nchu"})`), nil
			case "/cgi-bin/get_challenge":
				return 200, "", []byte(`jsonp({"challenge":"tok999","client_ip":"10.86.1.10"})`), nil
			case "/cgi-bin/srun_portal":
				if u.Query().Get("action") == "logout" {
					loggedIn = false
					return 200, "", []byte(`jsonp({"error":"ok"})`), nil
				}
				if u.Query().Get("ac_id") != "7" {
					t.Fatalf("expected ac_id=7, got %q", u.Query().Get("ac_id"))
				}
				loggedIn = true
				return 200, "", []byte(`jsonp({"error":"ok"})`), nil
			default:
				return 404, "", nil, nil
			}
		},
	)

	link := PortalLink{Interface: "ath1", IPv4: "10.86.1.10"}
	on, err := client.Online(link)
	if err != nil || on {
		t.Fatalf("initial Online = (%v, %v), want (false, nil)", on, err)
	}
	acID, err := client.Authenticate(link, func() bool { return true })
	if err != nil || acID != "7" {
		t.Fatalf("Authenticate = (%q, %v), want (7, nil)", acID, err)
	}
	on, err = client.Online(link)
	if err != nil || !on {
		t.Fatalf("post-auth Online = (%v, %v), want (true, nil)", on, err)
	}
	ready, err := client.ResourceReady(link)
	if err != nil || !ready {
		t.Fatalf("ResourceReady = (%v, %v), want (true, nil)", ready, err)
	}
	if err := client.Logout(link, acID); err != nil {
		t.Fatalf("Logout error: %v", err)
	}
	if len(seen) < 5 {
		t.Fatalf("unexpected request count: %v", seen)
	}

	// Verify GBK restricted body triggers false.
	client.Get = func(rawURL, iface, sourceIP string) (int, string, []byte, error) {
		return 200, "", []byte{0xb7, 0xc3, 0xce, 0xca, 0xca, 0xdc, 0xcf, 0xde}, nil
	}
	if ready, err := client.ResourceReady(link); err != nil || ready {
		t.Fatalf("GBK restricted ResourceReady = (%v, %v), want (false, nil)", ready, err)
	}

	// Verify E2553 rejection error code without exposing password.
	client.Get = func(rawURL, iface, sourceIP string) (int, string, []byte, error) {
		if strings.Contains(rawURL, "get_challenge") {
			return 200, "", []byte(`jsonp({"challenge":"tok999","client_ip":"10.86.1.10"})`), nil
		}
		if strings.Contains(rawURL, "srun_portal") {
			return 200, "", []byte(`jsonp({"error":"login_error","ecode":"E2553"})`), nil
		}
		return 200, "", []byte(`ok`), nil
	}
	if _, err := client.Authenticate(link, nil); err == nil || err.Error() != "credentials_rejected" {
		t.Fatalf("expected credentials_rejected, got %v", err)
	}
}
