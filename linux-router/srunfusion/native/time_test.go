package main

import (
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHTTPDateNoRedirectAndRejectCache(t *testing.T) {
	stamp := time.Now().UTC().Truncate(time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", stamp.Format(http.TimeFormat))
		w.Header().Set("Location", "http://unreachable.invalid/")
		w.WriteHeader(302)
	}))
	defer server.Close()
	got, e := QueryHTTPDate(server.URL, "127.0.0.1", time.Second)
	if e != nil || got.Sub(stamp) > time.Second {
		t.Fatal("real Date bootstrap failed", e)
	}
	stale := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Age", "5")
		w.Header().Set("Date", stamp.Format(http.TimeFormat))
	}))
	defer stale.Close()
	if _, e = QueryHTTPDate(stale.URL, "", time.Second); e == nil {
		t.Fatal("cached time accepted")
	}
}

func TestBoundHostnameTimeSourceCannotBorrowAnotherInterface(t *testing.T) {
	queries := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries++
		if !strings.HasPrefix(r.Host, "localhost:") {
			t.Error("hostname lost when pinning resolved destination")
		}
		w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
	}))
	defer server.Close()
	c := nativeFixture()
	c.Time = M{"sources": []string{strings.Replace(server.URL, "127.0.0.1", "localhost", 1)}, "total_timeout": 1}
	previous := TimeRoute
	defer func() { TimeRoute = previous }()
	routes := 0
	TimeRoute = func(host, bind string, budget time.Duration) (string, error) {
		routes++
		return host + " dev wrong0 src " + bind, nil
	}
	if _, e := Synchronize(c, t.TempDir(), "127.0.0.1", "ppp10", false); e == nil || queries != 0 || routes != 1 {
		t.Fatal("hostname bypassed route verification")
	}
	TimeRoute = func(host, bind string, budget time.Duration) (string, error) {
		return host + " dev ppp10 src " + bind, nil
	}
	if _, e := Synchronize(c, t.TempDir(), "127.0.0.1", "ppp10", false); e != nil || queries != 1 {
		t.Fatal("valid bound hostname source rejected", e)
	}
}

func TestTimeRouteAndQueryShareTheSameTimeoutBudget(t *testing.T) {
	queries := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries++
		w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
	}))
	defer server.Close()
	c := nativeFixture()
	c.Time = M{"sources": []string{server.URL}, "total_timeout": 0.03, "source_timeout": 2}
	previous := TimeRoute
	defer func() { TimeRoute = previous }()
	TimeRoute = func(host, bind string, budget time.Duration) (string, error) {
		if budget > 30*time.Millisecond {
			t.Error("route command received an unbounded timeout")
		}
		time.Sleep(40 * time.Millisecond)
		return host + " dev ppp10 src " + bind, nil
	}
	if _, e := Synchronize(c, t.TempDir(), "127.0.0.1", "ppp10", false); e == nil || queries != 0 {
		t.Fatal("accepted time after exhausting total budget")
	}
}
func TestRealSNTPResponseChecksOrigin(t *testing.T) {
	server, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	stamp := time.Now()
	go func() {
		for i := 0; i < 3; i++ {
			buf := make([]byte, 128)
			n, addr, e := server.ReadFrom(buf)
			if e != nil || n < 48 {
				return
			}
			reply := make([]byte, 48)
			reply[0] = 0x24
			reply[1] = 2
			copy(reply[24:32], buf[40:48])
			copy(reply[32:40], ntpStamp(stamp))
			copy(reply[40:48], ntpStamp(stamp))
			if i == 1 {
				binary.BigEndian.PutUint32(reply[24:28], 1)
			}
			if i == 2 {
				copy(reply[32:48], make([]byte, 16))
			}
			_, _ = server.WriteTo(reply, addr)
		}
	}()
	got, e := QuerySNTP("ntp://"+server.LocalAddr().String(), "127.0.0.1", time.Second)
	if e != nil || got.Sub(stamp) > time.Second {
		t.Fatal("real SNTP failed", e)
	}
	if _, e = QuerySNTP("ntp://"+server.LocalAddr().String(), "", time.Second); e == nil {
		t.Fatal("wrong originate accepted")
	}
	if _, e = QuerySNTP("ntp://"+server.LocalAddr().String(), "", time.Second); e == nil {
		t.Fatal("zero server timestamp accepted as year 2036")
	}
}
func TestSynchronizationReportsActualSourceWithoutSettingWhenProbe(t *testing.T) {
	stamp := time.Now().UTC()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Date", stamp.Format(http.TimeFormat)) }))
	defer server.Close()
	c := nativeFixture()
	c.Time = M{"sources": []string{server.URL}, "total_timeout": 2}
	old := SetClock
	defer func() { SetClock = old }()
	called := false
	SetClock = func(time.Time) error { called = true; return nil }
	result, e := Synchronize(c, filepath.Join(t.TempDir(), "runtime"), "", "", false)
	if e != nil || called || boolean(result, "synchronized", true) || text(result, "source", "") != server.URL {
		t.Fatal("probe claims clock applied", e)
	}
}
