package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Fakes
// ---------------------------------------------------------------------------

// fakeTorSocks emulates TOR's SOCKS5 listener.
//   - mode "dial": really dials the requested target (full chain test)
//   - mode "http": answers any request with a canned HTTP body = exit IP
type fakeTorSocks struct {
	ln    net.Listener
	mode  string
	ipSeq []string
	idx   int32
	conns int32
}

func startFakeTorSocks(t *testing.T, mode string, ipSeq ...string) *fakeTorSocks {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeTorSocks{ln: ln, mode: mode, ipSeq: ipSeq}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeTorSocks) Addr() string { return f.ln.Addr().String() }
func (f *fakeTorSocks) served() int  { return int(atomic.LoadInt32(&f.conns)) }

func (f *fakeTorSocks) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeTorSocks) handle(c net.Conn) {
	defer c.Close()
	atomic.AddInt32(&f.conns, 1)
	br := bufio.NewReader(c)
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return
	}
	methods := make([]byte, h[1]) // consume the method list!
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	var host string
	switch hdr[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb))
	target := net.JoinHostPort(host, strconv.Itoa(port))

	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	switch f.mode {
	case "dial":
		up, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			return
		}
		defer up.Close()
		pipeBidir(c, up)
	case "http":
		// drain the request head, then answer with a canned IP response
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_ = c.SetReadDeadline(time.Time{})
		i := int(atomic.AddInt32(&f.idx, 1)) - 1
		ip := f.ipSeq[i%len(f.ipSeq)]
		body := ip + "\n"
		resp := fmt.Sprintf("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		_, _ = c.Write([]byte(resp))
		// keep the connection briefly so the client can read the answer
		_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		time.Sleep(150 * time.Millisecond)
	}
}

// fakeControl emulates the TOR control port with configurable behaviour.
type fakeControl struct {
	ln              net.Listener
	nymCalls        int32
	rejectFirst     int // reject the first N NEWNYM signals (rate limit emulation)
	alwaysReject    bool
	expectCookieHex string // when set, AUTHENTICATE must present this hex cookie
	badAuth         int32  // rejected (mismatched) AUTHENTICATE attempts
	goodAuth        int32  // accepted AUTHENTICATE attempts
	closeMu         sync.Mutex
	closed          []string // circuit IDs passed to CLOSECIRCUIT
}

func (f *fakeControl) closedCircuits() []string {
	f.closeMu.Lock()
	defer f.closeMu.Unlock()
	return append([]string(nil), f.closed...)
}

func startFakeControl(t *testing.T) *fakeControl {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeControl{ln: ln}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeControl) Addr() string { return f.ln.Addr().String() }
func (f *fakeControl) calls() int   { return int(atomic.LoadInt32(&f.nymCalls)) }

func (f *fakeControl) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeControl) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "AUTHENTICATE"):
			arg := strings.TrimSpace(strings.TrimPrefix(line, "AUTHENTICATE"))
			if f.expectCookieHex != "" && arg != f.expectCookieHex {
				atomic.AddInt32(&f.badAuth, 1)
				_, _ = c.Write([]byte("511 Authentication failed\r\n"))
			} else {
				atomic.AddInt32(&f.goodAuth, 1)
				_, _ = c.Write([]byte("250 OK\r\n"))
			}
		case line == "SIGNAL NEWNYM":
			n := int(atomic.AddInt32(&f.nymCalls, 1))
			switch {
			case f.alwaysReject:
				_, _ = c.Write([]byte("512 Excessive NEWNYM requests\r\n"))
			case n <= f.rejectFirst:
				_, _ = c.Write([]byte("512 Excessive NEWNYM requests\r\n"))
			default:
				_, _ = c.Write([]byte("250 OK\r\n"))
			}
		case strings.HasPrefix(line, "GETINFO status/bootstrap-phase"):
			_, _ = c.Write([]byte("250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n"))
		case line == "GETINFO circuit-status":
			// circuit 100 carries a stream (kept); 101 idle (closed);
			// 102 is HS (skipped); 103 launching (closed)
			_, _ = c.Write([]byte("250-circuit-status=100 BUILT PURPOSE=GENERAL TIME_CREATED=2026-01-01T00:00:00.000000\r\n" +
				"250-101 BUILT PURPOSE=GENERAL TIME_CREATED=2026-01-01T00:00:00.000000\r\n" +
				"250-102 BUILT PURPOSE=HS_CLIENT_REND TIME_CREATED=2026-01-01T00:00:00.000000\r\n" +
				"250-103 LAUNCHED PURPOSE=GENERAL TIME_CREATED=2026-01-01T00:00:00.000000\r\n" +
				"250 OK\r\n"))
		case line == "GETINFO stream-status":
			_, _ = c.Write([]byte("250-stream-status=55 SUCCEEDED 100 1.2.3.4:80\r\n250 OK\r\n"))
		case strings.HasPrefix(line, "CLOSECIRCUIT "):
			f.closeMu.Lock()
			f.closed = append(f.closed, strings.TrimSpace(strings.TrimPrefix(line, "CLOSECIRCUIT ")))
			f.closeMu.Unlock()
			_, _ = c.Write([]byte("250 OK\r\n"))
		case strings.HasPrefix(line, "GETINFO"):
			_, _ = c.Write([]byte("250 OK\r\n"))
		case line == "QUIT":
			_, _ = c.Write([]byte("250 OK\r\n"))
			return
		default:
			_, _ = c.Write([]byte("510 Unrecognized command\r\n"))
		}
	}
}

// fakeTorProvider satisfies the torControlProvider interface in tests.
type fakeTorProvider struct{ ctrl *fakeControl }

func (p fakeTorProvider) ControlConn() (*ControlConn, error) {
	return DialControl(p.ctrl.Addr(), []byte("cookie"), 3*time.Second)
}

func newTestLogger() *Logger {
	l := NewLogger(LevelDebug, "")
	l.SetStdout(false)
	return l
}

func testConfig() *Config {
	c := DefaultConfig()
	c.Socks5Listen = "127.0.0.1:0"
	c.HTTPListen = "127.0.0.1:0"
	c.LogFile = ""
	c.LogLevel = "debug"
	c.NewnymMinIntervalSec = 0
	c.IPVerifyTimeoutSec = 10
	c.IPCheckTimeoutSec = 2
	c.RotationGateWaitSec = 1
	c.TorDialTimeoutSec = 5
	c.BootstrapTimeoutSec = 5
	return c
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// The counter is shared and race-free: 50 SOCKS5 + 25 HTTP requests must add
// up to exactly 75 ticks on ONE counter (run with -race).
func TestSharedCounterAcrossProtocols(t *testing.T) {
	cfg := testConfig()
	cfg.RequestsPerIdentity = 1000000 // never rotate in this test
	logger := newTestLogger()
	ctrl := startFakeControl(t)
	im := NewIdentityManager(cfg, logger, fakeTorProvider{ctrl},
		NewIPChecker(&http.Client{}, []string{"http://127.0.0.1:1/"}, time.Second), nil)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); im.OnRequest("socks5") }()
	}
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); im.OnRequest("http") }()
	}
	wg.Wait()

	snap := im.Snapshot()
	if snap.Total != 75 || snap.SocksRequests != 50 || snap.HTTPRequests != 25 || snap.Count != 75 {
		t.Fatalf("counters wrong: %+v", snap)
	}
	if snap.State != RotIdle {
		t.Fatalf("unexpected state %v", snap.State)
	}
	im.Stop()
}

// A rotation must trigger exactly once per filled cycle and, after verified
// success, reset the counter to zero.
func TestRotationTriggeredAndCounterReset(t *testing.T) {
	cfg := testConfig()
	cfg.RequestsPerIdentity = 5
	logger := newTestLogger()
	ctrl := startFakeControl(t)
	fake := startFakeTorSocks(t, "http", "1.1.1.1", "2.2.2.2", "3.3.3.3")

	checkTransport := NewTorTransport(cfg, fake.Addr())
	checkTransport.DisableKeepAlives = true // each probe must use a fresh connection
	defer checkTransport.CloseIdleConnections()
	ipc := NewIPChecker(&http.Client{Transport: checkTransport}, []string{"http://ip.test/ip"}, 2*time.Second)
	im := NewIdentityManager(cfg, logger, fakeTorProvider{ctrl}, ipc, nil)
	defer im.Stop()
	im.storeIP("8.8.8.8") // baseline exit IP

	for i := 0; i < 5; i++ {
		im.OnRequest("socks5")
	}
	waitFor(t, 12*time.Second, func() bool {
		s := im.Snapshot()
		return s.Changes >= 1 && s.LastResult == "SUCCESS"
	})
	snap := im.Snapshot()
	if snap.Changes != 1 {
		t.Fatalf("expected 1 change, got %d", snap.Changes)
	}
	if snap.Count != 0 {
		t.Fatalf("counter not reset after success: %d", snap.Count)
	}
	if snap.CurrentIP == "" || snap.CurrentIP == snap.PreviousIP {
		t.Fatalf("exit IP not updated: current=%q previous=%q", snap.CurrentIP, snap.PreviousIP)
	}
	if snap.PreviousIP != "1.1.1.1" {
		t.Fatalf("previous IP (pre-rotation sample) wrong: %q", snap.PreviousIP)
	}
	if ctrl.calls() != 1 {
		t.Fatalf("expected exactly 1 NEWNYM signal, got %d", ctrl.calls())
	}
}

// NEWNYM rate-limiting (TOR replies 512) must be retried until it succeeds -
// the cycle is never lost.
func TestNewnymRateLimitRetried(t *testing.T) {
	cfg := testConfig()
	cfg.RequestsPerIdentity = 1
	cfg.IPVerifyTimeoutSec = 15
	logger := newTestLogger()
	ctrl := startFakeControl(t)
	ctrl.rejectFirst = 2 // emulate TOR rejecting the first two NEWNYM signals
	fake := startFakeTorSocks(t, "http", "1.1.1.1", "2.2.2.2")

	checkTransport := NewTorTransport(cfg, fake.Addr())
	checkTransport.DisableKeepAlives = true // each probe must use a fresh connection
	defer checkTransport.CloseIdleConnections()
	ipc := NewIPChecker(&http.Client{Transport: checkTransport}, []string{"http://ip.test/ip"}, 2*time.Second)
	im := NewIdentityManager(cfg, logger, fakeTorProvider{ctrl}, ipc, nil)
	defer im.Stop()
	im.storeIP("8.8.8.8")

	im.OnRequest("http")
	waitFor(t, 20*time.Second, func() bool {
		s := im.Snapshot()
		return s.Changes >= 1 && s.LastResult == "SUCCESS"
	})
	if ctrl.calls() < 3 {
		t.Fatalf("expected at least 3 NEWNYM attempts (2 rate-limited), got %d", ctrl.calls())
	}
	snap := im.Snapshot()
	if snap.Failures != 0 {
		t.Fatalf("rate-limited retries must not count as final failures: %+v", snap)
	}
	if snap.Count != 0 {
		t.Fatalf("counter not reset: %d", snap.Count)
	}
}

// If the exit IP does NOT change after NEWNYM, the rotation must be reported
// as failed (no false success) and the counter must be preserved.
func TestIPUnchangedReportedAsFailure(t *testing.T) {
	cfg := testConfig()
	cfg.RequestsPerIdentity = 3
	cfg.IPVerifyTimeoutSec = 15 // short window for the test
	logger := newTestLogger()
	ctrl := startFakeControl(t)
	fake := startFakeTorSocks(t, "http", "8.8.8.8") // always the same IP

	checkTransport := NewTorTransport(cfg, fake.Addr())
	checkTransport.DisableKeepAlives = true // each probe must use a fresh connection
	defer checkTransport.CloseIdleConnections()
	ipc := NewIPChecker(&http.Client{Transport: checkTransport}, []string{"http://ip.test/ip"}, 2*time.Second)
	im := NewIdentityManager(cfg, logger, fakeTorProvider{ctrl}, ipc, nil)
	defer im.Stop()
	im.storeIP("8.8.8.8")

	for i := 0; i < 3; i++ {
		im.OnRequest("socks5")
	}
	waitFor(t, 25*time.Second, func() bool {
		s := im.Snapshot()
		return s.LastResult == "FAILED" && s.State == RotPendingRetry
	})
	snap := im.Snapshot()
	if snap.Count != 3 {
		t.Fatalf("counter must be preserved on failure, got %d", snap.Count)
	}
	if snap.Changes != 0 {
		t.Fatalf("no change must be counted when the IP never differed, got %d", snap.Changes)
	}
	if snap.LastFailReason == "" {
		t.Fatal("failure reason missing")
	}
}

// SOCKS5 server end-to-end: client -> our SOCKS5 -> fake TOR -> echo backend.
func TestSocks5ServerEndToEnd(t *testing.T) {
	cfg := testConfig()
	cfg.RequestsPerIdentity = 1000000
	cfg.RejectPrivateTargets = false // echo backend runs on 127.0.0.1 in this test
	logger := newTestLogger()
	ctrl := startFakeControl(t)
	fake := startFakeTorSocks(t, "dial")

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	im := NewIdentityManager(cfg, logger, fakeTorProvider{ctrl},
		NewIPChecker(&http.Client{}, []string{"http://127.0.0.1:1/"}, time.Second), nil)
	defer im.Stop()

	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	srv := NewSocks5Server(cfg, im, fake.Addr(), logger)
	go srv.Serve(srvLn)

	conn, err := DialTorSocks(srvLn.Addr().String(), echoLn.Addr().String(), 8*time.Second)
	if err != nil {
		t.Fatalf("SOCKS5 handshake/tunnel failed: %v", err)
	}
	defer conn.Close()
	payload := "hello through torproxy socks5"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("echo read failed: %v", err)
	}
	if string(buf) != payload {
		t.Fatalf("echo mismatch: %q", string(buf))
	}

	snap := im.Snapshot()
	if snap.Total != 1 || snap.SocksRequests != 1 {
		t.Fatalf("request not counted exactly once: %+v", snap)
	}
	if fake.served() < 1 {
		t.Fatal("traffic did not reach the TOR layer")
	}
}

// HTTP proxy, plain request: client -> our HTTP proxy -> TOR transport ->
// fake TOR (real dial) -> real backend server.
func TestHTTPProxyPlainRequest(t *testing.T) {
	cfg := testConfig()
	cfg.RequestsPerIdentity = 1000000
	cfg.RejectPrivateTargets = false // backend runs on 127.0.0.1 in the test
	logger := newTestLogger()
	ctrl := startFakeControl(t)
	fake := startFakeTorSocks(t, "dial")

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			_, _ = w.Write([]byte("9.9.9.9"))
			return
		}
		http.NotFound(w, r)
	}))
	defer backend.Close()

	im := NewIdentityManager(cfg, logger, fakeTorProvider{ctrl},
		NewIPChecker(&http.Client{}, []string{"http://127.0.0.1:1/"}, time.Second), nil)
	defer im.Stop()

	transport := NewTorTransport(cfg, fake.Addr())
	defer transport.CloseIdleConnections()
	srv := NewHTTPProxyServer(cfg, im, fake.Addr(), logger, transport)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go srv.Serve(ln)

	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get(backend.URL + "/ip")
	if err != nil {
		t.Fatalf("request through HTTP proxy failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if strings.TrimSpace(string(body)) != "9.9.9.9" {
		t.Fatalf("unexpected body: %q", string(body))
	}
	snap := im.Snapshot()
	if snap.Total != 1 || snap.HTTPRequests != 1 {
		t.Fatalf("request not counted exactly once: %+v", snap)
	}
}

// HTTP CONNECT tunneling must work (HTTPS/WebSocket style) and count once.
func TestHTTPProxyConnectTunnel(t *testing.T) {
	cfg := testConfig()
	cfg.RequestsPerIdentity = 1000000
	cfg.RejectPrivateTargets = false
	logger := newTestLogger()
	ctrl := startFakeControl(t)
	fake := startFakeTorSocks(t, "dial")

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("CONNECTED-VIA-TUNNEL"))
	}))
	defer backend.Close()

	im := NewIdentityManager(cfg, logger, fakeTorProvider{ctrl},
		NewIPChecker(&http.Client{}, []string{"http://127.0.0.1:1/"}, time.Second), nil)
	defer im.Stop()

	transport := NewTorTransport(cfg, fake.Addr())
	defer transport.CloseIdleConnections()
	srv := NewHTTPProxyServer(cfg, im, fake.Addr(), logger, transport)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go srv.Serve(ln)

	backendHostPort := strings.TrimPrefix(backend.URL, "http://")
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := "CONNECT " + backendHostPort + " HTTP/1.1\r\nHost: " + backendHostPort + "\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT rejected: %q", status)
	}
	// drain the rest of the response head
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, _ := c.Read(buf)
	if !strings.Contains(string(buf[:n]), "CONNECTED-VIA-TUNNEL") {
		t.Fatalf("tunnel payload wrong: %q", string(buf[:n]))
	}
	if im.Snapshot().Total != 1 {
		t.Fatalf("CONNECT must count exactly one request, got %d", im.Snapshot().Total)
	}
}

// Control protocol basics against the fake control server.
func TestControlClientBasics(t *testing.T) {
	ctrl := startFakeControl(t)
	conn, err := DialControl(ctrl.Addr(), []byte{0xAA, 0xBB}, 3*time.Second)
	if err != nil {
		t.Fatalf("auth failed: %v", err)
	}
	defer conn.Close()
	if err := conn.Signal("NEWNYM"); err != nil {
		t.Fatalf("SIGNAL NEWNYM failed: %v", err)
	}
	if ctrl.calls() != 1 {
		t.Fatalf("fake control saw %d signals", ctrl.calls())
	}
	v, err := conn.GetInfoMulti("status/bootstrap-phase")
	if err != nil {
		t.Fatalf("GETINFO failed: %v", err)
	}
	progress, summary := ParseBootstrapPhase(v)
	if progress != 100 || summary != "Done" {
		t.Fatalf("bootstrap parse wrong: %d %q", progress, summary)
	}
}

// Anti-leak policy: loopback/private literal targets must be rejected when
// reject_private_targets is enabled (default).
func TestPrivateTargetsBlocked(t *testing.T) {
	if !isPrivateLiteral("127.0.0.1") || !isPrivateLiteral("localhost") ||
		!isPrivateLiteral("192.168.1.5") || !isPrivateLiteral("::1") || !isPrivateLiteral("10.0.0.3") {
		t.Fatal("private literals not detected")
	}
	if isPrivateLiteral("8.8.8.8") || isPrivateLiteral("example.com") || isPrivateLiteral("185.220.101.34") {
		t.Fatal("public hosts wrongly flagged")
	}

	cfg := testConfig() // RejectPrivateTargets = true
	logger := newTestLogger()
	ctrl := startFakeControl(t)
	fake := startFakeTorSocks(t, "dial")
	im := NewIdentityManager(cfg, logger, fakeTorProvider{ctrl},
		NewIPChecker(&http.Client{}, []string{"http://127.0.0.1:1/"}, time.Second), nil)
	defer im.Stop()

	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	srv := NewSocks5Server(cfg, im, fake.Addr(), logger)
	go srv.Serve(srvLn)

	conn, err := DialTorSocks(srvLn.Addr().String(), "127.0.0.1:80", 5*time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("loopback target must be rejected by the anti-leak policy")
	}
	if im.Snapshot().Total != 0 {
		t.Fatalf("blocked requests must not be counted, got %d", im.Snapshot().Total)
	}
}

// IP text parsing for the different echo-service response formats.
func TestParseIPText(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"1.2.3.4\n", "1.2.3.4"},
		{"{\"ip\":\"5.6.7.8\"}", "5.6.7.8"},
		{"{\"status\":\"success\",\"query\":\"9.9.9.9\"}", "9.9.9.9"},
		{"Your address is 11.22.33.44 today", "11.22.33.44"},
	} {
		got, err := parseIPText(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("parseIPText(%q) = %q, %v (want %q)", tc.in, got, err, tc.want)
		}
	}
}

// Idle (stream-less) general-purpose circuits must be closed so that the
// exit IP really changes after NEWNYM; circuits with streams and HS circuits
// must be left alone.
func TestCloseIdleCircuits(t *testing.T) {
	ctrl := startFakeControl(t)
	im := NewIdentityManager(testConfig(), newTestLogger(), fakeTorProvider{ctrl},
		NewIPChecker(&http.Client{}, []string{"http://127.0.0.1:1/"}, time.Second), nil)
	defer im.Stop()

	closed := im.closeIdleClientCircuits()
	if closed != 2 {
		t.Fatalf("expected 2 circuits closed (101 idle + 103 launching), got %d", closed)
	}
	got := ctrl.closedCircuits()
	if len(got) != 2 {
		t.Fatalf("CLOSECIRCUIT calls: %v", got)
	}
	for _, id := range got {
		if id == "100" {
			t.Fatal("circuit with active stream must NOT be closed")
		}
		if id == "102" {
			t.Fatal("HS circuit must NOT be closed")
		}
	}
	if got[0] != "101" && got[1] != "101" {
		t.Fatalf("expected circuit 101 to be closed, got %v", got)
	}
	if got[0] != "103" && got[1] != "103" {
		t.Fatalf("expected circuit 103 to be closed, got %v", got)
	}
}

// ---------------------------------------------------------------------------
// v1.0.1: control-authentication cookie handling
// ---------------------------------------------------------------------------

// The cookie must be re-read from disk on EVERY call: TOR rewrites the cookie
// file whenever it starts, so a cached value is stale afterwards and TOR then
// answers every attempt with "Got mismatched authentication cookie".
func TestReadCookieAlwaysFresh(t *testing.T) {
	base := t.TempDir()
	cfg := testConfig()
	tm := NewTorManager(cfg, newTestLogger(), base)
	cookiePath := filepath.Join(base, "Data", "Tor", "control_auth_cookie")
	if err := os.MkdirAll(filepath.Dir(cookiePath), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(b byte) {
		if err := os.WriteFile(cookiePath, bytes.Repeat([]byte{b}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(1)
	c1, err := tm.readCookie()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c1, bytes.Repeat([]byte{1}, 32)) {
		t.Fatalf("unexpected cookie content: %x", c1)
	}
	write(2) // TOR "rewrote" the cookie (as after a restart)
	c2, err := tm.readCookie()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c2, bytes.Repeat([]byte{2}, 32)) {
		t.Fatalf("cookie was served from a stale cache: %x", c2)
	}
}

// While the control port is already up, TOR may still rotate the cookie file
// (restart race). ControlConn must re-read the cookie on every attempt and
// succeed as soon as the fresh cookie appears; the stale one is rejected
// with 511 exactly once instead of causing repeated mismatched-cookie
// warnings.
func TestControlConnRetriesWithFreshCookie(t *testing.T) {
	base := t.TempDir()
	cfg := testConfig()
	tm := NewTorManager(cfg, newTestLogger(), base)
	cookiePath := filepath.Join(base, "Data", "Tor", "control_auth_cookie")
	if err := os.MkdirAll(filepath.Dir(cookiePath), 0o755); err != nil {
		t.Fatal(err)
	}
	stale := bytes.Repeat([]byte{0xAA}, 32)
	fresh := bytes.Repeat([]byte{0xBB}, 32)
	if err := os.WriteFile(cookiePath, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	ctrl := startFakeControl(t)
	ctrl.expectCookieHex = hex.EncodeToString(fresh)
	tm.controlAddr = ctrl.Addr()
	// TOR writes the fresh cookie 100 ms into the retry loop.
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = os.WriteFile(cookiePath, fresh, 0o600)
	}()
	conn, err := tm.ControlConn()
	if err != nil {
		t.Fatalf("ControlConn did not succeed with the fresh cookie: %v", err)
	}
	defer conn.Close()
	if atomic.LoadInt32(&ctrl.badAuth) == 0 {
		t.Fatal("expected the stale cookie to be rejected at least once")
	}
	if atomic.LoadInt32(&ctrl.goodAuth) == 0 {
		t.Fatal("expected the fresh cookie to be accepted")
	}
}
