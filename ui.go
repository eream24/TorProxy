package main

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// vtEnabled is set once at startup (ANSI escape support on the console).
var vtEnabled bool

// UI draws the full-screen console status panel requested in the project
// spec: TOR state, both proxy states, request counters, remaining requests
// until rotation, current/previous exit IP, last rotation time/result and
// recent events. When ANSI cannot be enabled (or output is not a terminal)
// the caller falls back to plain log lines instead of the panel.
type UI struct {
	cfg      *Config
	log      *Logger
	tm       *TorManager
	im       *IdentityManager
	started  time.Time
	stopCh   chan struct{}
	stopOnce sync.Once

	proxiesReady bool
	socksAddr    string
	httpAddr     string

	mu sync.Mutex
}

func NewUI(cfg *Config, log *Logger, tm *TorManager, im *IdentityManager) *UI {
	return &UI{
		cfg:     cfg,
		log:     log,
		tm:      tm,
		im:      im,
		started: time.Now(),
		stopCh:  make(chan struct{}),
	}
}

func (u *UI) SetProxyInfo(socksAddr, httpAddr string) {
	u.mu.Lock()
	u.socksAddr, u.httpAddr = socksAddr, httpAddr
	u.mu.Unlock()
}

func (u *UI) SetProxiesReady(b bool) {
	u.mu.Lock()
	u.proxiesReady = b
	u.mu.Unlock()
}

func (u *UI) Banner() {
	fmt.Fprintf(os.Stdout, "==============================================================================\n")
	fmt.Fprintf(os.Stdout, " TorProxy %s - local TOR proxy (SOCKS5 + HTTP) with automatic IP rotation\n", appVersion)
	fmt.Fprintf(os.Stdout, "==============================================================================\n")
}

func (u *UI) Stop()                 { u.stopOnce.Do(func() { close(u.stopCh) }) }
func (u *UI) Done() <-chan struct{} { return u.stopCh }

// Run redraws the status panel every ui_refresh_sec until Stop is called.
func (u *UI) Run() {
	interval := time.Duration(u.cfg.UIRefreshSec) * time.Second
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	u.render()
	for {
		select {
		case <-u.stopCh:
			return
		case <-ticker.C:
			u.render()
		}
	}
}

func (u *UI) render() {
	panel := u.buildPanel()
	u.mu.Lock()
	defer u.mu.Unlock()
	if vtEnabled {
		fmt.Fprint(os.Stdout, "\x1b[H\x1b[2J")
	} else {
		fmt.Fprint(os.Stdout, "\n==== status refresh "+time.Now().Format("15:04:05")+" ====\n")
	}
	fmt.Fprint(os.Stdout, panel)
}

func (u *UI) torStatusText() string {
	st := u.tm.Status()
	var s string
	switch st.State {
	case TorRunning:
		s = "RUNNING"
	case TorBootstrapping:
		s = "BOOTSTRAPPING"
	case TorStarting:
		s = "STARTING"
	case TorDead:
		s = "DOWN (will restart automatically)"
	default:
		s = "STOPPED"
	}
	if st.Detail != "" {
		s += " - " + st.Detail
	}
	if st.Adopted {
		s += " [adopted]"
	}
	return s
}

func (u *UI) buildPanel() string {
	st := u.tm.Status()
	snap := u.im.Snapshot()
	errCount, lastErr := u.log.Errors()

	remaining := snap.Limit - snap.Count
	if remaining < 0 {
		remaining = 0
	}

	var b strings.Builder
	line := strings.Repeat("=", 78)
	thin := strings.Repeat("-", 78)
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }

	w("%s\n", line)
	w(" TorProxy %s  -  TOR-backed local proxy with automatic IP rotation\n", appVersion)
	w("%s\n", line)
	w(" Started            : %s (uptime %s)\n", u.started.Format("15:04:05"), time.Since(u.started).Truncate(time.Second))
	w(" TOR service        : %s\n", u.torStatusText())
	w(" TOR restarts       : %d\n", st.Restarts)
	proxySuffix := "starting..."
	if u.proxiesReady {
		proxySuffix = "LISTENING"
	}
	w(" SOCKS5 proxy       : %s  (%s)\n", u.socksAddr, proxySuffix)
	w(" HTTP proxy         : %s  (%s)\n", u.httpAddr, proxySuffix)
	w(" Requests total     : %d   (SOCKS5: %d | HTTP: %d)\n", snap.Total, snap.SocksRequests, snap.HTTPRequests)
	w(" Current cycle      : %d / %d   (remaining until identity change: %d)\n", snap.Count, snap.Limit, remaining)
	w(" Rotation state     : %s\n", snap.State.String())
	w(" Identity changes   : %d   (last success: %s)\n", snap.Changes, timeOrDash(snap.LastSuccess))
	w(" Last NEWNYM signal : %s\n", timeOrDash(snap.LastNewnym))
	w(" Exit IP (current)  : %s", displayIP(snap.CurrentIP))
	if !snap.IPCheckedAt.IsZero() {
		w("   (checked %s ago)", time.Since(snap.IPCheckedAt).Truncate(time.Second))
	}
	w("\n")
	w(" Exit IP (previous) : %s\n", displayIP(snap.PreviousIP))
	lastRes := snap.LastResult
	if snap.LastResult == "FAILED" && snap.LastFailReason != "" {
		lastRes += " - " + trunc(snap.LastFailReason, 70)
	}
	w(" Last rotation      : %s   (failures: %d)\n", lastRes, snap.Failures)
	w(" Errors             : %d   last: %s\n", errCount, trunc(orDash(lastErr), 70))
	if lines := u.cfg.UILogLines; lines > 0 {
		w("%s\n", thin)
		w(" Log (latest live events):\n")
		for _, ev := range u.log.Snapshot(lines) {
			w("  %s %s [%s] %s\n", ev.Time.Format("15:04:05"), ev.Level.String(), ev.Source, trunc(ev.Msg, 110))
		}
	}
	w("%s\n", thin)
	w(" All traffic is forced through TOR - there is no direct-connection fallback.\n")
	w(" Press Ctrl+C to stop.\n")
	return b.String()
}

// RunStatusLine prints a compact one-line status summary every few seconds.
// It is used in streaming-log mode (log_echo_console = true) and whenever the
// full-screen panel is unavailable, so the live log stays readable.
func (u *UI) RunStatusLine() {
	interval := time.Duration(u.cfg.UIRefreshSec) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if interval < 2*time.Second {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-u.stopCh:
			return
		case <-ticker.C:
			u.printStatusLine()
		}
	}
}

func (u *UI) printStatusLine() {
	st := u.tm.Status()
	snap := u.im.Snapshot()
	errCount, _ := u.log.Errors()
	proxies := "starting"
	if u.proxiesReady {
		proxies = "LISTENING"
	}
	bridges := "off"
	if u.cfg.Censorship.UseBridges {
		bridges = "on"
	}
	exits := ""
	if len(u.cfg.Censorship.PreferredExitCountries) > 0 {
		nodes := make([]string, len(u.cfg.Censorship.PreferredExitCountries))
		for i, cc := range u.cfg.Censorship.PreferredExitCountries {
			nodes[i] = "{" + cc + "}"
		}
		exits = " | exits:" + strings.Join(nodes, ",")
	}
	fmt.Printf("[status %s] TOR:%s | proxies:%s | cycle %d/%d | total %d | IP %s | rotation:%s | errors:%d | bridges:%s%s\n",
		time.Now().Format("15:04:05"), st.State, proxies,
		snap.Count, snap.Limit, snap.Total, displayIP(snap.CurrentIP), snap.State, errCount, bridges, exits)
}

func timeOrDash(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("15:04:05")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
