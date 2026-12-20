// TorProxy - a local TOR-backed proxy for Windows (SOCKS5 + HTTP) with
// automatic identity rotation after a configurable number of requests.
//
// This file wires everything together:
//
//	TOR process (tor.exe)  -> started automatically with a generated torrc,
//	                          ControlPort + CookieAuthentication on loopback.
//	SOCKS5 proxy 127.0.0.1:9050 -> every logical request counted once, then
//	                          forwarded through TOR's internal SOCKS port.
//	HTTP  proxy 127.0.0.1:8080 -> same shared counter, same TOR exit identity.
//	IdentityManager        -> after N requests sends SIGNAL NEWNYM over the
//	                          control port, verifies the exit IP really changed
//	                          and only then resets the shared counter.
//
// Nothing ever leaves the machine outside of TOR: both proxies dial
// exclusively through TOR's loopback SOCKS listener and there is no
// direct-connection fallback anywhere in the code.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const appVersion = "1.0.3"

// baseDir returns the directory TorProxy should keep its files in.
// It is the executable's folder (so double-clicking TorProxy.exe works),
// with a fallback to the working directory for `go run` / temp builds.
func baseDir() string {
	if v := os.Getenv("TORPROXY_DIR"); v != "" {
		return v
	}
	exe, err := os.Executable()
	if err != nil {
		wd, _ := os.Getwd()
		return wd
	}
	dir := filepath.Dir(exe)
	if tmp := os.TempDir(); tmp != "" && strings.HasPrefix(dir, tmp) {
		if wd, err := os.Getwd(); err == nil {
			return wd
		}
	}
	return dir
}

func absPath(base, p string) string {
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "TorProxy ERROR: "+format+"\n", args...)
	os.Exit(1)
}

// warnIfNotLoopback warns when a proxy listener would accept traffic from
// other machines on the network (the intended setup is loopback only).
func warnIfNotLoopback(logger *Logger, name, addr string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		logger.Warn("main", "%s is set to %s which is NOT loopback-only: other devices could use this proxy through TOR!", name, addr)
	}
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	cfgFlag := flag.String("config", "", "path to config.json (default: config.json next to the executable)")
	flag.Parse()
	if *showVersion {
		fmt.Printf("TorProxy %s (%s/%s)\n", appVersion, runtime.GOOS, runtime.GOARCH)
		return
	}

	base := baseDir()
	cfgFile := *cfgFlag
	if cfgFile == "" {
		cfgFile = filepath.Join(base, "config.json")
	}

	cfg, created, err := LoadConfig(cfgFile)
	if err != nil {
		fatal("invalid configuration: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		fatal("invalid configuration: %v", err)
	}
	if created {
		fmt.Printf("TorProxy: no config.json found - wrote default settings to %s\n", cfgFile)
	}

	vtEnabled = enableConsoleVT()
	panel := stdoutIsTerminal() && cfg.UIRefreshSec > 0 && !cfg.LogEchoConsole

	logger := NewLogger(ParseLevel(cfg.LogLevel), absPath(base, cfg.LogFile))
	defer logger.Close()
	logger.SetStdout(!panel) // in panel mode the UI draws the screen itself

	tm := NewTorManager(cfg, logger, base)
	setupJobObject(logger) // Windows: tor.exe must never outlive TorProxy

	transport := NewTorTransport(cfg, tm.SocksAddr())
	ipTransport := NewTorTransport(cfg, tm.SocksAddr())
	ipTransport.DisableKeepAlives = true // every exit-IP probe must use a fresh connection
	ipc := NewIPChecker(&http.Client{Transport: ipTransport}, cfg.IPCheckURLs,
		time.Duration(cfg.IPCheckTimeoutSec)*time.Second)
	im := NewIdentityManager(cfg, logger, tm, ipc, nil)
	httpSrv := NewHTTPProxyServer(cfg, im, tm.SocksAddr(), logger, transport)
	socksSrv := NewSocks5Server(cfg, im, tm.SocksAddr(), logger)
	im.SetOnRotationSuccess(httpSrv.CloseIdleConns)

	ui := NewUI(cfg, logger, tm, im)
	ui.SetProxyInfo(cfg.Socks5Listen, cfg.HTTPListen)
	ui.Banner()

	// v1.0.2: in streaming-log mode the compact status line starts right
	// away (not only after TOR is connected) so the whole connection
	// timeline stays visible on the console.
	if !panel {
		go ui.RunStatusLine()
	}

	logger.Info("main", "TorProxy %s starting (config: %s)", appVersion, cfgFile)
	logger.Info("main", "identity rotation after every %d requests | SOCKS5 %s | HTTP %s",
		cfg.RequestsPerIdentity, cfg.Socks5Listen, cfg.HTTPListen)
	warnIfNotLoopback(logger, "socks5_listen", cfg.Socks5Listen)
	warnIfNotLoopback(logger, "http_listen", cfg.HTTPListen)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	// 1) Locate + start TOR (or adopt an already-running instance).
	if err := tm.Start(); err != nil {
		logger.Error("main", "%v", err)
		time.Sleep(300 * time.Millisecond)
		fatal("%v", err)
	}

	// 2) Wait until TOR is fully bootstrapped BEFORE accepting any request.
	logger.Info("main", "waiting for TOR readiness - no request is accepted before TOR is fully bootstrapped")
	ready := false
	for !tm.IsStopped() {
		err := tm.WaitReady(time.Duration(cfg.BootstrapTimeoutSec) * time.Second)
		if err == nil {
			ready = true
			break
		}
		logger.Error("main", "%v - still waiting (check your internet connection; TOR keeps retrying in the background)", err)
	}
	if !ready {
		tm.Shutdown()
		os.Exit(1)
	}
	logger.Info("main", "TOR is ready")

	// 3) Determine the current exit IP and keep it fresh in the background.
	go im.StartIPRefresher()

	// 4) Open both proxy listeners (only now do we accept requests).
	lnSocks, err := net.Listen("tcp", cfg.Socks5Listen)
	if err != nil {
		tm.Shutdown()
		fatal("cannot listen on %s (SOCKS5): %v - is another program (or another TorProxy/tor instance) using this port?", cfg.Socks5Listen, err)
	}
	lnHTTP, err := net.Listen("tcp", cfg.HTTPListen)
	if err != nil {
		lnSocks.Close()
		tm.Shutdown()
		fatal("cannot listen on %s (HTTP): %v - is another program using this port?", cfg.HTTPListen, err)
	}
	go socksSrv.Serve(lnSocks)
	go func() {
		if err := httpSrv.Serve(lnHTTP); err != nil && err != http.ErrServerClosed {
			logger.Error("main", "HTTP proxy server stopped: %v", err)
		}
	}()
	ui.SetProxiesReady(true)
	logger.Info("main", "SOCKS5 proxy ready on %s -> TOR", cfg.Socks5Listen)
	logger.Info("main", "HTTP proxy ready on %s -> TOR", cfg.HTTPListen)
	logger.Info("main", "TorProxy is running. Press Ctrl+C to stop.")

	go func() {
		<-sigCh
		logger.Info("main", "shutdown requested (Ctrl+C) - stopping proxies and TOR")
		ui.Stop()
	}()

	// 5) Block until shutdown was requested.
	if panel {
		ui.Run()
	} else {
		// streaming-log mode: the status line already started above; block
		// here until shutdown was requested.
		<-ui.Done()
	}

	lnSocks.Close()
	_ = httpSrv.Close()
	im.Stop()
	tm.Shutdown()
	logger.Info("main", "TorProxy stopped.")
	time.Sleep(150 * time.Millisecond)
}
