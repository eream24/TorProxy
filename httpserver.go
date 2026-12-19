package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

// HTTPProxyServer implements the user-facing HTTP proxy (default
// 127.0.0.1:8080). It supports:
//
//   - CONNECT tunneling (HTTPS, WebSockets) - raw bytes piped through TOR
//   - plain HTTP proxy requests (absolute URI) via httputil.ReverseProxy
//
// Request counting (per project spec): one logical request is counted exactly
// once, when the complete request head has been received (CONNECT itself
// counts as one request). Body streaming never re-counts.
type HTTPProxyServer struct {
	cfg      *Config
	im       *IdentityManager
	torSocks string
	log      *Logger
	tr       *http.Transport
	rp       *httputil.ReverseProxy
	srv      *http.Server
}

// NewTorTransport builds an http.Transport whose ONLY dial path is the TOR
// SOCKS listener. Proxy is explicitly nil: no environment proxy, no direct
// dial, ever.
func NewTorTransport(cfg *Config, torSocks string) *http.Transport {
	dialTimeout := time.Duration(cfg.TorDialTimeoutSec) * time.Second
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" {
				return nil, fmt.Errorf("unsupported network %q", network)
			}
			type res struct {
				c   net.Conn
				err error
			}
			ch := make(chan res, 1)
			go func() {
				c, err := DialTorSocks(torSocks, addr, dialTimeout)
				ch <- res{c, err}
			}()
			select {
			case r := <-ch:
				return r.c, r.err
			case <-ctx.Done():
				// Wait for the dial to finish so no connection leaks, then close it.
				r := <-ch
				if r.c != nil {
					_ = r.c.Close()
				}
				return nil, ctx.Err()
			}
		},
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       120 * time.Second,
		TLSHandshakeTimeout:   30 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ForceAttemptHTTP2:     false,
	}
}

// noLeakTransport strips identity-leaking proxy headers before anything is
// sent to the destination (ReverseProxy would otherwise add X-Forwarded-For).
type noLeakTransport struct{ base http.RoundTripper }

func (n noLeakTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	h := r2.Header
	h.Del("X-Forwarded-For")
	h.Del("Via")
	h.Del("Forwarded")
	h.Del("Proxy-Connection")
	h.Del("Proxy-Authorization")
	h.Del("Proxy-Authenticate")
	return n.base.RoundTrip(r2)
}

func NewHTTPProxyServer(cfg *Config, im *IdentityManager, torSocks string, log *Logger, tr *http.Transport) *HTTPProxyServer {
	h := &HTTPProxyServer{cfg: cfg, im: im, torSocks: torSocks, log: log, tr: tr}
	h.rp = &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			// req.URL has already been normalized to an absolute URL by the
			// handler; hop-by-hop cleanup happens in ReverseProxy itself and
			// identity headers are stripped by noLeakTransport.
		},
		Transport:     noLeakTransport{base: tr},
		FlushInterval: -1, // stream immediately (downloads, SSE)
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			h.log.Warn("http", "request to %s failed: %v", requestTarget(r), err)
			w.Header().Set("Connection", "close")
			http.Error(w, "TorProxy: request could not be completed via TOR: "+errShort(err), http.StatusBadGateway)
		},
	}
	h.srv = &http.Server{
		Handler:           http.HandlerFunc(h.handler),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       180 * time.Second,
	}
	return h
}

// CloseIdleConns is called after a successful identity change so future
// requests reuse no connection established through the old exit circuit.
func (h *HTTPProxyServer) CloseIdleConns() {
	if h.tr != nil {
		h.tr.CloseIdleConnections()
	}
}

func (h *HTTPProxyServer) Serve(ln net.Listener) error {
	return h.srv.Serve(ln)
}

func (h *HTTPProxyServer) Close() error {
	return h.srv.Close()
}

func requestTarget(r *http.Request) string {
	host := r.Host
	if r.URL != nil && r.URL.Host != "" {
		host = r.URL.Host
	}
	return r.Method + " " + host
}

func (h *HTTPProxyServer) handler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		h.handleConnect(w, r)
		return
	}
	h.handlePlain(w, r)
}

func (h *HTTPProxyServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	if target == "" {
		http.Error(w, "TorProxy: CONNECT requires a host", http.StatusBadRequest)
		return
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	hostOnly, _, _ := net.SplitHostPort(target)
	if h.cfg.RejectPrivateTargets && isPrivateLiteral(hostOnly) {
		h.log.Warn("http", "blocked CONNECT to private target %s (anti-leak policy)", target)
		http.Error(w, "TorProxy: private/loopback targets are blocked (anti-leak policy)", http.StatusForbidden)
		return
	}

	// One logical request = one tick on the shared counter.
	h.im.OnRequest("http")
	h.im.WaitWhileRotating(time.Duration(h.cfg.RotationGateWaitSec) * time.Second)

	h.log.Debug("http", "CONNECT %s", target)
	up, err := DialTorSocks(h.torSocks, target, time.Duration(h.cfg.TorDialTimeoutSec)*time.Second)
	if err != nil {
		h.log.Warn("http", "CONNECT to %s via TOR failed: %v", target, err)
		http.Error(w, "TorProxy: unable to connect via TOR: "+errShort(err), http.StatusBadGateway)
		return
	}
	defer up.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "TorProxy: internal error (connection cannot be hijacked)", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	h.log.Debug("http", "CONNECT tunnel open: %s via TOR", target)
	pipeBidir(conn, up)
	h.log.Debug("http", "CONNECT tunnel closed: %s", target)
}

func (h *HTTPProxyServer) handlePlain(w http.ResponseWriter, r *http.Request) {
	u := r.URL
	host := r.Host
	if u.Host != "" {
		host = u.Host
	}
	if host == "" {
		http.Error(w, "TorProxy: missing target host", http.StatusBadRequest)
		return
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	if scheme != "http" && scheme != "https" {
		http.Error(w, "TorProxy: unsupported URL scheme "+scheme, http.StatusBadRequest)
		return
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		if scheme == "https" {
			host = net.JoinHostPort(host, "443")
		} else {
			host = net.JoinHostPort(host, "80")
		}
	}
	hostOnly, _, _ := net.SplitHostPort(host)
	if h.cfg.RejectPrivateTargets && isPrivateLiteral(hostOnly) {
		h.log.Warn("http", "blocked request to private target %s (anti-leak policy)", host)
		http.Error(w, "TorProxy: private/loopback targets are blocked (anti-leak policy)", http.StatusForbidden)
		return
	}

	// One logical request = one tick on the shared counter.
	h.im.OnRequest("http")
	h.im.WaitWhileRotating(time.Duration(h.cfg.RotationGateWaitSec) * time.Second)

	// Normalize to an absolute URL for the outbound hop (through TOR only).
	r.URL.Scheme = scheme
	r.URL.Host = host
	r.RequestURI = ""

	h.rp.ServeHTTP(w, r)
}
