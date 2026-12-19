package main

import (
	"io"
	"net"
	"strings"
	"sync"
)

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func errShort(err error) string {
	if err == nil {
		return "-"
	}
	return trunc(err.Error(), 140)
}

func displayIP(ip string) string {
	if strings.TrimSpace(ip) == "" {
		return "unknown"
	}
	return ip
}

// isPrivateLiteral reports whether host is a literal loopback/private address
// (or the name "localhost"). Hostnames are deliberately NOT resolved here:
// resolving them would leak a DNS query outside of TOR. Non-literal hosts are
// forwarded to TOR which rejects internal addresses on its side
// (ClientRejectInternalAddresses defaults to 1).
func isPrivateLiteral(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// pipeBidir copies data between two connections in both directions until both
// halves are finished, then closes both connections. When one direction sees
// EOF the write side of the other connection is half-closed so the remote end
// can finish cleanly (important for long-lived tunnels).
func pipeBidir(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	half := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
	go half(b, a)
	go half(a, b)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
