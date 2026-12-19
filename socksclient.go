package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

var socksRepText = map[byte]string{
	0x01: "general SOCKS server failure (TOR might still be bootstrapping or the target is unreachable)",
	0x02: "connection not allowed by ruleset",
	0x03: "network unreachable",
	0x04: "host unreachable",
	0x05: "connection refused",
	0x06: "TTL expired",
	0x07: "command not supported",
	0x08: "address type not supported",
}

// DialTorSocks opens a connection to targetAddr ("host:port") through the
// TOR SOCKS5 listener. This is the ONLY egress path used anywhere in
// TorProxy. Hostnames are passed to TOR unresolved, so no DNS query ever
// leaks to a local resolver.
func DialTorSocks(socksAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %w", targetAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port in %q", targetAddr)
	}
	if len(host) > 255 {
		return nil, errors.New("target hostname too long")
	}

	conn, err := net.DialTimeout("tcp", socksAddr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("TOR SOCKS port %s not reachable (TOR running?): %w", socksAddr, err)
	}
	conn.SetDeadline(time.Now().Add(timeout))

	// Greeting: version 5, one method, "no authentication".
	if _, err = conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		return nil, err
	}
	h := make([]byte, 2)
	if _, err = io.ReadFull(conn, h); err != nil {
		conn.Close()
		return nil, fmt.Errorf("TOR SOCKS greeting failed: %w", err)
	}
	if h[0] != 0x05 {
		conn.Close()
		return nil, errors.New("port did not answer with SOCKS5 (is this really TOR's SOCKS port?)")
	}
	if h[1] != 0x00 {
		conn.Close()
		return nil, errors.New("TOR SOCKS port requires authentication (unexpected)")
	}

	// CONNECT request.
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip...)
		}
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err = conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}

	resp := make([]byte, 4)
	if _, err = io.ReadFull(conn, resp); err != nil {
		conn.Close()
		return nil, fmt.Errorf("TOR SOCKS connect reply failed: %w", err)
	}
	if resp[0] != 0x05 {
		conn.Close()
		return nil, errors.New("unexpected SOCKS5 reply version")
	}
	if resp[1] != 0x00 {
		conn.Close()
		txt, ok := socksRepText[resp[1]]
		if !ok {
			txt = fmt.Sprintf("reply code %d", resp[1])
		}
		return nil, fmt.Errorf("TOR could not connect to %s: %s", targetAddr, txt)
	}
	// Consume BND.ADDR / BND.PORT (unused for CONNECT).
	switch resp[3] {
	case 0x01:
		if _, err = io.CopyN(io.Discard, conn, 6); err != nil {
			conn.Close()
			return nil, err
		}
	case 0x03:
		l := make([]byte, 1)
		if _, err = io.ReadFull(conn, l); err != nil {
			conn.Close()
			return nil, err
		}
		if _, err = io.CopyN(io.Discard, conn, int64(l[0])+2); err != nil {
			conn.Close()
			return nil, err
		}
	case 0x04:
		if _, err = io.CopyN(io.Discard, conn, 18); err != nil {
			conn.Close()
			return nil, err
		}
	default:
		conn.Close()
		return nil, errors.New("malformed SOCKS5 reply address type")
	}

	conn.SetDeadline(time.Time{}) // tunnel runs without timeouts
	return conn, nil
}
