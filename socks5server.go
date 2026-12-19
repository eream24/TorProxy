package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

// Socks5Server implements the user-facing SOCKS5 proxy (default
// 127.0.0.1:9050). RFC 1928 with the CONNECT command; BIND and UDP ASSOCIATE
// are rejected because TOR provides neither.
//
// Request counting (per project spec): one logical request is counted exactly
// once, at the moment the full CONNECT request (destination address) has been
// received and validated. Long-lived tunnels never re-count.
type Socks5Server struct {
	cfg      *Config
	im       *IdentityManager
	torSocks string // TOR's internal SOCKS listener (loopback)
	log      *Logger
}

func NewSocks5Server(cfg *Config, im *IdentityManager, torSocks string, log *Logger) *Socks5Server {
	return &Socks5Server{cfg: cfg, im: im, torSocks: torSocks, log: log}
}

// Serve accepts clients until the listener is closed.
func (s *Socks5Server) Serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return // listener closed / permanent failure
		}
		go s.handle(c)
	}
}

func (s *Socks5Server) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	_ = c.SetDeadline(time.Now().Add(30 * time.Second)) // handshake only

	var head [2]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return
	}
	if head[0] != 0x05 {
		s.log.Debug("socks5", "client %s is not SOCKS5 (version %d) - closing", c.RemoteAddr(), head[0])
		return
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if !hasByte(methods, 0x00) {
		_, _ = c.Write([]byte{0x05, 0xFF}) // no acceptable method (we offer none-auth only)
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil {
		return
	}
	if req[0] != 0x05 {
		return
	}
	cmd, atyp := req[1], req[3]

	var host string
	switch atyp {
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
		_ = socksReply(c, 0x08)
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	// Only CONNECT is supported (TOR cannot do UDP or BIND).
	if cmd != 0x01 {
		s.log.Warn("socks5", "client %s requested unsupported command %d for %s (TOR has no UDP/BIND)", c.RemoteAddr(), cmd, target)
		_ = socksReply(c, 0x07)
		return
	}

	// Anti-leak policy: never tunnel to loopback/private destinations.
	if s.cfg.RejectPrivateTargets && isPrivateLiteral(host) {
		s.log.Warn("socks5", "blocked private target %s (anti-leak policy)", target)
		_ = socksReply(c, 0x02)
		return
	}

	// One logical request = one tick on the shared counter (SOCKS5 + HTTP).
	s.im.OnRequest("socks5")
	s.im.WaitWhileRotating(time.Duration(s.cfg.RotationGateWaitSec) * time.Second)

	_ = c.SetDeadline(time.Time{}) // tunnel itself runs without timeouts
	up, err := DialTorSocks(s.torSocks, target, time.Duration(s.cfg.TorDialTimeoutSec)*time.Second)
	if err != nil {
		s.log.Warn("socks5", "connect to %s via TOR failed: %v", target, err)
		_ = socksReply(c, 0x01)
		return
	}
	defer up.Close()

	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	s.log.Debug("socks5", "tunnel open: %s via TOR", target)
	pipeBidir(c, up)
	s.log.Debug("socks5", "tunnel closed: %s", target)
}

func socksReply(w io.Writer, rep byte) error {
	_, err := w.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}

func hasByte(b []byte, v byte) bool {
	for _, x := range b {
		if x == v {
			return true
		}
	}
	return false
}
