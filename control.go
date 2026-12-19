package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ControlConn is a minimal TOR control-protocol client (one command stream).
// It implements exactly what TorProxy needs:
//
//	AUTHENTICATE <cookie>   - cookie authentication (safe, loopback only)
//	SIGNAL NEWNYM           - request a fresh exit identity
//	GETINFO status/bootstrap-phase
//	QUIT
type ControlConn struct {
	conn net.Conn
	br   *bufio.Reader
}

var (
	replyRe        = regexp.MustCompile(`^(\d{3})([ \-])(.*)$`)
	circEntryRe    = regexp.MustCompile(`^(\d+)\s+(?:BUILT|LAUNCHED|EXTENDED)\b`)
	bootProgressRe = regexp.MustCompile(`PROGRESS=(\d+)`)
	bootSummaryRe  = regexp.MustCompile(`SUMMARY="([^"]*)"`)
)

// DialControl connects to the control port and authenticates with the given
// cookie (hex-encoded, standard TOR cookie authentication).
func DialControl(addr string, cookie []byte, timeout time.Duration) (*ControlConn, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, fmt.Errorf("cannot reach TOR control port %s: %w", addr, err)
	}
	c := &ControlConn{conn: conn, br: bufio.NewReader(conn)}
	conn.SetDeadline(time.Now().Add(timeout))
	if err := c.send("AUTHENTICATE " + hex.EncodeToString(cookie)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("sending AUTHENTICATE failed: %w", err)
	}
	if err := c.expectOK(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("TOR control authentication failed: %w", err)
	}
	conn.SetDeadline(time.Time{}) // operate without timeouts from here on
	return c, nil
}

func (c *ControlConn) send(cmd string) error {
	_, err := c.conn.Write([]byte(cmd + "\r\n"))
	return err
}

func (c *ControlConn) readLine() (string, error) {
	line, err := c.br.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// expectOK reads a (possibly multi-line) reply and requires a final 2xx.
func (c *ControlConn) expectOK() error {
	for i := 0; i < 1000; i++ {
		line, err := c.readLine()
		if err != nil {
			return err
		}
		m := replyRe.FindStringSubmatch(line)
		if m == nil {
			return fmt.Errorf("malformed control reply %q", trunc(line, 120))
		}
		code, _ := strconv.Atoi(m[1])
		if code >= 400 {
			return fmt.Errorf("tor error %d: %s", code, strings.TrimSpace(m[3]))
		}
		if m[2] == " " {
			return nil // final line of the reply
		}
	}
	return errors.New("control reply too long")
}

// circuitKeywords are the second tokens that identify circuit-status data
// lines (used to distinguish them from error replies when values are sent
// without the "250-" prefix).
var circuitKeywords = map[string]bool{
	"BUILT": true, "LAUNCHED": true, "EXTENDED": true, "FAILED": true,
}

// GetInfoMulti performs GETINFO <key> and returns the full value; multi-line
// values are joined with "\n". It reads data lines until the final "250 OK"
// and therefore tolerates value lines that collide with protocol reply codes
// (e.g. circuit IDs 400-599 in circuit-status).
func (c *ControlConn) GetInfoMulti(key string) (string, error) {
	if err := c.send("GETINFO " + key); err != nil {
		return "", err
	}
	var lines []string
	for i := 0; i < 100000; i++ {
		line, err := c.readLine()
		if err != nil {
			return "", err
		}
		if line == "250 OK" {
			break
		}
		data := line
		if m := replyRe.FindStringSubmatch(line); m != nil && m[1] == "250" {
			data = m[3]
			if strings.HasPrefix(data, key+"=") {
				data = data[len(key)+1:]
			}
		}
		lines = append(lines, data)
	}
	if len(lines) == 0 {
		return "", nil
	}
	// Detect a genuine GETINFO error reply: a single line like
	// "552 Unrecognized key ..." (never a circuit data line).
	if len(lines) == 1 {
		f := strings.Fields(lines[0])
		if len(f) >= 2 && len(f[0]) == 3 && f[0][0] == '5' && !circuitKeywords[f[1]] &&
			!strings.Contains(lines[0], "=") {
			return "", fmt.Errorf("tor error %s: %s", f[0], strings.Join(f[1:], " "))
		}
	}
	return strings.Join(lines, "\n"), nil
}

// CloseCircuit asks TOR to close one circuit (used to force fresh circuits
// after NEWNYM so that the new exit IP takes effect immediately).
func (c *ControlConn) CloseCircuit(id string) error {
	if err := c.send("CLOSECIRCUIT " + id); err != nil {
		return err
	}
	return c.expectOK()
}

// ParseCircuitIDs extracts client circuit IDs from a circuit-status value.
// Only BUILT/LAUNCHED/EXTENDED circuits are returned (the first line of each
// entry is "<id> <state> PURPOSE=... ..." - continuation lines carry
// BUILD_FLAGS and do not match).
func ParseCircuitIDs(circStatus string) map[string]string {
	ids := map[string]string{}
	for _, line := range strings.Split(circStatus, "\n") {
		m := circEntryRe.FindStringSubmatch(line)
		if m != nil {
			ids[m[1]] = line
		}
	}
	return ids
}

// ParseStreamCircuits returns the set of circuit IDs that currently carry
// streams (from GETINFO stream-status: "<streamID> <status> <circuitID> ...").
func ParseStreamCircuits(streamStatus string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(streamStatus, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && isNumeric(f[2]) {
			out[f[2]] = true
		}
	}
	return out
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Signal sends SIGNAL <sig> (e.g. NEWNYM) and expects a 250 OK.
// TOR rate-limits NEWNYM (about once per 10 seconds); when the signal is sent
// too early TOR answers with an error which is returned verbatim here so the
// caller can retry.
func (c *ControlConn) Signal(sig string) error {
	if err := c.send("SIGNAL " + sig); err != nil {
		return err
	}
	return c.expectOK()
}

func (c *ControlConn) Quit() error {
	if err := c.send("QUIT"); err != nil {
		return err
	}
	return c.expectOK()
}

func (c *ControlConn) Close() error {
	return c.conn.Close()
}

// ParseBootstrapPhase extracts progress percentage and summary text from a
// status/bootstrap-phase value, e.g.
//
//	NOTICE BOOTSTRAP PROGRESS=55 TAG=loading_descriptors SUMMARY="Loading relay descriptors"
func ParseBootstrapPhase(v string) (progress int, summary string) {
	if m := bootProgressRe.FindStringSubmatch(v); m != nil {
		progress, _ = strconv.Atoi(m[1])
	}
	if m := bootSummaryRe.FindStringSubmatch(v); m != nil {
		summary = m[1]
	}
	return progress, summary
}
