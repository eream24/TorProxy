package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// IPChecker reads the current TOR exit IP by querying IP echo services.
// All queries go through the TOR-backed http.Client - never directly.
type IPChecker struct {
	client  *http.Client
	urls    []string
	timeout time.Duration
}

var (
	jsonIPRe = regexp.MustCompile(`"(?:ip|query|ipAddress|ip_addr|YOUR_IP)"\s*:\s*"([^"]+)"`)
	bareIPRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

func NewIPChecker(client *http.Client, urls []string, timeout time.Duration) *IPChecker {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &IPChecker{client: client, urls: urls, timeout: timeout}
}

// CurrentIP tries every configured service (through TOR) until one returns a
// parseable IP.
func (ic *IPChecker) CurrentIP(ctx context.Context) (string, error) {
	var problems []string
	for _, u := range ic.urls {
		cctx, cancel := context.WithTimeout(ctx, ic.timeout)
		ip, err := ic.queryOne(cctx, u)
		cancel()
		if err == nil && ip != "" {
			return ip, nil
		}
		if err == nil {
			err = errors.New("empty answer")
		}
		problems = append(problems, u+" -> "+errShort(err))
	}
	return "", errors.New("all IP check services failed (" + strings.Join(problems, "; ") + ")")
}

func (ic *IPChecker) queryOne(ctx context.Context, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "TorProxy/"+appVersion)
	resp, err := ic.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return parseIPText(string(data))
}

func parseIPText(s string) (string, error) {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		return s, nil
	}
	if m := jsonIPRe.FindStringSubmatch(s); m != nil && net.ParseIP(m[1]) != nil {
		return m[1], nil
	}
	if m := bareIPRe.FindString(s); m != "" && net.ParseIP(m) != nil {
		return m, nil
	}
	return "", fmt.Errorf("could not parse an IP out of %q", trunc(s, 60))
}
