package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
)

// Config holds every tunable of TorProxy. It is loaded from config.json next
// to the executable; fields missing from the file keep their default values,
// so a minimal config.json (even an empty JSON object) is valid.
type Config struct {
	// Listen addresses of the two local proxies.
	Socks5Listen string `json:"socks5_listen"`
	HTTPListen   string `json:"http_listen"`

	// Requests to process before the TOR exit identity is changed.
	RequestsPerIdentity int `json:"requests_per_identity"`

	// Internal TOR ports (loopback only). They must differ from the ports
	// used by the two proxies above.
	TorSocksPort   int `json:"tor_socks_port"`
	TorControlPort int `json:"tor_control_port"`

	// TOR process settings. Leave tor_binary empty to auto-detect tor.exe
	// next to TorProxy.exe.
	TorBinary      string   `json:"tor_binary"`
	TorDataDir     string   `json:"tor_data_dir"`
	TorExtraConfig []string `json:"tor_extra_config"`

	// Timeouts / rotation behaviour (seconds).
	BootstrapTimeoutSec  int `json:"tor_bootstrap_timeout_sec"`
	TorDialTimeoutSec    int `json:"tor_dial_timeout_sec"`
	NewnymMinIntervalSec int `json:"newnym_min_interval_sec"`
	IPVerifyTimeoutSec   int `json:"ip_verify_timeout_sec"`
	RotationGateWaitSec  int `json:"rotation_gate_wait_sec"`
	IPCheckTimeoutSec    int `json:"ip_check_timeout_sec"`
	IPRefreshSec         int `json:"ip_refresh_sec"`

	// Services used to read the current exit IP (queried THROUGH TOR).
	IPCheckURLs []string `json:"ip_check_urls"`

	// Reject requests whose destination is a literal loopback/private address.
	RejectPrivateTargets bool `json:"reject_private_targets"`

	LogLevel     string `json:"log_level"`
	LogFile      string `json:"log_file"`
	UIRefreshSec int    `json:"ui_refresh_sec"`

	// Console: how many live log lines the status panel shows (0 hides the
	// log section) and whether every log line is echoed to the console as a
	// live stream instead of drawing the full-screen panel.
	UILogLines     int  `json:"ui_log_lines"`
	LogEchoConsole bool `json:"log_echo_console"`
}

func DefaultConfig() *Config {
	return &Config{
		Socks5Listen:         "127.0.0.1:9050",
		HTTPListen:           "127.0.0.1:8080",
		RequestsPerIdentity:  20,
		TorSocksPort:         19050,
		TorControlPort:       19051,
		TorBinary:            "",
		TorDataDir:           filepath.Join("Data", "Tor"),
		TorExtraConfig:       []string{},
		BootstrapTimeoutSec:  240,
		TorDialTimeoutSec:    60,
		NewnymMinIntervalSec: 10,
		IPVerifyTimeoutSec:   90,
		RotationGateWaitSec:  30,
		IPCheckTimeoutSec:    10,
		IPRefreshSec:         60,
		IPCheckURLs: []string{
			"http://checkip.amazonaws.com/",
			"https://api.ipify.org/",
			"http://ip-api.com/json",
			"https://ifconfig.me/ip",
		},
		RejectPrivateTargets: true,
		LogLevel:             "info",
		LogFile:              filepath.Join("Data", "torproxy.log"),
		UIRefreshSec:         2,
		UILogLines:           16,
		LogEchoConsole:       false,
	}
}

// LoadConfig reads config.json. If the file does not exist it is created with
// the default settings and (created=true) is returned.
func LoadConfig(path string) (*Config, bool, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if werr := WriteSampleConfig(path); werr != nil {
				return cfg, false, fmt.Errorf("config.json not found and could not write a sample one: %w", werr)
			}
			return cfg, true, nil
		}
		return nil, false, fmt.Errorf("cannot read %s: %w", path, err)
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, false, fmt.Errorf("%s is not valid JSON: %w", path, err)
	}
	return cfg, false, nil
}

func WriteSampleConfig(path string) error {
	data, err := json.MarshalIndent(DefaultConfig(), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func configPort(listen string) (int, error) {
	_, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return 0, fmt.Errorf("invalid listen address %q (expected host:port)", listen)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port in listen address %q", listen)
	}
	return port, nil
}

// Validate sanity-checks the configuration and clamps obviously wrong
// ranges so the program fails fast with a clear message instead of
// misbehaving later.
func (c *Config) Validate() error {
	socksPort, err := configPort(c.Socks5Listen)
	if err != nil {
		return err
	}
	httpPort, err := configPort(c.HTTPListen)
	if err != nil {
		return err
	}
	if socksPort == httpPort {
		return fmt.Errorf("socks5_listen and http_listen must use different ports (both are %d)", socksPort)
	}
	if c.TorSocksPort < 1 || c.TorSocksPort > 65535 {
		return fmt.Errorf("tor_socks_port must be between 1 and 65535")
	}
	if c.TorControlPort < 1 || c.TorControlPort > 65535 {
		return fmt.Errorf("tor_control_port must be between 1 and 65535")
	}
	if c.TorSocksPort == c.TorControlPort {
		return fmt.Errorf("tor_socks_port and tor_control_port must be different (both are %d)", c.TorSocksPort)
	}
	if c.TorSocksPort == socksPort || c.TorSocksPort == httpPort ||
		c.TorControlPort == socksPort || c.TorControlPort == httpPort {
		return fmt.Errorf("tor_socks_port/tor_control_port (%d/%d) must differ from the proxy ports (%d/%d)",
			c.TorSocksPort, c.TorControlPort, socksPort, httpPort)
	}
	if c.RequestsPerIdentity < 1 {
		return fmt.Errorf("requests_per_identity must be >= 1 (got %d)", c.RequestsPerIdentity)
	}
	if c.BootstrapTimeoutSec < 30 {
		c.BootstrapTimeoutSec = 30
	}
	if c.TorDialTimeoutSec < 5 {
		c.TorDialTimeoutSec = 5
	}
	if c.NewnymMinIntervalSec < 0 {
		c.NewnymMinIntervalSec = 0
	}
	if c.IPVerifyTimeoutSec < 15 {
		c.IPVerifyTimeoutSec = 15
	}
	if c.RotationGateWaitSec < 0 {
		c.RotationGateWaitSec = 0
	}
	if c.IPCheckTimeoutSec < 2 {
		c.IPCheckTimeoutSec = 2
	}
	if c.IPRefreshSec < 0 {
		c.IPRefreshSec = 0
	}
	if len(c.IPCheckURLs) == 0 {
		return fmt.Errorf("ip_check_urls must contain at least one URL")
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.UIRefreshSec < 0 {
		c.UIRefreshSec = 0
	}
	if c.UILogLines < 0 {
		c.UILogLines = 0
	}
	if c.UILogLines > 100 {
		c.UILogLines = 100
	}
	return nil
}
