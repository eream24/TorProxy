package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

	// Censorship resistance: bridges / pluggable transports, firewall port
	// restrictions, preferred exit countries and timeouts for slow or
	// heavily censored networks (see the "censorship" block of config.json).
	Censorship CensorshipConfig `json:"censorship"`
}

// CensorshipConfig collects every setting that helps when the server runs
// behind heavy internet censorship or on a very slow connection. All fields
// are optional; empty values keep TOR's own defaults.
type CensorshipConfig struct {
	// Use obfs4/snowflake/webtunnel bridges instead of direct connections
	// to TOR relays (essential when TOR relays themselves are blocked).
	UseBridges bool `json:"use_bridges"`

	// Bridge lines exactly as obtained from bridges.torproject.org, e.g.
	//   "obfs4 1.2.3.4:443 cert=... iat-mode=0"
	// Vanilla (transport-less) bridge lines are also allowed.
	Bridges []string `json:"bridges"`

	// Optional text file with one bridge line per line ('#' comments and
	// empty lines are ignored). Relative paths resolve against the folder
	// that contains TorProxy.exe.
	BridgesFile string `json:"bridges_file"`

	// Pluggable-transport client executables, keyed by transport name, e.g.
	//   {"obfs4": "TransportPlugins/lyrebird.exe"}
	// Only needed for bridges that use a transport (obfs4, snowflake,
	// webtunnel, ...). Relative paths resolve against the folder that
	// contains TorProxy.exe.
	TransportPlugins map[string]string `json:"transport_plugins"`

	// Networks that only allow a few outgoing ports (e.g. only 80/443):
	// restrict TOR's outgoing connections to those ports.
	FascistFirewall    bool     `json:"fascist_firewall"`
	ReachableAddresses []string `json:"reachable_addresses"`

	// Prefer exit relays in these countries, e.g. ["NL","DE"] - on censored
	// or slow networks specific European exits often give much better
	// speeds. With strict_exit_countries=false (default) this is a
	// PREFERENCE: other countries remain available when the listed ones are
	// slow or offline. Set it to true to make it a hard requirement
	// (WARNING: with true, TOR only exits through the listed countries).
	PreferredExitCountries []string `json:"preferred_exit_countries"`
	StrictExitCountries    bool     `json:"strict_exit_countries"`

	// GeoIP files for country-code exits. When empty, TorProxy auto-detects
	// geoip/geoip6 next to tor.exe (the Windows Expert Bundle ships them).
	GeoIPFile  string `json:"geoip_file"`
	GeoIP6File string `json:"geoip6_file"`

	// Timeouts for slow / heavily filtered networks (seconds; 0 = TOR's own
	// defaults). Suggested under heavy censorship:
	//   circuit_build_timeout_sec = 180, socks_timeout_sec = 300.
	CircuitBuildTimeoutSec int `json:"circuit_build_timeout_sec"`
	SocksTimeoutSec        int `json:"socks_timeout_sec"`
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
		LogEchoConsole:       true,
		Censorship: CensorshipConfig{
			Bridges:                []string{},
			ReachableAddresses:     []string{},
			PreferredExitCountries: []string{},
			TransportPlugins:       map[string]string{},
		},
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
	// Censorship settings.
	for i, cc := range c.Censorship.PreferredExitCountries {
		cc = strings.ToUpper(strings.TrimSpace(cc))
		if !validCountryCode(cc) {
			return fmt.Errorf("censorship.preferred_exit_countries[%d] (%q) must be a 2-letter country code such as NL or DE", i, cc)
		}
		c.Censorship.PreferredExitCountries[i] = cc
	}
	for i, ra := range c.Censorship.ReachableAddresses {
		ra = strings.TrimSpace(ra)
		if ra == "" {
			return fmt.Errorf("censorship.reachable_addresses[%d] is empty", i)
		}
		c.Censorship.ReachableAddresses[i] = ra
	}
	for name, plugin := range c.Censorship.TransportPlugins {
		if strings.TrimSpace(plugin) == "" {
			return fmt.Errorf("censorship.transport_plugins[%q] has an empty path", name)
		}
	}
	if c.Censorship.CircuitBuildTimeoutSec > 0 && c.Censorship.CircuitBuildTimeoutSec < 10 {
		c.Censorship.CircuitBuildTimeoutSec = 10
	}
	if c.Censorship.SocksTimeoutSec > 0 && c.Censorship.SocksTimeoutSec < 10 {
		c.Censorship.SocksTimeoutSec = 10
	}
	return nil
}

// validCountryCode reports whether s is a 2-letter ISO country code.
func validCountryCode(s string) bool {
	if len(s) != 2 {
		return false
	}
	for _, r := range s {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	return true
}
