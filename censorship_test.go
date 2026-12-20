package main

// Tests for the v1.0.2 features: default log_echo_console, the censorship
// torrc generation (bridges / pluggable transports / firewall ports /
// preferred exit countries / timeouts) and the geoip auto-detection.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestTorManager(t *testing.T, cfg *Config) *TorManager {
	t.Helper()
	if cfg == nil {
		cfg = DefaultConfig()
	}
	log := NewLogger(ParseLevel("error"), "") // quiet logger (no file, no stdout)
	return NewTorManager(cfg, log, t.TempDir())
}

func torrcLines(t *testing.T, tm *TorManager) []string {
	t.Helper()
	if err := os.MkdirAll(tm.dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := tm.writeTorrc(); err != nil {
		t.Fatalf("writeTorrc: %v", err)
	}
	data, err := os.ReadFile(tm.torrcPath)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(data), "\n")
}

func writeTorrcErr(t *testing.T, tm *TorManager) error {
	t.Helper()
	if err := os.MkdirAll(tm.dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return tm.writeTorrc()
}

func assertHas(t *testing.T, lines []string, want string) {
	t.Helper()
	for _, l := range lines {
		if strings.TrimSpace(l) == want {
			return
		}
	}
	t.Errorf("torrc is missing line %q; got:\n%s", want, strings.Join(lines, "\n"))
}

func assertMissing(t *testing.T, lines []string, prefix string) {
	t.Helper()
	for _, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), prefix) {
			t.Errorf("torrc must not contain a %q line, got: %q", prefix, l)
		}
	}
}

func TestDefaultLogEchoConsoleTrue(t *testing.T) {
	if !DefaultConfig().LogEchoConsole {
		t.Fatal("log_echo_console must default to true (v1.0.2)")
	}
}

func TestWriteTorrcBaseOnly(t *testing.T) {
	lines := torrcLines(t, newTestTorManager(t, nil))
	assertHas(t, lines, "CookieAuthentication 1")
	assertMissing(t, lines, "UseBridges")
	assertMissing(t, lines, "Bridge ")
	assertMissing(t, lines, "ExitNodes")
	assertMissing(t, lines, "ReachableAddresses")
	assertMissing(t, lines, "SocksTimeout")
}

func TestWriteTorrcBridgesWithPlugin(t *testing.T) {
	cfg := DefaultConfig()
	base := t.TempDir()
	tm := NewTorManager(cfg, NewLogger(ParseLevel("error"), ""), base)
	plugin := filepath.Join(base, "lyrebird.exe")
	if err := os.WriteFile(plugin, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.Censorship.UseBridges = true
	cfg.Censorship.Bridges = []string{"obfs4 1.2.3.4:443 cert=abc iat-mode=0", "5.6.7.8:9001 deadbeef"}
	cfg.Censorship.TransportPlugins = map[string]string{"obfs4": "lyrebird.exe"}
	lines := torrcLines(t, tm)
	assertHas(t, lines, "UseBridges 1")
	assertHas(t, lines, "Bridge obfs4 1.2.3.4:443 cert=abc iat-mode=0")
	assertHas(t, lines, "Bridge 5.6.7.8:9001 deadbeef")
	assertHas(t, lines, "ClientTransportPlugin obfs4 exec "+filepath.ToSlash(plugin))
}

func TestWriteTorrcBridgesFile(t *testing.T) {
	cfg := DefaultConfig()
	base := t.TempDir()
	tm := NewTorManager(cfg, NewLogger(ParseLevel("error"), ""), base)
	bf := filepath.Join(base, "bridges.txt")
	body := "# comment line\r\n\r\n1.1.1.1:443 fingerprint1\r\n2.2.2.2:443 fingerprint2\r\n"
	if err := os.WriteFile(bf, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Censorship.UseBridges = true
	cfg.Censorship.BridgesFile = "bridges.txt"
	lines := torrcLines(t, tm)
	assertHas(t, lines, "Bridge 1.1.1.1:443 fingerprint1")
	assertHas(t, lines, "Bridge 2.2.2.2:443 fingerprint2")
	assertMissing(t, lines, "Bridge #")
}

func TestWriteTorrcNoBridgesFails(t *testing.T) {
	cfg := DefaultConfig()
	tm := newTestTorManager(t, cfg)
	cfg.Censorship.UseBridges = true
	err := writeTorrcErr(t, tm)
	if err == nil || !strings.Contains(err.Error(), "no bridges are configured") {
		t.Fatalf("expected missing-bridges error, got %v", err)
	}
}

func TestWriteTorrcBridgeWithoutPluginFails(t *testing.T) {
	cfg := DefaultConfig()
	tm := newTestTorManager(t, cfg)
	cfg.Censorship.UseBridges = true
	cfg.Censorship.Bridges = []string{"obfs4 1.2.3.4:443 cert=abc iat-mode=0"}
	err := writeTorrcErr(t, tm)
	if err == nil || !strings.Contains(err.Error(), "transport_plugins") {
		t.Fatalf("expected missing-plugin error, got %v", err)
	}
}

func TestWriteTorrcMissingPluginFileFails(t *testing.T) {
	cfg := DefaultConfig()
	tm := newTestTorManager(t, cfg)
	cfg.Censorship.UseBridges = true
	cfg.Censorship.Bridges = []string{"obfs4 1.2.3.4:443 cert=abc iat-mode=0"}
	cfg.Censorship.TransportPlugins = map[string]string{"obfs4": "does-not-exist.exe"}
	err := writeTorrcErr(t, tm)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected plugin-not-found error, got %v", err)
	}
}

func TestWriteTorrcMissingBridgesFileFails(t *testing.T) {
	cfg := DefaultConfig()
	tm := newTestTorManager(t, cfg)
	cfg.Censorship.UseBridges = true
	cfg.Censorship.BridgesFile = "no-such-bridges.txt"
	err := writeTorrcErr(t, tm)
	if err == nil || !strings.Contains(err.Error(), "bridges_file") {
		t.Fatalf("expected bridges_file error, got %v", err)
	}
}

func TestWriteTorrcExitsFirewallTimeouts(t *testing.T) {
	cfg := DefaultConfig()
	tm := newTestTorManager(t, cfg)
	c := &cfg.Censorship
	c.FascistFirewall = true
	c.ReachableAddresses = []string{" *:80 ", "*:443"}
	c.PreferredExitCountries = []string{"nl", "DE"}
	c.CircuitBuildTimeoutSec = 180
	c.SocksTimeoutSec = 300
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	// Country-code exits require geoip files (v1.0.3): place them next to
	// tor.exe so the ExitNodes lines are generated.
	writeGeoIPFixtures(t, tm)
	lines := torrcLines(t, tm)
	assertHas(t, lines, "FascistFirewall 1")
	assertHas(t, lines, "ReachableAddresses *:80,*:443")
	assertHas(t, lines, "ExitNodes {NL},{DE}")
	assertHas(t, lines, "StrictNodes 0")
	assertHas(t, lines, "CircuitBuildTimeout 180")
	assertHas(t, lines, "LearnCircuitBuildTimeout 0")
	assertHas(t, lines, "SocksTimeout 300")
}

func TestWriteTorrcStrictExits(t *testing.T) {
	cfg := DefaultConfig()
	tm := newTestTorManager(t, cfg)
	cfg.Censorship.PreferredExitCountries = []string{"NL"}
	cfg.Censorship.StrictExitCountries = true
	writeGeoIPFixtures(t, tm)
	lines := torrcLines(t, tm)
	assertHas(t, lines, "ExitNodes {NL}")
	assertHas(t, lines, "StrictNodes 1")
}

func TestGeoIPAutoDetection(t *testing.T) {
	cfg := DefaultConfig()
	base := t.TempDir()
	tm := NewTorManager(cfg, NewLogger(ParseLevel("error"), ""), base)
	exeDir := filepath.Join(base, "TorBin")
	if err := os.MkdirAll(exeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tor.exe", "geoip", "geoip6"} {
		if err := os.WriteFile(filepath.Join(exeDir, f), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tm.mu.Lock()
	tm.exePath = filepath.Join(exeDir, "tor.exe")
	tm.mu.Unlock()
	cfg.Censorship.PreferredExitCountries = []string{"NL"}
	lines := torrcLines(t, tm)
	assertHas(t, lines, "GeoIPFile "+filepath.ToSlash(filepath.Join(exeDir, "geoip")))
	// v1.0.3: the correct torrc option name is GeoIPv6File. The old code
	// wrote "GeoIP6File" - an option that NEVER existed in TOR, making tor
	// refuse to start ("Unknown option 'GeoIP6File'. Failing.").
	assertHas(t, lines, "GeoIPv6File "+filepath.ToSlash(filepath.Join(exeDir, "geoip6")))
	assertMissing(t, lines, "GeoIP6File ")
}

// writeGeoIPFixtures places fake geoip/geoip6 files next to a fake tor.exe
// (both directly in the TorProxy base folder) and points tm.exePath at it,
// so exit-country torrc lines are generated.
func writeGeoIPFixtures(t *testing.T, tm *TorManager) {
	t.Helper()
	if err := os.MkdirAll(tm.baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(tm.baseDir, "tor.exe")
	for _, f := range []string{"tor.exe", "geoip", "geoip6"} {
		if err := os.WriteFile(filepath.Join(tm.baseDir, f), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tm.mu.Lock()
	tm.exePath = exe
	tm.mu.Unlock()
}

// TestExitCountriesIgnoredWithoutGeoip is the v1.0.3 regression test for the
// reported bug: with preferred_exit_countries set but no geoip files, TOR
// stalls the bootstrap forever ("we need GEOIP information"). TorProxy must
// NOT write ExitNodes in that case - TOR connects without the preference
// instead of hanging.
func TestExitCountriesIgnoredWithoutGeoip(t *testing.T) {
	cfg := DefaultConfig()
	tm := newTestTorManager(t, cfg) // no exePath, no geoip anywhere
	cfg.Censorship.PreferredExitCountries = []string{"NL", "DE"}
	lines := torrcLines(t, tm)
	assertMissing(t, lines, "ExitNodes")
	assertMissing(t, lines, "StrictNodes")
	assertMissing(t, lines, "GeoIP")
}

// TestGeoIPDetectionExpertBundleLayout verifies the auto-detection finds the
// geoip files of a Tor Expert Bundle: Tor/tor.exe + Data/geoip(+geoip6).
func TestGeoIPDetectionExpertBundleLayout(t *testing.T) {
	cfg := DefaultConfig()
	base := t.TempDir()
	tm := NewTorManager(cfg, NewLogger(ParseLevel("error"), ""), base)
	torDir := filepath.Join(base, "Tor")
	dataDir := filepath.Join(base, "Data")
	if err := os.MkdirAll(torDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(torDir, "tor.exe"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"geoip", "geoip6"} {
		if err := os.WriteFile(filepath.Join(dataDir, f), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tm.mu.Lock()
	tm.exePath = filepath.Join(torDir, "tor.exe")
	tm.mu.Unlock()
	geoip, geoip6 := tm.detectGeoIPFiles()
	if filepath.Base(filepath.Dir(geoip)) != "Data" || geoip == "" {
		t.Fatalf("geoip must be found in the bundle Data folder, got %q", geoip)
	}
	if filepath.Base(filepath.Dir(geoip6)) != "Data" || geoip6 == "" {
		t.Fatalf("geoip6 must be found in the bundle Data folder, got %q", geoip6)
	}
	cfg.Censorship.PreferredExitCountries = []string{"NL"}
	lines := torrcLines(t, tm)
	assertHas(t, lines, "ExitNodes {NL}")
	assertHas(t, lines, "GeoIPFile "+filepath.ToSlash(geoip))
	assertHas(t, lines, "GeoIPv6File "+filepath.ToSlash(geoip6))
}

// TestGeoIPDetectionNextToTorProxy verifies the geoip files shipped in the
// TorProxy release ZIP (next to TorProxy.exe) are found when tor.exe sits in
// the same folder.
func TestGeoIPDetectionNextToTorProxy(t *testing.T) {
	cfg := DefaultConfig()
	base := t.TempDir()
	tm := NewTorManager(cfg, NewLogger(ParseLevel("error"), ""), base)
	for _, f := range []string{"tor.exe", "TorProxy.exe", "geoip", "geoip6"} {
		if err := os.WriteFile(filepath.Join(base, f), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tm.mu.Lock()
	tm.exePath = filepath.Join(base, "tor.exe")
	tm.mu.Unlock()
	geoip, geoip6 := tm.detectGeoIPFiles()
	if geoip != filepath.Join(base, "geoip") || geoip6 != filepath.Join(base, "geoip6") {
		t.Fatalf("geoip files next to TorProxy.exe must be found, got %q / %q", geoip, geoip6)
	}
}

// TestTransportPluginAutodetectFromBundle verifies a bridge can use its
// transport even when censorship.transport_plugins is EMPTY, as long as the
// client executable sits in pluggable_transports/ next to tor.exe (Tor
// Expert Bundle layout).
func TestTransportPluginAutodetectFromBundle(t *testing.T) {
	cfg := DefaultConfig()
	base := t.TempDir()
	tm := NewTorManager(cfg, NewLogger(ParseLevel("error"), ""), base)
	ptDir := filepath.Join(base, "Tor", "pluggable_transports")
	if err := os.MkdirAll(ptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	lyrebird := filepath.Join(ptDir, "lyrebird.exe")
	if err := os.WriteFile(lyrebird, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "Tor", "tor.exe"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	tm.mu.Lock()
	tm.exePath = filepath.Join(base, "Tor", "tor.exe")
	tm.mu.Unlock()
	cfg.Censorship.UseBridges = true
	cfg.Censorship.Bridges = []string{"obfs4 1.2.3.4:443 cert=abc iat-mode=0"}
	// no TransportPlugins entry at all - auto-detection must find lyrebird.exe
	lines := torrcLines(t, tm)
	assertHas(t, lines, "UseBridges 1")
	assertHas(t, lines, "ClientTransportPlugin obfs4 exec "+filepath.ToSlash(lyrebird))
}

func TestValidateCountryCodes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Censorship.PreferredExitCountries = []string{"de", " NL "}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid codes, got %v", err)
	}
	if cfg.Censorship.PreferredExitCountries[0] != "DE" || cfg.Censorship.PreferredExitCountries[1] != "NL" {
		t.Fatalf("codes must be normalized to uppercase, got %v", cfg.Censorship.PreferredExitCountries)
	}
	cfg.Censorship.PreferredExitCountries = []string{"NLX"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("a 3-letter code must be rejected")
	}
}

func TestBridgeTransportDetection(t *testing.T) {
	if got := bridgeTransport("obfs4 1.2.3.4:443 cert=x"); got != "obfs4" {
		t.Fatalf("expected obfs4, got %q", got)
	}
	if got := bridgeTransport("1.2.3.4:443 fingerprint"); got != "" {
		t.Fatalf("vanilla bridge must yield no transport, got %q", got)
	}
	if got := bridgeTransport(""); got != "" {
		t.Fatalf("empty line must yield no transport, got %q", got)
	}
}
