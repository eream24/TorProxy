# TorProxy

**Portable dual proxy (SOCKS5 + HTTP) over Tor for Windows — with automatic exit-IP rotation.**

TorProxy is a single, self-contained Windows executable (`TorProxy.exe`, zero external dependencies) that turns the Tor network into two ready-to-use local proxies and automatically rotates the Tor exit IP after a configurable number of requests.

| Service | Address |
|---|---|
| SOCKS5 proxy | `127.0.0.1:9050` |
| HTTP proxy | `127.0.0.1:8080` |

> **Note:** TorProxy does **not** bundle the Tor binary. Download the official [Tor Expert Bundle](https://www.torproject.org/download/tor/) and place `tor.exe` next to `TorProxy.exe`. TorProxy finds, configures and manages it automatically — no manual Tor installation or `torrc` editing needed.

## How it works

1. **Tor management** — On startup TorProxy generates a hardened `torrc` (internal SOCKS port, ControlPort bound to `127.0.0.1` with Cookie Authentication, isolated `Data/Tor` data dir), launches `tor.exe`, polls bootstrap status and only starts accepting traffic once the Tor network is fully bootstrapped.
2. **Dual proxies** — SOCKS5 (:9050) and HTTP (:8080, plain requests + CONNECT tunnels) both forward all traffic through the same Tor instance. There is **no direct-connection fallback**: if Tor is unavailable the proxies reject new connections instead of leaking.
3. **Shared counter** — Both proxies feed one central, mutex-protected request counter. 12 requests via SOCKS5 + 5 via HTTP + 3 via SOCKS5 = 20 → rotation triggers. Every logical request is counted exactly once (HTTP when the full request head is received; SOCKS5 when the target of the connection request is known). Long-lived tunnels do not re-count.
4. **Identity rotation (NEWNYM)** — When the threshold is reached, TorProxy sends `SIGNAL NEWNYM` over the ControlPort, respects Tor's rate limit by waiting and retrying within bounds without losing state, then **verifies** that the exit IP actually changed (by querying IP-echo services through the new Tor circuit). Only a verified change resets the counter and is reported as success — a NEWNYM response alone is never trusted.

## Download

Grab the latest release from the [Releases](../../releases) page:

| File | Purpose |
|---|---|
| `TorProxy_vX.Y.Z_windows_amd64.zip` | Complete package: `TorProxy.exe` + `config.json` + `README.txt` + `TESTS-REPORT.txt` |
| `SHA256SUMS.txt` | SHA-256 checksums of the release files |

Every release is versioned and ships with its checksum file. Verify before running (Windows):

```bat
certutil -hashfile TorProxy_v1.0.0_windows_amd64.zip SHA256
```

Compare the output with the matching line in `SHA256SUMS.txt`.

## Quick start

1. Extract the ZIP to any folder.
2. Copy `tor.exe` (from the Tor Expert Bundle) into the same folder.
3. Run `TorProxy.exe` — a console UI shows Tor bootstrap progress, proxy status, the shared counter, requests remaining until the next rotation, and the current exit IP.
4. Point your application at `127.0.0.1:9050` (SOCKS5) or `127.0.0.1:8080` (HTTP):

```bat
curl --socks5-hostname 127.0.0.1:9050 https://api.ipify.org
curl -x http://127.0.0.1:8080 https://api.ipify.org
```

## Configuration (`config.json`)

The file is created with defaults on first run and can be edited without recompiling:

| Option | Default | Description |
|---|---|---|
| `socks5_listen` | `127.0.0.1:9050` | SOCKS5 listener address |
| `http_listen` | `127.0.0.1:8080` | HTTP proxy listener address |
| `requests_per_identity` | `20` | Requests after which the exit IP rotates (e.g. 5/10/20/50/100) |
| `tor_socks_port` / `tor_control_port` | `19050` / `19051` | Internal Tor ports (localhost only) |
| `newnym_min_interval_sec` | `10` | Minimum interval between NEWNYM signals (Tor rate-limit compliance) |
| `ip_check_urls` | 4 services | IP-echo endpoints used to verify the new exit IP |
| `reject_private_targets` | `true` | Reject requests to private/loopback targets |
| `log_file` | `Data/torproxy.log` | Full log location |
| `log_echo_console` | `true` | Print **every** log line live to the console from the very first moment (banner, connection timeline, bootstrap progress, rotations) plus a compact periodic status line. Set it to `false` to get the full-screen status panel instead (with `ui_log_lines` live log rows) |
| `ui_log_lines` | `16` | Live log lines shown in the full-screen status panel (0 hides the log section) |
| `censorship.*` | disabled | Bridges / pluggable transports, firewall port restrictions, preferred exit countries and timeouts for heavily censored or very slow networks — see the next section |

See `README.txt` inside the ZIP for the complete option reference and troubleshooting guide.

## Connecting from heavily censored networks

If the server runs behind heavy internet censorship (Tor relays blocked, DPI filtering, only a few open ports, very slow connections), the `censorship` block of `config.json` provides everything needed — no manual `torrc` editing:

```json
"censorship": {
  "use_bridges": true,
  "bridges_file": "bridges.txt",
  "transport_plugins": {
    "obfs4": "TransportPlugins/lyrebird.exe"
  },
  "fascist_firewall": false,
  "reachable_addresses": [],
  "preferred_exit_countries": ["NL", "DE"],
  "strict_exit_countries": false,
  "circuit_build_timeout_sec": 180,
  "socks_timeout_sec": 300
}
```

| Option | What it does |
|---|---|
| `use_bridges` + `bridges` / `bridges_file` | Connect through **bridges** instead of public Tor relays (essential when Tor relays are blocked). Bridge lines go into `censorship.bridges` (inline) or a text file, one per line — exactly as obtained from `bridges.torproject.org` (obfs4 lines start with `obfs4 ...`) |
| `transport_plugins` | Path to the pluggable-transport client executable per transport name. **Optional**: TorProxy auto-detects `lyrebird.exe` (obfs4), `conjure-client.exe`, `snowflake-client.exe`, ... in `pluggable_transports/` next to `tor.exe` — exactly where the official Tor Expert Bundle ships them — and next to TorProxy.exe. Set this only when you keep the executables somewhere else |
| `fascist_firewall` / `reachable_addresses` | If the network only lets a few ports out (e.g. 80/443), Tor restricts its outgoing connections accordingly |
| `preferred_exit_countries` | Prefer exit relays in specific countries — e.g. `["NL", "DE"]` for the often much faster Dutch/German exits. With `strict_exit_countries: false` (recommended) this is only a preference; other countries remain usable. Requires Tor's geoip files (see the notes below) |
| `circuit_build_timeout_sec` / `socks_timeout_sec` | Raise Tor's timeouts on slow connections (suggested: 180 / 300). `0` keeps Tor's defaults |

Notes:

- Country-code exits need Tor's `geoip`/`geoip6` files. Both files ship with the TorProxy ZIP next to `TorProxy.exe`; TorProxy also auto-detects them next to `tor.exe` and in the Expert Bundle's `Data` folder. If none are found, TorProxy does **not** activate the exit-country preference (without geoip, Tor stalls during bootstrap forever) — it logs a warning and connects normally without the preference. You can also set `censorship.geoip_file` / `geoip6_file` explicitly.
- `strict_exit_countries: true` makes the country list a hard requirement — Tor will then only exit through the listed countries (slower and more fingerprintable; usually not recommended).
- Any additional raw Tor option can still be appended via the existing `tor_extra_config` list.
- All censorship settings are validated at startup: a missing plugin executable, a bridge without its transport plugin or an empty bridges configuration fails fast with a precise error message before Tor is even started.
- The effective connection plan (bridges, firewall restrictions, exit countries, timeouts) is logged at startup and the full Tor connection timeline streams live to the console.

## Build from source

Requires Go 1.23+ — no third-party modules:

```bash
go build -trimpath -ldflags "-s -w" -o TorProxy.exe .
```

Cross-compile from Linux/macOS:

```bash
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o TorProxy.exe .
```

## Tests

```bash
go test -race ./...
```

The suite covers the SOCKS5 and HTTP protocols (including CONNECT tunnels), the shared counter, rotation gating, and private-target blocking. `TESTS-REPORT.txt` documents the automated test results plus an end-to-end run against a real Tor node.

## Security model

- All traffic is forced through Tor — no direct fallback, ever.
- ControlPort is bound to `127.0.0.1` only and uses Cookie Authentication.
- Both proxy listeners bind to loopback by default.
- Requests to private/loopback targets are rejected by default (`reject_private_targets`).

## Release policy

Every release (`vX.Y.Z` git tag + GitHub Release) contains:

1. The complete, runnable ZIP package (`TorProxy.exe` + `config.json` + `README.txt` + `TESTS-REPORT.txt` + `source/`),
2. `SHA256SUMS.txt` with checksums of every published file — always, with no exception.

## Changelog

### v1.0.3 (2026-12-20)

- **Fixed** the reported bug: setting `preferred_exit_countries` (e.g. `["NL"]`) made TOR never finish bootstrapping — the console stayed on `TOR:BOOTSTRAPPING` forever. Root cause (verified against a real TOR 0.4.9): country-code exits require Tor's geoip files; the auto-detection missed the Expert Bundle layout (`Tor/tor.exe` + `Data/geoip`), so no geoip lines were written and TOR stalled at ~50% ("we need GEOIP information"). Without geoip the `ExitNodes` line is now skipped with a clear warning and TOR connects normally; with geoip the preference is active.
- **Fixed** the generated torrc wrote `GeoIP6File` — an option name that never existed in TOR (`Unknown option 'GeoIP6File'. Failing.`); the correct name is `GeoIPv6File`. When the auto-detection did find geoip files, TOR refused to start at all.
- **New** the release ZIP now ships `geoip` + `geoip6` next to `TorProxy.exe` — preferred exit countries work out of the box.
- **New** geoip auto-detection now covers every realistic layout: next to `tor.exe`, the Expert Bundle layout (`Tor/tor.exe` + `Data/geoip`, also lowercase `data/`), next to `TorProxy.exe` and its `Data` folder.
- **New** pluggable-transport auto-detection: `transport_plugins` entries are now optional — known client executables (`lyrebird.exe`, `obfs4proxy.exe`, `snowflake-client.exe`, `conjure-client.exe`, `webtunnel-client`) are found in `pluggable_transports/` next to `tor.exe` (the Expert Bundle ships them there) and next to TorProxy.exe.
- **Changed** the shipped `config.json` enables `preferred_exit_countries: ["NL", "DE"]` by default (preference mode).
- The startup plan line now shows whether the exit-country preference is `[active]` or `[IGNORED this run - geoip files not found]`.
- 4 new tests + updated geoip/exit tests (correct option name, bundle-layout detection, graceful no-geoip fallback, transport auto-detection); full suite passes with `go test -race`, and the fix was verified end-to-end against a real TOR: bootstrap to 100% in seconds with a verified German exit IP through both proxies.

### v1.0.2 (2026-12-20)

- **Changed** `log_echo_console` now defaults to `true` — the console streams every log line live by default.
- **Fixed** the first minutes of output: previously the connection timeline (Tor's startup notices, bootstrap phases) only reached the console after Tor was already connected, and the status line only started after bootstrap. Now the console shows everything from the very first moment: banner, config load, torrc generation, the effective connection plan, Tor's own notices (`Opening ... listener`, `Bootstrapped N%`, ...), a `still waiting for TOR bootstrap` heartbeat every 30 s and the periodic status line.
- **New** `censorship` configuration block for heavily censored / very slow networks: obfs4/snowflake/webtunnel **bridges** (inline or from a text file) with pluggable-transport plugins, firewall port restrictions (`fascist_firewall` / `reachable_addresses`), **preferred exit countries** (e.g. `["NL", "DE"]` with optional strict mode, geoip auto-detection) and raised Tor timeouts (`circuit_build_timeout_sec`, `socks_timeout_sec`). Everything is validated up front and summarized in the log.
- 12 new tests (torrc generation, bridge/transport validation, geoip auto-detection, country validation, default console echo); full suite passes with `go test -race`.

### v1.0.1 (2026-12-20)

- **Fixed** repeated `[warn] Got mismatched authentication cookie` from TOR: the control-auth cookie is now re-read from disk before every authentication, and a short retry loop picks up a cookie rotated by a TOR restart automatically (the old release cached a stale cookie, so every control attempt after a restart authenticated with the wrong cookie).
- **New** live log window inside the console status panel (`ui_log_lines`, default 16) — TOR messages, rotation steps, warnings and errors are visible on screen in real time.
- **New** streaming log mode: `"log_echo_console": true` prints every log line to the console the moment it happens (like `tail -f`) plus a compact periodic status line.
- Code formatted with `gofmt`; full test suite passes with `go test -race`.

### v1.0.0 (2026-12-20)

- Initial release: dual SOCKS5/HTTP proxy over Tor, shared thread-safe request counter, NEWNYM rotation with rate-limit handling and verified exit-IP change, Tor process lifecycle management, zero-traffic-leak design.

## License

[MIT](LICENSE)

