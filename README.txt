TorProxy - TOR-based local proxy with automatic exit-IP rotation
Version 1.0.3 - built with Go - no external dependencies

====================================================================
1) INTRODUCTION
====================================================================
TorProxy starts two local proxy services on your machine and forces
all of their traffic through the TOR network:

  - SOCKS5 Proxy  ->  127.0.0.1:9050
  - HTTP  Proxy  ->  127.0.0.1:8080

Key feature: after processing a configurable number of requests
(default: 20), the program sends the standard SIGNAL NEWNYM command
to TOR through the ControlPort, actually verifies the new exit
identity (IP), and only then restarts the shared counter of both
proxies from zero.

Both proxies share one central counter and one TOR service; for
example, if 12 requests pass through SOCKS5, 5 through HTTP and 3
more through SOCKS5, 20 requests have been counted in total and an
identity rotation starts.

Supported operating systems: Windows 10, Windows 11,
Windows Server 2019, Windows Server 2022 (64-bit).

====================================================================
2) FOLDER STRUCTURE
====================================================================
TorProxy\
|
|-- TorProxy.exe        main executable (no Go/Python installation needed)
|-- tor.exe             <- you must place this file here yourself (section 3)
|-- config.json         program settings (request count, ports, ...)
|-- README.txt          this guide
|-- TESTS-REPORT.txt    test and validation report
|-- source\             complete project source code (Go)
\-- Data\               created automatically
    |-- Tor\            TOR data (torrc, cache, control cookie)
    \-- torproxy.log    full program log

If config.json does not exist, the program creates it with default
settings on first run. If tor.exe is not found, you get a clear
error message and the program does not continue (see the
"TROUBLESHOOTING" section).

====================================================================
3) PREREQUISITE: PLACING tor.exe
====================================================================
The program needs the tor.exe file; copy it next to TorProxy.exe:

  1. Go to https://www.torproject.org/download/download/
  2. Download the "Tor Expert Bundle" for Windows.
  3. Inside the bundle, copy tor.exe (in the Tor folder) next to
     TorProxy.exe.

TOR setup is done entirely by the program; no manual installation or
configuration is required. TorProxy generates the torrc file itself,
binds the ControlPort and internal SocksPort to 127.0.0.1 only,
authenticates with a secure cookie, waits for full Bootstrap
completion, and automatically restarts TOR if it exits.

Note: always obtain tor.exe from the official torproject.org site.

====================================================================
4) RUNNING
====================================================================
1. Run TorProxy.exe (double-click or from the command line).
2. Wait for the "SOCKS5 proxy ready" and "HTTP proxy ready" messages.
   No request is accepted until Bootstrap completes (usually 10
   seconds to 3 minutes depending on connection speed).
3. In any application that supports SOCKS5 or HTTP proxy, set
   127.0.0.1:9050 (SOCKS5) or 127.0.0.1:8080 (HTTP).
4. The console screen shows live status (section 8).
5. To exit: Ctrl+C. When the program closes, tor.exe is closed
   automatically too (via the Windows Job Object) and no orphan
   process remains.

Quick usage examples:

  curl --socks5-hostname 127.0.0.1:9050 http://checkip.amazonaws.com
  curl -x http://127.0.0.1:8080 https://api.ipify.org

  PowerShell:
    Invoke-WebRequest -Proxy http://127.0.0.1:8080 https://api.ipify.org

  Firefox: Settings -> Network Settings -> Manual proxy:
    HTTP Proxy: 127.0.0.1  Port 8080
    or SOCKS Host: 127.0.0.1  Port 9050  (+ enable "Proxy DNS when
    using SOCKS v5")

  Python (requests):
    proxies = {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}

Note: if Windows SmartScreen shows a warning, click "More info ->
Run anyway" (this file has no commercial digital signature).

====================================================================
5) config.json SETTINGS
====================================================================
All settings are read from config.json without recompiling (restart
the program after changing it). If you remove a key, the default
value is used.

  socks5_listen              SOCKS5 proxy address (default 127.0.0.1:9050)
  http_listen                HTTP proxy address (default 127.0.0.1:8080)
  requests_per_identity      number of requests before identity rotation
                             (default 20; e.g. 5 or 10 or 50 or 100)
  tor_socks_port             TOR's internal SOCKS port (default 19050;
                             bound to 127.0.0.1 only) - must differ from
                             the two proxy ports above
  tor_control_port           internal ControlPort (default 19051; bound
                             to 127.0.0.1 only) - must be unique
  tor_binary                 path to tor.exe; leave empty to auto-search
                             next to the program and in Data\Tor
  tor_data_dir               TOR data folder (default Data\Tor)
  tor_extra_config           extra raw lines appended to the generated
                             torrc (advanced users; bridges and censorship
                             settings belong into the "censorship" block
                             below, not here)
  tor_bootstrap_timeout_sec  maximum bootstrap wait (default 240)
  tor_dial_timeout_sec       maximum wait for establishing a connection
                             through TOR (default 60)
  newnym_min_interval_sec    minimum interval between NEWNYM signals
                             (default 10; TOR itself enforces ~10 seconds)
  ip_verify_timeout_sec      deadline for verifying the real IP change
                             after NEWNYM (default 90)
  rotation_gate_wait_sec     maximum time new requests are held during
                             identity rotation (default 30; after that
                             the request is released)
  ip_check_timeout_sec       timeout of each IP check service (default 10)
  ip_refresh_sec             exit-IP display refresh interval (default 60;
                             0 = disabled)
  ip_check_urls              IP-echo services queried through TOR
                             (tried in order)
  reject_private_targets     reject requests to local/private targets
                             (default true; anti-leak policy)
  log_level                  log level: debug / info / warn / error
  log_file                   log file path (default Data\torproxy.log)
  ui_refresh_sec             status panel refresh interval (default 2;
                             0 = plain log mode instead of the panel)
  ui_log_lines               number of live log lines shown in the status
                             panel (default 16; 0 hides the log section)
  log_echo_console           true (default) = print every log line live to
                             the console from the very first moment (banner,
                             config load, connection timeline, all TOR
                             notices, rotations) plus a compact periodic
                             status line - like tail -f of the log file.
                             false = full-screen status panel with a live
                             log window (ui_log_lines rows)

Example: change the request count to 50:
  "requests_per_identity": 50

Example: change the HTTP proxy port:
  "http_listen": "127.0.0.1:8888"

The "censorship" block (same config.json) configures bridges, pluggable
transports, firewall port restrictions, preferred exit countries and
timeouts for heavily censored or very slow networks - see section 11 for
the complete guide:

  "censorship": {
    "use_bridges": true,
    "bridges_file": "bridges.txt",
    "transport_plugins": { "obfs4": "TransportPlugins/lyrebird.exe" },
    "preferred_exit_countries": ["NL", "DE"],
    "strict_exit_countries": false,
    "circuit_build_timeout_sec": 180,
    "socks_timeout_sec": 300
  }

====================================================================
6) EXACT DEFINITION OF A "REQUEST" AND HOW COUNTING WORKS
====================================================================
A request means one logical request, not TCP packets:

  - HTTP Proxy  -> the moment the complete request headers are received
    (for HTTPS, the CONNECT itself counts as one request).
  - SOCKS5      -> the moment the CONNECT request is complete and the
    target has been received and validated.

Rules:
  - Every request is counted exactly once, in one central shared
    counter (protected by a mutex); concurrent requests never cause a
    race condition (proven by running the tests with go test -race).
  - A long-lived connection (open tunnel) is counted only once and
    never blocks identity rotation.
  - During identity rotation, new requests are held for at most
    rotation_gate_wait_sec and are then released (no request is
    deadlocked or lost).
  - If rotation fails (e.g. TOR rate limit), the counter is left
    untouched and a retry is scheduled automatically, so no rotation
    cycle is lost. The counter restarts from zero only after verified
    success.
  - Failed requests (e.g. when TOR is unavailable) are counted too,
    because they entered the system.

====================================================================
7) EXIT IDENTITY ROTATION (NEWNYM) AND IMPORTANT NOTES
====================================================================
Complete steps of every identity rotation:

  1. Sample the current exit IP through TOR (for a meaningful
     comparison).
  2. Respect the NEWNYM rate limit (~10 seconds in TOR itself); wait
     if needed, and automatically retry on errors such as
     "512 Excessive NEWNYM requests".
  3. Send SIGNAL NEWNYM on the ControlPort (127.0.0.1 only) with
     Cookie authentication.
  4. Close idle circuits (no active streams). This step is essential
     because NEWNYM alone cannot stop a new connection from reusing a
     previously built "clean" circuit; closing circuits forces the
     next connection onto a fresh circuit. Circuits carrying active
     traffic are not closed, so long downloads are not interrupted.
  5. Actually verify the new IP: query IP-echo services through TOR
     several times until an IP different from the sample is returned.
     NOTE: As documented by TOR, NEWNYM does not necessarily mean a
     different IP; therefore no "success" is reported until the new
     IP is verified.
  6. After verification: the counter restarts from zero, idle HTTP
     proxy connections are closed, and the status panel is refreshed.

Important note: NEWNYM has no effect on already-open connections; they
continue on the old circuit until they end naturally. The new identity
applies to NEW connections. If you want to work with the new IP right
away, open a new connection/request.

====================================================================
8) CONSOLE UI
====================================================================
The console displays a complete status panel every 2 seconds:

  - TOR status (bootstrapping, ready, disconnected, restart count)
  - SOCKS5 and HTTP proxy status
  - Total request count + SOCKS5/HTTP breakdown
  - Current cycle counter and requests remaining until rotation
  - Rotation status (IDLE / ROTATING / RETRY PENDING)
  - Current and previous exit IP + time of last check
  - Time of the last successful rotation and the result of the last attempt
  - Error count and the last error
  - A live log window: the most recent log lines (ui_log_lines, default
    16) with TOR messages, rotation steps, warnings and errors

If the output is not a terminal (e.g. redirected), a plain log is
printed instead of the panel.

Streaming log mode ("log_echo_console": true - the DEFAULT since
v1.0.2): prints EVERY log line to the console the moment it happens,
from the very first moment of the program: banner, config load, torrc
generation, the effective TOR connection plan, TOR's own notices
(Opening ... listener, Bootstrapped N%, ...), a "still waiting for TOR
bootstrap" heartbeat every 30 seconds on slow connections, NEWNYM
rotation steps, every warning/error - plus a compact one-line status
summary every few seconds. The console shows the same lines that go
into Data\torproxy.log. Set it to false to get the full-screen status
panel instead.

====================================================================
9) SECURITY AND TRAFFIC-LEAK PREVENTION
====================================================================
  - All requests from both proxies are sent only through TOR's
    internal port (127.0.0.1); there is no direct route and no
    fallback without TOR.
  - If TOR goes down, requests fail with a clear error and never fall
    back to a direct connection.
  - The ControlPort listens on 127.0.0.1 only and is protected with
    Cookie Authentication (the control_auth_cookie file).
  - Hostnames are passed to TOR without local resolution, so no DNS
    request leaks outside TOR.
  - Revealing headers (X-Forwarded-For, Via, Forwarded and Proxy-*)
    are stripped before forwarding.
  - Requests to local/private destinations (127.0.0.1, 192.168.x, ...)
    are rejected by default (reject_private_targets) and are not
    counted.
  - UDP is not supported (TOR itself has no UDP); SOCKS5 accepts only
    CONNECT, and BIND/UDP ASSOCIATE are rejected with the standard
    error code.
  - tor.exe runs as a child process inside a Windows Job Object; when
    TorProxy exits or crashes, tor.exe is closed too and no orphan
    process remains. On the next run, if a previous TOR is still
    alive, the program identifies it via the control cookie and
    "adopts" it so two TOR instances never run at the same time.

====================================================================
10) TROUBLESHOOTING
====================================================================
 Message: TOR executable not found
   -> Copy tor.exe next to TorProxy.exe, or set tor_binary in
      config.json to its full path.

 Message: cannot listen on 127.0.0.1:9050 ... address already in use
   -> Another program or service occupies this port (for example
      another TOR you started yourself). Close it or change the port
      in config.json.

 Message: TOR did not become ready within ... (state: BOOTSTRAPPING)
   -> The internet is down or the network is restricted (e.g.
      censorship). The program keeps retrying and logs a heartbeat
      with the current bootstrap phase every 30 seconds. For censored
      networks use the "censorship" block (bridges, ports, timeouts)
      - see section 11.

 Error: TOR could not connect to ...: general SOCKS server failure
   -> The destination is not reachable from the TOR network or the
      circuit was still being built; repeat the request.

 Message: identity rotation failed: exit IP did not change ...
   -> The TOR network is congested or the ip_check_urls services do
      not answer through the current exits; the program retries
      automatically and the counter is preserved.

 If the exit-IP status stays "unknown":
   -> Replace one of the ip_check_urls addresses with another service.

 The full log is in Data\torproxy.log (set log_level to debug for
 troubleshooting).

 Note (v1.0.1): TorProxy re-reads the control-auth cookie before every
 authentication. If you ever see TOR log "Got mismatched authentication
 cookie" repeatedly, update to this version - older releases cached a
 stale cookie after a TOR restart.

 Note (v1.0.3): preferred exit countries need TOR's geoip/geoip6
   files (they map relay IPs to countries). The TorProxy ZIP ships
   both files next to TorProxy.exe; TorProxy also auto-detects them
   next to tor.exe and in the "Data" folder of the Tor Expert Bundle.
   If none can be found, TorProxy deliberately does NOT activate the
   exit-country preference (TOR would otherwise stall during
   bootstrap forever) - it logs a clear warning and connects without
   the preference until geoip/geoip6 are placed next to
   TorProxy.exe.

====================================================================
11) CONNECTING FROM HEAVILY CENSORED NETWORKS
====================================================================
If the server is behind heavy internet censorship (TOR relays blocked,
DPI filtering, only a few open ports, very slow connections), the
"censorship" block of config.json contains everything needed - no
manual torrc editing:

  "censorship": {
    "use_bridges": true,                      connect through bridges
    "bridges": [],                            bridge lines inline (optional)
    "bridges_file": "bridges.txt",            one bridge line per file line,
                                              '#' comments allowed (optional)
    "transport_plugins": {                    pluggable transport executables,
      "obfs4": "TransportPlugins/lyrebird.exe"   keyed by transport name
    },
    "fascist_firewall": false,                only ports 80/443 may go out
    "reachable_addresses": [],                custom allowed ports, e.g. "*:443"
    "preferred_exit_countries": ["NL","DE"],  prefer these exit countries
    "strict_exit_countries": false,           true = ONLY these countries
    "geoip_file": "",                         geoip files ship with the ZIP,
    "geoip6_file": "",                        auto-detected (TorProxy folder,
                                              tor.exe folder, bundle Data/)
    "circuit_build_timeout_sec": 180,         0 = TOR default (60 s)
    "socks_timeout_sec": 300                  0 = TOR default (120 s)
  }

How to get bridges:
  - https://bridges.torproject.org (choose "obfs4"), or
  - email bridges@torproject.org from a Gmail account, or
  - copy the built-in bridge list from Tor Browser.
  Put the bridge lines into bridges.txt (one per line, exactly as
  given, including the "obfs4" prefix) and set "bridges_file".

Where the transport executables come from:
  The Tor Expert Bundle ships them in Tor\pluggable_transports\
  (lyrebird.exe for obfs4, conjure-client.exe). TorProxy finds them
  there automatically, so "transport_plugins" is only needed when
  you keep the executables somewhere else. Alternative source:
  Tor Browser\Browser\TorBrowser\Tor\PluggableTransports\
  (lyrebird.exe, obfs4proxy.exe, snowflake-client.exe).
  Vanilla bridges (plain IP:port lines without an "obfs4"/"snowflake"
  prefix) need no plugin at all.

Recommended starting points for very slow / heavily filtered networks:
  - use_bridges: true with 3-4 obfs4 bridges
  - fascist_firewall: false - unless the network really blocks every
    port except 80/443, then set it true
  - preferred_exit_countries: ["NL", "DE"] - usually the fastest exits
    (works out of the box: the geoip/geoip6 files ship with the ZIP)
  - circuit_build_timeout_sec: 180 and socks_timeout_sec: 300 on slow
    connections so circuits are not abandoned too early
  - preferred_exit_countries: ["NL","DE"] (fast European exits; this
    is a preference - other countries remain available when the
    listed ones are offline)
  - circuit_build_timeout_sec: 180 and socks_timeout_sec: 300
  - tor_bootstrap_timeout_sec: 600 (the program keeps retrying
    anyway, but a longer window gives TOR more time per attempt)

Validation and visibility:
  - All censorship settings are validated at startup: a missing
    plugin executable, a bridge without its transport plugin or an
    empty bridges configuration fails fast with a precise error
    message BEFORE TOR is started.
  - The effective connection plan is logged at startup
    ("TOR connection plan: ...").
  - The full TOR connection timeline streams live to the console
    (section 8), so every bootstrap phase stays visible even when
    connecting takes minutes.

====================================================================
12) REBUILDING THE EXECUTABLE FROM SOURCE (OPTIONAL)
====================================================================
The complete source is in the source\ folder and uses only the Go
standard library (no external dependencies):

  cd source
  go build -trimpath -ldflags "-s -w" -o ../TorProxy.exe .

To build the Windows binary from Linux/macOS:
  GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o ../TorProxy.exe .

Running the tests:
  go test -race ./...

====================================================================
QUICK-START SUMMARY
====================================================================
  1) Put tor.exe next to TorProxy.exe (keep the geoip/geoip6 files
     that ship with the ZIP in the same folder).
  2) Run TorProxy.exe and wait for "proxy ready".
  3) In your software: SOCKS5 -> 127.0.0.1:9050 or HTTP -> 127.0.0.1:8080
  4) After every 20 requests (configurable), the exit IP changes
     automatically, with real verification.
