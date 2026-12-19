package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// RotationState is the state of the identity rotation machinery.
type RotationState int

const (
	RotIdle         RotationState = iota // waiting for the counter to fill up
	RotRotating                          // NEWNYM + IP verification in progress
	RotPendingRetry                      // rotation failed; counter preserved; retry scheduled
)

func (s RotationState) String() string {
	switch s {
	case RotRotating:
		return "ROTATING"
	case RotPendingRetry:
		return "RETRY PENDING"
	default:
		return "IDLE"
	}
}

// IdentitySnapshot is a consistent copy of all counters/status for the UI.
type IdentitySnapshot struct {
	State          RotationState
	Count          int
	Limit          int
	Total          uint64
	SocksRequests  uint64
	HTTPRequests   uint64
	CurrentIP      string
	PreviousIP     string
	IPCheckedAt    time.Time
	Changes        uint64
	LastSuccess    time.Time
	LastResult     string
	LastFailReason string
	Failures       int
	LastNewnym     time.Time
}

// torControlProvider abstracts the TOR control channel (implemented by
// TorManager; faked in tests).
type torControlProvider interface {
	ControlConn() (*ControlConn, error)
}

// IdentityManager owns the CENTRAL request counter shared by both proxies
// and the whole NEWNYM rotation logic.
//
// Counting rules (per project spec):
//   - Every accepted logical request (one SOCKS5 CONNECT with destination
//     received / one complete HTTP request incl. CONNECT) increments the
//     shared counter exactly once, protected by a mutex -> race-free even
//     with many concurrent clients.
//   - When the counter reaches the limit, exactly one rotation starts
//     (single-flight via the state machine).
//   - While an active rotation is in progress, new requests are held for at
//     most rotation_gate_wait_sec (controlled handling), then released.
//   - If NEWNYM fails (e.g. TOR's ~10s rate limit), the counter is NOT reset
//     and a retry is scheduled - no request or cycle is ever lost.
//   - Only after the exit IP is verified to be different does the counter
//     reset to zero (NEWNYM alone is not treated as proof of a new IP).
type IdentityManager struct {
	cfg  *Config
	log  *Logger
	tor  torControlProvider
	ip   *IPChecker
	onOK func() // optional hook (close idle proxy connections)

	mu             sync.Mutex
	state          RotationState
	count          int // requests since last successful identity change
	total          uint64
	socksReqs      uint64
	httpReqs       uint64
	lastNewnym     time.Time
	lastSuccess    time.Time
	lastResult     string
	lastFailReason string
	failures       int
	currentIP      string
	previousIP     string
	ipCheckedAt    time.Time
	changes        uint64

	retryTimer *time.Timer
	stopCh     chan struct{}
	stopOnce   sync.Once
}

func NewIdentityManager(cfg *Config, log *Logger, tor torControlProvider, ip *IPChecker, onOK func()) *IdentityManager {
	if onOK == nil {
		onOK = func() {}
	}
	return &IdentityManager{
		cfg: cfg, log: log, tor: tor, ip: ip, onOK: onOK,
		lastResult: "-",
		stopCh:     make(chan struct{}),
	}
}

// SetOnRotationSuccess registers a callback executed after each verified
// identity change.
func (im *IdentityManager) SetOnRotationSuccess(fn func()) {
	im.mu.Lock()
	im.onOK = fn
	im.mu.Unlock()
}

// OnRequest records exactly one logical request. Called once per request by
// both proxy servers.
func (im *IdentityManager) OnRequest(kind string) {
	im.mu.Lock()
	im.count++
	im.total++
	switch kind {
	case "socks5":
		im.socksReqs++
	case "http":
		im.httpReqs++
	}
	trigger := im.count >= im.cfg.RequestsPerIdentity && im.state == RotIdle
	if trigger {
		im.state = RotRotating // claim the rotation synchronously: single-flight
	}
	im.mu.Unlock()

	if trigger {
		im.log.Info("identity", "limit of %d requests reached - rotating TOR identity", im.cfg.RequestsPerIdentity)
		go im.runRotation()
	}
}

// WaitWhileRotating briefly holds a request while an identity change is in
// progress (controlled handling of requests during rotation). It never
// blocks longer than maxWait, so clients can never deadlock.
func (im *IdentityManager) WaitWhileRotating(maxWait time.Duration) {
	if maxWait <= 0 {
		return
	}
	deadline := time.Now().Add(maxWait)
	for {
		im.mu.Lock()
		st := im.state
		im.mu.Unlock()
		if st != RotRotating {
			return
		}
		if time.Now().After(deadline) {
			im.log.Warn("identity", "rotation still in progress after %s - letting request through", maxWait)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (im *IdentityManager) stopped() bool {
	select {
	case <-im.stopCh:
		return true
	default:
		return false
	}
}

func (im *IdentityManager) sleepCancellable(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-im.stopCh:
		return false
	case <-t.C:
		return true
	}
}

// RetryPause is the pause between NEWNYM attempts. TOR rate-limits NEWNYM to
// roughly one per 10 seconds, so anything below 1s would just spam errors.
func (im *IdentityManager) retryPause() time.Duration {
	p := time.Duration(im.cfg.NewnymMinIntervalSec) * time.Second
	if p < time.Second {
		p = time.Second
	}
	return p
}

func (im *IdentityManager) sendNewnym() error {
	conn, err := im.tor.ControlConn()
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Signal("NEWNYM")
}

// closeIdleClientCircuits closes clean (stream-less) general-purpose client
// circuits. NEWNYM alone does NOT prevent a new connection from riding an
// existing *clean* circuit - which still exits through the OLD identity.
// Closing idle circuits forces TOR to build fresh circuits for the next
// connections, so the new exit takes effect immediately and the verification
// probe is guaranteed to run on a brand-new circuit. Circuits with active
// streams are left untouched so long-running transfers are not killed.
// Best-effort: returns the number of closed circuits.
func (im *IdentityManager) closeIdleClientCircuits() int {
	conn, err := im.tor.ControlConn()
	if err != nil {
		return 0
	}
	defer conn.Close()

	streamCircs := map[string]bool{}
	if v, err := conn.GetInfoMulti("stream-status"); err == nil {
		streamCircs = ParseStreamCircuits(v)
	}
	circs, err := conn.GetInfoMulti("circuit-status")
	if err != nil {
		return 0
	}
	closed := 0
	for id, entry := range ParseCircuitIDs(circs) {
		if streamCircs[id] {
			continue // circuit carries active streams - keep it
		}
		if strings.Contains(entry, "PURPOSE=HS_") || strings.Contains(entry, "PURPOSE=REND") ||
			strings.Contains(entry, "PURPOSE=INTRO") || strings.Contains(entry, "PURPOSE=TESTING") ||
			strings.Contains(entry, "PURPOSE=MEASURE") || strings.Contains(entry, "PURPOSE=CONTROLLER") {
			continue // tor-internal circuits
		}
		if err := conn.CloseCircuit(id); err == nil {
			closed++
		}
	}
	return closed
}

// probeIP reads the current exit IP through TOR (fresh connection each time).
func (im *IdentityManager) probeIP() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(im.cfg.IPCheckTimeoutSec)*time.Second)
	defer cancel()
	return im.ip.CurrentIP(ctx)
}

// runRotation performs one full identity change:
//
//  1. capture a pre-rotation exit IP sample (what a fresh connection gets NOW)
//  2. wait for TOR's NEWNYM rate-limit window
//  3. send SIGNAL NEWNYM (retry on failures until the verify deadline)
//  4. verify the exit IP ACTUALLY changed: idle circuits are closed so every
//     probe rides a brand-new circuit, then compared against the pre-rotation
//     sample - NEWNYM alone is not treated as proof of a new IP
//  5. on verified success: reset the shared counter to zero
//
// On any failure the counter is preserved and a retry is scheduled.
func (im *IdentityManager) runRotation() {
	start := time.Now()
	verifyTimeout := time.Duration(im.cfg.IPVerifyTimeoutSec) * time.Second
	retryPause := im.retryPause()

	// Phase 1: capture the pre-rotation exit sample (no circuit closing - we
	// want the exact exit a user connection would currently get).
	oldIP := ""
	if ip, err := im.probeIP(); err == nil {
		oldIP = ip
		im.storeIP(ip)
	} else {
		oldIP = im.snapshotIP()
		im.log.Debug("identity", "pre-rotation probe failed (%v) - using stored baseline %s", errShort(err), displayIP(oldIP))
	}

	// Phase 2: respect TOR's rate limit for SIGNAL NEWNYM.
	im.mu.Lock()
	last := im.lastNewnym
	im.mu.Unlock()
	if wait := retryPause - time.Since(last); wait > 0 {
		im.log.Debug("identity", "waiting %s before SIGNAL NEWNYM (TOR rate limit)", wait.Truncate(time.Millisecond))
		if !im.sleepCancellable(wait) {
			im.abandonRotation()
			return
		}
	}

	// Phase 3: send SIGNAL NEWNYM, retrying on failures (rate limit, TOR restart, ...).
	nymOK := false
	var nymErr error
	deadline := time.Now().Add(verifyTimeout)
	for !im.stopped() && time.Now().Before(deadline) {
		if err := im.sendNewnym(); err != nil {
			nymErr = err
			im.log.Warn("identity", "SIGNAL NEWNYM failed (%v) - retrying in %s", errShort(err), retryPause)
			if !im.sleepCancellable(retryPause) {
				break
			}
		} else {
			nymOK = true
			im.mu.Lock()
			im.lastNewnym = time.Now()
			im.mu.Unlock()
			im.log.Info("identity", "SIGNAL NEWNYM accepted by TOR (%.1fs into rotation)", time.Since(start).Seconds())
			break
		}
	}
	if !nymOK {
		reason := "could not send SIGNAL NEWNYM"
		if nymErr != nil {
			reason += ": " + errShort(nymErr)
		}
		im.failRotation(reason)
		return
	}

	// Phase 4: verify the exit IP really changed before claiming success.
	im.log.Info("identity", "verifying new exit IP (previous: %s)", displayIP(oldIP))
	var newIP string
	probeEvery := 4 * time.Second
	deadline = time.Now().Add(verifyTimeout)
	for !im.stopped() && time.Now().Before(deadline) {
		if closed := im.closeIdleClientCircuits(); closed > 0 {
			im.log.Debug("identity", "closed %d idle circuit(s) to force a fresh exit", closed)
		}
		ip, err := im.probeIP()
		if err == nil {
			im.storeIP(ip) // also refreshes the visible "current exit IP"
			if oldIP == "" {
				newIP = ip
				im.log.Info("identity", "exit IP fetched: %s (previous IP unknown - accepting as the new identity)", ip)
				break
			}
			if ip != oldIP {
				newIP = ip
				break
			}
			im.log.Debug("identity", "exit IP unchanged (%s) - waiting for the fresh circuit", ip)
		} else {
			im.log.Debug("identity", "exit IP probe failed: %v", errShort(err))
		}
		if !im.sleepCancellable(probeEvery) {
			break
		}
	}
	if newIP == "" {
		if im.stopped() {
			im.abandonRotation()
			return
		}
		im.failRotation(fmt.Sprintf("exit IP did not change within %s after NEWNYM (last known: %s)",
			verifyTimeout, displayIP(oldIP)))
		return
	}

	// Phase 4: verified success - reset the shared counter and record it.
	im.mu.Lock()
	if oldIP != "" {
		im.previousIP = oldIP
	} else if im.previousIP == "" {
		im.previousIP = "unknown"
	}
	im.currentIP = newIP
	im.ipCheckedAt = time.Now()
	im.changes++
	im.lastSuccess = time.Now()
	im.lastResult = "SUCCESS"
	im.lastFailReason = ""
	im.count = 0
	im.state = RotIdle
	onOK := im.onOK
	im.mu.Unlock()

	onOK()
	im.log.Info("identity", "TOR identity changed: %s -> %s (took %.1fs) - counter reset to 0",
		displayIP(oldIP), newIP, time.Since(start).Seconds())
}

// abandonRotation leaves a consistent state when the program shuts down.
func (im *IdentityManager) abandonRotation() {
	im.mu.Lock()
	if im.state == RotRotating {
		im.state = RotPendingRetry
	}
	im.mu.Unlock()
}

// failRotation records the failure, PRESERVES the counter (no cycle lost) and
// schedules an automatic retry.
func (im *IdentityManager) failRotation(reason string) {
	im.mu.Lock()
	im.failures++
	im.lastResult = "FAILED"
	im.lastFailReason = reason
	if im.state == RotRotating {
		im.state = RotPendingRetry
	}
	im.mu.Unlock()
	im.log.Error("identity", "identity rotation failed: %s (counter preserved, retry scheduled)", reason)

	delay := time.Duration(im.cfg.NewnymMinIntervalSec+5) * time.Second
	if delay < 15*time.Second {
		delay = 15 * time.Second
	}
	im.mu.Lock()
	if im.retryTimer != nil {
		im.retryTimer.Stop()
	}
	im.retryTimer = time.AfterFunc(delay, func() {
		im.mu.Lock()
		if im.state != RotPendingRetry || im.stopped() {
			im.mu.Unlock()
			return
		}
		im.state = RotRotating
		im.mu.Unlock()
		im.log.Info("identity", "retrying identity rotation")
		go im.runRotation()
	})
	im.mu.Unlock()
}

func (im *IdentityManager) snapshotIP() string {
	im.mu.Lock()
	defer im.mu.Unlock()
	return im.currentIP
}

func (im *IdentityManager) storeIP(ip string) {
	im.mu.Lock()
	im.currentIP = ip
	im.ipCheckedAt = time.Now()
	im.mu.Unlock()
}

// StartIPRefresher first establishes the baseline exit IP (kept retrying
// until TOR is reachable), then keeps the displayed "current exit IP" fresh
// by probing periodically. Background probes do NOT close circuits and do
// NOT count towards the request counter (they bypass the local proxies).
func (im *IdentityManager) StartIPRefresher() {
	// Baseline: keep probing until the exit IP is known.
	for !im.stopped() {
		ip, err := im.probeIP()
		if err == nil {
			im.storeIP(ip)
			im.log.Info("identity", "current TOR exit IP: %s", ip)
			break
		}
		im.log.Warn("identity", "could not determine the exit IP yet: %v - retrying", errShort(err))
		if !im.sleepCancellable(5 * time.Second) {
			return
		}
	}
	interval := time.Duration(im.cfg.IPRefreshSec) * time.Second
	if interval <= 0 {
		return // background refresh disabled by config
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-im.stopCh:
			return
		case <-ticker.C:
			if ip, err := im.probeIP(); err == nil {
				im.storeIP(ip)
			}
		}
	}
}

// Snapshot returns a consistent copy of all counters and status fields.
func (im *IdentityManager) Snapshot() IdentitySnapshot {
	im.mu.Lock()
	defer im.mu.Unlock()
	return IdentitySnapshot{
		State:          im.state,
		Count:          im.count,
		Limit:          im.cfg.RequestsPerIdentity,
		Total:          im.total,
		SocksRequests:  im.socksReqs,
		HTTPRequests:   im.httpReqs,
		CurrentIP:      im.currentIP,
		PreviousIP:     im.previousIP,
		IPCheckedAt:    im.ipCheckedAt,
		Changes:        im.changes,
		LastSuccess:    im.lastSuccess,
		LastResult:     im.lastResult,
		LastFailReason: im.lastFailReason,
		Failures:       im.failures,
		LastNewnym:     im.lastNewnym,
	}
}

// Stop cancels timers and unblocks all waiting loops (program shutdown).
func (im *IdentityManager) Stop() {
	im.stopOnce.Do(func() { close(im.stopCh) })
	im.mu.Lock()
	if im.retryTimer != nil {
		im.retryTimer.Stop()
	}
	im.mu.Unlock()
}
