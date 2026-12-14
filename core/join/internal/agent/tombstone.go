package agent

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/penapi"
)

// DefaultTombstoneBackoff is the probe backoff sequence after a control-plane
// connection failure (1m -> 5m -> 30m, never a tight loop).
var DefaultTombstoneBackoff = []time.Duration{
	1 * time.Minute,
	5 * time.Minute,
	30 * time.Minute,
}

// IsDeleted reports whether this pen has been confirmed permanently deleted via
// an authoritative pinned-TLS 410 tombstone from its gate.
func (a *Agent) IsDeleted() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.deleted
}

// DeletedCh returns a channel that is closed once this pen has been latched
// into the permanently deleted state via MarkDeleted.
func (a *Agent) DeletedCh() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deletedCh == nil {
		a.deletedCh = make(chan struct{})
		if a.deleted {
			close(a.deletedCh)
		}
	}
	return a.deletedCh
}

// MarkDeleted latches the pen into the permanently deleted state, disables
// proxy traffic and PAC routing for this zone, and shuts down the mesh node
// without removing any local config, login item, or data files.
func (a *Agent) MarkDeleted(since int64) {
	a.mu.Lock()
	already := a.deleted
	a.deleted = true
	if since > 0 {
		a.deletedSince = since
	}
	a.up = false
	a.needsLogin = false
	a.ips = nil
	a.err = "pen was deleted"
	if a.deletedCh == nil {
		a.deletedCh = make(chan struct{})
	}
	if !already {
		close(a.deletedCh)
	}
	a.mu.Unlock()
	if !already {
		a.closeMesh()
	}
}

// NotifyControlFailure wakes the background tombstone monitor immediately when
// a control-plane failure is observed.
func (a *Agent) NotifyControlFailure() {
	if a.controlFailCh == nil {
		return
	}
	select {
	case a.controlFailCh <- struct{}{}:
	default:
	}
}

func (a *Agent) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Agent) backoffFor(attempt int) time.Duration {
	sched := a.TombstoneBackoff
	if len(sched) == 0 {
		sched = DefaultTombstoneBackoff
	}
	if attempt < 0 {
		attempt = 0
	}
	if attempt >= len(sched) {
		return sched[len(sched)-1]
	}
	return sched[attempt]
}

// CheckTombstoneStep inspects the current control-plane state and, only when
// control has failed and the backoff window has elapsed, probes the pen's gate
// over pinned TLS for an authoritative 410 {"state":"deleted"} tombstone.
// It returns true if a network probe was performed.
func (a *Agent) CheckTombstoneStep(ctx context.Context, logger *slog.Logger) bool {
	if a.IsDeleted() || a.Cfg == nil || strings.TrimSpace(a.Cfg.LoginServer) == "" || a.ProbePenStatus == nil {
		return false
	}

	a.mu.Lock()
	startupFailed := a.startupFailed
	enrolled := a.up
	a.mu.Unlock()

	controlFailed := startupFailed
	if !controlFailed && enrolled && a.ControlConnected != nil {
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		connected, ok := a.ControlConnected(pctx)
		cancel()
		if ok && !connected {
			controlFailed = true
		} else if ok && connected {
			a.mu.Lock()
			a.tombstoneInFail = false
			a.tombstoneFailures = 0
			a.tombstoneNextAt = time.Time{}
			a.mu.Unlock()
			return false
		}
	}
	if !controlFailed {
		return false
	}

	now := a.now()
	a.mu.Lock()
	if a.deleted {
		a.mu.Unlock()
		return false
	}
	if !a.tombstoneInFail {
		a.tombstoneInFail = true
		nextAt := now.Add(a.TombstoneInitialDelay)
		// Even if control flaps rapidly up and down, never probe faster than
		// the minimum backoff interval after a prior probe.
		if !a.tombstoneLastAt.IsZero() {
			minNext := a.tombstoneLastAt.Add(a.backoffFor(0))
			if minNext.After(nextAt) {
				nextAt = minNext
			}
		}
		a.tombstoneNextAt = nextAt
	}
	if now.Before(a.tombstoneNextAt) {
		a.mu.Unlock()
		return false
	}
	loginServer := a.Cfg.LoginServer
	controlCA := a.Cfg.ControlCA
	a.mu.Unlock()

	st := a.ProbePenStatus(loginServer, "", controlCA)
	if st.Kind == penapi.PenStatusDeleted {
		a.MarkDeleted(st.Since)
		if logger != nil {
			logger.Info("pen confirmed deleted via pinned-TLS 410 tombstone; proxy and PAC route disabled", "zone", a.Cfg.Zone)
		}
		return true
	}

	// Any non-deleted outcome (200 active, 503 sleeping, 5xx, timeout, DNS
	// error, TLS/pin failure, non-JSON 410) changes nothing and backs off.
	a.mu.Lock()
	if !a.deleted {
		delay := a.backoffFor(a.tombstoneFailures)
		a.tombstoneFailures++
		a.tombstoneLastAt = now
		a.tombstoneNextAt = now.Add(delay)
	}
	a.mu.Unlock()
	return true
}

// RunTombstoneMonitor watches for control-plane disconnects and runs backed-off
// authoritative tombstone probes until ctx is cancelled or the pen is deleted.
func (a *Agent) RunTombstoneMonitor(ctx context.Context, logger *slog.Logger) {
	interval := a.TombstoneCheckInterval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if a.IsDeleted() {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-a.controlFailCh:
			a.CheckTombstoneStep(ctx, logger)
		case <-ticker.C:
			a.CheckTombstoneStep(ctx, logger)
		}
	}
}
