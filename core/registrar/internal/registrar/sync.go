package registrar

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

// ErrSyncCircuitBreaker is returned (wrapped) when syncOnce trips the mass
// device-retirement circuit breaker (drift and/or disappearance from Headscale).
var ErrSyncCircuitBreaker = errors.New("sync circuit breaker tripped")

const syncBreakerAlertRepeat = 5 * time.Minute

// SyncRetirement describes one live device that a Headscale sync pass would
// retire due to key/binding drift or disappearance from Headscale.
type SyncRetirement struct {
	DeviceID int64  `json:"device_id"`
	Member   string `json:"member"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	HSNodeID string `json:"hs_node_id"`
	IPv4     string `json:"ipv4"`
	Reason   string `json:"reason"`
}

// SyncBreakerStatus reports the current state of the sync mass-retirement
// circuit breaker for health checks and operator diagnostics.
type SyncBreakerStatus struct {
	Tripped   bool      `json:"tripped"`
	TrippedAt time.Time `json:"tripped_at,omitempty"`
	Drifted   int       `json:"drifted"`
	Missing   int       `json:"missing"`
	Live      int       `json:"live"`
	TripCount int64     `json:"trip_count"`
	Message   string    `json:"message,omitempty"`
}

// canTriggerInlineSync bounds sequential inline Sync() calls triggered by
// unknown peers when an open device key exists, including across Headscale errors.
func (s *Service) canTriggerInlineSync() bool {
	s.syncMu.Lock()
	last := s.lastSyncAttemptAt
	s.syncMu.Unlock()
	if last.IsZero() {
		return true
	}
	return s.clock().Sub(last) >= InlineSyncCooldown
}

// Sync reconciles Headscale with the ledger and is single-flight: overlapping
// callers share the in-flight pass instead of queuing duplicate Headscale API
// calls. The shared worker runs under the service's shutdown-aware base context
// with a 30s timeout so a disconnecting HTTP caller cannot poison the pass,
// while SIGTERM still cancels cleanly.
//
// Responsibilities and timing:
//   - Enrol newly joined devices (recording HSNodeID, WireGuard NodeKey, and
//     pinned MachineKey), mark their one-time device key used, and push the
//     updated ACL policy: fast interval (SYNC_INTERVAL, default 3s) while an
//     open device key exists, plus cooldown-gated inline Sync on miss.
//   - Retry interrupted Headscale user/node deletions for removed members
//     (including stray tag:server nodes with no Headscale user): fast interval
//     while pending cleanup exists.
//   - Retry any pending policy push after cross-process CLI mutations or
//     transient failures: tracked via SQLite trigger-bumped policy_gen > applied_gen.
//   - Reflect renew_only billing transitions in ACL policy: checked locally on
//     every fast tick and synced immediately on transition.
//   - Backfill missing node_key/machine_key on upgraded rows, update device
//     names/IPs, notice out-of-band headscale CLI deletions, and refresh the
//     display-only presence snapshot: idle interval (SYNC_IDLE_INTERVAL, 30s).
func (s *Service) Sync(ctx context.Context) error {
	s.syncMu.Lock()
	call := s.syncFlight
	if call == nil {
		call = &syncCall{done: make(chan struct{})}
		s.syncFlight = call
		started := s.startBackground(func() {
			t0 := time.Now()
			workCtx, cancel := context.WithTimeout(s.baseContext(), syncFlightTimeout)
			defer cancel()
			renewOnly, err := s.syncOnce(workCtx)
			s.stats.Sync.Record(err == nil, time.Since(t0))
			ts := s.clock()
			s.syncMu.Lock()
			call.err = err
			s.lastSyncAttemptAt = ts
			if err == nil {
				s.lastSyncAt = ts
				s.lastRenewOnly = renewOnly
				s.syncedOnce = true
			}
			close(call.done)
			s.syncFlight = nil
			s.syncMu.Unlock()
		})
		if !started {
			s.syncFlight = nil
			s.syncMu.Unlock()
			return context.Canceled
		}
	}
	s.syncMu.Unlock()

	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) LastSyncAt() time.Time {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	return s.lastSyncAt
}

// SyncBreakerStatus returns a snapshot of the mass-retirement circuit breaker state.
func (s *Service) SyncBreakerStatus() SyncBreakerStatus {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	return s.syncBreaker
}

// NeedsFastSync reports (using only local SQLite and billing file state, zero
// Headscale calls) whether background reconciliation should run on the fast
// polling interval rather than backing off to the idle interval.
func (s *Service) NeedsFastSync() bool {
	s.syncMu.Lock()
	synced := s.syncedOnce
	prevRenew := s.lastRenewOnly
	tripped := s.syncBreaker.Tripped
	s.syncMu.Unlock()
	if !synced || tripped || s.IsRenewOnly() != prevRenew {
		return true
	}
	if pGen, aGen, err := s.st.PolicyGenerations(); err != nil || pGen > aGen {
		return true
	}
	if open, err := s.st.HasOpenDeviceKeys(); err != nil || open {
		return true
	}
	if pending, err := s.st.HasPendingMemberCleanup(); err != nil || pending {
		return true
	}
	pendingIDs, err := s.st.PendingDeviceDeleteIDs()
	if err != nil {
		return true
	}
	if len(pendingIDs) > 0 {
		s.deferredDelMu.Lock()
		defer s.deferredDelMu.Unlock()
		for _, id := range pendingIDs {
			if !s.deferredPendingDel[id] {
				return true
			}
		}
	}
	return false
}

// detectSyncDrift checks all live devices for machine_key or owner/tag binding
// drift before any database writes happen, powering the mass-retirement circuit
// breaker in syncOnce.
func detectSyncDrift(nodes []headscale.Node, byNode map[string]*store.Device, members map[int64]*store.Member) map[string]string {
	driftReasons := map[string]string{}
	for _, n := range nodes {
		if n.HasTag("tag:infra") {
			continue
		}
		d, ok := byNode[n.ID]
		if !ok {
			continue
		}
		m := members[d.MemberID]
		if m != nil && m.Status == "removed" {
			continue
		}
		dMachKey, dHasMK := canonicalMachineKey(d.MachineKey)
		nMachKey, nHasMK := canonicalMachineKey(n.MachineKey)
		if dHasMK {
			if nHasMK && nMachKey != dMachKey {
				driftReasons[n.ID] = "machine_key changed"
			} else if nHasMK && m != nil && !nodeMatchesBinding(m, d, &n) {
				driftReasons[n.ID] = "owner/tag binding changed"
			}
		} else if d.MachineKey == "" && nHasMK && m != nil && !nodeMatchesBinding(m, d, &n) {
			driftReasons[n.ID] = "owner/tag binding mismatch"
		}
	}
	return driftReasons
}

// detectSyncRetirements computes every live device that the current sync pass
// would retire — either for key/binding drift or because it disappeared from
// Headscale — before any database or Headscale writes happen.
func detectSyncRetirements(
	nodes []headscale.Node,
	live []*store.Device,
	byNode map[string]*store.Device,
	members map[int64]*store.Member,
) (driftReasons map[string]string, missingReasons map[string]string, retirements []SyncRetirement) {
	driftReasons = detectSyncDrift(nodes, byNode, members)

	seenNonInfra := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if n.HasTag("tag:infra") {
			continue
		}
		seenNonInfra[n.ID] = true
	}

	missingReasons = map[string]string{}
	for _, d := range live {
		m := members[d.MemberID]
		if m != nil && m.Status == "removed" {
			continue
		}
		if reason, drifted := driftReasons[d.HSNodeID]; drifted {
			retirements = append(retirements, SyncRetirement{
				DeviceID: d.ID,
				Member:   d.Member,
				Name:     d.Name,
				Kind:     d.Kind,
				HSNodeID: d.HSNodeID,
				IPv4:     d.IPv4,
				Reason:   reason,
			})
			continue
		}
		if !seenNonInfra[d.HSNodeID] {
			const missingReason = "no longer in headscale"
			missingReasons[d.HSNodeID] = missingReason
			retirements = append(retirements, SyncRetirement{
				DeviceID: d.ID,
				Member:   d.Member,
				Name:     d.Name,
				Kind:     d.Kind,
				HSNodeID: d.HSNodeID,
				IPv4:     d.IPv4,
				Reason:   missingReason,
			})
		}
	}
	sort.Slice(retirements, func(i, j int) bool {
		return retirements[i].DeviceID < retirements[j].DeviceID
	})
	return driftReasons, missingReasons, retirements
}

func (s *Service) recordSyncBreakerTrip(drifted, missing, live int, msg string) (shouldAudit, shouldAlert bool) {
	now := s.clock()
	sig := fmt.Sprintf("%d:%d:%d", drifted, missing, live)
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if !s.syncBreaker.Tripped {
		s.syncBreaker.Tripped = true
		s.syncBreaker.TrippedAt = now
		shouldAudit = true
		shouldAlert = true
	} else {
		if sig != s.syncBreakerLastAuditSig {
			shouldAudit = true
			shouldAlert = true
		} else if now.Sub(s.syncBreakerLastAlertAt) >= syncBreakerAlertRepeat {
			shouldAlert = true
		}
	}
	s.syncBreaker.Drifted = drifted
	s.syncBreaker.Missing = missing
	s.syncBreaker.Live = live
	s.syncBreaker.TripCount++
	s.syncBreaker.Message = msg
	if shouldAudit {
		s.syncBreakerLastAuditSig = sig
	}
	if shouldAlert {
		s.syncBreakerLastAlertAt = now
	}
	return shouldAudit, shouldAlert
}

func (s *Service) clearSyncBreaker() {
	s.syncMu.Lock()
	s.syncBreaker.Tripped = false
	s.syncBreaker.TrippedAt = time.Time{}
	s.syncBreaker.Drifted = 0
	s.syncBreaker.Missing = 0
	s.syncBreaker.Live = 0
	s.syncBreaker.Message = ""
	s.syncBreakerLastAuditSig = ""
	s.syncBreakerLastAlertAt = time.Time{}
	s.syncMu.Unlock()
}

func formatRetirementAuditDetail(retirements []SyncRetirement) string {
	const maxListed = 20
	n := min(len(retirements), maxListed)
	parts := make([]string, 0, n+1)
	for _, r := range retirements[:n] {
		parts = append(parts, fmt.Sprintf("%s/%s#%d(%s)", r.Member, r.Name, r.DeviceID, r.Reason))
	}
	if len(retirements) > maxListed {
		parts = append(parts, fmt.Sprintf("+%d more", len(retirements)-maxListed))
	}
	return strings.Join(parts, ", ")
}

// PlanSyncRetirements inspects Headscale and the SQLite ledger without writing
// anything and returns the sorted list of live devices that a sync pass would
// retire due to drift or disappearance from Headscale.
func (s *Service) PlanSyncRetirements(ctx context.Context) ([]SyncRetirement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nodes, err := s.hs.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	live, err := s.st.LiveDevices()
	if err != nil {
		return nil, err
	}
	byNode := make(map[string]*store.Device, len(live))
	for _, d := range live {
		byNode[d.HSNodeID] = d
	}
	allMembers, err := s.st.Members()
	if err != nil {
		return nil, err
	}
	members := make(map[int64]*store.Member, len(allMembers))
	for _, m := range allMembers {
		members[m.ID] = m
	}
	_, _, retirements := detectSyncRetirements(nodes, live, byNode, members)
	return retirements, nil
}

// SyncAcceptDrift runs a CLI-only operator override of the mass-retirement
// circuit breaker. Every device that would be retired on the fresh
// Headscale snapshot must appear in approved with the exact same reason; if
// the retirement set grew or changed since confirmation, it fails closed and
// retires none.
func (s *Service) SyncAcceptDrift(ctx context.Context, actor Actor, approved []SyncRetirement) (int, error) {
	if !actor.CLI {
		return 0, &Error{Kind: KindForbidden, Msg: "sync --accept-drift is CLI-only"}
	}
	approvedMap := make(map[int64]string, len(approved))
	for _, r := range approved {
		approvedMap[r.DeviceID] = r.Reason
	}
	renewOnly, retired, err := s.syncOnceWithApproval(ctx, approvedMap, actor)
	ts := s.clock()
	s.syncMu.Lock()
	s.lastSyncAttemptAt = ts
	if err == nil {
		s.lastSyncAt = ts
		s.lastRenewOnly = renewOnly
		s.syncedOnce = true
	}
	s.syncMu.Unlock()
	if err != nil {
		return 0, err
	}
	return retired, nil
}

func (s *Service) syncOnce(ctx context.Context) (bool, error) {
	renewOnly, _, err := s.syncOnceWithApproval(ctx, nil, Actor{})
	return renewOnly, err
}

func (s *Service) syncOnceWithApproval(ctx context.Context, approved map[int64]string, actor Actor) (bool, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	logger := s.loggerOrDefault()

	nodes, err := s.hs.Nodes(ctx)
	if err != nil {
		return false, 0, err
	}
	keys, err := s.st.PendingDeviceKeys(s.clock().Unix() - 86400)
	if err != nil {
		return false, 0, err
	}
	live, err := s.st.LiveDevices()
	if err != nil {
		return false, 0, err
	}
	byNode := make(map[string]*store.Device, len(live))
	for _, d := range live {
		byNode[d.HSNodeID] = d
	}
	allMembers, err := s.st.Members()
	if err != nil {
		return false, 0, err
	}
	members := make(map[int64]*store.Member, len(allMembers))
	for _, m := range allMembers {
		members[m.ID] = m
	}

	// Phase 1: pre-check drift AND missing ("no longer in headscale") devices
	// across all live nodes BEFORE making any DB or Headscale writes. If more
	// than one live device would be retired in a single pass, trip the circuit
	// breaker and retire NONE so a serialization change, DB restore, or
	// truncated Headscale node list can never wipe out a pen.
	driftReasons, missingReasons, retirements := detectSyncRetirements(nodes, live, byNode, members)
	if approved == nil {
		if len(retirements) > 1 {
			msg := fmt.Sprintf("%d of %d live devices would be retired (drifted=%d missing=%d); refusing mass retirement (run 'registrar sync --accept-drift' to override)",
				len(retirements), len(live), len(driftReasons), len(missingReasons))
			shouldAudit, shouldAlert := s.recordSyncBreakerTrip(len(driftReasons), len(missingReasons), len(live), msg)
			if shouldAlert {
				logger.Error("sync: ALERT circuit breaker tripped; retiring none",
					"drifted", len(driftReasons), "missing", len(missingReasons), "live", len(live))
			}
			if shouldAudit {
				s.st.Audit("registrar", "sync.drift_breaker", fmt.Sprintf("%d/%d", len(retirements), len(live)),
					fmt.Sprintf("refusing mass device retirement (drifted=%d missing=%d)", len(driftReasons), len(missingReasons)))
			}
			return false, 0, fmt.Errorf("%w: %s", ErrSyncCircuitBreaker, msg)
		}
	} else {
		for _, r := range retirements {
			wantReason, ok := approved[r.DeviceID]
			if !ok || wantReason != r.Reason {
				return false, 0, fmt.Errorf("sync accept-drift aborted: retirement set changed since confirmation (unexpected %s/%s#%d: %s); retiring none",
					r.Member, r.Name, r.DeviceID, r.Reason)
			}
		}
		if len(retirements) > 0 {
			logger.Warn("sync: operator accepted mass retirement override",
				"actor", actor.String(), "drifted", len(driftReasons), "missing", len(missingReasons), "live", len(live))
			s.st.AuditWithUID(actor.String(), actor.UID(), "sync.accept_drift", fmt.Sprintf("%d/%d", len(retirements), len(live)),
				formatRetirementAuditDetail(retirements))
		}
	}

	// Only update the display presence cache once Phase 1 confirms this Nodes()
	// snapshot is not an empty/truncated or mass-drifted response.
	s.setPresence(nodes)

	hsByID := make(map[string]headscale.Node, len(nodes))
	for _, n := range nodes {
		hsByID[n.ID] = n
	}

	// Phase 2: drain durable pending self-deletes.
	pendingDelByNode, err := s.reconcilePendingDeletes(ctx, hsByID, byNode)
	if err != nil {
		return false, 0, err
	}

	// Phase 3: reconcile live Headscale nodes (update existing, retire drifted, enroll new).
	seen := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if n.HasTag("tag:infra") {
			continue
		}
		seen[n.ID] = true
		if pendingDelByNode[n.ID] {
			continue
		}
		v4, v6 := splitIPs(n.IPAddresses)
		name := n.GivenName
		if name == "" {
			name = n.Name
		}
		nNodeKey, nHasNK := canonicalNodeKey(n.NodeKey)
		nMachKey, nHasMK := canonicalMachineKey(n.MachineKey)

		if d, ok := byNode[n.ID]; ok {
			shouldEnroll, err := s.reconcileExistingNode(ctx, n, d, members[d.MemberID], v4, v6, name, nNodeKey, nHasNK, nMachKey, nHasMK, driftReasons, byNode)
			if err != nil {
				return false, 0, err
			}
			if !shouldEnroll {
				continue
			}
		}
		if err := s.enrollNewNode(ctx, n, keys, members, v4, v6, name, nNodeKey, nMachKey); err != nil {
			return false, 0, err
		}
	}

	// Phase 4: retire devices that disappeared from Headscale and retry removed-member user cleanup.
	if err := s.retireMissingDevices(live, seen); err != nil {
		return false, 0, err
	}
	s.cleanupRemovedMembers(ctx, allMembers)

	// Phase 5: reconcile Headscale ACL policy.
	renewOnly, err := s.applyPolicyTracked(ctx)
	if err != nil {
		return false, 0, err
	}
	s.clearSyncBreaker()
	return renewOnly, len(retirements), nil
}
