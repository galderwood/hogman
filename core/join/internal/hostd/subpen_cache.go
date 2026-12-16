package hostd

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/share"
)

const (
	unlockedSubPenSoftTTL            = 30 * time.Second
	unlockedSubPenHardMaxAge         = 2 * time.Minute
	unlockedSubPenRefreshWindow      = 5 * time.Second
	unlockedSubPenFetchTimeout       = 5 * time.Second
	unlockedOwnerHandleRetryCooldown = 10 * time.Second
	subPenNotifySyncTimeout          = 10 * time.Second
	subPenRevLogSyncCooldown         = 5 * time.Second
	maxSubPenNotifyConcurrent        = 24
	maxSubPenNotifyPerPeerConcurrent = 2
)

var (
	errUnlockedSubPenDenied      = errors.New("hostd: caller is not an active member of sub-pen")
	errUnlockedSubPenUnavailable = errors.New("hostd: unlocked sub-pen membership cache unavailable or stale")
)

type serverSubPenMemberView struct {
	MemberID int64  `json:"member_id,omitempty"`
	UID      string `json:"uid,omitempty"`
	Handle   string `json:"handle"`
	Role     string `json:"role,omitempty"`
}

type serverSubPenView struct {
	Slug    string                   `json:"slug"`
	Members []serverSubPenMemberView `json:"members"`
}

type serverSubPenListResponse struct {
	SubPens      []serverSubPenView `json:"subpens"`
	OwnerHandles []string           `json:"owner_handles,omitempty"`
	AdminHandles []string           `json:"admin_handles,omitempty"`
}

type refreshFlight struct {
	done   chan struct{}
	notify bool
	err    error
}

// unlockedSubPenCache caches active sub-pen memberships for an unlocked pen on
// hostd by polling GET https://home.<zone>/api/subpens.
//
// Security bounds (design doc §5.4):
//   - 30s soft TTL (normal refresh cadence)
//   - 2m hard fail-closed ceiling: if the last successful fetch is at or past 2m
//     (or no fetch has ever succeeded), all sub-pen requests fail closed with
//     HTTP 503 Service Unavailable and cached sessions are swept immediately.
//   - 5s coalesced refresh on unprivileged membership misses, separated from
//     authenticated Owner/Admin :41645 notifies which force a fresh fetch with
//     trailing-edge coalescing.
type unlockedSubPenCache struct {
	zone           string
	hc             *http.Client
	nowFn          func() time.Time
	onSweep        func()
	hasSubPenShare func() bool
	softTTL        time.Duration
	hardMaxAge     time.Duration

	deadlineNotifyCh chan struct{}

	mu                   sync.Mutex
	membersBySlug        map[string]map[string]struct{}
	knownSlugs           map[string]struct{}
	notifyAdmins         map[string]struct{}
	serverOwnerHandle    string
	ownerHandleFetched   bool
	ownerHandleInFlight  chan struct{}
	lastOwnerAttempt     time.Time
	lastSuccess          time.Time
	lastMissAttempt      time.Time
	sweptPastHardCeiling bool
	inFlight             *refreshFlight
	pendingNotify        *refreshFlight
	lastErr              error
}

func newUnlockedSubPenCache(
	zone string,
	hc *http.Client,
	nowFn func() time.Time,
	onSweep func(),
	hasSubPenShare func() bool,
) *unlockedSubPenCache {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &unlockedSubPenCache{
		zone:             zone,
		hc:               hc,
		nowFn:            nowFn,
		onSweep:          onSweep,
		hasSubPenShare:   hasSubPenShare,
		softTTL:          unlockedSubPenSoftTTL,
		hardMaxAge:       unlockedSubPenHardMaxAge,
		deadlineNotifyCh: make(chan struct{}, 1),
		membersBySlug:    make(map[string]map[string]struct{}),
		knownSlugs:       make(map[string]struct{}),
		notifyAdmins:     make(map[string]struct{}),
	}
}

func (c *unlockedSubPenCache) now() time.Time {
	if c == nil || c.nowFn == nil {
		return time.Now()
	}
	return c.nowFn()
}

func (c *unlockedSubPenCache) effectiveSoftTTL() time.Duration {
	if c != nil && c.softTTL > 0 {
		return c.softTTL
	}
	return unlockedSubPenSoftTTL
}

func (c *unlockedSubPenCache) effectiveHardMaxAge() time.Duration {
	if c != nil && c.hardMaxAge > 0 {
		return c.hardMaxAge
	}
	return unlockedSubPenHardMaxAge
}

func (c *unlockedSubPenCache) signalDeadlineReset() {
	if c == nil || c.deadlineNotifyCh == nil {
		return
	}
	select {
	case c.deadlineNotifyCh <- struct{}{}:
	default:
	}
}

// KnownSubPenForLabel implements share.SubPenAccessChecker. It reports whether
// label matches any active or previously observed sub-pen slug on this pen so
// 2-label <share>.<label2>.<zone> routes with empty configuredSubPen fail
// closed instead of open.
func (c *unlockedSubPenCache) KnownSubPenForLabel(label string) bool {
	if c == nil {
		return false
	}
	slug := strings.ToLower(strings.TrimSpace(label))
	if slug == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.membersBySlug[slug]; ok {
		return true
	}
	_, ok := c.knownSlugs[slug]
	return ok
}

// HasEverSucceeded reports whether the cache has completed at least one
// successful /api/subpens fetch.
func (c *unlockedSubPenCache) HasEverSucceeded() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.lastSuccess.IsZero()
}

// EnsureKnownSubPensLoaded ensures at least one /api/subpens fetch has
// succeeded before deciding whether a 2-label share with empty configuredSubPen
// targets a sub-pen. Fails closed with errUnlockedSubPenUnavailable if cold
// start cannot reach control.
func (c *unlockedSubPenCache) EnsureKnownSubPensLoaded(ctx context.Context) error {
	if c == nil {
		return errUnlockedSubPenUnavailable
	}
	if c.HasEverSucceeded() {
		return nil
	}
	_ = c.RefreshCoalesced(ctx, false)
	if !c.HasEverSucceeded() {
		return errUnlockedSubPenUnavailable
	}
	return nil
}

// SetServerOwnerHandle records the server owner's handle (from /api/me) so
// unlocked /_hogman/subpen/notify authorizes the server owner without extra
// round-trips.
func (c *unlockedSubPenCache) SetServerOwnerHandle(handle string) {
	if c == nil {
		return
	}
	h := strings.ToLower(strings.TrimSpace(handle))
	if h == "" {
		return
	}
	c.mu.Lock()
	c.serverOwnerHandle = h
	c.ownerHandleFetched = true
	c.mu.Unlock()
}

// ensureServerOwnerHandle resolves the server owner's handle via GET /api/me
// with single-flight coalescing and a 10s failure cooldown so regular members
// cannot amplify cold-start or failing /api/me calls.
func (c *unlockedSubPenCache) ensureServerOwnerHandle(ctx context.Context) {
	if c == nil || c.hc == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	if c.ownerHandleFetched {
		c.mu.Unlock()
		return
	}
	if waitCh := c.ownerHandleInFlight; waitCh != nil {
		c.mu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
		}
		return
	}
	now := c.now()
	if !c.lastOwnerAttempt.IsZero() && now.Sub(c.lastOwnerAttempt) < unlockedOwnerHandleRetryCooldown {
		c.mu.Unlock()
		return
	}
	c.lastOwnerAttempt = now
	done := make(chan struct{})
	c.ownerHandleInFlight = done
	c.mu.Unlock()

	go func() {
		defer func() {
			c.mu.Lock()
			c.ownerHandleInFlight = nil
			c.mu.Unlock()
			close(done)
		}()
		qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unlockedSubPenFetchTimeout)
		defer cancel()
		var me penapi.MeView
		if _, err := penapi.HomeAPICtx(qctx, c.hc, c.zone, http.MethodGet, "/me", nil, &me); err == nil {
			h := strings.ToLower(strings.TrimSpace(me.Member.Handle))
			c.mu.Lock()
			if h != "" {
				c.serverOwnerHandle = h
				c.ownerHandleFetched = true
			}
			c.mu.Unlock()
		}
	}()

	select {
	case <-done:
	case <-ctx.Done():
	}
}

// IsNotifyAuthorizedHandle reports whether handle is authorized to trigger an
// unlocked /_hogman/subpen/notify refresh (server owner, parent owner/admin,
// or sub-pen admin). Cached notifyAdmins expire once the cache reaches
// unlockedSubPenHardMaxAge so demoted admins cannot retain notify access
// indefinitely when no sub-pen shares are active.
func (c *unlockedSubPenCache) IsNotifyAuthorizedHandle(ctx context.Context, handle string) bool {
	if c == nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(handle))
	if h == "" {
		return false
	}
	hardMax := c.effectiveHardMaxAge()
	now := c.now()
	c.mu.Lock()
	owner := c.serverOwnerHandle
	adminsFresh := !c.lastSuccess.IsZero() && now.Sub(c.lastSuccess) < hardMax
	_, isAdmin := c.notifyAdmins[h]
	c.mu.Unlock()
	if owner != "" && owner == h {
		return true
	}
	if adminsFresh && isAdmin {
		return true
	}
	c.ensureServerOwnerHandle(ctx)
	if !adminsFresh {
		_ = c.RefreshCoalesced(ctx, false)
	}
	now = c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.serverOwnerHandle != "" && c.serverOwnerHandle == h {
		return true
	}
	if c.lastSuccess.IsZero() || now.Sub(c.lastSuccess) >= hardMax {
		return false
	}
	_, isAdmin = c.notifyAdmins[h]
	return isAdmin
}

// IsHandleAllowedCached evaluates cached membership synchronously for
// SessionTracker.Sweep. Fails closed if the cache has never succeeded or has
// reached the 2-minute hard fail-closed ceiling.
func (c *unlockedSubPenCache) IsHandleAllowedCached(subPen, handle string) bool {
	if c == nil {
		return false
	}
	slug := strings.ToLower(strings.TrimSpace(subPen))
	h := strings.ToLower(strings.TrimSpace(handle))
	if slug == "" || h == "" {
		return false
	}
	now := c.now()
	hardMax := c.effectiveHardMaxAge()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastSuccess.IsZero() || now.Sub(c.lastSuccess) >= hardMax {
		return false
	}
	members := c.membersBySlug[slug]
	if members == nil {
		return false
	}
	_, ok := members[h]
	return ok
}

// VerifyUnlockedSubPenAccess implements share.SubPenAccessChecker.
func (c *unlockedSubPenCache) VerifyUnlockedSubPenAccess(ctx context.Context, subPen, handle string) (int, error) {
	if c == nil {
		return http.StatusServiceUnavailable, errUnlockedSubPenUnavailable
	}
	slug := strings.ToLower(strings.TrimSpace(subPen))
	h := strings.ToLower(strings.TrimSpace(handle))
	if slug == "" || h == "" {
		return http.StatusForbidden, errUnlockedSubPenDenied
	}

	now := c.now()
	softTTL := c.effectiveSoftTTL()
	c.mu.Lock()
	needsSoftRefresh := c.lastSuccess.IsZero() || now.Sub(c.lastSuccess) >= softTTL
	c.mu.Unlock()

	if needsSoftRefresh {
		_ = c.RefreshCoalesced(ctx, false)
	}

	status, allowed, canMissRefresh := c.evaluateStateLocked(slug, h)
	if status == http.StatusServiceUnavailable {
		c.sweepOncePastHardCeiling()
		return http.StatusServiceUnavailable, errUnlockedSubPenUnavailable
	}
	if allowed {
		return http.StatusOK, nil
	}
	if canMissRefresh {
		_ = c.RefreshCoalesced(ctx, false)
		status, allowed, _ = c.evaluateStateLocked(slug, h)
		if status == http.StatusServiceUnavailable {
			c.sweepOncePastHardCeiling()
			return http.StatusServiceUnavailable, errUnlockedSubPenUnavailable
		}
		if allowed {
			return http.StatusOK, nil
		}
	}
	return http.StatusForbidden, errUnlockedSubPenDenied
}

// sweepOncePastHardCeiling invokes onSweep at most once per outage after the
// cache enters cold-start or >= hardMaxAge fail-closed state; the latch resets
// on the next successful /api/subpens fetch so repeated 503 probes cannot storm
// session sweeps or auth cache invalidations.
func (c *unlockedSubPenCache) sweepOncePastHardCeiling() {
	if c == nil || c.onSweep == nil {
		return
	}
	now := c.now()
	hardMax := c.effectiveHardMaxAge()
	c.mu.Lock()
	stalePastHard := c.lastSuccess.IsZero() || now.Sub(c.lastSuccess) >= hardMax
	if !stalePastHard || c.sweptPastHardCeiling {
		c.mu.Unlock()
		return
	}
	c.sweptPastHardCeiling = true
	c.mu.Unlock()
	c.onSweep()
}

func (c *unlockedSubPenCache) evaluateStateLocked(slug, handle string) (status int, allowed bool, canMissRefresh bool) {
	now := c.now()
	hardMax := c.effectiveHardMaxAge()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastSuccess.IsZero() || now.Sub(c.lastSuccess) >= hardMax {
		return http.StatusServiceUnavailable, false, false
	}
	if members := c.membersBySlug[slug]; members != nil {
		if _, ok := members[handle]; ok {
			return http.StatusOK, true, false
		}
	}
	canRetry := c.lastMissAttempt.IsZero() || now.Sub(c.lastMissAttempt) >= unlockedSubPenRefreshWindow
	return http.StatusForbidden, false, canRetry
}

// RefreshCoalesced refreshes GET https://home.<zone>/api/subpens.
//
// When force == false (unprivileged cache misses, soft-TTL refreshes, and
// periodic ticks), refreshes are throttled by lastMissAttempt (5s) and join any
// in-flight fetch.
//
// When force == true (authenticated Owner/Admin POST /_hogman/subpen/notify or
// share creation), lastMissAttempt is bypassed and trailing-edge coalescing is
// used: if a fetch is already in flight, a single trailing post-notify fetch +
// session sweep is queued to execute immediately after the current fetch
// completes, and the caller waits for that post-notify fetch + sweep to finish.
func (c *unlockedSubPenCache) RefreshCoalesced(ctx context.Context, force bool) error {
	if c == nil || c.hc == nil {
		return errUnlockedSubPenUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}

	hardMax := c.effectiveHardMaxAge()
	c.mu.Lock()
	if c.inFlight != nil {
		var flight *refreshFlight
		if force {
			if c.pendingNotify == nil {
				c.pendingNotify = &refreshFlight{done: make(chan struct{}), notify: true}
			}
			flight = c.pendingNotify
		} else {
			flight = c.inFlight
		}
		c.mu.Unlock()
		select {
		case <-flight.done:
			return flight.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	now := c.now()
	if !force && !c.lastMissAttempt.IsZero() && now.Sub(c.lastMissAttempt) < unlockedSubPenRefreshWindow {
		err := c.lastErr
		stalePastHard := c.lastSuccess.IsZero() || now.Sub(c.lastSuccess) >= hardMax
		shouldSweep := stalePastHard && !c.sweptPastHardCeiling
		if shouldSweep {
			c.sweptPastHardCeiling = true
		}
		c.mu.Unlock()
		if shouldSweep && c.onSweep != nil {
			c.onSweep()
		}
		return err
	}
	c.lastMissAttempt = now
	flight := &refreshFlight{done: make(chan struct{}), notify: force}
	c.inFlight = flight
	c.mu.Unlock()

	go c.runRefreshLoop(ctx, flight)

	select {
	case <-flight.done:
		return flight.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *unlockedSubPenCache) runRefreshLoop(triggerCtx context.Context, cur *refreshFlight) {
	for {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(triggerCtx), unlockedSubPenFetchTimeout)
		err, shouldSweep := c.doSingleFetch(fetchCtx)
		cancel()

		if (shouldSweep || cur.notify) && c.onSweep != nil {
			c.onSweep()
		}

		cur.err = err
		c.mu.Lock()
		c.lastErr = err
		next := c.pendingNotify
		c.pendingNotify = nil
		c.inFlight = next
		if next != nil {
			c.lastMissAttempt = c.now()
		}
		c.mu.Unlock()
		close(cur.done)

		if next == nil {
			return
		}
		cur = next
	}
}

func (c *unlockedSubPenCache) doSingleFetch(fetchCtx context.Context) (error, bool) {
	hardMax := c.effectiveHardMaxAge()
	var resp serverSubPenListResponse
	_, err := penapi.HomeAPICtx(fetchCtx, c.hc, c.zone, http.MethodGet, "/subpens", nil, &resp)
	if err != nil {
		c.mu.Lock()
		stalePastHard := c.lastSuccess.IsZero() || c.now().Sub(c.lastSuccess) >= hardMax
		shouldSweep := stalePastHard && !c.sweptPastHardCeiling
		if shouldSweep {
			c.sweptPastHardCeiling = true
		}
		c.mu.Unlock()
		return err, shouldSweep
	}

	nextMembers := make(map[string]map[string]struct{}, len(resp.SubPens))
	nextAdmins := make(map[string]struct{}, len(resp.OwnerHandles)+len(resp.AdminHandles))
	for _, h := range resp.OwnerHandles {
		if nh := strings.ToLower(strings.TrimSpace(h)); nh != "" {
			nextAdmins[nh] = struct{}{}
		}
	}
	for _, h := range resp.AdminHandles {
		if nh := strings.ToLower(strings.TrimSpace(h)); nh != "" {
			nextAdmins[nh] = struct{}{}
		}
	}
	for _, sp := range resp.SubPens {
		slug := strings.ToLower(strings.TrimSpace(sp.Slug))
		if slug == "" {
			continue
		}
		mset := make(map[string]struct{}, len(sp.Members))
		for _, m := range sp.Members {
			mh := strings.ToLower(strings.TrimSpace(m.Handle))
			if mh == "" {
				continue
			}
			mset[mh] = struct{}{}
			if strings.EqualFold(strings.TrimSpace(m.Role), "admin") {
				nextAdmins[mh] = struct{}{}
			}
		}
		nextMembers[slug] = mset
	}

	c.mu.Lock()
	changed := !subPenMemberMapsEqual(c.membersBySlug, nextMembers)
	c.membersBySlug = nextMembers
	for slug := range nextMembers {
		c.knownSlugs[slug] = struct{}{}
	}
	c.notifyAdmins = nextAdmins
	c.lastSuccess = c.now()
	c.sweptPastHardCeiling = false
	c.mu.Unlock()
	c.signalDeadlineReset()

	return nil, changed
}

func (c *unlockedSubPenCache) runPeriodic(ctx context.Context) {
	if c == nil {
		return
	}
	// Seed serverOwnerHandle once at runner startup when available, and prime
	// membership/slugs immediately if any sub-pen or 2-label share exists.
	c.ensureServerOwnerHandle(ctx)
	if c.hasSubPenShare != nil && c.hasSubPenShare() {
		_ = c.RefreshCoalesced(ctx, false)
	}

	softTTL := c.effectiveSoftTTL()
	hardMax := c.effectiveHardMaxAge()
	ticker := time.NewTicker(softTTL)
	defer ticker.Stop()

	var (
		deadlineTimer *time.Timer
		deadlineC     <-chan time.Time
		armedFor      time.Time
	)
	stopDeadline := func() {
		if deadlineTimer != nil {
			if !deadlineTimer.Stop() {
				select {
				case <-deadlineTimer.C:
				default:
				}
			}
			deadlineTimer = nil
			deadlineC = nil
		}
		armedFor = time.Time{}
	}
	defer stopDeadline()

	rearmDeadline := func() {
		c.mu.Lock()
		ls := c.lastSuccess
		c.mu.Unlock()
		if ls.IsZero() {
			stopDeadline()
			return
		}
		if ls.Equal(armedFor) && deadlineTimer != nil {
			return
		}
		stopDeadline()
		remaining := hardMax - c.now().Sub(ls)
		if remaining <= 0 {
			if c.hasSubPenShare == nil || c.hasSubPenShare() {
				c.sweepOncePastHardCeiling()
			}
			return
		}
		armedFor = ls
		deadlineTimer = time.NewTimer(remaining)
		deadlineC = deadlineTimer.C
	}

	rearmDeadline()

	for {
		select {
		case <-ctx.Done():
			return
		case <-c.deadlineNotifyCh:
			rearmDeadline()
		case <-deadlineC:
			deadlineTimer = nil
			deadlineC = nil
			c.mu.Lock()
			ls := c.lastSuccess
			c.mu.Unlock()
			if !ls.IsZero() && c.now().Sub(ls) >= hardMax {
				c.sweepOncePastHardCeiling()
			} else {
				rearmDeadline()
			}
		case <-ticker.C:
			if c.hasSubPenShare != nil && !c.hasSubPenShare() {
				continue
			}
			_ = c.RefreshCoalesced(ctx, false)
			rearmDeadline()
		}
	}
}

func subPenMemberMapsEqual(a, b map[string]map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for slug, am := range a {
		bm, ok := b[slug]
		if !ok || len(am) != len(bm) {
			return false
		}
		for h := range am {
			if _, ok := bm[h]; !ok {
				return false
			}
		}
	}
	return true
}

// subPenRevLogSyncer coordinates pen-scoped background SyncPenLock fetches
// triggered by newly accepted RevTargetSubPen gossip entries on :41645.
//
// Invariants:
//   - Only newly accepted entries (accepted > 0) invoke Trigger.
//   - If a genuinely new RevTargetSubPen arrives while a sync is in flight,
//     resyncPending is latched and exactly one trailing sync runs immediately
//     when the current sync finishes (never silently dropped).
//   - Subsequent triggers within cooldown are coalesced and deferred until the
//     remaining cooldown elapses (enforcing cooldown without dropping updates).
type subPenRevLogSyncer struct {
	ctx      context.Context
	cooldown time.Duration
	nowFn    func() time.Time
	syncFn   func(context.Context)

	mu            sync.Mutex
	inFlight      bool
	resyncPending bool
	timerArmed    bool
	lastSyncAt    time.Time
}

func newSubPenRevLogSyncer(
	ctx context.Context,
	cooldown time.Duration,
	nowFn func() time.Time,
	syncFn func(context.Context),
) *subPenRevLogSyncer {
	if ctx == nil {
		ctx = context.Background()
	}
	if cooldown <= 0 {
		cooldown = subPenRevLogSyncCooldown
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &subPenRevLogSyncer{
		ctx:      ctx,
		cooldown: cooldown,
		nowFn:    nowFn,
		syncFn:   syncFn,
	}
}

func (s *subPenRevLogSyncer) now() time.Time {
	if s == nil || s.nowFn == nil {
		return time.Now()
	}
	return s.nowFn()
}

func (s *subPenRevLogSyncer) Trigger() {
	if s == nil || s.syncFn == nil || s.ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inFlight {
		s.resyncPending = true
		return
	}
	now := s.now()
	if !s.lastSyncAt.IsZero() && s.cooldown > 0 {
		if elapsed := now.Sub(s.lastSyncAt); elapsed < s.cooldown {
			s.resyncPending = true
			if !s.timerArmed {
				s.timerArmed = true
				delay := s.cooldown - elapsed
				go s.waitCooldown(delay)
			}
			return
		}
	}
	s.startLocked(now)
}

func (s *subPenRevLogSyncer) startLocked(now time.Time) {
	s.inFlight = true
	s.resyncPending = false
	s.lastSyncAt = now
	go s.runLoop()
}

func (s *subPenRevLogSyncer) runLoop() {
	ranImmediateTrailing := false
	for {
		if s.ctx.Err() != nil {
			s.mu.Lock()
			s.inFlight = false
			s.resyncPending = false
			s.mu.Unlock()
			return
		}
		s.syncFn(s.ctx)

		s.mu.Lock()
		if !s.resyncPending || s.ctx.Err() != nil {
			s.inFlight = false
			s.resyncPending = false
			s.mu.Unlock()
			return
		}
		if !ranImmediateTrailing {
			ranImmediateTrailing = true
			s.resyncPending = false
			s.lastSyncAt = s.now()
			s.mu.Unlock()
			continue
		}
		now := s.now()
		if s.cooldown > 0 && !s.lastSyncAt.IsZero() {
			if elapsed := now.Sub(s.lastSyncAt); elapsed < s.cooldown {
				s.inFlight = false
				if !s.timerArmed {
					s.timerArmed = true
					delay := s.cooldown - elapsed
					go s.waitCooldown(delay)
				}
				s.mu.Unlock()
				return
			}
		}
		s.resyncPending = false
		s.lastSyncAt = now
		s.mu.Unlock()
	}
}

func (s *subPenRevLogSyncer) waitCooldown(delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-s.ctx.Done():
		s.mu.Lock()
		s.timerArmed = false
		s.resyncPending = false
		s.mu.Unlock()
		return
	case <-timer.C:
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.timerArmed = false
	if s.ctx.Err() != nil || s.inFlight || !s.resyncPending {
		if s.ctx.Err() != nil {
			s.resyncPending = false
		}
		return
	}
	s.startLocked(s.now())
}

// newSubPenNotifyHTTPHandler builds the internal WireGuard :41645 HTTP handler
// for POST /_hogman/subpen/notify on both locked and unlocked pens.
//
// Authentication:
//   - Locked pen: active Owner/Admin (or server owner) verified cryptographically
//     via pre-request UniquePeerNodeKeyForIP + WhoIs + VerifyShareCaller.
//   - Unlocked pen: personal non-tagged WhoIs peer (verified against netmap
//     Status when available) whose handle matches the server owner or an active
//     Owner/Admin / sub-pen admin.
//
// Action: forced refresh + session sweep with trailing-edge coalescing (never
// suppressed by unprivileged cache-miss throttling or rapid sequential admin
// removals), returning 204 No Content.
func newSubPenNotifyHTTPHandler(
	rt PenRuntime,
	ownerMemberUID string,
	unlockedCache *unlockedSubPenCache,
	onLockedSweep func(),
	nowFn func() time.Time,
) http.Handler {
	if nowFn == nil {
		nowFn = time.Now
	}
	limiter := newHostProofIPRateLimiter(nowFn)
	sem := make(chan struct{}, maxSubPenNotifyConcurrent)
	var peerConcMu sync.Mutex
	peerInFlight := make(map[netip.Addr]int)
	acquirePeerSlot := func(ip netip.Addr) bool {
		peerConcMu.Lock()
		defer peerConcMu.Unlock()
		if peerInFlight[ip] >= maxSubPenNotifyPerPeerConcurrent {
			return false
		}
		peerInFlight[ip]++
		return true
	}
	releasePeerSlot := func(ip netip.Addr) {
		peerConcMu.Lock()
		if n := peerInFlight[ip]; n <= 1 {
			delete(peerInFlight, ip)
		} else {
			peerInFlight[ip] = n - 1
		}
		peerConcMu.Unlock()
	}

	type lockedSyncFlight struct {
		done chan struct{}
	}
	var (
		syncMu        sync.Mutex
		inFlight      *lockedSyncFlight
		pendingNotify *lockedSyncFlight
	)
	runLockedSyncLoop := func(triggerCtx context.Context, cur *lockedSyncFlight) {
		for {
			syncCtx, cancel := context.WithTimeout(context.WithoutCancel(triggerCtx), subPenNotifySyncTimeout)
			if rt != nil {
				_ = rt.SyncPenLock(syncCtx)
			}
			cancel()
			if onLockedSweep != nil {
				onLockedSweep()
			}
			syncMu.Lock()
			next := pendingNotify
			pendingNotify = nil
			inFlight = next
			syncMu.Unlock()
			close(cur.done)
			if next == nil {
				return
			}
			cur = next
		}
	}
	triggerLockedRefresh := func(reqCtx context.Context) {
		if reqCtx == nil {
			reqCtx = context.Background()
		}
		syncMu.Lock()
		if inFlight != nil {
			if pendingNotify == nil {
				pendingNotify = &lockedSyncFlight{done: make(chan struct{})}
			}
			flight := pendingNotify
			syncMu.Unlock()
			select {
			case <-flight.done:
			case <-reqCtx.Done():
			}
			return
		}
		flight := &lockedSyncFlight{done: make(chan struct{})}
		inFlight = flight
		syncMu.Unlock()

		go runLockedSyncLoop(reqCtx, flight)

		select {
		case <-flight.done:
		case <-reqCtx.Done():
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != penlockrt.SubPenNotifyPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if rt == nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		hostStr := strings.TrimSpace(r.RemoteAddr)
		if h, _, err := net.SplitHostPort(hostStr); err == nil {
			hostStr = h
		}
		remoteIP, err := netip.ParseAddr(hostStr)
		if err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		remoteIP = remoteIP.Unmap()
		if !remoteIP.Is4() || remoteIP == peerstatus.PenCoreIPv4 || !link.InMeshRanges(remoteIP) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !limiter.allow(remoteIP) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		if !acquirePeerSlot(remoteIP) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "service busy", http.StatusServiceUnavailable)
			return
		}
		defer releasePeerSlot(remoteIP)
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "service busy", http.StatusServiceUnavailable)
			return
		}

		lookup := rt.PeerLookup()
		if lookup == nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		qctx, qcancel := context.WithTimeout(r.Context(), 2*time.Second)
		st, who, lerr := lookup(qctx, r.RemoteAddr)
		qcancel()
		if lerr != nil || who == nil || who.Node == nil || who.Node.UnsignedPeerAPIOnly || who.Node.IsTagged() || len(who.Node.Tags) > 0 || who.Node.Expired {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		verifier := rt.PenLockVerifier()
		if verifier != nil && verifier.IsLocked() {
			nodePub, verr := verifyPeerNetmapAndWhoIs(st, who, remoteIP, verifier.CoreNodePubKey())
			if verr != nil {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			vd, cerr := verifier.VerifyShareCaller(nodePub, nowFn().Unix())
			if cerr != nil {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			allowed := vd.EffectiveRole == penlock.RoleOwner ||
				vd.EffectiveRole == penlock.RoleAdmin ||
				(ownerMemberUID != "" && vd.Attestation.MemberID == ownerMemberUID)
			if !allowed {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			triggerLockedRefresh(r.Context())
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// Unlocked pen: enforce netmap + WhoIs invariants when Status is present,
		// and verify personal handle matches server owner or active Owner/Admin.
		if st != nil {
			if _, verr := verifyPeerNetmapAndWhoIs(st, who, remoteIP, [penlock.PubKeySize]byte{}); verr != nil {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		id := share.PeerIdentityFromWhoIs(r.RemoteAddr, who)
		if id == nil || id.Handle == "" || len(id.Tags) > 0 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if unlockedCache == nil || !unlockedCache.IsNotifyAuthorizedHandle(r.Context(), id.Handle) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_ = unlockedCache.RefreshCoalesced(r.Context(), true)
		w.WriteHeader(http.StatusNoContent)
	})
}

func makeRevLogPostCallback(onChange func(), subPenSyncer *subPenRevLogSyncer) func([]penlock.RevocationEntry, int) {
	return func(entries []penlock.RevocationEntry, accepted int) {
		if accepted == 0 {
			return
		}
		if onChange != nil {
			onChange()
		}
		if subPenSyncer != nil && revEntriesHaveSubPenTarget(entries) {
			subPenSyncer.Trigger()
		}
	}
}

func revEntriesHaveSubPenTarget(entries []penlock.RevocationEntry) bool {
	for _, e := range entries {
		for _, tgt := range e.Revocations {
			if tgt.TargetType == penlock.RevTargetSubPen {
				return true
			}
		}
	}
	return false
}
