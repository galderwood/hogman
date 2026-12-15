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

	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/share"
)

const (
	unlockedSubPenSoftTTL        = 30 * time.Second
	unlockedSubPenHardMaxAge     = 2 * time.Minute
	unlockedSubPenRefreshWindow  = 5 * time.Second
	unlockedSubPenFetchTimeout   = 5 * time.Second
	subPenNotifyCoalesceInterval = 5 * time.Second
	subPenNotifySyncTimeout      = 10 * time.Second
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

// unlockedSubPenCache caches active sub-pen memberships for an unlocked pen on
// hostd by polling GET https://home.<zone>/api/subpens.
//
// Security bounds (design doc §5.4):
//   - 30s soft TTL (normal refresh cadence)
//   - 2m hard fail-closed ceiling: if the last successful fetch is older than 2m
//     (or no fetch has ever succeeded), all sub-pen requests fail closed with
//     HTTP 503 Service Unavailable and cached sessions are swept.
//   - 5s coalesced refresh on membership miss or authenticated :41645 notify.
type unlockedSubPenCache struct {
	zone           string
	hc             *http.Client
	nowFn          func() time.Time
	onSweep        func()
	hasSubPenShare func() bool

	mu                 sync.Mutex
	membersBySlug      map[string]map[string]struct{}
	notifyAdmins       map[string]struct{}
	serverOwnerHandle  string
	ownerHandleFetched bool
	lastSuccess        time.Time
	lastAttempt        time.Time
	inFlight           chan struct{}
	lastErr            error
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
		zone:           zone,
		hc:             hc,
		nowFn:          nowFn,
		onSweep:        onSweep,
		hasSubPenShare: hasSubPenShare,
		membersBySlug:  make(map[string]map[string]struct{}),
		notifyAdmins:   make(map[string]struct{}),
	}
}

func (c *unlockedSubPenCache) now() time.Time {
	if c == nil || c.nowFn == nil {
		return time.Now()
	}
	return c.nowFn()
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

func (c *unlockedSubPenCache) ensureServerOwnerHandle(ctx context.Context) {
	if c == nil || c.hc == nil {
		return
	}
	c.mu.Lock()
	fetched := c.ownerHandleFetched
	c.mu.Unlock()
	if fetched {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, unlockedSubPenFetchTimeout)
	defer cancel()
	var me penapi.MeView
	if _, err := penapi.HomeAPICtx(qctx, c.hc, c.zone, http.MethodGet, "/me", nil, &me); err == nil {
		h := strings.ToLower(strings.TrimSpace(me.Member.Handle))
		c.mu.Lock()
		if h != "" {
			c.serverOwnerHandle = h
		}
		c.ownerHandleFetched = true
		c.mu.Unlock()
	}
}

// IsNotifyAuthorizedHandle reports whether handle is authorized to trigger an
// unlocked /_hogman/subpen/notify refresh (server owner, parent owner/admin,
// or sub-pen admin).
func (c *unlockedSubPenCache) IsNotifyAuthorizedHandle(ctx context.Context, handle string) bool {
	if c == nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(handle))
	if h == "" {
		return false
	}
	c.mu.Lock()
	owner := c.serverOwnerHandle
	_, isAdmin := c.notifyAdmins[h]
	everFetched := !c.lastSuccess.IsZero()
	c.mu.Unlock()
	if (owner != "" && owner == h) || isAdmin {
		return true
	}
	c.ensureServerOwnerHandle(ctx)
	if !everFetched {
		_ = c.RefreshCoalesced(ctx, false)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.serverOwnerHandle != "" && c.serverOwnerHandle == h {
		return true
	}
	_, isAdmin = c.notifyAdmins[h]
	return isAdmin
}

// IsHandleAllowedCached evaluates cached membership synchronously for
// SessionTracker.Sweep. Fails closed if the cache has never succeeded or is
// older than the 2-minute hard fail-closed ceiling.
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
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastSuccess.IsZero() || now.Sub(c.lastSuccess) > unlockedSubPenHardMaxAge {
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
	c.mu.Lock()
	needsSoftRefresh := c.lastSuccess.IsZero() || now.Sub(c.lastSuccess) >= unlockedSubPenSoftTTL
	c.mu.Unlock()

	if needsSoftRefresh {
		_ = c.RefreshCoalesced(ctx, false)
	}

	status, allowed, canMissRefresh := c.evaluateStateLocked(slug, h)
	if status == http.StatusServiceUnavailable {
		return http.StatusServiceUnavailable, errUnlockedSubPenUnavailable
	}
	if allowed {
		return http.StatusOK, nil
	}
	if canMissRefresh {
		_ = c.RefreshCoalesced(ctx, false)
		status, allowed, _ = c.evaluateStateLocked(slug, h)
		if status == http.StatusServiceUnavailable {
			return http.StatusServiceUnavailable, errUnlockedSubPenUnavailable
		}
		if allowed {
			return http.StatusOK, nil
		}
	}
	return http.StatusForbidden, errUnlockedSubPenDenied
}

func (c *unlockedSubPenCache) evaluateStateLocked(slug, handle string) (status int, allowed bool, canMissRefresh bool) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastSuccess.IsZero() || now.Sub(c.lastSuccess) > unlockedSubPenHardMaxAge {
		return http.StatusServiceUnavailable, false, false
	}
	if members := c.membersBySlug[slug]; members != nil {
		if _, ok := members[handle]; ok {
			return http.StatusOK, true, false
		}
	}
	canRetry := c.lastAttempt.IsZero() || now.Sub(c.lastAttempt) >= unlockedSubPenRefreshWindow
	return http.StatusForbidden, false, canRetry
}

// RefreshCoalesced refreshes GET https://home.<zone>/api/subpens with 5s
// per-pen coalescing (unless force == true), triggering onSweep whenever
// membership changes or the cache crosses its 2m fail-closed ceiling.
func (c *unlockedSubPenCache) RefreshCoalesced(ctx context.Context, force bool) error {
	if c == nil || c.hc == nil {
		return errUnlockedSubPenUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}

	c.mu.Lock()
	if waitCh := c.inFlight; waitCh != nil {
		c.mu.Unlock()
		select {
		case <-waitCh:
			c.mu.Lock()
			err := c.lastErr
			c.mu.Unlock()
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	now := c.now()
	if !force && !c.lastAttempt.IsZero() && now.Sub(c.lastAttempt) < unlockedSubPenRefreshWindow {
		err := c.lastErr
		c.mu.Unlock()
		return err
	}
	c.lastAttempt = now
	done := make(chan struct{})
	c.inFlight = done
	c.mu.Unlock()

	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unlockedSubPenFetchTimeout)
	var (
		fetchErr    error
		shouldSweep bool
	)
	go func() {
		defer func() {
			cancel()
			c.mu.Lock()
			c.lastErr = fetchErr
			c.inFlight = nil
			c.mu.Unlock()
			close(done)
			if shouldSweep && c.onSweep != nil {
				c.onSweep()
			}
		}()

		var resp serverSubPenListResponse
		_, err := penapi.HomeAPICtx(fetchCtx, c.hc, c.zone, http.MethodGet, "/subpens", nil, &resp)
		if err != nil {
			fetchErr = err
			c.mu.Lock()
			if c.lastSuccess.IsZero() || c.now().Sub(c.lastSuccess) > unlockedSubPenHardMaxAge {
				shouldSweep = true
			}
			c.mu.Unlock()
			return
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
		c.notifyAdmins = nextAdmins
		c.lastSuccess = c.now()
		c.mu.Unlock()
		if changed {
			shouldSweep = true
		}
	}()

	select {
	case <-done:
		return fetchErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *unlockedSubPenCache) runPeriodic(ctx context.Context) {
	if c == nil {
		return
	}
	ticker := time.NewTicker(unlockedSubPenSoftTTL)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if c.hasSubPenShare != nil && !c.hasSubPenShare() {
				continue
			}
			_ = c.RefreshCoalesced(ctx, false)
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

// newSubPenNotifyHTTPHandler builds the internal WireGuard :41645 HTTP handler
// for POST /_hogman/subpen/notify on both locked and unlocked pens.
//
// Authentication:
//   - Locked pen: active Owner/Admin (or server owner) verified cryptographically
//     via pre-request UniquePeerNodeKeyForIP + WhoIs + VerifyShareCaller.
//   - Unlocked pen: personal non-tagged WhoIs peer whose handle matches the
//     server owner or an active Owner/Admin / sub-pen admin.
//
// Action: 5s per-pen coalesced refresh + session sweep, returning 204 No Content.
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
	var (
		syncMu     sync.Mutex
		lastSyncAt time.Time
		inFlight   chan struct{}
	)
	triggerLockedRefresh := func(reqCtx context.Context) {
		syncMu.Lock()
		if waitCh := inFlight; waitCh != nil {
			syncMu.Unlock()
			select {
			case <-waitCh:
			case <-reqCtx.Done():
			}
			return
		}
		now := nowFn()
		if !lastSyncAt.IsZero() && now.Sub(lastSyncAt) < subPenNotifyCoalesceInterval {
			syncMu.Unlock()
			if onLockedSweep != nil {
				onLockedSweep()
			}
			return
		}
		lastSyncAt = now
		done := make(chan struct{})
		inFlight = done
		syncMu.Unlock()

		syncCtx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), subPenNotifySyncTimeout)
		go func() {
			defer func() {
				cancel()
				syncMu.Lock()
				inFlight = nil
				syncMu.Unlock()
				close(done)
			}()
			if rt != nil {
				_ = rt.SyncPenLock(syncCtx)
			}
			if onLockedSweep != nil {
				onLockedSweep()
			}
		}()

		select {
		case <-done:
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
		if !remoteIP.Is4() || remoteIP == peerstatus.PenCoreIPv4 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !limiter.allow(remoteIP) {
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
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

		// Unlocked pen: verify personal handle matches server owner or active Owner/Admin.
		id := share.PeerIdentityFromWhoIs(r.RemoteAddr, who)
		if id == nil || id.Handle == "" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if unlockedCache == nil || !unlockedCache.IsNotifyAuthorizedHandle(r.Context(), id.Handle) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_ = unlockedCache.RefreshCoalesced(r.Context(), false)
		if unlockedCache.onSweep != nil {
			unlockedCache.onSweep()
		}
		w.WriteHeader(http.StatusNoContent)
	})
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
