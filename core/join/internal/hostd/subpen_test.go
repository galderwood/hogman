package hostd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

type subPenRoundTripFunc func(*http.Request) (*http.Response, error)

func (f subPenRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUnlockedSubPenCache_TTLHardCeilingAndCoalescedRefresh(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	var (
		mu       sync.Mutex
		now      = time.Unix(1750000000, 0)
		members  = []string{"alice", "bob"}
		failHTTP bool
		fetches  atomic.Int32
		sweeps   atomic.Int32
	)
	hc := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		fetches.Add(1)
		mu.Lock()
		defer mu.Unlock()
		if failHTTP {
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":"down"}`)),
			}, nil
		}
		mvs := make([]serverSubPenMemberView, 0, len(members))
		for _, h := range members {
			role := "member"
			if h == "alice" {
				role = "admin"
			}
			mvs = append(mvs, serverSubPenMemberView{Handle: h, Role: role})
		}
		b, _ := json.Marshal(serverSubPenListResponse{
			SubPens: []serverSubPenView{{Slug: "eng", Members: mvs}},
		})
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(string(b))),
		}, nil
	})}

	cache := newUnlockedSubPenCache(
		zone,
		hc,
		func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
		func() { sweeps.Add(1) },
		func() bool { return true },
	)
	cache.SetServerOwnerHandle("owner")

	// 1. Initial fetch succeeds -> alice & bob allowed, charlie denied (coalesced within 5s).
	code, err := cache.VerifyUnlockedSubPenAccess(context.Background(), "eng", "alice")
	if err != nil || code != http.StatusOK {
		t.Fatalf("alice initial access = (%d, %v), want (200, nil)", code, err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("initial fetches = %d, want 1", fetches.Load())
	}

	code, err = cache.VerifyUnlockedSubPenAccess(context.Background(), "eng", "charlie")
	if err == nil || code != http.StatusForbidden {
		t.Fatalf("charlie miss = (%d, %v), want 403", code, err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("coalesced miss fetches = %d, want still 1", fetches.Load())
	}

	// 2. Remove bob on control, advance 6s (> 5s refresh window), force refresh -> bob denied + sweep!
	mu.Lock()
	members = []string{"alice"}
	now = now.Add(6 * time.Second)
	mu.Unlock()
	if err := cache.RefreshCoalesced(context.Background(), false); err != nil {
		t.Fatalf("RefreshCoalesced: %v", err)
	}
	code, _ = cache.VerifyUnlockedSubPenAccess(context.Background(), "eng", "bob")
	if code != http.StatusForbidden {
		t.Fatalf("bob after removal = %d, want 403", code)
	}
	if sweeps.Load() == 0 {
		t.Fatal("expected onSweep callback when sub-pen membership changed")
	}

	// 3. Control goes down. Within 2m hard ceiling (+90s), cached membership still serves;
	//    past 2m hard ceiling (+130s), MUST fail closed with HTTP 503 Service Unavailable!
	mu.Lock()
	failHTTP = true
	now = now.Add(90 * time.Second)
	mu.Unlock()
	code, err = cache.VerifyUnlockedSubPenAccess(context.Background(), "eng", "alice")
	if err != nil || code != http.StatusOK {
		t.Fatalf("within 2m hard ceiling (+90s) = (%d, %v), want 200", code, err)
	}

	mu.Lock()
	now = now.Add(40 * time.Second) // 130s > 2m hard max age!
	mu.Unlock()
	code, err = cache.VerifyUnlockedSubPenAccess(context.Background(), "eng", "alice")
	if err == nil || code != http.StatusServiceUnavailable {
		t.Fatalf("past 2m hard ceiling (+130s) = (%d, %v), want 503", code, err)
	}

	// 4. Notify authorization checks server owner and sub-pen admin, expires stale admins
	//    past the 2m hard ceiling, and rejects regular members.
	if !cache.IsNotifyAuthorizedHandle(context.Background(), "owner") {
		t.Fatal("expected server owner to be notify-authorized even while stale")
	}
	if cache.IsNotifyAuthorizedHandle(context.Background(), "alice") {
		t.Fatal("expected stale sub-pen admin alice past 2m ceiling to expire fail-closed")
	}
	mu.Lock()
	failHTTP = false
	now = now.Add(6 * time.Second)
	mu.Unlock()
	if !cache.IsNotifyAuthorizedHandle(context.Background(), "alice") {
		t.Fatal("expected sub-pen admin alice to be notify-authorized after refresh recovers")
	}
	if cache.IsNotifyAuthorizedHandle(context.Background(), "bob") {
		t.Fatal("regular/removed member bob must NOT be notify-authorized")
	}
}

type stubNotifyPenRuntime struct {
	hc        *http.Client
	lookup    PeerLookupFunc
	verifier  PenLockVerifier
	syncCalls atomic.Int32
}

func (s *stubNotifyPenRuntime) MeshHTTPClient() *http.Client     { return s.hc }
func (s *stubNotifyPenRuntime) PeerLookup() PeerLookupFunc       { return s.lookup }
func (s *stubNotifyPenRuntime) PenLockVerifier() PenLockVerifier { return s.verifier }
func (s *stubNotifyPenRuntime) NodePublicKey() ([penlock.PubKeySize]byte, error) {
	return [penlock.PubKeySize]byte{1}, nil
}
func (s *stubNotifyPenRuntime) ListenTLS(tlsCfg *tls.Config) (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return tls.NewListener(ln, tlsCfg), nil
}
func (s *stubNotifyPenRuntime) StartWGInternalServer(context.Context, http.Handler, http.Handler) error {
	return nil
}
func (s *stubNotifyPenRuntime) SyncPenLock(context.Context) error { s.syncCalls.Add(1); return nil }
func (s *stubNotifyPenRuntime) Close() error                      { return nil }

type stubHostdVerifier struct {
	locked  bool
	corePub [penlock.PubKeySize]byte
	fn      func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error)
}

func (s *stubHostdVerifier) IsLocked() bool { return s.locked }
func (s *stubHostdVerifier) CoreNodePubKey() [penlock.PubKeySize]byte {
	return s.corePub
}
func (s *stubHostdVerifier) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	return s.fn(nodePub, nowUnix)
}
func (s *stubHostdVerifier) VerifySubPenAccess(string, string, int64) error { return nil }
func (s *stubHostdVerifier) KnownSubPenForLabel(string) bool                { return false }
func (s *stubHostdVerifier) IsVerifiedMemberHandle(string) bool             { return false }
func (s *stubHostdVerifier) VerifyDevice(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	return s.fn(nodePub, nowUnix)
}
func (s *stubHostdVerifier) TKAStateID() ([penlock.StateIDSize]byte, error) {
	return [penlock.StateIDSize]byte{1}, nil
}
func (s *stubHostdVerifier) ResolveVerifiedSite(string, int64) (verify.SiteResolution, error) {
	return verify.SiteResolution{}, verify.ErrSiteNotFound
}

func TestSubPenNotifyHandler_AuthAndSweep(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	ownerKey := key.NewNode().Public()
	ownerIP := netip.MustParseAddr("100.64.0.40")
	memberKey := key.NewNode().Public()
	memberIP := netip.MustParseAddr("100.64.0.41")

	makeLookup := func(k key.NodePublic, ip netip.Addr, handle string) PeerLookupFunc {
		pfx := netip.PrefixFrom(ip, 32)
		allowedView := views.SliceOf([]netip.Prefix{pfx})
		return func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					k: {
						PublicKey:    k,
						TailscaleIPs: []netip.Addr{ip},
						AllowedIPs:   &allowedView,
					},
				},
			}, &apitype.WhoIsResponse{
				Node: &tailcfg.Node{
					Key:        k,
					Addresses:  []netip.Prefix{pfx},
					AllowedIPs: []netip.Prefix{pfx},
				},
				UserProfile: &tailcfg.UserProfile{LoginName: handle + "@"},
			}, nil
		}
	}

	t.Run("unlocked notify authorizes owner and rejects regular member", func(t *testing.T) {
		t.Parallel()
		var sweeps atomic.Int32
		hc := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"subpens":[]}`)),
			}, nil
		})}
		cache := newUnlockedSubPenCache(zone, hc, time.Now, func() { sweeps.Add(1) }, func() bool { return true })
		cache.SetServerOwnerHandle("alice")

		rt := &stubNotifyPenRuntime{lookup: makeLookup(memberKey, memberIP, "bob")}
		h := newSubPenNotifyHTTPHandler(rt, "", cache, nil, time.Now)

		reqBob := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
		reqBob.RemoteAddr = memberIP.String() + ":50001"
		recBob := httptest.NewRecorder()
		h.ServeHTTP(recBob, reqBob)
		if recBob.Code != http.StatusForbidden {
			t.Fatalf("regular member notify = %d, want 403", recBob.Code)
		}

		rt.lookup = makeLookup(ownerKey, ownerIP, "alice")
		reqAlice := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
		reqAlice.RemoteAddr = ownerIP.String() + ":50002"
		recAlice := httptest.NewRecorder()
		h.ServeHTTP(recAlice, reqAlice)
		if recAlice.Code != http.StatusNoContent {
			t.Fatalf("owner notify = %d, want 204", recAlice.Code)
		}
		if sweeps.Load() == 0 {
			t.Fatal("expected sweep after unlocked notify")
		}
	})

	t.Run("locked notify triggers SyncPenLock and sweep for Owner, rejects regular member", func(t *testing.T) {
		t.Parallel()
		var sweeps atomic.Int32
		ownerPub := penlock.NodePublicBytes(ownerKey)
		memberPub := penlock.NodePublicBytes(memberKey)
		verifier := &stubHostdVerifier{
			locked: true,
			fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
				if nodePub == ownerPub {
					return verify.VerifiedDevice{EffectiveRole: penlock.RoleOwner}, nil
				}
				if nodePub == memberPub {
					return verify.VerifiedDevice{EffectiveRole: penlock.RoleMember}, nil
				}
				return verify.VerifiedDevice{}, verify.ErrRevoked
			},
		}
		rt := &stubNotifyPenRuntime{
			lookup:   makeLookup(memberKey, memberIP, "bob"),
			verifier: verifier,
		}
		h := newSubPenNotifyHTTPHandler(rt, "", nil, func() { sweeps.Add(1) }, time.Now)

		reqBob := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
		reqBob.RemoteAddr = memberIP.String() + ":50011"
		recBob := httptest.NewRecorder()
		h.ServeHTTP(recBob, reqBob)
		if recBob.Code != http.StatusForbidden {
			t.Fatalf("locked regular member notify = %d, want 403", recBob.Code)
		}

		rt.lookup = makeLookup(ownerKey, ownerIP, "alice")
		reqAlice := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
		reqAlice.RemoteAddr = ownerIP.String() + ":50012"
		recAlice := httptest.NewRecorder()
		h.ServeHTTP(recAlice, reqAlice)
		if recAlice.Code != http.StatusNoContent {
			t.Fatalf("locked owner notify = %d, want 204", recAlice.Code)
		}
		if rt.syncCalls.Load() != 1 || sweeps.Load() == 0 {
			t.Fatalf("locked notify sync=%d sweeps=%d, want 1 and >0", rt.syncCalls.Load(), sweeps.Load())
		}
	})
}

func TestHostd_SubPenShareSpecInvariantsAndTwoLabelStopShare(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"

	// 1. storeNormalizePenConfig rejects mismatched SubPen vs FQDN, accepts valid <single>.<subpen>.<zone>.
	good := &PenConfig{
		Version: PenConfigVersion,
		Zone:    zone,
		Shares: []ShareSpec{{
			Name:   "docs.eng",
			FQDN:   "docs.eng." + zone,
			SubPen: "eng",
			Target: "http://127.0.0.1:8080",
		}},
	}
	if _, err := storeNormalizePenConfig(good, false); err != nil {
		t.Fatalf("valid sub-pen PenConfig rejected: %v", err)
	}

	badMismatch := &PenConfig{
		Version: PenConfigVersion,
		Zone:    zone,
		Shares: []ShareSpec{{
			Name:   "docs.other",
			FQDN:   "docs.other." + zone,
			SubPen: "eng",
			Target: "http://127.0.0.1:8080",
		}},
	}
	if _, err := storeNormalizePenConfig(badMismatch, false); err == nil {
		t.Fatal("expected error for mismatched ShareSpec.SubPen vs FQDN")
	}

	badSlug := &PenConfig{
		Version: PenConfigVersion,
		Zone:    zone,
		Shares: []ShareSpec{{
			Name:   "docs.admin-1",
			FQDN:   "docs.admin-1." + zone,
			SubPen: "admin-1",
			Target: "http://127.0.0.1:8080",
		}},
	}
	if _, err := storeNormalizePenConfig(badSlug, false); err == nil {
		t.Fatal("expected error for reserved admin-* SubPen slug")
	}

	// 2. EnsureShare forbids mutating SubPen in place AND StopShare stops 2-label "docs.eng"!
	dir := t.TempDir()
	cfg := &PenConfig{
		Version: PenConfigVersion,
		Zone:    zone,
		Shares: []ShareSpec{{
			Name:   "docs.eng",
			FQDN:   "docs.eng." + zone,
			SubPen: "eng",
			Target: "http://127.0.0.1:8080",
		}},
	}
	if err := SavePenConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	penDir, err := state.HostPenDir(dir, zone)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&state.AgentConfig{
		Zone: zone, LoginServer: "https://control.example.net", DNSServer: "100.64.0.1",
	}).Save(penDir); err != nil {
		t.Fatal(err)
	}

	ca := newTestCA(t)
	var (
		relMu        sync.Mutex
		releasedPath []string
	)
	meshHC := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/names/") {
			relMu.Lock()
			releasedPath = append(releasedPath, r.URL.Path)
			relMu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		}
		if r.URL.Path == "/api/subpens" {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"subpens":[]}`)),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"member":{"handle":"owner"}}`)),
		}, nil
	})}

	d, err := NewDaemon(DaemonConfig{
		HostsBase: dir,
		OpenPenRuntime: func(_ context.Context, _ PenRuntimeOpenParams) (PenRuntime, error) {
			return &stubNotifyPenRuntime{hc: meshHC}, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	// Attempt to mutate SubPen on existing docs.eng.<zone> share -> must fail!
	if _, err := d.EnsureShare(context.Background(), zone, ShareSpec{
		Name:   "docs.eng",
		FQDN:   "docs.eng." + zone,
		SubPen: "", // attempted mutation!
		Target: "http://127.0.0.1:9090",
	}); err == nil {
		t.Fatal("EnsureShare must forbid mutating SubPen in place")
	}

	// StopShare with 2-label short name "docs.eng" (no zone suffix!) must stop "docs.eng.<zone>"!
	if err := d.StopShare(context.Background(), zone, "docs.eng"); err != nil {
		t.Fatalf("StopShare(2-label docs.eng): %v", err)
	}
	relMu.Lock()
	gotPaths := append([]string(nil), releasedPath...)
	relMu.Unlock()
	if len(gotPaths) != 1 || gotPaths[0] != "/api/names/docs.eng" {
		t.Fatalf("DELETE /api/names paths = %v, want [/api/names/docs.eng]", gotPaths)
	}
}

func makeSubPenTestPeerLookup(k key.NodePublic, ip netip.Addr, handle string) PeerLookupFunc {
	pfx := netip.PrefixFrom(ip, 32)
	allowedView := views.SliceOf([]netip.Prefix{pfx})
	return func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				k: {
					PublicKey:    k,
					TailscaleIPs: []netip.Addr{ip},
					AllowedIPs:   &allowedView,
				},
			},
		}, &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				Key:        k,
				Addresses:  []netip.Prefix{pfx},
				AllowedIPs: []netip.Prefix{pfx},
			},
			UserProfile: &tailcfg.UserProfile{LoginName: handle + "@"},
		}, nil
	}
}

// Regression test for SP-HIGH-12: :41645 /_hogman/pen-lock/revlog duplicate replay
// (accepted == 0) triggers zero sweeps/syncs, and genuinely new RevTargetSubPen entries
// arriving mid-sync trigger exactly one immediate trailing SyncPenLock (plus cooldown
// deferral for subsequent triggers instead of silent drop).
func TestSubPenRevLogCallback_IgnoresDuplicateReplayAndCoalescesTrailingSync(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		changeCalls  atomic.Int32
		syncCalls    atomic.Int32
		sync1Started = make(chan struct{})
		releaseSync1 = make(chan struct{})
		sync2Done    = make(chan struct{})
		sync3Done    = make(chan struct{})
	)

	syncer := newSubPenRevLogSyncer(ctx, 80*time.Millisecond, time.Now, func(context.Context) {
		n := syncCalls.Add(1)
		switch n {
		case 1:
			close(sync1Started)
			<-releaseSync1
		case 2:
			close(sync2Done)
		case 3:
			close(sync3Done)
		}
	})
	cb := makeRevLogPostCallback(func() { changeCalls.Add(1) }, syncer)

	subPenEntries := []penlock.RevocationEntry{{
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetSubPen,
			SubPenSlug: "eng",
		}},
	}}

	// 1. Duplicate replay (accepted == 0) MUST NOT sweep or trigger SyncPenLock.
	for i := 0; i < 5; i++ {
		cb(subPenEntries, 0)
	}
	if changeCalls.Load() != 0 || syncCalls.Load() != 0 {
		t.Fatalf("accepted==0 replay caused change=%d sync=%d, want 0/0", changeCalls.Load(), syncCalls.Load())
	}

	// 2. Genuinely new entry starts sync #1; 3 concurrent new entries mid-sync coalesce
	//    into resyncPending and execute exactly 1 immediate trailing sync #2.
	cb(subPenEntries, 1)
	select {
	case <-sync1Started:
	case <-time.After(2 * time.Second):
		t.Fatal("sync #1 did not start")
	}
	cb(subPenEntries, 1)
	cb(subPenEntries, 1)
	cb(subPenEntries, 1)
	close(releaseSync1)

	select {
	case <-sync2Done:
	case <-time.After(2 * time.Second):
		t.Fatal("trailing sync #2 did not execute immediately after sync #1")
	}

	// Allow runLoop to transition to idle, verify only 2 syncs ran.
	time.Sleep(20 * time.Millisecond)
	if got := syncCalls.Load(); got != 2 {
		t.Fatalf("after in-flight coalescing syncCalls = %d, want 2", got)
	}

	// 3. Another new entry arriving during cooldown (within 80ms) is NOT silently dropped;
	//    it executes after cooldown elapses.
	cb(subPenEntries, 1)
	select {
	case <-sync3Done:
	case <-time.After(2 * time.Second):
		t.Fatal("post-cooldown sync #3 was silently dropped")
	}
}

// Regression test for SP-HIGH-13: authenticated POST /_hogman/subpen/notify forces
// fresh fetches (never suppressed by unprivileged miss throttling or rapid sequential
// removals) and uses trailing-edge coalescing when a pre-removal fetch/sync is in flight.
func TestSubPenNotify_ForcesRefreshAndTrailingCoalescesUnlockedAndLocked(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	ownerKey := key.NewNode().Public()
	ownerIP := netip.MustParseAddr("100.64.0.42")

	t.Run("unlocked notify bypasses miss throttle and trailing-coalesces over in-flight fetch", func(t *testing.T) {
		t.Parallel()
		var (
			mu          sync.Mutex
			now         = time.Unix(1750000000, 0)
			members     = []string{"alice", "bob", "carol", "dave"}
			fetches     atomic.Int32
			sweeps      atomic.Int32
			blockFetch3 atomic.Bool
			fetch3Hit   = make(chan struct{})
			releaseF3   = make(chan struct{})
		)
		hc := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			n := fetches.Add(1)
			// Snapshot members BEFORE blocking so fetch #3 genuinely models a pre-removal response!
			mu.Lock()
			snapMembers := append([]string(nil), members...)
			shouldBlock := n == 3 && blockFetch3.Load()
			mu.Unlock()
			if shouldBlock {
				close(fetch3Hit)
				<-releaseF3
			}
			mvs := make([]serverSubPenMemberView, 0, len(snapMembers))
			for _, h := range snapMembers {
				mvs = append(mvs, serverSubPenMemberView{Handle: h, Role: "member"})
			}
			b, _ := json.Marshal(serverSubPenListResponse{
				SubPens: []serverSubPenView{{Slug: "eng", Members: mvs}},
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(string(b))),
			}, nil
		})}

		cache := newUnlockedSubPenCache(
			zone, hc,
			func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
			func() { sweeps.Add(1) },
			func() bool { return true },
		)
		cache.SetServerOwnerHandle("owner")
		rt := &stubNotifyPenRuntime{lookup: makeSubPenTestPeerLookup(ownerKey, ownerIP, "owner")}
		h := newSubPenNotifyHTTPHandler(rt, "", cache, nil, func() time.Time { mu.Lock(); defer mu.Unlock(); return now })

		// 1. Unprivileged miss triggers fetch #1 and arms 5s lastMissAttempt.
		if code, _ := cache.VerifyUnlockedSubPenAccess(context.Background(), "eng", "charlie"); code != http.StatusForbidden {
			t.Fatalf("charlie miss = %d, want 403", code)
		}
		if fetches.Load() != 1 {
			t.Fatalf("fetches after miss = %d, want 1", fetches.Load())
		}

		// 2. 1s later (< 5s miss window!), Bob is removed and Owner notifies -> MUST force fetch #2 + sweep!
		mu.Lock()
		now = now.Add(time.Second)
		members = []string{"alice", "carol", "dave"}
		mu.Unlock()
		rec1 := httptest.NewRecorder()
		req1 := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
		req1.RemoteAddr = ownerIP.String() + ":51001"
		h.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusNoContent {
			t.Fatalf("notify after bob removal = %d, want 204", rec1.Code)
		}
		if fetches.Load() != 2 {
			t.Fatalf("fetches after forced notify = %d, want 2", fetches.Load())
		}
		if cache.IsHandleAllowedCached("eng", "bob") {
			t.Fatal("bob must be evicted immediately after notify")
		}

		// 3. Pre-removal fetch #3 is in flight (captured snapshot WITH carol);
		//    while in flight, carol is removed and Owner sends notify -> must queue
		//    trailing fetch #4 (WITHOUT carol) and wait for fetch #4 + sweep before 204!
		mu.Lock()
		now = now.Add(6 * time.Second)
		mu.Unlock()
		blockFetch3.Store(true)
		missDone := make(chan struct{})
		go func() {
			defer close(missDone)
			_, _ = cache.VerifyUnlockedSubPenAccess(context.Background(), "eng", "charlie")
		}()
		<-fetch3Hit

		mu.Lock()
		members = []string{"alice", "dave"} // carol removed while fetch #3 is in flight!
		mu.Unlock()

		notifyDone := make(chan int, 1)
		go func() {
			rec2 := httptest.NewRecorder()
			req2 := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
			req2.RemoteAddr = ownerIP.String() + ":51002"
			h.ServeHTTP(rec2, req2)
			notifyDone <- rec2.Code
		}()

		// Give notify a moment to queue pendingNotify, then release stale fetch #3.
		time.Sleep(25 * time.Millisecond)
		close(releaseF3)
		<-missDone

		if code := <-notifyDone; code != http.StatusNoContent {
			t.Fatalf("trailing notify status = %d, want 204", code)
		}
		if fetches.Load() != 4 {
			t.Fatalf("expected trailing fetch #4, got fetches = %d", fetches.Load())
		}
		if cache.IsHandleAllowedCached("eng", "carol") {
			t.Fatal("carol must be evicted before trailing notify returned 204")
		}

		// 4. Rapid sequential removal 1s later (dave removed) -> MUST force fetch #5!
		mu.Lock()
		now = now.Add(time.Second)
		members = []string{"alice"}
		mu.Unlock()
		rec3 := httptest.NewRecorder()
		req3 := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
		req3.RemoteAddr = ownerIP.String() + ":51003"
		h.ServeHTTP(rec3, req3)
		if rec3.Code != http.StatusNoContent {
			t.Fatalf("rapid notify for dave = %d, want 204", rec3.Code)
		}
		if fetches.Load() != 5 {
			t.Fatalf("fetches after rapid dave notify = %d, want 5", fetches.Load())
		}
		if cache.IsHandleAllowedCached("eng", "dave") {
			t.Fatal("dave must be evicted immediately on rapid sequential notify")
		}
	})

	t.Run("locked notify never drops rapid sequential removals and trailing-coalesces mid-sync", func(t *testing.T) {
		t.Parallel()
		ownerPub := penlock.NodePublicBytes(ownerKey)
		var (
			mu          sync.Mutex
			now         = time.Unix(1750000000, 0)
			sweeps      atomic.Int32
			blockSync3  atomic.Bool
			sync3Hit    = make(chan struct{})
			releaseS3   = make(chan struct{})
			syncCounter atomic.Int32
		)
		verifier := &stubHostdVerifier{
			locked: true,
			fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
				if nodePub == ownerPub {
					return verify.VerifiedDevice{EffectiveRole: penlock.RoleOwner}, nil
				}
				return verify.VerifiedDevice{}, verify.ErrRevoked
			},
		}
		rt := &customSyncPenRuntime{
			stubNotifyPenRuntime: stubNotifyPenRuntime{
				lookup:   makeSubPenTestPeerLookup(ownerKey, ownerIP, "alice"),
				verifier: verifier,
			},
			onSync: func(context.Context) error {
				n := syncCounter.Add(1)
				if n == 3 && blockSync3.Load() {
					close(sync3Hit)
					<-releaseS3
				}
				return nil
			},
		}
		h := newSubPenNotifyHTTPHandler(rt, "", nil, func() { sweeps.Add(1) }, func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		})

		doNotify := func(port string) int {
			req := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
			req.RemoteAddr = ownerIP.String() + ":" + port
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec.Code
		}

		// 1. Bob removed at t=0 -> sync #1.
		if code := doNotify("52001"); code != http.StatusNoContent {
			t.Fatalf("notify #1 = %d, want 204", code)
		}
		// 2. Dave removed 2s later (< 5s!) -> MUST run sync #2, NOT skip!
		mu.Lock()
		now = now.Add(2 * time.Second)
		mu.Unlock()
		if code := doNotify("52002"); code != http.StatusNoContent {
			t.Fatalf("rapid notify #2 = %d, want 204", code)
		}
		if syncCounter.Load() != 2 || sweeps.Load() != 2 {
			t.Fatalf("rapid locked notifies sync=%d sweeps=%d, want 2/2", syncCounter.Load(), sweeps.Load())
		}

		// 3. In-flight sync #3 + concurrent notify -> MUST queue trailing sync #4 and wait for it!
		blockSync3.Store(true)
		firstDone := make(chan int, 1)
		go func() { firstDone <- doNotify("52003") }()
		<-sync3Hit

		secondDone := make(chan int, 1)
		go func() { secondDone <- doNotify("52004") }()
		time.Sleep(25 * time.Millisecond)
		close(releaseS3)

		if code := <-firstDone; code != http.StatusNoContent {
			t.Fatalf("first concurrent notify = %d, want 204", code)
		}
		if code := <-secondDone; code != http.StatusNoContent {
			t.Fatalf("second trailing notify = %d, want 204", code)
		}
		if syncCounter.Load() != 4 || sweeps.Load() != 4 {
			t.Fatalf("after trailing locked notify sync=%d sweeps=%d, want 4/4", syncCounter.Load(), sweeps.Load())
		}
	})
}

type customSyncPenRuntime struct {
	stubNotifyPenRuntime
	onSync func(context.Context) error
}

func (c *customSyncPenRuntime) SyncPenLock(ctx context.Context) error {
	c.syncCalls.Add(1)
	if c.onSync != nil {
		return c.onSync(ctx)
	}
	return nil
}

// Regression test for SP-HIGH-14 (hostd side) + SP-LOW-06 (Router sweep side):
//   - SweepUnlockedSubPenSessions sweeps 2-label <share>.<label2>.<zone> sessions with subPen == ""
//     when KnownSubPenForLabel(label2) is true (including reserved label0 like "api.eng.<zone>").
//   - SweepRevokedSessionsWithSelf sweeps "api.eng.<zone>" via ExtractRouteSubPenLabel.
//   - Daemon.AddShare rejects creating a SubPen == "" share whose label2 matches a known sub-pen,
//     and hasSubPenShares returns true for 2-label shares even when SubPen == "".
func TestHostd_SPHigh14AndSPLow06_EmptySubPenSweepAndAddShareRejection(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"

	// 1. Unlocked Router sweep evicts 2-label sessions with subPen == "" (bound or unbound)
	//    when KnownSubPenForLabel matches, while keeping 1-label parent share sessions alive.
	rt := NewRouter(RouterConfig{})
	rt.SetZone(zone)
	var closedSubBound, closedSubUnbound, closedParent atomic.Bool
	sSubBound, _ := rt.Sessions().Register("secret.eng."+zone, nil, func() { closedSubBound.Store(true) })
	sSubBound.BindRoutePeer("", [penlock.PubKeySize]byte{}, "bob")
	_, _ = rt.Sessions().Register("api.eng."+zone, nil, func() { closedSubUnbound.Store(true) })
	_, _ = rt.Sessions().Register("blog."+zone, nil, func() { closedParent.Store(true) })

	evicted := rt.SweepUnlockedSubPenSessions(
		func(subPen, handle string) bool { return subPen == "eng" && handle == "alice" },
		func(label string) bool { return label == "eng" },
	)
	if evicted != 2 {
		t.Fatalf("SweepUnlockedSubPenSessions evicted = %d, want 2", evicted)
	}
	if !closedSubBound.Load() || !closedSubUnbound.Load() {
		t.Fatalf("expected both empty-SubPen 2-label eng sessions evicted (bound=%v unbound=%v)", closedSubBound.Load(), closedSubUnbound.Load())
	}
	if closedParent.Load() {
		t.Fatal("parent 1-label share session must NOT be evicted")
	}

	// 2. Locked Router SweepRevokedSessionsWithSelf enforces KnownSubPenForLabel on
	//    "api.eng.<zone>" even though label0 "api" is reserved!
	rtLocked := NewRouter(RouterConfig{})
	rtLocked.SetZone(zone)
	bobPub := [penlock.PubKeySize]byte{9}
	var lockedClosed atomic.Bool
	sLocked, _ := rtLocked.Sessions().Register("api.eng."+zone, nil, func() { lockedClosed.Store(true) })
	sLocked.BindPeer(bobPub, "01950000-0000-7000-8000-000000000002")
	lockedVer := &spTestKnownSubVerifier{
		stubHostdVerifier: stubHostdVerifier{
			locked: true,
			fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
				return verify.VerifiedDevice{
					Attestation: penlock.DeviceAttestation{
						NodePubKey: bobPub[:],
						MemberID:   "01950000-0000-7000-8000-000000000002",
						Handle:     "bob",
						Kind:       penlock.KindPersonal,
					},
				}, nil
			},
		},
		knownLabel: "eng",
		subPenErr:  verify.ErrSubPenAccessDenied,
	}
	if n := rtLocked.SweepRevokedSessionsWithSelf(lockedVer, [penlock.PubKeySize]byte{}, time.Now().Unix()); n != 1 || !lockedClosed.Load() {
		t.Fatalf("locked sweep on reserved-label0 api.eng.<zone>: n=%d closed=%v, want 1/true", n, lockedClosed.Load())
	}

	// 3. Daemon.AddShare rejects creating a SubPen=="" share whose label2 matches a known
	//    sub-pen on an unlocked pen, and hasSubPenShares returns true for 2-label shares.
	dir := t.TempDir()
	cfg := &PenConfig{
		Version: PenConfigVersion,
		Zone:    zone,
		Shares: []ShareSpec{{
			Name:   "app.alice",
			FQDN:   "app.alice." + zone,
			SubPen: "",
			Target: "http://127.0.0.1:8080",
		}},
	}
	if err := SavePenConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	penDir, _ := state.HostPenDir(dir, zone)
	if err := (&state.AgentConfig{Zone: zone, LoginServer: "https://control.example.net", DNSServer: "100.64.0.1"}).Save(penDir); err != nil {
		t.Fatal(err)
	}
	ca := newTestCA(t)
	meshHC := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/subpens" {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"subpens":[{"slug":"eng","members":[{"handle":"alice"}]}]}`)),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"member":{"handle":"owner"}}`)),
		}, nil
	})}
	d, err := NewDaemon(DaemonConfig{
		HostsBase: dir,
		OpenPenRuntime: func(context.Context, PenRuntimeOpenParams) (PenRuntime, error) {
			return &stubNotifyPenRuntime{hc: meshHC}, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	if !d.hasSubPenShares(zone) {
		t.Fatal("hasSubPenShares must return true whenever any 2-label share exists on the pen")
	}
	if _, err := d.AddShare(context.Background(), zone, ShareSpec{
		Name:   "secret.eng",
		SubPen: "", // intentionally omitted for known sub-pen "eng"!
		Target: "http://127.0.0.1:8081",
	}); err == nil {
		t.Fatal("Daemon.AddShare must reject SubPen==\"\" share whose label2 matches known sub-pen \"eng\"")
	}
}

type spTestKnownSubVerifier struct {
	stubHostdVerifier
	knownLabel string
	subPenErr  error
}

func (s *spTestKnownSubVerifier) KnownSubPenForLabel(label string) bool { return label == s.knownLabel }
func (s *spTestKnownSubVerifier) VerifySubPenAccess(string, string, int64) error {
	return s.subPenErr
}

// Regression test for SP-HIGH-15:
// - owner_handles and admin_handles authorize non-server-owner Parent Owners & Parent Admins.
// - ensureServerOwnerHandle single-flights concurrent callers and enforces 10s failure cooldown.
// - runPeriodic seeds serverOwnerHandle once on startup.
// - newSubPenNotifyHTTPHandler enforces per-peer (2) and global (24) in-flight concurrency caps.
// - notifyAdmins expire once stale past unlockedSubPenHardMaxAge.
func TestUnlockedSubPenNotify_OwnerAdminHandlesCoalescedMeAndConcurrencyCaps(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"

	t.Run("owner_handles and admin_handles authorize non-server-owner Parent Owners and Parent Admins", func(t *testing.T) {
		t.Parallel()
		var sweeps atomic.Int32
		hc := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/api/subpens" {
				b, _ := json.Marshal(serverSubPenListResponse{
					SubPens: []serverSubPenView{{
						Slug:    "eng",
						Members: []serverSubPenMemberView{{Handle: "dave", Role: "member"}},
					}},
					OwnerHandles: []string{"parent-owner"},
					AdminHandles: []string{"parent-admin"},
				})
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(string(b))),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"member":{"handle":"srv-owner"}}`)),
			}, nil
		})}
		cache := newUnlockedSubPenCache(zone, hc, time.Now, func() { sweeps.Add(1) }, func() bool { return true })
		cache.SetServerOwnerHandle("srv-owner")

		for _, tc := range []struct {
			handle   string
			ip       string
			wantCode int
		}{
			{"parent-owner", "100.64.1.1", http.StatusNoContent},
			{"parent-admin", "100.64.1.2", http.StatusNoContent},
			{"dave", "100.64.1.3", http.StatusForbidden},
		} {
			k := key.NewNode().Public()
			ip := netip.MustParseAddr(tc.ip)
			rt := &stubNotifyPenRuntime{lookup: makeSubPenTestPeerLookup(k, ip, tc.handle)}
			h := newSubPenNotifyHTTPHandler(rt, "", cache, nil, time.Now)
			req := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
			req.RemoteAddr = ip.String() + ":53000"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("handle %q notify status = %d, want %d", tc.handle, rec.Code, tc.wantCode)
			}
		}
	})

	t.Run("ensureServerOwnerHandle single-flights and enforces 10s failure cooldown + runPeriodic startup seed", func(t *testing.T) {
		t.Parallel()
		var (
			mu        sync.Mutex
			now       = time.Unix(1750000000, 0)
			meCalls   atomic.Int32
			failMe    atomic.Bool
			meEntered = make(chan struct{})
			releaseMe = make(chan struct{})
		)
		failMe.Store(true)
		hc := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			n := meCalls.Add(1)
			if n == 1 {
				close(meEntered)
				<-releaseMe
			}
			if failMe.Load() {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"error":"down"}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"member":{"handle":"seeded-owner"}}`)),
			}, nil
		})}
		cache := newUnlockedSubPenCache(zone, hc, func() time.Time { mu.Lock(); defer mu.Unlock(); return now }, nil, func() bool { return false })

		// 10 concurrent callers during slow failing /api/me -> single-flight coalesces to 1 call!
		var wg sync.WaitGroup
		for i := 0; i < 10; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				cache.ensureServerOwnerHandle(context.Background())
			}()
		}
		<-meEntered
		time.Sleep(20 * time.Millisecond)
		close(releaseMe)
		wg.Wait()
		if got := meCalls.Load(); got != 1 {
			t.Fatalf("single-flight /api/me calls = %d, want 1", got)
		}

		// Within 10s failure cooldown (+5s) -> zero additional /api/me calls!
		mu.Lock()
		now = now.Add(5 * time.Second)
		mu.Unlock()
		cache.ensureServerOwnerHandle(context.Background())
		if got := meCalls.Load(); got != 1 {
			t.Fatalf("within 10s failure cooldown /api/me calls = %d, want still 1", got)
		}

		// After 10s cooldown (+6s -> total 11s), startup runPeriodic seeds serverOwnerHandle!
		failMe.Store(false)
		mu.Lock()
		now = now.Add(6 * time.Second)
		mu.Unlock()
		pctx, pcancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			cache.runPeriodic(pctx)
		}()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if cache.IsNotifyAuthorizedHandle(context.Background(), "seeded-owner") {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		pcancel()
		<-done
		if !cache.IsNotifyAuthorizedHandle(context.Background(), "seeded-owner") {
			t.Fatal("expected runPeriodic startup to seed serverOwnerHandle")
		}
	})

	t.Run("per-peer (2) and global (24) in-flight concurrency caps return 503", func(t *testing.T) {
		t.Parallel()
		releaseLookup := make(chan struct{})
		entered := make(chan struct{}, 64)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			entered <- struct{}{}
			<-releaseLookup
			return nil, nil, io.EOF
		}
		rt := &stubNotifyPenRuntime{lookup: lookup}
		h := newSubPenNotifyHTTPHandler(rt, "", nil, nil, time.Now)

		// Per-peer cap (2): 2 in-flight from same IP occupy both slots; 3rd gets immediate 503.
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
				req.RemoteAddr = "100.64.2.1:50000"
				h.ServeHTTP(httptest.NewRecorder(), req)
			}()
		}
		<-entered
		<-entered
		req3 := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
		req3.RemoteAddr = "100.64.2.1:50001"
		rec3 := httptest.NewRecorder()
		h.ServeHTTP(rec3, req3)
		if rec3.Code != http.StatusServiceUnavailable {
			t.Fatalf("3rd concurrent request from same peer = %d, want 503", rec3.Code)
		}

		// Global cap (24): occupy remaining 22 global slots from distinct peer IPs -> 25th gets immediate 503!
		for i := 2; i <= 23; i++ {
			ip := netip.AddrFrom4([4]byte{100, 64, 2, byte(i)}).String()
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
				req.RemoteAddr = addr + ":50000"
				h.ServeHTTP(httptest.NewRecorder(), req)
			}(ip)
		}
		for i := 0; i < 22; i++ {
			<-entered
		}
		req25 := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
		req25.RemoteAddr = "100.64.2.99:50000"
		rec25 := httptest.NewRecorder()
		h.ServeHTTP(rec25, req25)
		if rec25.Code != http.StatusServiceUnavailable {
			t.Fatalf("25th global concurrent notify request = %d, want 503", rec25.Code)
		}

		close(releaseLookup)
		wg.Wait()
	})
}

// Regression test for SP-MED-11 (hostd Router side): SetAuthenticatedShareRoute +
// NewShareConcurrencyMiddleware acquires sr.sem strictly AFTER Pen Lock / sub-pen
// authentication succeeds so unauthorized peers waiting on slow syncs cannot cause 503 DoS.
func TestRouterAuthenticatedShareRoute_UnauthorizedPeersDoNotStarveShareSem(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	const fqdn = "docs.eng." + zone

	aliceKey := key.NewNode().Public()
	alicePub := penlock.NodePublicBytes(aliceKey)
	aliceIP := netip.MustParseAddr("100.64.3.10")
	bobKey := key.NewNode().Public()
	bobPub := penlock.NodePublicBytes(bobKey)
	bobIP := netip.MustParseAddr("100.64.3.11")

	alicePfx := netip.PrefixFrom(aliceIP, 32)
	bobPfx := netip.PrefixFrom(bobIP, 32)
	aliceAV := views.SliceOf([]netip.Prefix{alicePfx})
	bobAV := views.SliceOf([]netip.Prefix{bobPfx})

	lookup := func(_ context.Context, addr string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		st := &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{aliceIP}, AllowedIPs: &aliceAV},
				bobKey:   {PublicKey: bobKey, TailscaleIPs: []netip.Addr{bobIP}, AllowedIPs: &bobAV},
			},
		}
		if strings.HasPrefix(addr, aliceIP.String()) {
			return st, &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Key: aliceKey, Addresses: []netip.Prefix{alicePfx}, AllowedIPs: []netip.Prefix{alicePfx}},
				UserProfile: &tailcfg.UserProfile{LoginName: "alice@"},
			}, nil
		}
		return st, &apitype.WhoIsResponse{
			Node:        &tailcfg.Node{Key: bobKey, Addresses: []netip.Prefix{bobPfx}, AllowedIPs: []netip.Prefix{bobPfx}},
			UserProfile: &tailcfg.UserProfile{LoginName: "bob@"},
		}, nil
	}

	syncEntered := make(chan struct{})
	releaseSync := make(chan struct{})
	var syncOnce sync.Once
	gate := share.NewPenLockOnDemandSyncGate(func(context.Context) error {
		syncOnce.Do(func() { close(syncEntered) })
		<-releaseSync
		return nil
	}, time.Now)

	baseVer := &spTestKnownSubVerifier{
		stubHostdVerifier: stubHostdVerifier{
			locked: true,
			fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
				if nodePub == alicePub {
					return verify.VerifiedDevice{Attestation: penlock.DeviceAttestation{
						NodePubKey: alicePub[:], MemberID: "01950000-0000-7000-8000-000000000001", Handle: "alice", Kind: penlock.KindPersonal,
					}}, nil
				}
				return verify.VerifiedDevice{Attestation: penlock.DeviceAttestation{
					NodePubKey: bobPub[:], MemberID: "01950000-0000-7000-8000-000000000002", Handle: "bob", Kind: penlock.KindPersonal,
				}}, nil
			},
		},
		knownLabel: "eng",
	}
	// Custom sub-pen verifier allowing alice, denying bob (which triggers slow on-demand sync!).
	ver := &perMemberSubPenVerifier{
		PenLockVerifier: share.WrapPenLockOnDemandSyncer(baseVer, gate),
		allowUID:        "01950000-0000-7000-8000-000000000001",
	}

	upstreamBlock := make(chan struct{})
	upstreamEntered := make(chan struct{}, 4)
	var holdUpstream atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if holdUpstream.Load() {
			upstreamEntered <- struct{}{}
			<-upstreamBlock
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	router := NewRouter(RouterConfig{
		MaxConcurrentPerShare: 2,
		ShareAcquireTimeout:   20 * time.Millisecond,
	})
	router.SetZone(zone)
	h, cleanup, err := share.NewHandlerWithOptions(&state.ShareConfig{
		Name:   "docs.eng",
		SubPen: "eng",
		Zone:   zone,
		Target: upstream.URL,
	}, share.HandlerOptions{
		Verifier:     ver,
		Lookup:       lookup,
		Sessions:     router.Sessions(),
		PostAuthWrap: router.NewShareConcurrencyMiddleware(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := router.SetAuthenticatedShareRoute(fqdn, h, cleanup); err != nil {
		t.Fatal(err)
	}

	makeTLSReq := func(ip netip.Addr, pub [penlock.PubKeySize]byte) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "https://"+fqdn+"/", nil)
		req.Host = fqdn
		req.TLS = &tls.ConnectionState{ServerName: fqdn}
		req.RemoteAddr = ip.String() + ":55000"
		return req.WithContext(share.WithPinnedPeerNodeKey(req.Context(), pub))
	}

	// Launch 8 concurrent unauthorized Bob requests blocked inside slow on-demand sync!
	var bobWG sync.WaitGroup
	for i := 0; i < 8; i++ {
		bobWG.Add(1)
		go func() {
			defer bobWG.Done()
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, makeTLSReq(bobIP, bobPub))
			if rec.Code != http.StatusForbidden {
				t.Errorf("bob status = %d, want 403", rec.Code)
			}
		}()
	}
	<-syncEntered
	time.Sleep(25 * time.Millisecond)

	// Legitimate member Alice MUST succeed with 200 OK (NOT 503 service busy!).
	recAlice := httptest.NewRecorder()
	router.ServeHTTP(recAlice, makeTLSReq(aliceIP, alicePub))
	if recAlice.Code != http.StatusOK {
		t.Fatalf("legitimate member Alice got %d while 8 unauthorized peers waited on sync, want 200", recAlice.Code)
	}

	close(releaseSync)
	bobWG.Wait()

	// Verify PostAuthWrap STILL enforces MaxConcurrentPerShare (2) for authenticated callers.
	holdUpstream.Store(true)
	var aliceWG sync.WaitGroup
	for i := 0; i < 2; i++ {
		aliceWG.Add(1)
		go func() {
			defer aliceWG.Done()
			router.ServeHTTP(httptest.NewRecorder(), makeTLSReq(aliceIP, alicePub))
		}()
	}
	<-upstreamEntered
	<-upstreamEntered
	recBusy := httptest.NewRecorder()
	router.ServeHTTP(recBusy, makeTLSReq(aliceIP, alicePub))
	if recBusy.Code != http.StatusServiceUnavailable {
		t.Fatalf("3rd concurrent authenticated request = %d, want 503 service busy", recBusy.Code)
	}
	close(upstreamBlock)
	aliceWG.Wait()
}

type perMemberSubPenVerifier struct {
	share.PenLockVerifier
	allowUID string
}

func (p *perMemberSubPenVerifier) TryOnDemandSync(ctx context.Context) bool {
	if od, ok := p.PenLockVerifier.(share.PenLockOnDemandSyncer); ok {
		return od.TryOnDemandSync(ctx)
	}
	return false
}

func (p *perMemberSubPenVerifier) VerifySubPenAccess(_ string, memberID string, _ int64) error {
	if memberID == p.allowUID {
		return nil
	}
	return verify.ErrSubPenAccessDenied
}

// Regression test for SP-MED-12: exact `>= unlockedSubPenHardMaxAge` boundary,
// onSweep invocation on hard-age 503 & stale RefreshCoalesced, and exact deadline
// timer firing in runPeriodic without waiting for the next 30s softTTL tick.
func TestUnlockedSubPenCache_ExactHardMaxAgeBoundaryAndDeadlineTimer(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"

	// Part 1: Exact `== unlockedSubPenHardMaxAge` fails closed and calls onSweep on 503 & stale short-circuit.
	var (
		mu       sync.Mutex
		now      = time.Unix(1750000000, 0)
		failHTTP bool
		sweeps   atomic.Int32
	)
	hc := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		fail := failHTTP
		mu.Unlock()
		if fail {
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":"down"}`)),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"subpens":[{"slug":"eng","members":[{"handle":"alice"}]}]}`)),
		}, nil
	})}
	cache := newUnlockedSubPenCache(zone, hc, func() time.Time { mu.Lock(); defer mu.Unlock(); return now }, func() { sweeps.Add(1) }, func() bool { return true })
	if code, err := cache.VerifyUnlockedSubPenAccess(context.Background(), "eng", "alice"); err != nil || code != http.StatusOK {
		t.Fatalf("initial access = (%d, %v), want 200", code, err)
	}

	// Advance to 2s BEFORE unlockedSubPenHardMaxAge with control down so a failed
	// refresh sets lastMissAttempt without sweeping yet; then advance 2s to EXACTLY
	// == unlockedSubPenHardMaxAge (within the 5s refresh window) and verify the
	// short-circuited RefreshCoalesced STILL sweeps ONCE (SP-MED-12), while
	// repeated 503 checks do NOT re-invoke onSweep() (GS-MED-09).
	mu.Lock()
	failHTTP = true
	now = now.Add(unlockedSubPenHardMaxAge - 2*time.Second)
	mu.Unlock()
	_ = cache.RefreshCoalesced(context.Background(), false)

	mu.Lock()
	now = now.Add(2 * time.Second)
	mu.Unlock()

	if cache.IsHandleAllowedCached("eng", "alice") {
		t.Fatal("IsHandleAllowedCached at exact == unlockedSubPenHardMaxAge MUST return false")
	}
	beforeShortCircuit := sweeps.Load()
	_ = cache.RefreshCoalesced(context.Background(), false)
	if sweeps.Load() != beforeShortCircuit+1 {
		t.Fatalf("expected short-circuited RefreshCoalesced crossing hardMaxAge to invoke onSweep() once; got delta=%d", sweeps.Load()-beforeShortCircuit)
	}

	// Subsequent 503 checks while still in outage MUST NOT re-invoke onSweep() (GS-MED-09 latch).
	latchedSweeps := sweeps.Load()
	for range 5 {
		code, _ := cache.VerifyUnlockedSubPenAccess(context.Background(), "eng", "alice")
		if code != http.StatusServiceUnavailable {
			t.Fatalf("VerifyUnlockedSubPenAccess at exact == hardMaxAge = %d, want 503", code)
		}
	}
	if sweeps.Load() != latchedSweeps {
		t.Fatalf("repeated 503 calls re-invoked onSweep() %d extra times; expected latched 0", sweeps.Load()-latchedSweeps)
	}

	// Recovery resets the latch so a future hardMaxAge breach sweeps once again.
	mu.Lock()
	failHTTP = false
	now = now.Add(unlockedSubPenRefreshWindow + time.Second)
	mu.Unlock()
	if code, err := cache.VerifyUnlockedSubPenAccess(context.Background(), "eng", "alice"); err != nil || code != http.StatusOK {
		t.Fatalf("recovered access = (%d, %v), want 200", code, err)
	}
	mu.Lock()
	failHTTP = true
	now = now.Add(unlockedSubPenHardMaxAge)
	mu.Unlock()
	beforeSecondOutage := sweeps.Load()
	code, _ := cache.VerifyUnlockedSubPenAccess(context.Background(), "eng", "alice")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("VerifyUnlockedSubPenAccess on second outage = %d, want 503", code)
	}
	if sweeps.Load() != beforeSecondOutage+1 {
		t.Fatalf("expected second outage after recovery to invoke onSweep() once; got delta=%d", sweeps.Load()-beforeSecondOutage)
	}

	// Part 2: Exact deadline timer in runPeriodic fires at hardMaxAge (120ms) WITHOUT
	// waiting for the much longer softTTL ticker (5s)!
	var failPart2 atomic.Bool
	var sweepAt atomic.Int64
	sweepCh := make(chan struct{}, 4)
	hc2 := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/me" {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"member":{"handle":"owner"}}`)),
			}, nil
		}
		if failPart2.Load() {
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":"down"}`)),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"subpens":[{"slug":"eng","members":[{"handle":"alice"}]}]}`)),
		}, nil
	})}
	cache2 := newUnlockedSubPenCache(zone, hc2, time.Now, func() {
		sweepAt.Store(time.Now().UnixNano())
		select {
		case sweepCh <- struct{}{}:
		default:
		}
	}, func() bool { return true })
	cache2.softTTL = 5 * time.Second
	cache2.hardMaxAge = 120 * time.Millisecond

	pctx, pcancel := context.WithCancel(context.Background())
	pDone := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(pDone)
		cache2.runPeriodic(pctx)
	}()

	// Wait for initial fetch sweep (membership changed from empty -> {alice}), then kill control.
	select {
	case <-sweepCh:
	case <-time.After(2 * time.Second):
		pcancel()
		t.Fatal("initial startup refresh did not complete")
	}
	failPart2.Store(true)

	// Deadline timer MUST fire right around 120ms (well before 5s softTTL!).
	select {
	case <-sweepCh:
		elapsed := time.Since(start)
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("deadline timer took %v, expected near 120ms (well before 5s softTTL)", elapsed)
		}
		if cache2.IsHandleAllowedCached("eng", "alice") {
			t.Fatal("expected IsHandleAllowedCached == false when deadline timer fired")
		}
	case <-time.After(2 * time.Second):
		pcancel()
		t.Fatal("exact hardMaxAge deadline timer in runPeriodic did not fire")
	}
	pcancel()
	<-pDone
}

// Regression test for SP-MED-13 (hostd notify side): unlocked POST /_hogman/subpen/notify
// enforces verifyPeerNetmapAndWhoIs (ShareeNode, PrimaryRoutes, non-/32 AllowedIPs,
// key mismatch, non-mesh IP) even when handle matches serverOwnerHandle.
func TestUnlockedSubPenNotify_NetmapInvariantsEnforced(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	ownerKey := key.NewNode().Public()
	otherKey := key.NewNode().Public()
	ownerIP := netip.MustParseAddr("100.64.4.10")

	hc := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"subpens":[]}`)),
		}, nil
	})}
	cache := newUnlockedSubPenCache(zone, hc, time.Now, nil, func() bool { return true })
	cache.SetServerOwnerHandle("alice")

	cases := []struct {
		name   string
		remote string
		mutate func(st *ipnstate.Status, who *apitype.WhoIsResponse)
	}{
		{
			name:   "non-mesh IP rejected",
			remote: "192.0.2.55:50000",
			mutate: func(*ipnstate.Status, *apitype.WhoIsResponse) {},
		},
		{
			name:   "ShareeNode rejected",
			remote: ownerIP.String() + ":50000",
			mutate: func(st *ipnstate.Status, _ *apitype.WhoIsResponse) {
				st.Peer[ownerKey].ShareeNode = true
			},
		},
		{
			name:   "PrimaryRoutes subnet router rejected",
			remote: ownerIP.String() + ":50000",
			mutate: func(st *ipnstate.Status, _ *apitype.WhoIsResponse) {
				routes := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")})
				st.Peer[ownerKey].PrimaryRoutes = &routes
			},
		},
		{
			name:   "non-/32 AllowedIPs rejected",
			remote: ownerIP.String() + ":50000",
			mutate: func(st *ipnstate.Status, _ *apitype.WhoIsResponse) {
				wide := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.4.0/24")})
				st.Peer[ownerKey].AllowedIPs = &wide
			},
		},
		{
			name:   "who.Node.Key mismatch rejected",
			remote: ownerIP.String() + ":50000",
			mutate: func(_ *ipnstate.Status, who *apitype.WhoIsResponse) {
				who.Node.Key = otherKey
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			baseLookup := makeSubPenTestPeerLookup(ownerKey, ownerIP, "alice")
			rt := &stubNotifyPenRuntime{
				lookup: func(ctx context.Context, addr string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
					st, who, err := baseLookup(ctx, addr)
					if err != nil {
						return nil, nil, err
					}
					tc.mutate(st, who)
					return st, who, nil
				},
			}
			h := newSubPenNotifyHTTPHandler(rt, "", cache, nil, time.Now)
			req := httptest.NewRequest(http.MethodPost, penlockrt.SubPenNotifyPath, nil)
			req.RemoteAddr = tc.remote
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s: status = %d, want 403", tc.name, rec.Code)
			}
		})
	}
}

// Regression test for SP-MED-14 (hostd side): SyncPenLock invokes onPenLockChange
// unconditionally even when SyncFromControl fails while offline so expired sessions are swept.
func TestTsnetPenRuntime_SyncPenLockFailureStillNotifiesSweep(t *testing.T) {
	t.Parallel()
	fx := newConsoleAuthFixture(t)
	nowFn := func() time.Time { return time.Unix(fx.now, 0) }
	ownerKeyHex := hex.EncodeToString(fx.ownerPub)
	headHex := hex.EncodeToString(fx.head[:])

	mgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.SetPinState(&penlockrt.PinState{
		Version:            penlockrt.PinStateVersion,
		Enabled:            true,
		PenZone:            fx.zone,
		GenesisAUMHash:     headHex,
		TKAStateID:         hex.EncodeToString(fx.stateID[:]),
		HeadAUMHash:        headHex,
		CoreNodePubKey:     hex.EncodeToString(fx.corePub[:]),
		ActiveKeys:         map[string]string{ownerKeyHex: ownerKeyHex},
		CanonicalChain:     map[string]penlockrt.PersistedChainEntry{headHex: {Height: 0, AddedKeyIDs: []string{ownerKeyHex}}},
		OwnerWatermarkUnix: fx.now - 120,
		LastSyncedUnix:     fx.now,
	}); err != nil {
		t.Fatalf("SetPinState: %v", err)
	}

	var sweeps atomic.Int32
	failHC := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, io.ErrUnexpectedEOF
	})}
	rtLocked := &tsnetPenRuntime{
		zone: fx.zone,
		hc:   failHC,
		mgr:  mgr,
	}
	rtLocked.SetSessionInvalidationHooks(func() { sweeps.Add(1) }, nil)
	if err := rtLocked.SyncPenLock(context.Background()); err == nil {
		t.Fatal("expected SyncPenLock error against failing control client")
	}
	if sweeps.Load() != 1 {
		t.Fatalf("sweeps on failed SyncPenLock = %d, want 1 (offline expiry must still be swept)", sweeps.Load())
	}
}

// Regression test for SP-MED-15: ShareSpec.Name is normalized on save/AddShare,
// rejected when mismatched on save/strictLoad/AddShare/CheckInvariants, and
// buildShareHandler always derives sc.Name from spec.FQDN.
func TestHostd_ShareSpecNameNormalizedAndValidatedAgainstFQDN(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"

	// 1. storeNormalizePenConfig(strictLoad=false) normalizes empty Name to expectedName.
	cfgEmpty, err := storeNormalizePenConfig(&PenConfig{
		Version: PenConfigVersion,
		Zone:    zone,
		Shares: []ShareSpec{{
			FQDN:   "docs.eng." + zone,
			Name:   "",
			SubPen: "eng",
			Target: "http://127.0.0.1:8080",
		}},
	}, false)
	if err != nil {
		t.Fatalf("save with empty Name failed: %v", err)
	}
	if cfgEmpty.Shares[0].Name != "docs.eng" {
		t.Fatalf("normalized Name = %q, want \"docs.eng\"", cfgEmpty.Shares[0].Name)
	}

	// 2. storeNormalizePenConfig(strictLoad=false) rejects mismatched Name.
	if _, err := storeNormalizePenConfig(&PenConfig{
		Version: PenConfigVersion,
		Zone:    zone,
		Shares: []ShareSpec{{
			FQDN:   "docs.eng." + zone,
			Name:   "wrong-name",
			SubPen: "eng",
			Target: "http://127.0.0.1:8080",
		}},
	}, false); err == nil {
		t.Fatal("save with mismatched Name must fail")
	}

	// 3. storeNormalizePenConfig(strictLoad=true) rejects empty or mismatched Name.
	for _, badName := range []string{"", "wrong", "DOCS.ENG"} {
		if _, err := storeNormalizePenConfig(&PenConfig{
			Version: PenConfigVersion,
			Zone:    zone,
			Shares: []ShareSpec{{
				FQDN:   "docs.eng." + zone,
				Name:   badName,
				SubPen: "eng",
				Target: "http://127.0.0.1:8080",
			}},
		}, true); err == nil {
			t.Fatalf("strictLoad with Name=%q must fail", badName)
		}
	}

	// 4. LifecycleState.AddShare normalizes empty Name, rejects mismatched Name,
	//    and CheckInvariants rejects spec.Name != expectedName.
	ls := NewLifecycleState()
	if _, err := ls.ConnectPen(ConnectPenInput{Zone: zone, NoConsole: true}); err != nil {
		t.Fatal(err)
	}
	if err := ls.AddShare(zone, ShareSpec{FQDN: "app." + zone, Name: "", Target: "http://127.0.0.1:8080"}); err != nil {
		t.Fatalf("AddShare with empty Name failed: %v", err)
	}
	if got := ls.Pens[zone].Shares["app."+zone].Name; got != "app" {
		t.Fatalf("AddShare normalized Name = %q, want \"app\"", got)
	}
	if err := ls.AddShare(zone, ShareSpec{FQDN: "other." + zone, Name: "wrong", Target: "http://127.0.0.1:8080"}); err == nil {
		t.Fatal("AddShare with mismatched Name must fail")
	}
	corrupt := ls.Clone()
	corrupt.Pens[zone].Shares["app."+zone] = ShareSpec{FQDN: "app." + zone, Name: "spoofed", Target: "http://127.0.0.1:8080"}
	if err := corrupt.CheckInvariants(); err == nil {
		t.Fatal("CheckInvariants must reject spec.Name != expectedName")
	}

	// 5. buildShareHandler always derives sc.Name from spec.FQDN (verifying X-Forwarded-Host).
	var seenFwdHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenFwdHost = r.Header.Get("X-Forwarded-Host")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	d := &Daemon{routerCfg: normalizeRouterConfig(RouterConfig{}), now: time.Now}
	h, cleanup, err := d.buildShareHandler(zone, ShareSpec{
		FQDN:   "real." + zone,
		Name:   "stale-wrong-name",
		Target: upstream.URL,
	}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://real."+zone+"/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("buildShareHandler proxy status = %d, want 200", rec.Code)
	}
	if seenFwdHost != "real."+zone {
		t.Fatalf("X-Forwarded-Host = %q, want %q", seenFwdHost, "real."+zone)
	}
}

// Regression test for I-126 #6: on locked pens, an unknown 2nd label
// (<app>.<label2>.<zone> with SubPen == "") that is NOT a cryptographically
// verified member handle MUST fail closed (403) on both fresh hosts that have
// never synced SubPenPolicy(<label2>) and hosts whose MinObservedSubPenSeq was
// cleared by pruneRemovedKeySubPenSlug — while legitimate delegated parent-pen
// sites (<app>.<verified-handle>.<zone>) continue to serve cleanly!
func TestI126_06_FreshHostAndRemovedKeyPruningFailClosedForUnknownLabel2(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	fx := newZoneFixture(t, zone)
	now := fx.now
	nowFn := func() time.Time { return time.Unix(now, 0) }

	// Add a co-owner authority key so we can later permanently remove it and
	// trigger pruneRemovedKeySubPenSlug clearing MinObservedSubPenSeq["eng"].
	coPub, coPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	coKeyHex := hex.EncodeToString(coPub)
	ownerKeyHex := hex.EncodeToString(fx.ownerPub)
	headHex := hex.EncodeToString(fx.head[:])

	// Sign Alice's MemberDelegation so "alice" is a cryptographically verified member handle.
	aliceMemPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aliceDelRaw, err := penlock.SignMemberDelegation(fx.ownerPriv, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      zone,
		TKAStateID:   fx.stateID[:],
		MemberID:     fx.aliceUID,
		Handle:       "alice",
		MemberPubKey: aliceMemPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      fx.head[:],
		IssuedAt:     now - 60,
		ExpiresAt:    now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
	if err != nil {
		t.Fatal(err)
	}
	pin := &penlockrt.PinState{
		Version:        penlockrt.PinStateVersion,
		Enabled:        true,
		PenZone:        zone,
		GenesisAUMHash: headHex,
		TKAStateID:     hex.EncodeToString(fx.stateID[:]),
		HeadAUMHash:    headHex,
		CoreNodePubKey: hex.EncodeToString(fx.corePub[:]),
		ActiveKeys: map[string]string{
			ownerKeyHex: ownerKeyHex,
			coKeyHex:    coKeyHex,
		},
		CanonicalChain: map[string]penlockrt.PersistedChainEntry{
			headHex: {Height: 0, AddedKeyIDs: []string{ownerKeyHex, coKeyHex}},
		},
		MemberDelegations: map[string]string{
			hex.EncodeToString(aliceMemPub): base64.StdEncoding.EncodeToString(aliceDelRaw),
		},
		DeviceAttestations: map[string]string{
			penlockrt.DirectDeviceKey(hex.EncodeToString(fx.aliceLaptopPub[:])): base64.StdEncoding.EncodeToString(fx.byNode[fx.aliceLaptopPub]),
			penlockrt.DirectDeviceKey(hex.EncodeToString(fx.bobPub[:])):         base64.StdEncoding.EncodeToString(fx.byNode[fx.bobPub]),
		},
		OwnerWatermarkUnix: now - 120,
		LastSyncedUnix:     now,
	}
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatalf("SetPinState: %v", err)
	}

	var syncCalls atomic.Int32
	gate := share.NewPenLockOnDemandSyncGate(func(context.Context) error {
		syncCalls.Add(1)
		return nil
	}, nowFn)
	adapter := &penLockManagerAdapter{mgr: mgr, onDemandSync: gate}

	if mgr.KnownSubPenForLabel("eng") {
		t.Fatal("fresh host must not yet know sub-pen eng")
	}
	if mgr.IsVerifiedMemberHandle("eng") {
		t.Fatal("unknown label eng must not be a verified member handle")
	}
	if !mgr.IsVerifiedMemberHandle("alice") || !mgr.IsVerifiedMemberHandle("ALICE") {
		t.Fatal("expected alice (case-insensitive) to be a verified member handle")
	}

	// Build handlers for secret.eng.<zone> (unknown label2, SubPen == "") and
	// blog.alice.<zone> (verified member handle label2, SubPen == "").
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	rt := NewRouter(RouterConfig{})
	rt.SetZone(zone)
	d := &Daemon{routerCfg: normalizeRouterConfig(RouterConfig{}), now: nowFn}
	penRT := &stubNotifyPenRuntime{verifier: adapter}

	buildLockedRoute := func(fqdn string) http.Handler {
		t.Helper()
		h, cleanup, err := d.buildShareHandler(zone, ShareSpec{
			FQDN:   fqdn,
			SubPen: "", // intentionally omitted!
			Target: upstream.URL,
		}, penRT, rt, nil, gate)
		if err != nil {
			t.Fatalf("buildShareHandler(%s): %v", fqdn, err)
		}
		t.Cleanup(cleanup)
		return h
	}

	hEng := buildLockedRoute("secret.eng." + zone)
	hAlice := buildLockedRoute("blog.alice." + zone)

	reqEng := httptest.NewRequest(http.MethodGet, "https://secret.eng."+zone+"/", nil)
	reqEng = reqEng.WithContext(share.WithPinnedPeerNodeKey(reqEng.Context(), fx.aliceLaptopPub))
	reqEng.RemoteAddr = "100.64.0.10:50001"
	recEng := httptest.NewRecorder()
	hEng.ServeHTTP(recEng, reqEng)
	if recEng.Code != http.StatusForbidden {
		t.Fatalf("fresh host secret.eng.<zone> with SubPen==\"\" status = %d, want 403 fail-closed", recEng.Code)
	}
	if syncCalls.Load() != 1 {
		t.Fatalf("fresh host unknown label2 triggered %d on-demand syncs, want 1", syncCalls.Load())
	}

	// Legitimate delegated parent-pen site blog.alice.<zone> MUST still serve 200 OK!
	reqAlice := httptest.NewRequest(http.MethodGet, "https://blog.alice."+zone+"/", nil)
	reqAlice = reqAlice.WithContext(share.WithPinnedPeerNodeKey(reqAlice.Context(), fx.aliceLaptopPub))
	reqAlice.RemoteAddr = "100.64.0.10:50002"
	recAlice := httptest.NewRecorder()
	hAlice.ServeHTTP(recAlice, reqAlice)
	if recAlice.Code != http.StatusOK {
		t.Fatalf("legitimate delegated parent-pen site blog.alice.<zone> status = %d, want 200", recAlice.Code)
	}

	// Now co-owner signs SubPenPolicy("eng", seq=5), then co-owner is permanently
	// removed and SyncFromControl runs pruneRemovedKeySubPenSlug clearing
	// SubPenPolicies["eng"] AND MinObservedSubPenSeq["eng"].
	engRaw, err := penlock.SignSubPenPolicy(coPriv, penlock.SubPenPolicy{
		Version:    penlock.SchemaVersion,
		PenZone:    zone,
		TKAStateID: fx.stateID[:],
		Slug:       "eng",
		PolicySeq:  5,
		MemberIDs:  []string{fx.aliceUID},
		TKAHead:    fx.head[:],
		IssuedAt:   now - 30,
		ExpiresAt:  now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.MergeLocalSubPenPolicy(engRaw); err != nil {
		t.Fatalf("MergeLocalSubPenPolicy(co-owner eng): %v", err)
	}
	if !mgr.KnownSubPenForLabel("eng") {
		t.Fatal("expected KnownSubPenForLabel(eng) == true while co-owner active")
	}

	// Permanently remove co-owner key and sync an empty state so pruneRemovedKeySubPenSlug
	// deletes both SubPenPolicies["eng"] and MinObservedSubPenSeq["eng"].
	stRem := mgr.PinStateSnapshot()
	delete(stRem.ActiveKeys, coKeyHex)
	if stRem.PermanentlyRemovedKeyIDs == nil {
		stRem.PermanentlyRemovedKeyIDs = make(map[string]bool)
	}
	stRem.PermanentlyRemovedKeyIDs[coKeyHex] = true
	if err := mgr.SetPinState(&stRem); err != nil {
		t.Fatalf("SetPinState(remove co-owner): %v", err)
	}
	emptySyncHC := &http.Client{Transport: subPenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, _ := json.Marshal(penlockrt.StateUploadPayload{PenZone: zone})
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(body)),
		}, nil
	})}
	if _, err := mgr.SyncFromControl(context.Background(), emptySyncHC, zone); err != nil {
		t.Fatalf("SyncFromControl(prune removed key): %v", err)
	}
	postPrunePin := mgr.PinStateSnapshot()
	if postPrunePin.MinObservedSubPenSeq["eng"] != 0 || mgr.KnownSubPenForLabel("eng") {
		t.Fatalf("expected pruneRemovedKeySubPenSlug to clear eng watermark & policy, got minSeq=%d known=%v",
			postPrunePin.MinObservedSubPenSeq["eng"], mgr.KnownSubPenForLabel("eng"))
	}

	// Even AFTER pruneRemovedKeySubPenSlug cleared MinObservedSubPenSeq["eng"],
	// secret.eng.<zone> MUST STILL fail closed with 403!
	reqEngAfterPrune := httptest.NewRequest(http.MethodGet, "https://secret.eng."+zone+"/", nil)
	reqEngAfterPrune = reqEngAfterPrune.WithContext(share.WithPinnedPeerNodeKey(reqEngAfterPrune.Context(), fx.aliceLaptopPub))
	reqEngAfterPrune.RemoteAddr = "100.64.0.10:50003"
	recEngAfterPrune := httptest.NewRecorder()
	hEng.ServeHTTP(recEngAfterPrune, reqEngAfterPrune)
	if recEngAfterPrune.Code != http.StatusForbidden {
		t.Fatalf("post-prune secret.eng.<zone> with SubPen==\"\" status = %d, want 403 fail-closed", recEngAfterPrune.Code)
	}

	// Router.SweepRevokedSessionsWithSelf MUST also evict an active session on
	// unknown label2 secret.eng.<zone> while keeping blog.alice.<zone> alive!
	var engSessClosed, aliceSessClosed atomic.Bool
	sEng, _ := rt.Sessions().Register("secret.eng."+zone, nil, func() { engSessClosed.Store(true) })
	sEng.BindRoutePeer("", fx.aliceLaptopPub, fx.aliceUID)
	sAlice, _ := rt.Sessions().Register("blog.alice."+zone, nil, func() { aliceSessClosed.Store(true) })
	sAlice.BindRoutePeer("", fx.aliceLaptopPub, fx.aliceUID)

	evicted := rt.SweepRevokedSessionsWithSelf(adapter, [penlock.PubKeySize]byte{}, now)
	if evicted != 1 || !engSessClosed.Load() || aliceSessClosed.Load() {
		t.Fatalf("SweepRevokedSessionsWithSelf after prune: evicted=%d engClosed=%v aliceClosed=%v, want (1, true, false)",
			evicted, engSessClosed.Load(), aliceSessClosed.Load())
	}

	// Finally, if a known sub-pen slug collides with a handle name, KnownSubPenForLabel
	// takes precedence and IsVerifiedMemberHandle MUST return false.
	aliceSubPenRaw, err := penlock.SignSubPenPolicy(fx.ownerPriv, penlock.SubPenPolicy{
		Version:    penlock.SchemaVersion,
		PenZone:    zone,
		TKAStateID: fx.stateID[:],
		Slug:       "alice",
		PolicySeq:  1,
		MemberIDs:  []string{fx.aliceUID},
		TKAHead:    fx.head[:],
		IssuedAt:   now,
		ExpiresAt:  now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.MergeLocalSubPenPolicy(aliceSubPenRaw); err != nil {
		t.Fatalf("MergeLocalSubPenPolicy(alice): %v", err)
	}
	if mgr.IsVerifiedMemberHandle("alice") {
		t.Fatal("IsVerifiedMemberHandle must return false whenever KnownSubPenForLabel(label) is true")
	}
}

// Regression test for I-126 #8: SweepRevokedSessionsWithSelf MUST evict any
// sub-pen-bound or 2-label route session whose nodePub is zero instead of
// letting it survive the sweep.
func TestI126_08_RouterSweepEvictsZeroNodePubSubPenAndTwoLabelSessions(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"

	ver := &spTestKnownSubVerifier{
		stubHostdVerifier: stubHostdVerifier{
			locked: true,
			fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
				return verify.VerifiedDevice{}, verify.ErrRevoked
			},
		},
		knownLabel: "eng",
		subPenErr:  nil,
	}

	// 1. Single sub-pen-bound session with zero nodePub MUST be evicted (closed == 1).
	rtSingle := NewRouter(RouterConfig{})
	rtSingle.SetZone(zone)
	var singleClosed atomic.Bool
	sSingle, _ := rtSingle.Sessions().Register("app.eng."+zone, nil, func() { singleClosed.Store(true) })
	sSingle.BindRoutePeer("eng", [penlock.PubKeySize]byte{}, "01950000-0000-7000-8000-000000000001")
	if closed := rtSingle.SweepRevokedSessionsWithSelf(ver, [penlock.PubKeySize]byte{}, time.Now().Unix()); closed != 1 || !singleClosed.Load() {
		t.Fatalf("SweepRevokedSessionsWithSelf(zero nodePub sub-pen session): closed=%d callback=%v, want (1, true)", closed, singleClosed.Load())
	}

	// 2. Mix of zero-nodePub sessions: explicit subPen + empty-subPen 2-label route
	//    MUST both be evicted, while 1-label parent share session stays alive.
	rtMix := NewRouter(RouterConfig{})
	rtMix.SetZone(zone)
	var subClosed, twoLabelClosed, parentClosed atomic.Bool
	sSub, _ := rtMix.Sessions().Register("docs.eng."+zone, nil, func() { subClosed.Store(true) })
	sSub.BindRoutePeer("eng", [penlock.PubKeySize]byte{}, "")
	_, _ = rtMix.Sessions().Register("secret.unknown."+zone, nil, func() { twoLabelClosed.Store(true) })
	_, _ = rtMix.Sessions().Register("blog."+zone, nil, func() { parentClosed.Store(true) })

	if closed := rtMix.SweepRevokedSessionsWithSelf(ver, [penlock.PubKeySize]byte{}, time.Now().Unix()); closed != 2 {
		t.Fatalf("SweepRevokedSessionsWithSelf(mix zero nodePub): closed=%d, want 2", closed)
	}
	if !subClosed.Load() || !twoLabelClosed.Load() {
		t.Fatalf("expected both sub-pen and 2-label zero-nodePub sessions evicted (sub=%v twoLabel=%v)", subClosed.Load(), twoLabelClosed.Load())
	}
	if parentClosed.Load() {
		t.Fatal("1-label parent share session with zero nodePub should not be evicted")
	}
}
