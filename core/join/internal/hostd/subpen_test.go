package hostd

import (
	"context"
	"crypto/tls"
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

	// 4. Notify authorization checks server owner and sub-pen admin, rejects regular member.
	if !cache.IsNotifyAuthorizedHandle(context.Background(), "owner") {
		t.Fatal("expected server owner to be notify-authorized")
	}
	if !cache.IsNotifyAuthorizedHandle(context.Background(), "alice") {
		t.Fatal("expected sub-pen admin alice to be notify-authorized")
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
