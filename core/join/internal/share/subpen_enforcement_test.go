package share

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

type stubSyncingPenLockVerifier struct {
	stubPenLockVerifier
	syncFn func(ctx context.Context) error
}

func (s *stubSyncingPenLockVerifier) SyncPenLock(ctx context.Context) error {
	if s.syncFn == nil {
		return nil
	}
	return s.syncFn(ctx)
}

type stubSubPenAccessChecker struct {
	fn func(ctx context.Context, subPen, handle string) (int, error)
}

func (s *stubSubPenAccessChecker) VerifyUnlockedSubPenAccess(ctx context.Context, subPen, handle string) (int, error) {
	if s == nil || s.fn == nil {
		return http.StatusServiceUnavailable, errors.New("checker unavailable")
	}
	return s.fn(ctx, subPen, handle)
}

func makeSubPenWhoIs(nodeKey key.NodePublic, ip netip.Addr, handle string, tagged bool) (*ipnstate.Status, *apitype.WhoIsResponse) {
	pfx := netip.PrefixFrom(ip, 32)
	allowedView := views.SliceOf([]netip.Prefix{pfx})
	p := &ipnstate.PeerStatus{
		PublicKey:    nodeKey,
		TailscaleIPs: []netip.Addr{ip},
		AllowedIPs:   &allowedView,
	}
	n := &tailcfg.Node{
		Key:        nodeKey,
		Addresses:  []netip.Prefix{pfx},
		AllowedIPs: []netip.Prefix{pfx},
	}
	if tagged {
		n.Tags = []string{"tag:server"}
	}
	var up *tailcfg.UserProfile
	if handle != "" {
		up = &tailcfg.UserProfile{
			LoginName: handle + "@",
		}
	}
	return &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{nodeKey: p},
	}, &apitype.WhoIsResponse{
		Node:        n,
		UserProfile: up,
	}
}

func TestLockedSubPenEnforcement_FailClosedAndStatusMapping(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	aliceKey := key.NewNode().Public()
	alicePub := mustNodePub32(t, aliceKey)
	aliceUID := mustUUIDv7(t)
	aliceIP := netip.MustParseAddr("100.64.0.10")
	st, who := makeSubPenWhoIs(aliceKey, aliceIP, "alice", false)

	lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return st, who, nil
	}

	t.Run("spec.SubPen empty still fails closed via KnownSubPenForLabel(label2)", func(t *testing.T) {
		t.Parallel()
		var (
			errMu  sync.Mutex
			subErr error = verify.ErrSubPenAccessDenied
		)
		var syncCalls atomic.Int32

		verifier := &stubSyncingPenLockVerifier{
			stubPenLockVerifier: stubPenLockVerifier{
				locked: true,
				fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
					if nodePub != alicePub {
						return verify.VerifiedDevice{}, verify.ErrRevoked
					}
					return verify.VerifiedDevice{
						Attestation: penlock.DeviceAttestation{
							NodePubKey: alicePub[:],
							MemberID:   aliceUID,
							Handle:     "alice",
							Kind:       penlock.KindPersonal,
						},
					}, nil
				},
				knownSubFn: func(label string) bool { return label == "eng" },
				subPenFn: func(slug, memberID string, _ int64) error {
					if slug != "eng" || memberID != aliceUID {
						return verify.ErrSubPenAccessDenied
					}
					errMu.Lock()
					defer errMu.Unlock()
					return subErr
				},
			},
			syncFn: func(context.Context) error { syncCalls.Add(1); return nil },
		}

		// Intentionally pass configuredSubPen == "" with a 2-label sub-pen route!
		h := wrapWithPenLockAndLookup(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
			false,
			verifier,
			lookup,
			nil,
			func() time.Time { return time.Unix(1750000000, 0) },
			nil,
			"docs.eng."+zone,
			zone,
			"", // configuredSubPen intentionally empty!
			nil,
		)

		// 1. Denied caller gets 403 and triggers 1 coalesced sync retry.
		req := httptest.NewRequest(http.MethodGet, "https://docs.eng."+zone+"/", nil)
		req = req.WithContext(WithPinnedPeerNodeKey(req.Context(), alicePub))
		req.RemoteAddr = aliceIP.String() + ":12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("denied sub-pen request = %d, want 403", rec.Code)
		}
		if syncCalls.Load() != 1 {
			t.Fatalf("syncCalls = %d, want 1", syncCalls.Load())
		}

		// 2. Second request within 10s coalesce window does NOT re-trigger sync.
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req)
		if rec2.Code != http.StatusForbidden {
			t.Fatalf("second denied request = %d, want 403", rec2.Code)
		}
		if syncCalls.Load() != 1 {
			t.Fatalf("coalesced syncCalls = %d, want still 1", syncCalls.Load())
		}

		// 3. ErrRevLogGap / ErrClockUnsynced / ErrAuthorityNotReady map to 503 Service Unavailable!
		for _, transient := range []error{verify.ErrRevLogGap, verify.ErrClockUnsynced, verify.ErrAuthorityNotReady} {
			errMu.Lock()
			subErr = transient
			errMu.Unlock()
			rec503 := httptest.NewRecorder()
			h.ServeHTTP(rec503, req)
			if rec503.Code != http.StatusServiceUnavailable {
				t.Fatalf("err %v -> status %d, want 503", transient, rec503.Code)
			}
		}

		// 4. ErrSubPenDeleted & ErrSubPenSeqConflict map to 403 Forbidden!
		for _, fatal := range []error{verify.ErrSubPenDeleted, verify.ErrSubPenSeqConflict} {
			errMu.Lock()
			subErr = fatal
			errMu.Unlock()
			rec403 := httptest.NewRecorder()
			h.ServeHTTP(rec403, req)
			if rec403.Code != http.StatusForbidden {
				t.Fatalf("err %v -> status %d, want 403", fatal, rec403.Code)
			}
		}

		// 5. Once allowed, returns 200 OK!
		errMu.Lock()
		subErr = nil
		errMu.Unlock()
		recOK := httptest.NewRecorder()
		h.ServeHTTP(recOK, req)
		if recOK.Code != http.StatusOK {
			t.Fatalf("allowed sub-pen request = %d, want 200", recOK.Code)
		}
	})
}

func TestUnlockedSubPenEnforcement_FailClosedAndStatusMapping(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	aliceKey := key.NewNode().Public()
	aliceIP := netip.MustParseAddr("100.64.0.21")

	cases := []struct {
		name      string
		handle    string
		tagged    bool
		checkCode int
		checkErr  error
		wantCode  int
	}{
		{"active member allowed", "alice", false, http.StatusOK, nil, http.StatusOK},
		{"non-member denied 403", "bob", false, http.StatusForbidden, errors.New("denied"), http.StatusForbidden},
		{"stale cache 503", "alice", false, http.StatusServiceUnavailable, errors.New("stale"), http.StatusServiceUnavailable},
		{"empty handle fails closed 403", "", false, http.StatusOK, nil, http.StatusForbidden},
		{"tagged server node fails closed 403", "alice", true, http.StatusOK, nil, http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st, who := makeSubPenWhoIs(aliceKey, aliceIP, tc.handle, tc.tagged)
			h := wrapWithPenLockAndLookup(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
				false,
				&stubPenLockVerifier{locked: false},
				func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) { return st, who, nil },
				nil,
				nil,
				nil,
				"docs.eng."+zone,
				zone,
				"eng",
				&stubSubPenAccessChecker{fn: func(_ context.Context, subPen, handle string) (int, error) {
					if subPen != "eng" || handle != tc.handle {
						return http.StatusForbidden, errors.New("mismatch")
					}
					return tc.checkCode, tc.checkErr
				}},
			)
			req := httptest.NewRequest(http.MethodGet, "https://docs.eng."+zone+"/", nil)
			req.RemoteAddr = aliceIP.String() + ":23456"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("%s: got %d, want %d", tc.name, rec.Code, tc.wantCode)
			}
		})
	}
}

func TestSessionTracker_RouteAwareSweepKillsSubPenOnlyOnLockedAndUnlocked(t *testing.T) {
	t.Parallel()
	const zone = "demo.example.net"
	aliceKey := key.NewNode().Public()
	alicePub := mustNodePub32(t, aliceKey)
	aliceUID := mustUUIDv7(t)
	aliceIP := netip.MustParseAddr("100.64.0.31")

	for _, locked := range []bool{true, false} {
		mode := "unlocked"
		if locked {
			mode = "locked"
		}
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			tracker := NewSessionTracker()
			st, who := makeSubPenWhoIs(aliceKey, aliceIP, "alice", false)
			lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
				return st, who, nil
			}
			verifier := &stubPenLockVerifier{
				locked: locked,
				fn: func(nodePub [penlock.PubKeySize]byte, _ int64) (verify.VerifiedDevice, error) {
					return verify.VerifiedDevice{
						Attestation: penlock.DeviceAttestation{
							NodePubKey: alicePub[:],
							MemberID:   aliceUID,
							Handle:     "alice",
							Kind:       penlock.KindPersonal,
						},
					}, nil
				},
				knownSubFn: func(label string) bool { return label == "eng" },
				subPenFn:   func(slug, memberID string, _ int64) error { return nil },
			}
			checker := &stubSubPenAccessChecker{fn: func(context.Context, string, string) (int, error) {
				return http.StatusOK, nil
			}}

			// Two live long-lived streaming handlers (simulating WebSockets/SSE):
			// 1. Sub-pen route docs.eng.<zone>
			// 2. Parent-pen route home-app.<zone>
			subStarted := make(chan struct{})
			subCanceled := make(chan struct{})
			parentStarted := make(chan struct{})
			parentCanceled := make(chan struct{})
			parentDone := make(chan struct{})

			subHandler := wrapWithPenLockAndLookup(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					close(subStarted)
					<-r.Context().Done()
					close(subCanceled)
				}),
				false, verifier, lookup, nil, nil, tracker, "docs.eng."+zone, zone, "eng", checker,
			)
			parentHandler := wrapWithPenLockAndLookup(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					close(parentStarted)
					select {
					case <-r.Context().Done():
						close(parentCanceled)
					case <-parentDone:
					}
				}),
				false, verifier, lookup, nil, nil, tracker, "home-app."+zone, zone, "", checker,
			)

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodGet, "https://docs.eng."+zone+"/ws", nil)
				if locked {
					req = req.WithContext(WithPinnedPeerNodeKey(req.Context(), alicePub))
				}
				req.RemoteAddr = aliceIP.String() + ":40001"
				subHandler.ServeHTTP(httptest.NewRecorder(), req)
			}()
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodGet, "https://home-app."+zone+"/ws", nil)
				if locked {
					req = req.WithContext(WithPinnedPeerNodeKey(req.Context(), alicePub))
				}
				req.RemoteAddr = aliceIP.String() + ":40002"
				parentHandler.ServeHTTP(httptest.NewRecorder(), req)
			}()

			<-subStarted
			<-parentStarted

			// Sweep revoking ONLY sub-pen "eng" for alice (parent pen remains allowed!).
			evicted := tracker.Sweep(func(route, subPen string, nodePub [32]byte, memberID string) bool {
				if subPen == "eng" {
					if locked && (nodePub != alicePub || memberID != aliceUID) {
						t.Errorf("locked binding mismatch: pub=%x id=%q", nodePub, memberID)
					}
					if !locked && memberID != "alice" {
						t.Errorf("unlocked binding mismatch: handle=%q", memberID)
					}
					return false
				}
				return true
			})
			if evicted != 1 {
				t.Fatalf("%s: Sweep evicted %d sessions, want exactly 1 (sub-pen only)", mode, evicted)
			}

			select {
			case <-subCanceled:
			case <-time.After(2 * time.Second):
				t.Fatalf("%s: sub-pen connection was NOT terminated by Sweep", mode)
			}
			select {
			case <-parentCanceled:
				t.Fatalf("%s: parent-pen connection was erroneously killed by sub-pen Sweep!", mode)
			case <-time.After(50 * time.Millisecond):
			}

			close(parentDone)
			wg.Wait()
		})
	}
}
