package share

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"tailscale.com/tka"
)

type stubPenLockVerifier struct {
	locked  bool
	corePub [penlock.PubKeySize]byte
	fn      func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error)
}

func (s *stubPenLockVerifier) IsLocked() bool { return s.locked }
func (s *stubPenLockVerifier) CoreNodePubKey() [penlock.PubKeySize]byte {
	return s.corePub
}
func (s *stubPenLockVerifier) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	if s.fn == nil {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	return s.fn(nodePub, nowUnix)
}

func mustNodePub32(t *testing.T, k key.NodePublic) [penlock.PubKeySize]byte {
	t.Helper()
	if k.IsZero() {
		t.Fatal("zero NodePublic")
	}
	return penlock.NodePublicBytes(k)
}

func mustUUIDv7(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	return id.String()
}

type realVerifierFixture struct {
	zone       string
	now        int64
	ownerPub   ed25519.PublicKey
	ownerPriv  ed25519.PrivateKey
	snap       verify.AuthoritySnapshot
	rev        verify.RevocationState
	coreKey    key.NodePublic
	corePub    [penlock.PubKeySize]byte
	aliceKey   key.NodePublic
	alicePub   [penlock.PubKeySize]byte
	aliceID    string
	serverKey  key.NodePublic
	serverPub  [penlock.PubKeySize]byte
	revokedKey key.NodePublic
	revokedPub [penlock.PubKeySize]byte
	expiredKey key.NodePublic
	expiredPub [penlock.PubKeySize]byte
	byNode     map[[penlock.PubKeySize]byte][]byte
}

func newRealVerifierFixture(t *testing.T) *realVerifierFixture {
	t.Helper()
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID, _, err := penlock.KeyIDFromEd25519Public(ownerPub)
	if err != nil {
		t.Fatal(err)
	}
	var stateID [penlock.StateIDSize]byte
	var head [penlock.HashSize]byte
	copy(stateID[:], []byte("0123456789abcdef"))
	head[0] = 0x42

	coreKey := key.NewNode().Public()
	corePub := mustNodePub32(t, coreKey)
	aliceKey := key.NewNode().Public()
	alicePub := mustNodePub32(t, aliceKey)
	serverKey := key.NewNode().Public()
	serverPub := mustNodePub32(t, serverKey)
	revokedKey := key.NewNode().Public()
	revokedPub := mustNodePub32(t, revokedKey)
	expiredKey := key.NewNode().Public()
	expiredPub := mustNodePub32(t, expiredKey)

	const zone = "bobo.pens.example.test"
	const now int64 = 1760000000

	aliceID := mustUUIDv7(t)
	revokedID := mustUUIDv7(t)
	expiredID := mustUUIDv7(t)

	signDev := func(nodePub [penlock.PubKeySize]byte, memberID, handle, kind, role, label string, issuedAt, expiresAt int64) []byte {
		raw, err := penlock.SignDeviceAttestation(ownerPriv, penlock.DeviceAttestation{
			PenZone:     zone,
			TKAStateID:  stateID[:],
			NodePubKey:  nodePub[:],
			MemberID:    memberID,
			Handle:      handle,
			Kind:        kind,
			Role:        role,
			RoleEpoch:   1,
			DeviceLabel: label,
			TKAHead:     head[:],
			IssuedAt:    issuedAt,
			ExpiresAt:   expiresAt,
		})
		if err != nil {
			t.Fatalf("SignDeviceAttestation(%s): %v", handle, err)
		}
		return raw
	}

	snap := verify.AuthoritySnapshot{
		PenZone:    zone,
		TKAStateID: stateID,
		Head:       head,
		Genesis:    head,
		ActiveKeyIDs: map[[penlock.PubKeySize]byte]ed25519.PublicKey{
			keyID: ownerPub,
		},
		CanonicalChain: map[[penlock.HashSize]byte]verify.ChainEntry{
			head: {Hash: head, Height: 1, AddedKeyIDs: [][penlock.PubKeySize]byte{keyID}},
		},
		CoreNodePubKey: corePub,
	}
	rev := verify.NewRevocationState()
	rev.RevokedMembers[revokedID] = verify.MemberRevocation{Permanent: true}

	byNode := map[[penlock.PubKeySize]byte][]byte{
		alicePub:   signDev(alicePub, aliceID, "alice", penlock.KindPersonal, penlock.RoleMember, "Alice Laptop", now-60, now+3600),
		serverPub:  signDev(serverPub, aliceID, "alice", penlock.KindServer, "", "App Box", now-60, now+3600),
		revokedPub: signDev(revokedPub, revokedID, "mallory", penlock.KindPersonal, penlock.RoleMember, "Mallory Phone", now-60, now+3600),
		expiredPub: signDev(expiredPub, expiredID, "bob", penlock.KindPersonal, penlock.RoleMember, "Bob Old", now-7200, now-60),
		corePub:    signDev(corePub, aliceID, "alice", penlock.KindPersonal, penlock.RoleOwner, "Core Spoof", now-60, now+3600),
	}

	return &realVerifierFixture{
		zone:       zone,
		now:        now,
		ownerPub:   ownerPub,
		ownerPriv:  ownerPriv,
		snap:       snap,
		rev:        rev,
		coreKey:    coreKey,
		corePub:    corePub,
		aliceKey:   aliceKey,
		alicePub:   alicePub,
		aliceID:    aliceID,
		serverKey:  serverKey,
		serverPub:  serverPub,
		revokedKey: revokedKey,
		revokedPub: revokedPub,
		expiredKey: expiredKey,
		expiredPub: expiredPub,
		byNode:     byNode,
	}
}

func (f *realVerifierFixture) verifier(locked bool) *stubPenLockVerifier {
	return &stubPenLockVerifier{
		locked:  locked,
		corePub: f.corePub,
		fn: func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
			raw, ok := f.byNode[nodePub]
			if !ok {
				return verify.VerifiedDevice{}, verify.ErrNodeKeyMismatch
			}
			return verify.VerifyShareCaller(f.snap, f.rev, raw, nodePub, nowUnix, f.now-120)
		},
	}
}

func TestUniquePeerNodeKeyForIPInvariants(t *testing.T) {
	t.Parallel()
	aliceKey := key.NewNode().Public()
	alicePub := mustNodePub32(t, aliceKey)
	bobKey := key.NewNode().Public()
	coreKey := key.NewNode().Public()
	corePub := mustNodePub32(t, coreKey)
	selfKey := key.NewNode().Public()

	prefixSlice := func(pfxs ...string) *views.Slice[netip.Prefix] {
		out := make([]netip.Prefix, 0, len(pfxs))
		for _, s := range pfxs {
			out = append(out, netip.MustParsePrefix(s))
		}
		v := views.SliceOf(out)
		return &v
	}
	tagSlice := func(tags ...string) *views.Slice[string] {
		v := views.SliceOf(tags)
		return &v
	}

	t.Run("valid single IPv4 peer with exact /32 AllowedIPs", func(t *testing.T) {
		st := &ipnstate.Status{
			Self: &ipnstate.PeerStatus{
				PublicKey:    selfKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")},
			},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				aliceKey: {
					PublicKey:    aliceKey,
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
					AllowedIPs:   prefixSlice("100.64.0.10/32"),
				},
			},
		}
		got, err := UniquePeerNodeKeyForIP(st, netip.MustParseAddr("::ffff:100.64.0.10"), corePub)
		if err != nil || got != alicePub {
			t.Fatalf("UniquePeerNodeKeyForIP = (%x, %v), want (%x, nil)", got, err, alicePub)
		}
	})

	t.Run("valid dual-stack Headscale peer with matching ULA /128", func(t *testing.T) {
		st := &ipnstate.Status{
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				aliceKey: {
					PublicKey: aliceKey,
					TailscaleIPs: []netip.Addr{
						netip.MustParseAddr("100.64.0.10"),
						netip.MustParseAddr("fd7a:115c:a1e0::10"),
					},
					AllowedIPs: prefixSlice("100.64.0.10/32", "fd7a:115c:a1e0::10/128"),
				},
			},
		}
		got, err := UniquePeerNodeKeyForIP(st, netip.MustParseAddr("100.64.0.10"), corePub)
		if err != nil || got != alicePub {
			t.Fatalf("dual-stack UniquePeerNodeKeyForIP = (%x, %v), want (%x, nil)", got, err, alicePub)
		}
	})

	rejected := []struct {
		name string
		st   *ipnstate.Status
		ip   netip.Addr
	}{
		{name: "nil status", st: nil, ip: netip.MustParseAddr("100.64.0.10")},
		{name: "IPv6 caller", st: &ipnstate.Status{}, ip: netip.MustParseAddr("fd7a:115c:a1e0::10")},
		{name: "non-mesh IPv4", st: &ipnstate.Status{}, ip: netip.MustParseAddr("192.168.1.10")},
		{
			name: "core IP 100.64.0.1 rejected",
			ip:   netip.MustParseAddr("100.64.0.1"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}},
				},
			},
		},
		{
			name: "core PublicKey rejected even on non-core IP",
			ip:   netip.MustParseAddr("100.64.0.9"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					coreKey: {PublicKey: coreKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.9")}},
				},
			},
		},
		{
			name: "self IP rejected",
			ip:   netip.MustParseAddr("100.64.0.20"),
			st: &ipnstate.Status{
				Self: &ipnstate.PeerStatus{PublicKey: selfKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")}},
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.20")}},
				},
			},
		},
		{
			name: "zero peer PublicKey rejected",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}},
				},
			},
		},
		{
			name: "map key differs from PublicKey",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					bobKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}},
				},
			},
		},
		{
			name: "zero matching peers",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st:   &ipnstate.Status{Peer: map[key.NodePublic]*ipnstate.PeerStatus{}},
		},
		{
			name: "duplicate TailscaleIP across two peers",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}},
					bobKey:   {PublicKey: bobKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}},
				},
			},
		},
		{
			name: "overlapping subnet route on sibling peer",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}, AllowedIPs: prefixSlice("100.64.0.10/32")},
					bobKey:   {PublicKey: bobKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.11")}, AllowedIPs: prefixSlice("100.64.0.0/24")},
				},
			},
		},
		{
			name: "non-/32 subnet route in AllowedIPs",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}, AllowedIPs: prefixSlice("100.64.0.0/24")},
				},
			},
		},
		{
			name: "extra /32 in AllowedIPs",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}, AllowedIPs: prefixSlice("100.64.0.10/32", "100.64.0.11/32")},
				},
			},
		},
		{
			name: "mismatched AllowedIPs",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}, AllowedIPs: prefixSlice("100.64.0.11/32")},
				},
			},
		},
		{
			name: "unowned IPv6 in AllowedIPs",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}, AllowedIPs: prefixSlice("100.64.0.10/32", "fd7a:115c:a1e0::10/128")},
				},
			},
		},
		{
			name: "IPv6 subnet route in AllowedIPs",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {
						PublicKey:    aliceKey,
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10"), netip.MustParseAddr("fd7a:115c:a1e0::10")},
						AllowedIPs:   prefixSlice("100.64.0.10/32", "fd7a:115c:a1e0::/48"),
					},
				},
			},
		},
		{
			name: "tag:server rejected",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}, Tags: tagSlice("tag:server")},
				},
			},
		},
		{
			name: "tag:infra rejected",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}, Tags: tagSlice("tag:infra")},
				},
			},
		},
		{
			name: "expired peer rejected",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}, Expired: true},
				},
			},
		},
		{
			name: "nil AllowedIPs fails closed (H3)",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}},
				},
			},
		},
		{
			name: "PrimaryRoutes subnet router rejected",
			ip:   netip.MustParseAddr("100.64.0.10"),
			st: &ipnstate.Status{
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					aliceKey: {PublicKey: aliceKey, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}, PrimaryRoutes: prefixSlice("192.168.1.0/24")},
				},
			},
		},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := UniquePeerNodeKeyForIP(tc.st, tc.ip, corePub); err == nil {
				t.Fatalf("UniquePeerNodeKeyForIP(%s) unexpectedly succeeded with %x", tc.name, got)
			}
		})
	}
}

func TestPenLockUnconditionalAcrossAllShareTypes(t *testing.T) {
	t.Parallel()
	fx := newRealVerifierFixture(t)
	nowFn := func() time.Time { return time.Unix(fx.now, 0) }

	// 1. Folder share fixture.
	folderDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(folderDir, "hello.txt"), []byte("folder-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. HTTP backend fixture (shared by HTTP without & with identity headers).
	var httpHits atomic.Int32
	httpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.Header().Set("X-Seen-Handle", r.Header.Get("X-Hogman-Handle"))
		w.Header().Set("X-Seen-Node", r.Header.Get("X-Hogman-Node"))
		w.Header().Set("X-Seen-IP", r.Header.Get("X-Hogman-IP"))
		w.Header().Set("X-Seen-Tags", r.Header.Get("X-Hogman-Tags"))
		_, _ = io.WriteString(w, "http-ok")
	}))
	defer httpBackend.Close()

	// 3. Unix socket backend fixture (Unix only).
	var unixHits atomic.Int32
	var sockPath string
	if runtime.GOOS != "windows" {
		sockDir, err := os.MkdirTemp("", "hlk")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sockPath = filepath.Join(sockDir, "app.sock")
		unixLn, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		unixSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			unixHits.Add(1)
			w.Header().Set("X-Seen-Handle", r.Header.Get("X-Hogman-Handle"))
			_, _ = io.WriteString(w, "unix-ok")
		})}
		go func() { _ = unixSrv.Serve(unixLn) }()
		t.Cleanup(func() { _ = unixSrv.Close() })
	}

	// Lying legacy resolver that claims "owner" if ever invoked on a locked pen.
	var legacyResolverCalls atomic.Int32
	lyingResolver := func(context.Context, string) (*PeerIdentity, error) {
		legacyResolverCalls.Add(1)
		return &PeerIdentity{Handle: "owner", Node: "spoofed-node", IP: "100.64.0.10"}, nil
	}

	shares := []struct {
		name     string
		cfg      *state.ShareConfig
		path     string
		wantBody string
		hitCount *atomic.Int32
		checkID  bool
	}{
		{
			name:     "folder_share",
			cfg:      &state.ShareConfig{Name: "files", Zone: fx.zone, Target: folderDir, Folder: true},
			path:     "/hello.txt",
			wantBody: "folder-secret",
		},
		{
			name:     "http_without_identity_headers",
			cfg:      &state.ShareConfig{Name: "app", Zone: fx.zone, Target: httpBackend.URL, IdentityHeaders: false},
			path:     "/",
			wantBody: "http-ok",
			hitCount: &httpHits,
		},
		{
			name:     "http_with_identity_headers",
			cfg:      &state.ShareConfig{Name: "idapp", Zone: fx.zone, Target: httpBackend.URL, IdentityHeaders: true},
			path:     "/",
			wantBody: "http-ok",
			hitCount: &httpHits,
			checkID:  true,
		},
	}
	if runtime.GOOS != "windows" {
		shares = append(shares, struct {
			name     string
			cfg      *state.ShareConfig
			path     string
			wantBody string
			hitCount *atomic.Int32
			checkID  bool
		}{
			name:     "unix_socket_share",
			cfg:      &state.ShareConfig{Name: "sock", Zone: fx.zone, Target: "unix://" + sockPath, IdentityHeaders: false},
			path:     "/",
			wantBody: "unix-ok",
			hitCount: &unixHits,
		})
	}

	for _, sc := range shares {
		t.Run(sc.name, func(t *testing.T) {
			verifier := fx.verifier(true)
			h, closeH, err := NewHandlerWithPenLock(sc.cfg, lyingResolver, verifier, nowFn)
			if err != nil {
				t.Fatalf("NewHandlerWithPenLock: %v", err)
			}
			defer closeH()

			send := func(ctx context.Context, remoteAddr string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, sc.path, nil).WithContext(ctx)
				req.RemoteAddr = remoteAddr
				// Attempt header spoofing on every request.
				req.Header.Set("X-Hogman-Handle", "spoofed-owner")
				req.Header.Set("X-Hogman-Tags", "tag:admin")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				return rec
			}

			beforeHits := int32(0)
			if sc.hitCount != nil {
				beforeHits = sc.hitCount.Load()
			}

			// 1. Missing ConnContext pin -> 403.
			if rec := send(context.Background(), "100.64.0.10:50000"); rec.Code != http.StatusForbidden {
				t.Fatalf("missing pin: got %d, want 403", rec.Code)
			}
			// 2. Zero pinned key -> 403.
			if rec := send(WithPinnedPeerNodeKey(context.Background(), [penlock.PubKeySize]byte{}), "100.64.0.10:50000"); rec.Code != http.StatusForbidden {
				t.Fatalf("zero pin: got %d, want 403", rec.Code)
			}
			// 3. Pinned error (even alongside valid key) -> 403.
			errCtx := WithPinnedPeerError(WithPinnedPeerNodeKey(context.Background(), fx.alicePub), errors.New("netmap conflict"))
			if rec := send(errCtx, "100.64.0.10:50000"); rec.Code != http.StatusForbidden {
				t.Fatalf("pinned err: got %d, want 403", rec.Code)
			}
			// 4. Core IP 100.64.0.1 rejected -> 403.
			if rec := send(WithPinnedPeerNodeKey(context.Background(), fx.alicePub), "100.64.0.1:50000"); rec.Code != http.StatusForbidden {
				t.Fatalf("core IP: got %d, want 403", rec.Code)
			}
			// 5. CoreNodePubKey rejected -> 403.
			if rec := send(WithPinnedPeerNodeKey(context.Background(), fx.corePub), "100.64.0.10:50000"); rec.Code != http.StatusForbidden {
				t.Fatalf("core pubkey: got %d, want 403", rec.Code)
			}
			// 6. Server caller (kind == "server") rejected -> 403.
			if rec := send(WithPinnedPeerNodeKey(context.Background(), fx.serverPub), "100.64.0.11:50000"); rec.Code != http.StatusForbidden {
				t.Fatalf("server caller: got %d, want 403", rec.Code)
			}
			// 7. Revoked member rejected -> 403.
			if rec := send(WithPinnedPeerNodeKey(context.Background(), fx.revokedPub), "100.64.0.12:50000"); rec.Code != http.StatusForbidden {
				t.Fatalf("revoked member: got %d, want 403", rec.Code)
			}
			// 8. Expired attestation rejected -> 403.
			if rec := send(WithPinnedPeerNodeKey(context.Background(), fx.expiredPub), "100.64.0.13:50000"); rec.Code != http.StatusForbidden {
				t.Fatalf("expired caller: got %d, want 403", rec.Code)
			}

			// Verify backend was NEVER touched by any rejected caller.
			if sc.hitCount != nil && sc.hitCount.Load() != beforeHits {
				t.Fatalf("backend was hit %d times on rejected requests, want 0", sc.hitCount.Load()-beforeHits)
			}

			// 9. RevLogGap, ClockUnsynced, LockPinViolation, and AuthorityNotReady return 503 Service Unavailable (L1).
			for _, tc503 := range []struct {
				name string
				err  error
				want string
			}{
				{name: "revlog_gap", err: verify.ErrRevLogGap, want: "revocation log gap"},
				{name: "clock_unsynced", err: verify.ErrClockUnsynced, want: "clock unsynced"},
				{name: "lock_pin_violation", err: penlockrt.ErrLockPinViolation, want: "unavailable"},
				{name: "authority_not_ready", err: verify.ErrAuthorityNotReady, want: "unavailable"},
			} {
				v503 := &stubPenLockVerifier{
					locked:  true,
					corePub: fx.corePub,
					fn: func([penlock.PubKeySize]byte, int64) (verify.VerifiedDevice, error) {
						return verify.VerifiedDevice{}, tc503.err
					},
				}
				h503, close503, err := NewHandlerWithPenLock(sc.cfg, lyingResolver, v503, nowFn)
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodGet, sc.path, nil).WithContext(WithPinnedPeerNodeKey(context.Background(), fx.alicePub))
				req.RemoteAddr = "100.64.0.10:50000"
				rec := httptest.NewRecorder()
				h503.ServeHTTP(rec, req)
				close503()
				if rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("%s: got %d, want 503", tc503.name, rec.Code)
				}
				if !strings.Contains(rec.Body.String(), tc503.want) {
					t.Fatalf("%s: body=%q want substring %q", tc503.name, rec.Body.String(), tc503.want)
				}
			}

			// 10. Valid attested personal caller succeeds!
			rec := send(WithPinnedPeerNodeKey(context.Background(), fx.alicePub), "100.64.0.10:50000")
			if rec.Code != http.StatusOK {
				t.Fatalf("valid caller: got %d body=%q, want 200", rec.Code, rec.Body.String())
			}
			if rec.Body.String() != sc.wantBody {
				t.Fatalf("valid caller body=%q, want %q", rec.Body.String(), sc.wantBody)
			}
			if sc.checkID {
				if got := rec.Header().Get("X-Seen-Handle"); got != "alice" {
					t.Fatalf("X-Hogman-Handle = %q, want attested \"alice\"", got)
				}
				if got := rec.Header().Get("X-Seen-Node"); got != "AliceLaptop" {
					t.Fatalf("X-Hogman-Node = %q, want sanitized DeviceLabel \"AliceLaptop\"", got)
				}
				if got := rec.Header().Get("X-Seen-IP"); got != "100.64.0.10" {
					t.Fatalf("X-Hogman-IP = %q, want \"100.64.0.10\"", got)
				}
				if got := rec.Header().Get("X-Seen-Tags"); got != "" {
					t.Fatalf("X-Hogman-Tags = %q, want empty", got)
				}
			}
		})
	}

	if legacyResolverCalls.Load() != 0 {
		t.Fatalf("legacy WhoIs resolver was called %d times on locked pen, want 0", legacyResolverCalls.Load())
	}
}

func TestPenLockConnContextAndAttestedIdentityStrictChecks(t *testing.T) {
	t.Parallel()
	fx := newRealVerifierFixture(t)
	nowFn := func() time.Time { return time.Unix(fx.now, 0) }

	// Issue an attestation for alice with empty DeviceLabel to verify
	// X-Hogman-Node is omitted (never falling back to untrusted who.Node.ComputedName, H3).
	noLabelKey := key.NewNode().Public()
	noLabelPub := mustNodePub32(t, noLabelKey)
	var stateID [penlock.StateIDSize]byte
	copy(stateID[:], fx.snap.TKAStateID[:])
	noLabelRaw, err := penlock.SignDeviceAttestation(fx.ownerPriv, penlock.DeviceAttestation{
		PenZone:    fx.zone,
		TKAStateID: stateID[:],
		NodePubKey: noLabelPub[:],
		MemberID:   fx.aliceID,
		Handle:     "alice",
		Kind:       penlock.KindPersonal,
		Role:       penlock.RoleMember,
		RoleEpoch:  1,
		TKAHead:    fx.snap.Head[:],
		IssuedAt:   fx.now - 60,
		ExpiresAt:  fx.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	fx.byNode[noLabelPub] = noLabelRaw

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Handle", r.Header.Get("X-Hogman-Handle"))
		w.Header().Set("X-Seen-Node", r.Header.Get("X-Hogman-Node"))
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	verifier := fx.verifier(true)
	h, closeH, err := NewHandlerWithPenLock(&state.ShareConfig{
		Name:            "id",
		Zone:            fx.zone,
		Target:          backend.URL,
		IdentityHeaders: true,
	}, nil, verifier, nowFn)
	if err != nil {
		t.Fatal(err)
	}
	defer closeH()

	allowed32 := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")})
	validStatus := &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			noLabelKey: {
				PublicKey:    noLabelKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
				AllowedIPs:   &allowed32,
			},
		},
	}

	// Case 1: Matching WhoIs handle + empty DeviceLabel -> 200 OK, X-Hogman-Handle="alice", X-Hogman-Node omitted (never ComputedName).
	fakeConn1 := &stubAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 54321}}
	ccOK := penLockConnContextWithLookup(verifier, func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return validStatus, &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				Key:          noLabelKey,
				ComputedName: "spoofed-computed-name",
				AllowedIPs:   []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")},
			},
			UserProfile: &tailcfg.UserProfile{LoginName: "alice@"},
		}, nil
	})
	ctx1 := ccOK(context.Background(), fakeConn1)
	if err := PinnedPeerError(ctx1); err != nil {
		t.Fatalf("unexpected pinned error: %v", err)
	}
	req1 := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx1)
	req1.RemoteAddr = "100.64.0.10:54321"
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200", rec1.Code)
	}
	if got := rec1.Header().Get("X-Seen-Handle"); got != "alice" {
		t.Fatalf("X-Hogman-Handle = %q, want \"alice\"", got)
	}
	if got := rec1.Header().Get("X-Seen-Node"); got != "" {
		t.Fatalf("X-Hogman-Node = %q, want empty when DeviceLabel is unattested (H3)", got)
	}

	// Case 2: WhoIs lies in UserProfile.LoginName ("owner@") while attested handle is "alice" -> MUST reject 403 + Connection: close + close conn (H3).
	fakeConn2 := &stubAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 54321}}
	ccLie := penLockConnContextWithLookup(verifier, func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return validStatus, &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				Key:          noLabelKey,
				ComputedName: "alice-air",
				AllowedIPs:   []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")},
			},
			UserProfile: &tailcfg.UserProfile{LoginName: "owner@"},
		}, nil
	})
	ctx2 := ccLie(context.Background(), fakeConn2)
	req2 := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx2)
	req2.RemoteAddr = "100.64.0.10:54321"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("WhoIs handle mismatch: status=%d, want 403 (H3)", rec2.Code)
	}
	if rec2.Header().Get("Connection") != "close" || !fakeConn2.closed.Load() {
		t.Fatalf("WhoIs handle mismatch must set Connection: close and close conn (header=%q closed=%v)", rec2.Header().Get("Connection"), fakeConn2.closed.Load())
	}

	// Case 3: Mid-connection IP swap after ConnContext pin -> per-request WhoIs detects key change and closes conn (H3).
	fakeConn3 := &stubAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 54321}}
	var lookupCount atomic.Int32
	swappedStatus := &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			fx.aliceKey: {
				PublicKey:    fx.aliceKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
				AllowedIPs:   &allowed32,
			},
		},
	}
	ccSwap := penLockConnContextWithLookup(verifier, func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		if lookupCount.Add(1) == 1 {
			return validStatus, &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Key: noLabelKey, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")}},
				UserProfile: &tailcfg.UserProfile{LoginName: "alice@"},
			}, nil
		}
		return swappedStatus, &apitype.WhoIsResponse{
			Node:        &tailcfg.Node{Key: fx.aliceKey, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")}},
			UserProfile: &tailcfg.UserProfile{LoginName: "alice@"},
		}, nil
	})
	ctx3 := ccSwap(context.Background(), fakeConn3)
	req3 := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx3)
	req3.RemoteAddr = "100.64.0.10:54321"
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusForbidden || !fakeConn3.closed.Load() {
		t.Fatalf("mid-connection key swap: status=%d closed=%v, want 403 + closed (H3)", rec3.Code, fakeConn3.closed.Load())
	}

	// Case 4: WhoIs failure modes (including empty AllowedIPs) must all pin an error and fail closed 403.
	badLookups := []struct {
		name string
		who  *apitype.WhoIsResponse
		err  error
	}{
		{name: "lookup_error", err: errors.New("localapi failed")},
		{name: "nil_node", who: &apitype.WhoIsResponse{}},
		{name: "unsigned_peerapi_only", who: &apitype.WhoIsResponse{Node: &tailcfg.Node{Key: noLabelKey, UnsignedPeerAPIOnly: true, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")}}}},
		{name: "whois_tagged", who: &apitype.WhoIsResponse{Node: &tailcfg.Node{Key: noLabelKey, Tags: []string{"tag:server"}, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")}}}},
		{name: "whois_expired", who: &apitype.WhoIsResponse{Node: &tailcfg.Node{Key: noLabelKey, Expired: true, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")}}}},
		{name: "whois_key_mismatch", who: &apitype.WhoIsResponse{Node: &tailcfg.Node{Key: fx.aliceKey, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")}}}},
		{name: "whois_empty_allowed_ips", who: &apitype.WhoIsResponse{Node: &tailcfg.Node{Key: noLabelKey}}},
		{name: "whois_subnet_allowed_ip", who: &apitype.WhoIsResponse{Node: &tailcfg.Node{Key: noLabelKey, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")}}}},
	}
	for _, tc := range badLookups {
		t.Run(tc.name, func(t *testing.T) {
			fc := &stubAddrConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 54321}}
			cc := penLockConnContextWithLookup(verifier, func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
				if tc.err != nil {
					return nil, nil, tc.err
				}
				return validStatus, tc.who, nil
			})
			ctx := cc(context.Background(), fc)
			if PinnedPeerError(ctx) == nil {
				t.Fatalf("%s: expected PinnedPeerError != nil", tc.name)
			}
			if _, ok := PinnedPeerNodeKey(ctx); ok {
				t.Fatalf("%s: expected no pinned node key on failure", tc.name)
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
			req.RemoteAddr = "100.64.0.10:54321"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s: status=%d, want 403", tc.name, rec.Code)
			}
		})
	}
}

func TestPenLockUnlockedPreservesLegacyBehavior(t *testing.T) {
	t.Parallel()
	fx := newRealVerifierFixture(t)
	unlocked := fx.verifier(false)

	// 1. ConnContext is a no-op when unlocked (lookup never invoked).
	lookupCalls := 0
	cc := penLockConnContextWithLookup(unlocked, func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		lookupCalls++
		return nil, nil, errors.New("should not be called")
	})
	baseCtx := context.Background()
	if got := cc(baseCtx, nil); got != baseCtx {
		t.Fatal("unlocked ConnContext modified ctx")
	}
	if lookupCalls != 0 {
		t.Fatalf("unlocked ConnContext called lookup %d times, want 0", lookupCalls)
	}

	// 2. Folder share serves without ConnContext pin when unlocked.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.txt"), []byte("public-in-pen"), 0o600); err != nil {
		t.Fatal(err)
	}
	fh, closeF, err := NewHandlerWithPenLock(&state.ShareConfig{Name: "docs", Zone: fx.zone, Target: dir, Folder: true}, nil, unlocked, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeF()
	fRec := httptest.NewRecorder()
	fh.ServeHTTP(fRec, httptest.NewRequest(http.MethodGet, "/index.txt", nil))
	if fRec.Code != http.StatusOK || fRec.Body.String() != "public-in-pen" {
		t.Fatalf("unlocked folder: code=%d body=%q", fRec.Code, fRec.Body.String())
	}

	// 3. HTTP identity-headers share still uses legacy PeerResolver when unlocked.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Handle", r.Header.Get("X-Hogman-Handle"))
		_, _ = io.WriteString(w, "legacy-ok")
	}))
	defer backend.Close()
	hh, closeH, err := NewHandlerWithPenLock(&state.ShareConfig{
		Name:            "legacy",
		Zone:            fx.zone,
		Target:          backend.URL,
		IdentityHeaders: true,
	}, func(context.Context, string) (*PeerIdentity, error) {
		return &PeerIdentity{Handle: "bob", Node: "bob-box", IP: "100.64.0.99"}, nil
	}, unlocked, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeH()
	hRec := httptest.NewRecorder()
	hh.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if hRec.Code != http.StatusOK || hRec.Header().Get("X-Seen-Handle") != "bob" {
		t.Fatalf("unlocked identity share: code=%d handle=%q", hRec.Code, hRec.Header().Get("X-Seen-Handle"))
	}
}

func TestPenLockEndToEndHTTPServerConnContext(t *testing.T) {
	t.Parallel()
	fx := newRealVerifierFixture(t)
	nowFn := func() time.Time { return time.Unix(fx.now, 0) }

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Handle", r.Header.Get("X-Hogman-Handle"))
		w.Header().Set("X-Seen-Node", r.Header.Get("X-Hogman-Node"))
		_, _ = io.WriteString(w, "e2e-ok")
	}))
	defer backend.Close()

	verifier := fx.verifier(true)
	h, closeH, err := NewHandlerWithPenLock(&state.ShareConfig{
		Name:            "e2e",
		Zone:            fx.zone,
		Target:          backend.URL,
		IdentityHeaders: true,
	}, nil, verifier, nowFn)
	if err != nil {
		t.Fatal(err)
	}
	defer closeH()

	allowed32 := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")})
	st := &ipnstate.Status{
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			fx.aliceKey: {
				PublicKey:    fx.aliceKey,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
				AllowedIPs:   &allowed32,
			},
		},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Wrap accepted connections with a synthetic mesh RemoteAddr (100.64.0.10:55555)
	// so http.Server.ConnContext runs the exact pre-TLS pinning path end-to-end.
	srv := &http.Server{
		Handler: h,
		ConnContext: penLockConnContextWithLookup(verifier, func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, &apitype.WhoIsResponse{
				Node: &tailcfg.Node{
					Key:          fx.aliceKey,
					ComputedName: "alice-book",
					AllowedIPs:   []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")},
				},
				UserProfile: &tailcfg.UserProfile{LoginName: "alice@"},
			}, nil
		}),
	}
	go func() {
		_ = srv.Serve(&remoteAddrListener{Listener: ln, remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 55555}})
	}()
	defer srv.Close()

	resp, err := http.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "e2e-ok" {
		t.Fatalf("e2e status=%d body=%q", resp.StatusCode, string(body))
	}
	if got := resp.Header.Get("X-Seen-Handle"); got != "alice" {
		t.Fatalf("e2e X-Hogman-Handle = %q, want \"alice\"", got)
	}
	if got := resp.Header.Get("X-Seen-Node"); got != "AliceLaptop" {
		t.Fatalf("e2e X-Hogman-Node = %q, want \"AliceLaptop\"", got)
	}
}

type remoteAddrListener struct {
	net.Listener
	remote net.Addr
}

func (l *remoteAddrListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &stubAddrConn{Conn: c, remote: l.remote}, nil
}

type stubAddrConn struct {
	net.Conn
	remote net.Addr
	closed atomic.Bool
}

func (c *stubAddrConn) RemoteAddr() net.Addr { return c.remote }
func (c *stubAddrConn) Close() error {
	c.closed.Store(true)
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

type stubShareTKAClient struct {
	status       *ipnstate.TailnetLockStatus
	statusErr    error
	log          []ipnstate.TailnetLockUpdate
	netStatus    *ipnstate.Status
	netStatusErr error
}

func makeDefaultCoreNetStatus(coreNP key.NodePublic) *ipnstate.Status {
	allowedCore := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")})
	infraTags := views.SliceOf([]string{"tag:infra"})
	return &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			coreNP: {
				PublicKey:    coreNP,
				TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
				AllowedIPs:   &allowedCore,
				Tags:         &infraTags,
			},
		},
	}
}

func (s *stubShareTKAClient) Status(context.Context) (*ipnstate.Status, error) {
	if s.netStatusErr != nil {
		return nil, s.netStatusErr
	}
	return s.netStatus, nil
}

func (s *stubShareTKAClient) TailnetLockStatus(context.Context) (*ipnstate.TailnetLockStatus, error) {
	if s.statusErr != nil {
		return nil, s.statusErr
	}
	return s.status, nil
}
func (s *stubShareTKAClient) TailnetLockInit(context.Context, []tka.Key, [][]byte, []byte) (*ipnstate.TailnetLockStatus, error) {
	return nil, errors.New("unsupported")
}
func (s *stubShareTKAClient) TailnetLockLog(context.Context, int) ([]ipnstate.TailnetLockUpdate, error) {
	return s.log, nil
}
func (s *stubShareTKAClient) TailnetLockSign(context.Context, key.NodePublic, []byte) error {
	return nil
}
func (s *stubShareTKAClient) TailnetLockModify(context.Context, []tka.Key, []tka.Key) error {
	return nil
}
func (s *stubShareTKAClient) TailnetLockDisable(context.Context, []byte) error { return nil }

func TestEnsureSharePenLockFailClosedAndGenesisPin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ownerTL := key.NewTLPrivate()
	ownerPub := ownerTL.Public().Verifier()
	mem := &tka.Mem{}
	auth, genAUM, err := tka.Create(mem, tka.State{
		Keys:              []tka.Key{{Kind: tka.Key25519, Votes: 2, Public: ownerPub}},
		DisablementValues: [][]byte{tka.DisablementKDF([]byte("test-disablement"))},
		StateID1:          0x1234,
		StateID2:          0x5678,
	}, ownerTL)
	if err != nil {
		t.Fatal(err)
	}
	genHash := genAUM.Hash()
	var headArr [32]byte
	copy(headArr[:], genHash[:])
	tkaStatus := &ipnstate.TailnetLockStatus{
		Enabled:       true,
		Head:          &headArr,
		StateID:       0x1234,
		NodeKeySigned: true,
		TrustedKeys: []ipnstate.TKAKey{{
			Kind:  tka.Key25519.String(),
			Key:   ownerTL.Public(),
			Votes: 2,
		}},
	}
	tkaLog := []ipnstate.TailnetLockUpdate{{
		Hash:   genHash,
		Change: genAUM.MessageKind.String(),
		Raw:    genAUM.Serialize(),
	}}
	_ = auth

	t.Run("refuses_unlocked_serve_when_tka_enabled_without_pin", func(t *testing.T) {
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		closed := false
		lc := &stubShareTKAClient{
			status:    tkaStatus,
			log:       tkaLog,
			netStatus: makeDefaultCoreNetStatus(key.NewNode().Public()),
		}
		err = ensureSharePenLockWithClient(ctx, dir, "bobo.pens.example.test", lc, func() { closed = true }, nil, mgr)
		if err == nil || !IsPermanent(err) || !closed {
			t.Fatalf("missing pin on locked pen: err=%v perm=%v closed=%v, want Permanent err + closed (C4)", err, IsPermanent(err), closed)
		}
	})

	t.Run("stages_and_verifies_pending_genesis_pin", func(t *testing.T) {
		dir := t.TempDir()
		if err := savePendingSharePin(dir, &PendingSharePin{
			PenZone:        "bobo.pens.example.test",
			GenesisAUMHash: hex.EncodeToString(genHash[:]),
		}); err != nil {
			t.Fatal(err)
		}
		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		coreNP := key.NewNode().Public()
		wantCore := penlock.NodePublicBytes(coreNP)
		lc := &stubShareTKAClient{
			status:    tkaStatus,
			log:       tkaLog,
			netStatus: makeDefaultCoreNetStatus(coreNP),
		}
		if err := ensureSharePenLockWithClient(ctx, dir, "bobo.pens.example.test", lc, nil, nil, mgr); err != nil {
			t.Fatalf("valid pending pin failed: %v", err)
		}
		if !mgr.IsLocked() {
			t.Fatal("manager must be locked after verifying pending pin")
		}
		// H-4: headless share with empty pending.CoreNodePubKey must resolve & pin CoreNodePubKey from 100.64.0.1/32!
		if gotCore := mgr.CoreNodePubKey(); gotCore != wantCore {
			t.Fatalf("CoreNodePubKey = %x, want resolved %x (H-4)", gotCore, wantCore)
		}
		if _, err := os.Stat(filepath.Join(dir, pendingSharePinFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pending pin file should be removed after lock succeeds, stat err=%v", err)
		}
	})

	t.Run("headless_share_fails_closed_on_ambiguous_or_missing_core_peer_H4", func(t *testing.T) {
		// Case A: duplicate peers claiming 100.64.0.1 -> immediate Permanent fail-closed.
		dir := t.TempDir()
		if err := savePendingSharePin(dir, &PendingSharePin{
			PenZone:        "bobo.pens.example.test",
			GenesisAUMHash: hex.EncodeToString(genHash[:]),
		}); err != nil {
			t.Fatal(err)
		}
		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		c1, c2 := key.NewNode().Public(), key.NewNode().Public()
		allowedCore := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")})
		ambig := &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				c1: {PublicKey: c1, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}, AllowedIPs: &allowedCore},
				c2: {PublicKey: c2, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}, AllowedIPs: &allowedCore},
			},
		}
		closed := false
		lc := &stubShareTKAClient{status: tkaStatus, log: tkaLog, netStatus: ambig}
		if err := ensureSharePenLockWithClient(ctx, dir, "bobo.pens.example.test", lc, func() { closed = true }, nil, mgr); err == nil || !IsPermanent(err) || !closed {
			t.Fatalf("ambiguous 100.64.0.1 core peer: err=%v perm=%v closed=%v, want Permanent + closed", err, IsPermanent(err), closed)
		}

		// Case B: missing 100.64.0.1 until ctx deadline -> fails closed, does NOT lock with zero CoreNodePubKey.
		dir2 := t.TempDir()
		if err := savePendingSharePin(dir2, &PendingSharePin{
			PenZone:        "bobo.pens.example.test",
			GenesisAUMHash: hex.EncodeToString(genHash[:]),
		}); err != nil {
			t.Fatal(err)
		}
		mgr2, err := penlockrt.NewManager(dir2, nil)
		if err != nil {
			t.Fatal(err)
		}
		shortCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		lcMissing := &stubShareTKAClient{
			status:    tkaStatus,
			log:       tkaLog,
			netStatus: &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}},
		}
		if err := ensureSharePenLockWithClient(shortCtx, dir2, "bobo.pens.example.test", lcMissing, nil, nil, mgr2); err == nil || mgr2.IsLocked() {
			t.Fatalf("missing core peer must fail closed: err=%v locked=%v", err, mgr2.IsLocked())
		}

		// Case C (L4): 100.64.0.1/32 peer WITHOUT tag:infra MUST fail closed!
		untaggedCore := key.NewNode().Public()
		untaggedSt := &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				untaggedCore: {
					PublicKey:    untaggedCore,
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
					AllowedIPs:   &allowedCore,
				},
			},
		}
		if _, err := ResolveShareCoreNodePubKey(untaggedSt); err == nil || !strings.Contains(err.Error(), "tag:infra") {
			t.Fatalf("L4: 100.64.0.1 peer without tag:infra = %v, want tag:infra rejection", err)
		}
	})

	t.Run("wipes_node_and_keeps_pending_pin_on_genesis_mismatch", func(t *testing.T) {
		dir := t.TempDir()
		wrongHash := genHash
		wrongHash[0] ^= 0xff
		if err := savePendingSharePin(dir, &PendingSharePin{
			PenZone:        "bobo.pens.example.test",
			GenesisAUMHash: hex.EncodeToString(wrongHash[:]),
		}); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "node"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "node", "tailscaled.state"), []byte("enrolled"), 0o600); err != nil {
			t.Fatal(err)
		}
		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		closed := false
		lc := &stubShareTKAClient{
			status:    tkaStatus,
			log:       tkaLog,
			netStatus: makeDefaultCoreNetStatus(key.NewNode().Public()),
		}
		refreshed := 0
		err = ensureSharePenLockWithClient(ctx, dir, "bobo.pens.example.test", lc, func() { closed = true }, func() { refreshed++ }, mgr)
		if err == nil || !IsPermanent(err) || !closed || refreshed != 0 {
			t.Fatalf("wrong genesis pin: err=%v perm=%v closed=%v refreshed=%d, want Permanent err + closed + 0 refreshes", err, IsPermanent(err), closed, refreshed)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "node")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("node dir must be wiped on genesis mismatch")
		}
		if _, statErr := os.Stat(filepath.Join(dir, pendingSharePinFilename)); statErr != nil {
			t.Fatal("pending_penlock_pin.json must remain in place so restart never boots unlocked")
		}
	})

	t.Run("fails_closed_when_tailnet_lock_status_errors_SF2", func(t *testing.T) {
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		closed := false
		lc := &stubShareTKAClient{statusErr: errors.New("localapi unreachable")}
		err = ensureSharePenLockWithClient(ctx, dir, "bobo.pens.example.test", lc, func() { closed = true }, nil, mgr)
		if err == nil || !closed {
			t.Fatalf("TailnetLockStatus error must fail closed and close node: err=%v closed=%v (SF-2)", err, closed)
		}
	})

	t.Run("retries_stalled_tka_bootstrap_via_control_refresh", func(t *testing.T) {
		dir := t.TempDir()
		if err := savePendingSharePin(dir, &PendingSharePin{
			PenZone:        "bobo.pens.example.test",
			GenesisAUMHash: hex.EncodeToString(genHash[:]),
		}); err != nil {
			t.Fatal(err)
		}
		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		coreNP := key.NewNode().Public()
		// Simulate upstream ipnlocal after a transient 503 on initial
		// /machine/tka/bootstrap: TailnetLockStatus reports Enabled=false until
		// refreshControl bounces the control socket and triggers a fresh netmap.
		lc := &stubShareTKAClient{
			status:    &ipnstate.TailnetLockStatus{Enabled: false},
			log:       tkaLog,
			netStatus: makeDefaultCoreNetStatus(coreNP),
		}
		refreshes := 0
		closed := false
		refreshFn := func() {
			refreshes++
			lc.status = tkaStatus
		}
		err = ensureSharePenLockWithInterval(ctx, dir, "bobo.pens.example.test", lc, func() { closed = true }, refreshFn, mgr, time.Millisecond)
		if err != nil {
			t.Fatalf("expected stalled TKA bootstrap to recover after control refresh, got: %v", err)
		}
		if closed || refreshes != 1 || !mgr.IsLocked() {
			t.Fatalf("post-recovery state: closed=%v refreshes=%d locked=%v, want false, 1, true", closed, refreshes, mgr.IsLocked())
		}
	})
}

func TestShareStopPinsPenLockAndLocalSiteIPC_H4M8(t *testing.T) {
	t.Parallel()
	zone := "bobo.pens.example.test"

	// 1. Headless host (no local personal membership agent IPC): publishLocalSiteAttest/Unshare return (false, nil).
	emptyPenDir := t.TempDir()
	srvPub := penlock.NodePublicBytes(key.NewNode().Public())
	if hasLocal, err := publishLocalSiteAttest(context.Background(), emptyPenDir, "blog."+zone, srvPub, "blog"); hasLocal || err != nil {
		t.Fatalf("headless publishLocalSiteAttest = (%v, %v), want (false, nil)", hasLocal, err)
	}
	if hasLocal, err := publishLocalSiteUnshare(context.Background(), emptyPenDir, "blog."+zone); hasLocal || err != nil {
		t.Fatalf("headless publishLocalSiteUnshare = (%v, %v), want (false, nil)", hasLocal, err)
	}

	// 2. M-8: removeWithDeps attaches locked penlockrt.Manager onto shareAgent.PenLock BEFORE GiveBackWith runs,
	// and fails closed on corrupt penlock.json without opening node!
	shareDir := filepath.Join(t.TempDir(), "blog")
	if err := os.MkdirAll(shareDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ownerPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ownerHex := hex.EncodeToString(ownerPub)
	genHex := strings.Repeat("22", penlock.HashSize)
	corePub := penlock.NodePublicBytes(key.NewNode().Public())
	sid := penlockrt.EncodeTKAStateID(11, 22)
	pin := &penlockrt.PinState{
		Version:        penlockrt.PinStateVersion,
		Enabled:        true,
		PenZone:        zone,
		GenesisAUMHash: genHex,
		TKAStateID:     hex.EncodeToString(sid[:]),
		HeadAUMHash:    genHex,
		CoreNodePubKey: hex.EncodeToString(corePub[:]),
		ActiveKeys:     map[string]string{ownerHex: ownerHex},
		CanonicalChain: map[string]penlockrt.PersistedChainEntry{
			genHex: {Height: 0, AddedKeyIDs: []string{ownerHex}},
		},
	}
	mgr, err := penlockrt.NewManager(shareDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatal(err)
	}
	cfg := &state.ShareConfig{Name: "blog", Zone: zone, LoginServer: "https://control.example.test", DNSServer: "100.64.0.2"}
	if err := cfg.Save(shareDir); err != nil {
		t.Fatal(err)
	}

	var attachedPenLock agent.PenLockSiteResolver
	shareAg := agent.New(cfg.AgentConfig(), nil)
	u := &ui.UI{Out: io.Discard, Err: io.Discard}
	err = removeWithDeps(
		shareDir, cfg, 5*time.Second, false, u, emptyPenDir,
		func(context.Context, string, *state.ShareConfig) (io.Closer, *agent.Agent, *http.Client, func(context.Context) bool, error) {
			return io.NopCloser(strings.NewReader("")), shareAg, &http.Client{}, nil, nil
		},
		func(context.Context, *http.Client, *state.ShareConfig, func(context.Context) bool, *ui.UI) error {
			attachedPenLock = shareAg.PenLock
			return nil
		},
	)
	if err != nil {
		t.Fatalf("removeWithDeps(locked share): %v", err)
	}
	if attachedPenLock == nil || !attachedPenLock.IsLocked() || attachedPenLock.CoreNodePubKey() != corePub {
		t.Fatalf("M-8 violation: shareAgent.PenLock was not attached before GiveBackWith (got %+v)", attachedPenLock)
	}

	// Corrupt penlock.json with cleanupOnUnreachable=false MUST fail closed without calling openFn.
	corruptDir := filepath.Join(t.TempDir(), "corrupt")
	if err := os.MkdirAll(corruptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptDir, penlockrt.PinStateFilename), []byte("{bad json"), 0o600); err != nil {
		t.Fatal(err)
	}
	opened := false
	err = removeWithDeps(
		corruptDir, cfg, 5*time.Second, false, u, emptyPenDir,
		func(context.Context, string, *state.ShareConfig) (io.Closer, *agent.Agent, *http.Client, func(context.Context) bool, error) {
			opened = true
			return nil, nil, nil, nil, nil
		},
		nil,
	)
	if err == nil || opened {
		t.Fatalf("corrupt penlock.json on share stop must fail closed without dialing: err=%v opened=%v", err, opened)
	}
}

func TestWrapWithPenLockOnDemandSyncAdmitsNewMemberAndSkipsRevoked(t *testing.T) {
	t.Parallel()
	fx := newRealVerifierFixture(t)
	now := time.Unix(fx.now, 0)
	nowFn := func() time.Time { return now }

	// Remove alice's attestation initially to simulate a newly joined member
	// connecting before the 5-minute periodic sync fires.
	var mu sync.Mutex
	savedAlice := fx.byNode[fx.alicePub]
	delete(fx.byNode, fx.alicePub)

	var syncCalls atomic.Int32
	baseVerifier := &stubPenLockVerifier{
		locked:  true,
		corePub: fx.corePub,
		fn: func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
			mu.Lock()
			raw, ok := fx.byNode[nodePub]
			mu.Unlock()
			if !ok {
				return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
			}
			return verify.VerifyShareCaller(fx.snap, fx.rev, raw, nodePub, nowUnix, fx.now-120)
		},
	}
	syncVerifier := WrapPenLockSyncer(baseVerifier, func(context.Context) error {
		syncCalls.Add(1)
		mu.Lock()
		fx.byNode[fx.alicePub] = savedAlice
		mu.Unlock()
		return nil
	})

	h := wrapWithPenLockAndLookup(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "admitted")
	}), false, syncVerifier, nil, nowFn)

	// 1. Revoked caller MUST NOT trigger OnDemandSync (terminal denial).
	reqRev := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(WithPinnedPeerNodeKey(context.Background(), fx.revokedPub))
	reqRev.RemoteAddr = "100.64.0.12:50000"
	recRev := httptest.NewRecorder()
	h.ServeHTTP(recRev, reqRev)
	if recRev.Code != http.StatusForbidden {
		t.Fatalf("revoked caller status=%d, want 403", recRev.Code)
	}
	if syncCalls.Load() != 0 {
		t.Fatalf("revoked caller triggered %d on-demand syncs, want 0", syncCalls.Load())
	}

	// 2. Newly joined alice (ErrAttestationNotFound) triggers 1 on-demand sync and is admitted immediately.
	reqAlice := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(WithPinnedPeerNodeKey(context.Background(), fx.alicePub))
	reqAlice.RemoteAddr = "100.64.0.10:50000"
	recAlice := httptest.NewRecorder()
	h.ServeHTTP(recAlice, reqAlice)
	if recAlice.Code != http.StatusOK || recAlice.Body.String() != "admitted" {
		t.Fatalf("new member after on-demand sync: status=%d body=%q, want 200 admitted", recAlice.Code, recAlice.Body.String())
	}
	if syncCalls.Load() != 1 {
		t.Fatalf("syncCalls = %d, want 1", syncCalls.Load())
	}

	// 3. Unknown caller within 10s cooldown MUST NOT trigger another sync.
	unknownPub := mustNodePub32(t, key.NewNode().Public())
	reqUnk := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(WithPinnedPeerNodeKey(context.Background(), unknownPub))
	reqUnk.RemoteAddr = "100.64.0.99:50000"
	recUnk := httptest.NewRecorder()
	h.ServeHTTP(recUnk, reqUnk)
	if recUnk.Code != http.StatusForbidden {
		t.Fatalf("unknown caller status=%d, want 403", recUnk.Code)
	}
	if syncCalls.Load() != 1 {
		t.Fatalf("cooldown violated: syncCalls = %d, want 1", syncCalls.Load())
	}
}
