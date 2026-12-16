package hostd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/share"
)

type stubRemoteConn struct {
	net.Conn
	remote net.Addr
	closed atomic.Bool
}

func (c *stubRemoteConn) RemoteAddr() net.Addr { return c.remote }
func (c *stubRemoteConn) Close() error {
	c.closed.Store(true)
	return nil
}

type consoleStubVerifier struct {
	locked          bool
	corePub         [penlock.PubKeySize]byte
	pinViolationErr error
	fn              func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error)
	deviceFn        func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error)
}

func (s *consoleStubVerifier) IsLocked() bool { return s.locked }
func (s *consoleStubVerifier) CoreNodePubKey() [penlock.PubKeySize]byte {
	return s.corePub
}
func (s *consoleStubVerifier) LockPinViolation() error { return s.pinViolationErr }
func (s *consoleStubVerifier) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	if s.fn == nil {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	return s.fn(nodePub, nowUnix)
}
func (s *consoleStubVerifier) VerifyDevice(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	if s.deviceFn != nil {
		return s.deviceFn(nodePub, nowUnix)
	}
	return s.VerifyShareCaller(nodePub, nowUnix)
}
func (s *consoleStubVerifier) VerifySubPenAccess(string, string, int64) error {
	return verify.ErrSubPenNotFound
}
func (s *consoleStubVerifier) KnownSubPenForLabel(string) bool    { return false }
func (s *consoleStubVerifier) IsVerifiedMemberHandle(string) bool { return false }

// minimalStubVerifier intentionally implements ONLY share.PenLockVerifier
// (without LockPinViolation()) to verify ErrLockPinViolation returned from
// VerifyShareCaller still fails closed with 403 Forbidden.
type minimalStubVerifier struct {
	locked  bool
	corePub [penlock.PubKeySize]byte
	fn      func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error)
}

func (s *minimalStubVerifier) IsLocked() bool { return s.locked }
func (s *minimalStubVerifier) CoreNodePubKey() [penlock.PubKeySize]byte {
	return s.corePub
}
func (s *minimalStubVerifier) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	return s.fn(nodePub, nowUnix)
}
func (s *minimalStubVerifier) VerifySubPenAccess(string, string, int64) error {
	return verify.ErrSubPenNotFound
}
func (s *minimalStubVerifier) KnownSubPenForLabel(string) bool    { return false }
func (s *minimalStubVerifier) IsVerifiedMemberHandle(string) bool { return false }

func mustTestUUIDv7(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	return id.String()
}

type consoleAuthFixture struct {
	zone       string
	now        int64
	ownerPub   ed25519.PublicKey
	ownerPriv  ed25519.PrivateKey
	ownerKeyID [penlock.PubKeySize]byte
	stateID    [penlock.StateIDSize]byte
	head       [penlock.HashSize]byte
	snap       verify.AuthoritySnapshot
	rev        verify.RevocationState

	coreKey   key.NodePublic
	corePub   [penlock.PubKeySize]byte
	selfKey   key.NodePublic
	aliceUID  string
	bobUID    string
	penOwnUID string
	penAdmUID string

	aliceLaptopKey key.NodePublic
	aliceLaptopPub [penlock.PubKeySize]byte
	alicePhoneKey  key.NodePublic
	alicePhonePub  [penlock.PubKeySize]byte
	aliceServerKey key.NodePublic
	aliceServerPub [penlock.PubKeySize]byte

	bobKey        key.NodePublic
	bobPub        [penlock.PubKeySize]byte
	penOwnerKey   key.NodePublic
	penOwnerPub   [penlock.PubKeySize]byte
	penAdminKey   key.NodePublic
	penAdminPub   [penlock.PubKeySize]byte
	unattestedKey key.NodePublic

	byNode map[[penlock.PubKeySize]byte][]byte
}

func newConsoleAuthFixture(t *testing.T) *consoleAuthFixture {
	t.Helper()

	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ownerKeyID, _, err := penlock.KeyIDFromEd25519Public(ownerPub)
	if err != nil {
		t.Fatal(err)
	}
	aliceDelPub, aliceDelPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var stateID [penlock.StateIDSize]byte
	var head [penlock.HashSize]byte
	copy(stateID[:], []byte("hostd-auth-state"))
	head[0] = 0x7a

	const (
		zone       = "demo.pens.example.test"
		now  int64 = 1765000000
	)

	aliceUID := mustTestUUIDv7(t)
	bobUID := mustTestUUIDv7(t)
	penOwnUID := mustTestUUIDv7(t)
	penAdmUID := mustTestUUIDv7(t)

	coreKey := key.NewNode().Public()
	corePub := penlock.NodePublicBytes(coreKey)
	selfKey := key.NewNode().Public()

	aliceLaptopKey := key.NewNode().Public()
	aliceLaptopPub := penlock.NodePublicBytes(aliceLaptopKey)
	alicePhoneKey := key.NewNode().Public()
	alicePhonePub := penlock.NodePublicBytes(alicePhoneKey)
	aliceServerKey := key.NewNode().Public()
	aliceServerPub := penlock.NodePublicBytes(aliceServerKey)

	bobKey := key.NewNode().Public()
	bobPub := penlock.NodePublicBytes(bobKey)
	penOwnerKey := key.NewNode().Public()
	penOwnerPub := penlock.NodePublicBytes(penOwnerKey)
	penAdminKey := key.NewNode().Public()
	penAdminPub := penlock.NodePublicBytes(penAdminKey)
	unattestedKey := key.NewNode().Public()

	signDirect := func(nodePub [penlock.PubKeySize]byte, memberID, handle, kind, role, label string) []byte {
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
			IssuedAt:    now - 60,
			ExpiresAt:   now + 3600,
		})
		if err != nil {
			t.Fatalf("SignDeviceAttestation(%s): %v", label, err)
		}
		return raw
	}

	// Sign Alice's second personal device (phone) via a real MemberDelegation
	// to prove delegated personal devices of the machine owner also authenticate.
	aliceDelRaw, err := penlock.SignMemberDelegation(ownerPriv, penlock.MemberDelegation{
		PenZone:      zone,
		TKAStateID:   stateID[:],
		MemberID:     aliceUID,
		Handle:       "alice",
		MemberPubKey: aliceDelPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      head[:],
		IssuedAt:     now - 120,
		ExpiresAt:    now + 7200,
	})
	if err != nil {
		t.Fatalf("SignMemberDelegation: %v", err)
	}
	alicePhoneRaw, err := penlock.SignDeviceAttestation(aliceDelPriv, penlock.DeviceAttestation{
		PenZone:     zone,
		TKAStateID:  stateID[:],
		NodePubKey:  alicePhonePub[:],
		MemberID:    aliceUID,
		Handle:      "alice",
		Kind:        penlock.KindPersonal,
		RoleEpoch:   1,
		DeviceLabel: "Alice Phone",
		TKAHead:     head[:],
		IssuedAt:    now - 60,
		ExpiresAt:   now + 3600,
		Delegation:  aliceDelRaw,
	})
	if err != nil {
		t.Fatalf("SignDeviceAttestation(delegated phone): %v", err)
	}

	snap := verify.AuthoritySnapshot{
		PenZone:    zone,
		TKAStateID: stateID,
		Head:       head,
		Genesis:    head,
		ActiveKeyIDs: map[[penlock.PubKeySize]byte]ed25519.PublicKey{
			ownerKeyID: ownerPub,
		},
		CanonicalChain: map[[penlock.HashSize]byte]verify.ChainEntry{
			head: {Hash: head, Height: 1, AddedKeyIDs: [][penlock.PubKeySize]byte{ownerKeyID}},
		},
		CoreNodePubKey: corePub,
	}

	byNode := map[[penlock.PubKeySize]byte][]byte{
		aliceLaptopPub: signDirect(aliceLaptopPub, aliceUID, "alice", penlock.KindPersonal, penlock.RoleMember, "Alice Laptop"),
		alicePhonePub:  alicePhoneRaw,
		aliceServerPub: signDirect(aliceServerPub, aliceUID, "alice", penlock.KindServer, "", "Alice Server"),
		bobPub:         signDirect(bobPub, bobUID, "bob", penlock.KindPersonal, penlock.RoleMember, "Bob Laptop"),
		penOwnerPub:    signDirect(penOwnerPub, penOwnUID, "carol", penlock.KindPersonal, penlock.RoleOwner, "Carol Owner Mac"),
		penAdminPub:    signDirect(penAdminPub, penAdmUID, "dave", penlock.KindPersonal, penlock.RoleAdmin, "Dave Admin Mac"),
		corePub:        signDirect(corePub, aliceUID, "alice", penlock.KindPersonal, penlock.RoleOwner, "Core Spoof"),
	}

	return &consoleAuthFixture{
		zone:           zone,
		now:            now,
		ownerPub:       ownerPub,
		ownerPriv:      ownerPriv,
		ownerKeyID:     ownerKeyID,
		stateID:        stateID,
		head:           head,
		snap:           snap,
		rev:            verify.NewRevocationState(),
		coreKey:        coreKey,
		corePub:        corePub,
		selfKey:        selfKey,
		aliceUID:       aliceUID,
		bobUID:         bobUID,
		penOwnUID:      penOwnUID,
		penAdmUID:      penAdmUID,
		aliceLaptopKey: aliceLaptopKey,
		aliceLaptopPub: aliceLaptopPub,
		alicePhoneKey:  alicePhoneKey,
		alicePhonePub:  alicePhonePub,
		aliceServerKey: aliceServerKey,
		aliceServerPub: aliceServerPub,
		bobKey:         bobKey,
		bobPub:         bobPub,
		penOwnerKey:    penOwnerKey,
		penOwnerPub:    penOwnerPub,
		penAdminKey:    penAdminKey,
		penAdminPub:    penAdminPub,
		unattestedKey:  unattestedKey,
		byNode:         byNode,
	}
}

func (f *consoleAuthFixture) verifier(locked bool, rev verify.RevocationState) *consoleStubVerifier {
	return &consoleStubVerifier{
		locked:  locked,
		corePub: f.corePub,
		fn: func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
			raw, ok := f.byNode[nodePub]
			if !ok {
				return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
			}
			return verify.VerifyShareCaller(f.snap, rev, raw, nodePub, nowUnix, f.now-120)
		},
	}
}

func (f *consoleAuthFixture) peerStatusAndWhoIs(nodeKey key.NodePublic, ipStr, loginName string, tags []string) (*ipnstate.Status, *apitype.WhoIsResponse) {
	ip := netip.MustParseAddr(ipStr)
	allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(ip, 32)})
	peer := &ipnstate.PeerStatus{
		PublicKey:    nodeKey,
		TailscaleIPs: []netip.Addr{ip},
		AllowedIPs:   &allowed,
	}
	if len(tags) > 0 {
		tv := views.SliceOf(tags)
		peer.Tags = &tv
	}
	st := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{
			PublicKey:    f.selfKey,
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.99")},
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			nodeKey: peer,
		},
	}
	who := &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			Key:        nodeKey,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(ip, 32)},
			Tags:       tags,
		},
	}
	if loginName != "" {
		who.UserProfile = &tailcfg.UserProfile{LoginName: loginName}
	}
	return st, who
}

func TestConsoleAuthConfigValidation(t *testing.T) {
	t.Parallel()

	fx := newConsoleAuthFixture(t)
	v := fx.verifier(true, fx.rev)
	lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return nil, nil, errors.New("unused")
	}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })

	const consoleHost = "console.demo.pens.example.test"

	if _, err := WrapConsoleAuth(nil, ConsoleAuthConfig{OwnerMemberUID: fx.aliceUID, ConsoleFQDN: consoleHost, Verifier: v, Lookup: lookup}); !errors.Is(err, ErrNilHandler) {
		t.Fatalf("nil inner err = %v, want ErrNilHandler", err)
	}
	if _, err := WrapConsoleAuth(inner, ConsoleAuthConfig{OwnerMemberUID: "", ConsoleFQDN: consoleHost, Verifier: v, Lookup: lookup}); err == nil {
		t.Fatal("expected error for empty OwnerMemberUID")
	}
	if _, err := WrapConsoleAuth(inner, ConsoleAuthConfig{OwnerMemberUID: uuid.NewString(), ConsoleFQDN: consoleHost, Verifier: v, Lookup: lookup}); err == nil {
		t.Fatal("expected error for UUIDv4 OwnerMemberUID")
	}
	if _, err := WrapConsoleAuth(inner, ConsoleAuthConfig{OwnerMemberUID: fx.aliceUID, ConsoleFQDN: "", Verifier: v, Lookup: lookup}); err == nil {
		t.Fatal("expected error for empty ConsoleFQDN")
	}
	if _, err := WrapConsoleAuth(inner, ConsoleAuthConfig{OwnerMemberUID: fx.aliceUID, ConsoleFQDN: "*.demo.pens.example.test", Verifier: v, Lookup: lookup}); err == nil {
		t.Fatal("expected error for wildcard ConsoleFQDN")
	}
	if _, err := WrapConsoleAuth(inner, ConsoleAuthConfig{OwnerMemberUID: fx.aliceUID, ConsoleFQDN: consoleHost + ".", Verifier: v, Lookup: lookup}); err == nil {
		t.Fatal("expected error for trailing-dot ConsoleFQDN")
	}
	if _, err := WrapConsoleAuth(inner, ConsoleAuthConfig{OwnerMemberUID: fx.aliceUID, ConsoleFQDN: consoleHost, Verifier: nil, Lookup: lookup}); err == nil {
		t.Fatal("expected error for nil Verifier")
	}
	if _, err := WrapConsoleAuth(inner, ConsoleAuthConfig{OwnerMemberUID: fx.aliceUID, ConsoleFQDN: consoleHost, Verifier: v, Lookup: nil}); err == nil {
		t.Fatal("expected error for nil Lookup")
	}
	var nilCtx context.Context
	if c, ok := ConsoleCallerFromContext(nilCtx); ok || c != nil {
		t.Fatalf("ConsoleCallerFromContext(nil) = (%v, %v), want (nil, false)", c, ok)
	}
	if c, ok := ConsoleCallerFromContext(context.Background()); ok || c != nil {
		t.Fatalf("ConsoleCallerFromContext(empty) = (%v, %v), want (nil, false)", c, ok)
	}
}

func TestConsoleAuthOptionAOwnerDevicesAndAuthorizations(t *testing.T) {
	t.Parallel()

	fx := newConsoleAuthFixture(t)
	nowFn := func() time.Time { return time.Unix(fx.now, 0) }

	runReq := func(t *testing.T, v share.PenLockVerifier, lookup PeerLookupFunc, remoteAddr string, runConnCtx bool) (*httptest.ResponseRecorder, *ConsoleCaller, bool, http.Header) {
		t.Helper()
		var gotCaller *ConsoleCaller
		var gotHeaders http.Header
		h, err := WrapConsoleAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotHeaders = r.Header.Clone()
			c, ok := ConsoleCallerFromContext(r.Context())
			if !ok {
				t.Error("inner handler missing ConsoleCaller in context")
			}
			gotCaller = c
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("console-granted"))
		}), ConsoleAuthConfig{
			OwnerMemberUID: fx.aliceUID,
			ConsoleFQDN:    "console." + fx.zone,
			Verifier:       v,
			Lookup:         lookup,
			Now:            nowFn,
		})
		if err != nil {
			t.Fatalf("WrapConsoleAuth: %v", err)
		}

		ipStr, portStr, err := net.SplitHostPort(remoteAddr)
		if err != nil {
			t.Fatalf("SplitHostPort(%q): %v", remoteAddr, err)
		}
		var port int
		for _, ch := range portStr {
			port = port*10 + int(ch-'0')
		}
		conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP(ipStr), Port: port}}
		ctx := context.Background()
		if runConnCtx {
			cc := ConsoleConnContext(v, lookup)
			ctx = cc(ctx, conn)
		}
		req := httptest.NewRequest(http.MethodGet, "/api/terminal", nil).WithContext(ctx)
		req.RemoteAddr = remoteAddr
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("X-Hogman-Handle", "spoofed-handle")
		req.Header.Set("X-Hogman-Member", "spoofed-member")
		req.Header.Set("X-Hogman-Node", "spoofed-node")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec, gotCaller, conn.closed.Load(), gotHeaders
	}

	// 1. Owner's laptop (direct personal attestation) succeeds.
	t.Run("owner_laptop_allowed", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, caller, closed, hdrs := runReq(t, fx.verifier(true, fx.rev), lookup, "100.64.0.10:50001", true)
		if rec.Code != http.StatusOK || closed {
			t.Fatalf("status=%d closed=%v, want 200 and open", rec.Code, closed)
		}
		if caller == nil || caller.MemberUID != fx.aliceUID || caller.Handle != "alice" || caller.NodePubKey != fx.aliceLaptopPub || caller.DeviceLabel != "Alice Laptop" || caller.Role != penlock.RoleMember {
			t.Fatalf("unexpected caller: %+v", caller)
		}
		for k := range hdrs {
			if share.IsHogmanHeaderName(k) {
				t.Fatalf("inbound header %q was not stripped", k)
			}
		}
	})

	// 2. Owner's second personal device (delegated phone) ALSO succeeds.
	t.Run("owner_phone_delegated_allowed", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.alicePhoneKey, "100.64.0.11", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, caller, closed, _ := runReq(t, fx.verifier(true, fx.rev), lookup, "100.64.0.11:50002", true)
		if rec.Code != http.StatusOK || closed {
			t.Fatalf("status=%d closed=%v, want 200 and open", rec.Code, closed)
		}
		if caller == nil || caller.MemberUID != fx.aliceUID || caller.Handle != "alice" || caller.NodePubKey != fx.alicePhonePub || caller.DeviceLabel != "Alice Phone" || caller.Role != penlock.RoleMember {
			t.Fatalf("unexpected phone caller: %+v", caller)
		}
	})

	// 3. IPv4-mapped IPv6 remote address unmaps cleanly to the owner's IPv4.
	t.Run("owner_laptop_ipv4_mapped_ipv6_allowed", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, caller, _, _ := runReq(t, fx.verifier(true, fx.rev), lookup, "[::ffff:100.64.0.10]:50003", true)
		if rec.Code != http.StatusOK || caller == nil || caller.NodePubKey != fx.aliceLaptopPub {
			t.Fatalf("ipv4-mapped ipv6 status=%d caller=%+v, want 200", rec.Code, caller)
		}
	})

	// 4. Unlocked pen MUST fail closed 403 (Option A).
	t.Run("unlocked_pen_forbidden", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, caller, closed, _ := runReq(t, fx.verifier(false, fx.rev), lookup, "100.64.0.10:50004", true)
		if rec.Code != http.StatusForbidden || caller != nil || !closed {
			t.Fatalf("unlocked pen: status=%d caller=%v closed=%v, want 403, nil, closed", rec.Code, caller, closed)
		}
	})

	// 5. Missing ConnContext pin fails closed 403.
	t.Run("missing_conn_context_pin_forbidden", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, caller, _, _ := runReq(t, fx.verifier(true, fx.rev), lookup, "100.64.0.10:50005", false)
		if rec.Code != http.StatusForbidden || caller != nil {
			t.Fatalf("missing pin: status=%d caller=%v, want 403, nil", rec.Code, caller)
		}
	})

	// 6. Other members — regular member, pen Owner, and pen Admin — MUST all get 403.
	otherMembers := []struct {
		name      string
		nodeKey   key.NodePublic
		ip        string
		loginName string
	}{
		{name: "other_member_bob", nodeKey: fx.bobKey, ip: "100.64.0.20", loginName: "bob@"},
		{name: "other_pen_owner_carol", nodeKey: fx.penOwnerKey, ip: "100.64.0.21", loginName: "carol@"},
		{name: "other_pen_admin_dave", nodeKey: fx.penAdminKey, ip: "100.64.0.22", loginName: "dave@"},
	}
	for _, tc := range otherMembers {
		t.Run(tc.name+"_forbidden", func(t *testing.T) {
			st, who := fx.peerStatusAndWhoIs(tc.nodeKey, tc.ip, tc.loginName, nil)
			lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
				return st, who, nil
			}
			rec, caller, closed, _ := runReq(t, fx.verifier(true, fx.rev), lookup, tc.ip+":50010", true)
			if rec.Code != http.StatusForbidden || caller != nil || !closed {
				t.Fatalf("%s: status=%d caller=%v closed=%v, want 403, nil, closed", tc.name, rec.Code, caller, closed)
			}
		})
	}

	// 7. Owner's own KindServer device MUST get 403.
	t.Run("owner_kind_server_forbidden", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.aliceServerKey, "100.64.0.12", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, caller, closed, _ := runReq(t, fx.verifier(true, fx.rev), lookup, "100.64.0.12:50011", true)
		if rec.Code != http.StatusForbidden || caller != nil || !closed {
			t.Fatalf("owner KindServer: status=%d caller=%v closed=%v, want 403, nil, closed", rec.Code, caller, closed)
		}
	})

	// 8. Tagged peers (tag:server, tag:infra), expired peer, UnsignedPeerAPIOnly, core IP, pure IPv6 -> 403.
	rejectCases := []struct {
		name       string
		remoteAddr string
		build      func() (*ipnstate.Status, *apitype.WhoIsResponse)
	}{
		{
			name:       "tag_server_in_status_and_whois",
			remoteAddr: "100.64.0.10:50020",
			build: func() (*ipnstate.Status, *apitype.WhoIsResponse) {
				return fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", []string{"tag:server"})
			},
		},
		{
			name:       "tag_infra_in_whois_only",
			remoteAddr: "100.64.0.10:50021",
			build: func() (*ipnstate.Status, *apitype.WhoIsResponse) {
				st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
				who.Node.Tags = []string{"tag:infra"}
				return st, who
			},
		},
		{
			name:       "whois_expired_peer",
			remoteAddr: "100.64.0.10:50022",
			build: func() (*ipnstate.Status, *apitype.WhoIsResponse) {
				st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
				who.Node.Expired = true
				return st, who
			},
		},
		{
			name:       "whois_unsigned_peerapi_only",
			remoteAddr: "100.64.0.10:50023",
			build: func() (*ipnstate.Status, *apitype.WhoIsResponse) {
				st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
				who.Node.UnsignedPeerAPIOnly = true
				return st, who
			},
		},
		{
			name:       "core_ip_rejected",
			remoteAddr: "100.64.0.1:50024",
			build: func() (*ipnstate.Status, *apitype.WhoIsResponse) {
				return fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.1", "alice@", nil)
			},
		},
		{
			name:       "core_node_pubkey_rejected",
			remoteAddr: "100.64.0.30:50025",
			build: func() (*ipnstate.Status, *apitype.WhoIsResponse) {
				return fx.peerStatusAndWhoIs(fx.coreKey, "100.64.0.30", "alice@", nil)
			},
		},
		{
			name:       "pure_ipv6_rejected",
			remoteAddr: "[fd7a:115c:a1e0::10]:50026",
			build: func() (*ipnstate.Status, *apitype.WhoIsResponse) {
				return fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
			},
		},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			st, who := tc.build()
			lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
				return st, who, nil
			}
			rec, caller, closed, _ := runReq(t, fx.verifier(true, fx.rev), lookup, tc.remoteAddr, true)
			if rec.Code != http.StatusForbidden || caller != nil || !closed {
				t.Fatalf("%s: status=%d caller=%v closed=%v, want 403, nil, closed", tc.name, rec.Code, caller, closed)
			}
		})
	}
}

func TestConsoleAuthAdversarialControlSpoofing(t *testing.T) {
	t.Parallel()

	fx := newConsoleAuthFixture(t)
	nowFn := func() time.Time { return time.Unix(fx.now, 0) }
	v := fx.verifier(true, fx.rev)

	sendWithLookup := func(t *testing.T, lookup PeerLookupFunc, remoteAddr string) (*httptest.ResponseRecorder, bool, int32) {
		t.Helper()
		var innerHits atomic.Int32
		h, err := WrapConsoleAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			innerHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}), ConsoleAuthConfig{
			OwnerMemberUID: fx.aliceUID,
			ConsoleFQDN:    "console." + fx.zone,
			Verifier:       v,
			Lookup:         lookup,
			Now:            nowFn,
		})
		if err != nil {
			t.Fatal(err)
		}
		ipStr, _, _ := net.SplitHostPort(remoteAddr)
		conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP(ipStr), Port: 54321}}
		ctx := ConsoleConnContext(v, lookup)(context.Background(), conn)
		req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
		req.RemoteAddr = remoteAddr
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec, conn.closed.Load(), innerHits.Load()
	}

	// 1. Overlapping AllowedIPs: malicious control assigns owner's IP to attacker's peer alongside owner's peer.
	t.Run("overlapping_allowed_ips_rejected", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		overlapAllowed := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")})
		st.Peer[fx.bobKey] = &ipnstate.PeerStatus{
			PublicKey:    fx.bobKey,
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
			AllowedIPs:   &overlapAllowed,
		}
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, closed, hits := sendWithLookup(t, lookup, "100.64.0.10:54321")
		if rec.Code != http.StatusForbidden || !closed || hits != 0 {
			t.Fatalf("overlapping AllowedIPs: status=%d closed=%v hits=%d, want 403, closed, 0", rec.Code, closed, hits)
		}
	})

	// 2. Non-/32 subnet route on peer AllowedIPs -> 403.
	t.Run("non_slash32_route_rejected", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		subnet := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")})
		st.Peer[fx.aliceLaptopKey].AllowedIPs = &subnet
		who.Node.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")}
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, closed, hits := sendWithLookup(t, lookup, "100.64.0.10:54321")
		if rec.Code != http.StatusForbidden || !closed || hits != 0 {
			t.Fatalf("subnet route: status=%d closed=%v hits=%d, want 403, closed, 0", rec.Code, closed, hits)
		}
	})

	// 3. Malicious control swaps WhoIs Node.Key relative to Status.Peer -> 403.
	t.Run("whois_node_key_swap_rejected", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		who.Node.Key = fx.bobKey
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, closed, hits := sendWithLookup(t, lookup, "100.64.0.10:54321")
		if rec.Code != http.StatusForbidden || !closed || hits != 0 {
			t.Fatalf("whois Node.Key swap: status=%d closed=%v hits=%d, want 403, closed, 0", rec.Code, closed, hits)
		}
	})

	// 4. Mid-connection IP/peer swap between TLS handshake (ConsoleConnContext) and HTTP request -> 403.
	t.Run("mid_connection_peer_swap_rejected", func(t *testing.T) {
		st1, who1 := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		// Even swapping to another valid device of the SAME owner must fail closed!
		st2, who2 := fx.peerStatusAndWhoIs(fx.alicePhoneKey, "100.64.0.10", "alice@", nil)
		var calls atomic.Int32
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			if calls.Add(1) == 1 {
				return st1, who1, nil
			}
			return st2, who2, nil
		}
		rec, closed, hits := sendWithLookup(t, lookup, "100.64.0.10:54321")
		if rec.Code != http.StatusForbidden || !closed || hits != 0 {
			t.Fatalf("mid-connection swap: status=%d closed=%v hits=%d, want 403, closed, 0", rec.Code, closed, hits)
		}
	})

	// 5. Mid-connection overlapping AllowedIPs injected after clean ConnContext -> 403.
	t.Run("mid_connection_overlap_injected_rejected", func(t *testing.T) {
		st1, who1 := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		st2, who2 := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		overlapAllowed := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")})
		st2.Peer[fx.bobKey] = &ipnstate.PeerStatus{
			PublicKey:    fx.bobKey,
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
			AllowedIPs:   &overlapAllowed,
		}
		var calls atomic.Int32
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			if calls.Add(1) == 1 {
				return st1, who1, nil
			}
			return st2, who2, nil
		}
		rec, closed, hits := sendWithLookup(t, lookup, "100.64.0.10:54321")
		if rec.Code != http.StatusForbidden || !closed || hits != 0 {
			t.Fatalf("mid-connection overlap: status=%d closed=%v hits=%d, want 403, closed, 0", rec.Code, closed, hits)
		}
	})

	// 6. Malicious control sets WhoIs UserProfile to owner's handle ("alice@") on Bob's NodePublic -> 403.
	t.Run("whois_profile_spoof_on_bob_node_rejected", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.bobKey, "100.64.0.20", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, closed, hits := sendWithLookup(t, lookup, "100.64.0.20:54321")
		if rec.Code != http.StatusForbidden || !closed || hits != 0 {
			t.Fatalf("whois profile spoof (bob): status=%d closed=%v hits=%d, want 403, closed, 0", rec.Code, closed, hits)
		}
	})

	// 7. Malicious control sets WhoIs UserProfile to owner's handle ("alice@") on an unattested NodePublic -> 403.
	t.Run("whois_profile_spoof_on_unattested_node_rejected", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.unattestedKey, "100.64.0.25", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, closed, hits := sendWithLookup(t, lookup, "100.64.0.25:54321")
		if rec.Code != http.StatusForbidden || !closed || hits != 0 {
			t.Fatalf("whois profile spoof (unattested): status=%d closed=%v hits=%d, want 403, closed, 0", rec.Code, closed, hits)
		}
	})

	// 8. Malicious control lies in WhoIs UserProfile on owner's genuine NodePublic -> 403.
	t.Run("whois_profile_mismatch_on_owner_node_rejected", func(t *testing.T) {
		st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "bob@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		rec, closed, hits := sendWithLookup(t, lookup, "100.64.0.10:54321")
		if rec.Code != http.StatusForbidden || !closed || hits != 0 {
			t.Fatalf("whois profile lie: status=%d closed=%v hits=%d, want 403, closed, 0", rec.Code, closed, hits)
		}
	})
}

func TestConsoleAuthRevocationsGapAndLockPinViolation(t *testing.T) {
	t.Parallel()

	fx := newConsoleAuthFixture(t)
	nowFn := func() time.Time { return time.Unix(fx.now, 0) }

	signRev := func(t *testing.T, seq uint64, prevHash [penlock.HashSize]byte, targets []penlock.RevocationTarget) []byte {
		t.Helper()
		raw, err := penlock.SignRevocationEntry(fx.ownerPriv, penlock.RevocationEntry{
			PenZone:     fx.zone,
			TKAStateID:  fx.stateID[:],
			Seq:         seq,
			PrevHash:    prevHash[:],
			KeyAddedAUM: fx.head[:],
			IssuedAt:    fx.now - 30,
			Revocations: targets,
		})
		if err != nil {
			t.Fatalf("SignRevocationEntry(seq=%d): %v", seq, err)
		}
		return raw
	}

	callDevice := func(t *testing.T, v share.PenLockVerifier, nodeKey key.NodePublic, ip string) (*httptest.ResponseRecorder, bool) {
		t.Helper()
		st, who := fx.peerStatusAndWhoIs(nodeKey, ip, "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}
		h, err := WrapConsoleAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), ConsoleAuthConfig{
			OwnerMemberUID: fx.aliceUID,
			ConsoleFQDN:    "console." + fx.zone,
			Verifier:       v,
			Lookup:         lookup,
			Now:            nowFn,
		})
		if err != nil {
			t.Fatal(err)
		}
		conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: 54321}}
		ctx := ConsoleConnContext(v, lookup)(context.Background(), conn)
		req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
		req.RemoteAddr = ip + ":54321"
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec, conn.closed.Load()
	}

	// 1. Active RevocationLog gap (seq=2 applied without seq=1) -> 503 Service Unavailable.
	t.Run("revlog_gap_returns_503", func(t *testing.T) {
		var fakePrev [penlock.HashSize]byte
		fakePrev[0] = 0x99
		rawSeq2 := signRev(t, 2, fakePrev, []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     fx.bobPub[:],
		}})
		revWithGap, verdict, err := verify.ApplyRevocationEntry(fx.snap, verify.NewRevocationState(), rawSeq2, fx.now)
		if err != nil || !verdict.HasGap {
			t.Fatalf("ApplyRevocationEntry(seq=2): err=%v hasGap=%v, want gap", err, verdict.HasGap)
		}
		rec, closed := callDevice(t, fx.verifier(true, revWithGap), fx.aliceLaptopKey, "100.64.0.10")
		if rec.Code != http.StatusServiceUnavailable || !closed {
			t.Fatalf("revlog gap: status=%d closed=%v, want 503 and closed", rec.Code, closed)
		}
		if !strings.Contains(rec.Body.String(), "revocation log gap") {
			t.Fatalf("revlog gap body = %q, want mention of revocation log gap", rec.Body.String())
		}
	})

	// 2. Revoked single device (Alice's phone) -> phone gets 403, laptop still gets 200.
	t.Run("revoked_device_returns_403_other_device_ok", func(t *testing.T) {
		rawRevPhone := signRev(t, 1, [penlock.HashSize]byte{}, []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     fx.alicePhonePub[:],
		}})
		revPhone, _, err := verify.ApplyRevocationEntry(fx.snap, verify.NewRevocationState(), rawRevPhone, fx.now)
		if err != nil {
			t.Fatal(err)
		}
		v := fx.verifier(true, revPhone)
		recPhone, closedPhone := callDevice(t, v, fx.alicePhoneKey, "100.64.0.11")
		if recPhone.Code != http.StatusForbidden || !closedPhone {
			t.Fatalf("revoked phone: status=%d closed=%v, want 403 and closed", recPhone.Code, closedPhone)
		}
		recLaptop, closedLaptop := callDevice(t, v, fx.aliceLaptopKey, "100.64.0.10")
		if recLaptop.Code != http.StatusOK || closedLaptop {
			t.Fatalf("unrevoked laptop: status=%d closed=%v, want 200 and open", recLaptop.Code, closedLaptop)
		}
	})

	// 3. Kicked owner (RevTargetMember permanent) -> ALL owner devices get 403.
	t.Run("kicked_owner_returns_403", func(t *testing.T) {
		rawKick := signRev(t, 1, [penlock.HashSize]byte{}, []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetMember,
			MemberID:   fx.aliceUID,
		}})
		revKicked, _, err := verify.ApplyRevocationEntry(fx.snap, verify.NewRevocationState(), rawKick, fx.now)
		if err != nil {
			t.Fatal(err)
		}
		v := fx.verifier(true, revKicked)
		for _, dev := range []struct {
			name string
			key  key.NodePublic
			ip   string
		}{
			{"laptop", fx.aliceLaptopKey, "100.64.0.10"},
			{"phone", fx.alicePhoneKey, "100.64.0.11"},
		} {
			rec, closed := callDevice(t, v, dev.key, dev.ip)
			if rec.Code != http.StatusForbidden || !closed {
				t.Fatalf("kicked owner %s: status=%d closed=%v, want 403 and closed", dev.name, rec.Code, closed)
			}
		}
	})

	// 4. Latched LockPinViolation (both via LockPinViolation() and via VerifyShareCaller) -> 403.
	t.Run("lock_pin_violation_via_method_returns_403", func(t *testing.T) {
		v := fx.verifier(true, fx.rev)
		v.pinViolationErr = penlockrt.ErrLockPinViolation
		rec, closed := callDevice(t, v, fx.aliceLaptopKey, "100.64.0.10")
		if rec.Code != http.StatusForbidden || !closed {
			t.Fatalf("LockPinViolation() method: status=%d closed=%v, want 403 and closed", rec.Code, closed)
		}
	})

	t.Run("lock_pin_violation_via_verify_returns_403", func(t *testing.T) {
		v := &minimalStubVerifier{
			locked:  true,
			corePub: fx.corePub,
			fn: func([penlock.PubKeySize]byte, int64) (verify.VerifiedDevice, error) {
				return verify.VerifiedDevice{}, penlockrt.ErrLockPinViolation
			},
		}
		rec, closed := callDevice(t, v, fx.aliceLaptopKey, "100.64.0.10")
		if rec.Code != http.StatusForbidden || !closed {
			t.Fatalf("ErrLockPinViolation from VerifyShareCaller: status=%d closed=%v, want 403 and closed", rec.Code, closed)
		}
	})

	// 5. End-to-end composition: Router + WrapConsoleAuth + ConsoleConnContext.
	t.Run("router_and_console_auth_end_to_end", func(t *testing.T) {
		const consoleHost = "console.alice.demo.pens.example.test"
		v := fx.verifier(true, fx.rev)
		st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return st, who, nil
		}

		consoleInner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			caller, ok := ConsoleCallerFromContext(r.Context())
			if !ok || caller.MemberUID != fx.aliceUID {
				t.Errorf("missing/wrong caller: %+v", caller)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "forbidden", Value: "1"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hello-" + caller.Handle))
		})
		authed, err := WrapConsoleAuth(consoleInner, ConsoleAuthConfig{
			OwnerMemberUID: fx.aliceUID,
			ConsoleFQDN:    consoleHost,
			Verifier:       v,
			Lookup:         lookup,
			Now:            nowFn,
		})
		if err != nil {
			t.Fatal(err)
		}

		rt := NewRouter(RouterConfig{})
		defer rt.Close()
		if err := rt.SetAuthenticatedConsoleRoute(consoleHost, authed); err != nil {
			t.Fatal(err)
		}

		conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 54321}}
		ctx := ConsoleConnContext(v, lookup)(context.Background(), conn)

		// Valid SNI == Host -> 200 OK, no Set-Cookie.
		reqOK := makeTLSRequest(http.MethodGet, "/", consoleHost+":443", consoleHost).WithContext(ctx)
		reqOK.RemoteAddr = "100.64.0.10:54321"
		reqOK.Header.Set("Sec-Fetch-Site", "same-origin")
		recOK := httptest.NewRecorder()
		rt.ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK || recOK.Body.String() != "hello-alice" {
			t.Fatalf("e2e console: %d %q, want 200 hello-alice", recOK.Code, recOK.Body.String())
		}
		if len(recOK.Result().Cookies()) != 0 {
			t.Fatalf("e2e console leaked cookies: %v", recOK.Result().Cookies())
		}

		// Cross-host SNI mismatch -> 421 Misdirected Request before auth.
		reqBadSNI := makeTLSRequest(http.MethodGet, "/", consoleHost, "app1.demo.pens.example.test").WithContext(ctx)
		reqBadSNI.RemoteAddr = "100.64.0.10:54321"
		reqBadSNI.Header.Set("Sec-Fetch-Site", "same-origin")
		recBadSNI := httptest.NewRecorder()
		rt.ServeHTTP(recBadSNI, reqBadSNI)
		if recBadSNI.Code != http.StatusMisdirectedRequest {
			t.Fatalf("e2e cross-host SNI: %d, want 421", recBadSNI.Code)
		}
	})
}

func TestConsoleAuthFailClosedCSRFGate(t *testing.T) {
	t.Parallel()

	fx := newConsoleAuthFixture(t)
	nowFn := func() time.Time { return time.Unix(fx.now, 0) }
	v := fx.verifier(true, fx.rev)
	st, who := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
	lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return st, who, nil
	}

	const consoleHost = "console.alice.demo.pens.example.test"
	const wantOrigin = "https://" + consoleHost

	var innerHits atomic.Int32
	var lastHeaders http.Header
	h, err := WrapConsoleAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		innerHits.Add(1)
		lastHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}), ConsoleAuthConfig{
		OwnerMemberUID: fx.aliceUID,
		ConsoleFQDN:    consoleHost,
		Verifier:       v,
		Lookup:         lookup,
		Now:            nowFn,
	})
	if err != nil {
		t.Fatalf("WrapConsoleAuth: %v", err)
	}

	rt := NewRouter(RouterConfig{})
	defer rt.Close()
	if err := rt.SetAuthenticatedConsoleRoute(consoleHost, h); err != nil {
		t.Fatalf("SetAuthenticatedConsoleRoute: %v", err)
	}

	send := func(method, path string, hdrs map[string]string) *httptest.ResponseRecorder {
		conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 54321}}
		ctx := ConsoleConnContext(v, lookup)(context.Background(), conn)
		req := makeTLSRequest(method, path, consoleHost, consoleHost).WithContext(ctx)
		req.RemoteAddr = "100.64.0.10:54321"
		for k, val := range hdrs {
			req.Header.Set(k, val)
		}
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		return rec
	}

	rejectCases := []struct {
		name   string
		method string
		path   string
		hdrs   map[string]string
	}{
		{
			name:   "post_cross_site",
			method: http.MethodPost,
			path:   "/api/shares",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "cross-site",
				"Origin":         wantOrigin,
				"X-Console-CSRF": "1",
			},
		},
		{
			name:   "post_same_site_sibling_share",
			method: http.MethodPost,
			path:   "/api/shares",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-site",
				"Origin":         wantOrigin,
				"X-Console-CSRF": "1",
			},
		},
		{
			name:   "post_missing_sec_fetch_site",
			method: http.MethodPost,
			path:   "/api/shares",
			hdrs: map[string]string{
				"Origin":         wantOrigin,
				"X-Console-CSRF": "1",
			},
		},
		{
			name:   "post_missing_origin",
			method: http.MethodPost,
			path:   "/api/shares",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"X-Console-CSRF": "1",
			},
		},
		{
			name:   "post_wrong_origin_sibling",
			method: http.MethodPost,
			path:   "/api/shares",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         "https://evil." + fx.zone,
				"X-Console-CSRF": "1",
			},
		},
		{
			name:   "post_wrong_origin_http_scheme",
			method: http.MethodPost,
			path:   "/api/shares",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         "http://" + consoleHost,
				"X-Console-CSRF": "1",
			},
		},
		{
			name:   "post_missing_csrf_header",
			method: http.MethodPost,
			path:   "/api/shares",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         wantOrigin,
			},
		},
		{
			name:   "post_wrong_csrf_header_value",
			method: http.MethodPost,
			path:   "/api/shares",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         wantOrigin,
				"X-Console-CSRF": "true",
			},
		},
		{
			name:   "post_legacy_hogman_csrf_header_stripped_and_rejected",
			method: http.MethodPost,
			path:   "/api/shares",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         wantOrigin,
				"X-Hogman-CSRF":  "1",
			},
		},
		{
			name:   "delete_missing_csrf",
			method: http.MethodDelete,
			path:   "/api/shares/app1",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Origin":         wantOrigin,
			},
		},
		{
			name:   "get_api_same_site_rejected",
			method: http.MethodGet,
			path:   "/api/overview",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-site",
			},
		},
		{
			name:   "get_api_none_rejected",
			method: http.MethodGet,
			path:   "/api/overview",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "none",
			},
		},
		{
			name:   "get_api_missing_sec_fetch_site_rejected",
			method: http.MethodGet,
			path:   "/api/overview",
			hdrs:   map[string]string{},
		},
		{
			name:   "get_static_asset_same_site_rejected",
			method: http.MethodGet,
			path:   "/app.js",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-site",
			},
		},
		{
			name:   "get_root_cross_site_navigate_rejected",
			method: http.MethodGet,
			path:   "/",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "cross-site",
				"Sec-Fetch-Mode": "navigate",
				"Sec-Fetch-Dest": "document",
			},
		},
		{
			name:   "get_root_same_site_non_navigate_rejected",
			method: http.MethodGet,
			path:   "/",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-site",
				"Sec-Fetch-Mode": "cors",
				"Sec-Fetch-Dest": "empty",
			},
		},
		{
			name:   "get_root_missing_sec_fetch_site_rejected",
			method: http.MethodGet,
			path:   "/",
			hdrs: map[string]string{
				"Sec-Fetch-Mode": "navigate",
				"Sec-Fetch-Dest": "document",
			},
		},
	}

	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			before := innerHits.Load()
			rec := send(tc.method, tc.path, tc.hdrs)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s: status=%d, want 403", tc.name, rec.Code)
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("%s: missing hardened headers: %v", tc.name, rec.Header())
			}
			if innerHits.Load() != before {
				t.Fatalf("%s: inner handler was invoked on rejected CSRF request", tc.name)
			}
		})
	}

	allowCases := []struct {
		name   string
		method string
		path   string
		hdrs   map[string]string
	}{
		{
			name:   "get_root_navigate_same_site_from_home_portal",
			method: http.MethodGet,
			path:   "/",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-site",
				"Sec-Fetch-Mode": "navigate",
				"Sec-Fetch-Dest": "document",
			},
		},
		{
			name:   "get_root_navigate_none_direct_url",
			method: http.MethodGet,
			path:   "/",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "none",
				"Sec-Fetch-Mode": "navigate",
				"Sec-Fetch-Dest": "document",
			},
		},
		{
			name:   "head_root_navigate_same_origin",
			method: http.MethodHead,
			path:   "/",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-origin",
				"Sec-Fetch-Mode": "navigate",
				"Sec-Fetch-Dest": "document",
			},
		},
		{
			name:   "get_api_same_origin",
			method: http.MethodGet,
			path:   "/api/overview",
			hdrs: map[string]string{
				"Sec-Fetch-Site": "same-origin",
			},
		},
		{
			name:   "post_api_valid_csrf_and_strips_all_hogman_headers",
			method: http.MethodPost,
			path:   "/api/shares",
			hdrs: map[string]string{
				"Sec-Fetch-Site":  "same-origin",
				"Origin":          wantOrigin,
				"X-Console-CSRF":  "1",
				"X-Hogman-Handle": "spoofed",
				"X-Hogman-CSRF":   "1",
			},
		},
	}

	for _, tc := range allowCases {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			lastHeaders = nil
			rec := send(tc.method, tc.path, tc.hdrs)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: status=%d, want 200", tc.name, rec.Code)
			}
			for k := range lastHeaders {
				if share.IsHogmanHeaderName(k) {
					t.Fatalf("%s: X-Hogman-* header %q was not unconditionally stripped", tc.name, k)
				}
			}
		})
	}
}

func TestWrapConsoleAuthSelfAttestationAndOnDemandSync(t *testing.T) {
	t.Parallel()
	const consoleHost = "c1.demo.pens.example.test"

	t.Run("poisoned OwnerMemberUID rejected when server DeviceAttestation belongs to Alice", func(t *testing.T) {
		t.Parallel()
		fx := newConsoleAuthFixture(t)
		v := &consoleStubVerifier{
			locked:  true,
			corePub: fx.corePub,
			fn: func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
				raw, ok := fx.byNode[nodePub]
				if !ok {
					return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
				}
				return verify.VerifyShareCaller(fx.snap, fx.rev, raw, nodePub, nowUnix, fx.now-120)
			},
			deviceFn: func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
				raw, ok := fx.byNode[nodePub]
				if !ok {
					return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
				}
				return verify.VerifyDeviceAttestation(fx.snap, fx.rev, raw, nodePub, nowUnix, fx.now-120)
			},
		}
		// Control plane poisoned OwnerMemberUID to Bob/Mallory (fx.bobUID), while
		// this server's signed KindServer DeviceAttestation belongs to Alice (fx.aliceUID).
		bobSt, bobWho := fx.peerStatusAndWhoIs(fx.bobKey, "100.64.0.20", "bob@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return bobSt, bobWho, nil
		}
		innerCalled := false
		h, err := WrapConsoleAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			innerCalled = true
			w.WriteHeader(http.StatusOK)
		}), ConsoleAuthConfig{
			OwnerMemberUID: fx.bobUID, // poisoned!
			ConsoleFQDN:    consoleHost,
			SelfNodePubKey: fx.aliceServerPub, // signed for fx.aliceUID
			Verifier:       v,
			Lookup:         lookup,
			Now:            func() time.Time { return time.Unix(fx.now, 0) },
		})
		if err != nil {
			t.Fatalf("WrapConsoleAuth: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "https://"+consoleHost+"/api/overview", nil)
		req.RemoteAddr = "100.64.0.20:44444"
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.20"), Port: 44444}}
		ctx := ConsoleConnContext(v, lookup)(context.Background(), conn)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req.WithContext(ctx))
		if rec.Code != http.StatusForbidden || innerCalled || !conn.closed.Load() {
			t.Fatalf("poisoned OwnerMemberUID: status=%d inner=%v closed=%v, want 403/false/true", rec.Code, innerCalled, conn.closed.Load())
		}
	})

	t.Run("self attestation wrong kind or unattested fails closed 403", func(t *testing.T) {
		t.Parallel()
		fx := newConsoleAuthFixture(t)
		v := &consoleStubVerifier{
			locked:  true,
			corePub: fx.corePub,
			fn: func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
				raw, ok := fx.byNode[nodePub]
				if !ok {
					return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
				}
				return verify.VerifyShareCaller(fx.snap, fx.rev, raw, nodePub, nowUnix, fx.now-120)
			},
			deviceFn: func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
				raw, ok := fx.byNode[nodePub]
				if !ok {
					return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
				}
				return verify.VerifyDeviceAttestation(fx.snap, fx.rev, raw, nodePub, nowUnix, fx.now-120)
			},
		}
		aliceSt, aliceWho := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return aliceSt, aliceWho, nil
		}
		for _, tc := range []struct {
			name    string
			selfPub [penlock.PubKeySize]byte
		}{
			{name: "wrong_kind_personal", selfPub: fx.aliceLaptopPub},
			{name: "unattested_server", selfPub: penlock.NodePublicBytes(fx.unattestedKey)},
		} {
			h, err := WrapConsoleAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}), ConsoleAuthConfig{
				OwnerMemberUID: fx.aliceUID,
				ConsoleFQDN:    consoleHost,
				SelfNodePubKey: tc.selfPub,
				Verifier:       v,
				Lookup:         lookup,
				Now:            func() time.Time { return time.Unix(fx.now, 0) },
			})
			if err != nil {
				t.Fatalf("WrapConsoleAuth(%s): %v", tc.name, err)
			}
			req := httptest.NewRequest(http.MethodGet, "https://"+consoleHost+"/api/overview", nil)
			req.RemoteAddr = "100.64.0.10:44445"
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 44445}}
			ctx := ConsoleConnContext(v, lookup)(context.Background(), conn)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req.WithContext(ctx))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s: status=%d, want 403", tc.name, rec.Code)
			}
		}
	})

	t.Run("rate-limited OnDemandSync admits newly approved laptop/server immediately and enforces 10s cooldown", func(t *testing.T) {
		t.Parallel()
		fx := newConsoleAuthFixture(t)
		curUnix := fx.now
		var (
			laptopApproved atomic.Bool
			serverApproved atomic.Bool
			syncCalls      atomic.Int32
		)
		v := &consoleStubVerifier{
			locked:  true,
			corePub: fx.corePub,
			fn: func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
				if nodePub == fx.aliceLaptopPub && !laptopApproved.Load() {
					return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
				}
				raw, ok := fx.byNode[nodePub]
				if !ok {
					return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
				}
				return verify.VerifyShareCaller(fx.snap, fx.rev, raw, nodePub, nowUnix, fx.now-120)
			},
			deviceFn: func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
				if nodePub == fx.aliceServerPub && !serverApproved.Load() {
					return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
				}
				raw, ok := fx.byNode[nodePub]
				if !ok {
					return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
				}
				return verify.VerifyDeviceAttestation(fx.snap, fx.rev, raw, nodePub, nowUnix, fx.now-120)
			},
		}
		aliceSt, aliceWho := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return aliceSt, aliceWho, nil
		}

		var approveOnSync atomic.Bool
		h, err := WrapConsoleAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), ConsoleAuthConfig{
			OwnerMemberUID: fx.aliceUID,
			ConsoleFQDN:    consoleHost,
			SelfNodePubKey: fx.aliceServerPub,
			Verifier:       v,
			Lookup:         lookup,
			Now:            func() time.Time { return time.Unix(curUnix, 0) },
			OnDemandSync: func(ctx context.Context) error {
				if _, hasDeadline := ctx.Deadline(); !hasDeadline {
					t.Error("OnDemandSync context missing bounded deadline")
				}
				syncCalls.Add(1)
				if approveOnSync.Load() {
					laptopApproved.Store(true)
					serverApproved.Store(true)
				}
				return nil
			},
		})
		if err != nil {
			t.Fatalf("WrapConsoleAuth: %v", err)
		}

		doReq := func() int {
			req := httptest.NewRequest(http.MethodGet, "https://"+consoleHost+"/api/overview", nil)
			req.RemoteAddr = "100.64.0.10:55555"
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 55555}}
			ctx := ConsoleConnContext(v, lookup)(context.Background(), conn)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req.WithContext(ctx))
			return rec.Code
		}

		// t=0: miss triggers sync #1 (still unapproved -> 403).
		if code := doReq(); code != http.StatusForbidden || syncCalls.Load() != 1 {
			t.Fatalf("t=0 miss: code=%d syncs=%d, want 403/1", code, syncCalls.Load())
		}
		// t+5s and t+9s: repeated misses inside 10s window MUST NOT trigger another sync!
		curUnix += 5
		if code := doReq(); code != http.StatusForbidden || syncCalls.Load() != 1 {
			t.Fatalf("t+5s miss: code=%d syncs=%d, want 403/1", code, syncCalls.Load())
		}
		curUnix += 4
		if code := doReq(); code != http.StatusForbidden || syncCalls.Load() != 1 {
			t.Fatalf("t+9s miss: code=%d syncs=%d, want 403/1", code, syncCalls.Load())
		}

		// t+10s: cooldown elapsed, owner just approved both laptop & server -> sync #2 runs and request immediately succeeds 200!
		approveOnSync.Store(true)
		curUnix += 1
		if code := doReq(); code != http.StatusOK || syncCalls.Load() != 2 {
			t.Fatalf("t+10s approved: code=%d syncs=%d, want 200/2", code, syncCalls.Load())
		}
	})

	t.Run("terminal errors never trigger OnDemandSync (M-1)", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "revoked", err: verify.ErrRevoked},
			{name: "server_caller_forbidden", err: verify.ErrServerCallerForbidden},
			{name: "core_node_forbidden", err: verify.ErrCoreNodeForbidden},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				fx := newConsoleAuthFixture(t)
				var syncCalls atomic.Int32
				v := &consoleStubVerifier{
					locked:  true,
					corePub: fx.corePub,
					fn: func([penlock.PubKeySize]byte, int64) (verify.VerifiedDevice, error) {
						return verify.VerifiedDevice{}, tc.err
					},
					deviceFn: func([penlock.PubKeySize]byte, int64) (verify.VerifiedDevice, error) {
						return verify.VerifiedDevice{}, tc.err
					},
				}
				aliceSt, aliceWho := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
				lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
					return aliceSt, aliceWho, nil
				}
				h, err := WrapConsoleAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
				}), ConsoleAuthConfig{
					OwnerMemberUID: fx.aliceUID,
					ConsoleFQDN:    consoleHost,
					SelfNodePubKey: fx.aliceServerPub,
					Verifier:       v,
					Lookup:         lookup,
					Now:            func() time.Time { return time.Unix(fx.now, 0) },
					OnDemandSync: func(context.Context) error {
						syncCalls.Add(1)
						return nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodGet, "https://"+consoleHost+"/api/overview", nil)
				req.RemoteAddr = "100.64.0.10:55556"
				req.Header.Set("Sec-Fetch-Site", "same-origin")
				conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 55556}}
				ctx := ConsoleConnContext(v, lookup)(context.Background(), conn)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req.WithContext(ctx))
				if rec.Code != http.StatusForbidden {
					t.Fatalf("terminal err %s: status=%d, want 403", tc.name, rec.Code)
				}
				if syncCalls.Load() != 0 {
					t.Fatalf("terminal err %s MUST NOT trigger OnDemandSync, got %d calls", tc.name, syncCalls.Load())
				}
			})
		}
	})

	t.Run("client cancel does not abort in-flight OnDemandSync and concurrent Owner coalesces (M-1)", func(t *testing.T) {
		t.Parallel()
		fx := newConsoleAuthFixture(t)
		var (
			approved      atomic.Bool
			syncCalls     atomic.Int32
			syncCtxFailed atomic.Bool
		)
		syncStarted := make(chan struct{})
		allowSyncFinish := make(chan struct{})
		syncCompleted := make(chan struct{})

		v := &consoleStubVerifier{
			locked:  true,
			corePub: fx.corePub,
			fn: func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
				if !approved.Load() {
					return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
				}
				raw, ok := fx.byNode[nodePub]
				if !ok {
					return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
				}
				return verify.VerifyShareCaller(fx.snap, fx.rev, raw, nodePub, nowUnix, fx.now-120)
			},
			deviceFn: func(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
				raw, ok := fx.byNode[nodePub]
				if !ok {
					return verify.VerifiedDevice{}, penlockrt.ErrAttestationNotFound
				}
				return verify.VerifyDeviceAttestation(fx.snap, fx.rev, raw, nodePub, nowUnix, fx.now-120)
			},
		}
		aliceSt, aliceWho := fx.peerStatusAndWhoIs(fx.aliceLaptopKey, "100.64.0.10", "alice@", nil)
		lookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			return aliceSt, aliceWho, nil
		}

		h, err := WrapConsoleAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), ConsoleAuthConfig{
			OwnerMemberUID: fx.aliceUID,
			ConsoleFQDN:    consoleHost,
			SelfNodePubKey: fx.aliceServerPub,
			Verifier:       v,
			Lookup:         lookup,
			Now:            func() time.Time { return time.Unix(fx.now, 0) },
			OnDemandSync: func(ctx context.Context) error {
				syncCalls.Add(1)
				close(syncStarted)
				select {
				case <-allowSyncFinish:
				case <-ctx.Done():
					syncCtxFailed.Store(true)
					close(syncCompleted)
					return ctx.Err()
				}
				if ctx.Err() != nil {
					syncCtxFailed.Store(true)
				}
				approved.Store(true)
				close(syncCompleted)
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Request #1 starts sync, then cancels its request context immediately (simulating TCP drop).
		req1Ctx, cancel1 := context.WithCancel(context.Background())
		req1Done := make(chan int, 1)
		go func() {
			req := httptest.NewRequest(http.MethodGet, "https://"+consoleHost+"/api/overview", nil)
			req.RemoteAddr = "100.64.0.10:55561"
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 55561}}
			ctx := ConsoleConnContext(v, lookup)(req1Ctx, conn)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req.WithContext(ctx))
			req1Done <- rec.Code
		}()

		<-syncStarted
		cancel1()
		// Request #1 returns promptly upon client cancel (403) without aborting the sync.
		if code1 := <-req1Done; code1 != http.StatusForbidden {
			t.Fatalf("cancelled req1 status=%d, want 403", code1)
		}

		// Two simultaneous Owner requests arrive while the sync is still in flight;
		// both MUST coalesce onto the running sync and BOTH succeed 200 OK!
		var wg sync.WaitGroup
		codes := make([]int, 2)
		for i := range 2 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodGet, "https://"+consoleHost+"/api/overview", nil)
				req.RemoteAddr = "100.64.0.10:55562"
				req.Header.Set("Sec-Fetch-Site", "same-origin")
				conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 55562}}
				ctx := ConsoleConnContext(v, lookup)(context.Background(), conn)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req.WithContext(ctx))
				codes[idx] = rec.Code
			}(i)
		}
		// Give both Owner goroutines a moment to queue onto inFlight before releasing sync.
		time.Sleep(25 * time.Millisecond)
		close(allowSyncFinish)
		<-syncCompleted
		wg.Wait()

		if syncCtxFailed.Load() {
			t.Fatal("OnDemandSync context was erroneously cancelled by req1's client cancel")
		}
		if syncCalls.Load() != 1 {
			t.Fatalf("expected exactly 1 coalesced OnDemandSync call, got %d", syncCalls.Load())
		}
		for i, c := range codes {
			if c != http.StatusOK {
				t.Fatalf("coalesced Owner req[%d] status=%d, want 200", i, c)
			}
		}
	})
}

func TestConsoleAuthOwnerDirectServerAndMemberBoundVerifier_HGA003(t *testing.T) {
	t.Parallel()

	fx := newConsoleAuthFixture(t)
	nowFn := func() time.Time { return time.Unix(fx.now, 0) }
	const consoleHost = "console.demo.pens.example.test"

	ownerKeyHex := hex.EncodeToString(fx.ownerPub)
	headHex := hex.EncodeToString(fx.head[:])
	mgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
	if err != nil {
		t.Fatal(err)
	}
	alicePub, alicePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bobPub, bobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aliceDelRaw, err := penlock.SignMemberDelegation(fx.ownerPriv, penlock.MemberDelegation{
		PenZone:      fx.zone,
		TKAStateID:   fx.stateID[:],
		MemberID:     fx.aliceUID,
		Handle:       "alice",
		MemberPubKey: alicePub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      fx.head[:],
		IssuedAt:     fx.now - 60,
		ExpiresAt:    fx.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	bobDelRaw, err := penlock.SignMemberDelegation(fx.ownerPriv, penlock.MemberDelegation{
		PenZone:      fx.zone,
		TKAStateID:   fx.stateID[:],
		MemberID:     fx.bobUID,
		Handle:       "bob",
		MemberPubKey: bobPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      fx.head[:],
		IssuedAt:     fx.now - 60,
		ExpiresAt:    fx.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	carolPub, carolPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	carolDelRaw, err := penlock.SignMemberDelegation(fx.ownerPriv, penlock.MemberDelegation{
		PenZone:      fx.zone,
		TKAStateID:   fx.stateID[:],
		MemberID:     fx.penOwnUID,
		Handle:       "carol",
		MemberPubKey: carolPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      fx.head[:],
		IssuedAt:     fx.now - 60,
		ExpiresAt:    fx.now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Subtest 1: When caller is RoleOwner (Carol), step 10b MUST reject a delegated
	// KindServer self-attestation even if its MemberID == OwnerMemberUID.
	carolDelegatedSrvRaw, err := penlock.SignDeviceAttestation(carolPriv, penlock.DeviceAttestation{
		PenZone:    fx.zone,
		TKAStateID: fx.stateID[:],
		NodePubKey: fx.aliceServerPub[:],
		MemberID:   fx.penOwnUID,
		Handle:     "carol",
		Kind:       penlock.KindServer,
		RoleEpoch:  1,
		TKAHead:    fx.head[:],
		IssuedAt:   fx.now - 30,
		ExpiresAt:  fx.now + 3600,
		Delegation: carolDelRaw,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Subtest 2: Bob's server has Bob's valid delegated KindServer attestation,
	// AND Alice uploads a competing delegated attestation naming Bob's server!
	// Because step 10b binds to OwnerMemberUID (Bob) via VerifyDeviceForMember,
	// Alice's competing delegated entry MUST NOT DoS Bob's console!
	bobServerKey := key.NewNode().Public()
	bobServerPub := penlock.NodePublicBytes(bobServerKey)
	bobSrvRaw, err := penlock.SignDeviceAttestation(bobPriv, penlock.DeviceAttestation{
		PenZone:    fx.zone,
		TKAStateID: fx.stateID[:],
		NodePubKey: bobServerPub[:],
		MemberID:   fx.bobUID,
		Handle:     "bob",
		Kind:       penlock.KindServer,
		RoleEpoch:  1,
		TKAHead:    fx.head[:],
		IssuedAt:   fx.now - 40,
		ExpiresAt:  fx.now + 3600,
		Delegation: bobDelRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceSpoofBobSrvRaw, err := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
		PenZone:    fx.zone,
		TKAStateID: fx.stateID[:],
		NodePubKey: bobServerPub[:],
		MemberID:   fx.aliceUID,
		Handle:     "alice",
		Kind:       penlock.KindServer,
		RoleEpoch:  1,
		TKAHead:    fx.head[:],
		IssuedAt:   fx.now - 10,
		ExpiresAt:  fx.now + 3600,
		Delegation: aliceDelRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	bobPersonalRaw, err := penlock.SignDeviceAttestation(bobPriv, penlock.DeviceAttestation{
		PenZone:    fx.zone,
		TKAStateID: fx.stateID[:],
		NodePubKey: fx.bobPub[:],
		MemberID:   fx.bobUID,
		Handle:     "bob",
		Kind:       penlock.KindPersonal,
		RoleEpoch:  1,
		TKAHead:    fx.head[:],
		IssuedAt:   fx.now - 40,
		ExpiresAt:  fx.now + 3600,
		Delegation: bobDelRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Alice ALSO uploads a competing delegated attestation claiming Bob's personal
	// device (Medium #5): step 9 MUST bind caller verification to OwnerMemberUID
	// via VerifyDeviceForMember so Alice cannot DoS Bob's console!
	aliceSpoofBobPersonalRaw, err := penlock.SignDeviceAttestation(alicePriv, penlock.DeviceAttestation{
		PenZone:    fx.zone,
		TKAStateID: fx.stateID[:],
		NodePubKey: fx.bobPub[:],
		MemberID:   fx.aliceUID,
		Handle:     "alice",
		Kind:       penlock.KindPersonal,
		RoleEpoch:  1,
		TKAHead:    fx.head[:],
		IssuedAt:   fx.now - 5,
		ExpiresAt:  fx.now + 3600,
		Delegation: aliceDelRaw,
	})
	if err != nil {
		t.Fatal(err)
	}

	pin := &penlockrt.PinState{
		Version:        penlockrt.PinStateVersion,
		Enabled:        true,
		PenZone:        fx.zone,
		GenesisAUMHash: headHex,
		TKAStateID:     hex.EncodeToString(fx.stateID[:]),
		HeadAUMHash:    headHex,
		CoreNodePubKey: hex.EncodeToString(fx.corePub[:]),
		ActiveKeys:     map[string]string{ownerKeyHex: ownerKeyHex},
		CanonicalChain: map[string]penlockrt.PersistedChainEntry{headHex: {Height: 0, AddedKeyIDs: []string{ownerKeyHex}}},
		MemberDelegations: map[string]string{
			hex.EncodeToString(alicePub): base64.StdEncoding.EncodeToString(aliceDelRaw),
			hex.EncodeToString(bobPub):   base64.StdEncoding.EncodeToString(bobDelRaw),
			hex.EncodeToString(carolPub): base64.StdEncoding.EncodeToString(carolDelRaw),
		},
		DeviceAttestations: map[string]string{
			penlockrt.DirectDeviceKey(hex.EncodeToString(fx.penOwnerPub[:])):                                     base64.StdEncoding.EncodeToString(fx.byNode[fx.penOwnerPub]),
			penlockrt.DelegatedDeviceKey(hex.EncodeToString(carolPub), hex.EncodeToString(fx.aliceServerPub[:])): base64.StdEncoding.EncodeToString(carolDelegatedSrvRaw),
			penlockrt.DelegatedDeviceKey(hex.EncodeToString(bobPub), hex.EncodeToString(fx.bobPub[:])):           base64.StdEncoding.EncodeToString(bobPersonalRaw),
			penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(fx.bobPub[:])):         base64.StdEncoding.EncodeToString(aliceSpoofBobPersonalRaw),
			penlockrt.DelegatedDeviceKey(hex.EncodeToString(bobPub), hex.EncodeToString(bobServerPub[:])):        base64.StdEncoding.EncodeToString(bobSrvRaw),
			penlockrt.DelegatedDeviceKey(hex.EncodeToString(alicePub), hex.EncodeToString(bobServerPub[:])):      base64.StdEncoding.EncodeToString(aliceSpoofBobSrvRaw),
		},
		OwnerWatermarkUnix: fx.now - 120,
		LastSyncedUnix:     fx.now,
	}
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatalf("SetPinState: %v", err)
	}
	adapter := &penLockManagerAdapter{mgr: mgr}

	// Subtest 1: RoleOwner caller MUST NOT accept delegated KindServer self-attestation.
	carolSt, carolWho := fx.peerStatusAndWhoIs(fx.penOwnerKey, "100.64.0.10", "carol@", nil)
	carolLookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return carolSt, carolWho, nil
	}
	hOwner, err := WrapConsoleAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), ConsoleAuthConfig{
		OwnerMemberUID: fx.penOwnUID,
		ConsoleFQDN:    consoleHost,
		SelfNodePubKey: fx.aliceServerPub,
		Verifier:       adapter,
		Lookup:         carolLookup,
		Now:            nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn1 := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 54321}}
	ctx1 := ConsoleConnContext(adapter, carolLookup)(context.Background(), conn1)
	req1 := httptest.NewRequest(http.MethodGet, "https://"+consoleHost+"/api/overview", nil).WithContext(ctx1)
	req1.RemoteAddr = "100.64.0.10:54321"
	req1.Header.Set("Sec-Fetch-Site", "same-origin")
	rec1 := httptest.NewRecorder()
	hOwner.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusForbidden {
		t.Fatalf("RoleOwner with delegated KindServer self-attestation: status=%d, want 403", rec1.Code)
	}

	// Subtest 2: Bob's console admits Bob via VerifyDeviceForMember even with Alice's competing delegated entry.
	bobSt, bobWho := fx.peerStatusAndWhoIs(fx.bobKey, "100.64.0.20", "bob@", nil)
	bobLookup := func(context.Context, string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
		return bobSt, bobWho, nil
	}
	hBob, err := WrapConsoleAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), ConsoleAuthConfig{
		OwnerMemberUID: fx.bobUID,
		ConsoleFQDN:    consoleHost,
		SelfNodePubKey: bobServerPub,
		Verifier:       adapter,
		Lookup:         bobLookup,
		Now:            nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn2 := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.20"), Port: 54322}}
	ctx2 := ConsoleConnContext(adapter, bobLookup)(context.Background(), conn2)
	req2 := httptest.NewRequest(http.MethodGet, "https://"+consoleHost+"/api/overview", nil).WithContext(ctx2)
	req2.RemoteAddr = "100.64.0.20:54322"
	req2.Header.Set("Sec-Fetch-Site", "same-origin")
	rec2 := httptest.NewRecorder()
	hBob.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("Bob console with competing Alice delegated server attestation: status=%d body=%q, want 200", rec2.Code, rec2.Body.String())
	}
}
