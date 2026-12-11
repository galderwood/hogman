package hostd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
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

	if _, err := WrapConsoleAuth(nil, ConsoleAuthConfig{OwnerMemberUID: fx.aliceUID, Verifier: v, Lookup: lookup}); !errors.Is(err, ErrNilHandler) {
		t.Fatalf("nil inner err = %v, want ErrNilHandler", err)
	}
	if _, err := WrapConsoleAuth(inner, ConsoleAuthConfig{OwnerMemberUID: "", Verifier: v, Lookup: lookup}); err == nil {
		t.Fatal("expected error for empty OwnerMemberUID")
	}
	if _, err := WrapConsoleAuth(inner, ConsoleAuthConfig{OwnerMemberUID: uuid.NewString(), Verifier: v, Lookup: lookup}); err == nil {
		t.Fatal("expected error for UUIDv4 OwnerMemberUID")
	}
	if _, err := WrapConsoleAuth(inner, ConsoleAuthConfig{OwnerMemberUID: fx.aliceUID, Verifier: nil, Lookup: lookup}); err == nil {
		t.Fatal("expected error for nil Verifier")
	}
	if _, err := WrapConsoleAuth(inner, ConsoleAuthConfig{OwnerMemberUID: fx.aliceUID, Verifier: v, Lookup: nil}); err == nil {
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
			Verifier:       v,
			Lookup:         lookup,
			Now:            nowFn,
		})
		if err != nil {
			t.Fatal(err)
		}

		rt := NewRouter(RouterConfig{})
		defer rt.Close()
		if err := rt.SetConsoleRoute(consoleHost, authed); err != nil {
			t.Fatal(err)
		}

		conn := &stubRemoteConn{remote: &net.TCPAddr{IP: net.ParseIP("100.64.0.10"), Port: 54321}}
		ctx := ConsoleConnContext(v, lookup)(context.Background(), conn)

		// Valid SNI == Host -> 200 OK, no Set-Cookie.
		reqOK := makeTLSRequest(http.MethodGet, "/", consoleHost+":443", consoleHost).WithContext(ctx)
		reqOK.RemoteAddr = "100.64.0.10:54321"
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
		recBadSNI := httptest.NewRecorder()
		rt.ServeHTTP(recBadSNI, reqBadSNI)
		if recBadSNI.Code != http.StatusMisdirectedRequest {
			t.Fatalf("e2e cross-host SNI: %d, want 421", recBadSNI.Code)
		}
	})
}
