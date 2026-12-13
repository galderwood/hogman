package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestWaitForVerifiedCorePeer(t *testing.T) {
	t.Parallel()

	selfNP := key.NewNode().Public()
	coreNP := key.NewNode().Public()
	corePub := penlock.NodePublicBytes(coreNP)

	t.Run("appears_after_transient_post_burn_filter", func(t *testing.T) {
		t.Parallel()
		var polls atomic.Int32
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			n := polls.Add(1)
			if n <= 3 {
				// Simulate post-K_boot-burn TKA filter excluding core from st.Peer.
				return &ipnstate.Status{
					Self: &ipnstate.PeerStatus{PublicKey: selfNP},
					Peer: map[key.NodePublic]*ipnstate.PeerStatus{},
				}, nil
			}
			return makeCoreStatus(selfNP, coreNP), nil
		}
		if err := waitForVerifiedCorePeer(context.Background(), statusFn, corePub, 2*time.Millisecond); err != nil {
			t.Fatalf("waitForVerifiedCorePeer = %v, want nil", err)
		}
		if got := polls.Load(); got != 4 {
			t.Fatalf("polls = %d, want 4", got)
		}
	})

	t.Run("already_present_succeeds_immediately", func(t *testing.T) {
		t.Parallel()
		var polls atomic.Int32
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			polls.Add(1)
			return makeCoreStatus(selfNP, coreNP), nil
		}
		if err := waitForVerifiedCorePeer(context.Background(), statusFn, corePub, 50*time.Millisecond); err != nil {
			t.Fatalf("waitForVerifiedCorePeer = %v, want nil", err)
		}
		if got := polls.Load(); got != 1 {
			t.Fatalf("polls = %d, want 1", got)
		}
	})

	t.Run("context_cancelled_fails_closed", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		var polls atomic.Int32
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			if polls.Add(1) == 2 {
				cancel()
			}
			return &ipnstate.Status{
				Self: &ipnstate.PeerStatus{PublicKey: selfNP},
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{},
			}, nil
		}
		err := waitForVerifiedCorePeer(ctx, statusFn, corePub, 2*time.Millisecond)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waitForVerifiedCorePeer = %v, want context.Canceled", err)
		}
	})

	t.Run("wrong_core_key_fails_closed", func(t *testing.T) {
		t.Parallel()
		impostorCoreNP := key.NewNode().Public()
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel()
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return makeCoreStatus(selfNP, impostorCoreNP), nil
		}
		err := waitForVerifiedCorePeer(ctx, statusFn, corePub, 2*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waitForVerifiedCorePeer(wrong key) = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "verified peer not present in netmap") {
			t.Fatalf("expected netmap mismatch detail, got %v", err)
		}
	})

	t.Run("core_ip_mismatch_fails_closed", func(t *testing.T) {
		t.Parallel()
		wrongIP := netip.MustParseAddr("100.64.0.99")
		allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(wrongIP, 32)})
		infraTags := views.SliceOf([]string{"tag:infra"})
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel()
		statusFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{
				Self: &ipnstate.PeerStatus{PublicKey: selfNP},
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					coreNP: {
						PublicKey:    coreNP,
						TailscaleIPs: []netip.Addr{wrongIP},
						AllowedIPs:   &allowed,
						Tags:         &infraTags,
					},
				},
			}, nil
		}
		err := waitForVerifiedCorePeer(ctx, statusFn, corePub, 2*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waitForVerifiedCorePeer(wrong IP) = %v, want context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "100.64.0.99") {
			t.Fatalf("expected IP mismatch detail, got %v", err)
		}
	})

	t.Run("missing_self_key_and_invalid_args_fail_closed", func(t *testing.T) {
		t.Parallel()
		if err := waitForVerifiedCorePeer(context.Background(), nil, corePub, time.Millisecond); err == nil {
			t.Fatal("expected error for nil statusFn")
		}
		if err := waitForVerifiedCorePeer(context.Background(), func(context.Context) (*ipnstate.Status, error) {
			return makeCoreStatus(selfNP, coreNP), nil
		}, [penlock.PubKeySize]byte{}, time.Millisecond); err == nil {
			t.Fatal("expected error for zero corePub")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		err := waitForVerifiedCorePeer(ctx, func(context.Context) (*ipnstate.Status, error) {
			st := makeCoreStatus(selfNP, coreNP)
			st.Self = &ipnstate.PeerStatus{}
			return st, nil
		}, corePub, 2*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waitForVerifiedCorePeer(zero self) = %v, want context.DeadlineExceeded", err)
		}
	})
}

type mockPenLockControl struct {
	mu               sync.Mutex
	zone             string
	meUID            string
	meHandle         string
	meIsOwner        bool
	members          []adminMemberRecord
	failFirstMeCalls int
	failFirstPosts   int
	deviceAtts       []string
	revEntries       []string
	totalReqs        int
	meReqs           int
	adminMemberReqs  int
	stateGetReqs     int
	statePostReqs    int
}

func (m *mockPenLockControl) client() *http.Client {
	return &http.Client{Transport: roundTripFunc(m.roundTrip)}
}

func (m *mockPenLockControl) jsonResp(status int, v any) *http.Response {
	raw, _ := json.Marshal(v)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}
}

func (m *mockPenLockControl) roundTrip(r *http.Request) (*http.Response, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.totalReqs++

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/me":
		m.meReqs++
		if m.meReqs <= m.failFirstMeCalls {
			return nil, errors.New("penlock: verified peer not present in netmap")
		}
		isOwner := m.meIsOwner
		return m.jsonResp(http.StatusOK, map[string]any{
			"member": map[string]any{
				"uid":    m.meUID,
				"handle": m.meHandle,
			},
			"is_owner": isOwner,
		}), nil

	case r.Method == http.MethodGet && r.URL.Path == "/api/admin/members":
		m.adminMemberReqs++
		return m.jsonResp(http.StatusOK, m.members), nil

	case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
		m.statePostReqs++
		if m.statePostReqs <= m.failFirstPosts {
			return m.jsonResp(http.StatusServiceUnavailable, map[string]string{"error": "transient control outage"}), nil
		}
		var up penlockrt.StateUploadPayload
		if err := json.NewDecoder(r.Body).Decode(&up); err != nil {
			return m.jsonResp(http.StatusBadRequest, map[string]string{"error": err.Error()}), nil
		}
		m.deviceAtts = append(m.deviceAtts, up.DeviceAttestations...)
		m.revEntries = append(m.revEntries, up.RevocationEntries...)
		return m.jsonResp(http.StatusOK, map[string]bool{"ok": true}), nil

	case r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
		m.stateGetReqs++
		return m.jsonResp(http.StatusOK, penlockrt.StateUploadPayload{
			PenZone:            m.zone,
			DeviceAttestations: append([]string(nil), m.deviceAtts...),
			RevocationEntries:  append([]string(nil), m.revEntries...),
		}), nil

	default:
		return m.jsonResp(http.StatusNotFound, map[string]string{"error": "not found"}), nil
	}
}

func (m *mockPenLockControl) counts() (total, me, adminMembers, stateGet, statePost int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.totalReqs, m.meReqs, m.adminMemberReqs, m.stateGetReqs, m.statePostReqs
}

func (m *mockPenLockControl) resetCounts() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.totalReqs = 0
	m.meReqs = 0
	m.adminMemberReqs = 0
	m.stateGetReqs = 0
	m.statePostReqs = 0
}

func TestPublishInitialOwnerDeviceAttestationRetriesAndFallbacks(t *testing.T) {
	t.Parallel()

	t.Run("retries_transient_netmap_and_control_errors_and_uses_me_uid", func(t *testing.T) {
		t.Parallel()
		zone := "founder.pens.example.test"
		now := int64(1_797_000_000)
		a, _, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		selfNP := key.NewNode().Public()
		selfPub := penlock.NodePublicBytes(selfNP)
		a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, HostName: "fallback-host"}}, nil
		}

		aliceUID := uuid.Must(uuid.NewV7()).String()
		ctrl := &mockPenLockControl{
			zone:             zone,
			meUID:            aliceUID,
			meHandle:         "alice",
			meIsOwner:        true,
			failFirstMeCalls: 2, // first 2 /api/me fail with verified peer not present in netmap
			failFirstPosts:   1, // first POST fails with 503
		}

		if err := a.publishInitialOwnerDeviceAttestation(context.Background(), ctrl.client(), nil, 5, time.Millisecond); err != nil {
			t.Fatalf("publishInitialOwnerDeviceAttestation = %v, want nil", err)
		}

		vd, err := a.PenLockMgr.VerifyShareCaller(selfPub, now)
		if err != nil {
			t.Fatalf("VerifyShareCaller(selfPub) = %v, want nil", err)
		}
		if vd.EffectiveRole != penlock.RoleOwner || vd.Attestation.Kind != penlock.KindPersonal {
			t.Fatalf("verified device = (role=%q kind=%q), want (%q %q)", vd.EffectiveRole, vd.Attestation.Kind, penlock.RoleOwner, penlock.KindPersonal)
		}
		if vd.Attestation.MemberID != aliceUID || vd.Attestation.Handle != "alice" || vd.Attestation.DeviceLabel != "owner-box" {
			t.Fatalf("unexpected attestation metadata: %+v", vd.Attestation)
		}

		_, meReqs, adminReqs, stateGets, statePosts := ctrl.counts()
		if meReqs != 4 {
			t.Fatalf("meReqs = %d, want 4 (2 netmap fails + 1 post-503 attempt + 1 success)", meReqs)
		}
		if adminReqs != 0 {
			t.Fatalf("adminMemberReqs = %d, want 0 when /api/me supplies member.uid", adminReqs)
		}
		if statePosts != 2 || stateGets != 1 {
			t.Fatalf("statePosts=%d stateGets=%d, want 2 and 1", statePosts, stateGets)
		}
	})

	t.Run("falls_back_to_admin_members_and_self_hostname", func(t *testing.T) {
		t.Parallel()
		zone := "fallback.pens.example.test"
		now := int64(1_797_000_000)
		a, _, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		a.Cfg.Hostname = ""
		selfNP := key.NewNode().Public()
		selfPub := penlock.NodePublicBytes(selfNP)
		a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, HostName: "founder-laptop"}}, nil
		}

		aliceUID := uuid.Must(uuid.NewV7()).String()
		ctrl := &mockPenLockControl{
			zone:      zone,
			meUID:     "", // forces /api/admin/members fallback
			meHandle:  "alice",
			meIsOwner: true,
			members: []adminMemberRecord{
				{UID: uuid.Must(uuid.NewV7()).String(), Handle: "bob", Role: "member"},
				{UID: aliceUID, Handle: "alice", Role: "owner"},
			},
		}

		if err := a.ensureOwnerSelfDeviceAttestation(context.Background(), ctrl.client(), nil); err != nil {
			t.Fatalf("ensureOwnerSelfDeviceAttestation = %v, want nil", err)
		}
		vd, err := a.PenLockMgr.VerifyShareCaller(selfPub, now)
		if err != nil {
			t.Fatalf("VerifyShareCaller = %v, want nil", err)
		}
		if vd.Attestation.MemberID != aliceUID || vd.Attestation.DeviceLabel != "founder-laptop" {
			t.Fatalf("unexpected attestation metadata: member=%q label=%q", vd.Attestation.MemberID, vd.Attestation.DeviceLabel)
		}
		_, _, adminReqs, _, _ := ctrl.counts()
		if adminReqs != 1 {
			t.Fatalf("adminMemberReqs = %d, want 1", adminReqs)
		}
	})
}

func TestRunPenLockControlSyncOnceSelfHealsOwnerDeviceAttestation(t *testing.T) {
	t.Parallel()
	zone := "selfheal.pens.example.test"
	now := int64(1_797_000_000)
	a, _, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
	selfNP := key.NewNode().Public()
	selfPub := penlock.NodePublicBytes(selfNP)
	a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}

	// Precondition: owner is missing its own DeviceAttestation.
	if _, err := a.PenLockMgr.VerifyShareCaller(selfPub, now); !errors.Is(err, penlockrt.ErrAttestationNotFound) {
		t.Fatalf("precondition VerifyShareCaller = %v, want ErrAttestationNotFound", err)
	}

	aliceUID := uuid.Must(uuid.NewV7()).String()
	ctrl := &mockPenLockControl{
		zone:      zone,
		meUID:     aliceUID,
		meHandle:  "alice",
		meIsOwner: true,
	}
	hc := ctrl.client()

	// Background sync cycle self-heals the missing owner self DeviceAttestation.
	a.runPenLockControlSyncOnce(context.Background(), hc, nil)

	vd, err := a.PenLockMgr.VerifyShareCaller(selfPub, now)
	if err != nil {
		t.Fatalf("VerifyShareCaller after sync self-heal = %v, want nil", err)
	}
	if vd.EffectiveRole != penlock.RoleOwner || vd.Attestation.Kind != penlock.KindPersonal {
		t.Fatalf("verified device = (role=%q kind=%q), want (%q %q)", vd.EffectiveRole, vd.Attestation.Kind, penlock.RoleOwner, penlock.KindPersonal)
	}

	// Subsequent direct ensureOwnerSelfDeviceAttestation MUST be a zero-HTTP-request no-op.
	ctrl.resetCounts()
	if err := a.ensureOwnerSelfDeviceAttestation(context.Background(), hc, nil); err != nil {
		t.Fatalf("second ensureOwnerSelfDeviceAttestation = %v, want nil", err)
	}
	total, _, _, _, _ := ctrl.counts()
	if total != 0 {
		t.Fatalf("second ensureOwnerSelfDeviceAttestation made %d HTTP requests, want 0", total)
	}

	// Subsequent background sync cycle only pulls state and makes 0 /me or POST calls.
	a.runPenLockControlSyncOnce(context.Background(), hc, nil)
	_, meReqs, adminReqs, stateGets, statePosts := ctrl.counts()
	if meReqs != 0 || adminReqs != 0 || statePosts != 0 || stateGets != 1 {
		t.Fatalf("second syncOnce counts = (me=%d admin=%d get=%d post=%d), want (0, 0, 1, 0)", meReqs, adminReqs, stateGets, statePosts)
	}
}

func TestEnsureOwnerSelfDeviceAttestationFailClosedSecurity(t *testing.T) {
	t.Parallel()

	ingestRev := func(t *testing.T, a *Agent, priv ed25519.PrivateKey, zone string, sid [penlock.StateIDSize]byte, genHash [penlock.HashSize]byte, seq uint64, prevHash [penlock.HashSize]byte, issuedAt int64, targets []penlock.RevocationTarget) {
		t.Helper()
		raw, err := penlock.SignRevocationEntry(priv, penlock.RevocationEntry{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  sid[:],
			Seq:         seq,
			PrevHash:    prevHash[:],
			KeyAddedAUM: genHash[:],
			IssuedAt:    issuedAt,
			Revocations: targets,
		})
		if err != nil {
			t.Fatalf("SignRevocationEntry: %v", err)
		}
		if _, _, err := a.PenLockMgr.IngestRevocationEntries([][]byte{raw}); err != nil {
			t.Fatalf("IngestRevocationEntries: %v", err)
		}
	}

	t.Run("revoked_self_node_pubkey_refuses_with_zero_posts", func(t *testing.T) {
		t.Parallel()
		zone := "revnode.pens.example.test"
		now := int64(1_797_000_000)
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		selfNP := key.NewNode().Public()
		selfPub := penlock.NodePublicBytes(selfNP)
		a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}

		ingestRev(t, a, edPriv, zone, sid, genHash, 1, [penlock.HashSize]byte{}, now-5, []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     selfPub[:],
		}})

		ctrl := &mockPenLockControl{zone: zone, meUID: uuid.Must(uuid.NewV7()).String(), meHandle: "alice", meIsOwner: true}
		err := a.ensureOwnerSelfDeviceAttestation(context.Background(), ctrl.client(), nil)
		if !errors.Is(err, verify.ErrRevoked) {
			t.Fatalf("ensureOwnerSelfDeviceAttestation(revoked node) = %v, want ErrRevoked", err)
		}
		total, _, _, _, posts := ctrl.counts()
		if total != 0 || posts != 0 {
			t.Fatalf("expected 0 HTTP calls / 0 POSTs for revoked self node, got total=%d posts=%d", total, posts)
		}
	})

	t.Run("revoked_member_uid_refuses_with_zero_posts", func(t *testing.T) {
		t.Parallel()
		zone := "revmember.pens.example.test"
		now := int64(1_797_000_000)
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		selfNP := key.NewNode().Public()
		a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}

		aliceUID := uuid.Must(uuid.NewV7()).String()
		ingestRev(t, a, edPriv, zone, sid, genHash, 1, [penlock.HashSize]byte{}, now-5, []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetMember,
			MemberID:   aliceUID,
		}})

		ctrl := &mockPenLockControl{zone: zone, meUID: aliceUID, meHandle: "alice", meIsOwner: true}
		err := a.ensureOwnerSelfDeviceAttestation(context.Background(), ctrl.client(), nil)
		if !errors.Is(err, verify.ErrRevoked) {
			t.Fatalf("ensureOwnerSelfDeviceAttestation(revoked member) = %v, want ErrRevoked", err)
		}
		_, _, _, _, posts := ctrl.counts()
		if posts != 0 {
			t.Fatalf("expected 0 POSTs for revoked member, got %d", posts)
		}
	})

	t.Run("demoted_member_role_epoch_barrier_refuses_with_zero_posts", func(t *testing.T) {
		t.Parallel()
		zone := "demoted.pens.example.test"
		now := int64(1_797_000_000)
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		selfNP := key.NewNode().Public()
		a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}

		aliceUID := uuid.Must(uuid.NewV7()).String()
		ingestRev(t, a, edPriv, zone, sid, genHash, 1, [penlock.HashSize]byte{}, now-5, []penlock.RevocationTarget{{
			TargetType:   penlock.RevTargetMember,
			MemberID:     aliceUID,
			MinRoleEpoch: 2,
		}})

		ctrl := &mockPenLockControl{zone: zone, meUID: aliceUID, meHandle: "alice", meIsOwner: true}
		err := a.ensureOwnerSelfDeviceAttestation(context.Background(), ctrl.client(), nil)
		if !errors.Is(err, verify.ErrRevoked) {
			t.Fatalf("ensureOwnerSelfDeviceAttestation(demoted member) = %v, want ErrRevoked", err)
		}
		_, _, _, _, posts := ctrl.counts()
		if posts != 0 {
			t.Fatalf("expected 0 POSTs for demoted member, got %d", posts)
		}
	})

	t.Run("non_owner_is_owner_false_refuses_without_retry", func(t *testing.T) {
		t.Parallel()
		zone := "nonowner.pens.example.test"
		now := int64(1_797_000_000)
		a, _, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		selfNP := key.NewNode().Public()
		a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}

		ctrl := &mockPenLockControl{zone: zone, meUID: uuid.Must(uuid.NewV7()).String(), meHandle: "bob", meIsOwner: false}
		err := a.publishInitialOwnerDeviceAttestation(context.Background(), ctrl.client(), nil, 5, time.Millisecond)
		if !errors.Is(err, errOwnerSelfAttestPermanent) {
			t.Fatalf("publishInitialOwnerDeviceAttestation(is_owner=false) = %v, want errOwnerSelfAttestPermanent", err)
		}
		_, meReqs, _, _, posts := ctrl.counts()
		if meReqs != 1 || posts != 0 {
			t.Fatalf("expected 1 /me call (no retries) and 0 POSTs, got me=%d posts=%d", meReqs, posts)
		}
	})

	t.Run("local_key_not_active_or_permanently_removed_refuses_with_zero_posts", func(t *testing.T) {
		t.Parallel()
		zone := "inactivekey.pens.example.test"
		now := int64(1_797_000_000)

		// Subcase A: local key not in ActiveKeyIDs.
		a1, _, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		a1.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())
		a1.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		ctrl1 := &mockPenLockControl{zone: zone, meUID: uuid.Must(uuid.NewV7()).String(), meHandle: "alice", meIsOwner: true}
		err := a1.ensureOwnerSelfDeviceAttestation(context.Background(), ctrl1.client(), nil)
		if !errors.Is(err, errOwnerSelfAttestNotAuthority) || !errors.Is(err, verify.ErrUnknownAuthorityKey) {
			t.Fatalf("inactive key err = %v, want errOwnerSelfAttestNotAuthority + ErrUnknownAuthorityKey", err)
		}
		if total, _, _, _, posts := ctrl1.counts(); total != 0 || posts != 0 {
			t.Fatalf("inactive key made HTTP calls: total=%d posts=%d", total, posts)
		}

		// Subcase B: local key marked in PermanentlyRemovedKeyIDs.
		a2, _, _, keyID2, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		pin := a2.PenLockMgr.PinStateSnapshot()
		pin.PermanentlyRemovedKeyIDs = map[string]bool{hex.EncodeToString(keyID2[:]): true}
		if err := a2.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}
		a2.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public()}}, nil
		}
		ctrl2 := &mockPenLockControl{zone: zone, meUID: uuid.Must(uuid.NewV7()).String(), meHandle: "alice", meIsOwner: true}
		err = a2.ensureOwnerSelfDeviceAttestation(context.Background(), ctrl2.client(), nil)
		if !errors.Is(err, errOwnerSelfAttestNotAuthority) {
			t.Fatalf("removed key err = %v, want errOwnerSelfAttestNotAuthority", err)
		}
		if total, _, _, _, posts := ctrl2.counts(); total != 0 || posts != 0 {
			t.Fatalf("removed key made HTTP calls: total=%d posts=%d", total, posts)
		}
	})

	t.Run("c6_control_handle_or_uid_swap_conflicts_with_local_pin", func(t *testing.T) {
		t.Parallel()
		zone := "c6swap.pens.example.test"
		now := int64(1_797_000_000)
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		selfNP := key.NewNode().Public()
		otherDevicePub := penlock.NodePublicBytes(key.NewNode().Public())
		a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}

		// Seed local pin with an existing verified attestation binding aliceUID <-> "alice".
		aliceUID := uuid.Must(uuid.NewV7()).String()
		otherAtt, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  sid[:],
			NodePubKey:  otherDevicePub[:],
			MemberID:    aliceUID,
			Handle:      "alice",
			Kind:        penlock.KindPersonal,
			DeviceLabel: "alice-phone",
			Role:        penlock.RoleOwner,
			RoleEpoch:   1,
			TKAHead:     genHash[:],
			IssuedAt:    now - 60,
			ExpiresAt:   now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.DeviceAttestations = map[string]string{
			"direct:" + hex.EncodeToString(otherDevicePub[:]): base64.StdEncoding.EncodeToString(otherAtt),
		}
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		// Control swaps handle onto aliceUID ("mallory" with aliceUID).
		ctrlSwapHandle := &mockPenLockControl{zone: zone, meUID: aliceUID, meHandle: "mallory", meIsOwner: true}
		if err := a.ensureOwnerSelfDeviceAttestation(context.Background(), ctrlSwapHandle.client(), nil); err == nil || !strings.Contains(err.Error(), "C6") {
			t.Fatalf("handle swap err = %v, want C6 conflict error", err)
		}
		if _, _, _, _, posts := ctrlSwapHandle.counts(); posts != 0 {
			t.Fatalf("handle swap pushed %d POSTs, want 0", posts)
		}

		// Control swaps member_uid onto "alice" (malloryUID with "alice").
		malloryUID := uuid.Must(uuid.NewV7()).String()
		ctrlSwapUID := &mockPenLockControl{zone: zone, meUID: malloryUID, meHandle: "alice", meIsOwner: true}
		if err := a.ensureOwnerSelfDeviceAttestation(context.Background(), ctrlSwapUID.client(), nil); err == nil || !strings.Contains(err.Error(), "C6") {
			t.Fatalf("member_uid swap err = %v, want C6 conflict error", err)
		}
		if _, _, _, _, posts := ctrlSwapUID.counts(); posts != 0 {
			t.Fatalf("member_uid swap pushed %d POSTs, want 0", posts)
		}
	})

	t.Run("non_missing_verify_error_expired_or_revoked_not_overwritten", func(t *testing.T) {
		t.Parallel()
		zone := "expired.pens.example.test"
		now := int64(1_797_000_000)
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		selfNP := key.NewNode().Public()
		selfPub := penlock.NodePublicBytes(selfNP)
		a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}

		aliceUID := uuid.Must(uuid.NewV7()).String()
		expiredAtt, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  sid[:],
			NodePubKey:  selfPub[:],
			MemberID:    aliceUID,
			Handle:      "alice",
			Kind:        penlock.KindPersonal,
			DeviceLabel: "owner-box",
			Role:        penlock.RoleOwner,
			RoleEpoch:   1,
			TKAHead:     genHash[:],
			IssuedAt:    now - 7200,
			ExpiresAt:   now - 3600, // expired well beyond clock skew
		})
		if err != nil {
			t.Fatal(err)
		}
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.DeviceAttestations = map[string]string{
			"direct:" + hex.EncodeToString(selfPub[:]): base64.StdEncoding.EncodeToString(expiredAtt),
		}
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}

		ctrl := &mockPenLockControl{zone: zone, meUID: aliceUID, meHandle: "alice", meIsOwner: true}
		err = a.ensureOwnerSelfDeviceAttestation(context.Background(), ctrl.client(), nil)
		if !errors.Is(err, verify.ErrExpired) {
			t.Fatalf("expired self attestation err = %v, want ErrExpired", err)
		}
		if total, _, _, _, posts := ctrl.counts(); total != 0 || posts != 0 {
			t.Fatalf("expired self attestation made HTTP calls: total=%d posts=%d", total, posts)
		}
	})

	t.Run("existing_revoked_attestation_not_overwritten", func(t *testing.T) {
		t.Parallel()
		zone := "exrev.pens.example.test"
		now := int64(1_797_000_000)
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		selfNP := key.NewNode().Public()
		selfPub := penlock.NodePublicBytes(selfNP)
		a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}

		aliceUID := uuid.Must(uuid.NewV7()).String()
		validAtt, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  sid[:],
			NodePubKey:  selfPub[:],
			MemberID:    aliceUID,
			Handle:      "alice",
			Kind:        penlock.KindPersonal,
			DeviceLabel: "owner-box",
			Role:        penlock.RoleOwner,
			RoleEpoch:   1,
			TKAHead:     genHash[:],
			IssuedAt:    now - 60,
			ExpiresAt:   now + 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
		pin := a.PenLockMgr.PinStateSnapshot()
		pin.DeviceAttestations = map[string]string{
			"direct:" + hex.EncodeToString(selfPub[:]): base64.StdEncoding.EncodeToString(validAtt),
		}
		if err := a.PenLockMgr.SetPinState(&pin); err != nil {
			t.Fatal(err)
		}
		ingestRev(t, a, edPriv, zone, sid, genHash, 1, [penlock.HashSize]byte{}, now-5, []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetMember,
			MemberID:   aliceUID,
		}})

		ctrl := &mockPenLockControl{zone: zone, meUID: aliceUID, meHandle: "alice", meIsOwner: true}
		err = a.ensureOwnerSelfDeviceAttestation(context.Background(), ctrl.client(), nil)
		if !errors.Is(err, verify.ErrRevoked) {
			t.Fatalf("revoked existing attestation err = %v, want ErrRevoked", err)
		}
		if total, _, _, _, posts := ctrl.counts(); total != 0 || posts != 0 {
			t.Fatalf("revoked existing attestation made HTTP calls: total=%d posts=%d", total, posts)
		}
	})

	t.Run("active_revlog_gap_refuses_with_zero_posts", func(t *testing.T) {
		t.Parallel()
		zone := "revgap.pens.example.test"
		now := int64(1_797_000_000)
		a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		selfNP := key.NewNode().Public()
		a.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
		}

		// Ingest Seq=2 without Seq=1 to create an active signer revlog gap.
		var nonZeroPrev [penlock.HashSize]byte
		nonZeroPrev[0] = 0x99
		otherPub := penlock.NodePublicBytes(key.NewNode().Public())
		ingestRev(t, a, edPriv, zone, sid, genHash, 2, nonZeroPrev, now-5, []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     otherPub[:],
		}})

		ctrl := &mockPenLockControl{zone: zone, meUID: uuid.Must(uuid.NewV7()).String(), meHandle: "alice", meIsOwner: true}
		err := a.ensureOwnerSelfDeviceAttestation(context.Background(), ctrl.client(), nil)
		if !errors.Is(err, verify.ErrRevLogGap) {
			t.Fatalf("revlog gap err = %v, want ErrRevLogGap", err)
		}
		if total, _, _, _, posts := ctrl.counts(); total != 0 || posts != 0 {
			t.Fatalf("revlog gap made HTTP calls: total=%d posts=%d", total, posts)
		}
	})
}

func TestOwnerSelfAttestationEndToEndHostdShareAdmission(t *testing.T) {
	t.Parallel()
	zone := "e2eshare.pens.example.test"
	now := int64(1_797_000_000)
	var curNow atomic.Int64
	curNow.Store(now)
	nowFn := func() time.Time { return time.Unix(curNow.Load(), 0) }

	founderAgent, _, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
	founderAgent.Now = nowFn
	founderNP := key.NewNode().Public()
	founderPub := penlock.NodePublicBytes(founderNP)
	founderAgent.LocalNodeStatus = func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: founderNP}}, nil
	}

	aliceUID := uuid.Must(uuid.NewV7()).String()
	ctrl := &mockPenLockControl{
		zone:             zone,
		meUID:            aliceUID,
		meHandle:         "alice",
		meIsOwner:        true,
		failFirstMeCalls: 2, // simulate post-init netmap transient window
	}
	ctrlHC := ctrl.client()

	// Independent hostd-side PenLockMgr pinned to the same TKA genesis/authority,
	// serving a Pen-Locked share backed by share.NewHandlerWithPenLock.
	hostdMgr, err := penlockrt.NewManager(t.TempDir(), nowFn)
	if err != nil {
		t.Fatal(err)
	}
	founderPin := founderAgent.PenLockMgr.PinStateSnapshot()
	if err := hostdMgr.SetPinState(founderPin.Clone()); err != nil {
		t.Fatal(err)
	}

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Handle", r.Header.Get("X-Hogman-Handle"))
		w.Header().Set("X-Seen-Node", r.Header.Get("X-Hogman-Node"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pen-locked-share-ok"))
	}))
	defer backend.Close()

	shareVerifier := share.WrapPenLockSyncer(hostdMgr, func(ctx context.Context) error {
		_, err := hostdMgr.SyncFromControl(ctx, ctrlHC, zone)
		return err
	})
	shareHandler, closeShare, err := share.NewHandlerWithPenLock(&state.ShareConfig{
		Name:            "demo",
		Zone:            zone,
		Target:          backend.URL,
		IdentityHeaders: true,
	}, nil, shareVerifier, nowFn)
	if err != nil {
		t.Fatalf("NewHandlerWithPenLock: %v", err)
	}
	defer closeShare()

	callShare := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://demo."+zone+"/", nil)
		req.RemoteAddr = "100.64.0.10:54321"
		req = req.WithContext(share.WithPinnedPeerNodeKey(req.Context(), founderPub))
		rec := httptest.NewRecorder()
		shareHandler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Before founder self-attestation is published, hostd rejects with HTTP 403 Forbidden.
	beforeRec := callShare()
	if beforeRec.Code != http.StatusForbidden {
		t.Fatalf("before self-attestation: status = %d body=%q, want 403", beforeRec.Code, beforeRec.Body.String())
	}

	// 2. Founder publishes its own DeviceAttestation (recovering across transient failures).
	if err := founderAgent.publishInitialOwnerDeviceAttestation(context.Background(), ctrlHC, nil, 5, time.Millisecond); err != nil {
		t.Fatalf("publishInitialOwnerDeviceAttestation: %v", err)
	}

	// 3. Advance past hostd's 10s on-demand sync cooldown so share.WrapPenLockSyncer
	//    automatically pulls the founder's newly published DeviceAttestation from
	//    control on the next request and admits the founder with HTTP 200 and
	//    verified attested identity headers.
	curNow.Add(15)
	afterRec := callShare()
	if afterRec.Code != http.StatusOK {
		t.Fatalf("after self-attestation: status = %d body=%q, want 200", afterRec.Code, afterRec.Body.String())
	}
	if strings.TrimSpace(afterRec.Body.String()) != "pen-locked-share-ok" {
		t.Fatalf("unexpected share body: %q", afterRec.Body.String())
	}
	if gotHandle := afterRec.Header().Get("X-Seen-Handle"); gotHandle != "alice" {
		t.Fatalf("X-Hogman-Handle = %q, want alice", gotHandle)
	}
	if gotNode := afterRec.Header().Get("X-Seen-Node"); gotNode != "owner-box" {
		t.Fatalf("X-Hogman-Node = %q, want owner-box", gotNode)
	}
}
