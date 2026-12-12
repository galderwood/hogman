package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/state"
)

type dashboardTestTKAClient struct {
	*initTestTKAClient
	filteredPeers []*ipnstate.TKAPeer
}

func (c *dashboardTestTKAClient) TailnetLockStatus(ctx context.Context) (*ipnstate.TailnetLockStatus, error) {
	st, err := c.initTestTKAClient.TailnetLockStatus(ctx)
	if err != nil {
		return nil, err
	}
	st.FilteredPeers = append([]*ipnstate.TKAPeer(nil), c.filteredPeers...)
	return st, nil
}

func signTestDeviceAtt(
	t *testing.T,
	edPriv ed25519.PrivateKey,
	zone string,
	sid [penlock.StateIDSize]byte,
	genHash [penlock.HashSize]byte,
	nodePub [penlock.PubKeySize]byte,
	memberUID, handle, kind, label string,
	issuedAt, expiresAt int64,
) []byte {
	t.Helper()
	att := penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  sid[:],
		NodePubKey:  nodePub[:],
		MemberID:    memberUID,
		Handle:      handle,
		Kind:        kind,
		DeviceLabel: label,
		RoleEpoch:   1,
		TKAHead:     genHash[:],
		IssuedAt:    issuedAt,
		ExpiresAt:   expiresAt,
	}
	if kind == penlock.KindPersonal {
		att.Role = penlock.RoleMember
	}
	raw, err := penlock.SignDeviceAttestation(edPriv, att)
	if err != nil {
		t.Fatalf("SignDeviceAttestation(%s): %v", label, err)
	}
	return raw
}

func signTestSiteAtt(
	t *testing.T,
	edPriv ed25519.PrivateKey,
	zone string,
	sid [penlock.StateIDSize]byte,
	genHash [penlock.HashSize]byte,
	fqdn string,
	nodePub []byte,
	memberUID string,
	siteSeq uint64,
	issuedAt, expiresAt int64,
) []byte {
	t.Helper()
	raw, err := penlock.SignSiteAttestation(edPriv, penlock.SiteAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       zone,
		TKAStateID:    sid[:],
		FQDN:          fqdn,
		NodePubKey:    nodePub,
		MemberID:      memberUID,
		SiteSeq:       siteSeq,
		OwnerOverride: true,
		TKAHead:       genHash[:],
		IssuedAt:      issuedAt,
		ExpiresAt:     expiresAt,
	})
	if err != nil {
		t.Fatalf("SignSiteAttestation(%s): %v", fqdn, err)
	}
	return raw
}

func boolPtr(v bool) *bool    { return &v }
func int64Ptr(v int64) *int64 { return &v }

func TestDashboardIPCAuthAndRouting(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	zone := "demo.pens.example.test"
	tok, err := state.WriteStatusToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	nowTime := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	mgr, err := penlockrt.NewManager(dir, func() time.Time { return nowTime })
	if err != nil {
		t.Fatal(err)
	}
	pin, _ := makeLockedPinState(t, zone, nowTime.Unix()-60)
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatal(err)
	}

	cfg := &state.AgentConfig{Zone: zone, ProxyAddr: "127.0.0.1:21520"}
	a := New(cfg, nil)
	a.Dir = dir
	a.StatusToken = tok
	a.PenLock = mgr
	a.PenLockMgr = mgr
	a.Now = func() time.Time { return nowTime }

	stopIPC, err := a.StartPenLockIPCServer(dir)
	if err != nil {
		t.Fatalf("StartPenLockIPCServer: %v", err)
	}
	defer stopIPC()
	ipcHandler := a.PenLockIPCHandler()

	// 1. Browser proxy listener MUST NOT expose /pen-lock/dashboard/* (returns 404).
	for _, p := range []string{"/pen-lock/dashboard/overview", "/pen-lock/dashboard/approve-machine", "/pen-lock/dashboard/machine/share"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.Host = cfg.ProxyAddr
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("browser proxy %s = %d, want 404", p, rec.Code)
		}
	}

	// 2. Old unprefixed /dashboard/* path is NOT mounted on PenLockIPCHandler (returns 404).
	reqOld := httptest.NewRequest(http.MethodGet, "/dashboard/overview", nil)
	recOld := httptest.NewRecorder()
	ipcHandler.ServeHTTP(recOld, reqOld)
	if recOld.Code != http.StatusNotFound {
		t.Fatalf("legacy /dashboard/overview = %d, want 404", recOld.Code)
	}

	// 3. Unauthenticated /pen-lock/dashboard/overview on IPC -> 401.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/pen-lock/dashboard/overview", nil)
	recNoAuth := httptest.NewRecorder()
	ipcHandler.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /pen-lock/dashboard/overview = %d, want 401", recNoAuth.Code)
	}

	// 4. Cross-origin browser probe on IPC -> 403.
	reqCORS := httptest.NewRequest(http.MethodGet, "/pen-lock/dashboard/overview", nil)
	reqCORS.Header.Set("Origin", "https://evil.example.test")
	recCORS := httptest.NewRecorder()
	ipcHandler.ServeHTTP(recCORS, reqCORS)
	if recCORS.Code != http.StatusForbidden {
		t.Fatalf("cross-origin /pen-lock/dashboard/overview = %d, want 403", recCORS.Code)
	}

	// 5. Replayed nonce rejected with 401; authenticated request with nil node -> 503.
	nonce, _ := state.GenerateHexToken(16)
	proof := computePenLockIPCClientProof(tok, nonce, zone, http.MethodGet, "/pen-lock/dashboard/overview", nil)
	r1 := httptest.NewRequest(http.MethodGet, "/pen-lock/dashboard/overview", nil)
	r1.Header.Set("X-Hogman-Challenge", nonce)
	r1.Header.Set("X-Hogman-Client-Proof", proof)
	rec1 := httptest.NewRecorder()
	ipcHandler.ServeHTTP(rec1, r1)
	if rec1.Code != http.StatusServiceUnavailable {
		t.Fatalf("authenticated /pen-lock/dashboard/overview with nil node = %d, want 503", rec1.Code)
	}
	r2 := httptest.NewRequest(http.MethodGet, "/pen-lock/dashboard/overview", nil)
	r2.Header.Set("X-Hogman-Challenge", nonce)
	r2.Header.Set("X-Hogman-Client-Proof", proof)
	rec2 := httptest.NewRecorder()
	ipcHandler.ServeHTTP(rec2, r2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("replayed nonce /pen-lock/dashboard/overview = %d, want 401", rec2.Code)
	}

	// 6. Authenticated CallPenLockRPC over Unix socket returns typed *PenLockRPCError (503) when mesh node is nil.
	err = CallPenLockRPC(context.Background(), dir, cfg, http.MethodGet, "/pen-lock/dashboard/overview", nil, &DashboardOverviewDTO{})
	var rpcErr *PenLockRPCError
	if !errors.As(err, &rpcErr) || rpcErr.Status != http.StatusServiceUnavailable || !strings.Contains(rpcErr.Error(), "unavailable") {
		t.Fatalf("CallPenLockRPC(/pen-lock/dashboard/overview) with nil node = (%T) %v, want *PenLockRPCError status=503", err, err)
	}

	// 7. CallPenLockRPC preserves 409 structured dangerous-target fields (Code, ConfirmToken, Reason) on *PenLockRPCError.
	if runtime.GOOS != "windows" {
		rpcDir := t.TempDir()
		rpcTok, err := state.WriteStatusToken(rpcDir)
		if err != nil {
			t.Fatal(err)
		}
		sockPath := filepath.Join(rpcDir, "test.sock")
		ln, err := listenUnixPrivate(sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if err := os.WriteFile(filepath.Join(rpcDir, PenLockIPCAddrFilename), []byte("unix:"+sockPath+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				n := strings.TrimSpace(r.Header.Get("X-Hogman-Challenge"))
				w.Header().Set("X-Hogman-Proof", computePenLockIPCServerProof(rpcTok, n, zone, r.Method, r.URL.Path, body))
				writePenLockRPCJSON(w, http.StatusConflict, DashboardRemoteErrorResp{
					Error:        "dangerous target requires confirmation",
					Code:         "dangerous_target",
					ConfirmToken: "confirm:6379",
					Reason:       "redis",
				})
			}),
		}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()

		err = CallPenLockRPC(
			context.Background(), rpcDir, cfg,
			http.MethodPost, "/pen-lock/dashboard/machine/share",
			DashboardMachineShareReq{ConsoleFQDN: "m." + zone, Name: "redis", Target: "6379"},
			nil,
		)
		var cErr *PenLockRPCError
		if !errors.As(err, &cErr) || cErr.Status != http.StatusConflict ||
			cErr.Msg != "dangerous target requires confirmation" ||
			cErr.Code != "dangerous_target" ||
			cErr.ConfirmToken != "confirm:6379" ||
			cErr.Reason != "redis" {
			t.Fatalf("CallPenLockRPC 409 error = (%T) %+v, want *PenLockRPCError{409, dangerous_target, confirm:6379, redis}", err, err)
		}
	}
}

func TestDashboardOverview_LockedFullGraph(t *testing.T) {
	t.Parallel()
	zone := "demo.pens.example.test"
	now := int64(1_760_000_000)
	a, tlPriv, edPriv, keyID, sid, genHash, corePub := newLockedOwnerAgentFixture(t, zone, now)
	a.Cfg.ProxyAddr = "127.0.0.1:21520"
	a.Cfg.LoginServer = "https://demo.gate.example.test"

	ownerUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	carolUID := uuid.Must(uuid.NewV7()).String()

	selfNP := key.NewNode().Public()
	selfRaw := penlock.NodePublicBytes(selfNP)

	// Approved servers:
	srv1NP := key.NewNode().Public()
	srv1Raw := penlock.NodePublicBytes(srv1NP)
	srv2NP := key.NewNode().Public()
	srv2Raw := penlock.NodePublicBytes(srv2NP)
	srv3NP := key.NewNode().Public()
	srv3Raw := penlock.NodePublicBytes(srv3NP)

	// Pending servers & personal devices:
	pendSrv1NP := key.NewNode().Public()
	pendSrv1Raw := penlock.NodePublicBytes(pendSrv1NP)
	pendSrv2NP := key.NewNode().Public()
	pendSrv2Raw := penlock.NodePublicBytes(pendSrv2NP)
	pendPersNP := key.NewNode().Public()
	pendPersRaw := penlock.NodePublicBytes(pendPersNP)
	expiredPersNP := key.NewNode().Public()
	expiredPersRaw := penlock.NodePublicBytes(expiredPersNP)
	revokedSrvNP := key.NewNode().Public()
	revokedSrvRaw := penlock.NodePublicBytes(revokedSrvNP)

	// Merge valid DeviceAttestations into PinState.
	for _, raw := range [][]byte{
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, selfRaw, ownerUID, "alice", penlock.KindPersonal, "alice-laptop", now-100, now+3600),
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, srv1Raw, ownerUID, "alice", penlock.KindServer, "desktop-1", now-100, now+3600),
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, srv2Raw, ownerUID, "alice", penlock.KindServer, "desktop-2", now-100, now+3600),
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, srv3Raw, bobUID, "bob", penlock.KindServer, "bob-srv", now-100, now+3600),
	} {
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(raw); err != nil {
			t.Fatalf("MergeLocalDeviceAttestation: %v", err)
		}
	}
	// Seed a previously cached attestation that has now expired directly in PinState.
	expiredRaw := signTestDeviceAtt(t, edPriv, zone, sid, genHash, expiredPersRaw, bobUID, "bob", penlock.KindPersonal, "bob-old-tablet", now-7200, now-10)
	pinWithExpired := a.PenLockMgr.PinStateSnapshot()
	if pinWithExpired.DeviceAttestations == nil {
		pinWithExpired.DeviceAttestations = make(map[string]string)
	}
	pinWithExpired.DeviceAttestations["direct:"+hex.EncodeToString(expiredPersRaw[:])] = base64.StdEncoding.EncodeToString(expiredRaw)
	if err := a.PenLockMgr.SetPinState(&pinWithExpired); err != nil {
		t.Fatal(err)
	}

	// Revoke revokedSrvRaw via signed RevocationEntry.
	seq, prevHash, keyAddedAUM, err := a.PenLockMgr.NextRevocationParams(keyID)
	if err != nil {
		t.Fatal(err)
	}
	revRaw, err := penlock.SignRevocationEntry(edPriv, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  sid[:],
		Seq:         seq,
		PrevHash:    prevHash[:],
		KeyAddedAUM: keyAddedAUM[:],
		IssuedAt:    now - 20,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     revokedSrvRaw[:],
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.PenLockMgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		t.Fatal(err)
	}

	con1FQDN := "con1." + zone
	con2FQDN := "con2." + zone
	con3FQDN := "con3." + zone
	conPend1FQDN := "conpend1." + zone
	conPend2FQDN := "conpend2." + zone
	filesFQDN := "files." + zone
	notesFQDN := "notes." + zone
	bobAppFQDN := "app.bob." + zone
	unlistedShareFQDN := "secretshare." + zone

	if err := a.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, edPriv, zone, sid, genHash, con1FQDN, srv1Raw[:], ownerUID, 1, now-50, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, edPriv, zone, sid, genHash, filesFQDN, srv1Raw[:], ownerUID, 1, now-50, now+3600),
	); err != nil {
		t.Fatal(err)
	}

	pinSnap := a.PenLockMgr.PinStateSnapshot()
	pinSnap.LastSyncedUnix = now - 30
	if err := a.PenLockMgr.SetPinState(&pinSnap); err != nil {
		t.Fatal(err)
	}

	coreNP, _, _ := parseNodeKeyCandidate(hex.EncodeToString(corePub[:]))
	lc := &dashboardTestTKAClient{
		initTestTKAClient: newInitTestTKAClient(tlPriv),
		filteredPeers: []*ipnstate.TKAPeer{
			{Name: "desktop-pend1.nodes." + zone, NodeKey: pendSrv1NP},
			{Name: "bob-pend2.nodes." + zone, NodeKey: pendSrv2NP},
			{Name: "core.nodes." + zone, NodeKey: coreNP},
			{Name: "revoked-srv.nodes." + zone, NodeKey: revokedSrvNP},
		},
	}
	lc.enabled = true

	st := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true, HostName: "alice-laptop"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			srv1NP: {PublicKey: srv1NP, Online: true, HostName: "desktop-1"},
			srv2NP: {PublicKey: srv2NP, Online: false, HostName: "desktop-2"},
		},
	}

	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api/me":
			// Untrusted control attempts to overwrite locally pinned a.Cfg.LoginServer!
			return jsonResp(http.StatusOK, `{
				"member":{"id":1,"uid":"`+ownerUID+`","handle":"alice","role":"owner","status":"active"},
				"this_device":{"id":1,"kind":"personal","name":"alice-laptop"},
				"is_admin":true,"is_owner":true,
				"network":{"zone":"`+zone+`","login_server":"https://evil.attacker.example/"},
				"billing":{"state":"active"}
			}`), nil
		case "/api/directory":
			body, _ := json.Marshal([]dashboardDirectoryEntry{
				// Machine consoles (Unlisted: true AND PenOnly: true):
				{Name: con1FQDN, ShortName: "con1", Member: "alice", Note: "Machine console", Private: true, Unlisted: true, PenOnly: true, Online: boolPtr(true), LastSeen: "2026-12-10T12:00:00Z", CanManage: true, RemoveDeviceID: int64Ptr(11)},
				{Name: con2FQDN, ShortName: "con2", Member: "alice", Note: "Windows VM", Private: true, Unlisted: true, PenOnly: true, Online: boolPtr(true), CanManage: true, RemoveDeviceID: int64Ptr(12)},
				{Name: conPend1FQDN, ShortName: "conpend1", Member: "alice", Note: "Machine console", Private: true, Unlisted: true, PenOnly: true, CanManage: true, RemoveDeviceID: int64Ptr(14)},
				{Name: conPend2FQDN, ShortName: "conpend2", Member: "bob", Note: "Machine console", Private: true, Unlisted: true, PenOnly: true, CanManage: true},
				{Name: con3FQDN, ShortName: "con3", Member: "bob", Note: "", Private: true, Unlisted: true, PenOnly: true, CanManage: true, RemoveDeviceID: int64Ptr(13)},
				// Ordinary unlisted private share (Unlisted: true, PenOnly: false) -> MUST be in Sites, NOT Machines (SF-2)!
				{Name: unlistedShareFQDN, ShortName: "secretshare", Member: "alice", Note: "Secret Folder", Private: true, Unlisted: true, PenOnly: false, CanManage: true, RemoveDeviceID: int64Ptr(12)},
				// Listed sites:
				{Name: filesFQDN, ShortName: "files", Member: "alice", Note: "Shared files", Online: boolPtr(true), CanManage: true},
				{Name: notesFQDN, ShortName: "notes", Member: "alice", Note: "Notes", Online: boolPtr(true), CanManage: true, RemoveDeviceID: int64Ptr(12)},
				{Name: bobAppFQDN, ShortName: "app.bob", Member: "bob", Note: "Bob app", Online: boolPtr(false), CanManage: true},
				// Malicious / invalid directory entries (MUST-FIX #4 -> MUST be filtered out!):
				{Name: "home." + zone, Member: "alice", Note: "Core spoof"},
				{Name: "evil.example.com", Member: "alice", Note: "External spoof"},
				{Name: "https://evil.example.com/phish", Member: "alice", Note: "URL spoof"},
				{Name: "x.nodes." + zone, Member: "alice", Note: "Reserved nodes spoof"},
				{Name: "evil.example.com", Member: "alice", Unlisted: true, PenOnly: true, Note: "Evil console"},
			})
			return jsonResp(http.StatusOK, string(body)), nil
		case "/api/admin/devices":
			body, _ := json.Marshal([]dashboardDeviceAPIResp{
				{ID: 1, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindPersonal, Name: "alice-laptop", NodeKey: selfNP.String(), Online: boolPtr(true)},
				{ID: 2, Member: "bob", MemberUID: bobUID, Kind: penlock.KindPersonal, Name: "bob-phone", NodeKey: pendPersNP.String(), Online: boolPtr(false)},
				{ID: 3, Member: "bob", MemberUID: bobUID, Kind: penlock.KindPersonal, Name: "bob-old-tablet", NodeKey: expiredPersNP.String(), Online: boolPtr(false)},
				{ID: 11, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "desktop-1", NodeKey: srv1NP.String(), Online: boolPtr(true)},
				{ID: 12, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "desktop-2", NodeKey: srv2NP.String(), Online: boolPtr(true)},
				{ID: 13, Member: "bob", MemberUID: bobUID, Kind: penlock.KindServer, Name: "bob-srv", NodeKey: srv3NP.String(), Online: boolPtr(true)},
				{ID: 14, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "desktop-pend1", NodeKey: pendSrv1NP.String(), Online: boolPtr(true)},
				{ID: 15, Member: "bob", MemberUID: bobUID, Kind: penlock.KindServer, Name: "bob-pend2", NodeKey: pendSrv2NP.String(), Online: boolPtr(true)},
				{ID: 16, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "revoked-srv", NodeKey: revokedSrvNP.String()},
			})
			return jsonResp(http.StatusOK, string(body)), nil
		case "/api/admin/members":
			body, _ := json.Marshal([]dashboardMemberAPIResp{
				{ID: 1, UID: ownerUID, Handle: "alice", Role: "owner", Status: "active"},
				{ID: 2, UID: bobUID, Handle: "bob", Role: "member", Status: "active"},
				{ID: 3, UID: carolUID, Handle: "carol", Role: "member", Status: "removed"},
			})
			return jsonResp(http.StatusOK, string(body)), nil
		default:
			return jsonResp(http.StatusNotFound, `{}`), nil
		}
	})}

	out, status, err := a.executeDashboardOverview(
		context.Background(),
		lc,
		func(context.Context) (*ipnstate.Status, error) { return st, nil },
		hc,
	)
	if err != nil || status != http.StatusOK || out == nil {
		t.Fatalf("executeDashboardOverview: status=%d err=%v", status, err)
	}

	// MUST-FIX #3: locally pinned a.Cfg.LoginServer MUST NOT be overwritten by untrusted control!
	if out.Pen.LoginServer != "https://demo.gate.example.test" {
		t.Fatalf("login_server = %q, want locally pinned https://demo.gate.example.test", out.Pen.LoginServer)
	}
	if out.Pen.DownloadBaseURL != "https://demo.gate.example.test/join/dl/" {
		t.Fatalf("download_base_url = %q, want https://demo.gate.example.test/join/dl/", out.Pen.DownloadBaseURL)
	}
	if !out.Pen.PenLockEnabled || out.Pen.ActiveKeysCount != 1 || out.Pen.RevocationsCount != 1 || out.Pen.LastSyncedAt == "" {
		t.Fatalf("unexpected pen lock status: %+v", out.Pen)
	}

	// Verify Me section including SF-1 CanSignPenLock.
	if out.Me.Handle != "alice" || out.Me.MemberUID != ownerUID || !out.Me.IsAdmin || !out.Me.IsOwner || !out.Me.CanSignPenLock || out.Me.BillingState != "active" {
		t.Fatalf("unexpected me: %+v", out.Me)
	}

	// Verify PendingApprovals (4 total; core & revoked excluded!).
	if len(out.PendingApprovals) != 4 {
		t.Fatalf("len(pending_approvals) = %d (%+v), want 4", len(out.PendingApprovals), out.PendingApprovals)
	}
	pendByHex := make(map[string]DashboardPendingApprovalDTO)
	for _, p := range out.PendingApprovals {
		pendByHex[p.NodePubKeyHex] = p
	}
	p1, ok := pendByHex[hex.EncodeToString(pendSrv1Raw[:])]
	if !ok {
		t.Fatalf("missing pendSrv1 in pending_approvals")
	}
	wantDevSAS1, _ := penlock.ComputeDeviceSAS(zone, sid, pendSrv1Raw, penlock.KindServer)
	wantSiteSAS1, _ := penlock.ComputeSiteSAS(zone, sid, pendSrv1Raw, conPend1FQDN)
	if p1.SASCode != wantDevSAS1.Numeric || p1.SASWords != wantDevSAS1.WordsString() ||
		p1.ConsoleFQDN != conPend1FQDN || p1.ConsoleShortName != "conpend1" ||
		p1.ConsoleSiteSASCode != wantSiteSAS1.Numeric || p1.ConsoleSiteSASWords != wantSiteSAS1.WordsString() ||
		!p1.KnownMember {
		t.Fatalf("unexpected pendSrv1 DTO: %+v", p1)
	}
	p2, ok := pendByHex[hex.EncodeToString(pendSrv2Raw[:])]
	if !ok || p2.ConsoleFQDN != conPend2FQDN || p2.ConsoleShortName != "conpend2" {
		t.Fatalf("expected pendSrv2 paired via member fallback with %s, got %+v", conPend2FQDN, p2)
	}
	if _, ok := pendByHex[hex.EncodeToString(pendPersRaw[:])]; !ok {
		t.Fatalf("expected policy-hidden pending personal device bob-phone in pending_approvals")
	}
	if _, ok := pendByHex[hex.EncodeToString(expiredPersRaw[:])]; !ok {
		t.Fatalf("expected expired device bob-old-tablet in pending_approvals")
	}

	// Verify Machines: ONLY con1, con2, con3 (Unlisted && PenOnly); evil console,
	// pending consoles, and ordinary unlisted private share excluded!
	if len(out.Machines) != 3 {
		t.Fatalf("len(machines) = %d (%+v), want 3", len(out.Machines), out.Machines)
	}
	machByFQDN := make(map[string]DashboardMachineDTO)
	for _, m := range out.Machines {
		machByFQDN[m.ConsoleFQDN] = m
	}
	if m1 := machByFQDN[con1FQDN]; !m1.Approved || m1.NeedsSiteApproval || m1.DisplayName != "desktop-1" || m1.RawNote != "Machine console" {
		t.Fatalf("unexpected con1 machine: %+v", m1)
	}
	wantCon2SAS, _ := penlock.ComputeSiteSAS(zone, sid, srv2Raw, con2FQDN)
	if m2 := machByFQDN[con2FQDN]; m2.Approved || !m2.NeedsSiteApproval || m2.DisplayName != "Windows VM" || m2.SiteSASCode != wantCon2SAS.Numeric {
		t.Fatalf("unexpected con2 machine: %+v", m2)
	}
	if m3 := machByFQDN[con3FQDN]; m3.Approved || !m3.NeedsSiteApproval || m3.DisplayName != "bob-srv" {
		t.Fatalf("unexpected con3 machine: %+v", m3)
	}

	// Verify Sites: secretshare (unlisted non-pen-only!), files, notes, app.bob (4 total; malicious entries stripped!).
	if len(out.Sites) != 4 {
		t.Fatalf("len(sites) = %d (%+v), want 4", len(out.Sites), out.Sites)
	}
	siteByFQDN := make(map[string]DashboardSiteDTO)
	for _, s := range out.Sites {
		siteByFQDN[s.FQDN] = s
	}
	if _, ok := siteByFQDN[unlistedShareFQDN]; !ok {
		t.Fatalf("expected ordinary unlisted non-pen_only share %s in sites, not machines", unlistedShareFQDN)
	}
	if sf := siteByFQDN[filesFQDN]; !sf.PenLockVerified || sf.NeedsSiteApproval || sf.ServerNodeKey != srv1NP.String() {
		t.Fatalf("unexpected files site: %+v", sf)
	}
	wantNotesSAS, _ := penlock.ComputeSiteSAS(zone, sid, srv2Raw, notesFQDN)
	if sn := siteByFQDN[notesFQDN]; sn.PenLockVerified || !sn.NeedsSiteApproval || sn.SiteSASCode != wantNotesSAS.Numeric || sn.ServerNodeKey != srv2NP.String() {
		t.Fatalf("unexpected notes site: %+v", sn)
	}
	wantBobAppSAS, _ := penlock.ComputeSiteSAS(zone, sid, srv3Raw, bobAppFQDN)
	if sb := siteByFQDN[bobAppFQDN]; sb.PenLockVerified || !sb.NeedsSiteApproval || sb.SiteSASCode != wantBobAppSAS.Numeric || sb.ServerNodeKey != srv3NP.String() {
		t.Fatalf("unexpected bob app site: %+v", sb)
	}

	// Verify Devices & Members.
	if len(out.Devices) != 3 || !out.Devices[0].IsThisDevice || !out.Devices[0].Approved {
		t.Fatalf("unexpected devices: %+v", out.Devices)
	}
	if len(out.Members) != 2 || out.Members[0].Handle != "alice" || !out.Members[0].IsSelf {
		t.Fatalf("unexpected members: %+v", out.Members)
	}

	// C6 identity conflict check.
	spoofHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api/me":
			return jsonResp(http.StatusOK, `{"member":{"uid":"`+ownerUID+`","handle":"alice","role":"owner"},"is_admin":true,"is_owner":true}`), nil
		case "/api/directory":
			return jsonResp(http.StatusOK, `[]`), nil
		case "/api/admin/devices":
			body, _ := json.Marshal([]dashboardDeviceAPIResp{
				{ID: 99, Member: "alice", MemberUID: bobUID, Kind: penlock.KindServer, Name: "evil-box", NodeKey: pendSrv1NP.String()},
			})
			return jsonResp(http.StatusOK, string(body)), nil
		case "/api/admin/members":
			return jsonResp(http.StatusOK, `[]`), nil
		default:
			return jsonResp(http.StatusNotFound, `{}`), nil
		}
	})}
	spoofOut, status, err := a.executeDashboardOverview(
		context.Background(),
		lc,
		func(context.Context) (*ipnstate.Status, error) { return st, nil },
		spoofHC,
	)
	if err != nil || status != http.StatusOK {
		t.Fatalf("spoof overview failed: status=%d err=%v", status, err)
	}
	for _, p := range spoofOut.PendingApprovals {
		if p.NodePubKeyHex == hex.EncodeToString(pendSrv1Raw[:]) {
			t.Fatalf("C6 violation: poisoned identity conflict device must not appear in pending_approvals: %+v", p)
		}
	}
	hasConflictWarn := false
	for _, w := range spoofOut.Pen.Warnings {
		if strings.Contains(w, "identity conflict") {
			hasConflictWarn = true
			break
		}
	}
	if !hasConflictWarn {
		t.Fatalf("expected identity conflict warning, got %v", spoofOut.Pen.Warnings)
	}
}

func TestDashboardOverview_LoginServerAndURLHardening(t *testing.T) {
	t.Parallel()
	zone := "demo.pens.example.test"
	now := int64(1_760_000_000)

	// deriveDownloadBaseURL MUST reject non-HTTPS, userinfo, opaque, raw IPs, single-label hosts.
	for _, bad := range []string{
		"",
		"http://demo.gate.example.test",
		"javascript:alert(1)",
		"https://user:pass@demo.gate.example.test",
		"https:demo.gate.example.test",
		"https://127.0.0.1",
		"https://localhost",
	} {
		if got := deriveDownloadBaseURL(bad); got != "" {
			t.Fatalf("deriveDownloadBaseURL(%q) = %q, want empty", bad, got)
		}
	}
	if got := deriveDownloadBaseURL("https://demo.gate.example.test/"); got != "https://demo.gate.example.test/join/dl/" {
		t.Fatalf("deriveDownloadBaseURL(valid) = %q", got)
	}

	// When a.Cfg.LoginServer is empty, untrusted non-HTTPS me.network.login_server is rejected,
	// while a valid https:// public-DNS fallback is accepted.
	for _, tc := range []struct {
		name      string
		cfgLogin  string
		netLogin  string
		wantLogin string
		wantDL    string
	}{
		{
			name:      "pinned_cfg_never_overwritten",
			cfgLogin:  "https://pinned.gate.example.test",
			netLogin:  "https://evil.gate.example.test",
			wantLogin: "https://pinned.gate.example.test",
			wantDL:    "https://pinned.gate.example.test/join/dl/",
		},
		{
			name:      "empty_cfg_rejects_http_fallback",
			cfgLogin:  "",
			netLogin:  "http://evil.gate.example.test",
			wantLogin: "",
			wantDL:    "",
		},
		{
			name:      "empty_cfg_rejects_userinfo_fallback",
			cfgLogin:  "",
			netLogin:  "https://user:pass@evil.gate.example.test",
			wantLogin: "",
			wantDL:    "",
		},
		{
			name:      "empty_cfg_accepts_valid_https_fallback",
			cfgLogin:  "",
			netLogin:  "https://demo.gate.example.test",
			wantLogin: "https://demo.gate.example.test",
			wantDL:    "https://demo.gate.example.test/join/dl/",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mgr, err := penlockrt.NewManager(dir, func() time.Time { return time.Unix(now, 0) })
			if err != nil {
				t.Fatal(err)
			}
			a := New(&state.AgentConfig{Zone: zone, LoginServer: tc.cfgLogin}, nil)
			a.Dir = dir
			a.PenLockMgr = mgr
			a.Now = func() time.Time { return time.Unix(now, 0) }
			hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/api/me":
					return jsonResp(http.StatusOK, `{"member":{"handle":"alice","role":"member"},"network":{"login_server":"`+tc.netLogin+`"}}`), nil
				case "/api/directory":
					return jsonResp(http.StatusOK, `[]`), nil
				default:
					return jsonResp(http.StatusNotFound, `{}`), nil
				}
			})}
			out, status, err := a.executeDashboardOverview(context.Background(), nil, nil, hc)
			if err != nil || status != http.StatusOK {
				t.Fatalf("overview: status=%d err=%v", status, err)
			}
			if out.Pen.LoginServer != tc.wantLogin || out.Pen.DownloadBaseURL != tc.wantDL {
				t.Fatalf("got login=%q dl=%q, want login=%q dl=%q", out.Pen.LoginServer, out.Pen.DownloadBaseURL, tc.wantLogin, tc.wantDL)
			}
		})
	}
}

func TestDashboardOverview_NonAdminAndUnlocked(t *testing.T) {
	t.Parallel()
	zone := "demo.pens.example.test"
	now := int64(1_760_000_000)

	t.Run("non_admin_uses_me_devices_and_skips_admin_endpoints", func(t *testing.T) {
		a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		// Strip owner key so this device cannot sign Pen Lock.
		a.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())
		bobUID := uuid.Must(uuid.NewV7()).String()
		bobSelfNP := key.NewNode().Public()
		bobSrvNP := key.NewNode().Public()
		bobSrvRaw := penlock.NodePublicBytes(bobSrvNP)
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, bobSrvRaw, bobUID, "bob", penlock.KindServer, "bob-box", now-100, now+3600),
		); err != nil {
			t.Fatal(err)
		}

		var adminCalled atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasPrefix(r.URL.Path, "/api/admin/") {
				adminCalled.Add(1)
				return jsonResp(http.StatusForbidden, `{"error":"forbidden"}`), nil
			}
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{
					"member":{"id":2,"uid":"`+bobUID+`","handle":"bob","role":"member","status":"active"},
					"this_device":{"id":5,"kind":"personal","name":"bob-laptop"},
					"devices":[
						{"id":5,"member":"bob","kind":"personal","name":"bob-laptop"},
						{"id":6,"member":"bob","kind":"server","name":"bob-box"}
					],
					"is_admin":false,"is_owner":false
				}`), nil
			case "/api/directory":
				return jsonResp(http.StatusOK, `[
					{"name":"app.bob.`+zone+`","short_name":"app.bob","member":"bob","can_manage":true}
				]`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}
		lc := newInitTestTKAClient(tlPriv)
		lc.enabled = true
		st := &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: bobSelfNP, Online: true}}

		out, status, err := a.executeDashboardOverview(context.Background(), lc, func(context.Context) (*ipnstate.Status, error) { return st, nil }, hc)
		if err != nil || status != http.StatusOK {
			t.Fatalf("non-admin overview: status=%d err=%v", status, err)
		}
		if adminCalled.Load() != 0 {
			t.Fatalf("non-admin should not call /api/admin/* (called %d times)", adminCalled.Load())
		}
		if out.Me.IsAdmin || out.Me.IsOwner || out.Me.CanSignPenLock || len(out.Members) != 0 {
			t.Fatalf("unexpected non-admin me/members: me=%+v members=%+v", out.Me, out.Members)
		}
		if len(out.Devices) != 1 || out.Devices[0].ID != 5 || !out.Devices[0].IsThisDevice {
			t.Fatalf("unexpected non-admin personal devices: %+v", out.Devices)
		}
		if len(out.Sites) != 1 || !out.Sites[0].NeedsSiteApproval || out.Sites[0].ServerNodeKey != bobSrvNP.String() {
			t.Fatalf("expected sole-approved-server fallback for bob site, got %+v", out.Sites)
		}
	})

	t.Run("owner_without_local_tka_key_sets_can_sign_penlock_false", func(t *testing.T) {
		a, tlPriv, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		// Replace local owner key with a non-active key -> role=="owner" on control, but CanSignPenLock MUST be false!
		a.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{"member":{"handle":"alice","role":"owner"},"is_admin":true,"is_owner":true}`), nil
			case "/api/directory", "/api/admin/devices", "/api/admin/members":
				return jsonResp(http.StatusOK, `[]`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}
		lc := newInitTestTKAClient(tlPriv)
		lc.enabled = true
		out, status, err := a.executeDashboardOverview(context.Background(), lc, nil, hc)
		if err != nil || status != http.StatusOK {
			t.Fatalf("overview: status=%d err=%v", status, err)
		}
		if !out.Me.IsOwner || out.Me.CanSignPenLock {
			t.Fatalf("expected is_owner=true, can_sign_penlock=false, got %+v", out.Me)
		}
	})

	t.Run("unlocked_pen_overview", func(t *testing.T) {
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, func() time.Time { return time.Unix(now, 0) })
		if err != nil {
			t.Fatal(err)
		}
		a := New(&state.AgentConfig{Zone: zone, LoginServer: "https://demo.gate.example.test"}, nil)
		a.Dir = dir
		a.PenLockMgr = mgr
		a.Now = func() time.Time { return time.Unix(now, 0) }

		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{"member":{"handle":"alice","role":"owner"},"is_admin":true,"is_owner":true}`), nil
			case "/api/directory":
				return jsonResp(http.StatusOK, `[{"name":"box.`+zone+`","short_name":"box","member":"alice","unlisted":true,"pen_only":true,"note":"Media Box","can_manage":true}]`), nil
			case "/api/admin/devices":
				return jsonResp(http.StatusOK, `[]`), nil
			case "/api/admin/members":
				return jsonResp(http.StatusOK, `[]`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}
		out, status, err := a.executeDashboardOverview(context.Background(), nil, nil, hc)
		if err != nil || status != http.StatusOK {
			t.Fatalf("unlocked overview: status=%d err=%v", status, err)
		}
		if out.Pen.PenLockEnabled || len(out.PendingApprovals) != 0 {
			t.Fatalf("unexpected pen lock fields on unlocked pen: %+v", out.Pen)
		}
		if len(out.Machines) != 1 || !out.Machines[0].Approved || out.Machines[0].DisplayName != "Media Box" {
			t.Fatalf("unexpected unlocked machine: %+v", out.Machines)
		}
		rawJSON, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		for _, wantFragment := range []string{`"warnings":[]`, `"pending_approvals":[]`, `"sites":[]`, `"devices":[]`, `"members":[]`} {
			if !strings.Contains(string(rawJSON), wantFragment) {
				t.Fatalf("expected %s in overview JSON, got: %s", wantFragment, string(rawJSON))
			}
		}
	})

	t.Run("registrar_without_node_key_in_admin_devices_enriches_from_filtered_peers", func(t *testing.T) {
		a, tlPriv, _, _, sid, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		selfNP := key.NewNode().Public()
		pendSrvNP := key.NewNode().Public()
		pendSrvRaw := penlock.NodePublicBytes(pendSrvNP)
		consoleFQDN := "ab12cd34ef56." + zone

		lc := &dashboardTestTKAClient{
			initTestTKAClient: newInitTestTKAClient(tlPriv),
			filteredPeers:     []*ipnstate.TKAPeer{{Name: "win-vm.nodes." + zone, NodeKey: pendSrvNP}},
		}
		lc.enabled = true
		st := &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}

		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{"member":{"id":1,"uid":"`+ownerUID+`","handle":"alice","role":"owner"},"is_admin":true,"is_owner":true}`), nil
			case "/api/directory":
				return jsonResp(http.StatusOK, `[{"name":"`+consoleFQDN+`","short_name":"ab12cd34ef56","member":"alice","note":"Machine console","unlisted":true,"pen_only":true,"can_manage":true,"remove_device_id":22}]`), nil
			case "/api/admin/devices":
				return jsonResp(http.StatusOK, `[{"id":22,"member":"alice","kind":"server","name":"win-vm"}]`), nil
			case "/api/admin/members":
				return jsonResp(http.StatusOK, `[{"id":1,"uid":"`+ownerUID+`","handle":"alice","role":"owner","status":"active"}]`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}
		out, status, err := a.executeDashboardOverview(context.Background(), lc, func(context.Context) (*ipnstate.Status, error) { return st, nil }, hc)
		if err != nil || status != http.StatusOK {
			t.Fatalf("overview: status=%d err=%v", status, err)
		}
		if len(out.PendingApprovals) != 1 || len(out.Machines) != 0 {
			t.Fatalf("expected 1 pending approval & 0 machines, got pending=%+v machines=%+v", out.PendingApprovals, out.Machines)
		}
		wantSiteSAS, _ := penlock.ComputeSiteSAS(zone, sid, pendSrvRaw, consoleFQDN)
		p := out.PendingApprovals[0]
		if p.Kind != penlock.KindServer || p.Handle != "alice" || p.MemberUID != ownerUID ||
			p.ConsoleFQDN != consoleFQDN || p.ConsoleShortName != "ab12cd34ef56" || p.ConsoleSiteSASCode != wantSiteSAS.Numeric {
			t.Fatalf("unexpected enriched pending server: %+v", p)
		}
	})
}

func TestDashboardApproveMachine(t *testing.T) {
	t.Parallel()
	zone := "approve-mach.pens.example.test"
	now := int64(1_760_000_000)
	a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)

	ownerUID := uuid.Must(uuid.NewV7()).String()
	selfNP := key.NewNode().Public()
	srvNP := key.NewNode().Public()
	srvRaw := penlock.NodePublicBytes(srvNP)
	srvHex := hex.EncodeToString(srvRaw[:])
	consoleShort := "qkjn0n58ln0v"
	consoleFQDN := consoleShort + "." + zone

	wantDevSAS, err := penlock.ComputeDeviceSAS(zone, sid, srvRaw, penlock.KindServer)
	if err != nil {
		t.Fatal(err)
	}
	wantSiteSAS, err := penlock.ComputeSiteSAS(zone, sid, srvRaw, consoleFQDN)
	if err != nil {
		t.Fatal(err)
	}

	lc := &dashboardTestTKAClient{
		initTestTKAClient: newInitTestTKAClient(tlPriv),
		filteredPeers:     []*ipnstate.TKAPeer{{Name: "desktop-1.nodes." + zone, NodeKey: srvNP}},
	}
	lc.enabled = true
	stFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP}}, nil
	}

	var (
		mu             sync.Mutex
		patchNote      string
		patchCount     int
		failPatch      bool
		failSiteUpload bool
	)
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		fp := failPatch
		fs := failSiteUpload
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
			return jsonResp(http.StatusOK, `{}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
			raw, _ := io.ReadAll(r.Body)
			if fs && bytes.Contains(raw, []byte(`"site_attestations"`)) {
				return jsonResp(http.StatusBadGateway, `{"error":"site upload failed"}`), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.Method == http.MethodPatch && r.URL.Path == "/api/names/"+consoleShort:
			mu.Lock()
			patchCount++
			mu.Unlock()
			if fp {
				return jsonResp(http.StatusInternalServerError, `{"error":"db locked"}`), nil
			}
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			patchNote = body["note"]
			mu.Unlock()
			return jsonResp(http.StatusOK, `{"ok":true,"note":"`+body["note"]+`"}`), nil
		default:
			return jsonResp(http.StatusNotFound, `{}`), nil
		}
	})}

	// 1. MUST-FIX #2: Missing verified_console_site_sas when console_fqdn is set -> 400 with ZERO L1 signs!
	if _, status, err := a.executeDashboardApproveMachine(context.Background(), lc, stFn, hc, DashboardApproveMachineReq{
		NodePubKeyHex:    srvHex,
		MemberUID:        ownerUID,
		Handle:           "alice",
		Kind:             penlock.KindServer,
		VerifiedSAS:      wantDevSAS.Numeric,
		ConsoleFQDN:      consoleFQDN,
		ConsoleShortName: consoleShort,
		DisplayName:      "Workstation",
	}); err == nil || status != http.StatusBadRequest || len(lc.signedNodes) != 0 {
		t.Fatalf("missing verified_console_site_sas: status=%d err=%v signed=%d, want 400 & 0 signed", status, err, len(lc.signedNodes))
	}

	// 2. MUST-FIX #2: Wrong verified_console_site_sas -> 400 with ZERO L1 signs!
	wrongSiteSAS := "000-000"
	if wantSiteSAS.Numeric == wrongSiteSAS {
		wrongSiteSAS = "111-111"
	}
	if _, status, err := a.executeDashboardApproveMachine(context.Background(), lc, stFn, hc, DashboardApproveMachineReq{
		NodePubKeyHex:          srvHex,
		MemberUID:              ownerUID,
		Handle:                 "alice",
		Kind:                   penlock.KindServer,
		VerifiedSAS:            wantDevSAS.Numeric,
		ConsoleFQDN:            consoleFQDN,
		ConsoleShortName:       consoleShort,
		VerifiedConsoleSiteSAS: wrongSiteSAS,
		DisplayName:            "Workstation",
	}); err == nil || status != http.StatusBadRequest || len(lc.signedNodes) != 0 {
		t.Fatalf("wrong verified_console_site_sas: status=%d err=%v signed=%d, want 400 & 0 signed", status, err, len(lc.signedNodes))
	}

	// 3. MUST-FIX #2: console_fqdn with kind=="personal" -> 400 with ZERO L1 signs!
	if _, status, err := a.executeDashboardApproveMachine(context.Background(), lc, stFn, hc, DashboardApproveMachineReq{
		NodePubKeyHex:          srvHex,
		MemberUID:              ownerUID,
		Handle:                 "alice",
		Kind:                   penlock.KindPersonal,
		VerifiedSAS:            wantDevSAS.Numeric,
		ConsoleFQDN:            consoleFQDN,
		VerifiedConsoleSiteSAS: wantSiteSAS.Numeric,
	}); err == nil || status != http.StatusBadRequest || len(lc.signedNodes) != 0 {
		t.Fatalf("console_fqdn on personal device: status=%d err=%v signed=%d, want 400 & 0 signed", status, err, len(lc.signedNodes))
	}

	// 4. Mismatched Device SAS -> 400 with ZERO L1 signs!
	wrongDevSAS := "000-000"
	if wantDevSAS.Numeric == wrongDevSAS {
		wrongDevSAS = "111-111"
	}
	if _, status, err := a.executeDashboardApproveMachine(context.Background(), lc, stFn, hc, DashboardApproveMachineReq{
		NodePubKeyHex:          srvHex,
		MemberUID:              ownerUID,
		Handle:                 "alice",
		Kind:                   penlock.KindServer,
		VerifiedSAS:            wrongDevSAS,
		ConsoleFQDN:            consoleFQDN,
		ConsoleShortName:       consoleShort,
		VerifiedConsoleSiteSAS: wantSiteSAS.Numeric,
		DisplayName:            "Workstation",
	}); err == nil || status != http.StatusBadRequest || len(lc.signedNodes) != 0 {
		t.Fatalf("wrong Device SAS: status=%d err=%v signed=%d, want 400 & 0 signed", status, err, len(lc.signedNodes))
	}

	// 5. Invalid console_fqdn (reserved home.<zone>) -> 400 with ZERO L1 signs!
	if _, status, err := a.executeDashboardApproveMachine(context.Background(), lc, stFn, hc, DashboardApproveMachineReq{
		NodePubKeyHex:          srvHex,
		MemberUID:              ownerUID,
		Handle:                 "alice",
		Kind:                   penlock.KindServer,
		VerifiedSAS:            wantDevSAS.Numeric,
		ConsoleFQDN:            "home." + zone,
		VerifiedConsoleSiteSAS: "123-456",
	}); err == nil || status != http.StatusBadRequest || len(lc.signedNodes) != 0 {
		t.Fatalf("reserved console_fqdn: status=%d err=%v signed=%d, want 400 & 0 signed", status, err, len(lc.signedNodes))
	}

	// 6. Full happy path: L1 + L2 DeviceAttestation + Console SiteAttestation (using VerifiedConsoleSiteSAS) + PATCH rename!
	resp, status, err := a.executeDashboardApproveMachine(context.Background(), lc, stFn, hc, DashboardApproveMachineReq{
		NodePubKeyHex:          srvHex,
		MemberUID:              ownerUID,
		Handle:                 "alice",
		Kind:                   penlock.KindServer,
		VerifiedSAS:            wantDevSAS.Numeric,
		ConsoleFQDN:            consoleFQDN,
		ConsoleShortName:       consoleShort,
		VerifiedConsoleSiteSAS: wantSiteSAS.Numeric,
		DisplayName:            "Workstation",
	})
	if err != nil || status != http.StatusOK || resp == nil {
		t.Fatalf("approve-machine failed: status=%d err=%v", status, err)
	}
	if !resp.OK || !resp.DeviceApproved || !resp.ConsoleApproved || !resp.Renamed || resp.ConsoleFQDN != consoleFQDN || len(resp.Warnings) != 0 {
		t.Fatalf("unexpected approve-machine response: %+v", resp)
	}
	if len(lc.signedNodes) != 1 || lc.signedNodes[0] != srvNP {
		t.Fatalf("expected 1 TailnetLockSign for srvNP, got %v", lc.signedNodes)
	}
	if patchCount != 1 || patchNote != "Workstation" {
		t.Fatalf("expected PATCH /api/names/%s note=Workstation, got count=%d note=%q", consoleShort, patchCount, patchNote)
	}
	resolved, err := a.PenLockMgr.ResolveVerifiedSite(consoleFQDN, now)
	if err != nil || resolved.NodePubKey != srvRaw {
		t.Fatalf("ResolveVerifiedSite(%s) after approve-machine = (%+v, %v)", consoleFQDN, resolved, err)
	}

	// 7. MUST-FIX #2: Refuses (409, ZERO L1 signs!) rebinding console_fqdn already attested to a DIFFERENT server!
	srv2NP := key.NewNode().Public()
	srv2Raw := penlock.NodePublicBytes(srv2NP)
	srv2Hex := hex.EncodeToString(srv2Raw[:])
	wantDevSAS2, _ := penlock.ComputeDeviceSAS(zone, sid, srv2Raw, penlock.KindServer)
	wantSiteSAS2, _ := penlock.ComputeSiteSAS(zone, sid, srv2Raw, consoleFQDN)
	if _, status, err := a.executeDashboardApproveMachine(context.Background(), lc, stFn, hc, DashboardApproveMachineReq{
		NodePubKeyHex:          srv2Hex,
		MemberUID:              ownerUID,
		Handle:                 "alice",
		Kind:                   penlock.KindServer,
		VerifiedSAS:            wantDevSAS2.Numeric,
		ConsoleFQDN:            consoleFQDN, // already bound to srvNP!
		ConsoleShortName:       consoleShort,
		VerifiedConsoleSiteSAS: wantSiteSAS2.Numeric,
		DisplayName:            "Hijack Box",
	}); err == nil || status != http.StatusConflict || len(lc.signedNodes) != 1 {
		t.Fatalf("rebinding existing console_fqdn: status=%d err=%v signed=%d, want 409 & unchanged signed count", status, err, len(lc.signedNodes))
	}

	// 8. MUST-FIX #2: Step 3 rename MUST NOT run if console SiteAttestation fails!
	srv3NP := key.NewNode().Public()
	srv3Raw := penlock.NodePublicBytes(srv3NP)
	srv3Hex := hex.EncodeToString(srv3Raw[:])
	con3Short := "newbox123456"
	con3FQDN := con3Short + "." + zone
	wantDevSAS3, _ := penlock.ComputeDeviceSAS(zone, sid, srv3Raw, penlock.KindServer)
	wantSiteSAS3, _ := penlock.ComputeSiteSAS(zone, sid, srv3Raw, con3FQDN)
	mu.Lock()
	failSiteUpload = true
	prevPatchCount := patchCount
	mu.Unlock()
	resp3, status, err := a.executeDashboardApproveMachine(context.Background(), lc, stFn, hc, DashboardApproveMachineReq{
		NodePubKeyHex:          srv3Hex,
		MemberUID:              ownerUID,
		Handle:                 "alice",
		Kind:                   penlock.KindServer,
		VerifiedSAS:            wantDevSAS3.Numeric,
		ConsoleFQDN:            con3FQDN,
		ConsoleShortName:       con3Short,
		VerifiedConsoleSiteSAS: wantSiteSAS3.Numeric,
		DisplayName:            "Should Not Rename",
	})
	if err != nil || status != http.StatusOK || !resp3.DeviceApproved || resp3.ConsoleApproved || resp3.Renamed || len(resp3.Warnings) == 0 {
		t.Fatalf("expected device approved + console failed + no rename, got status=%d err=%v resp=%+v", status, err, resp3)
	}
	mu.Lock()
	gotPatchCount := patchCount
	failSiteUpload = false
	mu.Unlock()
	if gotPatchCount != prevPatchCount {
		t.Fatalf("rename ran despite consoleApproved==false (patchCount=%d, want %d)", gotPatchCount, prevPatchCount)
	}
	_ = edPriv
	_ = genHash
}

func TestDashboardApproveSite(t *testing.T) {
	t.Parallel()
	zone := "approve-site.pens.example.test"
	now := int64(1_760_000_000)
	a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)

	ownerUID := uuid.Must(uuid.NewV7()).String()
	srvNP := key.NewNode().Public()
	srvRaw := penlock.NodePublicBytes(srvNP)
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, srvRaw, ownerUID, "alice", penlock.KindServer, "files-box", now-50, now+3600),
	); err != nil {
		t.Fatal(err)
	}

	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state" {
			return jsonResp(http.StatusOK, `{}`), nil
		}
		return jsonResp(http.StatusOK, `{"ok":true}`), nil
	})}

	fqdn := "files." + zone
	wantSAS, _ := penlock.ComputeSiteSAS(zone, sid, srvRaw, fqdn)

	if _, status, err := a.executeDashboardApproveSite(context.Background(), nil, nil, hc, DashboardApproveSiteReq{
		FQDN:         fqdn,
		ServerTarget: srvNP.String(),
	}); err == nil || status != http.StatusBadRequest {
		t.Fatalf("missing verified_site_sas: status=%d err=%v, want 400", status, err)
	}

	wrong := "000-000"
	if wantSAS.Numeric == wrong {
		wrong = "111-111"
	}
	if _, status, err := a.executeDashboardApproveSite(context.Background(), nil, nil, hc, DashboardApproveSiteReq{
		FQDN:            fqdn,
		ServerTarget:    srvNP.String(),
		VerifiedSiteSAS: wrong,
	}); err == nil || status != http.StatusBadRequest {
		t.Fatalf("wrong verified_site_sas: status=%d err=%v, want 400", status, err)
	}

	resp, status, err := a.executeDashboardApproveSite(context.Background(), nil, nil, hc, DashboardApproveSiteReq{
		FQDN:            fqdn,
		ServerTarget:    srvNP.String(),
		VerifiedSiteSAS: wantSAS.Numeric,
	})
	if err != nil || status != http.StatusOK || !resp.OK || resp.SiteSeq != 1 || resp.FQDN != fqdn {
		t.Fatalf("approve-site failed: status=%d err=%v resp=%+v", status, err, resp)
	}
	resolved, err := a.PenLockMgr.ResolveVerifiedSite(fqdn, now)
	if err != nil || resolved.NodePubKey != srvRaw {
		t.Fatalf("ResolveVerifiedSite(%s) = (%+v, %v)", fqdn, resolved, err)
	}
	if resolved.Site.Attestation.OwnerOverride {
		t.Fatalf("approve-site signed with OwnerOverride=true, want false")
	}

	// Nit #5: approve-site MUST refuse rebinding an already-attested site to a different server!
	otherSrvNP := key.NewNode().Public()
	otherSrvRaw := penlock.NodePublicBytes(otherSrvNP)
	otherSAS, _ := penlock.ComputeSiteSAS(zone, sid, otherSrvRaw, fqdn)
	if _, status, err := a.executeDashboardApproveSite(context.Background(), nil, nil, hc, DashboardApproveSiteReq{
		FQDN:            fqdn,
		ServerTarget:    otherSrvNP.String(),
		VerifiedSiteSAS: otherSAS.Numeric,
	}); err == nil || status != http.StatusConflict {
		t.Fatalf("approve-site rebinding to other server: status=%d err=%v, want 409", status, err)
	}
	if resolvedAfter, rerr := a.PenLockMgr.ResolveVerifiedSite(fqdn, now); rerr != nil || resolvedAfter.NodePubKey != srvRaw {
		t.Fatalf("approve-site rebind disturbed binding: res=%+v err=%v", resolvedAfter, rerr)
	}
}

func TestDashboardRenameRemoveSiteAndDevice(t *testing.T) {
	t.Parallel()
	zone := "manage.pens.example.test"
	now := int64(1_760_000_000)
	a, _, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)

	ownerUID := uuid.Must(uuid.NewV7()).String()
	srvNP := key.NewNode().Public()
	srvRaw := penlock.NodePublicBytes(srvNP)
	filesFQDN := "files." + zone
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, srvRaw, ownerUID, "alice", penlock.KindServer, "files-box", now-50, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	if err := a.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, edPriv, zone, sid, genHash, filesFQDN, srvRaw[:], ownerUID, 1, now-50, now+3600),
	); err != nil {
		t.Fatal(err)
	}

	var (
		calls       []string
		conflictDel bool
	)
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
			return jsonResp(http.StatusOK, `{}`), nil
		case r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/names/"):
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			return jsonResp(http.StatusOK, `{"ok":true,"note":"`+body["note"]+`"}`), nil
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/devices/"):
			if conflictDel {
				return jsonResp(http.StatusConflict, `{"error":"device still hosts other names"}`), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/names/"):
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		default:
			return jsonResp(http.StatusNotFound, `{}`), nil
		}
	})}

	// 1. rename-site rejects unsafe short_names.
	for _, bad := range []string{"", "../admin", "foo/bar", "-bad", "bad-", "a?b=1"} {
		if _, status, err := a.executeDashboardRenameSite(context.Background(), hc, DashboardRenameSiteReq{
			ShortName: bad,
			Note:      "test",
		}); err == nil || status != http.StatusBadRequest {
			t.Fatalf("rename-site(%q): status=%d err=%v, want 400", bad, status, err)
		}
	}
	rResp, status, err := a.executeDashboardRenameSite(context.Background(), hc, DashboardRenameSiteReq{
		ShortName: "app.bob",
		Note:      "Bob Files",
	})
	if err != nil || status != http.StatusOK || !rResp.OK || rResp.Note != "Bob Files" {
		t.Fatalf("rename-site failed: status=%d err=%v resp=%+v", status, err, rResp)
	}

	// 2. SF-6: If control DELETE returns 409 (only_name conflict), Pen Lock SiteAttestation MUST NOT be tombstoned!
	conflictDel = true
	if _, status, err := a.executeDashboardRemoveSite(context.Background(), nil, hc, DashboardRemoveSiteReq{
		ShortName:      "files",
		FQDN:           filesFQDN,
		RemoveDeviceID: int64Ptr(12),
	}); err == nil || status != http.StatusConflict {
		t.Fatalf("409 remove-site: status=%d err=%v, want 409", status, err)
	}
	if res, rerr := a.PenLockMgr.ResolveVerifiedSite(filesFQDN, now); rerr != nil || res.NodePubKey != srvRaw {
		t.Fatalf("SF-6 violation: SiteAttestation was prematurely tombstoned on control 409: res=%+v err=%v", res, rerr)
	}
	conflictDel = false

	// 3. remove-site succeeds on control DELETE FIRST, THEN tombstones Pen Lock SiteAttestation!
	calls = nil
	remResp, status, err := a.executeDashboardRemoveSite(context.Background(), nil, hc, DashboardRemoveSiteReq{
		ShortName:      "files",
		FQDN:           filesFQDN,
		RemoveDeviceID: int64Ptr(12),
	})
	if err != nil || status != http.StatusOK || !remResp.OK || !remResp.UnsharedPenLock {
		t.Fatalf("remove-site failed: status=%d err=%v resp=%+v", status, err, remResp)
	}
	if _, rerr := a.PenLockMgr.ResolveVerifiedSite(filesFQDN, now); !errors.Is(rerr, verify.ErrSiteUnshared) {
		t.Fatalf("expected files SiteAttestation tombstoned, got %v", rerr)
	}
	if len(calls) == 0 || calls[0] != "DELETE /api/devices/12?only_name=files" {
		t.Fatalf("SF-6 order violation: expected DELETE first, got calls=%v", calls)
	}

	// 4. remove-site on already-tombstoned site without remove_device_id calls DELETE /api/names/files + records best-effort warning.
	remResp2, status, err := a.executeDashboardRemoveSite(context.Background(), nil, hc, DashboardRemoveSiteReq{
		ShortName: "files",
		FQDN:      filesFQDN,
	})
	if err != nil || status != http.StatusOK || !remResp2.OK || remResp2.UnsharedPenLock || len(remResp2.Warnings) == 0 {
		t.Fatalf("remove-site already-tombstoned: status=%d err=%v resp=%+v", status, err, remResp2)
	}
	if !containsString(calls, "DELETE /api/names/files") {
		t.Fatalf("expected DELETE /api/names/files, got calls=%v", calls)
	}

	// 5. remove-site rejects mismatched fqdn vs short_name.
	if _, status, err := a.executeDashboardRemoveSite(context.Background(), nil, hc, DashboardRemoveSiteReq{
		ShortName: "files",
		FQDN:      "other." + zone,
	}); err == nil || status != http.StatusBadRequest {
		t.Fatalf("mismatched fqdn/short_name: status=%d err=%v, want 400", status, err)
	}

	// 6. remove-device validates device_id > 0 and calls DELETE /api/devices/{id}.
	if _, status, err := a.executeDashboardRemoveDevice(context.Background(), hc, DashboardRemoveDeviceReq{DeviceID: 0}); err == nil || status != http.StatusBadRequest {
		t.Fatalf("remove-device(0): status=%d err=%v, want 400", status, err)
	}
	devResp, status, err := a.executeDashboardRemoveDevice(context.Background(), hc, DashboardRemoveDeviceReq{DeviceID: 5})
	if err != nil || status != http.StatusOK || !devResp.OK || devResp.DeviceID != 5 {
		t.Fatalf("remove-device(5): status=%d err=%v resp=%+v", status, err, devResp)
	}
	if !containsString(calls, "DELETE /api/devices/5") {
		t.Fatalf("expected DELETE /api/devices/5, got calls=%v", calls)
	}
}

func TestDashboardMachineRelays_SSRFAndEndToEnd(t *testing.T) {
	t.Parallel()
	zone := "relay.pens.example.test"
	now := int64(1_760_000_000)
	a, _, edPriv, keyID, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)

	ownerUID := uuid.Must(uuid.NewV7()).String()
	srvNP := key.NewNode().Public()
	srvRaw := penlock.NodePublicBytes(srvNP)
	srvBNP := key.NewNode().Public()
	srvBRaw := penlock.NodePublicBytes(srvBNP)
	orphanSrvNP := key.NewNode().Public()
	orphanSrvRaw := penlock.NodePublicBytes(orphanSrvNP)
	revokedSrvNP := key.NewNode().Public()
	revokedSrvRaw := penlock.NodePublicBytes(revokedSrvNP)

	approvedConsole := "mach1." + zone
	orphanConsole := "mach-nodev." + zone
	tombstonedConsole := "mach-unshared." + zone
	revokedConsole := "mach-revoked." + zone
	unapprovedConsole := "mach-unapproved." + zone
	serverBSiteFQDN := "billing." + zone

	// Server A & Server B have verified KindServer DeviceAttestations.
	// orphanSrvRaw intentionally has NO DeviceAttestation (MUST fail ResolveVerifiedSite / ResolveSiteWithDevice!).
	for _, raw := range [][]byte{
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, srvRaw, ownerUID, "alice", penlock.KindServer, "workstation", now-100, now+3600),
		signTestDeviceAtt(t, edPriv, zone, sid, genHash, srvBRaw, ownerUID, "alice", penlock.KindServer, "server-b", now-100, now+3600),
	} {
		if err := a.PenLockMgr.MergeLocalDeviceAttestation(raw); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range [][]byte{
		signTestSiteAtt(t, edPriv, zone, sid, genHash, approvedConsole, srvRaw[:], ownerUID, 1, now-100, now+3600),
		signTestSiteAtt(t, edPriv, zone, sid, genHash, serverBSiteFQDN, srvBRaw[:], ownerUID, 1, now-100, now+3600),
		signTestSiteAtt(t, edPriv, zone, sid, genHash, orphanConsole, orphanSrvRaw[:], ownerUID, 1, now-100, now+3600),
		signTestSiteAtt(t, edPriv, zone, sid, genHash, tombstonedConsole, []byte{}, ownerUID, 1, now-100, now+3600),
		signTestSiteAtt(t, edPriv, zone, sid, genHash, revokedConsole, revokedSrvRaw[:], ownerUID, 1, now-100, now+3600),
	} {
		if err := a.PenLockMgr.MergeLocalSiteAttestation(raw); err != nil {
			t.Fatal(err)
		}
	}
	seq, prevHash, keyAddedAUM, err := a.PenLockMgr.NextRevocationParams(keyID)
	if err != nil {
		t.Fatal(err)
	}
	revRaw, err := penlock.SignRevocationEntry(edPriv, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  sid[:],
		Seq:         seq,
		PrevHash:    prevHash[:],
		KeyAddedAUM: keyAddedAUM[:],
		IssuedAt:    now - 20,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     revokedSrvRaw[:],
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.PenLockMgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		t.Fatal(err)
	}

	// 1. Strict SSRF protection (MUST-FIX #5): every unapproved/reserved/foreign/revoked/tombstoned/missing-device-att host MUST fail 403 with ZERO HTTP requests!
	var httpCalled atomic.Int32
	failIfCalledHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		httpCalled.Add(1)
		return jsonResp(http.StatusOK, `{}`), nil
	})}
	blockedHosts := []string{
		"",
		"evil.example.com",
		"127.0.0.1",
		"169.254.169.254",
		"home." + zone,
		"nodes." + zone,
		"x.nodes." + zone,
		unapprovedConsole,
		orphanConsole, // SiteAttestation without KindServer DeviceAttestation!
		tombstonedConsole,
		revokedConsole,
		approvedConsole + "/evil",
		approvedConsole + "@evil.example.com",
		approvedConsole + ":8443",
		"https://" + approvedConsole,
	}
	for _, badHost := range blockedHosts {
		if _, status, rerr := a.executeDashboardMachineOverview(context.Background(), failIfCalledHC, DashboardMachineOverviewReq{ConsoleFQDN: badHost}); rerr == nil || status != http.StatusForbidden {
			t.Fatalf("SSRF overview(%q): status=%d err=%+v, want 403", badHost, status, rerr)
		}
		if _, status, rerr := a.executeDashboardMachineFolders(context.Background(), failIfCalledHC, DashboardMachineFoldersReq{ConsoleFQDN: badHost, Path: "Photos"}); rerr == nil || status != http.StatusForbidden {
			t.Fatalf("SSRF folders(%q): status=%d err=%+v, want 403", badHost, status, rerr)
		}
		if _, status, rerr := a.executeDashboardMachineShare(context.Background(), nil, nil, failIfCalledHC, DashboardMachineShareReq{ConsoleFQDN: badHost, Name: "files", Target: "3000"}); rerr == nil || status != http.StatusForbidden {
			t.Fatalf("SSRF share(%q): status=%d err=%+v, want 403", badHost, status, rerr)
		}
		if _, status, rerr := a.executeDashboardMachineStopShare(context.Background(), nil, failIfCalledHC, DashboardMachineStopShareReq{ConsoleFQDN: badHost, FQDN: "files." + zone}); rerr == nil || status != http.StatusForbidden {
			t.Fatalf("SSRF stop-share(%q): status=%d err=%+v, want 403", badHost, status, rerr)
		}
	}
	// MUST-FIX #1 fail-early: invalid/reserved name when !private MUST fail 400 with ZERO HTTP requests!
	for _, badName := range []string{"", "home", "nodes", "../evil", "bad/name"} {
		if _, status, rerr := a.executeDashboardMachineShare(context.Background(), nil, nil, failIfCalledHC, DashboardMachineShareReq{
			ConsoleFQDN: approvedConsole,
			Name:        badName,
			Target:      "3000",
		}); rerr == nil || status != http.StatusBadRequest {
			t.Fatalf("fail-early bad share name(%q): status=%d err=%+v, want 400", badName, status, rerr)
		}
	}
	// MUST-FIX #5: Server A trying to stop Server B's site MUST fail 403 with ZERO HTTP requests & NOT tombstone Server B!
	if _, status, rerr := a.executeDashboardMachineStopShare(context.Background(), nil, failIfCalledHC, DashboardMachineStopShareReq{
		ConsoleFQDN: approvedConsole,
		FQDN:        serverBSiteFQDN,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("cross-server stop-share: status=%d err=%+v, want 403", status, rerr)
	}
	// Nit #6: stop-share with mismatched req.Name vs req.FQDN MUST fail 400 with ZERO HTTP requests!
	if _, status, rerr := a.executeDashboardMachineStopShare(context.Background(), nil, failIfCalledHC, DashboardMachineStopShareReq{
		ConsoleFQDN: approvedConsole,
		FQDN:        "photos." + zone,
		Name:        "billing",
	}); rerr == nil || status != http.StatusBadRequest {
		t.Fatalf("mismatched stop-share name vs fqdn: status=%d err=%+v, want 400", status, rerr)
	}
	if res, rerr := a.PenLockMgr.ResolveVerifiedSite(serverBSiteFQDN, now); rerr != nil || res.NodePubKey != srvBRaw {
		t.Fatalf("Server B site was disturbed by cross-server stop-share: res=%+v err=%v", res, rerr)
	}
	if httpCalled.Load() != 0 {
		t.Fatalf("SSRF / fail-early violation: made %d HTTP calls for blocked requests", httpCalled.Load())
	}

	// 2. End-to-end verified relays + hijack defense tests!
	createdShareFQDN := "photos." + zone
	existingPrivateFQDN := "abcd1234ef56." + zone
	if err := a.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, edPriv, zone, sid, genHash, existingPrivateFQDN, srvBRaw[:], ownerUID, 1, now-50, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	var (
		gotCreateReq remoteConsoleShareCreateReq
		gotStopReq   remoteConsoleShareStopReq
		failControl  bool
	)
	relayHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "home."+zone && r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
			return jsonResp(http.StatusOK, `{}`), nil
		case r.URL.Host == "home."+zone && r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
			if failControl {
				return jsonResp(http.StatusBadGateway, `{"error":"control down"}`), nil
			}
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Host == approvedConsole && r.Method == http.MethodGet && r.URL.Path == "/api/overview":
			if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
				return jsonResp(http.StatusForbidden, `{"error":"missing Sec-Fetch-Site"}`), nil
			}
			return jsonResp(http.StatusOK, `{"mode":"remote","hostname":"workstation","shares":[],"servers":[]}`), nil
		case r.URL.Host == approvedConsole && r.Method == http.MethodGet && r.URL.Path == "/api/folders":
			if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
				return jsonResp(http.StatusForbidden, `{"error":"missing Sec-Fetch-Site"}`), nil
			}
			p := r.URL.Query().Get("path")
			if p == "forbidden" {
				return jsonResp(http.StatusForbidden, `{"ok":false,"error":"folder forbidden","code":"folder_forbidden"}`), nil
			}
			return jsonResp(http.StatusOK, `{"path":"`+p+`","entries":[{"name":"2026","path":"`+p+`/2026"}]}`), nil
		case r.URL.Host == approvedConsole && r.Method == http.MethodPost && r.URL.Path == "/api/shares":
			if r.Header.Get("Sec-Fetch-Site") != "same-origin" ||
				r.Header.Get("Origin") != "https://"+approvedConsole ||
				r.Header.Get("X-Console-CSRF") != "1" {
				return jsonResp(http.StatusForbidden, `{"error":"missing console CSRF headers"}`), nil
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			var cr remoteConsoleShareCreateReq
			if err := dec.Decode(&cr); err != nil {
				return jsonResp(http.StatusBadRequest, `{"ok":false,"error":"unknown field: `+err.Error()+`"}`), nil
			}
			gotCreateReq = cr
			if cr.Target == "6379" && cr.ConfirmDangerousTarget == "" {
				return jsonResp(http.StatusConflict, `{"ok":false,"error":"dangerous target","code":"dangerous_target","confirm_token":"confirm:6379","reason":"redis"}`), nil
			}
			// Simulate compromised remote console returning a hijacked FQDN!
			if cr.Name == "hijacktest" {
				return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"victim.`+zone+`"}}`), nil
			}
			if cr.Name == "badfqdn" {
				return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"home.`+zone+`"}}`), nil
			}
			if cr.Private && cr.Note == "collide-existing" {
				return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"`+createdShareFQDN+`"}}`), nil
			}
			if cr.Private && cr.Note == "collide-server-b" {
				return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"`+serverBSiteFQDN+`"}}`), nil
			}
			if cr.Private && cr.Note == "squat-member" {
				return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"app.bob.`+zone+`"}}`), nil
			}
			if cr.Private && cr.Note == "collide-private-12" {
				return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"`+existingPrivateFQDN+`"}}`), nil
			}
			fqdn := cr.Name + "." + cr.Zone
			if cr.Private {
				fqdn = "randpriv1234." + cr.Zone
			}
			return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"`+fqdn+`","name":"`+cr.Name+`","zone":"`+cr.Zone+`","url":"https://`+fqdn+`","target":"`+cr.Target+`","folder":true}}`), nil
		case r.URL.Host == approvedConsole && r.Method == http.MethodPost && r.URL.Path == "/api/shares/stop":
			if r.Header.Get("Sec-Fetch-Site") != "same-origin" ||
				r.Header.Get("Origin") != "https://"+approvedConsole ||
				r.Header.Get("X-Console-CSRF") != "1" {
				return jsonResp(http.StatusForbidden, `{"error":"missing console CSRF headers"}`), nil
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			var sr remoteConsoleShareStopReq
			if err := dec.Decode(&sr); err != nil {
				return jsonResp(http.StatusBadRequest, `{"ok":false,"error":"unknown field: `+err.Error()+`"}`), nil
			}
			gotStopReq = sr
			return jsonResp(http.StatusOK, `{"ok":true,"fqdn":"`+sr.FQDN+`"}`), nil
		default:
			return jsonResp(http.StatusNotFound, `{"error":"not found"}`), nil
		}
	})}

	// 2a. Overview & Folders relays.
	ovRaw, status, rerr := a.executeDashboardMachineOverview(context.Background(), relayHC, DashboardMachineOverviewReq{ConsoleFQDN: approvedConsole})
	if rerr != nil || status != http.StatusOK || !strings.Contains(string(ovRaw), `"workstation"`) {
		t.Fatalf("machine overview relay: status=%d err=%+v raw=%s", status, rerr, string(ovRaw))
	}
	fRaw, status, rerr := a.executeDashboardMachineFolders(context.Background(), relayHC, DashboardMachineFoldersReq{ConsoleFQDN: approvedConsole, Path: "My Photos"})
	if rerr != nil || status != http.StatusOK || !strings.Contains(string(fRaw), `"My Photos"`) {
		t.Fatalf("machine folders relay: status=%d err=%+v raw=%s", status, rerr, string(fRaw))
	}
	_, status, rerr = a.executeDashboardMachineFolders(context.Background(), relayHC, DashboardMachineFoldersReq{ConsoleFQDN: approvedConsole, Path: "forbidden"})
	if rerr == nil || status != http.StatusForbidden || rerr.Code != "folder_forbidden" {
		t.Fatalf("expected 403 folder_forbidden propagation, got status=%d err=%+v", status, rerr)
	}

	// 2b. Share relay happy path: creates share + AUTOMATICALLY signs SiteAttestation!
	shResp, status, rerr := a.executeDashboardMachineShare(context.Background(), nil, nil, relayHC, DashboardMachineShareReq{
		ConsoleFQDN: approvedConsole,
		Name:        "photos",
		TargetType:  "folder",
		Target:      "Photos",
		Note:        "Family photos",
	})
	if rerr != nil || status != http.StatusOK || !shResp.OK || !shResp.Attested || shResp.AttestWarning != "" {
		t.Fatalf("machine share relay: status=%d err=%+v resp=%+v", status, rerr, shResp)
	}
	if shResp.FQDN != createdShareFQDN || shResp.URL != "https://"+createdShareFQDN+"/" {
		t.Fatalf("unexpected share fqdn/url: %+v", shResp)
	}
	if gotCreateReq.Zone != zone || gotCreateReq.Name != "photos" || gotCreateReq.Target != "Photos" || gotCreateReq.Note != "Family photos" {
		t.Fatalf("unexpected forwarded create payload: %+v", gotCreateReq)
	}
	resolved, err := a.PenLockMgr.ResolveVerifiedSite(createdShareFQDN, now)
	if err != nil || resolved.NodePubKey != srvRaw {
		t.Fatalf("expected auto-attested share %s to resolve to srvRaw, got (%+v, %v)", createdShareFQDN, resolved, err)
	}
	if resolved.Site.Attestation.OwnerOverride {
		t.Fatalf("machine/share signed %s with OwnerOverride=true, want false", createdShareFQDN)
	}

	// 2c. MUST-FIX #1: Compromised remote returning mismatched share.fqdn (victim.<zone> instead of hijacktest.<zone>) MUST fail 502 & NOT attest!
	if _, status, rerr := a.executeDashboardMachineShare(context.Background(), nil, nil, relayHC, DashboardMachineShareReq{
		ConsoleFQDN: approvedConsole,
		Name:        "hijacktest",
		Target:      "8080",
	}); rerr == nil || status != http.StatusBadGateway {
		t.Fatalf("hijacked mismatched share fqdn: status=%d err=%+v, want 502", status, rerr)
	}
	if _, rerr := a.PenLockMgr.ResolveVerifiedSite("victim."+zone, now); !errors.Is(rerr, verify.ErrSiteNotFound) {
		t.Fatalf("hijacked victim.%s MUST NOT be attested, got %v", zone, rerr)
	}

	// 2d. MUST-FIX #1: Named share colliding with a DIFFERENT server's active SiteAttestation (Server B's billing.<zone>) MUST fail 409 & NOT overwrite!
	if _, status, rerr := a.executeDashboardMachineShare(context.Background(), nil, nil, relayHC, DashboardMachineShareReq{
		ConsoleFQDN: approvedConsole,
		Name:        "billing",
		Target:      "8080",
	}); rerr == nil || status != http.StatusConflict {
		t.Fatalf("cross-server site hijack: status=%d err=%+v, want 409", status, rerr)
	}
	if res, rerr := a.PenLockMgr.ResolveVerifiedSite(serverBSiteFQDN, now); rerr != nil || res.NodePubKey != srvBRaw {
		t.Fatalf("Server B's %s binding was hijacked: res=%+v err=%v", serverBSiteFQDN, res, rerr)
	}

	// 2e. Should-Fix #4: Private share MUST enforce exact 12-char random top-level label format
	//     (rejecting dotted <app>.<member>.<zone> squatting and non-private names with 502)
	//     AND reject any collision with an existing active 12-char site with 409!
	for _, note := range []string{"collide-existing", "collide-server-b", "squat-member"} {
		if _, status, rerr := a.executeDashboardMachineShare(context.Background(), nil, nil, relayHC, DashboardMachineShareReq{
			ConsoleFQDN: approvedConsole,
			Private:     true,
			Target:      "8080",
			Note:        note,
		}); rerr == nil || status != http.StatusBadGateway {
			t.Fatalf("private share invalid format/squat (%s): status=%d err=%+v, want 502", note, status, rerr)
		}
	}
	if _, rerr := a.PenLockMgr.ResolveVerifiedSite("app.bob."+zone, now); !errors.Is(rerr, verify.ErrSiteNotFound) {
		t.Fatalf("squatted private share app.bob.%s MUST NOT be attested, got %v", zone, rerr)
	}
	if _, status, rerr := a.executeDashboardMachineShare(context.Background(), nil, nil, relayHC, DashboardMachineShareReq{
		ConsoleFQDN: approvedConsole,
		Private:     true,
		Target:      "8080",
		Note:        "collide-private-12",
	}); rerr == nil || status != http.StatusConflict || rerr.Code != "site_attestation_conflict" {
		t.Fatalf("private share collision with existing 12-char site: status=%d err=%+v, want 409 site_attestation_conflict", status, rerr)
	}
	privResp, status, rerr := a.executeDashboardMachineShare(context.Background(), nil, nil, relayHC, DashboardMachineShareReq{
		ConsoleFQDN: approvedConsole,
		Private:     true,
		Target:      "8080",
		Note:        "fresh-private",
	})
	if rerr != nil || status != http.StatusOK || !privResp.OK || !privResp.Attested || privResp.FQDN != "randpriv1234."+zone {
		t.Fatalf("fresh valid private share failed: status=%d err=%+v resp=%+v", status, rerr, privResp)
	}
	if privRes, perr := a.PenLockMgr.ResolveVerifiedSite("randpriv1234."+zone, now); perr != nil || privRes.NodePubKey != srvRaw || privRes.Site.Attestation.OwnerOverride {
		t.Fatalf("fresh private share resolution = (%+v, %v), want srvRaw with OwnerOverride=false", privRes, perr)
	}

	// 2f. Dangerous target 409 propagation preserves confirm_token & code.
	_, status, rerr = a.executeDashboardMachineShare(context.Background(), nil, nil, relayHC, DashboardMachineShareReq{
		ConsoleFQDN: approvedConsole,
		Name:        "redis",
		TargetType:  "port",
		Target:      "6379",
	})
	if rerr == nil || status != http.StatusConflict || rerr.Code != "dangerous_target" || rerr.ConfirmToken != "confirm:6379" {
		t.Fatalf("expected 409 dangerous_target propagation, got status=%d err=%+v", status, rerr)
	}

	// 2g. Malicious remote returning reserved FQDN fails closed 502!
	_, status, rerr = a.executeDashboardMachineShare(context.Background(), nil, nil, relayHC, DashboardMachineShareReq{
		ConsoleFQDN: approvedConsole,
		Name:        "badfqdn",
		Target:      "8080",
	})
	if rerr == nil || status != http.StatusBadGateway {
		t.Fatalf("expected 502 on reserved share fqdn, got status=%d err=%+v", status, rerr)
	}

	// 2h. If remote share succeeds but Pen Lock control upload fails, return ok=true, attested=false + attest_warning!
	failControl = true
	shWarnResp, status, rerr := a.executeDashboardMachineShare(context.Background(), nil, nil, relayHC, DashboardMachineShareReq{
		ConsoleFQDN: approvedConsole,
		Name:        "docs",
		TargetType:  "folder",
		Target:      "Docs",
	})
	if rerr != nil || status != http.StatusOK || !shWarnResp.OK || shWarnResp.Attested || shWarnResp.AttestWarning == "" {
		t.Fatalf("expected ok=true attested=false with warning on control failure, got status=%d err=%+v resp=%+v", status, rerr, shWarnResp)
	}
	failControl = false

	// 2i. Stop-share refuses self-lockout & mismatched zone, and tombstones own share cleanly!
	if _, status, rerr := a.executeDashboardMachineStopShare(context.Background(), nil, relayHC, DashboardMachineStopShareReq{
		ConsoleFQDN: approvedConsole,
		FQDN:        approvedConsole,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("self-lockout stop-share: status=%d err=%+v, want 403", status, rerr)
	}
	if _, status, rerr := a.executeDashboardMachineStopShare(context.Background(), nil, relayHC, DashboardMachineStopShareReq{
		ConsoleFQDN: approvedConsole,
		Pen:         "other.pens.example.test",
		FQDN:        createdShareFQDN,
	}); rerr == nil || status != http.StatusBadRequest {
		t.Fatalf("mismatched pen stop-share: status=%d err=%+v, want 400", status, rerr)
	}
	stopResp, status, rerr := a.executeDashboardMachineStopShare(context.Background(), nil, relayHC, DashboardMachineStopShareReq{
		ConsoleFQDN: approvedConsole,
		Pen:         zone,
		FQDN:        createdShareFQDN,
	})
	if rerr != nil || status != http.StatusOK || !stopResp.OK || !stopResp.UnsharedPenLock || stopResp.Warning != "" {
		t.Fatalf("machine stop-share: status=%d err=%+v resp=%+v", status, rerr, stopResp)
	}
	if gotStopReq.Zone != zone || gotStopReq.FQDN != createdShareFQDN {
		t.Fatalf("unexpected forwarded stop payload: %+v", gotStopReq)
	}
	if _, rerr := a.PenLockMgr.ResolveVerifiedSite(createdShareFQDN, now); !errors.Is(rerr, verify.ErrSiteUnshared) {
		t.Fatalf("expected %s tombstoned after stop-share, got %v", createdShareFQDN, rerr)
	}

	// 3. Oversized (>1 MiB), non-JSON, and redirect responses from remote machine MUST fail closed 502!
	badRemoteCases := []struct {
		name string
		resp *http.Response
	}{
		{
			name: "oversized",
			resp: &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(append([]byte(`{"pad":"`), append(bytes.Repeat([]byte("a"), maxRemoteMachineRespBytes+16), []byte(`"}`)...)...))),
			},
		},
		{
			name: "non_json",
			resp: jsonResp(http.StatusOK, `<html>not json</html>`),
		},
		{
			name: "json_array_not_object",
			resp: jsonResp(http.StatusOK, `[1,2,3]`),
		},
		{
			name: "redirect_302",
			resp: &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://evil.example.com/"}},
				Body:       io.NopCloser(strings.NewReader("")),
			},
		},
	}
	for _, tc := range badRemoteCases {
		badHC := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return tc.resp, nil
		})}
		if _, status, rerr := a.executeDashboardMachineOverview(context.Background(), badHC, DashboardMachineOverviewReq{ConsoleFQDN: approvedConsole}); rerr == nil || status != http.StatusBadGateway {
			t.Fatalf("%s: status=%d err=%+v, want 502", tc.name, status, rerr)
		}
	}

	// 4. Unlocked pen MUST fail closed 403 on verifyApprovedConsoleFQDN!
	unlockedDir := t.TempDir()
	unlockedMgr, err := penlockrt.NewManager(unlockedDir, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	unlockedAgent := New(&state.AgentConfig{Zone: zone}, nil)
	unlockedAgent.PenLockMgr = unlockedMgr
	unlockedAgent.Now = func() time.Time { return time.Unix(now, 0) }
	if _, _, err := unlockedAgent.verifyApprovedConsoleFQDN(approvedConsole); err == nil {
		t.Fatal("expected verifyApprovedConsoleFQDN to fail closed on unlocked pen")
	}

	// 5. Delegated member calling machine/share can auto-attest <app>.<handle>.<zone>
	//    and gracefully returns attested=false + warning if remote creates a root FQDN.
	delegAgent, _, delegOwnerEdPriv, _, delegSID, delegGenHash, _ := newLockedOwnerAgentFixture(t, zone, now)
	delegAgent.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())
	memberUID := uuid.Must(uuid.NewV7()).String()
	_, memberPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	memberPub := memberPriv.Public().(ed25519.PublicKey)
	if err := penlockrt.SaveMemberPrivateKey(delegAgent.Dir, memberPriv); err != nil {
		t.Fatal(err)
	}
	delRaw, err := penlock.SignMemberDelegation(delegOwnerEdPriv, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      zone,
		TKAStateID:   delegSID[:],
		MemberID:     memberUID,
		Handle:       "bob",
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      delegGenHash[:],
		IssuedAt:     now - 50,
		ExpiresAt:    now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	delegPin := delegAgent.PenLockMgr.PinStateSnapshot()
	delegPin.MemberDelegations[hex.EncodeToString(memberPub)] = base64.StdEncoding.EncodeToString(delRaw)
	if err := delegAgent.PenLockMgr.SetPinState(&delegPin); err != nil {
		t.Fatal(err)
	}
	bobSrvNP := key.NewNode().Public()
	bobSrvRaw := penlock.NodePublicBytes(bobSrvNP)
	bobConsole := "box.bob." + zone
	if err := delegAgent.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, delegOwnerEdPriv, zone, delegSID, delegGenHash, bobSrvRaw, memberUID, "bob", penlock.KindServer, "bob-box", now-50, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	if err := delegAgent.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, delegOwnerEdPriv, zone, delegSID, delegGenHash, bobConsole, bobSrvRaw[:], memberUID, 1, now-50, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	delegHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "home."+zone && r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
			return jsonResp(http.StatusOK, `{}`), nil
		case r.URL.Host == "home."+zone && r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Host == bobConsole && r.Method == http.MethodPost && r.URL.Path == "/api/shares":
			var cr remoteConsoleShareCreateReq
			_ = json.NewDecoder(r.Body).Decode(&cr)
			fqdn := cr.Name + "." + cr.Zone
			return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"`+fqdn+`","name":"`+cr.Name+`","zone":"`+cr.Zone+`"}}`), nil
		default:
			return jsonResp(http.StatusNotFound, `{}`), nil
		}
	})}
	bobShareResp, status, rerr := delegAgent.executeDashboardMachineShare(context.Background(), nil, nil, delegHC, DashboardMachineShareReq{
		ConsoleFQDN: bobConsole,
		Name:        "wiki.bob",
		TargetType:  "port",
		Target:      "8080",
	})
	if rerr != nil || status != http.StatusOK || !bobShareResp.OK || !bobShareResp.Attested {
		t.Fatalf("delegated member share under <app>.bob.<zone>: status=%d err=%+v resp=%+v", status, rerr, bobShareResp)
	}
	rootAttemptResp, status, rerr := delegAgent.executeDashboardMachineShare(context.Background(), nil, nil, delegHC, DashboardMachineShareReq{
		ConsoleFQDN: bobConsole,
		Name:        "rootonly",
		TargetType:  "port",
		Target:      "8080",
	})
	if rerr != nil || status != http.StatusOK || !rootAttemptResp.OK || rootAttemptResp.Attested || rootAttemptResp.AttestWarning == "" {
		t.Fatalf("delegated member share under root FQDN should return attested=false + warning, got status=%d err=%+v resp=%+v", status, rerr, rootAttemptResp)
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// TestDashboardNoSilentRebindAndFailClosedBinding verifies:
//   - Blocker #2 (D-80): When Bob has attested app.bob.<zone> to Server B on
//     control and the owner's local PinState is stale, clicking Share on Server M
//     syncs Bob's attestation BEFORE signing, refuses with 409 site_attestation_conflict,
//     never uses OwnerOverride=true, and leaves Bob's binding intact.
//   - Should-Fix #3: resolveActiveSiteBinding fails closed on ErrRevLogGap and
//     ErrClockUnsynced across machine/share, approve-machine, approve-site, and
//     stop-share (never treating an unverifiable state as "unbound").
func TestDashboardNoSilentRebindAndFailClosedBinding(t *testing.T) {
	t.Parallel()
	zone := "rebind.pens.example.test"
	now := int64(1_760_000_000)
	a, tlPriv, ownerEd, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)

	ownerUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()
	_, bobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bobPub := bobPriv.Public().(ed25519.PublicKey)

	// Owner's approved machine M (console already attested in local PinState and control).
	srvMNP := key.NewNode().Public()
	srvMRaw := penlock.NodePublicBytes(srvMNP)
	consoleM := "boxm12345678." + zone
	srvMDevRaw := signTestDeviceAtt(t, ownerEd, zone, sid, genHash, srvMRaw, ownerUID, "alice", penlock.KindServer, "box-m", now-50, now+3600)
	if err := a.PenLockMgr.MergeLocalDeviceAttestation(srvMDevRaw); err != nil {
		t.Fatal(err)
	}
	consoleMSiteRaw := signTestSiteAtt(t, ownerEd, zone, sid, genHash, consoleM, srvMRaw[:], ownerUID, 1, now-50, now+3600)
	if err := a.PenLockMgr.MergeLocalSiteAttestation(consoleMSiteRaw); err != nil {
		t.Fatal(err)
	}

	// Bob's delegated Server B + SiteAttestation for app.bob.<zone> exist ONLY on control
	// (NOT yet synced into the owner's local PinState!).
	bobDelRaw, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      zone,
		TKAStateID:   sid[:],
		MemberID:     bobUID,
		Handle:       "bob",
		MemberPubKey: bobPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genHash[:],
		IssuedAt:     now - 50,
		ExpiresAt:    now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	srvBNP := key.NewNode().Public()
	srvBRaw := penlock.NodePublicBytes(srvBNP)
	bobSrvDevRaw, err := penlock.SignDeviceAttestation(bobPriv, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  sid[:],
		NodePubKey:  srvBRaw[:],
		MemberID:    bobUID,
		Handle:      "bob",
		Kind:        penlock.KindServer,
		RoleEpoch:   1,
		DeviceLabel: "bob-box",
		TKAHead:     genHash[:],
		IssuedAt:    now - 40,
		ExpiresAt:   now + 3600,
		Delegation:  bobDelRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	bobSiteFQDN := "app.bob." + zone
	bobSiteRaw, err := penlock.SignSiteAttestation(bobPriv, penlock.SiteAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       zone,
		TKAStateID:    sid[:],
		FQDN:          bobSiteFQDN,
		NodePubKey:    srvBRaw[:],
		MemberID:      bobUID,
		SiteSeq:       1,
		OwnerOverride: false,
		TKAHead:       genHash[:],
		IssuedAt:      now - 30,
		ExpiresAt:     now + 3600,
		Delegation:    bobDelRaw,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify owner's local PinState is genuinely stale before the call.
	if _, rerr := a.PenLockMgr.ResolveVerifiedSite(bobSiteFQDN, now); !errors.Is(rerr, verify.ErrSiteNotFound) {
		t.Fatalf("expected stale owner PinState before sync, got %v", rerr)
	}

	ctrlStatePayload, err := json.Marshal(map[string]any{
		"member_delegations": []string{base64.StdEncoding.EncodeToString(bobDelRaw)},
		"device_attestations": []string{
			base64.StdEncoding.EncodeToString(srvMDevRaw),
			base64.StdEncoding.EncodeToString(bobSrvDevRaw),
		},
		"site_attestations": []string{
			base64.StdEncoding.EncodeToString(consoleMSiteRaw),
			base64.StdEncoding.EncodeToString(bobSiteRaw),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var postPenLockCalls atomic.Int32
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "home."+zone && r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
			return jsonResp(http.StatusOK, string(ctrlStatePayload)), nil
		case r.URL.Host == "home."+zone && r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
			postPenLockCalls.Add(1)
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Host == consoleM && r.Method == http.MethodPost && r.URL.Path == "/api/shares":
			var cr remoteConsoleShareCreateReq
			_ = json.NewDecoder(r.Body).Decode(&cr)
			fqdn := cr.Name + "." + cr.Zone
			return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"`+fqdn+`","name":"`+cr.Name+`","zone":"`+cr.Zone+`"}}`), nil
		default:
			return jsonResp(http.StatusNotFound, `{}`), nil
		}
	})}

	// 1. Owner clicks 1-click Share for app.bob on Machine M while local PinState is stale ->
	//    MUST sync Bob's attestation, return 409 site_attestation_conflict, and NOT upload any attestation!
	_, status, rerr := a.executeDashboardMachineShare(context.Background(), nil, nil, hc, DashboardMachineShareReq{
		ConsoleFQDN: consoleM,
		Name:        "app.bob",
		TargetType:  "port",
		Target:      "8080",
	})
	if rerr == nil || status != http.StatusConflict || rerr.Code != "site_attestation_conflict" {
		t.Fatalf("stale-pin owner share on Bob's site: status=%d err=%+v, want 409 site_attestation_conflict", status, rerr)
	}
	if postPenLockCalls.Load() != 0 {
		t.Fatalf("owner uploaded %d Pen Lock state mutations despite Bob's existing binding, want 0", postPenLockCalls.Load())
	}
	res, err := a.PenLockMgr.ResolveVerifiedSite(bobSiteFQDN, now)
	if err != nil || res.NodePubKey != srvBRaw || res.Site.Attestation.OwnerOverride {
		t.Fatalf("Bob's binding was overwritten or lost: res=%+v err=%v", res, err)
	}

	// 2. Should-Fix #3: ErrRevLogGap and ErrClockUnsynced MUST fail closed in resolveActiveSiteBinding
	//    and across approve-machine, approve-site, machine/share, and stop-share!
	revGapEntry, err := penlock.SignRevocationEntry(ownerEd, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  sid[:],
		Seq:         2, // gap: Seq 1 is missing!
		PrevHash:    bytes.Repeat([]byte{0xab}, penlock.HashSize),
		KeyAddedAUM: genHash[:],
		IssuedAt:    now - 10,
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetSite,
			FQDN:       "unrelated." + zone,
			MinSiteSeq: 1,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	gapPin := a.PenLockMgr.PinStateSnapshot()
	gapPin.RevocationEntries = append(gapPin.RevocationEntries, base64.StdEncoding.EncodeToString(revGapEntry))
	if err := a.PenLockMgr.SetPinState(&gapPin); err != nil {
		t.Fatal(err)
	}

	// Direct unit check on resolveActiveSiteBinding with 0 local candidates for fresh.<zone>:
	pinSnap, authSnap, revSnap, err := a.PenLockMgr.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, berr := resolveActiveSiteBinding(pinSnap, authSnap, revSnap, "fresh."+zone, now); !errors.Is(berr, verify.ErrRevLogGap) || ok {
		t.Fatalf("resolveActiveSiteBinding with revlog gap = (ok=%v, err=%v), want ErrRevLogGap", ok, berr)
	}
	// Clock unsynced (now before OwnerWatermarkUnix - drift):
	if _, ok, berr := resolveActiveSiteBinding(pinSnap, authSnap, verify.RevocationState{}, "fresh."+zone, pinSnap.OwnerWatermarkUnix-86400); !errors.Is(berr, verify.ErrClockUnsynced) || ok {
		t.Fatalf("resolveActiveSiteBinding with unsynced clock = (ok=%v, err=%v), want ErrClockUnsynced", ok, berr)
	}

	// approve-site MUST fail closed 409 on ErrRevLogGap!
	freshFQDN := "freshgap." + zone
	freshSAS, _ := penlock.ComputeSiteSAS(zone, sid, srvMRaw, freshFQDN)
	emptyCtrlHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "home."+zone && r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state" {
			return jsonResp(http.StatusOK, `{}`), nil
		}
		if r.URL.Host == consoleM && r.Method == http.MethodPost && r.URL.Path == "/api/shares" {
			return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"`+freshFQDN+`"}}`), nil
		}
		return jsonResp(http.StatusOK, `{"ok":true}`), nil
	})}
	if _, status, err := a.executeDashboardApproveSite(context.Background(), nil, nil, emptyCtrlHC, DashboardApproveSiteReq{
		FQDN:            freshFQDN,
		ServerTarget:    srvMNP.String(),
		VerifiedSiteSAS: freshSAS.Numeric,
	}); err == nil || status != http.StatusConflict {
		t.Fatalf("approve-site with revlog gap: status=%d err=%v, want 409", status, err)
	}

	// approve-machine MUST fail closed 409 on ErrRevLogGap BEFORE signing L1!
	lc := &dashboardTestTKAClient{initTestTKAClient: newInitTestTKAClient(tlPriv)}
	newSrvNP := key.NewNode().Public()
	newSrvRaw := penlock.NodePublicBytes(newSrvNP)
	newDevSAS, _ := penlock.ComputeDeviceSAS(zone, sid, newSrvRaw, penlock.KindServer)
	newConFQDN := "gapbox123456." + zone
	newConSAS, _ := penlock.ComputeSiteSAS(zone, sid, newSrvRaw, newConFQDN)
	if _, status, err := a.executeDashboardApproveMachine(context.Background(), lc, nil, emptyCtrlHC, DashboardApproveMachineReq{
		NodePubKeyHex:          hex.EncodeToString(newSrvRaw[:]),
		MemberUID:              ownerUID,
		Handle:                 "alice",
		Kind:                   penlock.KindServer,
		VerifiedSAS:            newDevSAS.Numeric,
		ConsoleFQDN:            newConFQDN,
		VerifiedConsoleSiteSAS: newConSAS.Numeric,
	}); err == nil || status != http.StatusConflict || len(lc.signedNodes) != 0 {
		t.Fatalf("approve-machine with revlog gap: status=%d err=%v signed=%d, want 409 & 0 signed", status, err, len(lc.signedNodes))
	}

	// completeMachineShare MUST fail closed 409 site_attestation_conflict on ErrRevLogGap!
	if _, status, rerr := a.completeMachineShare(
		context.Background(), nil, nil, emptyCtrlHC,
		consoleM, srvMRaw, "freshgap", false,
		[]byte(`{"ok":true,"share":{"fqdn":"`+freshFQDN+`"}}`),
	); rerr == nil || status != http.StatusConflict || rerr.Code != "site_attestation_conflict" {
		t.Fatalf("completeMachineShare with revlog gap: status=%d err=%+v, want 409 site_attestation_conflict", status, rerr)
	}

	// stop-share MUST fail closed on ErrRevLogGap (before verifyApprovedConsoleFQDN / resolveActiveSiteBinding)!
	if _, status, rerr := a.executeDashboardMachineStopShare(context.Background(), nil, emptyCtrlHC, DashboardMachineStopShareReq{
		ConsoleFQDN: consoleM,
		FQDN:        freshFQDN,
	}); rerr == nil || (status != http.StatusConflict && status != http.StatusForbidden) {
		t.Fatalf("stop-share with revlog gap: status=%d err=%+v, want 403/409", status, rerr)
	}
}
