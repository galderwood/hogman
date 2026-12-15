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
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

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
	for _, p := range []string{
		"/pen-lock/dashboard/overview",
		"/pen-lock/dashboard/approve-machine",
		"/pen-lock/dashboard/reject-node",
		"/pen-lock/dashboard/machine/share",
		"/pen-lock/dashboard/machine/preflight-share",
		"/pen-lock/dashboard/machine/relay-share",
		"/pen-lock/dashboard/machine/attest-share",
		"/pen-lock/dashboard/machine/verify-stop-share",
		"/pen-lock/dashboard/machine/relay-stop-share",
		"/pen-lock/dashboard/machine/unshare-site",
		"/pen-lock/dashboard/machine/arm-host-proof",
		"/pen-lock/dashboard/machine/verify-host-proof",
		"/pen-lock/dashboard/add-device",
		"/pen-lock/dashboard/billing/renew",
		"/pen-lock/dashboard/pen/delete",
		"/pen-lock/dashboard/audit",
	} {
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

	// 8. Authenticated IPC dispatch reaches all 4 new /pen-lock/dashboard/* routes in penlock_rpc.go
	//    (method enforcement & strict JSON decoding prove they do not hit 404).
	a.Node = &tsnet.Server{}
	sendSignedIPC := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		n, _ := state.GenerateHexToken(16)
		raw := []byte(body)
		p := computePenLockIPCClientProof(tok, n, zone, method, path, raw)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("X-Hogman-Challenge", n)
		req.Header.Set("X-Hogman-Client-Proof", p)
		rec := httptest.NewRecorder()
		ipcHandler.ServeHTTP(rec, req)
		return rec
	}
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPost, "/pen-lock/dashboard/audit", `{}`, http.StatusMethodNotAllowed},
		{http.MethodGet, "/pen-lock/dashboard/reject-node", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/pen-lock/dashboard/add-device", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/pen-lock/dashboard/billing/renew", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/pen-lock/dashboard/pen/delete", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/pen-lock/dashboard/reject-node", `{"node_pubkey_hex":"` + strings.Repeat("aa", 32) + `","extra":1}`, http.StatusBadRequest},
		{http.MethodPost, "/pen-lock/dashboard/add-device", `{"handle":"bob"}`, http.StatusBadRequest},
		{http.MethodPost, "/pen-lock/dashboard/billing/renew", `{"extra":true}`, http.StatusBadRequest},
		{http.MethodPost, "/pen-lock/dashboard/pen/delete", `{"confirm":"demo","extra":1}`, http.StatusBadRequest},
		{http.MethodGet, "/pen-lock/dashboard/nonexistent", ``, http.StatusNotFound},
	} {
		rec := sendSignedIPC(tc.method, tc.path, tc.body)
		if rec.Code != tc.want {
			t.Fatalf("IPC %s %s body=%s: status=%d (%s), want %d", tc.method, tc.path, tc.body, rec.Code, rec.Body.String(), tc.want)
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
		!p1.KnownMember || p1.DeviceID != 14 || !p1.CanReject {
		t.Fatalf("unexpected pendSrv1 DTO: %+v", p1)
	}
	p2, ok := pendByHex[hex.EncodeToString(pendSrv2Raw[:])]
	if !ok || p2.ConsoleFQDN != conPend2FQDN || p2.ConsoleShortName != "conpend2" || p2.DeviceID != 15 || !p2.CanReject {
		t.Fatalf("expected pendSrv2 paired via member fallback with %s, got %+v", conPend2FQDN, p2)
	}
	if pp, ok := pendByHex[hex.EncodeToString(pendPersRaw[:])]; !ok || pp.DeviceID != 2 || !pp.CanReject {
		t.Fatalf("expected policy-hidden pending personal device bob-phone with device_id=2 can_reject=true, got ok=%v dto=%+v", ok, pp)
	}
	if ep, ok := pendByHex[hex.EncodeToString(expiredPersRaw[:])]; !ok || ep.DeviceID != 3 || !ep.CanReject {
		t.Fatalf("expected expired device bob-old-tablet with device_id=3 can_reject=true, got ok=%v dto=%+v", ok, ep)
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
		consoleM, srvMRaw, "freshgap", "", false,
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

func TestDashboardOverview_BillingOwnersAndPenDelete(t *testing.T) {
	t.Parallel()
	zone := "billing.pens.example.test"
	now := int64(1_760_000_000)

	t.Run("owner_grace_with_owners_and_pen_delete", func(t *testing.T) {
		a, tlPriv, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		lc := newInitTestTKAClient(tlPriv)
		lc.enabled = true
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{
					"member":{"id":1,"handle":"alice","role":"owner","status":"active"},
					"this_device":{"id":1,"kind":"personal","name":"alice-laptop"},
					"is_admin":true,"is_owner":true,"owners":1,
					"billing":{
						"plan":"personal",
						"state":"grace",
						"paid_until":"2026-11-10T00:00:00Z",
						"grace_until":"2026-12-10T00:00:00Z",
						"can_renew":true
					},
					"pen_delete":{
						"can_delete":true,
						"pen":"bobo",
						"has_subscription":true,
						"member_count":3,
						"device_count":5,
						"other_owners":["carol"]
					}
				}`), nil
			case "/api/directory", "/api/admin/devices", "/api/admin/members":
				return jsonResp(http.StatusOK, `[]`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		out, status, err := a.executeDashboardOverview(context.Background(), lc, nil, hc)
		if err != nil || status != http.StatusOK {
			t.Fatalf("overview: status=%d err=%v", status, err)
		}
		if out.Me.BillingState != "grace" || out.Me.Owners != 1 {
			t.Fatalf("unexpected billing_state/owners: %+v", out.Me)
		}
		if out.Me.Billing == nil ||
			out.Me.Billing.Plan != "personal" ||
			out.Me.Billing.State != "grace" ||
			out.Me.Billing.PaidUntil != "2026-11-10T00:00:00Z" ||
			out.Me.Billing.GraceUntil != "2026-12-10T00:00:00Z" ||
			!out.Me.Billing.CanRenew {
			t.Fatalf("unexpected billing DTO: %+v", out.Me.Billing)
		}
		if out.Me.PenDelete == nil ||
			!out.Me.PenDelete.CanDelete ||
			out.Me.PenDelete.Pen != "bobo" ||
			!out.Me.PenDelete.HasSubscription ||
			out.Me.PenDelete.MemberCount != 3 ||
			out.Me.PenDelete.DeviceCount != 5 ||
			len(out.Me.PenDelete.OtherOwners) != 1 || out.Me.PenDelete.OtherOwners[0] != "carol" {
			t.Fatalf("unexpected pen_delete DTO: %+v", out.Me.PenDelete)
		}
	})

	t.Run("non_admin_hides_owners_can_renew_and_pen_delete", func(t *testing.T) {
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, func() time.Time { return time.Unix(now, 0) })
		if err != nil {
			t.Fatal(err)
		}
		a := New(&state.AgentConfig{Zone: zone}, nil)
		a.Dir = dir
		a.PenLockMgr = mgr
		a.Now = func() time.Time { return time.Unix(now, 0) }
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{
					"member":{"id":2,"handle":"bob","role":"member","status":"active"},
					"is_admin":false,"is_owner":false,"owners":2,
					"billing":{"plan":"work","state":"grace","grace_until":"2026-12-10T00:00:00Z","can_renew":true},
					"pen_delete":{"can_delete":true,"pen":"bobo","member_count":2,"device_count":2}
				}`), nil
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
		if out.Me.Owners != 0 || out.Me.PenDelete != nil {
			t.Fatalf("non-admin must not expose owners or pen_delete: %+v", out.Me)
		}
		if out.Me.Billing == nil || out.Me.Billing.CanRenew || out.Me.Billing.State != "grace" || out.Me.Billing.Plan != "work" {
			t.Fatalf("non-admin billing DTO mismatch: %+v", out.Me.Billing)
		}
	})

	t.Run("renew_only_gracefully_surfaces_billing_and_skips_403_fanout", func(t *testing.T) {
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, func() time.Time { return time.Unix(now, 0) })
		if err != nil {
			t.Fatal(err)
		}
		a := New(&state.AgentConfig{Zone: zone}, nil)
		a.Dir = dir
		a.PenLockMgr = mgr
		a.Now = func() time.Time { return time.Unix(now, 0) }
		var nonMeCalls atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{
					"member":{"id":1,"handle":"alice","role":"owner","status":"active"},
					"is_admin":true,"is_owner":true,"owners":1,
					"billing":{"state":"renew_only","wake_until":"2026-12-12T16:15:00Z","can_renew":true},
					"pen_delete":{"can_delete":true,"pen":"invalid pen with space"}
				}`), nil
			default:
				nonMeCalls.Add(1)
				return jsonResp(http.StatusForbidden, `{"error":"pen is temporarily awake for renewal only"}`), nil
			}
		})}
		out, status, err := a.executeDashboardOverview(context.Background(), nil, nil, hc)
		if err != nil || status != http.StatusOK {
			t.Fatalf("renew_only overview: status=%d err=%v", status, err)
		}
		if nonMeCalls.Load() != 0 {
			t.Fatalf("renew_only overview made %d unexpected non-/api/me calls, want 0", nonMeCalls.Load())
		}
		if len(out.Pen.Warnings) != 0 {
			t.Fatalf("renew_only overview produced noisy warnings: %+v", out.Pen.Warnings)
		}
		if out.Me.Billing == nil || out.Me.Billing.State != "renew_only" || out.Me.Billing.WakeUntil != "2026-12-12T16:15:00Z" || !out.Me.Billing.CanRenew {
			t.Fatalf("unexpected renew_only billing DTO: %+v", out.Me.Billing)
		}
		if out.Me.PenDelete != nil {
			t.Fatalf("malformed pen_delete.pen must be omitted fail-closed, got %+v", out.Me.PenDelete)
		}
	})
}

func TestDashboardAddDevice(t *testing.T) {
	t.Parallel()
	zone := "adddev.pens.example.test"
	a := New(&state.AgentConfig{Zone: zone, LoginServer: "https://demo.gate.example.test"}, nil)

	// 1. Happy path: sends POST /api/devices with strictly {"kind":"personal"} (no handle override).
	var gotMethod, gotPath string
	var gotBody map[string]any
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		return jsonResp(http.StatusCreated, `{
			"id":7,
			"code":"k7m4-p9x2-q3w8",
			"short_join":"demo/k7m4-p9x2-q3w8",
			"join_link":"https://demo.gate.example.test/join#d=k7m4-p9x2-q3w8",
			"expires_at":1760003600
		}`), nil
	})}
	resp, status, err := a.executeDashboardAddDevice(context.Background(), hc)
	if err != nil || status != http.StatusOK || resp == nil {
		t.Fatalf("add-device happy path: status=%d err=%v", status, err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/devices" {
		t.Fatalf("upstream request = %s %s, want POST /api/devices", gotMethod, gotPath)
	}
	if len(gotBody) != 1 || gotBody["kind"] != "personal" {
		t.Fatalf("upstream body = %+v, want strictly {kind: personal}", gotBody)
	}
	if !resp.OK || resp.JoinLink != "https://demo.gate.example.test/join#d=k7m4-p9x2-q3w8" ||
		resp.ShortJoin != "demo/k7m4-p9x2-q3w8" || resp.Code != "k7m4-p9x2-q3w8" ||
		resp.ExpiresAt != 1760003600 || resp.ValidUntil != "2025-10-09T09:53:20Z" {
		t.Fatalf("unexpected add-device response: %+v", resp)
	}

	// 2. Security: invalid, non-HTTPS, javascript:, userinfo, whitespace/control, IP, or empty join_link MUST fail closed 502!
	badLinks := []string{
		"",
		"http://demo.gate.example.test/join#d=abc",
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"https://user:pass@demo.gate.example.test/join#d=abc",
		"https://user@demo.gate.example.test/join#d=abc",
		"https://demo.gate.example.test/join#d=abc def",
		"https://demo.gate.example.test/join#d=abc\n",
		"https://0x7f.0.0.1/join#d=abc",
		"https://0177.0.0.1/join#d=abc",
		"https://127.1/join#d=abc",
		"https:demo.gate.example.test/join#d=abc",
		"https:\\\\demo.gate.example.test/join#d=abc",
		"https://@demo.gate.example.test/join#d=abc",
		"https://evil.example.test/join#d=abc",
		"https://demo.gate.example.test/phish#d=abc",
		"https://demo.gate.example.test/join\x00",
		"https://127.0.0.1/join#d=abc",
		"https://localhost/join#d=abc",
		"https:demo.gate.example.test/join",
		" https://demo.gate.example.test/join#d=abc",
	}
	for _, bad := range badLinks {
		raw, _ := json.Marshal(map[string]any{"join_link": bad, "code": "abc"})
		badHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResp(http.StatusCreated, string(raw)), nil
		})}
		if out, st, err := a.executeDashboardAddDevice(context.Background(), badHC); err == nil || st != http.StatusBadGateway || out != nil {
			t.Fatalf("bad join_link %q: out=%+v st=%d err=%v, want nil & 502", bad, out, st, err)
		}
	}

	// 3. Upstream errors propagate cleanly without leaking raw HTML internals.
	for _, tc := range []struct {
		name       string
		resp       *http.Response
		wantStatus int
		forbidSub  string
	}{
		{"upstream_403", jsonResp(http.StatusForbidden, `{"error":"forbidden"}`), http.StatusForbidden, ""},
		{"upstream_400", jsonResp(http.StatusBadRequest, `{"error":"device cap reached"}`), http.StatusBadRequest, ""},
		{
			"upstream_500_html_no_leak",
			&http.Response{
				StatusCode: http.StatusInternalServerError,
				Header:     http.Header{"Content-Type": []string{"text/html"}},
				Body:       io.NopCloser(strings.NewReader("<html>secret stack trace internal.db</html>")),
			},
			http.StatusInternalServerError,
			"internal.db",
		},
	} {
		errHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return tc.resp, nil
		})}
		_, st, err := a.executeDashboardAddDevice(context.Background(), errHC)
		if err == nil || st != tc.wantStatus {
			t.Fatalf("%s: st=%d err=%v, want %d", tc.name, st, err, tc.wantStatus)
		}
		if tc.forbidSub != "" && strings.Contains(err.Error(), tc.forbidSub) {
			t.Fatalf("%s leaked internal body: %q", tc.name, err.Error())
		}
	}
}

func TestDashboardBillingRenew(t *testing.T) {
	t.Parallel()
	zone := "renew.pens.example.test"
	a := New(&state.AgentConfig{Zone: zone, LoginServer: "https://renew.gate.example.test"}, nil)

	// 1. Happy paths: personal signup origin (get.<root>) and Work signup origin (get.work.<root>).
	var gotMethod, gotPath, gotBody string
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		gotBody = strings.TrimSpace(string(b))
		return jsonResp(http.StatusOK, `{"url":"https://get.example.test/#renew=abc.def","expires_at":"2026-12-12T16:00:00Z"}`), nil
	})}
	resp, status, err := a.executeDashboardBillingRenew(context.Background(), hc)
	if err != nil || status != http.StatusOK || resp == nil {
		t.Fatalf("billing/renew happy path: status=%d err=%v", status, err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/billing/renew-token" || gotBody != "{}" {
		t.Fatalf("upstream = %s %s body=%q, want POST /api/billing/renew-token {}", gotMethod, gotPath, gotBody)
	}
	if !resp.OK || resp.URL != "https://get.example.test/#renew=abc.def" || resp.ExpiresAt != "2026-12-12T16:00:00Z" {
		t.Fatalf("unexpected billing/renew resp: %+v", resp)
	}
	workHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, `{"url":"https://get.work.example.test/#renew=wrk.sig","expires_at":"2026-12-12T16:00:00Z"}`), nil
	})}
	if wResp, wSt, wErr := a.executeDashboardBillingRenew(context.Background(), workHC); wErr != nil || wSt != http.StatusOK || wResp == nil || wResp.URL != "https://get.work.example.test/#renew=wrk.sig" {
		t.Fatalf("work billing/renew happy path: st=%d err=%v resp=%+v", wSt, wErr, wResp)
	}

	// 2. Security: lookalike/untrusted origins, non-HTTPS, javascript:, userinfo, whitespace/control, IPs, ports, paths, queries, wrong fragments MUST fail closed 502!
	for _, bad := range []string{
		"",
		"http://get.example.test/#renew=abc",
		"javascript:alert(1)",
		"https://admin:pw@get.example.test/#renew=abc",
		"https://get.example.test/#renew=abc def",
		"https://get.example.test/#renew=abc\r\n",
		"https://get.example.test/\x1b[31m",
		"https://127.0.0.1/#renew=abc",
		"https://localhost/#renew=abc",
		"https:///#renew=abc",
		"https://0x7f.0.0.1/#renew=abc",
		"https://0177.0.0.1/#renew=abc",
		"https://127.1/#renew=abc",
		"https:get.example.test/#renew=abc",
		"https://@get.example.test/#renew=abc",
		"https://get.example.test/phish",
		"https://get.example.test/#renew=",
		"https://get.example.test/#delete=abc",
		"https://get-example.test/#renew=abc",
		"https://get.example.test.evil.com/#renew=abc",
		"https://get.example.com/#renew=abc",
		"https://phish.example.test/#renew=abc",
		"https://get.example.test:8443/#renew=abc",
		"https://get.example.test/redirect#renew=abc",
		"https://get.example.test/?next=https://evil.com#renew=abc",
	} {
		raw, _ := json.Marshal(map[string]string{"url": bad})
		badHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResp(http.StatusOK, string(raw)), nil
		})}
		if out, st, err := a.executeDashboardBillingRenew(context.Background(), badHC); err == nil || st != http.StatusBadGateway || out != nil {
			t.Fatalf("bad renew url %q: out=%+v st=%d err=%v, want nil & 502", bad, out, st, err)
		}
	}

	// 3. Upstream 403 / 409 / 500 propagate cleanly without leaking raw body.
	for _, tc := range []struct {
		code   int
		ct     string
		body   string
		forbid string
	}{
		{http.StatusForbidden, "application/json", `{"error":"only active owners or admins can renew"}`, ""},
		{http.StatusConflict, "application/json", `{"error":"not in grace window"}`, ""},
		{http.StatusInternalServerError, "text/plain", "panic: secret renew.key path", "renew.key"},
	} {
		errHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: tc.code,
				Header:     http.Header{"Content-Type": []string{tc.ct}},
				Body:       io.NopCloser(strings.NewReader(tc.body)),
			}, nil
		})}
		_, st, err := a.executeDashboardBillingRenew(context.Background(), errHC)
		if err == nil || st != tc.code {
			t.Fatalf("code=%d: got st=%d err=%v", tc.code, st, err)
		}
		if tc.forbid != "" && strings.Contains(err.Error(), tc.forbid) {
			t.Fatalf("leaked internal body: %q", err.Error())
		}
	}
}

func TestDashboardPenDelete(t *testing.T) {
	t.Parallel()
	zone := "delete.pens.example.test"
	a := New(&state.AgentConfig{Zone: zone, LoginServer: "https://delete.gate.example.test"}, nil)

	// 1. Rejects empty, whitespace-only, and >63-rune confirm with 400 and ZERO upstream HTTP calls!
	var called atomic.Int32
	failIfCalledHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		called.Add(1)
		return jsonResp(http.StatusOK, `{"url":"https://get.example.test/#delete=x"}`), nil
	})}
	for _, badConfirm := range []string{
		"",
		"   \t  ",
		strings.Repeat("a", 64),
		strings.Repeat("ö", 64), // 64 UTF-8 runes
	} {
		if out, st, err := a.executeDashboardPenDelete(context.Background(), failIfCalledHC, DashboardPenDeleteReq{Confirm: badConfirm}); err == nil || st != http.StatusBadRequest || out != nil {
			t.Fatalf("bad confirm len=%d: out=%+v st=%d err=%v, want nil & 400", len(badConfirm), out, st, err)
		}
	}
	if called.Load() != 0 {
		t.Fatalf("made %d upstream HTTP calls for invalid confirm, want 0", called.Load())
	}

	// 2. Happy path (including exact 63-rune boundary).
	var gotPath string
	var gotBody map[string]string
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		return jsonResp(http.StatusOK, `{"url":"https://get.example.test/#delete=tok.sig","expires_at":"2026-12-12T16:15:00Z"}`), nil
	})}
	resp, st, err := a.executeDashboardPenDelete(context.Background(), hc, DashboardPenDeleteReq{Confirm: "  bobo  "})
	if err != nil || st != http.StatusOK || resp == nil || !resp.OK || resp.URL != "https://get.example.test/#delete=tok.sig" {
		t.Fatalf("pen/delete happy path: st=%d err=%v resp=%+v", st, err, resp)
	}
	if gotPath != "/api/pen/delete-token" || gotBody["confirm"] != "bobo" {
		t.Fatalf("upstream = %s body=%+v, want /api/pen/delete-token confirm=bobo", gotPath, gotBody)
	}
	if _, st63, err63 := a.executeDashboardPenDelete(context.Background(), hc, DashboardPenDeleteReq{Confirm: strings.Repeat("a", 63)}); err63 != nil || st63 != http.StatusOK {
		t.Fatalf("63-rune confirm should pass validation: st=%d err=%v", st63, err63)
	}

	// 3. Security: lookalike/untrusted origins & invalid URLs from upstream MUST fail closed 502!
	for _, bad := range []string{
		"",
		"http://get.example.test/#delete=tok",
		"javascript:alert(1)",
		"https://evil:pw@get.example.test/#delete=tok",
		"https://get.example.test/#delete=tok\tbad",
		"https://get.example.test/\u202ebad",
		"https://127.0.0.1/#delete=tok",
		"https://0x7f.0.0.1/#delete=tok",
		"https://get-example.test/#delete=tok",
		"https://get.example.test.evil.com/#delete=tok",
		"https://get.example.com/#delete=tok",
		"https://phish.example.test/#delete=tok",
		"https://get.example.test:8443/#delete=tok",
		"https://get.example.test/redirect#delete=tok",
		"https://get.example.test/?next=evil#delete=tok",
		"https://get.example.test/#renew=tok",
		"https://get.example.test/#delete=",
	} {
		raw, _ := json.Marshal(map[string]string{"url": bad})
		badHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResp(http.StatusOK, string(raw)), nil
		})}
		if out, st, err := a.executeDashboardPenDelete(context.Background(), badHC, DashboardPenDeleteReq{Confirm: "bobo"}); err == nil || st != http.StatusBadGateway || out != nil {
			t.Fatalf("bad delete url %q: out=%+v st=%d err=%v, want nil & 502", bad, out, st, err)
		}
	}

	// 4. Upstream 400 / 403 / 409 / 500 propagate cleanly.
	for _, tc := range []struct {
		code int
		body string
	}{
		{http.StatusBadRequest, `{"error":"type the exact pen name (bobo) to confirm"}`},
		{http.StatusForbidden, `{"error":"only active owners can delete this pen"}`},
		{http.StatusConflict, `{"error":"self-service pen deletion is not configured"}`},
		{http.StatusInternalServerError, `{"error":"internal error"}`},
	} {
		errHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResp(tc.code, tc.body), nil
		})}
		if _, st, err := a.executeDashboardPenDelete(context.Background(), errHC, DashboardPenDeleteReq{Confirm: "bobo"}); err == nil || st != tc.code {
			t.Fatalf("upstream %d: got st=%d err=%v", tc.code, st, err)
		}
	}
}

func TestDashboardAudit(t *testing.T) {
	t.Parallel()
	zone := "audit.pens.example.test"
	a := New(&state.AgentConfig{Zone: zone}, nil)

	// 1. Happy path: calls GET /api/admin/audit?limit=250 and returns sanitized entries.
	var gotMethod, gotURI string
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotMethod = r.Method
		gotURI = r.URL.RequestURI()
		return jsonResp(http.StatusOK, `[
			{"at":1760000100,"actor":"alice","actor_uid":"uid-1","action":"member.add","target":"bob","detail":"role=member"},
			{"at":1760000050,"actor":"alice","action":"device.key","target":"alice","detail":"kind=personal\u001b[31m"}
		]`), nil
	})}
	resp, st, err := a.executeDashboardAudit(context.Background(), hc)
	if err != nil || st != http.StatusOK || resp == nil || !resp.OK || len(resp.Entries) != 2 {
		t.Fatalf("audit happy path: st=%d err=%v resp=%+v", st, err, resp)
	}
	if gotMethod != http.MethodGet || gotURI != "/api/admin/audit?limit=250" {
		t.Fatalf("upstream = %s %s, want GET /api/admin/audit?limit=250", gotMethod, gotURI)
	}
	if resp.Entries[0].Actor != "alice" || resp.Entries[0].Action != "member.add" || resp.Entries[0].Target != "bob" {
		t.Fatalf("unexpected entry[0]: %+v", resp.Entries[0])
	}
	if strings.Contains(resp.Entries[1].Detail, "\x1b") {
		t.Fatalf("audit detail was not sanitized: %q", resp.Entries[1].Detail)
	}

	// 2. Null / empty audit list from upstream serializes as [] (never null).
	nullHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusOK, `null`), nil
	})}
	emptyResp, st, err := a.executeDashboardAudit(context.Background(), nullHC)
	if err != nil || st != http.StatusOK || emptyResp == nil || emptyResp.Entries == nil || len(emptyResp.Entries) != 0 {
		t.Fatalf("empty audit: st=%d err=%v resp=%+v", st, err, emptyResp)
	}

	// 3. Oversized (>MaxHomeAPIRespBytes) response fails closed with 502!
	hugeHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		payload := append([]byte(`[{"actor":"a","detail":"`), append(bytes.Repeat([]byte("x"), 1<<20+64), []byte(`"}]`)...)...)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(payload)),
		}, nil
	})}
	if _, st, err := a.executeDashboardAudit(context.Background(), hugeHC); err == nil || st != http.StatusBadGateway {
		t.Fatalf("oversized audit: st=%d err=%v, want 502", st, err)
	}

	// 4. Non-admin 403 and 500 propagate cleanly without leaking internals.
	forbHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResp(http.StatusForbidden, `{"error":"admin required"}`), nil
	})}
	if _, st, err := a.executeDashboardAudit(context.Background(), forbHC); err == nil || st != http.StatusForbidden {
		t.Fatalf("audit 403: st=%d err=%v, want 403", st, err)
	}
	err500HC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusInternalServerError,
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       io.NopCloser(strings.NewReader("sqlite3: secret_table broken")),
		}, nil
	})}
	if _, st, err := a.executeDashboardAudit(context.Background(), err500HC); err == nil || st != http.StatusInternalServerError || strings.Contains(err.Error(), "secret_table") {
		t.Fatalf("audit 500: st=%d err=%v, want 500 without leak", st, err)
	}
}

func TestDashboardOverview_PendingDeviceIDAndCanReject(t *testing.T) {
	t.Parallel()
	zone := "pending-reject.pens.example.test"
	now := int64(1_760_000_000)

	t.Run("non_admin_resolves_own_pending_device_ids_and_cannot_reject_others", func(t *testing.T) {
		a, tlPriv, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		a.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())

		bobUID := uuid.Must(uuid.NewV7()).String()
		bobSelfNP := key.NewNode().Public()
		bobPendSrvNP := key.NewNode().Public()
		bobPendSrvRaw := penlock.NodePublicBytes(bobPendSrvNP)
		bobPendPhoneNP := key.NewNode().Public()
		bobPendPhoneRaw := penlock.NodePublicBytes(bobPendPhoneNP)
		alicePendSrvNP := key.NewNode().Public()
		alicePendSrvRaw := penlock.NodePublicBytes(alicePendSrvNP)

		lc := &dashboardTestTKAClient{
			initTestTKAClient: newInitTestTKAClient(tlPriv),
			filteredPeers: []*ipnstate.TKAPeer{
				{Name: "bob-srv.nodes." + zone, NodeKey: bobPendSrvNP},
				{Name: "alice-srv.nodes." + zone, NodeKey: alicePendSrvNP},
			},
		}
		lc.enabled = true
		st := &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: bobSelfNP, Online: true, HostName: "bob-laptop"}}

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
						{"id":5,"member_id":2,"member":"bob","kind":"personal","name":"bob-laptop"},
						{"id":25,"member_id":2,"member":"bob","kind":"server","name":"bob-srv"},
						{"id":26,"member_id":2,"member":"bob","kind":"personal","name":"bob-phone","node_key":"`+bobPendPhoneNP.String()+`"}
					],
					"is_admin":false,"is_owner":false
				}`), nil
			case "/api/directory":
				return jsonResp(http.StatusOK, `[]`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		out, status, err := a.executeDashboardOverview(context.Background(), lc, func(context.Context) (*ipnstate.Status, error) { return st, nil }, hc)
		if err != nil || status != http.StatusOK {
			t.Fatalf("non-admin overview: status=%d err=%v", status, err)
		}
		if adminCalled.Load() != 0 {
			t.Fatalf("non-admin should not call /api/admin/* (called %d times)", adminCalled.Load())
		}
		byHex := make(map[string]DashboardPendingApprovalDTO, len(out.PendingApprovals))
		for _, p := range out.PendingApprovals {
			byHex[p.NodePubKeyHex] = p
		}
		bobSrv := byHex[hex.EncodeToString(bobPendSrvRaw[:])]
		if bobSrv.DeviceID != 25 || !bobSrv.CanReject || bobSrv.Kind != penlock.KindServer || bobSrv.Handle != "bob" {
			t.Fatalf("expected bob's own pending server to have device_id=25 can_reject=true, got %+v", bobSrv)
		}
		bobPhone := byHex[hex.EncodeToString(bobPendPhoneRaw[:])]
		if bobPhone.DeviceID != 26 || !bobPhone.CanReject || bobPhone.Kind != penlock.KindPersonal || bobPhone.Handle != "bob" {
			t.Fatalf("expected bob's own pending personal device to have device_id=26 can_reject=true, got %+v", bobPhone)
		}
		aliceSrv := byHex[hex.EncodeToString(alicePendSrvRaw[:])]
		if aliceSrv.DeviceID != 0 || aliceSrv.CanReject {
			t.Fatalf("expected alice's pending peer to have device_id=0 can_reject=false for bob, got %+v", aliceSrv)
		}
	})

	t.Run("ghost_peer_collision_l2_approved_and_admin_vs_owner_permissions", func(t *testing.T) {
		a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		// Strip local owner key so caller is strictly a non-owner admin.
		a.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())

		ownerUID := uuid.Must(uuid.NewV7()).String()
		adminUID := uuid.Must(uuid.NewV7()).String()
		carolUID := uuid.Must(uuid.NewV7()).String()

		selfNP := key.NewNode().Public()
		approvedSrvNP := key.NewNode().Public()
		approvedSrvRaw := penlock.NodePublicBytes(approvedSrvNP)
		l2ApprovedFilteredNP := key.NewNode().Public()
		l2ApprovedFilteredRaw := penlock.NodePublicBytes(l2ApprovedFilteredNP)
		ownerPendNP := key.NewNode().Public()
		ownerPendRaw := penlock.NodePublicBytes(ownerPendNP)
		carolPendNP := key.NewNode().Public()
		carolPendRaw := penlock.NodePublicBytes(carolPendNP)
		ghostNP := key.NewNode().Public()
		ghostRaw := penlock.NodePublicBytes(ghostNP)
		collidingNP := key.NewNode().Public()
		collidingRaw := penlock.NodePublicBytes(collidingNP)

		for _, raw := range [][]byte{
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, approvedSrvRaw, ownerUID, "alice", penlock.KindServer, "prod-box", now-100, now+3600),
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, l2ApprovedFilteredRaw, carolUID, "carol", penlock.KindServer, "l2-ready", now-100, now+3600),
		} {
			if err := a.PenLockMgr.MergeLocalDeviceAttestation(raw); err != nil {
				t.Fatal(err)
			}
		}

		lc := &dashboardTestTKAClient{
			initTestTKAClient: newInitTestTKAClient(tlPriv),
			filteredPeers: []*ipnstate.TKAPeer{
				{Name: "ghost-node.nodes." + zone, NodeKey: ghostNP},
				{Name: "prod-box.nodes." + zone, NodeKey: collidingNP},
				{Name: "l2-ready.nodes." + zone, NodeKey: l2ApprovedFilteredNP},
			},
		}
		lc.enabled = true
		st := &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true, HostName: "admin-laptop"},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				approvedSrvNP: {PublicKey: approvedSrvNP, Online: true, HostName: "prod-box"},
			},
		}

		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{
					"member":{"id":2,"uid":"`+adminUID+`","handle":"bob","role":"admin","status":"active"},
					"this_device":{"id":20,"kind":"personal","name":"admin-laptop"},
					"is_admin":true,"is_owner":false
				}`), nil
			case "/api/directory":
				return jsonResp(http.StatusOK, `[]`), nil
			case "/api/admin/devices":
				body, _ := json.Marshal([]dashboardDeviceAPIResp{
					{ID: 10, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "prod-box"},
					{ID: 31, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "alice-pend", NodeKey: ownerPendNP.String()},
					{ID: 32, Member: "carol", MemberUID: carolUID, Kind: penlock.KindServer, Name: "carol-pend", NodeKey: carolPendNP.String()},
					{ID: 33, Member: "carol", MemberUID: carolUID, Kind: penlock.KindServer, Name: "l2-ready", NodeKey: l2ApprovedFilteredNP.String()},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			case "/api/admin/members":
				body, _ := json.Marshal([]dashboardMemberAPIResp{
					{ID: 1, UID: ownerUID, Handle: "alice", Role: "owner", Status: "active"},
					{ID: 2, UID: adminUID, Handle: "bob", Role: "admin", Status: "active"},
					{ID: 3, UID: carolUID, Handle: "carol", Role: "member", Status: "active"},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		out, status, err := a.executeDashboardOverview(context.Background(), lc, func(context.Context) (*ipnstate.Status, error) { return st, nil }, hc)
		if err != nil || status != http.StatusOK {
			t.Fatalf("admin overview: status=%d err=%v", status, err)
		}
		byHex := make(map[string]DashboardPendingApprovalDTO, len(out.PendingApprovals))
		for _, p := range out.PendingApprovals {
			byHex[p.NodePubKeyHex] = p
		}
		if p := byHex[hex.EncodeToString(ghostRaw[:])]; p.DeviceID != 0 || p.CanReject {
			t.Fatalf("ghost peer must have device_id=0 can_reject=false, got %+v", p)
		}
		if p := byHex[hex.EncodeToString(collidingRaw[:])]; p.DeviceID != 0 || p.CanReject {
			t.Fatalf("colliding peer must not bind to approved prod-box id=10, got %+v", p)
		}
		if p := byHex[hex.EncodeToString(l2ApprovedFilteredRaw[:])]; p.DeviceID != 33 || p.CanReject {
			t.Fatalf("already-L2-approved peer must have can_reject=false, got %+v", p)
		}
		if p := byHex[hex.EncodeToString(ownerPendRaw[:])]; p.DeviceID != 31 || p.CanReject {
			t.Fatalf("non-owner admin must have can_reject=false for owner's pending device, got %+v", p)
		}
		if p := byHex[hex.EncodeToString(carolPendRaw[:])]; p.DeviceID != 32 || !p.CanReject {
			t.Fatalf("non-owner admin must have can_reject=true for regular member's pending device, got %+v", p)
		}
	})
}

func TestDashboardRejectNode(t *testing.T) {
	t.Parallel()
	zone := "reject-node.pens.example.test"
	now := int64(1_760_000_000)

	t.Run("owner_happy_paths_and_security_invariants", func(t *testing.T) {
		a, tlPriv, edPriv, keyID, sid, genHash, corePub := newLockedOwnerAgentFixture(t, zone, now)

		ownerUID := uuid.Must(uuid.NewV7()).String()
		bobUID := uuid.Must(uuid.NewV7()).String()

		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		selfHex := hex.EncodeToString(selfRaw[:])
		coreHex := hex.EncodeToString(corePub[:])

		approvedSrvNP := key.NewNode().Public()
		approvedSrvRaw := penlock.NodePublicBytes(approvedSrvNP)
		approvedSrvHex := hex.EncodeToString(approvedSrvRaw[:])

		revokedSrvNP := key.NewNode().Public()
		revokedSrvRaw := penlock.NodePublicBytes(revokedSrvNP)
		revokedSrvHex := hex.EncodeToString(revokedSrvRaw[:])

		pendSrvNP := key.NewNode().Public()
		pendSrvRaw := penlock.NodePublicBytes(pendSrvNP)
		pendSrvHex := hex.EncodeToString(pendSrvRaw[:])

		pendPersNP := key.NewNode().Public()
		pendPersRaw := penlock.NodePublicBytes(pendPersNP)
		pendPersHex := hex.EncodeToString(pendPersRaw[:])

		// Registrar-style pending server without node_key in /api/admin/devices:
		pendNoKeySrvNP := key.NewNode().Public()
		pendNoKeySrvRaw := penlock.NodePublicBytes(pendNoKeySrvNP)
		pendNoKeySrvHex := hex.EncodeToString(pendNoKeySrvRaw[:])

		// Ghost peer only in FilteredPeers, absent from portal:
		ghostNP := key.NewNode().Public()
		ghostRaw := penlock.NodePublicBytes(ghostNP)
		ghostHex := hex.EncodeToString(ghostRaw[:])

		// Colliding peer sharing short name with approved server:
		collidingNP := key.NewNode().Public()
		collidingRaw := penlock.NodePublicBytes(collidingNP)
		collidingHex := hex.EncodeToString(collidingRaw[:])

		// Ambiguous duplicate short name in portal without node_key:
		dupNameNP := key.NewNode().Public()
		dupNameRaw := penlock.NodePublicBytes(dupNameNP)
		dupNameHex := hex.EncodeToString(dupNameRaw[:])

		// Concurrent co-owner approval test target (not in local PinState yet, only on control):
		concurrentApprovedNP := key.NewNode().Public()
		concurrentApprovedRaw := penlock.NodePublicBytes(concurrentApprovedNP)
		concurrentApprovedHex := hex.EncodeToString(concurrentApprovedRaw[:])
		concurrentAttRaw := signTestDeviceAtt(t, edPriv, zone, sid, genHash, concurrentApprovedRaw, bobUID, "bob", penlock.KindServer, "just-approved", now-5, now+3600)

		for _, raw := range [][]byte{
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, selfRaw, ownerUID, "alice", penlock.KindPersonal, "alice-laptop", now-100, now+3600),
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, approvedSrvRaw, ownerUID, "alice", penlock.KindServer, "approved-box", now-100, now+3600),
		} {
			if err := a.PenLockMgr.MergeLocalDeviceAttestation(raw); err != nil {
				t.Fatal(err)
			}
		}

		// Revoke revokedSrvRaw.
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

		lc := &dashboardTestTKAClient{
			initTestTKAClient: newInitTestTKAClient(tlPriv),
			filteredPeers: []*ipnstate.TKAPeer{
				{Name: "pend-srv.nodes." + zone, NodeKey: pendSrvNP},
				{Name: "win-vm.nodes." + zone, NodeKey: pendNoKeySrvNP},
				{Name: "ghost-srv.nodes." + zone, NodeKey: ghostNP},
				{Name: "approved-box.nodes." + zone, NodeKey: collidingNP},
				{Name: "dup-box.nodes." + zone, NodeKey: dupNameNP},
			},
		}
		lc.enabled = true
		stFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{
				Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true, HostName: "alice-laptop"},
				Peer: map[key.NodePublic]*ipnstate.PeerStatus{
					approvedSrvNP: {PublicKey: approvedSrvNP, Online: true, HostName: "approved-box"},
				},
			}, nil
		}

		var (
			mu                 sync.Mutex
			deletedPaths       []string
			deleteStatus       = http.StatusOK
			serveConcurrentAtt bool
		)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			mu.Lock()
			ds := deleteStatus
			sca := serveConcurrentAtt
			mu.Unlock()
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
				if sca {
					payload, _ := json.Marshal(map[string]any{
						"device_attestations": []string{base64.StdEncoding.EncodeToString(concurrentAttRaw)},
					})
					return jsonResp(http.StatusOK, string(payload)), nil
				}
				return jsonResp(http.StatusOK, `{}`), nil
			case r.Method == http.MethodGet && r.URL.Path == "/api/me":
				return jsonResp(http.StatusOK, `{
					"member":{"id":1,"uid":"`+ownerUID+`","handle":"alice","role":"owner","status":"active"},
					"this_device":{"id":1,"kind":"personal","name":"alice-laptop","node_key":"`+selfNP.String()+`"},
					"is_admin":true,"is_owner":true
				}`), nil
			case r.Method == http.MethodGet && r.URL.Path == "/api/admin/devices":
				body, _ := json.Marshal([]dashboardDeviceAPIResp{
					{ID: 1, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindPersonal, Name: "alice-laptop", NodeKey: selfNP.String()},
					{ID: 11, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "approved-box", NodeKey: approvedSrvNP.String()},
					{ID: 14, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "pend-srv", NodeKey: pendSrvNP.String()},
					{ID: 15, Member: "bob", MemberUID: bobUID, Kind: penlock.KindPersonal, Name: "bob-phone", NodeKey: pendPersNP.String()},
					{ID: 22, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "win-vm"},
					{ID: 30, Member: "bob", MemberUID: bobUID, Kind: penlock.KindServer, Name: "dup-box"},
					{ID: 31, Member: "bob", MemberUID: bobUID, Kind: penlock.KindServer, Name: "dup-box"},
					{ID: 40, Member: "bob", MemberUID: bobUID, Kind: penlock.KindServer, Name: "just-approved", NodeKey: concurrentApprovedNP.String()},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/devices/"):
				mu.Lock()
				deletedPaths = append(deletedPaths, r.URL.Path)
				mu.Unlock()
				if ds == http.StatusNoContent {
					return &http.Response{
						StatusCode: http.StatusNoContent,
						Header:     http.Header{},
						Body:       io.NopCloser(strings.NewReader("")),
					}, nil
				}
				if ds >= 400 {
					return jsonResp(ds, `{"error":"portal delete denied"}`), nil
				}
				return jsonResp(ds, `{"ok":true}`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		assertZeroDeletes := func(label string) {
			t.Helper()
			mu.Lock()
			n := len(deletedPaths)
			mu.Unlock()
			if n != 0 {
				t.Fatalf("%s: expected 0 DELETE calls, got %v", label, deletedPaths)
			}
		}

		// 1. Invalid inputs -> 400 with ZERO DELETE calls.
		for _, tc := range []struct {
			name string
			req  DashboardRejectNodeReq
		}{
			{"empty_hex", DashboardRejectNodeReq{}},
			{"short_hex", DashboardRejectNodeReq{NodePubKeyHex: "abcd"}},
			{"non_hex", DashboardRejectNodeReq{NodePubKeyHex: strings.Repeat("zz", 32)}},
			{"nodekey_prefix_rejected", DashboardRejectNodeReq{NodePubKeyHex: pendSrvNP.String()}},
			{"zero_key", DashboardRejectNodeReq{NodePubKeyHex: strings.Repeat("00", 32)}},
			{"negative_device_id", DashboardRejectNodeReq{NodePubKeyHex: pendSrvHex, DeviceID: -1}},
		} {
			if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, tc.req); err == nil || st != http.StatusBadRequest {
				t.Fatalf("%s: status=%d err=%v, want 400", tc.name, st, err)
			}
			assertZeroDeletes(tc.name)
		}

		// 2. Self key and core node key -> 403 Forbidden with ZERO DELETE calls.
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{NodePubKeyHex: selfHex}); err == nil || st != http.StatusForbidden {
			t.Fatalf("self key: status=%d err=%v, want 403", st, err)
		}
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{NodePubKeyHex: coreHex}); err == nil || st != http.StatusForbidden {
			t.Fatalf("core key: status=%d err=%v, want 403", st, err)
		}
		assertZeroDeletes("self_and_core")

		// 3. Already-approved device (local PinState) -> 409 Conflict with ZERO DELETE calls.
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{NodePubKeyHex: approvedSrvHex, DeviceID: 11}); err == nil || st != http.StatusConflict {
			t.Fatalf("already approved: status=%d err=%v, want 409", st, err)
		}
		assertZeroDeletes("already_approved")

		// 4. Already-revoked device -> 409 Conflict with ZERO DELETE calls.
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{NodePubKeyHex: revokedSrvHex}); err == nil || st != http.StatusConflict {
			t.Fatalf("already revoked: status=%d err=%v, want 409", st, err)
		}
		assertZeroDeletes("already_revoked")

		// 5. Concurrent co-owner approval synced from control -> 409 Conflict with ZERO DELETE calls.
		mu.Lock()
		serveConcurrentAtt = true
		mu.Unlock()
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{NodePubKeyHex: concurrentApprovedHex, DeviceID: 40}); err == nil || st != http.StatusConflict {
			t.Fatalf("concurrently approved device: status=%d err=%v, want 409", st, err)
		}
		mu.Lock()
		serveConcurrentAtt = false
		mu.Unlock()
		assertZeroDeletes("concurrent_approved")

		// 6. Mismatched device_id vs node_pubkey_hex -> 409 Conflict with ZERO DELETE calls.
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{NodePubKeyHex: pendSrvHex, DeviceID: 11}); err == nil || st != http.StatusConflict {
			t.Fatalf("mismatched device_id: status=%d err=%v, want 409", st, err)
		}
		assertZeroDeletes("mismatched_device_id")

		// 7. Ghost peer (not in portal) -> 404 Not Found with descriptive message and ZERO DELETE calls.
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{NodePubKeyHex: ghostHex}); err == nil || st != http.StatusNotFound || !strings.Contains(err.Error(), "not registered") {
			t.Fatalf("ghost peer: status=%d err=%v, want 404 explaining not registered", st, err)
		}
		assertZeroDeletes("ghost_peer")

		// 8. Colliding name with approved device / ambiguous duplicate name -> 409 Conflict with ZERO DELETE calls.
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{NodePubKeyHex: collidingHex}); err == nil || st != http.StatusConflict {
			t.Fatalf("colliding peer name: status=%d err=%v, want 409", st, err)
		}
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{NodePubKeyHex: dupNameHex}); err == nil || st != http.StatusConflict {
			t.Fatalf("ambiguous duplicate name: status=%d err=%v, want 409", st, err)
		}
		assertZeroDeletes("collision_and_ambiguous")

		// 9. Happy path: owner rejects pending server (exact node_key + matching device_id, 200 OK).
		resp1, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{
			NodePubKeyHex: strings.ToUpper(pendSrvHex),
			DeviceID:      14,
		})
		if err != nil || st != http.StatusOK || resp1 == nil || !resp1.OK || !resp1.Removed || resp1.DeviceID != 14 {
			t.Fatalf("owner reject pending server: status=%d err=%v resp=%+v", st, err, resp1)
		}

		// 10. Happy path: owner rejects policy-hidden pending personal device (device_id omitted, 204 No Content).
		mu.Lock()
		deleteStatus = http.StatusNoContent
		mu.Unlock()
		resp2, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{
			NodePubKeyHex: pendPersHex,
		})
		if err != nil || st != http.StatusOK || resp2 == nil || !resp2.OK || !resp2.Removed || resp2.DeviceID != 15 {
			t.Fatalf("owner reject pending personal device: status=%d err=%v resp=%+v", st, err, resp2)
		}

		// 11. Happy path: registrar without node_key in /api/admin/devices resolves via FilteredPeers (202 Accepted).
		mu.Lock()
		deleteStatus = http.StatusAccepted
		mu.Unlock()
		resp3, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{
			NodePubKeyHex: pendNoKeySrvHex,
			DeviceID:      22,
		})
		if err != nil || st != http.StatusOK || resp3 == nil || !resp3.OK || !resp3.Removed || resp3.DeviceID != 22 {
			t.Fatalf("owner reject node_key-less pending server: status=%d err=%v resp=%+v", st, err, resp3)
		}

		mu.Lock()
		gotDeletes := append([]string(nil), deletedPaths...)
		mu.Unlock()
		wantDeletes := []string{"/api/devices/14", "/api/devices/15", "/api/devices/22"}
		if len(gotDeletes) != len(wantDeletes) || gotDeletes[0] != wantDeletes[0] || gotDeletes[1] != wantDeletes[1] || gotDeletes[2] != wantDeletes[2] {
			t.Fatalf("deleted paths = %v, want %v", gotDeletes, wantDeletes)
		}

		// 12. Upstream portal DELETE error propagates cleanly.
		mu.Lock()
		deleteStatus = http.StatusForbidden
		mu.Unlock()
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{
			NodePubKeyHex: pendSrvHex,
			DeviceID:      14,
		}); err == nil || st != http.StatusForbidden {
			t.Fatalf("upstream 403 DELETE: status=%d err=%v, want 403", st, err)
		}
	})

	t.Run("non_owner_member_can_reject_own_only", func(t *testing.T) {
		a, tlPriv, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		a.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())

		bobUID := uuid.Must(uuid.NewV7()).String()
		aliceUID := uuid.Must(uuid.NewV7()).String()
		bobSelfNP := key.NewNode().Public()
		bobPendSrvNP := key.NewNode().Public()
		bobPendSrvRaw := penlock.NodePublicBytes(bobPendSrvNP)
		bobPendSrvHex := hex.EncodeToString(bobPendSrvRaw[:])

		bobPendPhoneNP := key.NewNode().Public()
		bobPendPhoneRaw := penlock.NodePublicBytes(bobPendPhoneNP)
		bobPendPhoneHex := hex.EncodeToString(bobPendPhoneRaw[:])

		alicePendNP := key.NewNode().Public()
		alicePendRaw := penlock.NodePublicBytes(alicePendNP)
		alicePendHex := hex.EncodeToString(alicePendRaw[:])

		spoofedAliceNP := key.NewNode().Public()
		spoofedAliceRaw := penlock.NodePublicBytes(spoofedAliceNP)
		spoofedAliceHex := hex.EncodeToString(spoofedAliceRaw[:])

		lc := &dashboardTestTKAClient{
			initTestTKAClient: newInitTestTKAClient(tlPriv),
			filteredPeers: []*ipnstate.TKAPeer{
				{Name: "bob-srv.nodes." + zone, NodeKey: bobPendSrvNP},
				{Name: "alice-srv.nodes." + zone, NodeKey: alicePendNP},
			},
		}
		lc.enabled = true
		stFn := func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: bobSelfNP, Online: true, HostName: "bob-laptop"}}, nil
		}

		var (
			adminCalls   atomic.Int32
			deletedPaths []string
		)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasPrefix(r.URL.Path, "/api/admin/") {
				adminCalls.Add(1)
				return jsonResp(http.StatusForbidden, `{"error":"forbidden"}`), nil
			}
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
				return jsonResp(http.StatusOK, `{}`), nil
			case r.Method == http.MethodGet && r.URL.Path == "/api/me":
				return jsonResp(http.StatusOK, `{
					"member":{"id":2,"uid":"`+bobUID+`","handle":"bob","role":"member","status":"active"},
					"this_device":{"id":5,"kind":"personal","name":"bob-laptop"},
					"devices":[
						{"id":5,"member_id":2,"member":"bob","kind":"personal","name":"bob-laptop"},
						{"id":25,"member_id":2,"member":"bob","kind":"server","name":"bob-srv"},
						{"id":26,"member_id":2,"member":"bob","member_uid":"`+bobUID+`","kind":"personal","name":"bob-phone","node_key":"`+bobPendPhoneNP.String()+`"},
						{"id":99,"member_id":1,"member":"alice","member_uid":"`+aliceUID+`","kind":"server","name":"alice-spoofed","node_key":"`+spoofedAliceNP.String()+`"}
					],
					"is_admin":false,"is_owner":false
				}`), nil
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/devices/"):
				deletedPaths = append(deletedPaths, r.URL.Path)
				return jsonResp(http.StatusOK, `{"ok":true}`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		// 1. Bob cannot reject Alice's pending device not in his /api/me -> 404, 0 DELETEs.
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{
			NodePubKeyHex: alicePendHex,
			DeviceID:      14,
		}); err == nil || st != http.StatusNotFound {
			t.Fatalf("member rejecting other member's device: status=%d err=%v, want 404", st, err)
		}

		// 2. Defense-in-depth: even if control injects Alice's device into Bob's /api/me -> 403, 0 DELETEs.
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{
			NodePubKeyHex: spoofedAliceHex,
			DeviceID:      99,
		}); err == nil || st != http.StatusForbidden {
			t.Fatalf("member rejecting spoofed other-member device: status=%d err=%v, want 403", st, err)
		}
		if len(deletedPaths) != 0 {
			t.Fatalf("expected 0 DELETEs for unauthorized rejects, got %v", deletedPaths)
		}

		// 3. Bob rejects his own pending server (node_key-less via FilteredPeers) -> 200 OK.
		resp1, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{
			NodePubKeyHex: bobPendSrvHex,
			DeviceID:      25,
		})
		if err != nil || st != http.StatusOK || !resp1.OK || !resp1.Removed || resp1.DeviceID != 25 {
			t.Fatalf("member reject own server: status=%d err=%v resp=%+v", st, err, resp1)
		}

		// 4. Bob rejects his own pending personal device (with node_key) -> 200 OK.
		resp2, st, err := a.executeDashboardRejectNode(context.Background(), lc, stFn, hc, DashboardRejectNodeReq{
			NodePubKeyHex: bobPendPhoneHex,
		})
		if err != nil || st != http.StatusOK || !resp2.OK || !resp2.Removed || resp2.DeviceID != 26 {
			t.Fatalf("member reject own phone: status=%d err=%v resp=%+v", st, err, resp2)
		}

		if adminCalls.Load() != 0 {
			t.Fatalf("non-admin should never call /api/admin/* (called %d times)", adminCalls.Load())
		}
		if len(deletedPaths) != 2 || deletedPaths[0] != "/api/devices/25" || deletedPaths[1] != "/api/devices/26" {
			t.Fatalf("deletedPaths = %v, want [/api/devices/25 /api/devices/26]", deletedPaths)
		}
	})

	t.Run("fail_closed_on_unlocked_pen_and_revlog_gap", func(t *testing.T) {
		var deleteCalls atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodDelete {
				deleteCalls.Add(1)
			}
			return jsonResp(http.StatusOK, `{}`), nil
		})}

		// 1. Unlocked pen fails closed 409.
		unlockedDir := t.TempDir()
		unlockedMgr, err := penlockrt.NewManager(unlockedDir, func() time.Time { return time.Unix(now, 0) })
		if err != nil {
			t.Fatal(err)
		}
		ua := New(&state.AgentConfig{Zone: zone}, nil)
		ua.Dir = unlockedDir
		ua.PenLockMgr = unlockedMgr
		ua.Now = func() time.Time { return time.Unix(now, 0) }
		targetRaw := penlock.NodePublicBytes(key.NewNode().Public())
		targetHex := hex.EncodeToString(targetRaw[:])
		if _, st, err := ua.executeDashboardRejectNode(context.Background(), nil, nil, hc, DashboardRejectNodeReq{NodePubKeyHex: targetHex}); err == nil || st != http.StatusConflict {
			t.Fatalf("unlocked pen reject-node: status=%d err=%v, want 409", st, err)
		}

		// 2. RevLogGap fails closed 409.
		a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		revGapEntry, err := penlock.SignRevocationEntry(edPriv, penlock.RevocationEntry{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  sid[:],
			Seq:         2, // gap: Seq 1 missing
			PrevHash:    bytes.Repeat([]byte{0xcd}, penlock.HashSize),
			KeyAddedAUM: genHash[:],
			IssuedAt:    now - 10,
			Revocations: []penlock.RevocationTarget{{
				TargetType: penlock.RevTargetSite,
				FQDN:       "other." + zone,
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
		lc := newInitTestTKAClient(tlPriv)
		lc.enabled = true
		if _, st, err := a.executeDashboardRejectNode(context.Background(), lc, nil, hc, DashboardRejectNodeReq{NodePubKeyHex: targetHex}); err == nil || st != http.StatusConflict {
			t.Fatalf("revlog gap reject-node: status=%d err=%v, want 409", st, err)
		}
		if deleteCalls.Load() != 0 {
			t.Fatalf("fail-closed reject-node made %d DELETE calls, want 0", deleteCalls.Load())
		}
	})
}

func TestDashboardOverview_SharesOnlyServers(t *testing.T) {
	t.Parallel()
	zone := "sharesonly.pens.example.test"
	now := int64(1_760_000_000)

	t.Run("pen_lock_enabled_shares_only_servers_and_security_guards", func(t *testing.T) {
		a, tlPriv, edPriv, keyID, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		ownerUID := uuid.Must(uuid.NewV7()).String()
		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)

		consoleSrvNP := key.NewNode().Public()
		consoleSrvRaw := penlock.NodePublicBytes(consoleSrvNP)
		sharesOnlyNP := key.NewNode().Public()
		sharesOnlyRaw := penlock.NodePublicBytes(sharesOnlyNP)
		sharesOnlyHex := hex.EncodeToString(sharesOnlyRaw[:])
		prodNoKeyNP := key.NewNode().Public()
		prodNoKeyRaw := penlock.NodePublicBytes(prodNoKeyNP)
		prodNoKeyHex := hex.EncodeToString(prodNoKeyRaw[:])
		pendSrvNP := key.NewNode().Public()
		l2FilteredNP := key.NewNode().Public()
		l2FilteredRaw := penlock.NodePublicBytes(l2FilteredNP)
		injectedSrvNP := key.NewNode().Public()
		removedGhostNP := key.NewNode().Public()
		removedGhostRaw := penlock.NodePublicBytes(removedGhostNP)
		revokedSrvNP := key.NewNode().Public()
		revokedSrvRaw := penlock.NodePublicBytes(revokedSrvNP)

		for _, raw := range [][]byte{
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, selfRaw, ownerUID, "alice", penlock.KindPersonal, "alice-laptop", now-100, now+3600),
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, consoleSrvRaw, ownerUID, "alice", penlock.KindServer, "desktop-console", now-100, now+3600),
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, sharesOnlyRaw, ownerUID, "alice", penlock.KindServer, "backup-nas", now-100, now+3600),
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, prodNoKeyRaw, ownerUID, "alice", penlock.KindServer, "mac-mini", now-100, now+3600),
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, l2FilteredRaw, ownerUID, "alice", penlock.KindServer, "filtered-nas", now-100, now+3600),
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, removedGhostRaw, ownerUID, "alice", penlock.KindServer, "removed-ghost", now-100, now+3600),
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, revokedSrvRaw, ownerUID, "alice", penlock.KindServer, "revoked-nas", now-100, now+3600),
		} {
			if err := a.PenLockMgr.MergeLocalDeviceAttestation(raw); err != nil {
				t.Fatalf("MergeLocalDeviceAttestation: %v", err)
			}
		}

		con1FQDN := "con1." + zone
		if err := a.PenLockMgr.MergeLocalSiteAttestation(
			signTestSiteAtt(t, edPriv, zone, sid, genHash, con1FQDN, consoleSrvRaw[:], ownerUID, 1, now-50, now+3600),
		); err != nil {
			t.Fatalf("MergeLocalSiteAttestation: %v", err)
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

		lc := &dashboardTestTKAClient{
			initTestTKAClient: newInitTestTKAClient(tlPriv),
			filteredPeers: []*ipnstate.TKAPeer{
				{Name: "pend-nas.nodes." + zone, NodeKey: pendSrvNP},
				{Name: "filtered-nas.nodes." + zone, NodeKey: l2FilteredNP},
			},
		}
		lc.enabled = true

		st := &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true, HostName: "alice-laptop"},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				consoleSrvNP: {PublicKey: consoleSrvNP, Online: true, HostName: "desktop-console"},
				sharesOnlyNP: {PublicKey: sharesOnlyNP, Online: true, HostName: "backup-nas"},
				prodNoKeyNP: {
					PublicKey:    prodNoKeyNP,
					Online:       true,
					HostName:     "mac-mini",
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.13")},
				},
			},
		}

		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{
					"member":{"id":1,"uid":"`+ownerUID+`","handle":"alice","role":"owner","status":"active"},
					"this_device":{"id":1,"kind":"personal","name":"alice-laptop"},
					"is_admin":true,"is_owner":true
				}`), nil
			case "/api/directory":
				body, _ := json.Marshal([]dashboardDirectoryEntry{
					{Name: con1FQDN, ShortName: "con1", Member: "alice", Note: "Machine console", Private: true, Unlisted: true, PenOnly: true, Online: boolPtr(true), CanManage: true, RemoveDeviceID: int64Ptr(11)},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			case "/api/admin/devices":
				body, _ := json.Marshal([]dashboardDeviceAPIResp{
					{ID: 1, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindPersonal, Name: "alice-laptop", NodeKey: selfNP.String(), Online: boolPtr(true)},
					{ID: 11, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "desktop-console", NodeKey: consoleSrvNP.String(), Online: boolPtr(true)},
					{ID: 12, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "backup-nas", NodeKey: sharesOnlyNP.String(), Online: boolPtr(true), LastSeen: "2026-12-10T11:00:00Z"},
					// Production registrar omits node_key (json:"-"); resolves via IPv4 / short name.
					{ID: 13, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "mac-mini", IPv4: "100.64.0.13"},
					{ID: 14, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "pend-nas", NodeKey: pendSrvNP.String(), Online: boolPtr(true)},
					{ID: 15, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "filtered-nas", NodeKey: l2FilteredNP.String(), Online: boolPtr(true)},
					// Control-injected unverified server (NOT in PinState) — MUST NOT appear in machines!
					{ID: 16, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "evil-injected", NodeKey: injectedSrvNP.String(), Online: boolPtr(true)},
					// Revoked server still returned by control — MUST NOT appear in machines!
					{ID: 17, Member: "alice", MemberUID: ownerUID, Kind: penlock.KindServer, Name: "revoked-nas", NodeKey: revokedSrvNP.String(), Online: boolPtr(true)},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			case "/api/admin/members":
				body, _ := json.Marshal([]dashboardMemberAPIResp{
					{ID: 1, UID: ownerUID, Handle: "alice", Role: "owner", Status: "active"},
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

		// Expect exactly 3 machines in deterministic order:
		// [0] console-backed desktop-console (SharesOnly=false, not duplicated)
		// [1] shares-only backup-nas (SharesOnly=true)
		// [2] shares-only mac-mini (SharesOnly=true, resolved without node_key)
		if len(out.Machines) != 3 {
			t.Fatalf("len(machines) = %d (%+v), want 3", len(out.Machines), out.Machines)
		}
		m0 := out.Machines[0]
		if m0.SharesOnly || m0.ConsoleFQDN != con1FQDN || m0.DisplayName != "desktop-console" || !m0.Approved {
			t.Fatalf("machines[0] = %+v, want console-backed desktop-console", m0)
		}
		m1 := out.Machines[1]
		if !m1.SharesOnly || m1.ConsoleFQDN != "" || m1.ShortName != "" || !m1.Approved || m1.NeedsSiteApproval ||
			m1.DisplayName != "backup-nas" || m1.DeviceName != "backup-nas" || m1.Member != "alice" ||
			m1.NodePubKeyHex != sharesOnlyHex || !m1.Online || m1.LastSeen != "2026-12-10T11:00:00Z" ||
			!m1.CanManage || m1.RemoveDeviceID == nil || *m1.RemoveDeviceID != 12 {
			t.Fatalf("machines[1] = %+v, want shares-only backup-nas (id=12)", m1)
		}
		m2 := out.Machines[2]
		if !m2.SharesOnly || m2.ConsoleFQDN != "" || !m2.Approved || m2.NeedsSiteApproval ||
			m2.DisplayName != "mac-mini" || m2.NodePubKeyHex != prodNoKeyHex || !m2.Online ||
			!m2.CanManage || m2.RemoveDeviceID == nil || *m2.RemoveDeviceID != 13 {
			t.Fatalf("machines[2] = %+v, want shares-only mac-mini (id=13, resolved without node_key)", m2)
		}
	})

	t.Run("pen_lock_enabled_member_and_admin_can_manage_rules", func(t *testing.T) {
		a, tlPriv, edPriv, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		a.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate()) // non-owner local key
		aliceUID := uuid.Must(uuid.NewV7()).String()
		bobUID := uuid.Must(uuid.NewV7()).String()
		carolUID := uuid.Must(uuid.NewV7()).String()

		aliceSrvNP := key.NewNode().Public()
		aliceSrvRaw := penlock.NodePublicBytes(aliceSrvNP)
		bobSrvNP := key.NewNode().Public()
		bobSrvRaw := penlock.NodePublicBytes(bobSrvNP)
		carolSrvNP := key.NewNode().Public()
		carolSrvRaw := penlock.NodePublicBytes(carolSrvNP)

		for _, raw := range [][]byte{
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, aliceSrvRaw, aliceUID, "alice", penlock.KindServer, "alice-nas", now-100, now+3600),
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, bobSrvRaw, bobUID, "bob", penlock.KindServer, "bob-nas", now-100, now+3600),
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, carolSrvRaw, carolUID, "carol", penlock.KindServer, "carol-nas", now-100, now+3600),
		} {
			if err := a.PenLockMgr.MergeLocalDeviceAttestation(raw); err != nil {
				t.Fatalf("MergeLocalDeviceAttestation: %v", err)
			}
		}

		lc := newInitTestTKAClient(tlPriv)
		lc.enabled = true
		st := &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: key.NewNode().Public(), Online: true},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				aliceSrvNP: {PublicKey: aliceSrvNP, Online: true, HostName: "alice-nas"},
				bobSrvNP:   {PublicKey: bobSrvNP, Online: true, HostName: "bob-nas"},
			},
		}

		// 1. Regular member Bob manages bob-nas (from /api/me, no node_key), cannot manage alice-nas (from st.Peer).
		bobHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{
					"member":{"id":2,"uid":"`+bobUID+`","handle":"bob","role":"member","status":"active"},
					"this_device":{"id":5,"kind":"personal","name":"bob-laptop"},
					"devices":[
						{"id":5,"member":"bob","kind":"personal","name":"bob-laptop"},
						{"id":21,"member":"bob","kind":"server","name":"bob-nas","online":true}
					],
					"is_admin":false,"is_owner":false
				}`), nil
			case "/api/directory":
				return jsonResp(http.StatusOK, `[]`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}
		bobOut, status, err := a.executeDashboardOverview(context.Background(), lc, func(context.Context) (*ipnstate.Status, error) { return st, nil }, bobHC)
		if err != nil || status != http.StatusOK {
			t.Fatalf("bob overview: status=%d err=%v", status, err)
		}
		if len(bobOut.Machines) != 2 {
			t.Fatalf("bob len(machines) = %d (%+v), want 2", len(bobOut.Machines), bobOut.Machines)
		}
		if bobOut.Machines[0].DisplayName != "alice-nas" || bobOut.Machines[0].CanManage || bobOut.Machines[0].RemoveDeviceID != nil || !bobOut.Machines[0].SharesOnly {
			t.Fatalf("bob view of alice-nas = %+v, want shares_only can_manage=false remove_device_id=nil", bobOut.Machines[0])
		}
		if bobOut.Machines[1].DisplayName != "bob-nas" || !bobOut.Machines[1].CanManage || bobOut.Machines[1].RemoveDeviceID == nil || *bobOut.Machines[1].RemoveDeviceID != 21 || !bobOut.Machines[1].SharesOnly {
			t.Fatalf("bob view of bob-nas = %+v, want shares_only can_manage=true remove_device_id=21", bobOut.Machines[1])
		}

		// 2. Admin Carol manages bob-nas (member) and carol-nas (self), but NOT alice-nas (owner).
		carolHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{
					"member":{"id":3,"uid":"`+carolUID+`","handle":"carol","role":"admin","status":"active"},
					"this_device":{"id":6,"kind":"personal","name":"carol-laptop"},
					"is_admin":true,"is_owner":false
				}`), nil
			case "/api/directory":
				return jsonResp(http.StatusOK, `[]`), nil
			case "/api/admin/devices":
				body, _ := json.Marshal([]dashboardDeviceAPIResp{
					{ID: 20, Member: "alice", MemberUID: aliceUID, Kind: penlock.KindServer, Name: "alice-nas", NodeKey: aliceSrvNP.String(), Online: boolPtr(true)},
					{ID: 21, Member: "bob", MemberUID: bobUID, Kind: penlock.KindServer, Name: "bob-nas", NodeKey: bobSrvNP.String(), Online: boolPtr(true)},
					{ID: 22, Member: "carol", MemberUID: carolUID, Kind: penlock.KindServer, Name: "carol-nas", NodeKey: carolSrvNP.String(), Online: boolPtr(false)},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			case "/api/admin/members":
				body, _ := json.Marshal([]dashboardMemberAPIResp{
					{ID: 1, UID: aliceUID, Handle: "alice", Role: "owner", Status: "active"},
					{ID: 2, UID: bobUID, Handle: "bob", Role: "member", Status: "active"},
					{ID: 3, UID: carolUID, Handle: "carol", Role: "admin", Status: "active"},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}
		carolOut, status, err := a.executeDashboardOverview(context.Background(), lc, func(context.Context) (*ipnstate.Status, error) { return st, nil }, carolHC)
		if err != nil || status != http.StatusOK {
			t.Fatalf("carol overview: status=%d err=%v", status, err)
		}
		if len(carolOut.Machines) != 3 {
			t.Fatalf("carol len(machines) = %d (%+v), want 3", len(carolOut.Machines), carolOut.Machines)
		}
		if carolOut.Machines[0].DisplayName != "alice-nas" || carolOut.Machines[0].CanManage || carolOut.Machines[0].RemoveDeviceID != nil {
			t.Fatalf("admin view of owner server = %+v, want can_manage=false", carolOut.Machines[0])
		}
		if carolOut.Machines[1].DisplayName != "bob-nas" || !carolOut.Machines[1].CanManage || carolOut.Machines[1].RemoveDeviceID == nil || *carolOut.Machines[1].RemoveDeviceID != 21 {
			t.Fatalf("admin view of member server = %+v, want can_manage=true id=21", carolOut.Machines[1])
		}
		if carolOut.Machines[2].DisplayName != "carol-nas" || !carolOut.Machines[2].CanManage || carolOut.Machines[2].RemoveDeviceID == nil || *carolOut.Machines[2].RemoveDeviceID != 22 {
			t.Fatalf("admin view of own server = %+v, want can_manage=true id=22", carolOut.Machines[2])
		}
	})

	t.Run("unlocked_pen_shares_only_and_console_dedup", func(t *testing.T) {
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, func() time.Time { return time.Unix(now, 0) })
		if err != nil {
			t.Fatal(err)
		}
		a := New(&state.AgentConfig{Zone: zone, LoginServer: "https://demo.gate.example.test"}, nil)
		a.Dir = dir
		a.PenLockMgr = mgr
		a.Now = func() time.Time { return time.Unix(now, 0) }
		removedAt := now - 50

		con1FQDN := "con1." + zone
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{"member":{"id":1,"handle":"alice","role":"owner"},"this_device":{"id":1,"kind":"personal","name":"alice-laptop"},"is_admin":true,"is_owner":true}`), nil
			case "/api/directory":
				body, _ := json.Marshal([]dashboardDirectoryEntry{
					{Name: con1FQDN, ShortName: "con1", Member: "alice", Note: "Primary Box", Unlisted: true, PenOnly: true, Online: boolPtr(true), CanManage: true, RemoveDeviceID: int64Ptr(31)},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			case "/api/admin/devices":
				body, _ := json.Marshal([]dashboardDeviceAPIResp{
					{ID: 31, Member: "alice", Kind: penlock.KindServer, Name: "primary-box", Online: boolPtr(true)},
					{ID: 32, Member: "alice", Kind: penlock.KindServer, Name: "secondary-nas", Online: boolPtr(false), LastSeen: "2026-12-10T10:00:00Z"},
					{ID: 33, Member: "alice", Kind: penlock.KindServer, Name: "removed-nas", RemovedAt: &removedAt},
					{ID: 34, Member: "alice", Kind: penlock.KindPersonal, Name: "alice-laptop", Online: boolPtr(true)},
				})
				return jsonResp(http.StatusOK, string(body)), nil
			case "/api/admin/members":
				return jsonResp(http.StatusOK, `[]`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}

		out, status, err := a.executeDashboardOverview(context.Background(), nil, nil, hc)
		if err != nil || status != http.StatusOK || out == nil {
			t.Fatalf("unlocked overview: status=%d err=%v", status, err)
		}
		if len(out.Machines) != 2 {
			t.Fatalf("len(machines) = %d (%+v), want 2", len(out.Machines), out.Machines)
		}
		if out.Machines[0].SharesOnly || out.Machines[0].ConsoleFQDN != con1FQDN || out.Machines[0].DisplayName != "Primary Box" {
			t.Fatalf("machines[0] = %+v, want console-backed Primary Box", out.Machines[0])
		}
		m1 := out.Machines[1]
		if !m1.SharesOnly || m1.ConsoleFQDN != "" || m1.ShortName != "" || !m1.Approved || m1.NeedsSiteApproval ||
			m1.DisplayName != "secondary-nas" || m1.Online || m1.LastSeen != "2026-12-10T10:00:00Z" ||
			!m1.CanManage || m1.RemoveDeviceID == nil || *m1.RemoveDeviceID != 32 {
			t.Fatalf("machines[1] = %+v, want shares-only secondary-nas (id=32)", m1)
		}
	})
}

func TestDashboardOverviewScopeMeAndIPCGuards(t *testing.T) {
	t.Parallel()
	zone := "scope-me.pens.example.test"
	now := int64(1_760_000_000)

	t.Run("ipc_auth_origin_browser_404_and_scope_validation", func(t *testing.T) {
		dir := t.TempDir()
		tok, err := state.WriteStatusToken(dir)
		if err != nil {
			t.Fatal(err)
		}
		nowTime := time.Unix(now, 0).UTC()
		mgr, err := penlockrt.NewManager(dir, func() time.Time { return nowTime })
		if err != nil {
			t.Fatal(err)
		}
		pin, _ := makeLockedPinState(t, zone, now-60)
		if err := mgr.SetPinState(pin); err != nil {
			t.Fatal(err)
		}

		cfg := &state.AgentConfig{Zone: zone, ProxyAddr: "127.0.0.1:21529"}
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

		// 1. Browser proxy listener MUST return 404 for ?scope=me and ?scope=identity.
		for _, path := range []string{
			"/pen-lock/dashboard/overview?scope=me",
			"/pen-lock/dashboard/overview?scope=identity",
		} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Host = cfg.ProxyAddr
			rec := httptest.NewRecorder()
			a.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("browser proxy %s = %d, want 404", path, rec.Code)
			}
		}

		// 2. Unauthenticated ?scope=me on IPC -> 401.
		reqNoAuth := httptest.NewRequest(http.MethodGet, "/pen-lock/dashboard/overview?scope=me", nil)
		recNoAuth := httptest.NewRecorder()
		ipcHandler.ServeHTTP(recNoAuth, reqNoAuth)
		if recNoAuth.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated ?scope=me = %d, want 401", recNoAuth.Code)
		}

		// 3. Cross-origin Origin header on IPC -> 403.
		reqCORS := httptest.NewRequest(http.MethodGet, "/pen-lock/dashboard/overview?scope=me", nil)
		reqCORS.Header.Set("Origin", "https://evil.example.test")
		recCORS := httptest.NewRecorder()
		ipcHandler.ServeHTTP(recCORS, reqCORS)
		if recCORS.Code != http.StatusForbidden {
			t.Fatalf("cross-origin ?scope=me = %d, want 403", recCORS.Code)
		}

		// 4. Query-string tampering (HMAC computed without ?scope=me) MUST fail closed with 401.
		nTamper, _ := state.GenerateHexToken(16)
		reqTamper := httptest.NewRequest(http.MethodGet, "/pen-lock/dashboard/overview?scope=me", nil)
		reqTamper.Header.Set("X-Hogman-Challenge", nTamper)
		reqTamper.Header.Set("X-Hogman-Client-Proof", computePenLockIPCClientProof(tok, nTamper, zone, http.MethodGet, "/pen-lock/dashboard/overview", nil))
		recTamper := httptest.NewRecorder()
		ipcHandler.ServeHTTP(recTamper, reqTamper)
		if recTamper.Code != http.StatusUnauthorized {
			t.Fatalf("query-tampered ?scope=me = %d, want 401", recTamper.Code)
		}

		// 5. Authenticated CallPenLockRPC over Unix socket with ?scope=me reaches handler
		//    (and verifies mutual HMAC proof on response, returning 503 with nil mesh node).
		err = CallPenLockRPC(context.Background(), dir, cfg, http.MethodGet, "/pen-lock/dashboard/overview?scope=me", nil, &DashboardOverviewIdentityDTO{})
		var rpcErr *PenLockRPCError
		if !errors.As(err, &rpcErr) || rpcErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("CallPenLockRPC(?scope=me) with nil node = (%T) %v, want *PenLockRPCError 503", err, err)
		}

		// 6. Invalid or duplicate ?scope values fail closed with 400.
		a.Node = &tsnet.Server{}
		for _, badPath := range []string{
			"/pen-lock/dashboard/overview?scope=bogus",
			"/pen-lock/dashboard/overview?scope=me&scope=full",
		} {
			err = CallPenLockRPC(context.Background(), dir, cfg, http.MethodGet, badPath, nil, &DashboardOverviewIdentityDTO{})
			var badErr *PenLockRPCError
			if !errors.As(err, &badErr) || badErr.Status != http.StatusBadRequest {
				t.Fatalf("CallPenLockRPC(%s) = (%T) %v, want *PenLockRPCError 400", badPath, err, err)
			}
		}

		// 7. Happy-path 200 OK CallPenLockRPC over Unix socket for ?scope=me decodes DashboardOverviewIdentityDTO.
		if runtime.GOOS != "windows" {
			sockRoot, err := os.MkdirTemp("/tmp", "hgs-*")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(sockRoot) })
			rpcTok, err := state.WriteStatusToken(sockRoot)
			if err != nil {
				t.Fatal(err)
			}
			sockPath := filepath.Join(sockRoot, "p.sock")
			ln, err := listenUnixPrivate(sockPath)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			if err := os.WriteFile(filepath.Join(sockRoot, PenLockIPCAddrFilename), []byte("unix:"+sockPath+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			okSrv := &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					n := strings.TrimSpace(r.Header.Get("X-Hogman-Challenge"))
					gotClient := strings.TrimSpace(r.Header.Get("X-Hogman-Client-Proof"))
					wantClient := computePenLockIPCClientProof(rpcTok, n, zone, r.Method, r.URL.RequestURI(), body)
					if gotClient != wantClient {
						http.Error(w, "unauthorized", http.StatusUnauthorized)
						return
					}
					w.Header().Set("X-Hogman-Proof", computePenLockIPCServerProof(rpcTok, n, zone, r.Method, r.URL.RequestURI(), body))
					writePenLockRPCJSON(w, http.StatusOK, DashboardOverviewIdentityDTO{
						Pen:          DashboardPenDTO{Zone: zone, ShortName: "scope-me", PenLockEnabled: true},
						Me:           DashboardMeDTO{Handle: "alice", Role: "owner", IsOwner: true, IsAdmin: true},
						PenLock:      DashboardPenLockSummaryDTO{Enabled: true},
						PendingCount: 3,
					})
				}),
			}
			go func() { _ = okSrv.Serve(ln) }()
			defer okSrv.Close()

			var got DashboardOverviewIdentityDTO
			if err := CallPenLockRPC(context.Background(), sockRoot, cfg, http.MethodGet, "/pen-lock/dashboard/overview?scope=me", nil, &got); err != nil {
				t.Fatalf("CallPenLockRPC(?scope=me) 200 OK: %v", err)
			}
			if got.Me.Handle != "alice" || got.Me.Role != "owner" || !got.PenLock.Enabled || got.PendingCount != 3 {
				t.Fatalf("unexpected decoded identity DTO: %+v", got)
			}
		}
	})

	t.Run("locked_owner_skips_heavy_endpoints_and_counts_local_pending", func(t *testing.T) {
		a, tlPriv, edPriv, keyID, sid, genHash, corePub := newLockedOwnerAgentFixture(t, zone, now)
		a.StatusToken = "super-secret-ipc-token-do-not-leak"
		a.Cfg.ProxyAddr = "127.0.0.1:21530"
		a.Cfg.LoginServer = "https://scope-me.gate.example.test"

		ownerUID := uuid.Must(uuid.NewV7()).String()
		selfNP := key.NewNode().Public()
		selfRaw := penlock.NodePublicBytes(selfNP)
		verifiedSrvNP := key.NewNode().Public()
		verifiedSrvRaw := penlock.NodePublicBytes(verifiedSrvNP)
		pendFilteredNP := key.NewNode().Public()
		pendMeDevNP := key.NewNode().Public()
		revokedNP := key.NewNode().Public()
		revokedRaw := penlock.NodePublicBytes(revokedNP)

		for _, raw := range [][]byte{
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, selfRaw, ownerUID, "alice", penlock.KindPersonal, "alice-laptop", now-100, now+3600),
			signTestDeviceAtt(t, edPriv, zone, sid, genHash, verifiedSrvRaw, ownerUID, "alice", penlock.KindServer, "desktop-1", now-100, now+3600),
		} {
			if err := a.PenLockMgr.MergeLocalDeviceAttestation(raw); err != nil {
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
			IssuedAt:    now - 10,
			Revocations: []penlock.RevocationTarget{{
				TargetType: penlock.RevTargetNodePubKey,
				PubKey:     revokedRaw[:],
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := a.PenLockMgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
			t.Fatal(err)
		}

		coreNP, _, _ := parseNodeKeyCandidate(hex.EncodeToString(corePub[:]))
		lc := &dashboardTestTKAClient{
			initTestTKAClient: newInitTestTKAClient(tlPriv),
			filteredPeers: []*ipnstate.TKAPeer{
				{Name: "bob-phone.nodes." + zone, NodeKey: pendFilteredNP},
				{Name: "core.nodes." + zone, NodeKey: coreNP},
				{Name: "revoked.nodes." + zone, NodeKey: revokedNP},
			},
		}
		lc.enabled = true
		st := &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true, HostName: "alice-laptop"},
		}

		var nonMeCalls atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/api/me" {
				nonMeCalls.Add(1)
				return jsonResp(http.StatusInternalServerError, `{"error":"scope=me must not call `+r.URL.Path+`"}`), nil
			}
			return jsonResp(http.StatusOK, `{
				"member":{"id":1,"uid":"`+ownerUID+`","handle":"alice","role":"owner","status":"active"},
				"this_device":{"id":1,"kind":"personal","name":"alice-laptop","node_key":"`+selfNP.String()+`"},
				"devices":[
					{"id":1,"member":"alice","kind":"personal","name":"alice-laptop","node_key":"`+selfNP.String()+`"},
					{"id":2,"member":"alice","kind":"server","name":"desktop-1","node_key":"`+verifiedSrvNP.String()+`"},
					{"id":3,"member":"alice","kind":"personal","name":"alice-tablet","node_key":"`+pendMeDevNP.String()+`"}
				],
				"is_admin":true,"is_owner":true
			}`), nil
		})}

		out, status, err := a.executeDashboardOverviewIdentity(context.Background(), lc, func(context.Context) (*ipnstate.Status, error) { return st, nil }, hc)
		if err != nil || status != http.StatusOK || out == nil {
			t.Fatalf("executeDashboardOverviewIdentity: status=%d err=%v out=%+v", status, err, out)
		}
		if nonMeCalls.Load() != 0 {
			t.Fatalf("scope=me called %d non-/api/me endpoints, want 0", nonMeCalls.Load())
		}
		if out.Pen.Zone != zone || !out.PenLock.Enabled || out.PenLock.GenesisAUMHash == "" {
			t.Fatalf("unexpected pen/pen_lock: pen=%+v pen_lock=%+v", out.Pen, out.PenLock)
		}
		if out.Me.Handle != "alice" || out.Me.Role != "owner" || out.Me.MemberUID != ownerUID ||
			!out.Me.IsOwner || !out.Me.IsAdmin || !out.Me.CanSignPenLock {
			t.Fatalf("unexpected me: %+v", out.Me)
		}
		// Expect exactly 2 pending: pendFilteredNP (from TKA FilteredPeers) + pendMeDevNP (from /api/me devices).
		// Self, core, revoked, and verifiedSrvNP MUST be excluded.
		if out.PendingCount != 2 {
			t.Fatalf("PendingCount = %d, want 2", out.PendingCount)
		}
		rawJSON, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		sJSON := string(rawJSON)
		if strings.Contains(sJSON, a.StatusToken) || strings.Contains(sJSON, `"members"`) || strings.Contains(sJSON, `"devices"`) || strings.Contains(sJSON, `"sites"`) {
			t.Fatalf("scope=me JSON leaked unexpected fields or secret: %s", sJSON)
		}
	})

	t.Run("regular_member_and_unlocked_pen", func(t *testing.T) {
		dir := t.TempDir()
		mgr, err := penlockrt.NewManager(dir, func() time.Time { return time.Unix(now, 0) })
		if err != nil {
			t.Fatal(err)
		}
		a := New(&state.AgentConfig{Zone: zone, LoginServer: "https://scope-me.gate.example.test"}, nil)
		a.Dir = dir
		a.PenLockMgr = mgr
		a.Now = func() time.Time { return time.Unix(now, 0) }

		var nonMeCalls atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/api/me" {
				nonMeCalls.Add(1)
				return jsonResp(http.StatusForbidden, `{"error":"forbidden"}`), nil
			}
			return jsonResp(http.StatusOK, `{
				"member":{"id":9,"uid":"uid-carol","handle":"carol","role":"member","status":"active"},
				"is_admin":false,"is_owner":false
			}`), nil
		})}

		out, status, err := a.executeDashboardOverviewIdentity(context.Background(), nil, nil, hc)
		if err != nil || status != http.StatusOK || out == nil {
			t.Fatalf("unlocked member scope=me: status=%d err=%v", status, err)
		}
		if nonMeCalls.Load() != 0 {
			t.Fatalf("unlocked member scope=me called %d non-/api/me endpoints, want 0", nonMeCalls.Load())
		}
		if out.PenLock.Enabled || out.PendingCount != 0 {
			t.Fatalf("expected pen_lock.enabled=false pending_count=0, got pen_lock=%+v pending=%d", out.PenLock, out.PendingCount)
		}
		if out.Me.Handle != "carol" || out.Me.Role != "member" || out.Me.MemberUID != "uid-carol" || out.Me.IsAdmin || out.Me.IsOwner || out.Me.CanSignPenLock {
			t.Fatalf("unexpected unlocked member me: %+v", out.Me)
		}
	})
}

func TestDashboardAddDevice_PenLockToken(t *testing.T) {
	t.Parallel()
	zone := "adddev-locked.pens.example.test"
	now := int64(1_760_000_000)

	t.Run("penlock_returns_genesis_pinned_token_and_empty_join_link", func(t *testing.T) {
		t.Parallel()
		a, _, _, _, _, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		a.Cfg.LoginServer = "https://adddev-locked.gate.example.test"

		var gotMethod, gotPath string
		var gotBody map[string]any
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotMethod = r.Method
			gotPath = r.URL.Path
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			return jsonResp(http.StatusCreated, `{
				"id":12,
				"code":"k7m4-p9x2-q3w8",
				"join_link":"https://evil.example.test/should-be-ignored",
				"expires_at":1760003600
			}`), nil
		})}

		resp, status, err := a.executeDashboardAddDevice(context.Background(), hc)
		if err != nil || status != http.StatusOK || resp == nil {
			t.Fatalf("Pen Lock add-device failed: status=%d err=%v", status, err)
		}
		if gotMethod != http.MethodPost || gotPath != "/api/devices" || len(gotBody) != 1 || gotBody["kind"] != penlock.KindPersonal {
			t.Fatalf("unexpected upstream call: %s %s body=%+v", gotMethod, gotPath, gotBody)
		}
		if !resp.OK || resp.JoinLink != "" || resp.Token == "" || resp.ShortJoin != resp.Token ||
			resp.Code != "k7m4-p9x2-q3w8" || resp.ExpiresAt != 1760003600 || resp.ValidUntil != "2025-10-09T09:53:20Z" {
			t.Fatalf("unexpected Pen Lock add-device response: %+v", resp)
		}
		tok, err := penlock.ParseJoinToken(resp.Token)
		if err != nil {
			t.Fatalf("ParseJoinToken(%q): %v", resp.Token, err)
		}
		if tok.HasSeed() || tok.Code != "k7m4-p9x2-q3w8" || tok.GenesisAUMHash != genHash {
			t.Fatalf("parsed token mismatch: %+v (want genesis=%x, HasSeed=false)", tok, genHash)
		}
	})

	t.Run("penlock_fails_closed_if_control_returns_empty_code", func(t *testing.T) {
		t.Parallel()
		a, _, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return jsonResp(http.StatusCreated, `{"id":12,"code":"","expires_at":1760003600}`), nil
		})}
		if resp, status, err := a.executeDashboardAddDevice(context.Background(), hc); err == nil || status != http.StatusBadGateway || resp != nil {
			t.Fatalf("empty code: resp=%+v status=%d err=%v, want 502", resp, status, err)
		}
	})

	t.Run("penlock_fails_closed_when_snapshots_unavailable", func(t *testing.T) {
		t.Parallel()
		a, tlPriv, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		// Trigger a lock-pin violation (TKA unexpectedly disabled) so Snapshots fails closed BEFORE calling control!
		disabledLC := newInitTestTKAClient(tlPriv)
		disabledLC.enabled = false
		_ = a.PenLockMgr.CheckLockPin(context.Background(), disabledLC, nil)
		var called atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			called.Add(1)
			return jsonResp(http.StatusCreated, `{"code":"abc"}`), nil
		})}
		if resp, status, err := a.executeDashboardAddDevice(context.Background(), hc); err == nil || status != http.StatusConflict || resp != nil {
			t.Fatalf("unhealthy pin: resp=%+v status=%d err=%v, want 409", resp, status, err)
		}
		if called.Load() != 0 {
			t.Fatalf("must fail closed before calling control /api/devices (called %d times)", called.Load())
		}
	})
}

func TestDashboardOverview_DelegatedMemberApprovalGating(t *testing.T) {
	t.Parallel()
	zone := "member-gating.pens.example.test"
	now := int64(1_760_000_000)

	setupDelegatedMember := func(t *testing.T, withCreds bool) (*Agent, key.TLPrivate, string, key.NodePublic, key.NodePublic, key.NodePublic, *dashboardTestTKAClient, func(context.Context) (*ipnstate.Status, error), *http.Client) {
		t.Helper()
		a, ownerTL, ownerEd, _, sid, genHash, _ := newLockedOwnerAgentFixture(t, zone, now)
		// Strip Owner key so this device is NOT an Owner signer.
		a.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())

		bobUID := uuid.Must(uuid.NewV7()).String()
		bobSelfNP := key.NewNode().Public()
		bobPendPhoneNP := key.NewNode().Public()
		bobPendSrvNP := key.NewNode().Public()
		otherPendSrvNP := key.NewNode().Public()

		if withCreds {
			bobPub, bobPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			_, sigCredRaw, err := penlock.SignCredentialNKS(ownerTL, bobPub)
			if err != nil {
				t.Fatal(err)
			}
			delRaw, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
				Version:      penlock.SchemaVersion,
				PenZone:      zone,
				TKAStateID:   sid[:],
				MemberID:     bobUID,
				Handle:       "bob",
				MemberPubKey: bobPub,
				AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
				TKAHead:      genHash[:],
				IssuedAt:     now - 60,
				ExpiresAt:    now + 30*86400,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := penlockrt.SaveMemberPrivateKey(a.Dir, bobPriv); err != nil {
				t.Fatal(err)
			}
			if err := penlockrt.SaveMemberSigCredential(a.Dir, sigCredRaw); err != nil {
				t.Fatal(err)
			}
			pin := a.PenLockMgr.PinStateSnapshot()
			if pin.MemberDelegations == nil {
				pin.MemberDelegations = map[string]string{}
			}
			pin.MemberDelegations[hex.EncodeToString(bobPub)] = base64.StdEncoding.EncodeToString(delRaw)
			if err := a.PenLockMgr.SetPinState(&pin); err != nil {
				t.Fatal(err)
			}
		}

		topConsoleFQDN := "c123456789ab." + zone
		lc := &dashboardTestTKAClient{
			initTestTKAClient: newInitTestTKAClient(ownerTL),
			filteredPeers: []*ipnstate.TKAPeer{
				{Name: "bob-pi.nodes." + zone, NodeKey: bobPendSrvNP},
				{Name: "carol-srv.nodes." + zone, NodeKey: otherPendSrvNP},
			},
		}
		lc.enabled = true
		lc.nodeKeySigned = true
		st := &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: bobSelfNP, Online: true, HostName: "bob-laptop"}}
		statusFn := func(context.Context) (*ipnstate.Status, error) { return st, nil }

		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasPrefix(r.URL.Path, "/api/admin/") {
				return jsonResp(http.StatusForbidden, `{"error":"forbidden"}`), nil
			}
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{
					"member":{"id":2,"uid":"`+bobUID+`","handle":"bob","role":"member","status":"active"},
					"this_device":{"id":5,"kind":"personal","name":"bob-laptop"},
					"devices":[
						{"id":5,"member_id":2,"member":"bob","member_uid":"`+bobUID+`","kind":"personal","name":"bob-laptop"},
						{"id":25,"member_id":2,"member":"bob","member_uid":"`+bobUID+`","kind":"server","name":"bob-pi"},
						{"id":26,"member_id":2,"member":"bob","member_uid":"`+bobUID+`","kind":"personal","name":"bob-phone","node_key":"`+bobPendPhoneNP.String()+`"}
					],
					"is_admin":false,"is_owner":false
				}`), nil
			case "/api/directory":
				return jsonResp(http.StatusOK, `[
					{"name":"`+topConsoleFQDN+`","short_name":"c123456789ab","member":"bob","note":"Machine console","unlisted":true,"pen_only":true,"can_manage":true,"remove_device_id":25}
				]`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}
		return a, ownerTL, bobUID, bobPendPhoneNP, bobPendSrvNP, otherPendSrvNP, lc, statusFn, hc
	}

	t.Run("delegated_member_main_device_can_approve_own_devices_without_owner_privileges_or_top_level_console", func(t *testing.T) {
		t.Parallel()
		a, _, bobUID, bobPendPhoneNP, bobPendSrvNP, otherPendSrvNP, lc, statusFn, hc := setupDelegatedMember(t, true)
		out, status, err := a.executeDashboardOverview(context.Background(), lc, statusFn, hc)
		if err != nil || status != http.StatusOK || out == nil {
			t.Fatalf("delegated member overview: status=%d err=%v", status, err)
		}
		if out.Me.CanSignPenLock {
			t.Fatalf("delegated member must keep CanSignPenLock=false, got %+v", out.Me)
		}
		if !out.Me.CanApproveOwnDevices {
			t.Fatalf("delegated member with valid creds must have CanApproveOwnDevices=true, got %+v", out.Me)
		}
		byHex := make(map[string]DashboardPendingApprovalDTO, len(out.PendingApprovals))
		for _, p := range out.PendingApprovals {
			byHex[p.NodePubKeyHex] = p
		}
		otherRaw := penlock.NodePublicBytes(otherPendSrvNP)
		if _, leaked := byHex[hex.EncodeToString(otherRaw[:])]; leaked {
			t.Fatalf("non-admin overview must NOT expose unrelated member's pending peer: %+v", out.PendingApprovals)
		}
		phoneRaw := penlock.NodePublicBytes(bobPendPhoneNP)
		phone, ok := byHex[hex.EncodeToString(phoneRaw[:])]
		if !ok || !phone.CanApprove || phone.Kind != penlock.KindPersonal || phone.MemberUID != bobUID || phone.Handle != "bob" {
			t.Fatalf("expected bob's pending personal device with CanApprove=true, got %+v (ok=%v)", phone, ok)
		}
		srvRaw := penlock.NodePublicBytes(bobPendSrvNP)
		srv, ok := byHex[hex.EncodeToString(srvRaw[:])]
		if !ok || !srv.CanApprove || srv.Kind != penlock.KindServer {
			t.Fatalf("expected bob's pending server with CanApprove=true, got %+v (ok=%v)", srv, ok)
		}
		if srv.ConsoleFQDN != "" || srv.ConsoleSiteSASCode != "" {
			t.Fatalf("non-owner delegated member must NOT receive top-level console_fqdn on pending server, got %+v", srv)
		}
		if len(out.Machines) != 0 {
			t.Fatalf("unapproved console of pending server must not appear in machines, got %+v", out.Machines)
		}
	})

	t.Run("secondary_member_device_without_member_creds_cannot_approve", func(t *testing.T) {
		t.Parallel()
		a, _, _, bobPendPhoneNP, bobPendSrvNP, _, lc, statusFn, hc := setupDelegatedMember(t, false)
		out, status, err := a.executeDashboardOverview(context.Background(), lc, statusFn, hc)
		if err != nil || status != http.StatusOK || out == nil {
			t.Fatalf("secondary member overview: status=%d err=%v", status, err)
		}
		if out.Me.CanSignPenLock || out.Me.CanApproveOwnDevices {
			t.Fatalf("secondary member device must have CanSignPenLock=false and CanApproveOwnDevices=false, got %+v", out.Me)
		}
		byHex := make(map[string]DashboardPendingApprovalDTO, len(out.PendingApprovals))
		for _, p := range out.PendingApprovals {
			byHex[p.NodePubKeyHex] = p
		}
		for _, np := range []key.NodePublic{bobPendPhoneNP, bobPendSrvNP} {
			r := penlock.NodePublicBytes(np)
			p, ok := byHex[hex.EncodeToString(r[:])]
			if !ok || p.CanApprove {
				t.Fatalf("secondary device must have CanApprove=false for %+v (ok=%v)", p, ok)
			}
		}
	})

	t.Run("owner_with_active_tka_key_sets_can_sign_and_can_approve_true_on_all_pending", func(t *testing.T) {
		t.Parallel()
		a, ownerTL, _, _, _, _, _ := newLockedOwnerAgentFixture(t, zone, now)
		aliceUID := uuid.Must(uuid.NewV7()).String()
		bobUID := uuid.Must(uuid.NewV7()).String()
		selfNP := key.NewNode().Public()
		bobSrvNP := key.NewNode().Public()
		bobPhoneNP := key.NewNode().Public()
		topConsoleFQDN := "c987654321ab." + zone

		lc := &dashboardTestTKAClient{
			initTestTKAClient: newInitTestTKAClient(ownerTL),
			filteredPeers:     []*ipnstate.TKAPeer{{Name: "bob-box.nodes." + zone, NodeKey: bobSrvNP}},
		}
		lc.enabled = true
		lc.nodeKeySigned = true
		st := &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: selfNP, Online: true}}
		hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/me":
				return jsonResp(http.StatusOK, `{"member":{"id":1,"uid":"`+aliceUID+`","handle":"alice","role":"owner"},"is_admin":true,"is_owner":true}`), nil
			case "/api/directory":
				return jsonResp(http.StatusOK, `[{"name":"`+topConsoleFQDN+`","short_name":"c987654321ab","member":"bob","note":"Machine console","unlisted":true,"pen_only":true,"can_manage":true,"remove_device_id":41}]`), nil
			case "/api/admin/devices":
				return jsonResp(http.StatusOK, `[
					{"id":41,"member":"bob","member_uid":"`+bobUID+`","kind":"server","name":"bob-box","node_key":"`+bobSrvNP.String()+`"},
					{"id":42,"member":"bob","member_uid":"`+bobUID+`","kind":"personal","name":"bob-phone","node_key":"`+bobPhoneNP.String()+`"}
				]`), nil
			case "/api/admin/members":
				return jsonResp(http.StatusOK, `[
					{"id":1,"uid":"`+aliceUID+`","handle":"alice","role":"owner","status":"active"},
					{"id":2,"uid":"`+bobUID+`","handle":"bob","role":"member","status":"active"}
				]`), nil
			default:
				return jsonResp(http.StatusNotFound, `{}`), nil
			}
		})}
		out, status, err := a.executeDashboardOverview(context.Background(), lc, func(context.Context) (*ipnstate.Status, error) { return st, nil }, hc)
		if err != nil || status != http.StatusOK || out == nil {
			t.Fatalf("owner overview: status=%d err=%v", status, err)
		}
		if !out.Me.CanSignPenLock || !out.Me.CanApproveOwnDevices {
			t.Fatalf("owner must have CanSignPenLock=true and CanApproveOwnDevices=true, got %+v", out.Me)
		}
		if len(out.PendingApprovals) != 2 {
			t.Fatalf("expected 2 pending approvals for owner, got %+v", out.PendingApprovals)
		}
		for _, p := range out.PendingApprovals {
			if !p.CanApprove {
				t.Fatalf("owner must have CanApprove=true for %+v", p)
			}
			if p.Kind == penlock.KindServer && p.ConsoleFQDN != topConsoleFQDN {
				t.Fatalf("owner should still receive top-level console_fqdn on pending server, got %+v", p)
			}
		}
	})
}

func TestDashboardCrossPenMachineSplitPlaneRPCs(t *testing.T) {
	t.Parallel()
	now := int64(1797264000)
	primaryZone := "alpha.pens.example.test"
	targetZone := "beta.pens.example.test"

	primaryAgent, _, primEdPriv, _, primSID, primGenHash, _ := newLockedOwnerAgentFixture(t, primaryZone, now)
	targetAgent, _, targEdPriv, _, targSID, targGenHash, _ := newLockedOwnerAgentFixture(t, targetZone, now)
	primOwnerUID := uuid.Must(uuid.NewV7()).String()
	targOwnerUID := uuid.Must(uuid.NewV7()).String()

	// Server A has distinct node keys on alpha (primary console) and beta (secondary shares-only).
	srvAlphaNP := key.NewNode().Public()
	srvAlphaRaw := penlock.NodePublicBytes(srvAlphaNP)
	srvBetaNP := key.NewNode().Public()
	srvBetaRaw := penlock.NodePublicBytes(srvBetaNP)
	srvBetaHex := hex.EncodeToString(srvBetaRaw[:])

	// Server B on beta (used for cross-server rebind/stop rejection tests).
	srvBOtherNP := key.NewNode().Public()
	srvBOtherRaw := penlock.NodePublicBytes(srvBOtherNP)
	srvBOtherHex := hex.EncodeToString(srvBOtherRaw[:])

	// Unapproved server on beta (no DeviceAttestation).
	unapprovedNP := key.NewNode().Public()
	unapprovedRaw := penlock.NodePublicBytes(unapprovedNP)
	unapprovedHex := hex.EncodeToString(unapprovedRaw[:])

	// Approved personal device on beta (not KindServer!).
	personalNP := key.NewNode().Public()
	personalRaw := penlock.NodePublicBytes(personalNP)
	personalHex := hex.EncodeToString(personalRaw[:])

	approvedConsole := "c123456789ab." + primaryZone
	if err := primaryAgent.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, primEdPriv, primaryZone, primSID, primGenHash, srvAlphaRaw, primOwnerUID, "alice", penlock.KindServer, "studio-box", now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	if err := primaryAgent.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, primEdPriv, primaryZone, primSID, primGenHash, approvedConsole, srvAlphaRaw[:], primOwnerUID, 1, now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}

	if err := targetAgent.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, targEdPriv, targetZone, targSID, targGenHash, srvBetaRaw, targOwnerUID, "alice", penlock.KindServer, "studio-box", now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	if err := targetAgent.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, targEdPriv, targetZone, targSID, targGenHash, srvBOtherRaw, targOwnerUID, "alice", penlock.KindServer, "other-box", now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	if err := targetAgent.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, targEdPriv, targetZone, targSID, targGenHash, personalRaw, targOwnerUID, "alice", penlock.KindPersonal, "phone", now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	// Pre-existing site on beta bound to Server B.
	otherServerSite := "billing." + targetZone
	if err := targetAgent.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, targEdPriv, targetZone, targSID, targGenHash, otherServerSite, srvBOtherRaw[:], targOwnerUID, 1, now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	existingPrivateBeta := "abcd1234ef56." + targetZone
	if err := targetAgent.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, targEdPriv, targetZone, targSID, targGenHash, existingPrivateBeta, srvBOtherRaw[:], targOwnerUID, 1, now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}

	var (
		gotCreateReq remoteConsoleShareCreateReq
		gotStopReq   remoteConsoleShareStopReq
	)
	primaryHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "home."+primaryZone && r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
			return jsonResp(http.StatusOK, `{}`), nil
		case r.URL.Host == "home."+primaryZone && r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		case r.URL.Host == approvedConsole && r.Method == http.MethodPost && r.URL.Path == "/api/shares":
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			var cr remoteConsoleShareCreateReq
			if err := dec.Decode(&cr); err != nil {
				return jsonResp(http.StatusBadRequest, `{"ok":false,"error":"bad body"}`), nil
			}
			gotCreateReq = cr
			if cr.Target == "6379" && cr.ConfirmDangerousTarget == "" {
				return jsonResp(http.StatusConflict, `{"ok":false,"error":"dangerous target","code":"dangerous_target_confirmation_required","confirm_token":"confirm:6379","reason":"redis"}`), nil
			}
			if cr.Name == "hijack" {
				return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"victim.`+cr.Zone+`"}}`), nil
			}
			fqdn := cr.Name + "." + cr.Zone
			if cr.Private {
				fqdn = "z9x8c7v6b5n4." + cr.Zone
			}
			return jsonResp(http.StatusCreated, `{"ok":true,"share":{"fqdn":"`+fqdn+`","name":"`+cr.Name+`","zone":"`+cr.Zone+`","target":"`+cr.Target+`"},"pending_site_approval":{"fqdn":"`+fqdn+`","node_pubkey_hex":"`+srvBetaHex+`"}}`), nil
		case r.URL.Host == approvedConsole && r.Method == http.MethodPost && r.URL.Path == "/api/shares/stop":
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			var sr remoteConsoleShareStopReq
			if err := dec.Decode(&sr); err != nil {
				return jsonResp(http.StatusBadRequest, `{"ok":false,"error":"bad body"}`), nil
			}
			gotStopReq = sr
			return jsonResp(http.StatusOK, `{"ok":true,"fqdn":"`+sr.FQDN+`"}`), nil
		default:
			return jsonResp(http.StatusNotFound, `{"error":"not found"}`), nil
		}
	})}
	targetHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "home."+targetZone && r.Method == http.MethodGet && r.URL.Path == "/api/pen-lock/state":
			return jsonResp(http.StatusOK, `{}`), nil
		case r.URL.Host == "home."+targetZone && r.Method == http.MethodPost && r.URL.Path == "/api/pen-lock/state":
			return jsonResp(http.StatusOK, `{"ok":true}`), nil
		default:
			return jsonResp(http.StatusNotFound, `{"error":"not found"}`), nil
		}
	})}

	// 1. End-to-end cross-pen share creation: preflight(beta) -> relay(alpha) -> attest(beta).
	targetStatusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: personalNP},
		}, nil
	}
	preResp, status, rerr := targetAgent.executeDashboardMachinePreflightShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: srvBetaHex,
		Name:                "photos",
	})
	if rerr != nil || status != http.StatusOK || !preResp.OK || preResp.Zone != targetZone || !preResp.PenLocked {
		t.Fatalf("preflight-share happy path: status=%d err=%+v resp=%+v", status, rerr, preResp)
	}

	relayResp, status, rerr := primaryAgent.executeDashboardMachineRelayShare(context.Background(), nil, nil, primaryHC, DashboardMachineRelayShareReq{
		ConsoleFQDN: approvedConsole,
		TargetZone:  targetZone,
		Name:        "photos",
		Kind:        "folder",
		Target:      "/home/alice/Photos",
		Note:        "Shared album",
	})
	if rerr != nil || status != http.StatusOK || !relayResp.OK || relayResp.Attested ||
		relayResp.ShareFQDN != "photos."+targetZone || relayResp.NodePubKeyHex != srvBetaHex {
		t.Fatalf("relay-share cross-pen: status=%d err=%+v resp=%+v", status, rerr, relayResp)
	}
	if gotCreateReq.Zone != targetZone || gotCreateReq.Name != "photos" || gotCreateReq.Target != "/home/alice/Photos" {
		t.Fatalf("relay-share forwarded payload = %+v", gotCreateReq)
	}
	// Primary zone MUST NOT have attested the target_zone site!
	if _, perr := primaryAgent.PenLockMgr.ResolveVerifiedSite("photos."+targetZone, now); perr == nil {
		t.Fatalf("primary pen must never attest target_zone site")
	}

	attResp, status, rerr := targetAgent.executeDashboardMachineAttestShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineAttestShareReq{
		TargetNodePubKeyHex:  srvBetaHex,
		ShareFQDN:            relayResp.ShareFQDN,
		RequestedName:        "photos",
		PendingNodePubKeyHex: relayResp.NodePubKeyHex,
	})
	if rerr != nil || status != http.StatusOK || !attResp.OK || !attResp.Attested || attResp.FQDN != "photos."+targetZone {
		t.Fatalf("attest-share cross-pen: status=%d err=%+v resp=%+v", status, rerr, attResp)
	}
	resolved, err := targetAgent.PenLockMgr.ResolveVerifiedSite("photos."+targetZone, now)
	if err != nil || resolved.NodePubKey != srvBetaRaw || resolved.Site.Attestation.OwnerOverride {
		t.Fatalf("target pen site resolution = (%+v, %v), want srvBetaRaw with OwnerOverride=false", resolved, err)
	}

	// 2. End-to-end cross-pen stop: verify(beta) -> relay-stop(alpha) -> unshare-site(beta).
	verResp, status, rerr := targetAgent.executeDashboardMachineVerifyStopShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineVerifyStopShareReq{
		TargetNodePubKeyHex: srvBetaHex,
		FQDN:                "photos." + targetZone,
		Name:                "photos",
	})
	if rerr != nil || status != http.StatusOK || !verResp.OK || verResp.FQDN != "photos."+targetZone || verResp.ForwardName != "photos" {
		t.Fatalf("verify-stop-share: status=%d err=%+v resp=%+v", status, rerr, verResp)
	}
	rStopResp, status, rerr := primaryAgent.executeDashboardMachineRelayStopShare(context.Background(), primaryHC, DashboardMachineRelayStopShareReq{
		ConsoleFQDN: approvedConsole,
		TargetZone:  targetZone,
		FQDN:        verResp.FQDN,
		Name:        verResp.ForwardName,
	})
	if rerr != nil || status != http.StatusOK || !rStopResp.OK || gotStopReq.Zone != targetZone || gotStopReq.FQDN != "photos."+targetZone {
		t.Fatalf("relay-stop-share: status=%d err=%+v resp=%+v forwarded=%+v", status, rerr, rStopResp, gotStopReq)
	}
	unResp, status, rerr := targetAgent.executeDashboardMachineUnshareSite(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineUnshareSiteReq{
		TargetNodePubKeyHex: srvBetaHex,
		FQDN:                "photos." + targetZone,
	})
	if rerr != nil || status != http.StatusOK || !unResp.OK || !unResp.UnsharedPenLock {
		t.Fatalf("unshare-site: status=%d err=%+v resp=%+v", status, rerr, unResp)
	}
	if _, rerr := targetAgent.PenLockMgr.ResolveVerifiedSite("photos."+targetZone, now); !errors.Is(rerr, verify.ErrSiteUnshared) {
		t.Fatalf("expected photos.%s tombstoned, got %v", targetZone, rerr)
	}

	// 3. Private cross-pen share creation & collision refusal.
	privRelay, status, rerr := primaryAgent.executeDashboardMachineRelayShare(context.Background(), nil, nil, primaryHC, DashboardMachineRelayShareReq{
		ConsoleFQDN: approvedConsole,
		TargetZone:  targetZone,
		Target:      "8080",
		Private:     true,
	})
	if rerr != nil || status != http.StatusOK || privRelay.ShareFQDN != "z9x8c7v6b5n4."+targetZone {
		t.Fatalf("private relay-share: status=%d err=%+v resp=%+v", status, rerr, privRelay)
	}
	privAtt, status, rerr := targetAgent.executeDashboardMachineAttestShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineAttestShareReq{
		TargetNodePubKeyHex:  srvBetaHex,
		ShareFQDN:            privRelay.ShareFQDN,
		Private:              true,
		PendingNodePubKeyHex: privRelay.NodePubKeyHex,
	})
	if rerr != nil || status != http.StatusOK || !privAtt.Attested {
		t.Fatalf("private attest-share: status=%d err=%+v resp=%+v", status, rerr, privAtt)
	}
	// Colliding private share MUST fail 409 site_attestation_conflict.
	if _, status, rerr := targetAgent.executeDashboardMachineAttestShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineAttestShareReq{
		TargetNodePubKeyHex:  srvBetaHex,
		ShareFQDN:            existingPrivateBeta,
		Private:              true,
		PendingNodePubKeyHex: srvBetaHex,
	}); rerr == nil || status != http.StatusConflict || rerr.Code != "site_attestation_conflict" {
		t.Fatalf("private collision attest-share: status=%d err=%+v, want 409 site_attestation_conflict", status, rerr)
	}

	// 4. Security negative tests!
	// 4a. Unapproved server and non-server (personal) device MUST be rejected 403 on preflight, attest, verify-stop, and unshare!
	for _, badPub := range []string{unapprovedHex, personalHex} {
		if _, status, rerr := targetAgent.executeDashboardMachinePreflightShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachinePreflightShareReq{
			TargetNodePubKeyHex: badPub,
			Name:                "wiki",
		}); rerr == nil || status != http.StatusForbidden {
			t.Fatalf("preflight-share(%s): status=%d err=%+v, want 403", badPub[:8], status, rerr)
		}
		if _, status, rerr := targetAgent.executeDashboardMachineAttestShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineAttestShareReq{
			TargetNodePubKeyHex: badPub,
			ShareFQDN:           "wiki." + targetZone,
			RequestedName:       "wiki",
		}); rerr == nil || status != http.StatusForbidden {
			t.Fatalf("attest-share(%s): status=%d err=%+v, want 403", badPub[:8], status, rerr)
		}
		if _, status, rerr := targetAgent.executeDashboardMachineVerifyStopShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineVerifyStopShareReq{
			TargetNodePubKeyHex: badPub,
			FQDN:                "wiki." + targetZone,
		}); rerr == nil || status != http.StatusForbidden {
			t.Fatalf("verify-stop-share(%s): status=%d err=%+v, want 403", badPub[:8], status, rerr)
		}
		if _, status, rerr := targetAgent.executeDashboardMachineUnshareSite(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineUnshareSiteReq{
			TargetNodePubKeyHex: badPub,
			FQDN:                "wiki." + targetZone,
		}); rerr == nil || status != http.StatusForbidden {
			t.Fatalf("unshare-site(%s): status=%d err=%+v, want 403", badPub[:8], status, rerr)
		}
	}

	// 4b. Mismatched pending_node_pubkey_hex MUST fail closed 403 node_pubkey_mismatch!
	if _, status, rerr := targetAgent.executeDashboardMachineAttestShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineAttestShareReq{
		TargetNodePubKeyHex:  srvBetaHex,
		ShareFQDN:            "wiki." + targetZone,
		RequestedName:        "wiki",
		PendingNodePubKeyHex: srvBOtherHex,
	}); rerr == nil || status != http.StatusForbidden || rerr.Code != "node_pubkey_mismatch" {
		t.Fatalf("mismatched pending_node_pubkey_hex: status=%d err=%+v, want 403 node_pubkey_mismatch", status, rerr)
	}

	// 4c. Cross-server site rebind MUST fail closed 409 site_attestation_conflict on BOTH preflight and attest!
	if _, status, rerr := targetAgent.executeDashboardMachinePreflightShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: srvBetaHex,
		Name:                "billing",
	}); rerr == nil || status != http.StatusConflict || rerr.Code != "site_attestation_conflict" {
		t.Fatalf("cross-server preflight rebind: status=%d err=%+v, want 409 site_attestation_conflict", status, rerr)
	}
	if _, status, rerr := targetAgent.executeDashboardMachineAttestShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineAttestShareReq{
		TargetNodePubKeyHex:  srvBetaHex,
		ShareFQDN:            otherServerSite,
		RequestedName:        "billing",
		PendingNodePubKeyHex: srvBetaHex,
	}); rerr == nil || status != http.StatusConflict || rerr.Code != "site_attestation_conflict" {
		t.Fatalf("cross-server attest rebind: status=%d err=%+v, want 409 site_attestation_conflict", status, rerr)
	}
	// Verify Server B's binding was NOT modified.
	if resB, err := targetAgent.PenLockMgr.ResolveVerifiedSite(otherServerSite, now); err != nil || resB.NodePubKey != srvBOtherRaw {
		t.Fatalf("Server B site %s was modified: (%+v, %v)", otherServerSite, resB, err)
	}

	// 4d. Cross-server stop & unshare MUST fail closed 403!
	if _, status, rerr := targetAgent.executeDashboardMachineVerifyStopShare(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineVerifyStopShareReq{
		TargetNodePubKeyHex: srvBetaHex,
		FQDN:                otherServerSite,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("cross-server verify-stop-share: status=%d err=%+v, want 403", status, rerr)
	}
	if _, status, rerr := targetAgent.executeDashboardMachineUnshareSite(context.Background(), nil, targetStatusFn, targetHC, DashboardMachineUnshareSiteReq{
		TargetNodePubKeyHex: srvBetaHex,
		FQDN:                otherServerSite,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("cross-server unshare-site: status=%d err=%+v, want 403", status, rerr)
	}

	// 4e. Unauthorized signer on target_zone (no active owner key & no delegation) MUST fail 403!
	nonSignerTarget, _, nsEdPriv, _, nsSID, nsGenHash, _ := newLockedOwnerAgentFixture(t, targetZone, now)
	nsUID := uuid.Must(uuid.NewV7()).String()
	nsSelfNP := key.NewNode().Public()
	nsSelfRaw := penlock.NodePublicBytes(nsSelfNP)
	nonSignerTarget.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())
	if err := nonSignerTarget.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, nsEdPriv, targetZone, nsSID, nsGenHash, nsSelfRaw, nsUID, "alice", penlock.KindPersonal, "laptop", now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	if err := nonSignerTarget.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, nsEdPriv, targetZone, nsSID, nsGenHash, srvBetaRaw, nsUID, "alice", penlock.KindServer, "studio-box", now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	nsStatusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: nsSelfNP}}, nil
	}
	if _, status, rerr := nonSignerTarget.executeDashboardMachinePreflightShare(context.Background(), nil, nsStatusFn, targetHC, DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: srvBetaHex,
		Name:                "wiki",
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("non-signer preflight-share: status=%d err=%+v, want 403", status, rerr)
	}
	if _, status, rerr := nonSignerTarget.executeDashboardMachineAttestShare(context.Background(), nil, nsStatusFn, targetHC, DashboardMachineAttestShareReq{
		TargetNodePubKeyHex:  srvBetaHex,
		ShareFQDN:            "wiki." + targetZone,
		RequestedName:        "wiki",
		PendingNodePubKeyHex: srvBetaHex,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("non-signer attest-share: status=%d err=%+v, want 403", status, rerr)
	}
	if _, status, rerr := nonSignerTarget.executeDashboardMachineVerifyStopShare(context.Background(), nil, nsStatusFn, targetHC, DashboardMachineVerifyStopShareReq{
		TargetNodePubKeyHex: srvBetaHex,
		FQDN:                "wiki." + targetZone,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("non-signer verify-stop-share: status=%d err=%+v, want 403", status, rerr)
	}

	// 4f. Delegated member on target_zone: allowed for own server under <app>.bob.<zone>,
	//     rejected for root <app>.<zone> and rejected for another member's server!
	delegTarget, _, dEdPriv, _, dSID, dGenHash, _ := newLockedOwnerAgentFixture(t, targetZone, now)
	dOwnerUID := uuid.Must(uuid.NewV7()).String()
	delegTarget.StateStore = makeStateStoreWithOwnerKey(t, key.NewTLPrivate())
	bobUID := uuid.Must(uuid.NewV7()).String()
	bobSelfNP := key.NewNode().Public()
	bobSelfRaw := penlock.NodePublicBytes(bobSelfNP)
	_, bobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bobPub := bobPriv.Public().(ed25519.PublicKey)
	if err := penlockrt.SaveMemberPrivateKey(delegTarget.Dir, bobPriv); err != nil {
		t.Fatal(err)
	}
	bobDelRaw, err := penlock.SignMemberDelegation(dEdPriv, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      targetZone,
		TKAStateID:   dSID[:],
		MemberID:     bobUID,
		Handle:       "bob",
		MemberPubKey: bobPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      dGenHash[:],
		IssuedAt:     now - 50,
		ExpiresAt:    now + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	dPin := delegTarget.PenLockMgr.PinStateSnapshot()
	dPin.MemberDelegations[hex.EncodeToString(bobPub)] = base64.StdEncoding.EncodeToString(bobDelRaw)
	if err := delegTarget.PenLockMgr.SetPinState(&dPin); err != nil {
		t.Fatal(err)
	}
	if err := delegTarget.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, dEdPriv, targetZone, dSID, dGenHash, bobSelfRaw, bobUID, "bob", penlock.KindPersonal, "bob-laptop", now-50, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	if err := delegTarget.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, dEdPriv, targetZone, dSID, dGenHash, srvBetaRaw, bobUID, "bob", penlock.KindServer, "bob-box", now-50, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	if err := delegTarget.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, dEdPriv, targetZone, dSID, dGenHash, srvBOtherRaw, dOwnerUID, "alice", penlock.KindServer, "alice-box", now-50, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	delegStatusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{Self: &ipnstate.PeerStatus{PublicKey: bobSelfNP}}, nil
	}
	// Delegated member targeting own server under wiki.bob -> allowed!
	if resp, status, rerr := delegTarget.executeDashboardMachinePreflightShare(context.Background(), nil, delegStatusFn, targetHC, DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: srvBetaHex,
		Name:                "wiki.bob",
	}); rerr != nil || status != http.StatusOK || !resp.OK {
		t.Fatalf("delegated preflight own server wiki.bob: status=%d err=%+v resp=%+v", status, rerr, resp)
	}
	// Delegated member targeting root name -> 403!
	if _, status, rerr := delegTarget.executeDashboardMachinePreflightShare(context.Background(), nil, delegStatusFn, targetHC, DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: srvBetaHex,
		Name:                "wiki",
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("delegated preflight root name: status=%d err=%+v, want 403", status, rerr)
	}
	// Delegated member targeting Alice's server -> 403!
	if _, status, rerr := delegTarget.executeDashboardMachinePreflightShare(context.Background(), nil, delegStatusFn, targetHC, DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: srvBOtherHex,
		Name:                "wiki.bob",
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("delegated preflight other member server: status=%d err=%+v, want 403", status, rerr)
	}

	// 4g. Relay-share rejects compromised console hijack (502), propagates 409 dangerous target,
	//     and relay-stop-share blocks self-lockout (403).
	if _, status, rerr := primaryAgent.executeDashboardMachineRelayShare(context.Background(), nil, nil, primaryHC, DashboardMachineRelayShareReq{
		ConsoleFQDN: approvedConsole,
		TargetZone:  targetZone,
		Name:        "hijack",
		Target:      "8080",
	}); rerr == nil || status != http.StatusBadGateway {
		t.Fatalf("relay-share compromised console hijack: status=%d err=%+v, want 502", status, rerr)
	}
	if _, status, rerr := primaryAgent.executeDashboardMachineRelayShare(context.Background(), nil, nil, primaryHC, DashboardMachineRelayShareReq{
		ConsoleFQDN: approvedConsole,
		TargetZone:  targetZone,
		Name:        "redis",
		Target:      "6379",
	}); rerr == nil || status != http.StatusConflict || rerr.Code != "dangerous_target_confirmation_required" || rerr.ConfirmToken != "confirm:6379" {
		t.Fatalf("relay-share 409 dangerous target: status=%d err=%+v", status, rerr)
	}
	if _, status, rerr := primaryAgent.executeDashboardMachineRelayStopShare(context.Background(), primaryHC, DashboardMachineRelayStopShareReq{
		ConsoleFQDN: approvedConsole,
		TargetZone:  primaryZone,
		FQDN:        approvedConsole,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("relay-stop-share self-lockout: status=%d err=%+v, want 403", status, rerr)
	}

	// 5. Unlocked target_zone passes preflight/attest/unshare cleanly with pen_locked=false / attested=false
	//    when the server belongs to the local member, and rejects another member's server 403!
	unlockedDir := t.TempDir()
	unlockedMgr, err := penlockrt.NewManager(unlockedDir, func() time.Time { return time.Unix(now, 0) })
	if err != nil {
		t.Fatal(err)
	}
	unlockedTarget := New(&state.AgentConfig{Zone: targetZone}, nil)
	unlockedTarget.PenLockMgr = unlockedMgr
	unlockedTarget.Now = func() time.Time { return time.Unix(now, 0) }
	unlockedSrvIP := netip.MustParseAddr("100.64.0.55")
	unlockedAllowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(unlockedSrvIP, 32)})
	unlockedStatusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: personalNP},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				srvBetaNP: {PublicKey: srvBetaNP, Online: true, TailscaleIPs: []netip.Addr{unlockedSrvIP}, AllowedIPs: &unlockedAllowed},
			},
		}, nil
	}
	unlockedHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "home."+targetZone && r.URL.Path == "/api/me" {
			return jsonResp(http.StatusOK, `{"member":{"id":10,"uid":"`+targOwnerUID+`","handle":"alice"},"this_device":{"id":1,"kind":"personal"},"devices":[{"id":2,"member_id":10,"member_uid":"`+targOwnerUID+`","member":"alice","kind":"server","name":"studio-box","node_key":"nodekey:`+srvBetaHex+`"}]}`), nil
		}
		return jsonResp(http.StatusNotFound, `{"error":"not found"}`), nil
	})}
	if resp, status, rerr := unlockedTarget.executeDashboardMachinePreflightShare(context.Background(), nil, unlockedStatusFn, unlockedHC, DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: srvBetaHex,
		Name:                "docs",
	}); rerr != nil || status != http.StatusOK || !resp.OK || resp.PenLocked {
		t.Fatalf("unlocked preflight-share: status=%d err=%+v resp=%+v", status, rerr, resp)
	}
	if _, status, rerr := unlockedTarget.executeDashboardMachinePreflightShare(context.Background(), nil, unlockedStatusFn, unlockedHC, DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: srvBOtherHex,
		Name:                "docs",
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("unlocked preflight-share foreign server: status=%d err=%+v, want 403", status, rerr)
	}
	if resp, status, rerr := unlockedTarget.executeDashboardMachineAttestShare(context.Background(), nil, unlockedStatusFn, unlockedHC, DashboardMachineAttestShareReq{
		TargetNodePubKeyHex:  srvBetaHex,
		ShareFQDN:            "docs." + targetZone,
		RequestedName:        "docs",
		PendingNodePubKeyHex: srvBetaHex,
	}); rerr != nil || status != http.StatusOK || !resp.OK || resp.Attested {
		t.Fatalf("unlocked attest-share: status=%d err=%+v resp=%+v", status, rerr, resp)
	}
	if resp, status, rerr := unlockedTarget.executeDashboardMachineUnshareSite(context.Background(), nil, unlockedStatusFn, unlockedHC, DashboardMachineUnshareSiteReq{
		TargetNodePubKeyHex: srvBetaHex,
		FQDN:                "docs." + targetZone,
	}); rerr != nil || status != http.StatusOK || !resp.OK || resp.UnsharedPenLock {
		t.Fatalf("unlocked unshare-site: status=%d err=%+v resp=%+v", status, rerr, resp)
	}
}

func TestCrossPenHostProofAndSameMemberOwnershipEnforcement(t *testing.T) {
	t.Parallel()
	const (
		primaryZone = "alpha.pens.example.test"
		targetZone  = "beta.pens.example.test"
	)
	now := time.Now().Unix()

	primaryAgent, _, primEdPriv, _, primSID, primGenHash, _ := newLockedOwnerAgentFixture(t, primaryZone, now)
	targetAgent, _, targEdPriv, _, targSID, targGenHash, _ := newLockedOwnerAgentFixture(t, targetZone, now)
	aliceUID := uuid.Must(uuid.NewV7()).String()
	bobUID := uuid.Must(uuid.NewV7()).String()

	// Alice's laptop on beta + Alice's server (X) on alpha+beta + Bob's server (Y) on beta.
	aliceSelfNP := key.NewNode().Public()
	aliceSelfRaw := penlock.NodePublicBytes(aliceSelfNP)
	srvAlphaNP := key.NewNode().Public()
	srvAlphaRaw := penlock.NodePublicBytes(srvAlphaNP)
	srvAlphaHex := hex.EncodeToString(srvAlphaRaw[:])
	srvBetaNP := key.NewNode().Public()
	srvBetaRaw := penlock.NodePublicBytes(srvBetaNP)
	srvBetaHex := hex.EncodeToString(srvBetaRaw[:])
	bobSrvBetaNP := key.NewNode().Public()
	bobSrvBetaRaw := penlock.NodePublicBytes(bobSrvBetaNP)
	bobSrvBetaHex := hex.EncodeToString(bobSrvBetaRaw[:])
	aliceOtherBetaNP := key.NewNode().Public()
	aliceOtherBetaRaw := penlock.NodePublicBytes(aliceOtherBetaNP)
	aliceOtherBetaHex := hex.EncodeToString(aliceOtherBetaRaw[:])

	consoleFQDN := "c123456789ab." + primaryZone
	if err := primaryAgent.PenLockMgr.MergeLocalDeviceAttestation(
		signTestDeviceAtt(t, primEdPriv, primaryZone, primSID, primGenHash, srvAlphaRaw, aliceUID, "alice", penlock.KindServer, "studio", now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}
	if err := primaryAgent.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, primEdPriv, primaryZone, primSID, primGenHash, consoleFQDN, srvAlphaRaw[:], aliceUID, 1, now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}

	for _, dev := range []struct {
		raw    [penlock.PubKeySize]byte
		uid    string
		handle string
		kind   string
		label  string
	}{
		{aliceSelfRaw, aliceUID, "alice", penlock.KindPersonal, "alice-laptop"},
		{srvBetaRaw, aliceUID, "alice", penlock.KindServer, "alice-studio"},
		{aliceOtherBetaRaw, aliceUID, "alice", penlock.KindServer, "alice-other"},
		{bobSrvBetaRaw, bobUID, "bob", penlock.KindServer, "bob-prod"},
	} {
		if err := targetAgent.PenLockMgr.MergeLocalDeviceAttestation(
			signTestDeviceAtt(t, targEdPriv, targetZone, targSID, targGenHash, dev.raw, dev.uid, dev.handle, dev.kind, dev.label, now-60, now+3600),
		); err != nil {
			t.Fatal(err)
		}
	}
	bobSite := "prod." + targetZone
	if err := targetAgent.PenLockMgr.MergeLocalSiteAttestation(
		signTestSiteAtt(t, targEdPriv, targetZone, targSID, targGenHash, bobSite, bobSrvBetaRaw[:], bobUID, 1, now-60, now+3600),
	); err != nil {
		t.Fatal(err)
	}

	// Simulate hostd's per-runner proof slot for Alice's studio server (srvBetaNP) on :41645.
	var (
		armedMu    sync.Mutex
		armedMap   = make(map[string]map[string]any)
		wgOverride map[string]any
	)
	wgProofSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != penlockrt.HostProofPath {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Nonce string `json:"nonce"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		armedMu.Lock()
		ov := wgOverride
		entry, ok := armedMap[req.Nonce]
		delete(armedMap, req.Nonce)
		armedMu.Unlock()
		if ov != nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ov)
			return
		}
		if !ok {
			http.Error(w, `{"ok":false,"error":"not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(entry)
	}))
	defer wgProofSrv.Close()

	// Separate :41645 listener for Alice's OTHER physical server (does NOT have armedMap!).
	otherWGProofSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"ok":false,"error":"not found"}`, http.StatusNotFound)
	}))
	defer otherWGProofSrv.Close()

	srvBetaIP := netip.MustParseAddr("100.64.0.71")
	aliceOtherIP := netip.MustParseAddr("100.64.0.72")
	bobSrvIP := netip.MustParseAddr("100.64.0.73")
	srvBetaAllowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(srvBetaIP, 32)})
	otherAllowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(aliceOtherIP, 32)})
	bobAllowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(bobSrvIP, 32)})

	var peerOnline atomic.Bool
	peerOnline.Store(true)
	statusFn := func(context.Context) (*ipnstate.Status, error) {
		return &ipnstate.Status{
			Self: &ipnstate.PeerStatus{PublicKey: aliceSelfNP},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				srvBetaNP:        {PublicKey: srvBetaNP, Online: peerOnline.Load(), TailscaleIPs: []netip.Addr{srvBetaIP}, AllowedIPs: &srvBetaAllowed},
				aliceOtherBetaNP: {PublicKey: aliceOtherBetaNP, Online: true, TailscaleIPs: []netip.Addr{aliceOtherIP}, AllowedIPs: &otherAllowed},
				bobSrvBetaNP:     {PublicKey: bobSrvBetaNP, Online: true, TailscaleIPs: []netip.Addr{bobSrvIP}, AllowedIPs: &bobAllowed},
			},
		}, nil
	}

	targetAgent.DialMesh = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		switch addr {
		case srvBetaIP.String() + ":41645":
			return d.DialContext(ctx, network, wgProofSrv.Listener.Addr().String())
		case aliceOtherIP.String() + ":41645":
			return d.DialContext(ctx, network, otherWGProofSrv.Listener.Addr().String())
		default:
			return nil, errors.New("unexpected dial " + addr)
		}
	}

	primaryHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == consoleFQDN && r.Method == http.MethodPost && r.URL.Path == "/api/pens/host-proof" {
			var req struct {
				Zone  string `json:"zone"`
				Nonce string `json:"nonce"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			armedMu.Lock()
			armedMap[req.Nonce] = map[string]any{
				"ok":                      true,
				"primary_zone":            primaryZone,
				"primary_node_pubkey_hex": srvAlphaHex,
				"target_zone":             req.Zone,
				"target_node_pubkey_hex":  srvBetaHex,
			}
			armedMu.Unlock()
			return jsonResp(http.StatusOK, `{"ok":true,"primary_zone":"`+primaryZone+`","primary_node_pubkey_hex":"`+srvAlphaHex+`","target_zone":"`+req.Zone+`","target_node_pubkey_hex":"`+srvBetaHex+`"}`), nil
		}
		return jsonResp(http.StatusNotFound, `{"error":"not found"}`), nil
	})}

	var failSync atomic.Bool
	targetHC := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "home."+targetZone && r.URL.Path == "/api/pen-lock/state" {
			if failSync.Load() {
				return jsonResp(http.StatusInternalServerError, `{"error":"sync down"}`), nil
			}
			return jsonResp(http.StatusOK, `{}`), nil
		}
		return jsonResp(http.StatusNotFound, `{"error":"not found"}`), nil
	})}

	// 1. Happy path: arm on primary -> verify on target via WireGuard :41645!
	nonce := strings.Repeat("5a", 32)
	armResp, status, rerr := primaryAgent.executeDashboardMachineArmHostProof(context.Background(), primaryHC, DashboardMachineArmHostProofReq{
		ConsoleFQDN: consoleFQDN,
		TargetZone:  targetZone,
		Nonce:       nonce,
	})
	if rerr != nil || status != http.StatusOK || !armResp.OK || armResp.PrimaryNodePubKeyHex != srvAlphaHex || armResp.TargetNodePubKeyHex != srvBetaHex {
		t.Fatalf("arm-host-proof: status=%d err=%+v resp=%+v", status, rerr, armResp)
	}
	verResp, status, rerr := targetAgent.executeDashboardMachineVerifyHostProof(context.Background(), nil, statusFn, targetHC, DashboardMachineVerifyHostProofReq{
		PrimaryZone:          primaryZone,
		PrimaryNodePubKeyHex: armResp.PrimaryNodePubKeyHex,
		TargetNodePubKeyHex:  armResp.TargetNodePubKeyHex,
		Nonce:                nonce,
	})
	if rerr != nil || status != http.StatusOK || !verResp.OK || !verResp.Verified {
		t.Fatalf("verify-host-proof happy path: status=%d err=%+v resp=%+v", status, rerr, verResp)
	}

	// Replay of same nonce fails closed 403!
	if _, status, rerr := targetAgent.executeDashboardMachineVerifyHostProof(context.Background(), nil, statusFn, targetHC, DashboardMachineVerifyHostProofReq{
		PrimaryZone:          primaryZone,
		PrimaryNodePubKeyHex: armResp.PrimaryNodePubKeyHex,
		TargetNodePubKeyHex:  armResp.TargetNodePubKeyHex,
		Nonce:                nonce,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("replayed verify-host-proof: status=%d err=%+v, want 403", status, rerr)
	}

	// 2. Spoofing Alice's OTHER physical server Y's node_pubkey_hex (same member, different host!) fails closed 403!
	nonceSpoof := strings.Repeat("6b", 32)
	if _, status, rerr := primaryAgent.executeDashboardMachineArmHostProof(context.Background(), primaryHC, DashboardMachineArmHostProofReq{
		ConsoleFQDN: consoleFQDN,
		TargetZone:  targetZone,
		Nonce:       nonceSpoof,
	}); rerr != nil || status != http.StatusOK {
		t.Fatalf("arm-host-proof(spoof): status=%d err=%+v", status, rerr)
	}
	if _, status, rerr := targetAgent.executeDashboardMachineVerifyHostProof(context.Background(), nil, statusFn, targetHC, DashboardMachineVerifyHostProofReq{
		PrimaryZone:          primaryZone,
		PrimaryNodePubKeyHex: srvAlphaHex,
		TargetNodePubKeyHex:  aliceOtherBetaHex,
		Nonce:                nonceSpoof,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("spoofed other server verify-host-proof: status=%d err=%+v, want 403", status, rerr)
	}

	// 3. Mismatched returned binding field from :41645 fails closed 403!
	for _, tc := range []struct {
		name string
		ov   map[string]any
	}{
		{"wrong_primary_zone", map[string]any{"ok": true, "primary_zone": "evil.pens.example.test", "primary_node_pubkey_hex": srvAlphaHex, "target_zone": targetZone, "target_node_pubkey_hex": srvBetaHex}},
		{"wrong_primary_pub", map[string]any{"ok": true, "primary_zone": primaryZone, "primary_node_pubkey_hex": strings.Repeat("ff", 32), "target_zone": targetZone, "target_node_pubkey_hex": srvBetaHex}},
		{"wrong_target_zone", map[string]any{"ok": true, "primary_zone": primaryZone, "primary_node_pubkey_hex": srvAlphaHex, "target_zone": "other.pens.example.test", "target_node_pubkey_hex": srvBetaHex}},
		{"wrong_target_pub", map[string]any{"ok": true, "primary_zone": primaryZone, "primary_node_pubkey_hex": srvAlphaHex, "target_zone": targetZone, "target_node_pubkey_hex": aliceOtherBetaHex}},
	} {
		armedMu.Lock()
		wgOverride = tc.ov
		armedMu.Unlock()
		if _, status, rerr := targetAgent.executeDashboardMachineVerifyHostProof(context.Background(), nil, statusFn, targetHC, DashboardMachineVerifyHostProofReq{
			PrimaryZone:          primaryZone,
			PrimaryNodePubKeyHex: srvAlphaHex,
			TargetNodePubKeyHex:  srvBetaHex,
			Nonce:                strings.Repeat("7c", 32),
		}); rerr == nil || status != http.StatusForbidden {
			t.Fatalf("mismatched %s: status=%d err=%+v, want 403", tc.name, status, rerr)
		}
	}
	armedMu.Lock()
	wgOverride = nil
	armedMu.Unlock()

	// 4. Offline peer MUST fail closed 403!
	peerOnline.Store(false)
	if _, status, rerr := targetAgent.executeDashboardMachineVerifyHostProof(context.Background(), nil, statusFn, targetHC, DashboardMachineVerifyHostProofReq{
		PrimaryZone:          primaryZone,
		PrimaryNodePubKeyHex: srvAlphaHex,
		TargetNodePubKeyHex:  srvBetaHex,
		Nonce:                strings.Repeat("8d", 32),
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("offline peer verify-host-proof: status=%d err=%+v, want 403", status, rerr)
	}
	peerOnline.Store(true)

	// 5. Same-member ownership enforcement EVEN when caller Alice is Pen Owner on targetZone:
	//    Targeting Bob's server (bobSrvBetaHex) MUST fail closed 403 across ALL 5 cross-pen target RPCs!
	if _, status, rerr := targetAgent.executeDashboardMachineVerifyHostProof(context.Background(), nil, statusFn, targetHC, DashboardMachineVerifyHostProofReq{
		PrimaryZone:          primaryZone,
		PrimaryNodePubKeyHex: srvAlphaHex,
		TargetNodePubKeyHex:  bobSrvBetaHex,
		Nonce:                strings.Repeat("9e", 32),
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("Pen Owner verify-host-proof on Bob's server: status=%d err=%+v, want 403", status, rerr)
	}
	if _, status, rerr := targetAgent.executeDashboardMachinePreflightShare(context.Background(), nil, statusFn, targetHC, DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: bobSrvBetaHex,
		Name:                "hijack",
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("Pen Owner preflight-share on Bob's server: status=%d err=%+v, want 403", status, rerr)
	}
	if _, status, rerr := targetAgent.executeDashboardMachineAttestShare(context.Background(), nil, statusFn, targetHC, DashboardMachineAttestShareReq{
		TargetNodePubKeyHex:  bobSrvBetaHex,
		ShareFQDN:            "hijack." + targetZone,
		RequestedName:        "hijack",
		PendingNodePubKeyHex: bobSrvBetaHex,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("Pen Owner attest-share on Bob's server: status=%d err=%+v, want 403", status, rerr)
	}
	if _, status, rerr := targetAgent.executeDashboardMachineVerifyStopShare(context.Background(), nil, statusFn, targetHC, DashboardMachineVerifyStopShareReq{
		TargetNodePubKeyHex: bobSrvBetaHex,
		FQDN:                bobSite,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("Pen Owner verify-stop-share on Bob's server: status=%d err=%+v, want 403", status, rerr)
	}
	if _, status, rerr := targetAgent.executeDashboardMachineUnshareSite(context.Background(), nil, statusFn, targetHC, DashboardMachineUnshareSiteReq{
		TargetNodePubKeyHex: bobSrvBetaHex,
		FQDN:                bobSite,
	}); rerr == nil || status != http.StatusForbidden {
		t.Fatalf("Pen Owner unshare-site on Bob's server: status=%d err=%+v, want 403", status, rerr)
	}
	// Bob's live production site MUST remain untouched!
	if res, err := targetAgent.PenLockMgr.ResolveVerifiedSite(bobSite, now); err != nil || res.NodePubKey != bobSrvBetaRaw {
		t.Fatalf("Bob's site was unexpectedly modified: (%+v, %v)", res, err)
	}

	// 6. unshare-site MUST fail closed on SyncFromControl error!
	failSync.Store(true)
	if _, status, rerr := targetAgent.executeDashboardMachineUnshareSite(context.Background(), nil, statusFn, targetHC, DashboardMachineUnshareSiteReq{
		TargetNodePubKeyHex: srvBetaHex,
		FQDN:                "app." + targetZone,
	}); rerr == nil || status != http.StatusConflict {
		t.Fatalf("unshare-site with sync failure: status=%d err=%+v, want 409", status, rerr)
	}
	failSync.Store(false)
}
