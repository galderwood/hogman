package hostd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestDaemonCrossPenHostProofLifecycleAndPeerAuth(t *testing.T) {
	t.Parallel()

	alphaZone := "alpha.pens.example.test"
	betaZone := "beta.pens.example.test"
	gammaZone := "gamma.pens.example.test"

	fxAlpha := newConsoleAuthFixture(t)
	fxBeta := newConsoleAuthFixture(t)
	fxGamma := newConsoleAuthFixture(t)

	var (
		clockMu sync.Mutex
		nowUnix = fxAlpha.now
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return time.Unix(nowUnix, 0)
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		nowUnix += int64(d / time.Second)
		clockMu.Unlock()
	}

	ca := newTestCA(t)
	rtAlpha := newFakePenRuntime(t, alphaZone, fxAlpha, true)
	rtBeta := newFakePenRuntime(t, betaZone, fxBeta, true)
	rtGamma := newFakePenRuntime(t, gammaZone, fxGamma, false)

	runtimes := map[string]*fakePenRuntime{
		alphaZone: rtAlpha,
		betaZone:  rtBeta,
		gammaZone: rtGamma,
	}

	base := state.HostsBaseIn(t.TempDir())
	d, err := NewDaemon(DaemonConfig{
		HostsBase: base,
		Now:       nowFn,
		OpenPenRuntime: func(_ context.Context, params PenRuntimeOpenParams) (PenRuntime, error) {
			rt, ok := runtimes[params.Config.Zone]
			if !ok {
				return nil, fmt.Errorf("unexpected zone %s", params.Config.Zone)
			}
			return rt, nil
		},
		NewHostCertManager: ca.certFactory(t, nil),
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer func() { _ = d.Close() }()

	d.SetConsoleHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           alphaZone,
		LoginServer:    "https://control.example.test",
		Hostname:       "studio-box",
		PenLocked:      true,
		OwnerMemberUID: fxAlpha.aliceUID,
	}); err != nil {
		t.Fatalf("ConnectPen(alpha): %v", err)
	}
	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:           betaZone,
		LoginServer:    "https://control.example.test",
		Hostname:       "studio-box",
		PenLocked:      true,
		OwnerMemberUID: fxBeta.aliceUID,
		NoConsole:      true,
	}); err != nil {
		t.Fatalf("ConnectPen(beta): %v", err)
	}
	if _, err := d.ConnectPen(context.Background(), ConnectRequest{
		Zone:        gammaZone,
		LoginServer: "https://control.example.test",
		Hostname:    "studio-box",
		PenLocked:   false,
		NoConsole:   true,
	}); err != nil {
		t.Fatalf("ConnectPen(gamma): %v", err)
	}

	// Internal WG :41645 listener MUST be started on ALL runners (locked & unlocked),
	// while revlog gossip only mounts on locked pens.
	if rtAlpha.wgInternalStarted.Load() != 1 || rtBeta.wgInternalStarted.Load() != 1 || rtGamma.wgInternalStarted.Load() != 1 {
		t.Fatalf("wgInternalStarted = (%d, %d, %d), want (1, 1, 1)",
			rtAlpha.wgInternalStarted.Load(), rtBeta.wgInternalStarted.Load(), rtGamma.wgInternalStarted.Load())
	}
	if rtGamma.revLogStarted.Load() != 0 {
		t.Fatalf("unlocked gamma revLogStarted = %d, want 0", rtGamma.revLogStarted.Load())
	}

	// Configure peer lookup on beta (locked) and gamma (unlocked).
	personalIP := netip.MustParseAddr("100.64.0.41")
	serverIP := netip.MustParseAddr("100.64.0.42")
	unattestedIP := netip.MustParseAddr("100.64.0.43")
	unattestedKey := key.NewNode().Public()
	serverKey := key.NewNode().Public()

	makeLookup := func(personalKey key.NodePublic) PeerLookupFunc {
		return func(_ context.Context, remoteAddr string) (*ipnstate.Status, *apitype.WhoIsResponse, error) {
			ip, err := parseRemoteIP(remoteAddr)
			if err != nil {
				return nil, nil, err
			}
			var (
				nk   key.NodePublic
				tags []string
			)
			switch ip {
			case personalIP:
				nk = personalKey
			case serverIP:
				nk = serverKey
				tags = []string{"tag:server"}
			case unattestedIP:
				nk = unattestedKey
			default:
				return nil, nil, fmt.Errorf("unknown ip %s", ip)
			}
			allowed := views.SliceOf([]netip.Prefix{netip.PrefixFrom(ip, 32)})
			var tagView views.Slice[string]
			if len(tags) > 0 {
				tagView = views.SliceOf(tags)
			}
			return &ipnstate.Status{
					Peer: map[key.NodePublic]*ipnstate.PeerStatus{
						nk: {
							PublicKey:    nk,
							TailscaleIPs: []netip.Addr{ip},
							AllowedIPs:   &allowed,
							Tags:         &tagView,
						},
					},
				}, &apitype.WhoIsResponse{
					Node: &tailcfg.Node{
						Key:        nk,
						Addresses:  []netip.Prefix{netip.PrefixFrom(ip, 32)},
						AllowedIPs: []netip.Prefix{netip.PrefixFrom(ip, 32)},
						Tags:       tags,
					},
				}, nil
		}
	}

	rtAlpha.mu.Lock()
	rtAlpha.lookupFn = makeLookup(fxAlpha.aliceLaptopKey)
	alphaHandler := rtAlpha.hostProofHandler
	rtAlpha.mu.Unlock()

	rtBeta.mu.Lock()
	rtBeta.lookupFn = makeLookup(fxBeta.aliceLaptopKey)
	betaHandler := rtBeta.hostProofHandler
	rtBeta.mu.Unlock()

	rtGamma.mu.Lock()
	rtGamma.lookupFn = makeLookup(fxGamma.aliceLaptopKey)
	gammaHandler := rtGamma.hostProofHandler
	rtGamma.mu.Unlock()

	callHostProof := func(h http.Handler, remoteIP netip.Addr, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://100.64.0.99:41645"+path, strings.NewReader(body))
		req.RemoteAddr = remoteIP.String() + ":51234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	alphaPubHex := hex.EncodeToString(rtAlpha.nodePub[:])
	betaPubHex := hex.EncodeToString(rtBeta.nodePub[:])
	gammaPubHex := hex.EncodeToString(rtGamma.nodePub[:])

	// 1. Happy path on locked secondary pen (beta): arm -> verify -> single-use consumed.
	nonce1 := strings.Repeat("a1", 32)
	gotTargetPub, err := d.ArmCrossPenHostProof(context.Background(), betaZone, nonce1)
	if err != nil {
		t.Fatalf("ArmCrossPenHostProof(beta): %v", err)
	}
	if gotTargetPub != betaPubHex {
		t.Fatalf("ArmCrossPenHostProof target pub = %s, want %s", gotTargetPub, betaPubHex)
	}

	// Nonce armed for beta MUST NOT redeem on alpha's runner!
	if rec := callHostProof(alphaHandler, personalIP, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"`+nonce1+`"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("wrong runner redeem = %d, want 404", rec.Code)
	}

	// Core IP, tagged server peer, and unattested peer on locked pen MUST be rejected 403 WITHOUT consuming nonce!
	for _, bad := range []struct {
		name string
		ip   netip.Addr
	}{
		{"core", peerstatus.PenCoreIPv4},
		{"tagged-server", serverIP},
		{"unattested-locked", unattestedIP},
	} {
		rec := callHostProof(betaHandler, bad.ip, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"`+nonce1+`"}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("peer %s on locked beta = %d (%s), want 403", bad.name, rec.Code, rec.Body.String())
		}
	}

	// Verified personal device on locked beta succeeds with exact 4-tuple binding!
	rec := callHostProof(betaHandler, personalIP, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"`+nonce1+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("verified personal redeem on beta = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var proof hostProofVerifyResp
	if err := json.Unmarshal(rec.Body.Bytes(), &proof); err != nil {
		t.Fatalf("decode proof: %v", err)
	}
	if !proof.OK || proof.PrimaryZone != alphaZone || proof.PrimaryNodePubKeyHex != alphaPubHex ||
		proof.TargetZone != betaZone || proof.TargetNodePubKeyHex != betaPubHex {
		t.Fatalf("unexpected proof payload: %+v", proof)
	}

	// Replay of same nonce MUST return 404 (single-use!).
	if rec := callHostProof(betaHandler, personalIP, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"`+nonce1+`"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("replayed nonce = %d, want 404", rec.Code)
	}

	// 2. Unlocked secondary pen (gamma): allows untagged non-core peer, rejects core & tagged server!
	nonce2 := strings.Repeat("b2", 32)
	gotGammaPub, err := d.ArmCrossPenHostProof(context.Background(), gammaZone, nonce2)
	if err != nil || gotGammaPub != gammaPubHex {
		t.Fatalf("ArmCrossPenHostProof(gamma) = (%q, %v), want %q", gotGammaPub, err, gammaPubHex)
	}
	if rec := callHostProof(gammaHandler, peerstatus.PenCoreIPv4, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"`+nonce2+`"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("core on unlocked gamma = %d, want 403", rec.Code)
	}
	if rec := callHostProof(gammaHandler, serverIP, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"`+nonce2+`"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("server on unlocked gamma = %d, want 403", rec.Code)
	}
	rec = callHostProof(gammaHandler, personalIP, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"`+nonce2+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("personal peer on unlocked gamma = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// 3. TTL expiry (30s): expired nonce MUST return 404.
	nonce3 := strings.Repeat("c3", 32)
	if _, err := d.ArmCrossPenHostProof(context.Background(), betaZone, nonce3); err != nil {
		t.Fatalf("ArmCrossPenHostProof(expiry): %v", err)
	}
	advanceClock(31 * time.Second)
	if rec := callHostProof(betaHandler, personalIP, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"`+nonce3+`"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("expired nonce = %d, want 404", rec.Code)
	}

	// 4. Cap enforcement (32 entries): arming 36 nonces evicts oldest 4, retains newest 32.
	nonces := make([]string, 36)
	for i := range nonces {
		nonces[i] = fmt.Sprintf("%064x", i+1)
		advanceClock(time.Second)
		if _, err := d.ArmCrossPenHostProof(context.Background(), betaZone, nonces[i]); err != nil {
			t.Fatalf("arm cap nonce %d: %v", i, err)
		}
	}
	// Earliest nonce must have been evicted (or expired).
	if rec := callHostProof(betaHandler, personalIP, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"`+nonces[0]+`"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("evicted oldest nonce = %d, want 404", rec.Code)
	}
	// Most recent nonce is still valid.
	if rec := callHostProof(betaHandler, personalIP, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"`+nonces[35]+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("newest nonce = %d, want 200", rec.Code)
	}

	// 5. Strict HTTP hygiene: wrong method (405), wrong path (404), unknown JSON field (400), malformed nonce (400).
	if rec := callHostProof(betaHandler, personalIP, http.MethodGet, penlockrt.HostProofPath, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", rec.Code)
	}
	if rec := callHostProof(betaHandler, personalIP, http.MethodPost, "/wrong", `{}`); rec.Code != http.StatusNotFound {
		t.Fatalf("wrong path = %d, want 404", rec.Code)
	}
	if rec := callHostProof(betaHandler, personalIP, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"`+nonce1+`","extra":1}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field = %d, want 400", rec.Code)
	}
	if rec := callHostProof(betaHandler, personalIP, http.MethodPost, penlockrt.HostProofPath, `{"nonce":"short"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("short nonce = %d, want 400", rec.Code)
	}
	if _, err := d.ArmCrossPenHostProof(context.Background(), "unattached.pens.example.test", nonce1); err == nil {
		t.Fatalf("expected ArmCrossPenHostProof to reject unattached pen")
	}
	if _, err := d.ArmCrossPenHostProof(context.Background(), betaZone, "not-64-hex"); err == nil {
		t.Fatalf("expected ArmCrossPenHostProof to reject malformed nonce")
	}
}
