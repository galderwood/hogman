package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestDesktopLockServiceRoundTripAndPenResolution(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	zone := "demo.pens.example.com"
	dir := filepath.Join(base, zone)

	tok, err := state.WriteStatusToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	nowTime := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	mgr, err := penlockrt.NewManager(dir, func() time.Time { return nowTime })
	if err != nil {
		t.Fatal(err)
	}
	tlPriv := key.NewTLPrivate()
	edPriv, err := penlock.TLPrivateToEd25519(tlPriv)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(edPriv.Public().(ed25519.PublicKey))
	genHex := strings.Repeat("aa", penlock.HashSize)
	sid := penlockrt.EncodeTKAStateID(42, 99)
	if err := mgr.SetPinState(&penlockrt.PinState{
		Version:            penlockrt.PinStateVersion,
		Enabled:            true,
		PenZone:            zone,
		GenesisAUMHash:     genHex,
		TKAStateID:         hex.EncodeToString(sid[:]),
		HeadAUMHash:        genHex,
		CoreNodePubKey:     strings.Repeat("bb", penlock.PubKeySize),
		ActiveKeys:         map[string]string{keyHex: keyHex},
		CanonicalChain:     map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{keyHex}}},
		OwnerWatermarkUnix: nowTime.Unix() + 100,
	}); err != nil {
		t.Fatal(err)
	}

	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://demo.gate.example.com",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   "127.0.0.1:18080",
	}
	a := agent.New(cfg, nil)
	a.Dir = dir
	a.StatusToken = tok
	a.PenLock = mgr
	a.PenLockMgr = mgr
	a.Node = &tsnet.Server{Dir: t.TempDir(), ControlURL: "http://127.0.0.1:1", Logf: func(string, ...any) {}}
	defer func() { _ = a.Node.Close() }()
	a.Now = func() time.Time { return nowTime }
	srv := httptest.NewServer(a)
	defer srv.Close()
	stopIPC, err := a.StartPenLockIPCServer(dir)
	if err != nil {
		t.Fatalf("StartPenLockIPCServer: %v", err)
	}
	defer stopIPC()
	cfg.ProxyAddr = strings.TrimPrefix(srv.URL, "http://")
	if err := cfg.Save(dir); err != nil {
		t.Fatal(err)
	}

	svc := &desktopLockService{configBase: func() string { return base }}
	st, err := svc.Status(context.Background(), "")
	if err != nil {
		t.Fatalf("desktopLockService.Status: %v", err)
	}
	if !st.Enabled || st.PenZone != zone || st.GenesisAUMHash != genHex {
		t.Fatalf("unexpected LockStatusView: %+v", st)
	}
	if err := svc.ResetClockWatermark(context.Background(), "demo", true); err != nil {
		t.Fatalf("desktopLockService.ResetClockWatermark: %v", err)
	}

	// Verify Leave Owner Logout Guard flags sole active TKA Owner signing key as leaveRiskSoleOwnerLastDevice.
	fs, err := mesh.OpenFileStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	prefsBlob, err := json.Marshal(map[string]any{
		"Config": map[string]any{
			"NetworkLockKey": tlPriv,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteState(ipn.CurrentProfileStateKey, []byte("profile-demo")); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteState(ipn.StateKey("profile-demo"), prefsBlob); err != nil {
		t.Fatal(err)
	}

	lr := &leaveRunner{configBase: func() string { return base }}
	if risk := lr.defaultAssessLeaveRisk(cfg, ""); risk != leaveRiskPenLockSoleOwner {
		t.Fatalf("defaultAssessLeaveRisk for sole active Pen Lock Owner key = %v, want leaveRiskPenLockSoleOwner", risk)
	}
}

func writeTestNetworkLockKey(t *testing.T, dir string, tlPriv key.TLPrivate) {
	t.Helper()
	fs, err := mesh.OpenFileStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	prefsBlob, err := json.Marshal(map[string]any{
		"Config": map[string]any{
			"NetworkLockKey": tlPriv,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteState(ipn.CurrentProfileStateKey, []byte("profile-test")); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteState(ipn.StateKey("profile-test"), prefsBlob); err != nil {
		t.Fatal(err)
	}
}

func TestPenLockLeaveGuardsAndReenrollWipeH6M5(t *testing.T) {
	t.Parallel()
	zone := "guard.pens.example.com"
	genHex := strings.Repeat("aa", penlock.HashSize)
	sid := penlockrt.EncodeTKAStateID(11, 22)

	t.Run("removeConfirmedDeletedPen refuses sole owner key on forged 410 (H6)", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		dir := filepath.Join(base, zone)
		cfg := &state.AgentConfig{Zone: zone, LoginServer: "https://guard.gate.example.com", DNSServer: "100.64.0.1", Hostname: "owner-box"}
		if err := cfg.Save(dir); err != nil {
			t.Fatal(err)
		}
		tlPriv := key.NewTLPrivate()
		edPriv, err := penlock.TLPrivateToEd25519(tlPriv)
		if err != nil {
			t.Fatal(err)
		}
		keyHex := hex.EncodeToString(edPriv.Public().(ed25519.PublicKey))
		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := mgr.SetPinState(&penlockrt.PinState{
			Version:        penlockrt.PinStateVersion,
			Enabled:        true,
			PenZone:        zone,
			GenesisAUMHash: genHex,
			TKAStateID:     hex.EncodeToString(sid[:]),
			HeadAUMHash:    genHex,
			CoreNodePubKey: strings.Repeat("bb", penlock.PubKeySize),
			ActiveKeys:     map[string]string{keyHex: keyHex},
			CanonicalChain: map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{keyHex}}},
		}); err != nil {
			t.Fatal(err)
		}
		writeTestNetworkLockKey(t, dir, tlPriv)

		called := false
		lr := &leaveRunner{
			ui:         &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
			configBase: func() string { return base },
			hostsBase:  func() string { return filepath.Join(base, "hosts") },
			leaveOne:   func(leaveTarget) error { called = true; return nil },
		}
		err = lr.removeConfirmedDeletedPen(zone)
		if err == nil || !strings.Contains(err.Error(), "sole active Pen Lock Owner signing key") {
			t.Fatalf("removeConfirmedDeletedPen err=%v, want sole-owner refusal", err)
		}
		if called {
			t.Fatal("leaveOne must NOT be invoked for sole-owner locked pen during update")
		}
	})

	t.Run("defaultAssessLeaveRisk fails closed on corrupt penlock.json or missing NetworkLockKey (H6)", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		dir := filepath.Join(base, zone)
		cfg := &state.AgentConfig{Zone: zone, LoginServer: "https://guard.gate.example.com", DNSServer: "100.64.0.1", Hostname: "owner-box"}
		if err := cfg.Save(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, penlockrt.PinStateFilename), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		lr := &leaveRunner{configBase: func() string { return base }}
		if risk := lr.defaultAssessLeaveRisk(cfg, ""); risk != leaveRiskPenLockSoleOwner {
			t.Fatalf("corrupt penlock.json risk=%v, want leaveRiskPenLockSoleOwner", risk)
		}

		// Valid locked penlock.json but missing/corrupt state store NetworkLockKey -> also fail closed!
		tlPriv := key.NewTLPrivate()
		edPriv, err := penlock.TLPrivateToEd25519(tlPriv)
		if err != nil {
			t.Fatal(err)
		}
		keyHex := hex.EncodeToString(edPriv.Public().(ed25519.PublicKey))
		if err := os.Remove(filepath.Join(dir, penlockrt.PinStateFilename)); err != nil {
			t.Fatal(err)
		}
		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := mgr.SetPinState(&penlockrt.PinState{
			Version:        penlockrt.PinStateVersion,
			Enabled:        true,
			PenZone:        zone,
			GenesisAUMHash: genHex,
			TKAStateID:     hex.EncodeToString(sid[:]),
			HeadAUMHash:    genHex,
			CoreNodePubKey: strings.Repeat("bb", penlock.PubKeySize),
			ActiveKeys:     map[string]string{keyHex: keyHex},
			CanonicalChain: map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{keyHex}}},
		}); err != nil {
			t.Fatal(err)
		}
		if risk := lr.defaultAssessLeaveRisk(cfg, ""); risk != leaveRiskPenLockSoleOwner {
			t.Fatalf("missing NetworkLockKey on locked pen risk=%v, want leaveRiskPenLockSoleOwner", risk)
		}
		// N-4: non-TTY bare --force MUST NOT bypass Pen Lock sole-owner guard; exact --confirm-destroy-owner-key=<zone> is required!
		lr.ui = &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, IsTerminalFn: func() bool { return false }}
		if _, err := lr.checkCanLeaveWithRisk(leaveTarget{zone: zone, cfg: cfg}, options{force: true}); err == nil || !strings.Contains(err.Error(), "--confirm-destroy-owner-key") {
			t.Fatalf("non-TTY --force alone on Pen Lock sole owner: err=%v, want --confirm-destroy-owner-key refusal (N-4)", err)
		}
		if _, err := lr.checkCanLeaveWithRisk(leaveTarget{zone: zone, cfg: cfg}, options{confirmDestroyOwnerKey: zone}); err != nil {
			t.Fatalf("non-TTY --confirm-destroy-owner-key=%s failed: %v", zone, err)
		}
	})

	t.Run("non-sole active Owner signing key triggers leaveRiskActiveOwnerKey warning and blocks auto-delete (M5)", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		dir := filepath.Join(base, zone)
		cfg := &state.AgentConfig{Zone: zone, LoginServer: "https://guard.gate.example.com", DNSServer: "100.64.0.1", Hostname: "owner-2"}
		if err := cfg.Save(dir); err != nil {
			t.Fatal(err)
		}
		tl1 := key.NewTLPrivate()
		ed1, _ := penlock.TLPrivateToEd25519(tl1)
		k1 := hex.EncodeToString(ed1.Public().(ed25519.PublicKey))
		tl2 := key.NewTLPrivate()
		ed2, _ := penlock.TLPrivateToEd25519(tl2)
		k2 := hex.EncodeToString(ed2.Public().(ed25519.PublicKey))

		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := mgr.SetPinState(&penlockrt.PinState{
			Version:        penlockrt.PinStateVersion,
			Enabled:        true,
			PenZone:        zone,
			GenesisAUMHash: genHex,
			TKAStateID:     hex.EncodeToString(sid[:]),
			HeadAUMHash:    genHex,
			CoreNodePubKey: strings.Repeat("bb", penlock.PubKeySize),
			ActiveKeys:     map[string]string{k1: k1, k2: k2},
			CanonicalChain: map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{k1, k2}}},
		}); err != nil {
			t.Fatal(err)
		}
		writeTestNetworkLockKey(t, dir, tl1)

		var out, errOut bytes.Buffer
		lr := &leaveRunner{
			ui: &ui.UI{
				Out:          &out,
				Err:          &errOut,
				IsTerminalFn: func() bool { return false },
			},
			configBase: func() string { return base },
			hostsBase:  func() string { return filepath.Join(base, "hosts") },
			leaveOne:   func(leaveTarget) error { t.Fatal("leaveOne must not run without confirmation"); return nil },
		}
		if risk := lr.defaultAssessLeaveRisk(cfg, ""); risk != leaveRiskActiveOwnerKey {
			t.Fatalf("multi-owner active key risk=%v, want leaveRiskActiveOwnerKey", risk)
		}
		if _, err := lr.checkCanLeaveWithRisk(leaveTarget{zone: zone, cfg: cfg}, options{}); err == nil || !strings.Contains(err.Error(), "lock remove-key --reason routine") {
			t.Fatalf("checkCanLeaveWithRisk err=%v, want routine remove-key guidance", err)
		}
		if err := lr.removeConfirmedDeletedPen(zone); err == nil || !strings.Contains(err.Error(), "active Pen Lock Owner signing key") {
			t.Fatalf("removeConfirmedDeletedPen multi-owner err=%v, want active-owner refusal", err)
		}
	})

	t.Run("non-owner member on locked pen is allowed to auto-clean confirmed deleted pen", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		dir := filepath.Join(base, zone)
		cfg := &state.AgentConfig{Zone: zone, LoginServer: "https://guard.gate.example.com", DNSServer: "100.64.0.1", Hostname: "member-box"}
		if err := cfg.Save(dir); err != nil {
			t.Fatal(err)
		}
		ownerTL := key.NewTLPrivate()
		ownerEd, _ := penlock.TLPrivateToEd25519(ownerTL)
		ownerHex := hex.EncodeToString(ownerEd.Public().(ed25519.PublicKey))
		memberTL := key.NewTLPrivate()

		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := mgr.SetPinState(&penlockrt.PinState{
			Version:        penlockrt.PinStateVersion,
			Enabled:        true,
			PenZone:        zone,
			GenesisAUMHash: genHex,
			TKAStateID:     hex.EncodeToString(sid[:]),
			HeadAUMHash:    genHex,
			CoreNodePubKey: strings.Repeat("bb", penlock.PubKeySize),
			ActiveKeys:     map[string]string{ownerHex: ownerHex},
			CanonicalChain: map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{ownerHex}}},
		}); err != nil {
			t.Fatal(err)
		}
		writeTestNetworkLockKey(t, dir, memberTL)

		left := false
		lr := &leaveRunner{
			ui:         &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
			configBase: func() string { return base },
			hostsBase:  func() string { return filepath.Join(base, "hosts") },
			leaveOne:   func(leaveTarget) error { left = true; return nil },
		}
		if err := lr.removeConfirmedDeletedPen(zone); err != nil {
			t.Fatalf("member removeConfirmedDeletedPen: %v", err)
		}
		if !left {
			t.Fatal("expected leaveOne to run for non-owner member")
		}
	})

	t.Run("reenrollExistingPen refuses to wipe Pen Lock Owner key without explicit typed zone confirmation (SF-3) and wipes once confirmed (H6)", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		existing := &state.AgentConfig{
			Zone:        zone,
			LoginServer: "https://guard.gate.example.com",
			DNSServer:   "100.64.0.1",
			Hostname:    "laptop",
			ProxyAddr:   "127.0.0.1:21234",
		}
		if err := existing.Save(dir); err != nil {
			t.Fatal(err)
		}
		tlPriv := key.NewTLPrivate()
		edPriv, err := penlock.TLPrivateToEd25519(tlPriv)
		if err != nil {
			t.Fatal(err)
		}
		keyHex := hex.EncodeToString(edPriv.Public().(ed25519.PublicKey))
		mgr, err := penlockrt.NewManager(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := mgr.SetPinState(&penlockrt.PinState{
			Version:        penlockrt.PinStateVersion,
			Enabled:        true,
			PenZone:        zone,
			GenesisAUMHash: genHex,
			TKAStateID:     hex.EncodeToString(sid[:]),
			HeadAUMHash:    genHex,
			CoreNodePubKey: strings.Repeat("bb", penlock.PubKeySize),
			ActiveKeys:     map[string]string{keyHex: keyHex},
			CanonicalChain: map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{keyHex}}},
		}); err != nil {
			t.Fatal(err)
		}
		writeTestNetworkLockKey(t, dir, tlPriv)
		if err := penlockrt.SaveMemberPrivateKey(dir, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))); err != nil {
			t.Fatal(err)
		}
		if err := agent.SavePendingPenLockJoin(dir, &agent.PendingPenLockJoin{
			PenZone:        zone,
			GenesisAUMHash: genHex,
		}); err != nil {
			t.Fatal(err)
		}
		if err := agent.WritePenLockTamperMarker(dir, "old tamper"); err != nil {
			t.Fatal(err)
		}

		n := &penapi.NetworkInfo{
			Zone:        zone,
			LoginServer: "https://guard.gate.example.com",
			DNSServer:   "100.64.0.1",
		}
		// SF-3: Unconfirmed re-enroll (even with --force) MUST refuse BEFORE calling acquireKey or wiping anything!
		uNoTTY := &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, IsTerminalFn: func() bool { return false }}
		if _, _, err := reenrollExistingPen(dir, existing, n, "laptop", options{force: true}, uNoTTY, func() (string, string, error) {
			t.Fatal("acquireKey must NOT be called when Pen Lock Owner guard refuses re-enroll (SF-3)")
			return "", "", nil
		}, nil); err == nil {
			t.Fatal("expected reenrollExistingPen refusal without exact zone confirmation (SF-3)")
		}
		if _, serr := os.Stat(filepath.Join(dir, penlockrt.PinStateFilename)); serr != nil {
			t.Fatalf("penlock.json must survive refused re-enroll: %v", serr)
		}

		// With explicit typed zone confirmation (--confirm-destroy-owner-key=<zone>), re-enroll wipes all stale Pen Lock state cleanly (H6).
		_, _, err = reenrollExistingPen(dir, existing, n, "laptop", options{confirmDestroyOwnerKey: zone}, uNoTTY, func() (string, string, error) {
			return "tskey-auth-fresh", "alice", nil
		}, nil)
		if err != nil {
			t.Fatalf("confirmed reenrollExistingPen: %v", err)
		}
		for _, stale := range []string{
			penlockrt.PinStateFilename,
			penlockrt.MemberPrivKeyFilename,
			agent.PendingPenLockJoinFilename,
			agent.PenLockTamperMarkerFilename,
		} {
			if _, serr := os.Stat(filepath.Join(dir, stale)); !os.IsNotExist(serr) {
				t.Errorf("stale Pen Lock file %s survived reenrollExistingPen (stat err=%v)", stale, serr)
			}
		}
	})
}

func TestDesktopLockServiceConnectCodeIPC(t *testing.T) {
	base := t.TempDir()
	zone := "demo.pens.example.com"
	dir := filepath.Join(base, zone)

	tok, err := state.WriteStatusToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	nowTime := time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)
	mgr, err := penlockrt.NewManager(dir, func() time.Time { return nowTime })
	if err != nil {
		t.Fatal(err)
	}
	tlPriv := key.NewTLPrivate()
	edPriv, err := penlock.TLPrivateToEd25519(tlPriv)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(edPriv.Public().(ed25519.PublicKey))
	genHex := strings.Repeat("5a", penlock.HashSize)
	coreHex := strings.Repeat("bb", penlock.PubKeySize)
	var corePub [penlock.PubKeySize]byte
	cb, _ := hex.DecodeString(coreHex)
	copy(corePub[:], cb)
	sid := penlockrt.EncodeTKAStateID(42, 99)
	memberPub, memberPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const expectedMemberUID = "01950000-0000-7000-8000-000000000042"
	if err := penlockrt.SaveMemberPrivateKey(dir, memberPriv); err != nil {
		t.Fatal(err)
	}
	var keyID [penlock.PubKeySize]byte
	copy(keyID[:], edPriv.Public().(ed25519.PublicKey))
	genBytes, _ := hex.DecodeString(genHex)
	delRaw, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
		Version:      1,
		PenZone:      zone,
		TKAStateID:   sid[:],
		MemberID:     expectedMemberUID,
		Handle:       "alice",
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      genBytes,
		IssuedAt:     nowTime.Unix() - 60,
		ExpiresAt:    nowTime.Unix() + 3600,
		SignerKeyID:  keyID[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.SetPinState(&penlockrt.PinState{
		Version:            penlockrt.PinStateVersion,
		Enabled:            true,
		PenZone:            zone,
		GenesisAUMHash:     genHex,
		TKAStateID:         hex.EncodeToString(sid[:]),
		HeadAUMHash:        genHex,
		CoreNodePubKey:     coreHex,
		ActiveKeys:         map[string]string{keyHex: keyHex},
		CanonicalChain:     map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{keyHex}}},
		MemberDelegations:  map[string]string{hex.EncodeToString(memberPub): base64.StdEncoding.EncodeToString(delRaw)},
		OwnerWatermarkUnix: nowTime.Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	// Spin up local TLS home.<zone> mock serving POST /api/devices.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "home." + zone},
		DNSNames:              []string{"home." + zone},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caFile := filepath.Join(t.TempDir(), "home-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOGMAN_ACME_CA_ROOT", caFile)

	var gotKind string
	homeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/devices" {
			http.NotFound(w, r)
			return
		}
		var reqBody struct {
			Kind string `json:"kind"`
		}
		_ = json.NewDecoder(r.Body).Decode(&reqBody)
		gotKind = reqBody.Kind
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         17,
			"code":       "w9q2-m4n7-p3k8",
			"expires_at": int64(1797100000),
		})
	}))
	homeSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	homeSrv.StartTLS()
	defer homeSrv.Close()

	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://demo.gate.example.com",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   "127.0.0.1:18080",
	}
	a := agent.New(cfg, nil)
	a.Dir = dir
	a.StatusToken = tok
	a.PenLock = mgr
	a.PenLockMgr = mgr
	a.Node = &tsnet.Server{Dir: t.TempDir(), ControlURL: "http://127.0.0.1:1", Logf: func(string, ...any) {}}
	defer func() { _ = a.Node.Close() }()
	a.Now = func() time.Time { return nowTime }
	a.PeerIPByNodeKey = func(_ context.Context, np [penlock.PubKeySize]byte) (netip.Addr, error) {
		if np == corePub {
			return netip.MustParseAddr("100.64.0.1"), nil
		}
		return netip.Addr{}, errors.New("unknown")
	}
	a.VerifyPeerNodeKeyForIP = func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error { return nil }
	a.DialMesh = func(dctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, network, homeSrv.Listener.Addr().String())
	}
	stopIPC, err := a.StartPenLockIPCServer(dir)
	if err != nil {
		t.Fatalf("StartPenLockIPCServer: %v", err)
	}
	defer stopIPC()
	if err := cfg.Save(dir); err != nil {
		t.Fatal(err)
	}

	svc := &desktopLockService{configBase: func() string { return base }}
	res, err := svc.ConnectCode(context.Background(), "demo")
	if err != nil {
		t.Fatalf("desktopLockService.ConnectCode: %v", err)
	}
	if gotKind != penlock.KindServer {
		t.Fatalf("POST /api/devices kind = %q, want %q", gotKind, penlock.KindServer)
	}
	if res.PenZone != zone || res.ExpiresAt.Unix() != 1797100000 {
		t.Fatalf("unexpected LockConnectCodeResult: %+v", res)
	}
	kind, parsed, perr := penlock.ClassifyJoinInput(res.Token)
	if perr != nil || kind != penlock.JoinInputPenLockGroup || parsed == nil {
		t.Fatalf("ClassifyJoinInput(%q) = (%v, %+v, %v)", res.Token, kind, parsed, perr)
	}
	defer parsed.Zeroize()
	if parsed.Pen != "demo.gate.example.com" || parsed.Code != "w9q2-m4n7-p3k8" || len(parsed.MemberSeed) != 0 || hex.EncodeToString(parsed.GenesisAUMHash[:]) != genHex || parsed.OwnerMemberUID != expectedMemberUID {
		t.Fatalf("unexpected parsed connect-code token: %+v", parsed)
	}
}
