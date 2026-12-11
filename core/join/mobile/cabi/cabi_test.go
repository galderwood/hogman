//go:build cgo && (android || ios || hogman_mobile_cabi)

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/mobile"
)

func TestCABIRoundTripsAndValidation(t *testing.T) {
	// 1. ParseLink C-ABI round-trip for invite, #d= device code, #c= pen code,
	//    bare <pen>/<code>, server-share rejection, and fragment leak resistance.
	for _, tc := range []struct {
		raw      string
		wantOK   bool
		wantKind string
	}{
		{"https://bobo.gate.example.com/join#t=secret123", true, "invite"},
		{"https://bobo.gate.example.com/join#k=key123", true, "device"},
		{"https://bobo.gate.example.com/join#d=k7m4-p9x2-q3w8", true, "device"},
		{"https://bobo.gate.example.com/join#i=k7m4-p9x2-q3w8", true, "invite"},
		{"https://bobo.gate.example.com/join#c=k7m4-p9x2-q3w8", true, "pen_code"},
		{"bobo/k7m4-p9x2-q3w8", true, "code"},
		{"https://bobo.gate.example.com/join#s=k7m4-p9x2-q3w8", false, ""},
		{"https://bobo.gate.example.com/join#k=key123&for=share", false, ""},
	} {
		out := callParseLink(tc.raw)
		var env struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
			Data  struct {
				Host string `json:"host"`
				Kind string `json:"kind"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("parseLink(%q) invalid JSON %q: %v", tc.raw, out, err)
		}
		if env.OK != tc.wantOK {
			t.Fatalf("parseLink(%q) ok=%v (err=%q), want %v", tc.raw, env.OK, env.Error, tc.wantOK)
		}
		if tc.wantOK && env.Data.Kind != tc.wantKind {
			t.Fatalf("parseLink(%q) kind=%q, want %q", tc.raw, env.Data.Kind, tc.wantKind)
		}
	}

	// Secret fragment must never leak in error strings on malformed URLs.
	const secret = "supersecrettoken987654"
	badOut := callParseLink("https://bobo.gate.example.com/\x7fjoin#t=" + secret)
	if strings.Contains(badOut, secret) {
		t.Fatalf("parseLink leaked secret fragment into C-ABI error: %q", badOut)
	}

	// 2. ListPens on empty dir returns ok:true with empty array.
	dir := t.TempDir()
	listOut := callListPens(dir)
	var listEnv struct {
		OK   bool  `json:"ok"`
		Data []any `json:"data"`
	}
	if err := json.Unmarshal([]byte(listOut), &listEnv); err != nil || !listEnv.OK || len(listEnv.Data) != 0 {
		t.Fatalf("listPens(empty) = %q (err=%v)", listOut, err)
	}

	// 3. Status & StopTunnel return valid JSON envelopes.
	for _, out := range []string{callStatus(), callStopTunnel()} {
		var stEnv struct {
			OK   bool `json:"ok"`
			Data struct {
				State string `json:"state"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(out), &stEnv); err != nil || !stEnv.OK || stEnv.Data.State != "disconnected" {
			t.Fatalf("status/stop = %q (err=%v)", out, err)
		}
	}

	// 4. Invalid key length and zone="." traversal are rejected cleanly across C-ABI.
	badKey := []byte{1, 2, 3}
	leaveBadKey := callLeave(dir, badKey, "bobo.pens.example.com", true)
	if !strings.HasPrefix(leaveBadKey, `{"ok":false`) {
		t.Fatalf("leave(bad key) = %q, want ok:false", leaveBadKey)
	}
	goodKey := make([]byte, 32)
	goodKey[0] = 42
	leaveDot := callLeave(dir, goodKey, ".", true)
	if !strings.HasPrefix(leaveDot, `{"ok":false`) {
		t.Fatalf("leave(zone='.') = %q, want ok:false rejection", leaveDot)
	}

	// 5. UpdateNetwork rejects malformed JSON and accepts valid IP list.
	if out := callUpdateNetwork("not-json", false); !strings.HasPrefix(out, `{"ok":false`) {
		t.Fatalf("updateNetwork(bad) = %q", out)
	}
	if out := callUpdateNetwork(`["1.1.1.1","8.8.8.8"]`, false); !strings.HasPrefix(out, `{"ok":true`) {
		t.Fatalf("updateNetwork(good) = %q", out)
	}
}

func TestCopyStateKeyRejectsInvalid(t *testing.T) {
	if _, err := testCopyStateKey(nil); err == nil {
		t.Fatal("expected error for nil key ptr")
	}
	if _, err := testCopyStateKey(make([]byte, 16)); err == nil {
		t.Fatal("expected error for 16-byte key")
	}
}

func TestCABIBuildModeRelease(t *testing.T) {
	if got := callIsDebugBuild(); got != 0 {
		t.Fatalf("hogman_is_debug_build() = %d in release build, want 0", got)
	}
}

func TestCABIPenLockParseLinkAndCallRoundTrips(t *testing.T) {
	// 1. ParseLink C-ABI round-trip for Pen Lock tokens and disallowed seed URLs.
	genesis := sha256.Sum256([]byte("cabi-penlock-genesis"))
	seed := bytes.Repeat([]byte{0x91}, ed25519.SeedSize)
	inviteTok, err := penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            "bobo.gate.example.com",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: genesis,
		MemberSeed:     seed,
	})
	if err != nil {
		t.Fatal(err)
	}
	groupTok, err := penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            "bobo.gate.example.com",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: genesis,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		raw      string
		wantOK   bool
		wantKind string
		wantSeed bool
	}{
		{inviteTok, true, "penlock_invite", true},
		{groupTok, true, "penlock_group", false},
		{"hogman://join#m=SECRET_CABI_SEED_123456", false, "", false},
		{"https://bobo.gate.example.com/join#m=SECRET_CABI_SEED_123456", false, "", false},
	} {
		out := callParseLink(tc.raw)
		if !tc.wantOK && strings.Contains(out, "SECRET_CABI_SEED_123456") {
			t.Fatalf("hogman_parse_link leaked secret into error: %q", out)
		}
		var env struct {
			OK   bool `json:"ok"`
			Data struct {
				Kind    string `json:"kind"`
				PenLock bool   `json:"pen_lock"`
				HasSeed bool   `json:"has_seed"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("parseLink(%q) invalid JSON %q: %v", tc.raw, out, err)
		}
		if env.OK != tc.wantOK {
			t.Fatalf("parseLink(%q) ok=%v, want %v (raw=%s)", tc.raw, env.OK, tc.wantOK, out)
		}
		if tc.wantOK && (env.Data.Kind != tc.wantKind || !env.Data.PenLock || env.Data.HasSeed != tc.wantSeed) {
			t.Fatalf("parseLink(%q) data=%+v", tc.raw, env.Data)
		}
	}

	// 2. Seed an offline locked pen directory with an expired (>180d) attestation.
	dataDir := t.TempDir()
	zone := "bobo.pens.example.com"
	penDir := filepath.Join(dataDir, "pens", zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	metaBytes, _ := json.Marshal(mobile.PenMeta{
		Zone:        zone,
		LoginServer: "https://bobo.gate.example.com",
		Portal:      "https://home." + zone,
		DNSServer:   "100.64.0.1",
		Hostname:    "phone",
		PenLock:     true,
	})
	if err := os.WriteFile(filepath.Join(penDir, "pen.json"), metaBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	stateKey := make([]byte, mobile.StateKeyLen)
	stateKey[0] = 99
	store, err := mobile.NewEncryptedStateStore(penDir, zone, stateKey)
	if err != nil {
		t.Fatal(err)
	}
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(ownerPriv)
	ownerHex := hex.EncodeToString(ownerPub)
	genHex := hex.EncodeToString(genesis[:])
	sidHash := sha256.Sum256([]byte("cabi-state-id"))
	var sid [penlock.StateIDSize]byte
	copy(sid[:], sidHash[:penlock.StateIDSize])
	corePub := penlock.NodePublicBytes(key.NewNode().Public())
	devNodePub := penlock.NodePublicBytes(key.NewNode().Public())
	expiredAt := time.Now().Unix() - 86400

	attRaw, err := penlock.SignDeviceAttestation(ownerPriv, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  sid[:],
		NodePubKey:  devNodePub[:],
		MemberID:    "01960000-0000-7000-8000-000000000001",
		Handle:      "alice",
		Kind:        penlock.KindPersonal,
		Role:        penlock.RoleOwner,
		DeviceLabel: "phone",
		RoleEpoch:   1,
		TKAHead:     genesis[:],
		IssuedAt:    expiredAt - 180*86400,
		ExpiresAt:   expiredAt,
	})
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := penlockrt.NewManagerWithStorage(mobile.NewEncryptedPinStateStorage(store, mobile.DefaultMobilePinStateMaxBytes), nil)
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
		CoreNodePubKey: hex.EncodeToString(corePub[:]),
		ActiveKeys:     map[string]string{ownerHex: ownerHex},
		CanonicalChain: map[string]penlockrt.PersistedChainEntry{genHex: {Height: 0, AddedKeyIDs: []string{ownerHex}}},
		DeviceAttestations: map[string]string{
			"direct:" + hex.EncodeToString(devNodePub[:]): base64.StdEncoding.EncodeToString(attRaw),
		},
		OwnerWatermarkUnix: expiredAt,
		LastSyncedUnix:     expiredAt,
	}); err != nil {
		t.Fatal(err)
	}
	store.Close()

	// 3. hogman_pen_lock_call("status") succeeds offline and surfaces revive_required=true.
	statusOut := callPenLockCall(dataDir, stateKey, zone, "status", "{}")
	var statusEnv struct {
		OK   bool                         `json:"ok"`
		Data mobile.PenLockStatusResponse `json:"data"`
	}
	if err := json.Unmarshal([]byte(statusOut), &statusEnv); err != nil || !statusEnv.OK {
		t.Fatalf("hogman_pen_lock_call(status) = %s (err=%v)", statusOut, err)
	}
	if !statusEnv.Data.Locked || !statusEnv.Data.ReviveRequired || statusEnv.Data.EarliestExpiryUnix != expiredAt {
		t.Fatalf("unexpected C-ABI status data: %+v", statusEnv.Data)
	}

	// 4. hogman_pen_lock_call("reset_clock_watermark") rejects confirmed:false and accepts confirmed:true.
	badWM := callPenLockCall(dataDir, stateKey, zone, "reset_clock_watermark", `{"confirmed":false}`)
	if !strings.Contains(badWM, `"error_code":"confirmation_required"`) {
		t.Fatalf("reset_clock_watermark(false) = %s, want confirmation_required", badWM)
	}
	goodWM := callPenLockCall(dataDir, stateKey, zone, "reset_clock_watermark", `{"confirmed":true}`)
	if !strings.HasPrefix(goodWM, `{"ok":true`) {
		t.Fatalf("reset_clock_watermark(true) = %s, want ok:true", goodWM)
	}

	// 5. Invalid key length and unknown op fail closed cleanly.
	if out := callPenLockCall(dataDir, []byte{1, 2, 3}, zone, "status", "{}"); !strings.HasPrefix(out, `{"ok":false`) {
		t.Fatalf("bad key pen_lock_call = %s", out)
	}
	if out := callPenLockCall(dataDir, stateKey, zone, "nonexistent_op", "{}"); !strings.Contains(out, `"error_code":"unknown_op"`) {
		t.Fatalf("unknown op pen_lock_call = %s", out)
	}
}
