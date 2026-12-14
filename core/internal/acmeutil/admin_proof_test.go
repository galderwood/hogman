package acmeutil

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestPensParentZoneAndAdminFQDN(t *testing.T) {
	t.Parallel()
	cases := []struct {
		penZone    string
		wantParent string
		wantOK     bool
	}{
		{"alpha.pens.hogman.network", "pens.hogman.network", true},
		{"ALPHA.PENS.HOGMAN.NETWORK.", "pens.hogman.network", true},
		{"alpha.pens.staging.hogman.network", "pens.staging.hogman.network", true},
		{"alpha.pens.example.test", "pens.example.test", true},
		{"demo.pens.example", "pens.example", true},
		{"bobo.hogman", "", false},
		{"hogman", "", false},
		{"", "", false},
		{".alpha.pens.hogman.network", "", false},
		{"alpha..pens.hogman.network", "", false},
		{"-bad.pens.hogman.network", "", false},
		{"alpha.-bad.hogman.network", "", false},
		{"alpha.pens.hogman.network/foo", "", false},
	}
	for _, tc := range cases {
		got, ok := PensParentZone(tc.penZone)
		if ok != tc.wantOK || got != tc.wantParent {
			t.Errorf("PensParentZone(%q) = (%q, %v), want (%q, %v)", tc.penZone, got, ok, tc.wantParent, tc.wantOK)
		}
	}

	const validLabel = "admin-k7m3x5p2q4w6"
	if got := AdminFQDN(validLabel, "alpha.pens.hogman.network"); got != "admin-k7m3x5p2q4w6.pens.hogman.network" {
		t.Fatalf("AdminFQDN = %q", got)
	}
	if got := AdminURL(validLabel, "alpha.pens.staging.hogman.network."); got != "https://admin-k7m3x5p2q4w6.pens.staging.hogman.network/" {
		t.Fatalf("AdminURL = %q", got)
	}
	if got := AdminURL(validLabel, "bobo.hogman"); got != "" {
		t.Fatalf("AdminURL(2-label zone) = %q, want empty", got)
	}
	for _, badLabel := range []string{
		"", "admin-", "admin-short", "admin-toolongabcdefg",
		"admin-0189abcdef23", // 0, 1, 8, 9 invalid in RFC 4648 base32
		"ADMIN-k7m3x5p2q4w6", "other-k7m3x5p2q4w6", "sub.admin-k7m3x5p2q4w6",
	} {
		if ValidAdminLabel(badLabel) {
			t.Errorf("ValidAdminLabel(%q) = true, want false", badLabel)
		}
		if got := AdminURL(badLabel, "alpha.pens.hogman.network"); got != "" {
			t.Errorf("AdminURL(%q) = %q, want empty", badLabel, got)
		}
	}
}

func TestDeriveAdminLabelAndProofSignVerify(t *testing.T) {
	t.Parallel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	label, err := DeriveAdminLabel(pub)
	if err != nil {
		t.Fatalf("DeriveAdminLabel: %v", err)
	}
	// Cross-check against exact spec formula.
	sum := sha256.Sum256(append([]byte("hogman-admin-host-v1:"), pub...))
	wantLabel := "admin-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))[:12]
	if label != wantLabel || !ValidAdminLabel(label) || len(label) != 18 {
		t.Fatalf("label = %q, want %q", label, wantLabel)
	}

	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	parent := "pens.hogman.network"
	challenge := "_acme-challenge." + label + "." + parent
	val := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	for _, tc := range []struct {
		action string
		value  string
	}{
		{"set", val},
		{"delete", val},
		{"check", ""},
	} {
		proof, err := SignAdminACMEProof(priv, tc.action, challenge, tc.value, now)
		if err != nil {
			t.Fatalf("SignAdminACMEProof(%s): %v", tc.action, err)
		}
		if err := VerifyAdminACMEProof(parent, tc.action, challenge, tc.value, proof, now); err != nil {
			t.Fatalf("VerifyAdminACMEProof(%s): %v", tc.action, err)
		}
		// Exact +/- 300s boundary succeeds; +/- 301s fails.
		if err := VerifyAdminACMEProof(parent, tc.action, challenge, tc.value, proof, now.Add(300*time.Second)); err != nil {
			t.Fatalf("VerifyAdminACMEProof(+300s): %v", err)
		}
		if err := VerifyAdminACMEProof(parent, tc.action, challenge, tc.value, proof, now.Add(-300*time.Second)); err != nil {
			t.Fatalf("VerifyAdminACMEProof(-300s): %v", err)
		}
		if err := VerifyAdminACMEProof(parent, tc.action, challenge, tc.value, proof, now.Add(301*time.Second)); err == nil {
			t.Fatalf("VerifyAdminACMEProof(+301s) unexpectedly succeeded")
		}
		if err := VerifyAdminACMEProof(parent, tc.action, challenge, tc.value, proof, now.Add(-301*time.Second)); err == nil {
			t.Fatalf("VerifyAdminACMEProof(-301s) unexpectedly succeeded")
		}
	}

	// Negative security cases.
	setProof, err := SignAdminACMEProof(priv, "set", challenge, val, now)
	if err != nil {
		t.Fatal(err)
	}
	// Wrong action replay (set proof used for delete or check).
	if err := VerifyAdminACMEProof(parent, "delete", challenge, val, setProof, now); err == nil {
		t.Fatal("expected set proof replayed as delete to fail")
	}
	if err := VerifyAdminACMEProof(parent, "check", challenge, "", setProof, now); err == nil {
		t.Fatal("expected set proof replayed as check to fail")
	}
	// Wrong TXT value.
	if err := VerifyAdminACMEProof(parent, "set", challenge, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", setProof, now); err == nil {
		t.Fatal("expected mismatched TXT value to fail")
	}
	// Wrong parent zone / sub-label / wildcard.
	for _, badChallenge := range []string{
		"_acme-challenge.sub." + label + "." + parent,
		"_acme-challenge.*." + label + "." + parent,
		"_acme-challenge." + label + ".pens.other.network",
		label + "." + parent,
	} {
		if err := VerifyAdminACMEProof(parent, "set", badChallenge, val, setProof, now); err == nil {
			t.Errorf("expected bad challenge %q to fail", badChallenge)
		}
	}
	// Wrong keypair signing for another laptop's label.
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherSig := ed25519.Sign(otherPriv, CanonicalAdminACMEProofMessage("set", challenge, val, now.Unix()))
	forged := &AdminProof{
		PubKeyB64:    base64.StdEncoding.EncodeToString(otherPub),
		Timestamp:    now.Unix(),
		SignatureB64: base64.StdEncoding.EncodeToString(otherSig),
	}
	if err := VerifyAdminACMEProof(parent, "set", challenge, val, forged, now); err == nil {
		t.Fatal("expected other keypair proof to fail label binding")
	}
	// Forged signature under real pubkey.
	forged2 := *setProof
	forged2.SignatureB64 = base64.StdEncoding.EncodeToString(otherSig)
	if err := VerifyAdminACMEProof(parent, "set", challenge, val, &forged2, now); err == nil {
		t.Fatal("expected forged signature to fail")
	}
	// Nil proof / embedded whitespace in base64.
	if err := VerifyAdminACMEProof(parent, "set", challenge, val, nil, now); err == nil {
		t.Fatal("expected nil proof to fail")
	}
	badWS := *setProof
	badWS.PubKeyB64 = setProof.PubKeyB64 + "\n"
	if err := VerifyAdminACMEProof(parent, "set", challenge, val, &badWS, now); err == nil {
		t.Fatal("expected base64 with newline to fail")
	}
}
