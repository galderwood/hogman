package releasesig

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func genTestReleaseKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, *mldsa.PublicKey, *mldsa.PrivateKey, []byte, []byte) {
	t.Helper()
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	edPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER})

	pqPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	pqPub := pqPriv.PublicKey()
	pqPubPEM := pem.EncodeToMemory(&pem.Block{Type: PEMTypeMLDSA87Pub, Bytes: pqPub.Bytes()})
	return edPub, edPriv, pqPub, pqPriv, edPubPEM, pqPubPEM
}

func TestPinnedReleaseKeyringsParseCleanly(t *testing.T) {
	t.Parallel()
	edKeys, pqKeys, err := PinnedReleaseKeyrings()
	if err != nil {
		t.Fatalf("PinnedReleaseKeyrings: %v", err)
	}
	if len(edKeys) == 0 || len(pqKeys) == 0 {
		t.Fatalf("expected non-empty pinned keyrings, got ed=%d pq=%d", len(edKeys), len(pqKeys))
	}
	if UsingE2ETestKeys() {
		t.Fatal("default unit test build must not have UsingE2ETestKeys() == true")
	}
}

func TestDualManifestSignVerifyAndStrictAND(t *testing.T) {
	t.Parallel()
	edPub1, edPriv1, pqPub1, pqPriv1, edPubPEM1, pqPubPEM1 := genTestReleaseKeys(t)
	_, edPriv2, _, pqPriv2, edPubPEM2, pqPubPEM2 := genTestReleaseKeys(t)

	// Multi-key rotation ring containing key 1 + key 2.
	edRing, err := ParseEd25519PubKeysPEM(append(append([]byte{}, edPubPEM1...), edPubPEM2...))
	if err != nil {
		t.Fatalf("ParseEd25519PubKeysPEM: %v", err)
	}
	pqRing, err := ParseMLDSA87PubKeysPEM(append(append([]byte{}, pqPubPEM1...), pqPubPEM2...))
	if err != nil {
		t.Fatalf("ParseMLDSA87PubKeysPEM: %v", err)
	}

	manifest := []byte(strings.Repeat("ab", 32) + "  hogman-Linux-x86_64\n")
	edSig, pqEnv, err := SignDualManifest(manifest, edPriv2, pqPriv2, ReleaseSigContext)
	if err != nil {
		t.Fatalf("SignDualManifest: %v", err)
	}

	// Happy path against rotation ring.
	if err := VerifyDualManifestSignature(manifest, edSig, pqEnv, edRing, pqRing, ReleaseSigContext); err != nil {
		t.Fatalf("VerifyDualManifestSignature valid: %v", err)
	}

	// Strict AND: good Ed25519 + untrusted ML-DSA-87 key fails closed.
	if err := VerifyDualManifestSignature(manifest, edSig, pqEnv, edRing, []*mldsa.PublicKey{pqPub1}, ReleaseSigContext); err == nil {
		t.Fatal("expected failure when ML-DSA-87 key is untrusted")
	}

	// Strict AND: untrusted Ed25519 + good ML-DSA-87 key fails closed.
	if err := VerifyDualManifestSignature(manifest, edSig, pqEnv, []ed25519.PublicKey{edPub1}, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected failure when Ed25519 key is untrusted")
	}

	// Cross-context replay (signature minted for another context presented as client release) fails closed.
	otherEdSig, otherPQEnv, err := SignDualManifest(manifest, edPriv1, pqPriv1, "other-release-context-v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDualManifestSignature(manifest, otherEdSig, otherPQEnv, edRing, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected cross-context replay to fail closed")
	}

	// Tampered manifest fails closed.
	tampered := []byte(strings.Repeat("cd", 32) + "  hogman-Linux-x86_64\n")
	if err := VerifyDualManifestSignature(tampered, edSig, pqEnv, edRing, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected tampered manifest to fail closed")
	}

	// Truncated or oversized Ed25519 signature fails closed.
	if err := VerifyDualManifestSignature(manifest, edSig[:63], pqEnv, edRing, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected truncated Ed25519 sig to fail closed")
	}
	if err := VerifyDualManifestSignature(manifest, append(append([]byte{}, edSig...), 0), pqEnv, edRing, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected oversized Ed25519 sig to fail closed")
	}

	// Empty manifest fails closed.
	if err := VerifyDualManifestSignature(nil, edSig, pqEnv, edRing, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected empty manifest to fail closed")
	}
}

func TestManifestMetadataStampAndParse(t *testing.T) {
	t.Parallel()
	raw := []byte(strings.Repeat("ab", 32) + "  hogman-Linux-x86_64\n")
	stamped, err := StampManifestMetadata(raw, "2026.12.14-a84a9e1", 1797200000)
	if err != nil {
		t.Fatalf("StampManifestMetadata: %v", err)
	}
	meta, err := ParseManifestMetadata(stamped)
	if err != nil {
		t.Fatalf("ParseManifestMetadata: %v", err)
	}
	if meta.Version != "2026.12.14-a84a9e1" || meta.Serial != 1797200000 {
		t.Fatalf("meta = %+v, want version=2026.12.14-a84a9e1 serial=1797200000", meta)
	}

	// Double-stamping fails closed.
	if _, err := StampManifestMetadata(stamped, "2026.12.14-a84a9e1", 1797200000); err == nil {
		t.Fatal("expected double-stamp to fail closed")
	}

	// Leading 'v' or zero serial rejected.
	if _, err := StampManifestMetadata(raw, "v2026.12.14-a84a9e1", 1); err == nil {
		t.Fatal("expected leading v version to fail closed")
	}
	if _, err := StampManifestMetadata(raw, "2026.12.14-a84a9e1", 0); err == nil {
		t.Fatal("expected serial=0 to fail closed")
	}

	// Missing, duplicate, zero, or malformed headers fail closed.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"missing_both", string(raw)},
		{"missing_serial", "# hogman-release-version: 2026.12.14-a84a9e1\n" + string(raw)},
		{"missing_version", "# hogman-release-serial: 42\n" + string(raw)},
		{"zero_serial", "# hogman-release-version: 2026.12.14-a84a9e1\n# hogman-release-serial: 0\n" + string(raw)},
		{"leading_zero_serial", "# hogman-release-version: 2026.12.14-a84a9e1\n# hogman-release-serial: 042\n" + string(raw)},
		{"negative_serial", "# hogman-release-version: 2026.12.14-a84a9e1\n# hogman-release-serial: -1\n" + string(raw)},
		{"duplicate_version", "# hogman-release-version: 2026.12.14-a84a9e1\n# hogman-release-version: 2026.12.15-bbbbbbb\n# hogman-release-serial: 42\n" + string(raw)},
		{"duplicate_serial", "# hogman-release-version: 2026.12.14-a84a9e1\n# hogman-release-serial: 42\n# hogman-release-serial: 43\n" + string(raw)},
		{"leading_v_version", "# hogman-release-version: v2026.12.14-a84a9e1\n# hogman-release-serial: 42\n" + string(raw)},
		{"traversal_version", "# hogman-release-version: 2026..14\n# hogman-release-serial: 42\n" + string(raw)},
		{"unknown_header", "# hogman-release-version: 2026.12.14-a84a9e1\n# hogman-release-serial: 42\n# hogman-release-extra: x\n" + string(raw)},
	} {
		if _, err := ParseManifestMetadata([]byte(tc.body)); err == nil {
			t.Fatalf("ParseManifestMetadata(%s) unexpectedly succeeded", tc.name)
		}
	}
}
