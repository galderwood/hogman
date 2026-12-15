package mesh

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"
)

func TestParseControlCAPoolIsolatedNoGlobalFallbackMutation(t *testing.T) {
	beforeGODEBUG := os.Getenv("GODEBUG")

	if pool, err := ParseControlCAPool("   "); err != nil || pool != nil {
		t.Fatalf("ParseControlCAPool(empty) = (%v, %v), want (nil, nil)", pool, err)
	}
	if _, err := ParseControlCAPool("not a pem cert"); err == nil {
		t.Fatal("ParseControlCAPool(invalid) succeeded, want error")
	}

	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "per-pen-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	pool, err := ParseControlCAPool(string(pemBytes))
	if err != nil || pool == nil {
		t.Fatalf("ParseControlCAPool(valid) = (%v, %v), want non-nil pool", pool, err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("cert did not verify against per-pen pool: %v", err)
	}
	if got := os.Getenv("GODEBUG"); got != beforeGODEBUG {
		t.Fatalf("ParseControlCAPool mutated GODEBUG from %q to %q", beforeGODEBUG, got)
	}
}
