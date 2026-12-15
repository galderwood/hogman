package updater

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/releasesig"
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
	pqPubPEM := pem.EncodeToMemory(&pem.Block{Type: releasesig.PEMTypeMLDSA87Pub, Bytes: pqPub.Bytes()})
	return edPub, edPriv, pqPub, pqPriv, edPubPEM, pqPubPEM
}

func TestFetchVerifiedSHA256URLHTTPGuards(t *testing.T) {
	t.Parallel()
	edPub, edPriv, pqPub, pqPriv, _, _ := genTestReleaseKeys(t)
	binName := "hogman-Linux-x86_64"
	wantHex := strings.Repeat("12", 32)
	manifest := []byte("# hogman-release-version: 2026.12.14-aaaaaaa\n# hogman-release-serial: 1797200000\n" + wantHex + "  " + binName + "\n")
	edSig, pqEnv, err := releasesig.SignDualManifest(manifest, edPriv, pqPriv, ReleaseSigContext)
	if err != nil {
		t.Fatal(err)
	}
	unstampedManifest := []byte(wantHex + "  " + binName + "\n")
	unstampedEdSig, unstampedPQEnv, err := releasesig.SignDualManifest(unstampedManifest, edPriv, pqPriv, ReleaseSigContext)
	if err != nil {
		t.Fatal(err)
	}

	var serveManifest, serveEdSig, servePQEnv []byte
	var missingEd, missingPQ bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hogman-SHA256SUMS":
			_, _ = w.Write(serveManifest)
		case "/hogman-SHA256SUMS.sig":
			if missingEd {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(serveEdSig)
		case "/hogman-SHA256SUMS.mldsa87.sig":
			if missingPQ {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(servePQEnv)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	host := strings.TrimPrefix(srv.URL, "https://")
	client, err := HTTPClient("", caPEM, host, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sumsURL := srv.URL + "/hogman-SHA256SUMS"

	// 1. Valid dual-signed manifest with signed version + serial succeeds.
	serveManifest, serveEdSig, servePQEnv = manifest, edSig, pqEnv
	gotManifest, err := FetchVerifiedManifestURL(client, sumsURL, binName, []ed25519.PublicKey{edPub}, []*mldsa.PublicKey{pqPub}, ReleaseSigContext)
	if err != nil || gotManifest.Digest != wantHex || gotManifest.Version != "2026.12.14-aaaaaaa" || gotManifest.Serial != 1797200000 {
		t.Fatalf("valid FetchVerifiedManifestURL = (%+v, %v), want digest=%q version=2026.12.14-aaaaaaa serial=1797200000", gotManifest, err, wantHex)
	}

	// 1b. Dual-signed manifest missing required signed version/serial headers fails closed.
	serveManifest, serveEdSig, servePQEnv = unstampedManifest, unstampedEdSig, unstampedPQEnv
	if _, err := FetchVerifiedManifestURL(client, sumsURL, binName, []ed25519.PublicKey{edPub}, []*mldsa.PublicKey{pqPub}, ReleaseSigContext); err == nil || !strings.Contains(err.Error(), "anti-rollback metadata") {
		t.Fatalf("unstamped manifest err = %v, want anti-rollback metadata error", err)
	}
	serveManifest, serveEdSig, servePQEnv = manifest, edSig, pqEnv

	// 2. Production FetchExpectedSHA256URL rejects test-key-signed manifest (enforces pinned prod keys).
	if _, err := FetchExpectedSHA256URL(client, sumsURL, binName); err == nil {
		t.Fatal("FetchExpectedSHA256URL unexpectedly accepted untrusted test key")
	}

	// 3. Missing .sig fails closed with clear message.
	missingEd = true
	if _, err := FetchVerifiedSHA256URL(client, sumsURL, binName, []ed25519.PublicKey{edPub}, []*mldsa.PublicKey{pqPub}, ReleaseSigContext); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing .sig err = %v, want missing signature error", err)
	}
	missingEd = false

	// 4. Missing .mldsa87.sig fails closed (strict AND).
	missingPQ = true
	if _, err := FetchVerifiedSHA256URL(client, sumsURL, binName, []ed25519.PublicKey{edPub}, []*mldsa.PublicKey{pqPub}, ReleaseSigContext); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing .mldsa87.sig err = %v, want missing signature error", err)
	}
	missingPQ = false

	// 5. Oversized Ed25519 sig fails closed before verification.
	serveEdSig = append(append([]byte{}, edSig...), 0x42)
	if _, err := FetchVerifiedSHA256URL(client, sumsURL, binName, []ed25519.PublicKey{edPub}, []*mldsa.PublicKey{pqPub}, ReleaseSigContext); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("oversized .sig err = %v, want size limit error", err)
	}
}
