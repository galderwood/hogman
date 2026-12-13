package certaudit

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func writeSelfSignedLeafCert(t *testing.T, acmeDir, fqdn, serialHex string, notBefore, notAfter time.Time) {
	t.Helper()
	certDir := filepath.Join(acmeDir, "certificates", "acme-v02.api.letsencrypt.org-directory", fqdn)
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial := new(big.Int)
	if _, ok := serial.SetString(serialHex, 16); !ok {
		t.Fatalf("invalid serial hex %q", serialHex)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: fqdn},
		DNSNames:     []string{fqdn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(certDir, fqdn+".crt"), leafPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAuditCertsHostsBaseHostnamesAndACMESerials(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgBase := filepath.Join(tmp, "hogman")
	sharesDir := filepath.Join(tmp, "hogman-shares")
	hostsDir := filepath.Join(tmp, "hogman-hosts")
	zone := "meadow.pens.example.test"

	penDir := filepath.Join(cfgBase, zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://meadow.gate.example.test",
		ProxyAddr:   "127.0.0.1:21235",
	}
	if err := cfg.Save(penDir); err != nil {
		t.Fatal(err)
	}

	consoleFQDN := "console-box." + zone
	shareFQDN := "photos." + zone
	if err := hostd.SaveHostConfig(hostsDir, &hostd.HostConfig{
		Version:    hostd.HostConfigVersion,
		PrimaryPen: zone,
	}); err != nil {
		t.Fatal(err)
	}
	if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
		Version:        hostd.PenConfigVersion,
		Zone:           zone,
		LoginServer:    cfg.LoginServer,
		PenLocked:      true,
		OwnerMemberUID: "01950000-0000-7000-8000-000000000001",
		ConsoleEnabled: true,
		ConsoleFQDN:    consoleFQDN,
		Shares: []hostd.ShareSpec{
			{FQDN: shareFQDN, Name: "photos", Target: "/srv/photos", Folder: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	acmeDir, err := state.HostPenACMEDir(hostsDir, zone)
	if err != nil {
		t.Fatal(err)
	}
	curNotBefore := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	curNotAfter := time.Date(2027, 1, 30, 0, 0, 0, 0, time.UTC)
	consoleSerial := "01aa22bb33cc44dd55ee66ff"
	shareSerial := "09ff88ee77dd66cc55bb44aa"
	sharePriorSerial := "0123456789abcdef01234567"

	writeSelfSignedLeafCert(t, acmeDir, consoleFQDN, consoleSerial, curNotBefore, curNotAfter)
	writeSelfSignedLeafCert(t, acmeDir, shareFQDN, shareSerial, curNotBefore, curNotAfter)
	if err := os.WriteFile(
		filepath.Join(acmeDir, share.IssuedSerialsFilename),
		[]byte(shareFQDN+" "+sharePriorSerial+"\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	var ctBody string
	ctSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(ctBody))
	}))
	defer ctSrv.Close()

	runAudit := func(jsonOut bool) (string, error) {
		var out, errBuf bytes.Buffer
		r := NewRunner(&ui.UI{Out: &out, Err: &errBuf}, "test", "hogman")
		r.configBase = func() string { return cfgBase }
		r.sharesBase = func() string { return sharesDir }
		r.hostsBase = func() string { return hostsDir }
		r.now = func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) }
		r.ctBaseURL = ctSrv.URL + "/"
		r.ctClient = ctSrv.Client()
		r.verifyEndpoint = func(string, *state.AgentConfig) (agent.EndpointState, agent.EndpointDetail) {
			return agent.EndpointUp, agent.EndpointDetail{Verified: true}
		}
		// Directory intentionally omits unlisted consoleFQDN and shareFQDN to verify
		// HostsBase pen.json supplies them directly.
		r.fetchDirectory = func(context.Context, *state.AgentConfig) ([]string, error) {
			return nil, nil
		}
		err := r.Run([]string{zone}, Options{JSONOut: jsonOut})
		return out.String(), err
	}

	// 1. Legitimate hostd console cert, current share cert, and historical renewal serial all pass cleanly.
	ctBody = `[
		{"id":1,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + consoleFQDN + `","serial_number":"` + consoleSerial + `","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":2,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + shareFQDN + `","serial_number":"` + shareSerial + `","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":3,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + shareFQDN + `","serial_number":"` + sharePriorSerial + `","not_before":"2026-09-15T00:00:00","not_after":"2026-12-15T00:00:00"}
	]`
	jsonOK, err := runAudit(true)
	if err != nil {
		t.Fatalf("clean hostd audit failed: %v\n%s", err, jsonOK)
	}
	var repOK Report
	if err := json.Unmarshal([]byte(jsonOK), &repOK); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if !repOK.OK || repOK.UnexpectedCount != 0 || len(repOK.LocalCertWarnings) != 0 {
		t.Fatalf("repOK = %+v, want OK=true UnexpectedCount=0 no warnings", repOK)
	}
	knownJoined := strings.Join(repOK.KnownNames, ",")
	if !strings.Contains(knownJoined, consoleFQDN) || !strings.Contains(knownJoined, shareFQDN) {
		t.Fatalf("KnownNames = %v, want both %s and %s", repOK.KnownNames, consoleFQDN, shareFQDN)
	}
	for _, f := range repOK.Findings {
		if !f.LocalShare || f.LocalSerialMatch == nil || !*f.LocalSerialMatch {
			t.Fatalf("expected LocalShare=true and LocalSerialMatch=true for %+v", f)
		}
	}

	// 2. Rogue active cert for hostd consoleFQDN with unknown serial issued after current leaf MUST fail closed.
	ctBody = `[
		{"id":1,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + consoleFQDN + `","serial_number":"` + consoleSerial + `","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":99,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + consoleFQDN + `","serial_number":"deadbeefdeadbeefdeadbeef","not_before":"2026-12-01T00:00:00","not_after":"2027-03-01T00:00:00"}
	]`
	outRogue, err := runAudit(false)
	if err == nil || !strings.Contains(err.Error(), "1 unexpected active certificate") {
		t.Fatalf("rogue hostd serial err = %v, want 1 unexpected active certificate\n%s", err, outRogue)
	}

	// 3. Configured hostd share missing its local leaf cert emits an explicit warning.
	missingFQDN := "blind." + zone
	if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
		Version:        hostd.PenConfigVersion,
		Zone:           zone,
		LoginServer:    cfg.LoginServer,
		PenLocked:      true,
		OwnerMemberUID: "01950000-0000-7000-8000-000000000001",
		ConsoleEnabled: true,
		ConsoleFQDN:    consoleFQDN,
		Shares: []hostd.ShareSpec{
			{FQDN: shareFQDN, Name: "photos", Target: "/srv/photos", Folder: true},
			{FQDN: missingFQDN, Name: "blind", Target: "http://127.0.0.1:8082"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	ctBody = `[
		{"id":1,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + consoleFQDN + `","serial_number":"` + consoleSerial + `","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"}
	]`
	jsonWarn, err := runAudit(true)
	if err != nil {
		t.Fatalf("audit with missing hostd leaf cert err: %v", err)
	}
	var repWarn Report
	if err := json.Unmarshal([]byte(jsonWarn), &repWarn); err != nil {
		t.Fatal(err)
	}
	if len(repWarn.LocalCertWarnings) != 1 || !strings.Contains(repWarn.LocalCertWarnings[0], missingFQDN) {
		t.Fatalf("LocalCertWarnings = %v, want warning for %s", repWarn.LocalCertWarnings, missingFQDN)
	}
}
