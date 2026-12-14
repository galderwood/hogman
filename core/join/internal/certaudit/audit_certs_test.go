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
	"sync/atomic"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestEvaluateCTAuditClassificationAndSanitization(t *testing.T) {
	t.Parallel()
	zone := "farm.pens.hogman.network"
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	known := []string{
		"home." + zone,
		"photos." + zone,
	}

	entries := []ctLogEntry{
		// Precert + leaf pair for known home.<zone> from Let's Encrypt (deduped to 1).
		{
			ID:         1001,
			IssuerName: "C=US, O=Let's Encrypt, CN=E6",
			NameValue:  "home." + zone,
			NotBefore:  "2026-11-01T00:00:00",
			NotAfter:   "2027-01-30T00:00:00",
		},
		{
			ID:         1002,
			IssuerName: "C=US, O=Let's Encrypt, CN=E6",
			NameValue:  "home." + zone,
			NotBefore:  "2026-11-01T00:00:00",
			NotAfter:   "2027-01-30T00:00:00",
		},
		// Known share from Google Trust Services (allowed issuer).
		{
			ID:         1003,
			IssuerName: "C=US, O=Google Trust Services, CN=WE1",
			NameValue:  "photos." + zone,
			NotBefore:  "2026-11-15T00:00:00",
			NotAfter:   "2027-02-13T00:00:00",
		},
		// Expired cert for an old retired share (should not fail active audit).
		{
			ID:         900,
			IssuerName: "C=US, O=Let's Encrypt, CN=E6",
			NameValue:  "retired." + zone,
			NotBefore:  "2026-06-01T00:00:00",
			NotAfter:   "2026-09-01T00:00:00",
		},
		// Unrelated domain on a shared cert (ignored because outside zone).
		{
			ID:         1004,
			IssuerName: "C=US, O=Let's Encrypt, CN=E6",
			NameValue:  "other.example.com",
			NotBefore:  "2026-11-01T00:00:00",
			NotAfter:   "2027-01-30T00:00:00",
		},
	}

	rep := evaluateCTAudit(zone, "crt.sh", now, known, nil, nil, entries, false)
	if !rep.OK || rep.UnexpectedCount != 0 {
		t.Fatalf("clean audit failed: %+v", rep)
	}
	if rep.ActiveChecked != 2 || rep.ExpiredCount != 1 {
		t.Fatalf("counts = active:%d expired:%d, want active:2 expired:1", rep.ActiveChecked, rep.ExpiredCount)
	}
	if len(rep.Expired) != 0 {
		t.Fatalf("expired list should be omitted when includeExpired=false: %+v", rep.Expired)
	}
	for _, f := range rep.Findings {
		if f.Name == "home."+zone && f.CTEntries != 2 {
			t.Fatalf("expected precert+leaf dedup count=2 for home, got %d", f.CTEntries)
		}
	}

	// Now include expired certs explicitly.
	repWithExp := evaluateCTAudit(zone, "crt.sh", now, known, nil, nil, entries, true)
	if len(repWithExp.Expired) != 1 || repWithExp.Expired[0].Name != "retired."+zone {
		t.Fatalf("includeExpired=true expired = %+v, want retired.%s", repWithExp.Expired, zone)
	}

	// Adversarial CT entries: unknown subdomain, wildcard, spoofed CN=Let's Encrypt,
	// multi-O= DN, unparseable not_after (fail closed), and ANSI/BiDi control chars.
	badEntries := append([]ctLogEntry{}, entries...)
	badEntries = append(badEntries,
		ctLogEntry{
			ID:         2001,
			IssuerName: "C=US, O=Let's Encrypt, CN=E6",
			NameValue:  "rogue." + zone + "\n*." + zone,
			NotBefore:  "2026-12-01T00:00:00",
			NotAfter:   "2027-03-01T00:00:00",
		},
		ctLogEntry{
			ID:         2002,
			IssuerName: "C=US, O=Evil CA\x1b[31m, CN=Let's Encrypt",
			NameValue:  "home." + zone,
			NotBefore:  "2026-12-01T00:00:00",
			NotAfter:   "2027-03-01T00:00:00",
		},
		ctLogEntry{
			ID:         2003,
			IssuerName: "O=Evil Corp, O=Let's Encrypt, CN=Trick",
			NameValue:  "photos." + zone,
			NotBefore:  "2026-12-01T00:00:00",
			NotAfter:   "2027-03-01T00:00:00",
		},
		ctLogEntry{
			ID:         2004,
			IssuerName: "C=US, O=Let's Encrypt, CN=E6",
			NameValue:  "mystery\u202e." + zone,
			NotBefore:  "bad-date",
			NotAfter:   "not-a-date",
		},
	)

	badRep := evaluateCTAudit(zone, "crt.sh", now, known, nil, nil, badEntries, false)
	if badRep.OK || badRep.UnexpectedCount != 5 {
		t.Fatalf("bad audit = OK:%v unexpected:%d (findings=%+v), want OK:false unexpected:5",
			badRep.OK, badRep.UnexpectedCount, badRep.Findings)
	}
	for _, f := range badRep.Findings {
		if strings.Contains(f.Issuer, "\x1b") || strings.Contains(f.Name, "\u202e") {
			t.Fatalf("unsanitized control characters leaked into finding: %+v", f)
		}
	}
}

func TestParseIssuerOrgStrictRDN(t *testing.T) {
	t.Parallel()
	cases := []struct {
		dn       string
		wantOrg  string
		expected bool
	}{
		{`C=US, O=Let's Encrypt, CN=E6`, "Let's Encrypt", true},
		{`C=US, O="Google Trust Services", CN=WE1`, "Google Trust Services", true},
		{`C=US, O=Google Trust Services LLC, CN=GTS CA 1P5`, "Google Trust Services LLC", true},
		{`C=US, O=Evil CA, CN=Let's Encrypt`, "Evil CA", false},
		{`C=US, O=Evil CA, O=Let's Encrypt`, "", false},
		{`CN=Let's Encrypt`, "", false},
	}
	for _, tc := range cases {
		got := parseIssuerOrg(tc.dn)
		if got != tc.wantOrg || isExpectedCTIssuer(got) != tc.expected {
			t.Errorf("parseIssuerOrg(%q) = %q (expected=%v), want %q (%v)",
				tc.dn, got, isExpectedCTIssuer(got), tc.wantOrg, tc.expected)
		}
	}
}

func TestAuditCertsRunnerEndToEndAndPrivacyGuards(t *testing.T) {
	t.Parallel()
	zone := "meadow.pens.hogman.network"
	base := t.TempDir()
	hostsDir := t.TempDir()

	penDir := filepath.Join(base, zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://meadow.gate.hogman.network",
		ProxyAddr:   "127.0.0.1:17654",
	}
	if err := cfg.Save(penDir); err != nil {
		t.Fatal(err)
	}
	// Configure one local hostd share on this device (also recognized alongside /api/directory).
	if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
		Version:     hostd.PenConfigVersion,
		Zone:        zone,
		LoginServer: cfg.LoginServer,
		Shares: []hostd.ShareSpec{
			{FQDN: "notes." + zone, Name: "notes", Target: "http://127.0.0.1:8080"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var ctHits atomic.Int32
	var ctBody string
	ctSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctHits.Add(1)
		if gotQ := r.URL.Query().Get("q"); gotQ != "%."+zone {
			http.Error(w, "unexpected q="+gotQ, http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("output") != "json" {
			http.Error(w, "missing output=json", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(ctBody))
	}))
	defer ctSrv.Close()

	newRunner := func(out, errOut *bytes.Buffer) *Runner {
		return &Runner{
			ui:         &ui.UI{Out: out, Err: errOut},
			configBase: func() string { return base },
			hostsBase:  func() string { return hostsDir },
			now:        func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) },
			sourceName: "crt.sh",
			ctBaseURL:  ctSrv.URL + "/",
			ctClient:   ctSrv.Client(),
			verifyEndpoint: func(string, *state.AgentConfig) (agent.EndpointState, agent.EndpointDetail) {
				return agent.EndpointUp, agent.EndpointDetail{}
			},
			fetchDirectory: func(context.Context, *state.AgentConfig) ([]string, error) {
				return []string{"photos." + zone}, nil
			},
		}
	}

	// 1. Stopped / squatted agent MUST fail BEFORE querying external CT log.
	var out1, err1 bytes.Buffer
	rDown := newRunner(&out1, &err1)
	rDown.verifyEndpoint = func(string, *state.AgentConfig) (agent.EndpointState, agent.EndpointDetail) {
		return agent.EndpointSquatted, agent.EndpointDetail{}
	}
	if err := rDown.Run(nil, Options{}); err == nil || !strings.Contains(err.Error(), "squatted") {
		t.Fatalf("squatted agent err = %v, want squatted error", err)
	}
	if ctHits.Load() != 0 {
		t.Fatalf("CT log was queried %d times despite squatted local agent; want 0", ctHits.Load())
	}

	// 2. Clean text audit: discloses crt.sh on stderr, checks home + directory share + local share.
	ctBody = `[
		{"id":10,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"home.meadow.pens.hogman.network","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":11,"issuer_name":"C=US, O=Google Trust Services, CN=WE1","name_value":"photos.meadow.pens.hogman.network","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":12,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"}
	]`
	var out2, err2 bytes.Buffer
	if err := newRunner(&out2, &err2).Run(nil, Options{}); err != nil {
		t.Fatalf("clean audit err: %v\nout=%s\nerr=%s", err, out2.String(), err2.String())
	}
	if !strings.Contains(err2.String(), "crt.sh") || !strings.Contains(err2.String(), zone) {
		t.Fatalf("stderr did not disclose external CT service crt.sh for %s:\n%s", zone, err2.String())
	}
	if !strings.Contains(out2.String(), "No unexpected active certificates found") {
		t.Fatalf("unexpected clean stdout:\n%s", out2.String())
	}

	// 3. Unexpected active cert: returns error in text mode, clean JSON with ok=false in --json mode.
	ctBody = `[
		{"id":10,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"home.meadow.pens.hogman.network","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":99,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"rogue.meadow.pens.hogman.network","not_before":"2026-12-01T00:00:00","not_after":"2027-03-01T00:00:00"}
	]`
	var out3, err3 bytes.Buffer
	err := newRunner(&out3, &err3).Run([]string{"meadow"}, Options{})
	if err == nil || !strings.Contains(err.Error(), "1 unexpected active certificate") {
		t.Fatalf("unexpected cert text err = %v, want 1 unexpected active certificate", err)
	}
	if !strings.Contains(out3.String(), "UNEXPECTED NAME") || !strings.Contains(out3.String(), "crt.sh#99") {
		t.Fatalf("stdout missing unexpected cert details:\n%s", out3.String())
	}

	var outJSON, errJSON bytes.Buffer
	if err := newRunner(&outJSON, &errJSON).Run([]string{"meadow"}, Options{JSONOut: true}); err != nil {
		t.Fatalf("--json audit returned unexpected error: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(outJSON.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON on stdout (%v):\n%s", err, outJSON.String())
	}
	if decoded.OK || decoded.UnexpectedCount != 1 || decoded.Source != "crt.sh" {
		t.Fatalf("decoded JSON = %+v, want OK=false UnexpectedCount=1 Source=crt.sh", decoded)
	}
	if !strings.Contains(errJSON.String(), "crt.sh") {
		t.Fatalf("--json mode still must disclose crt.sh on stderr, got: %q", errJSON.String())
	}

	// 4. Multi-pen installed with no argument refuses to leak multiple zones.
	zone2 := "orchard.pens.hogman.network"
	dir2 := filepath.Join(base, zone2)
	if err := os.MkdirAll(dir2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&state.AgentConfig{
		Zone:        zone2,
		LoginServer: "https://orchard.gate.hogman.network",
		ProxyAddr:   "127.0.0.1:17655",
	}).Save(dir2); err != nil {
		t.Fatal(err)
	}
	hitsBefore := ctHits.Load()
	var outMulti, errMulti bytes.Buffer
	if err := newRunner(&outMulti, &errMulti).Run(nil, Options{}); err == nil || !strings.Contains(err.Error(), "more than one pen") {
		t.Fatalf("multi-pen without arg err = %v, want ambiguity error", err)
	}
	if ctHits.Load() != hitsBefore {
		t.Fatal("multi-pen without explicit arg must not query CT log")
	}

	// 5. Oversized CT response is rejected cleanly (fail closed).
	bigSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		chunk := bytes.Repeat([]byte(" "), 64*1024)
		for written := 0; written <= maxCTResponseBytes; written += len(chunk) {
			_, _ = w.Write(chunk)
		}
	}))
	defer bigSrv.Close()
	rBig := newRunner(&bytes.Buffer{}, &bytes.Buffer{})
	rBig.ctBaseURL = bigSrv.URL + "/"
	rBig.ctClient = bigSrv.Client()
	if err := rBig.Run([]string{"meadow"}, Options{}); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("oversized CT response err = %v, want size-limit rejection", err)
	}

	// 5b. Non-HTTPS redirect from CT endpoint is rejected.
	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://insecure.example.test/ct", http.StatusFound)
	}))
	defer redirSrv.Close()
	rRedir := newRunner(&bytes.Buffer{}, &bytes.Buffer{})
	rRedir.ctBaseURL = redirSrv.URL + "/"
	redirClient := redirSrv.Client()
	redirClient.CheckRedirect = ctCheckRedirect
	rRedir.ctClient = redirClient
	if err := rRedir.Run([]string{"meadow"}, Options{}); err == nil || !strings.Contains(err.Error(), "non-HTTPS redirect") {
		t.Fatalf("non-HTTPS redirect err = %v, want non-HTTPS redirect rejection", err)
	}

}

func TestAuditCertsLocalShareCertSerialVerification(t *testing.T) {
	t.Parallel()
	zone := "meadow.pens.hogman.network"
	shareFQDN := "notes." + zone
	base := t.TempDir()
	hostsDir := t.TempDir()

	penDir := filepath.Join(base, zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://meadow.gate.hogman.network",
		ProxyAddr:   "127.0.0.1:17656",
	}
	if err := cfg.Save(penDir); err != nil {
		t.Fatal(err)
	}
	if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
		Version:     hostd.PenConfigVersion,
		Zone:        zone,
		LoginServer: cfg.LoginServer,
		Shares: []hostd.ShareSpec{
			{FQDN: shareFQDN, Name: "notes", Target: "http://127.0.0.1:8080"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Write a real leaf X.509 cert with known serial into the hostd pen's ACME store.
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wantSerial := new(big.Int)
	wantSerial.SetString("04a1b2c3d4e5f60718293a4b5c6d7e8f", 16)
	tmpl := &x509.Certificate{
		SerialNumber: wantSerial,
		Subject:      pkix.Name{CommonName: shareFQDN},
		DNSNames:     []string{shareFQDN},
		NotBefore:    time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 30, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	acmeDir, err := state.HostPenACMEDir(hostsDir, zone)
	if err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(acmeDir, "certificates", "acme-v02.api.letsencrypt.org-directory", shareFQDN)
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(certDir, shareFQDN+".crt"), pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var ctBody string
	ctSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(ctBody))
	}))
	defer ctSrv.Close()

	runAudit := func(asJSON bool) (string, error) {
		var out, errOut bytes.Buffer
		r := &Runner{
			ui:         &ui.UI{Out: &out, Err: &errOut},
			configBase: func() string { return base },
			hostsBase:  func() string { return hostsDir },
			now:        func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) },
			sourceName: "crt.sh",
			ctBaseURL:  ctSrv.URL + "/",
			ctClient:   ctSrv.Client(),
			verifyEndpoint: func(string, *state.AgentConfig) (agent.EndpointState, agent.EndpointDetail) {
				return agent.EndpointUp, agent.EndpointDetail{}
			},
			fetchDirectory: func(context.Context, *state.AgentConfig) ([]string, error) {
				return []string{shareFQDN}, nil
			},
		}
		err := r.Run([]string{"meadow"}, Options{JSONOut: asJSON})
		return out.String(), err
	}

	// 1. Matching active serial (with leading zeros / uppercase) + old expired serial -> OK.
	ctBody = `[
		{"id":10,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","serial_number":"0004A1B2C3D4E5F60718293A4B5C6D7E8F","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":9,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","serial_number":"deadbeef01","not_before":"2026-06-01T00:00:00","not_after":"2026-09-01T00:00:00"}
	]`
	outOK, err := runAudit(false)
	if err != nil {
		t.Fatalf("matching local share serial failed: %v\n%s", err, outOK)
	}
	if !strings.Contains(outOK, "local share cert verified") {
		t.Fatalf("expected 'local share cert verified' in output:\n%s", outOK)
	}

	// 1b. An older, still-unexpired, unmatched cert issued BEFORE the
	// local current cert's not_before (2026-11-01) is reported as a soft
	// "likely a previous renewal" note without failing the run.
	ctBody = `[
		{"id":10,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","serial_number":"04a1b2c3d4e5f60718293a4b5c6d7e8f","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":8,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","serial_number":"abcdef1122334455","not_before":"2026-09-20T00:00:00","not_after":"2026-12-19T00:00:00"}
	]`
	outPrior, err := runAudit(false)
	if err != nil {
		t.Fatalf("prior-renewal cert caused false alarm: %v\n%s", err, outPrior)
	}
	if !strings.Contains(outPrior, "likely a previous renewal") || !strings.Contains(outPrior, "crt.sh#8") {
		t.Fatalf("expected soft prior-renewal note in output:\n%s", outPrior)
	}

	// 1c. When that older serial IS recorded in acme/issued-serials,
	// it is verified directly instead of reported as unverified.
	histPath := filepath.Join(acmeDir, share.IssuedSerialsFilename)
	if err := os.WriteFile(histPath, []byte(shareFQDN+" abcdef1122334455\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outHist, err := runAudit(false)
	if err != nil {
		t.Fatalf("issued-serials history match failed: %v\n%s", err, outHist)
	}
	if strings.Contains(outHist, "likely a previous renewal") {
		t.Fatalf("expected history-matched serial to be verified, got:\n%s", outHist)
	}

	// 1d. Once issued-serials covers 2026-09-20..2026-11-01, a rogue cert
	// issued BETWEEN those two renewals (2026-10-15) MUST fail hard instead of
	// turning soft after the 2026-11-01 renewal, while a pre-history cert older
	// than 2026-09-20 (2026-09-10) stays soft.
	ctBody = `[
		{"id":10,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","serial_number":"04a1b2c3d4e5f60718293a4b5c6d7e8f","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":8,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","serial_number":"abcdef1122334455","not_before":"2026-09-20T00:00:00","not_after":"2026-12-19T00:00:00"},
		{"id":7,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","serial_number":"1111222233334444","not_before":"2026-09-10T00:00:00","not_after":"2026-12-09T00:00:00"},
		{"id":9,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","serial_number":"badc0ffee0123456","not_before":"2026-10-15T00:00:00","not_after":"2027-01-13T00:00:00"}
	]`
	outBetween, err := runAudit(false)
	if err == nil || !strings.Contains(err.Error(), "1 unexpected active certificate") {
		t.Fatalf("between-renewals rogue cert err = %v, want 1 unexpected active certificate\n%s", err, outBetween)
	}
	if !strings.Contains(outBetween, "crt.sh#9") || !strings.Contains(outBetween, "KNOWN NAME — certificate not issued by this share") {
		t.Fatalf("expected hard failure on between-renewals rogue cert crt.sh#9:\n%s", outBetween)
	}
	if !strings.Contains(outBetween, "crt.sh#7") || !strings.Contains(outBetween, "likely a previous renewal") {
		t.Fatalf("expected soft pre-history note on crt.sh#7:\n%s", outBetween)
	}

	// 2. Rogue active Let's Encrypt cert issued AT OR AFTER our current cert's
	// not_before with an unknown serial MUST fail hard separately from the legit cert.
	ctBody = `[
		{"id":10,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","serial_number":"04a1b2c3d4e5f60718293a4b5c6d7e8f","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":77,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","serial_number":"99999999999999999999999999999999","not_before":"2026-12-02T00:00:00","not_after":"2027-03-02T00:00:00"}
	]`
	outBad, err := runAudit(false)
	if err == nil || !strings.Contains(err.Error(), "1 unexpected active certificate") {
		t.Fatalf("rogue serial err = %v, want 1 unexpected active certificate\n%s", err, outBad)
	}
	if !strings.Contains(outBad, "KNOWN NAME — certificate not issued by this share") || !strings.Contains(outBad, "crt.sh#77") {
		t.Fatalf("expected rogue local-share serial warning in output:\n%s", outBad)
	}

	jsonBad, err := runAudit(true)
	if err != nil {
		t.Fatalf("json mode err: %v", err)
	}
	var rep Report
	if err := json.Unmarshal([]byte(jsonBad), &rep); err != nil {
		t.Fatalf("json decode: %v", err)
	}
	if rep.OK || rep.UnexpectedCount != 1 || len(rep.Findings) != 2 {
		t.Fatalf("rep = %+v, want OK=false UnexpectedCount=1 len(Findings)=2", rep)
	}
	if !rep.Findings[0].Unexpected || rep.Findings[0].LocalSerialMatch == nil || *rep.Findings[0].LocalSerialMatch {
		t.Fatalf("first finding should be serial mismatch: %+v", rep.Findings[0])
	}
	if rep.Findings[1].Unexpected || rep.Findings[1].LocalSerialMatch == nil || !*rep.Findings[1].LocalSerialMatch {
		t.Fatalf("second finding should be verified local cert: %+v", rep.Findings[1])
	}

	// 3. When a local share's certificate storage cannot be read/found,
	// audit-certs loudly warns instead of silently weakening verification.
	if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
		Version:     hostd.PenConfigVersion,
		Zone:        zone,
		LoginServer: cfg.LoginServer,
		Shares: []hostd.ShareSpec{
			{FQDN: shareFQDN, Name: "notes", Target: "http://127.0.0.1:8080"},
			{FQDN: "blind." + zone, Name: "blind", Target: "http://127.0.0.1:8081"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	ctBody = `[
		{"id":10,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"notes.meadow.pens.hogman.network","serial_number":"04a1b2c3d4e5f60718293a4b5c6d7e8f","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"}
	]`
	outWarn, err := runAudit(false)
	if err != nil {
		t.Fatalf("audit with unreadable share cert failed unexpectedly: %v\n%s", err, outWarn)
	}
	if !strings.Contains(outWarn, "blind."+zone+": local certs unreadable") || !strings.Contains(outWarn, "checked hostname and issuer only") {
		t.Fatalf("expected explicit C2 warning for unreadable local share certs:\n%s", outWarn)
	}
	jsonWarn, err := runAudit(true)
	if err != nil {
		t.Fatalf("json mode with unreadable share err: %v", err)
	}
	var repWarn Report
	if err := json.Unmarshal([]byte(jsonWarn), &repWarn); err != nil {
		t.Fatal(err)
	}
	if len(repWarn.LocalCertWarnings) != 1 || !strings.Contains(repWarn.LocalCertWarnings[0], "blind."+zone) {
		t.Fatalf("LocalCertWarnings = %+v, want 1 warning for blind.%s", repWarn.LocalCertWarnings, zone)
	}
}

func TestAuditCertsHardening(t *testing.T) {
	zone := "hard.pens.example.com"
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	known := []string{"home." + zone, "notes." + zone}

	// 1. Active CT entry with missing/malformed serial for a local share must fail closed.
	localInfo := map[string]*localShareCertInfo{
		"notes." + zone: {
			knownSerials:     map[string]bool{"1234": true},
			currentNotBefore: now.Add(-24 * time.Hour),
		},
	}
	entries := []ctLogEntry{
		{
			ID:           42,
			IssuerName:   "C=US, O=Let's Encrypt, CN=E6",
			NameValue:    "notes." + zone,
			SerialNumber: "not-hex!!!",
			NotBefore:    "2026-12-01T00:00:00",
			NotAfter:     "2027-03-01T00:00:00",
		},
	}
	rep := evaluateCTAudit(zone, "crt.sh", now, known, localInfo, nil, entries, false)
	if rep.OK || rep.UnexpectedCount != 1 {
		t.Fatalf("missing/invalid serial should fail closed: rep=%+v", rep)
	}
	if len(rep.Findings) != 1 || !rep.Findings[0].Unexpected || rep.Findings[0].LocalSerialMatch == nil || *rep.Findings[0].LocalSerialMatch {
		t.Fatalf("expected serial mismatch finding, got %+v", rep.Findings)
	}

	// 2. extractCTEntryNames returns BOTH name_value lines AND common_name so a
	//    rogue CN alongside a known SAN is caught.
	mixedEntries := []ctLogEntry{
		{
			ID:           43,
			IssuerName:   "C=US, O=Let's Encrypt, CN=E6",
			NameValue:    "home." + zone,
			CommonName:   "rogue." + zone,
			SerialNumber: "aabbcc",
			NotBefore:    "2026-12-01T00:00:00",
			NotAfter:     "2027-03-01T00:00:00",
		},
	}
	repCN := evaluateCTAudit(zone, "crt.sh", now, known, nil, nil, mixedEntries, false)
	if repCN.OK || repCN.UnexpectedCount != 1 {
		t.Fatalf("unexpected CommonName alongside known NameValue must fail audit: rep=%+v", repCN)
	}

	// 3. loadLocalHostCertInfo warns whenever the current leaf .crt is missing,
	//    even when issued-serials history is present (while still loading history).
	hostsDir := t.TempDir()
	if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
		Version:     hostd.PenConfigVersion,
		Zone:        zone,
		LoginServer: "https://" + zone,
		Shares: []hostd.ShareSpec{
			{FQDN: "notes." + zone, Name: "notes", Target: "http://127.0.0.1:8080"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	hostACME, err := state.HostPenACMEDir(hostsDir, zone)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hostACME, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostACME, share.IssuedSerialsFilename), []byte("notes."+zone+" deadbeef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, warns := loadLocalHostCertInfo(zone, hostsDir)
	if len(warns) != 1 || !strings.Contains(warns[0], "notes."+zone) {
		t.Fatalf("expected warning when leaf .crt is missing despite history, got warns=%v", warns)
	}
	if loaded["notes."+zone] == nil || !loaded["notes."+zone].knownSerials["deadbeef"] {
		t.Fatalf("expected historical serials to remain loaded, got %+v", loaded)
	}

	// 4. ctCheckRedirect rejects cross-host HTTPS redirects.
	origReq, _ := http.NewRequest(http.MethodGet, "https://crt.sh/?q=%.example.com", nil)
	crossReq, _ := http.NewRequest(http.MethodGet, "https://evil.example/?q=1", nil)
	if err := ctCheckRedirect(crossReq, []*http.Request{origReq}); err == nil || !strings.Contains(err.Error(), "cross-host") {
		t.Fatalf("ctCheckRedirect allowed cross-host redirect: err=%v", err)
	}
	sameReq, _ := http.NewRequest(http.MethodGet, "https://crt.sh/other", nil)
	if err := ctCheckRedirect(sameReq, []*http.Request{origReq}); err != nil {
		t.Fatalf("ctCheckRedirect rejected same-host redirect: %v", err)
	}
}

func TestAuditCertsLocalAdminCerts(t *testing.T) {
	base := t.TempDir()
	hostsDir := t.TempDir()
	zone := "meadow.pens.hogman.network"
	penDir := filepath.Join(base, zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://meadow.pens.hogman.network",
		ProxyAddr:   "127.0.0.1:21234",
	}
	if err := cfg.Save(penDir); err != nil {
		t.Fatal(err)
	}

	id, err := state.LoadOrCreateAdminIdentity(base)
	if err != nil {
		t.Fatal(err)
	}
	adminFQDN := id.FQDN(zone)
	if adminFQDN == "" {
		t.Fatalf("empty admin FQDN for zone %s", zone)
	}
	adminDir, err := state.AdminCertDir(base, zone)
	if err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(adminDir, "certificates", "acme-v02.api.letsencrypt.org-directory", adminFQDN)
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	curSerial := new(big.Int)
	curSerial.SetString("0aa1b2c3d4e5f60718293a4b5c6d7e8f", 16)
	leafTmpl := &x509.Certificate{
		SerialNumber: curSerial,
		Subject:      pkix.Name{CommonName: adminFQDN},
		DNSNames:     []string{adminFQDN},
		NotBefore:    time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 30, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, leafTmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(certDir, adminFQDN+".crt"), leafPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	histSerial := "cafebabe00112233"
	if err := os.WriteFile(
		filepath.Join(adminDir, share.IssuedSerialsFilename),
		[]byte(adminFQDN+" "+histSerial+"\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	var zoneCTBody string
	var adminCTBody string
	var adminQueries atomic.Int32
	ctSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("q") {
		case "%." + zone:
			_, _ = w.Write([]byte(zoneCTBody))
		case adminFQDN:
			adminQueries.Add(1)
			_, _ = w.Write([]byte(adminCTBody))
		default:
			http.Error(w, "unexpected q="+r.URL.Query().Get("q"), http.StatusBadRequest)
		}
	}))
	defer ctSrv.Close()

	runAudit := func(jsonOut bool) (string, error) {
		var out, errBuf bytes.Buffer
		r := NewRunner(&ui.UI{Out: &out, Err: &errBuf}, "test", "hogman")
		r.configBase = func() string { return base }
		r.hostsBase = func() string { return hostsDir }
		r.now = func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) }
		r.ctBaseURL = ctSrv.URL + "/"
		r.ctClient = ctSrv.Client()
		r.verifyEndpoint = func(string, *state.AgentConfig) (agent.EndpointState, agent.EndpointDetail) {
			return agent.EndpointUp, agent.EndpointDetail{Verified: true}
		}
		r.fetchDirectory = func(context.Context, *state.AgentConfig) ([]string, error) {
			return []string{"photos." + zone}, nil
		}
		err := r.Run([]string{zone}, Options{JSONOut: jsonOut})
		return out.String(), err
	}

	// 1. Current local admin cert + historical renewal serial MUST pass cleanly.
	zoneCTBody = `[
		{"id":10,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"home.` + zone + `","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"}
	]`
	adminCTBody = `[
		{"id":101,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + adminFQDN + `","serial_number":"000AA1B2C3D4E5F60718293A4B5C6D7E8F","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":100,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + adminFQDN + `","serial_number":"` + histSerial + `","not_before":"2026-09-15T00:00:00","not_after":"2026-12-15T00:00:00"}
	]`
	jsonOK, err := runAudit(true)
	if err != nil {
		t.Fatalf("expected clean audit for local admin certs, got err=%v\n%s", err, jsonOK)
	}
	if adminQueries.Load() == 0 {
		t.Fatal("expected CT query for adminFQDN")
	}
	var repOK Report
	if err := json.Unmarshal([]byte(jsonOK), &repOK); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if !repOK.OK || repOK.UnexpectedCount != 0 {
		t.Fatalf("repOK = %+v, want OK=true UnexpectedCount=0", repOK)
	}
	for _, f := range repOK.Findings {
		if f.Unexpected {
			t.Fatalf("finding %+v unexpectedly flagged Unexpected=true", f)
		}
		if f.Name == adminFQDN && (!f.LocalShare || f.LocalSerialMatch == nil || !*f.LocalSerialMatch) {
			t.Fatalf("expected local serial verification for %s, got %+v", adminFQDN, f)
		}
	}

	// 2. Rogue active cert for this laptop's key-bound admin-<id> MUST fail closed on serial_mismatch!
	adminCTBody = `[
		{"id":101,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + adminFQDN + `","serial_number":"0aa1b2c3d4e5f60718293a4b5c6d7e8f","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":103,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + adminFQDN + `","serial_number":"9988776655443322","not_before":"2026-12-01T00:00:00","not_after":"2027-03-01T00:00:00"}
	]`
	outSerial, err := runAudit(false)
	if err == nil || !strings.Contains(err.Error(), "1 unexpected active certificate") {
		t.Fatalf("rogue admin serial err = %v, want 1 unexpected active certificate\n%s", err, outSerial)
	}

	// 3. Unknown evil.<zone> CT entry alongside valid adminFQDN MUST still be flagged Unexpected.
	zoneCTBody = `[
		{"id":200,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"evil.` + zone + `","serial_number":"deadbeefcafebabe","not_before":"2026-11-20T00:00:00","not_after":"2027-02-18T00:00:00"}
	]`
	adminCTBody = `[
		{"id":101,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + adminFQDN + `","serial_number":"0aa1b2c3d4e5f60718293a4b5c6d7e8f","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"}
	]`
	jsonEvil, err := runAudit(true)
	if err != nil {
		t.Fatalf("json mode err: %v", err)
	}
	var repEvil Report
	if err := json.Unmarshal([]byte(jsonEvil), &repEvil); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if repEvil.OK || repEvil.UnexpectedCount != 1 {
		t.Fatalf("repEvil = %+v, want OK=false UnexpectedCount=1", repEvil)
	}
	if len(repEvil.Findings) != 2 || !repEvil.Findings[0].Unexpected || repEvil.Findings[0].Name != "evil."+zone {
		t.Fatalf("expected evil.%s flagged Unexpected, got %+v", zone, repEvil.Findings)
	}
	if repEvil.Findings[1].Unexpected || repEvil.Findings[1].Name != adminFQDN {
		t.Fatalf("expected %s to remain verified, got %+v", adminFQDN, repEvil.Findings[1])
	}

	// 4. Untrusted CA issuer for adminFQDN MUST fail closed!
	zoneCTBody = `[]`
	adminCTBody = `[
		{"id":101,"issuer_name":"C=US, O=Let's Encrypt, CN=E6","name_value":"` + adminFQDN + `","serial_number":"0aa1b2c3d4e5f60718293a4b5c6d7e8f","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
		{"id":201,"issuer_name":"C=US, O=Rogue CA, CN=Evil","name_value":"` + adminFQDN + `","serial_number":"9988776655443322","not_before":"2026-12-01T00:00:00","not_after":"2027-03-01T00:00:00"}
	]`
	outRogue, err := runAudit(false)
	if err == nil || !strings.Contains(err.Error(), "1 unexpected active certificate") {
		t.Fatalf("untrusted issuer admin cert err = %v, want 1 unexpected active certificate\n%s", err, outRogue)
	}
}
