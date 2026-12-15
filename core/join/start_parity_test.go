package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/releasesig"
)

// TestStartScriptsReleaseKeyParityAndHardening verifies cross-platform parity
// between core/join/internal/releasesig.PinnedReleaseEd25519PubKeysPEM,
// core/join-page/start.sh, and core/join-page/start.ps1 on every OS runner.
func TestStartScriptsReleaseKeyParityAndHardening(t *testing.T) {
	t.Parallel()

	wantPinnedPEM := strings.TrimSpace(releasesig.PinnedReleaseEd25519PubKeysPEM)
	if wantPinnedPEM == "" {
		t.Fatal("PinnedReleaseEd25519PubKeysPEM is empty")
	}

	shPath, err := filepath.Abs("../join-page/start.sh")
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(filepath.Dir(shPath)); os.IsNotExist(statErr) {
		t.Skip("core/join-page directory not present in isolated Docker test layer")
	}
	shBytes, err := os.ReadFile(shPath)
	if err != nil {
		t.Fatalf("read start.sh: %v", err)
	}
	shSrc := strings.ReplaceAll(string(shBytes), "\r\n", "\n")

	wantShDecl := "HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='" + wantPinnedPEM + "'"
	if !strings.Contains(shSrc, wantShDecl) {
		t.Fatal("core/join-page/start.sh pinned Ed25519 keyring does not match releasesig.PinnedReleaseEd25519PubKeysPEM")
	}
	if !strings.Contains(shSrc, "--tlsv1.2") {
		t.Fatal("core/join-page/start.sh missing --tlsv1.2 on curl downloads")
	}
	if !strings.Contains(shSrc, "ML-DSA-87") {
		t.Fatal("core/join-page/start.sh missing I-02 documentation of Ed25519 bootstrap vs hogman update dual Ed25519+ML-DSA-87 boundary")
	}

	psPath, err := filepath.Abs("../join-page/start.ps1")
	if err != nil {
		t.Fatal(err)
	}
	psBytes, err := os.ReadFile(psPath)
	if err != nil {
		t.Fatalf("read start.ps1: %v", err)
	}
	for i, c := range psBytes {
		if c > 0x7f {
			t.Fatalf("core/join-page/start.ps1 contains non-ASCII byte 0x%02x at offset %d", c, i)
		}
	}
	psSrc := strings.ReplaceAll(string(psBytes), "\r\n", "\n")

	wantPsDecl := "$HogmanReleaseEd25519PubKeysPEM = @'\n" + wantPinnedPEM + "\n'@"
	if !strings.Contains(psSrc, wantPsDecl) {
		t.Fatal("core/join-page/start.ps1 pinned Ed25519 keyring does not match releasesig.PinnedReleaseEd25519PubKeysPEM")
	}
	if strings.Count(psSrc, "$HogmanBakedHost = ''") != 1 {
		t.Fatal("core/join-page/start.ps1 must contain unique $HogmanBakedHost = '' placeholder")
	}
	if strings.Contains(psSrc, "[System.Management.Automation.PSTypeName]'HogmanStartEd25519V1'.Type") {
		t.Fatal("core/join-page/start.ps1 has unparenthesized [PSTypeName]'...'.Type cast (crashes under Set-StrictMode -Version Latest)")
	}
	if strings.Contains(psSrc, "$nextUri.AbsoluteUri") {
		t.Fatal("core/join-page/start.ps1 must use $nextUri.OriginalString (not .AbsoluteUri) to preserve signed CDN redirect query escaping")
	}
	for _, want := range []string{
		"([System.Management.Automation.PSTypeName]'HogmanStartEd25519V1').Type",
		"Verify-SumsEd25519",
		"$sumsInfo.Length -gt 65536",
		"HogmanStartEd25519V1",
		"27742317777372353535851937790883648493",
		"15112221349535400772501151409588531511454012693041857206046113283949847762202",
		"if (s >= L)",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
		"refusing redirect to untrusted host",
		"refusing redirect to non-default port",
		`$redirUrl -match '[\s\x00-\x1f]'`,
		"$nextUri.OriginalString",
		"--tlsv1.2",
		"SHA256SUMS.sig",
	} {
		if !strings.Contains(psSrc, want) {
			t.Fatalf("core/join-page/start.ps1 missing required security control %q", want)
		}
	}
}
