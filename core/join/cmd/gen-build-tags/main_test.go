package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"tailscale.com/feature/featuretags"
)

func minimalValidAllowlist() []featuretags.FeatureTag {
	return []featuretags.FeatureTag{
		"acme",
		"bakedroots",
		"ipnbus",
		"nattraversal",
		"netstack",
		"serve",
		"tailnetlock",
		"udptransport",
	}
}

func TestParseAllowlist(t *testing.T) {
	raw := `
# comment line
acme # inline comment
  bakedroots

netstack
`
	got, err := parseAllowlist(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("parseAllowlist: %v", err)
	}
	want := []featuretags.FeatureTag{"acme", "bakedroots", "netstack"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseAllowlist = %v, want %v", got, want)
	}
}

func TestParseAllowlistErrors(t *testing.T) {
	cases := map[string]string{
		"empty":     "# only comments\n\n",
		"duplicate": "acme\nacme\n",
		"multiword": "acme bakedroots\n",
		"csv":       "acme,bakedroots\n",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseAllowlist(strings.NewReader(input)); err == nil {
				t.Fatalf("expected error for %s input", name)
			}
		})
	}
}

func TestValidateAndGenerateGuards(t *testing.T) {
	tags, err := validateAndGenerate(minimalValidAllowlist())
	if err != nil {
		t.Fatalf("minimalValidAllowlist failed: %v", err)
	}
	if !slices.Contains(tags, "ts_omit_peerapiserver") {
		t.Fatal("missing ts_omit_peerapiserver")
	}
	if !slices.Contains(tags, "ts_omit_logtail") {
		t.Fatal("missing ts_omit_logtail")
	}
	if slices.Contains(tags, "ts_omit_bakedroots") {
		t.Fatal("unexpected ts_omit_bakedroots")
	}

	// Unknown feature rejected.
	if _, err := validateAndGenerate(append(minimalValidAllowlist(), "not_a_real_feature")); err == nil {
		t.Fatal("expected error for unknown feature")
	}
	// Opt-in CLI rejected.
	if _, err := validateAndGenerate(append(minimalValidAllowlist(), featuretags.CLI)); err == nil {
		t.Fatal("expected error for non-omittable cli feature")
	}
	// Forbidden features rejected.
	for _, f := range []featuretags.FeatureTag{"peerapiserver", "logtail", "ssh", "webclient"} {
		if _, err := validateAndGenerate(append(minimalValidAllowlist(), f)); err == nil {
			t.Fatalf("expected error for forbidden feature %q", f)
		}
	}
	// Missing required feature rejected.
	noBaked := slices.DeleteFunc(minimalValidAllowlist(), func(ft featuretags.FeatureTag) bool { return ft == "bakedroots" })
	if _, err := validateAndGenerate(noBaked); err == nil {
		t.Fatal("expected error when bakedroots is missing")
	}
	// Implicit transitive dependency rejected (portmapper requires nattraversal;
	// test debugportmapper without portmapper).
	if _, err := validateAndGenerate(append(minimalValidAllowlist(), "debugportmapper")); err == nil {
		t.Fatal("expected error when transitive dependency (portmapper) is not explicitly listed")
	}
	// Registrar must reject tailnetlock and emit ts_omit_tailnetlock.
	if _, err := validateAndGenerateWithRules(minimalValidAllowlist(), registrarRequiredAllowlist, registrarExtraForbidden); err == nil {
		t.Fatal("expected error when tailnetlock is present in registrar allowlist")
	}
	regValid := slices.DeleteFunc(minimalValidAllowlist(), func(ft featuretags.FeatureTag) bool { return ft == "tailnetlock" })
	regTags, err := validateAndGenerateWithRules(regValid, registrarRequiredAllowlist, registrarExtraForbidden)
	if err != nil {
		t.Fatalf("valid registrar allowlist failed: %v", err)
	}
	if !slices.Contains(regTags, "ts_omit_tailnetlock") {
		t.Fatal("registrar generated tag list missing required ts_omit_tailnetlock")
	}
}

func TestRunCheckDetectsDrift(t *testing.T) {
	tmp := t.TempDir()
	allow := filepath.Join(tmp, "allowlist.txt")
	target := filepath.Join(tmp, "build-tags.txt")
	if err := os.WriteFile(allow, []byte("acme\nbakedroots\nipnbus\nnattraversal\nnetstack\nserve\ntailnetlock\nudptransport\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := run(allow, []string{target}, false, false, &buf); err != nil {
		t.Fatalf("write run failed: %v", err)
	}
	buf.Reset()
	if err := run(allow, []string{target}, true, false, &buf); err != nil {
		t.Fatalf("check run failed on clean target: %v", err)
	}
	// Windows Git checkouts may convert LF -> CRLF; --check must accept CRLF.
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, bytes.ReplaceAll(raw, []byte("\n"), []byte("\r\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(allow, []string{target}, true, false, &buf); err != nil {
		t.Fatalf("check run failed on CRLF target: %v", err)
	}
	if err := os.WriteFile(target, []byte("ts_omit_peerapiserver\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(allow, []string{target}, true, false, &buf); err == nil {
		t.Fatal("expected check run to fail on drifted target")
	}
}

func TestRepoBuildTagsInSync(t *testing.T) {
	allow := filepath.Join("..", "..", "..", "build-tags-allowlist.txt")
	if _, err := os.Stat(allow); os.IsNotExist(err) {
		t.Skip("core/build-tags-allowlist.txt absent in isolated build context")
	}
	targets := []string{
		filepath.Join("..", "..", "build-tags.txt"),
	}
	var buf bytes.Buffer
	if err := run(allow, targets, true, false, &buf); err != nil {
		t.Fatalf("repo join/build-tags.txt drift detected: %v", err)
	}

	regAllow := filepath.Join("..", "..", "..", "registrar-build-tags-allowlist.txt")
	buf.Reset()
	regTargets := []string{filepath.Join("..", "..", "..", "registrar", "build-tags.txt")}
	if err := runWithRules(regAllow, regTargets, registrarRequiredAllowlist, registrarExtraForbidden, true, false, &buf); err != nil {
		t.Fatalf("repo registrar/build-tags.txt drift or missing allowlist: %v", err)
	}

	mobileAllow := filepath.Join("..", "..", "..", "mobile-build-tags-allowlist.txt")
	buf.Reset()
	mobileTargets := []string{filepath.Join("..", "..", "mobile", "build-tags.txt")}
	if err := runWithRules(mobileAllow, mobileTargets, mobileRequiredAllowlist, nil, true, false, &buf); err != nil {
		t.Fatalf("repo mobile/build-tags.txt drift or missing allowlist: %v", err)
	}
}
