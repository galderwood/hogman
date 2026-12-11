package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/releasesig"
	"tailscale.com/derp/derphttp"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/feature/featuretags"
)

func TestPeerAPIServerDisabled(t *testing.T) {
	if buildfeatures.HasPeerAPIServer {
		t.Fatal("HasPeerAPIServer must be false (build with -tags ts_omit_peerapiserver)")
	}
	if releasesig.UsingE2ETestKeys() {
		t.Fatal("production core/join must never be built with hogman_e2e_sigkeys")
	}
	if _, _, err := releasesig.PinnedReleaseKeyrings(); err != nil {
		t.Fatalf("pinned release keyrings invalid: %v", err)
	}
	if !derphttp.HookUpgradeWebsocket.IsSet() {
		t.Fatal("derphttp.HookUpgradeWebsocket must be registered")
	}
}

func TestRequiredBuildFeaturesEnabled(t *testing.T) {
	required := []struct {
		name string
		on   bool
	}{
		{"HasACME", buildfeatures.HasACME},
		{"HasBakedRoots", buildfeatures.HasBakedRoots},
		{"HasDNS", buildfeatures.HasDNS},
		{"HasGRO", buildfeatures.HasGRO},
		{"HasHealth", buildfeatures.HasHealth},
		{"HasIPNBus", buildfeatures.HasIPNBus},
		{"HasNATTraversal", buildfeatures.HasNATTraversal},
		{"HasNetstack", buildfeatures.HasNetstack},
		{"HasServe", buildfeatures.HasServe},
		{"HasTailnetLock", buildfeatures.HasTailnetLock},
		{"HasUDPTransport", buildfeatures.HasUDPTransport},
		{"HasUnixSocketIdentity", buildfeatures.HasUnixSocketIdentity},
	}
	for _, r := range required {
		if !r.on {
			t.Errorf("%s must remain true (keep in core/build-tags-allowlist.txt)", r.name)
		}
	}
}

func TestPrunedBuildFeaturesDisabled(t *testing.T) {
	// Always verify when built with the full build-tags.txt or when CI/release
	// builds set HOGMAN_VERIFY_BUILD_TAGS=1.
	if os.Getenv("HOGMAN_VERIFY_BUILD_TAGS") != "1" && buildfeatures.HasLogTail {
		t.Skip("built without full build-tags.txt; set HOGMAN_VERIFY_BUILD_TAGS=1 with -tags=$(cat build-tags.txt) to enforce full pruning")
	}
	pruned := []struct {
		name string
		on   bool
	}{
		{"HasACE", buildfeatures.HasACE},
		{"HasAdvertiseExitNode", buildfeatures.HasAdvertiseExitNode},
		{"HasAWS", buildfeatures.HasAWS},
		{"HasC2N", buildfeatures.HasC2N},
		{"HasCapture", buildfeatures.HasCapture},
		{"HasClientUpdate", buildfeatures.HasClientUpdate},
		{"HasCloud", buildfeatures.HasCloud},
		{"HasColorable", buildfeatures.HasColorable},
		{"HasConn25", buildfeatures.HasConn25},
		{"HasConnReject", buildfeatures.HasConnReject},
		{"HasDBus", buildfeatures.HasDBus},
		{"HasDrive", buildfeatures.HasDrive},
		{"HasIPTables", buildfeatures.HasIPTables},
		{"HasKube", buildfeatures.HasKube},
		{"HasLogTail", buildfeatures.HasLogTail},
		{"HasNetLog", buildfeatures.HasNetLog},
		{"HasOSRouter", buildfeatures.HasOSRouter},
		{"HasOutboundProxy", buildfeatures.HasOutboundProxy},
		{"HasPeerAPIClient", buildfeatures.HasPeerAPIClient},
		{"HasPeerAPIServer", buildfeatures.HasPeerAPIServer},
		{"HasPortMapper", buildfeatures.HasPortMapper},
		{"HasPosture", buildfeatures.HasPosture},
		{"HasRelayServer", buildfeatures.HasRelayServer},
		{"HasRemoteConfig", buildfeatures.HasRemoteConfig},
		{"HasSSH", buildfeatures.HasSSH},
		{"HasSystemPolicy", buildfeatures.HasSystemPolicy},
		{"HasSysTray", buildfeatures.HasSysTray},
		{"HasTaildrop", buildfeatures.HasTaildrop},
		{"HasTPM", buildfeatures.HasTPM},
		{"HasUseExitNode", buildfeatures.HasUseExitNode},
		{"HasUseProxy", buildfeatures.HasUseProxy},
		{"HasWebClient", buildfeatures.HasWebClient},
	}
	for _, p := range pruned {
		if p.on {
			t.Errorf("%s must be false when built with build-tags.txt", p.name)
		}
	}
}

func TestBuildTagsFileAndDockerfiles(t *testing.T) {
	raw, err := os.ReadFile("build-tags.txt")
	if err != nil {
		t.Fatalf("read build-tags.txt: %v", err)
	}
	tags := parseBuildTagsCSV(string(raw))
	if !slices.Contains(tags, "ts_omit_peerapiserver") {
		t.Fatal("build-tags.txt missing required ts_omit_peerapiserver")
	}
	if !slices.Contains(tags, "ts_omit_logtail") {
		t.Fatal("build-tags.txt missing required ts_omit_logtail")
	}
	for _, forbidden := range []string{"ts_omit_bakedroots", "ts_omit_acme", "ts_omit_netstack", "ts_omit_tailnetlock"} {
		if slices.Contains(tags, forbidden) {
			t.Fatalf("build-tags.txt must not include %s", forbidden)
		}
	}
	for _, tag := range tags {
		ft := featuretags.FeatureTag(strings.TrimPrefix(tag, "ts_omit_"))
		if !strings.HasPrefix(tag, "ts_omit_") || featuretags.Features[ft].Sym == "" {
			t.Errorf("build-tags.txt contains unknown or malformed tag %q", tag)
		}
	}

	for _, df := range []string{"Dockerfile", "Dockerfile.e2e", "Dockerfile.sidecar"} {
		b, err := os.ReadFile(df)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("read %s: %v", df, err)
		}
		if !bytes.Contains(b, []byte("build-tags.txt")) {
			t.Errorf("%s must read build-tags.txt rather than hardcoding -tags", df)
		}
	}

	// Verify core/registrar/build-tags.txt continues to omit tailnetlock (dormant
	// TKA code is kept compiled out of the server binary) when in a repo checkout.
	regPath := filepath.Join("..", "registrar", "build-tags.txt")
	regRaw, err := os.ReadFile(regPath)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatalf("read %s: %v", regPath, err)
	}
	regTags := parseBuildTagsCSV(string(regRaw))
	if !slices.Contains(regTags, "ts_omit_tailnetlock") {
		t.Fatalf("core/registrar/build-tags.txt must keep ts_omit_tailnetlock (run: cd core && go run ./join/cmd/gen-build-tags)")
	}
}

func parseBuildTagsCSV(raw string) []string {
	var out []string
	for _, p := range strings.Split(strings.TrimSpace(raw), ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
