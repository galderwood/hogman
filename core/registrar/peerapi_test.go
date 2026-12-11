package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"tailscale.com/feature/buildfeatures"
	"tailscale.com/feature/featuretags"
)

func TestPeerAPIServerDisabled(t *testing.T) {
	if buildfeatures.HasPeerAPIServer {
		t.Fatal("HasPeerAPIServer must be false (build with -tags ts_omit_peerapiserver)")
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
		{"HasUDPTransport", buildfeatures.HasUDPTransport},
		{"HasUnixSocketIdentity", buildfeatures.HasUnixSocketIdentity},
	}
	for _, r := range required {
		if !r.on {
			t.Errorf("%s must remain true (keep in core/registrar-build-tags-allowlist.txt)", r.name)
		}
	}
}

func TestPrunedBuildFeaturesDisabled(t *testing.T) {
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
		{"HasTailnetLock", buildfeatures.HasTailnetLock},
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

func parseAllowlistFile(t *testing.T, path string) []featuretags.FeatureTag {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	var keep []featuretags.FeatureTag
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		if line = strings.TrimSpace(line); line != "" {
			keep = append(keep, featuretags.FeatureTag(line))
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan %s: %v", path, err)
	}
	return keep
}

func TestBuildScriptsTagParity(t *testing.T) {
	raw, err := os.ReadFile("build-tags.txt")
	if err != nil {
		t.Fatalf("read build-tags.txt: %v", err)
	}
	tags := strings.Split(strings.TrimSpace(string(raw)), ",")
	if !slices.Contains(tags, "ts_omit_peerapiserver") {
		t.Fatal("build-tags.txt missing required tag ts_omit_peerapiserver")
	}
	if !slices.Contains(tags, "ts_omit_logtail") {
		t.Fatal("build-tags.txt missing required tag ts_omit_logtail")
	}
	if !slices.Contains(tags, "ts_omit_tailnetlock") {
		t.Fatal("core/registrar/build-tags.txt missing required tag ts_omit_tailnetlock")
	}
	for _, forbidden := range []string{"ts_omit_bakedroots", "ts_omit_acme", "ts_omit_netstack"} {
		if slices.Contains(tags, forbidden) {
			t.Fatalf("build-tags.txt must not include forbidden tag %s", forbidden)
		}
	}

	if dfBytes, err := os.ReadFile("Dockerfile"); err == nil {
		if !bytes.Contains(dfBytes, []byte("build-tags.txt")) {
			t.Fatal("core/registrar/Dockerfile must read build-tags.txt rather than hardcoding -tags")
		}
	} else if !os.IsNotExist(err) {
		t.Fatalf("read Dockerfile: %v", err)
	}

	// Verify core/registrar's tailscale.com featuretags match core/registrar-build-tags-allowlist.txt
	// when running inside a full repo checkout (absent in isolated Docker contexts).
	allowPath := filepath.Join("..", "registrar-build-tags-allowlist.txt")
	if _, err := os.Stat(allowPath); err == nil {
		keep := parseAllowlistFile(t, allowPath)
		want := []byte(strings.Join(featuretags.MinTags(keep...), ",") + "\n")
		if !bytes.Equal(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), want) {
			t.Fatalf("core/registrar/build-tags.txt drifted from core/registrar-build-tags-allowlist.txt against registrar's tailscale.com version (run: cd core && go run ./join/cmd/gen-build-tags)")
		}
	}

	binsPath := filepath.Join("..", "..", "deploy", "build-bins.sh")
	if binsBytes, err := os.ReadFile(binsPath); err == nil {
		if !bytes.Contains(binsBytes, []byte("build-tags.txt")) {
			t.Fatalf("%s must read build-tags.txt rather than hardcoding -tags", binsPath)
		}
	} else if !os.IsNotExist(err) {
		t.Fatalf("read %s: %v", binsPath, err)
	}
}
