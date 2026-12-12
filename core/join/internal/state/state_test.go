package state

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestScanInstalledPensValidCorruptAndIgnoredDirs(t *testing.T) {
	t.Parallel()
	base := t.TempDir()

	for _, z := range []string{"zebra.pens.example.com", "alpha.pens.example.com"} {
		d := filepath.Join(base, z)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := (&AgentConfig{
			Zone:        z,
			LoginServer: "https://" + z,
			ProxyAddr:   "127.0.0.1:18000",
		}).Save(d); err != nil {
			t.Fatal(err)
		}
	}

	for _, ignored := range []string{"bin", "shares", ".staging", "empty-dir"} {
		if err := os.MkdirAll(filepath.Join(base, ignored), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(base, "bin", "config.json"), []byte("{}"), 0o600)
	_ = os.WriteFile(filepath.Join(base, ".staging", "config.json"), []byte("{}"), 0o600)

	corruptDir := filepath.Join(base, "broken.pens.example.com")
	_ = os.MkdirAll(corruptDir, 0o700)
	_ = os.WriteFile(filepath.Join(corruptDir, "config.json"), []byte("{bad"), 0o600)

	mismatchDir := filepath.Join(base, "claimed.pens.example.com")
	_ = os.MkdirAll(mismatchDir, 0o700)
	_ = (&AgentConfig{Zone: "evil.pens.example.com", ProxyAddr: "127.0.0.1:18001"}).Save(mismatchDir)

	invalidDir := filepath.Join(base, "BAD_ZONE")
	_ = os.MkdirAll(invalidDir, 0o700)
	_ = (&AgentConfig{Zone: "BAD_ZONE", ProxyAddr: "127.0.0.1:18002"}).Save(invalidDir)

	res := ScanInstalledPens(base)
	var gotZones []string
	for _, p := range res.Pens {
		gotZones = append(gotZones, p.Zone)
	}
	wantZones := []string{"alpha.pens.example.com", "zebra.pens.example.com"}
	if !reflect.DeepEqual(gotZones, wantZones) {
		t.Fatalf("valid zones = %v, want %v", gotZones, wantZones)
	}
	wantCorrupt := []string{"BAD_ZONE", "broken.pens.example.com", "claimed.pens.example.com"}
	if !reflect.DeepEqual(res.Corrupt, wantCorrupt) {
		t.Fatalf("corrupt = %v, want %v", res.Corrupt, wantCorrupt)
	}

	empty := ScanInstalledPens(filepath.Join(base, "does-not-exist"))
	if len(empty.Pens) != 0 || len(empty.Corrupt) != 0 {
		t.Fatalf("missing base scan = %+v, want empty", empty)
	}
}

func TestPACPortTokensAndMarkers(t *testing.T) {
	t.Parallel()
	if port, ok := ParseStrictHogmanPort("127.0.0.1:17000"); !ok || port != 17000 {
		t.Fatalf("17000 = (%d, %v)", port, ok)
	}
	for _, bad := range []string{"127.0.0.1:017000", "127.0.0.1:16999", "127.0.0.1:27000", "localhost:18000", "[::1]:18000"} {
		if _, ok := ParseStrictHogmanPort(bad); ok {
			t.Errorf("ParseStrictHogmanPort(%q) accepted", bad)
		}
	}

	pac := RenderPAC([]*AgentConfig{
		{Zone: "short.example.com", ProxyAddr: "127.0.0.1:18000"},
		{Zone: "sub.short.example.com", ProxyAddr: "127.0.0.1:18001"},
	})
	if !strings.HasPrefix(pac, PACMarker) {
		t.Fatalf("PAC missing marker: %q", pac)
	}
	if strings.Index(pac, "sub.short.example.com") > strings.Index(pac, `"short.example.com"`) {
		t.Fatalf("longest zone must come first in PAC:\n%s", pac)
	}

	dir := t.TempDir()
	tok, err := WriteStatusToken(dir)
	if err != nil || len(tok) != 32 {
		t.Fatalf("WriteStatusToken = (%q, %v)", tok, err)
	}
	p1 := ComputeStatusProof(tok, "nonce1", "bobo.pens.example.com")
	p2 := ComputeStatusProof(tok, "nonce1", "other.pens.example.com")
	if p1 == "" || p1 == p2 {
		t.Fatalf("ComputeStatusProof zone binding failed: %q vs %q", p1, p2)
	}

	WriteUpdatingMarker(dir, true)
	if present, svc := ReadUpdatingMarker(dir); !present || !svc {
		t.Fatalf("ReadUpdatingMarker = (%v, %v), want (true, true)", present, svc)
	}
	ClearUpdatingMarker(dir)
	if present, _ := ReadUpdatingMarker(dir); present {
		t.Fatal("ClearUpdatingMarker did not remove marker")
	}

	// ShareACMEDir must sit outside individual share dirs and never be returned by AllSharesIn.
	sharesRoot := t.TempDir()
	acmeDir := filepath.Join(sharesRoot, "acme", "acme-v02.api.letsencrypt.org-directory", "users", "default")
	if err := os.MkdirAll(acmeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acmeDir, "default.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	realShare := filepath.Join(sharesRoot, "bobo.pens.example.com", "photos")
	if err := os.MkdirAll(realShare, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realShare, "share.json"), []byte(`{"name":"photos","zone":"bobo.pens.example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gotShares := AllSharesIn(sharesRoot, "")
	if len(gotShares) != 1 || gotShares[0] != realShare {
		t.Fatalf("AllSharesIn returned %v, want [%s]", gotShares, realShare)
	}
}

func TestValidDashboardHandleAndURL(t *testing.T) {
	for _, valid := range []string{"a", "alice", "alice-1", "bob99", "ns-user"} {
		if !ValidDashboardHandle(valid) {
			t.Errorf("ValidDashboardHandle(%q) = false, want true", valid)
		}
		cfg := &AgentConfig{Zone: "demo.pens.example", DashboardHandle: valid}
		want := "https://my." + valid + ".demo.pens.example/"
		if got := cfg.DashboardURL(); got != want {
			t.Errorf("DashboardURL(%q) = %q, want %q", valid, got, want)
		}
	}
	for _, invalid := range []string{
		"", "Alice", "-alice", "alice-", "alice.bob", "alice/bob",
		"my", "home", "nodes", "api", "www", "gate", "control", "derp",
		"ns", "ns0", "ns1", "ns99", "ns123",
	} {
		if ValidDashboardHandle(invalid) {
			t.Errorf("ValidDashboardHandle(%q) = true, want false", invalid)
		}
		cfg := &AgentConfig{Zone: "demo.pens.example", DashboardHandle: invalid}
		if got := cfg.DashboardURL(); got != "" {
			t.Errorf("DashboardURL(%q) = %q, want empty", invalid, got)
		}
	}
}
