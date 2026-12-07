package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

func TestFindStaleOtherPens(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	canon := filepath.Join(dir, "hogman")
	if err := os.WriteFile(canon, []byte("current-binary-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	wantHex, err := fsutil.FileSHA256(canon)
	if err != nil {
		t.Fatal(err)
	}

	pens := []*state.AgentConfig{
		{Zone: "joined.pens.hogman.network"},
		{Zone: "fresh.pens.hogman.network"},
		{Zone: "older.pens.hogman.network"},
		{Zone: "offline.pens.hogman.network"},
		{Zone: "legacy.pens.hogman.network"},
	}

	probe := func(c *state.AgentConfig) (*agent.Status, error) {
		switch c.Zone {
		case "fresh.pens.hogman.network":
			return &agent.Status{Zone: c.Zone, Up: true, BinSHA256: wantHex}, nil
		case "older.pens.hogman.network":
			return &agent.Status{Zone: c.Zone, Up: true, BinSHA256: "0000000000000000000000000000000000000000000000000000000000000000"}, nil
		case "legacy.pens.hogman.network":
			return &agent.Status{Zone: c.Zone, Up: true, BinSHA256: ""}, nil
		case "offline.pens.hogman.network":
			return nil, errors.New("connection refused")
		default:
			return &agent.Status{Zone: c.Zone, Up: true, BinSHA256: "stale-self-ignored"}, nil
		}
	}

	got := findStaleOtherPens(pens, "joined.pens.hogman.network", canon, probe)
	want := []string{"older.pens.hogman.network", "legacy.pens.hogman.network"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("findStaleOtherPens = %v, want %v", got, want)
	}
}

func TestEnsureCanonicalBinarySkipsUnchangedSHA(t *testing.T) {
	t.Parallel()
	cfgBase := t.TempDir()
	dst, err := updater.EnsureCanonicalBinary(cfgBase, "2026.12.02-test", nil)
	if err != nil {
		t.Fatalf("first EnsureCanonicalBinary: %v", err)
	}
	fi1, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}

	dst2, err := updater.EnsureCanonicalBinary(cfgBase, "2026.12.02-test", nil)
	if err != nil {
		t.Fatalf("second EnsureCanonicalBinary: %v", err)
	}
	if dst2 != dst {
		t.Fatalf("dst2 = %q, want %q", dst2, dst)
	}
	fi2, err := os.Stat(dst2)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(fi1, fi2) {
		t.Fatal("EnsureCanonicalBinary rewrote canonical binary even though SHA-256 already matched")
	}
}
