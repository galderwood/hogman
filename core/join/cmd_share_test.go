package main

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
	"errors"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestShareCLIHostdIPC(t *testing.T) {
	t.Parallel()
	const zone = "alpha.pens.example.com"

	t.Run("refuses cleanly when not set up as a server", func(t *testing.T) {
		t.Parallel()
		var outBuf, errBuf bytes.Buffer
		r := defaultShareRunner(&ui.UI{Out: &outBuf, Err: &errBuf})
		r.hostsBase = func() string { return t.TempDir() }
		r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
			return hostd.DaemonStatus{}, hostd.ErrIPCUnavailable
		}

		err := r.start(context.Background(), "blog", "3000", options{})
		if err == nil {
			t.Fatal("expected error when no server pens exist")
		}
		for _, want := range []string{"this computer isn't set up as a Hogman server yet.", "hogman join --server <code>"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %q, want substring %q", err.Error(), want)
			}
		}
	})

	t.Run("refuses cleanly when hostd is stopped", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
			Version:     hostd.PenConfigVersion,
			Zone:        zone,
			LoginServer: "https://alpha.gate.example.com",
		}); err != nil {
			t.Fatal(err)
		}
		r := defaultShareRunner(&ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}})
		r.hostsBase = func() string { return hostsDir }
		r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
			return hostd.DaemonStatus{}, hostd.ErrIPCUnavailable
		}

		err := r.start(context.Background(), "blog", "3000", options{})
		if err == nil || !strings.Contains(err.Error(), "hogman start") {
			t.Fatalf("stopped hostd err = %v, want hint to run 'hogman start'", err)
		}
	})

	t.Run("happy path via hostd IPC and duplicate share error", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		var outBuf, errBuf bytes.Buffer
		var gotZone string
		var gotSpec hostd.ShareSpec

		r := defaultShareRunner(&ui.UI{Out: &outBuf, Err: &errBuf})
		r.hostsBase = func() string { return hostsDir }
		r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
			return hostd.DaemonStatus{
				Running: true,
				Pens:    []hostd.PenSummary{{Zone: zone, Running: true}},
			}, nil
		}
		r.ipcAddShare = func(_ context.Context, _ string, z string, spec hostd.ShareSpec) (*hostd.ShareAddResult, error) {
			gotZone, gotSpec = z, spec
			spec.FQDN = spec.Name + "." + z
			return &hostd.ShareAddResult{Share: spec}, nil
		}

		if err := r.start(context.Background(), "blog", "3000", options{note: "My blog", noteSet: true}); err != nil {
			t.Fatalf("r.start: %v", err)
		}
		if gotZone != zone || gotSpec.Name != "blog" || gotSpec.Target != "http://127.0.0.1:3000" || gotSpec.Note != "My blog" {
			t.Fatalf("IPCAddShare args: zone=%q spec=%+v", gotZone, gotSpec)
		}
		if !strings.Contains(outBuf.String(), "✓ https://blog."+zone+" is up -> http://127.0.0.1:3000") {
			t.Fatalf("unexpected stdout:\n%s", outBuf.String())
		}

		// Duplicate share returns actionable stop hint.
		r.ipcAddShare = func(context.Context, string, string, hostd.ShareSpec) (*hostd.ShareAddResult, error) {
			return nil, hostd.ErrShareAlreadyExists
		}
		if err := r.start(context.Background(), "blog", "3000", options{}); err == nil || !strings.Contains(err.Error(), "hogman share stop blog") {
			t.Fatalf("duplicate share err = %v, want stop hint", err)
		}
	})

	t.Run("co-located Pen Lock auto-attests silently and remote shows single verification code", func(t *testing.T) {
		t.Parallel()
		nodeHex := strings.Repeat("cd", 32)
		pending := &hostd.PendingSiteApproval{
			FQDN:          "app." + zone,
			NodePubKeyHex: nodeHex,
			SiteSAS:       "482-915",
		}

		makeRunner := func(verbose bool, attestFn func(context.Context, string, string, string, string, string, string, bool, string) (bool, error)) (*shareRunner, *bytes.Buffer) {
			var outBuf bytes.Buffer
			r := defaultShareRunner(&ui.UI{Out: &outBuf, Err: &outBuf})
			r.hostsBase = func() string { return t.TempDir() }
			r.configBase = func() string { return t.TempDir() }
			r.verboseFn = func() bool { return verbose }
			r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
				return hostd.DaemonStatus{Running: true, Pens: []hostd.PenSummary{{Zone: zone, Running: true, PenLocked: true}}}, nil
			}
			r.ipcAddShare = func(_ context.Context, _ string, z string, spec hostd.ShareSpec) (*hostd.ShareAddResult, error) {
				spec.FQDN = spec.Name + "." + z
				return &hostd.ShareAddResult{Share: spec, PendingSiteApproval: pending}, nil
			}
			r.localSiteAttest = attestFn
			return r, &outBuf
		}

		// 1. Co-located personal signing agent auto-attests -> zero verification code prompt.
		var attestCalls int
		rLocal, outLocal := makeRunner(false, func(_ context.Context, _, z, fqdn, pub, label, _ string, private bool, reqName string) (bool, error) {
			attestCalls++
			if z != zone || fqdn != "app."+zone || pub != nodeHex || label != "app" || private || reqName != "app" {
				t.Errorf("unexpected localSiteAttest(%q, %q, %q, %q, %v, %q)", z, fqdn, pub, label, private, reqName)
			}
			return true, nil
		})
		if err := rLocal.start(context.Background(), "app", "8080", options{}); err != nil {
			t.Fatalf("co-located auto-attest start: %v", err)
		}
		if attestCalls != 1 {
			t.Fatalf("attestCalls = %d, want 1", attestCalls)
		}
		if strings.Contains(outLocal.String(), "Verification code") || strings.Contains(outLocal.String(), "482-915") {
			t.Fatalf("co-located auto-attest should not print manual verification prompt:\n%s", outLocal.String())
		}

		// 2. Remote server (no co-located signing agent): shows single Verification code + dashboard hint,
		//    and omits Machine key / sites approve unless --verbose.
		rRemote, outRemote := makeRunner(false, func(context.Context, string, string, string, string, string, string, bool, string) (bool, error) {
			return false, nil
		})
		if err := rRemote.start(context.Background(), "app", "8080", options{}); err != nil {
			t.Fatalf("remote start: %v", err)
		}
		got := outRemote.String()
		if !strings.Contains(got, "Verification code:") || !strings.Contains(got, "482-915") || !strings.Contains(got, "Open Dashboard from the Hogman browser extension, or visit https://home."+zone+"/") {
			t.Fatalf("remote output missing verification code or dashboard hint:\n%s", got)
		}
		if strings.Contains(got, "Machine key:") || strings.Contains(got, "sites approve") {
			t.Fatalf("non-verbose remote output should not print Machine key or sites approve CLI:\n%s", got)
		}

		// 3. Remote server under --verbose prints Machine key and sites approve CLI command.
		rVerbose, outVerbose := makeRunner(true, func(context.Context, string, string, string, string, string, string, bool, string) (bool, error) {
			return false, nil
		})
		if err := rVerbose.start(context.Background(), "app", "8080", options{}); err != nil {
			t.Fatalf("remote verbose start: %v", err)
		}
		gotV := outVerbose.String()
		if !strings.Contains(gotV, "Machine key:") || !strings.Contains(gotV, "nodekey:"+nodeHex) || !strings.Contains(gotV, "sites approve --pen alpha app."+zone) {
			t.Fatalf("verbose output missing Machine key / sites approve command:\n%s", gotV)
		}
	})
}

func TestShareCLISealedStateDir(t *testing.T) {
	const zone = "sealed.pens.example.com"

	t.Run("unenrolled state-dir fails closed pointing to join --server --enroll-only", func(t *testing.T) {
		dir := t.TempDir()
		r := defaultShareRunner(&ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}})
		err := r.start(context.Background(), "sealed", "8080", options{stateDir: dir})
		if err == nil {
			t.Fatal("expected error for unenrolled --state-dir")
		}
		for _, want := range []string{"not enrolled yet", "join --server --no-console --no-service --enroll-only --state-dir"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %q, want substring %q", err.Error(), want)
			}
		}
	})

	t.Run("enrolled state-dir preserves persisted note, runs foreground, touches neither HOME nor IPC socket", func(t *testing.T) {
		fakeHome := t.TempDir()
		t.Setenv("HOME", fakeHome)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
		t.Setenv("AppData", filepath.Join(fakeHome, "AppData"))

		dir := t.TempDir()
		if err := hostd.SavePenConfig(dir, &hostd.PenConfig{
			Version:     hostd.PenConfigVersion,
			Zone:        zone,
			LoginServer: "https://sealed.gate.example.com",
			Shares: []hostd.ShareSpec{
				{Name: "sealed", FQDN: "sealed." + zone, Target: "http://127.0.0.1:8080", Note: "Saved note"},
			},
		}); err != nil {
			t.Fatal(err)
		}

		fakeD := &fakeSealedDaemon{}
		var outBuf, errBuf bytes.Buffer
		r := defaultShareRunner(&ui.UI{Out: &outBuf, Err: &errBuf})
		r.hostsBase = func() string {
			t.Fatal("hostsBase() must not be called in --state-dir mode")
			return ""
		}
		r.openSealedDaemon = func(gotDir string, _ *slog.Logger) (sealedShareDaemon, error) {
			if gotDir != dir {
				t.Errorf("openSealedDaemon dir = %q, want %q", gotDir, dir)
			}
			return fakeD, nil
		}
		r.waitSignal = func(context.Context) error { return nil }

		// Restart without --note preserves persisted "Saved note".
		if err := r.start(context.Background(), "sealed", "8080", options{stateDir: dir}); err != nil {
			t.Fatalf("sealed start: %v", err)
		}
		if !fakeD.started || !fakeD.closed || len(fakeD.ensured) != 1 || fakeD.ensured[0].Note != "Saved note" {
			t.Fatalf("sealed daemon state: started=%v closed=%v ensured=%+v", fakeD.started, fakeD.closed, fakeD.ensured)
		}
		if !strings.Contains(outBuf.String(), "✓ https://sealed."+zone+" is up -> http://127.0.0.1:8080") {
			t.Fatalf("unexpected sealed output:\n%s", outBuf.String())
		}
		if _, err := os.Stat(filepath.Join(dir, hostd.IPCSockFilename)); !os.IsNotExist(err) {
			t.Fatalf("sealed mode must not create IPC socket, stat err=%v", err)
		}
		homeEntries, err := os.ReadDir(fakeHome)
		if err != nil || len(homeEntries) != 0 {
			t.Fatalf("sealed mode touched $HOME: entries=%v err=%v", homeEntries, err)
		}

		// Explicit --note "" clears the persisted note.
		fakeD2 := &fakeSealedDaemon{}
		r.openSealedDaemon = func(string, *slog.Logger) (sealedShareDaemon, error) { return fakeD2, nil }
		if err := r.start(context.Background(), "sealed", "8080", options{stateDir: dir, note: "", noteSet: true}); err != nil {
			t.Fatalf("sealed start(--note ''): %v", err)
		}
		if len(fakeD2.ensured) != 1 || fakeD2.ensured[0].Note != "" {
			t.Fatalf("expected cleared note with --note '', got %+v", fakeD2.ensured)
		}
	})

	t.Run("flock contention on sealed state-dir fails closed", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("unix flock test")
		}
		dir := t.TempDir()
		unlock, err := fsutil.AcquireFileLock(dir, hostd.IPCLockFilename)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()

		r := defaultShareRunner(&ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}})
		err = r.start(context.Background(), "sealed", "8080", options{stateDir: dir})
		if err == nil || !strings.Contains(err.Error(), "already in use") {
			t.Fatalf("contended flock err = %v, want 'already in use'", err)
		}
	})
}

func TestShareListCompactAndJSON(t *testing.T) {
	t.Parallel()
	const zoneA = "alpha.pens.example.com"
	const zoneB = "beta.pens.example.com"

	t.Run("compact 80-col stacked output skips console FQDN and supports --json", func(t *testing.T) {
		t.Parallel()
		st := hostd.DaemonStatus{
			Running: true,
			Pens: []hostd.PenSummary{
				{
					Zone:           zoneA,
					Running:        true,
					ConsoleEnabled: true,
					ConsoleFQDN:    "p000001." + zoneA,
					Shares: []hostd.ShareSpec{
						{Name: "p000001", FQDN: "p000001." + zoneA, Target: "http://127.0.0.1:9999", Private: true},
						{Name: "media", FQDN: "media." + zoneA, Target: "http://127.0.0.1:8091", Note: "Media"},
					},
				},
				{
					Zone:    zoneB,
					Running: false,
					Shares: []hostd.ShareSpec{
						{Name: "k7p3m9x2q4v8", FQDN: "k7p3m9x2q4v8." + zoneB, Target: "/srv/docs", Folder: true, Private: true},
					},
				},
			},
		}

		var outBuf bytes.Buffer
		r := defaultShareRunner(&ui.UI{Out: &outBuf, Err: &bytes.Buffer{}})
		r.hostsBase = func() string { return t.TempDir() }
		r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) { return st, nil }

		if err := r.list(context.Background(), "", false); err != nil {
			t.Fatalf("r.list(human): %v", err)
		}
		human := outBuf.String()
		for _, want := range []string{
			zoneA + " (server running)",
			"https://media." + zoneA,
			"-> http://127.0.0.1:8091  (Media)",
			zoneB + " (server stopped)",
			"https://k7p3m9x2q4v8." + zoneB,
			"-> /srv/docs",
		} {
			if !strings.Contains(human, want) {
				t.Fatalf("human list missing %q:\n%s", want, human)
			}
		}
		if strings.Contains(human, "p000001") {
			t.Fatalf("internal ConsoleFQDN leaked into share list:\n%s", human)
		}
		for _, line := range strings.Split(strings.TrimRight(human, "\n"), "\n") {
			if len(line) > 80 {
				t.Fatalf("line exceeds 80 columns (%d chars): %q", len(line), line)
			}
		}

		// JSON mode skips ConsoleFQDN and preserves exact fields.
		outBuf.Reset()
		if err := r.list(context.Background(), "", true); err != nil {
			t.Fatalf("r.list(--json): %v", err)
		}
		var items []shareListJSONItem
		if err := json.Unmarshal(outBuf.Bytes(), &items); err != nil {
			t.Fatalf("invalid JSON (%v):\n%s", err, outBuf.String())
		}
		if len(items) != 2 {
			t.Fatalf("JSON items = %+v, want 2 (excluding console route)", items)
		}
		if items[0].Name != "media" || items[0].Zone != zoneA || items[0].URL != "https://media."+zoneA || items[0].Note != "Media" || !items[0].Running || items[0].Private {
			t.Fatalf("items[0] = %+v", items[0])
		}
		if items[1].Name != "k7p3m9x2q4v8" || items[1].Zone != zoneB || !items[1].Private || items[1].Running {
			t.Fatalf("items[1] = %+v", items[1])
		}

		// --pen filter limits output cleanly.
		outBuf.Reset()
		if err := r.list(context.Background(), "alpha", true); err != nil {
			t.Fatalf("r.list(--pen alpha --json): %v", err)
		}
		items = nil
		if err := json.Unmarshal(outBuf.Bytes(), &items); err != nil {
			t.Fatal(err)
		}
		if len(items) != 1 || items[0].Zone != zoneA {
			t.Fatalf("--pen alpha items = %+v", items)
		}
	})

	t.Run("falls back to disk when hostd is stopped and emits [] for empty JSON", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
			Version:     hostd.PenConfigVersion,
			Zone:        zoneA,
			LoginServer: "https://alpha.gate.example.com",
			Shares: []hostd.ShareSpec{
				{Name: "notes", FQDN: "notes." + zoneA, Target: "http://127.0.0.1:4000"},
			},
		}); err != nil {
			t.Fatal(err)
		}

		var outBuf bytes.Buffer
		r := defaultShareRunner(&ui.UI{Out: &outBuf, Err: &bytes.Buffer{}})
		r.hostsBase = func() string { return hostsDir }
		r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
			return hostd.DaemonStatus{}, hostd.ErrIPCUnavailable
		}

		if err := r.list(context.Background(), "", false); err != nil {
			t.Fatalf("r.list(stopped fallback): %v", err)
		}
		if !strings.Contains(outBuf.String(), zoneA+" (server stopped)") || !strings.Contains(outBuf.String(), "notes."+zoneA) {
			t.Fatalf("stopped fallback output:\n%s", outBuf.String())
		}

		// Empty hostsDir in --json emits [] (not null).
		r.hostsBase = func() string { return t.TempDir() }
		outBuf.Reset()
		if err := r.list(context.Background(), "", true); err != nil {
			t.Fatalf("r.list(empty --json): %v", err)
		}
		if strings.TrimSpace(outBuf.String()) != "[]" {
			t.Fatalf("empty --json = %q, want []", outBuf.String())
		}
	})
}

func TestShareDefaultUIWritersNoPanic(t *testing.T) {
	// Not parallel: temporarily redirects process-global os.Stdout / os.Stderr
	// to verify nil-writer fallback behavior with the real &ui.UI{} default.
	const zone = "alpha.pens.example.com"

	captureStream := func(target **os.File, fn func()) string {
		t.Helper()
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		orig := *target
		*target = pw

		done := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(pr)
			done <- b
		}()

		closedW := false
		defer func() {
			*target = orig
			if !closedW {
				_ = pw.Close()
			}
			_ = pr.Close()
		}()

		fn()
		*target = orig
		closedW = true
		_ = pw.Close()
		out := string(<-done)
		_ = pr.Close()
		return out
	}

	pens := []hostd.PenSummary{
		{
			Zone:    zone,
			Running: true,
			Shares: []hostd.ShareSpec{
				{Name: "blog", FQDN: "blog." + zone, Target: "http://127.0.0.1:3000", Note: "Blog"},
			},
		},
	}

	// 1. (*shareRunner).list with &ui.UI{} (Out == nil, Err == nil) writes to os.Stdout without panicking.
	r := defaultShareRunner(&ui.UI{})
	r.hostsBase = func() string { return t.TempDir() }
	r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
		return hostd.DaemonStatus{Running: true, Pens: pens}, nil
	}
	var listErr error
	gotList := captureStream(&os.Stdout, func() {
		listErr = r.list(context.Background(), "", false)
	})
	if listErr != nil {
		t.Fatalf("r.list with &ui.UI{}: %v", listErr)
	}
	for _, want := range []string{
		zone + " (server running)",
		"https://blog." + zone,
		"-> http://127.0.0.1:3000  (Blog)",
	} {
		if !strings.Contains(gotList, want) {
			t.Fatalf("r.list(&ui.UI{}) stdout missing %q:\n%s", want, gotList)
		}
	}

	// 2. Direct formatShareListHuman(nil, ...) falls back to os.Stdout safely.
	gotDirect := captureStream(&os.Stdout, func() {
		formatShareListHuman(nil, pens)
	})
	if !strings.Contains(gotDirect, "https://blog."+zone) {
		t.Fatalf("formatShareListHuman(nil, ...) stdout missing share URL:\n%s", gotDirect)
	}

	// 3. resolveSealedLogger handles ui == nil, bare &ui.UI{}, and terminal &ui.UI{} (Err == nil) safely.
	for _, tc := range []struct {
		name      string
		ui        *ui.UI
		checkInfo bool
		wantInfo  bool
	}{
		{name: "nil_ui", ui: nil, checkInfo: true, wantInfo: true},
		{name: "bare_default_ui", ui: &ui.UI{}, checkInfo: false},
		{name: "default_ui_non_tty", ui: &ui.UI{IsTerminalFn: func() bool { return false }}, checkInfo: true, wantInfo: true},
		{name: "default_ui_tty_nil_err", ui: &ui.UI{IsTerminalFn: func() bool { return true }}, checkInfo: true, wantInfo: false},
	} {
		sr := &shareRunner{
			ui:        tc.ui,
			verboseFn: func() bool { return false },
		}
		var logger *slog.Logger
		gotErr := captureStream(&os.Stderr, func() {
			logger = sr.resolveSealedLogger()
			if logger != nil {
				logger.Info("sealed-info-check")
				logger.Warn("sealed-warn-check")
			}
		})
		if logger == nil {
			t.Fatalf("%s: resolveSealedLogger() returned nil", tc.name)
		}
		if !strings.Contains(gotErr, "sealed-warn-check") {
			t.Fatalf("%s: expected warn log on stderr, got %q", tc.name, gotErr)
		}
		if tc.checkInfo {
			if hasInfo := strings.Contains(gotErr, "sealed-info-check"); hasInfo != tc.wantInfo {
				t.Fatalf("%s: stderr info presence = %v, want %v (stderr=%q)", tc.name, hasInfo, tc.wantInfo, gotErr)
			}
		}
	}
}

func TestShareStopViaIPCAndOfflineForce(t *testing.T) {
	t.Parallel()
	const zoneA = "alpha.pens.example.com"
	const zoneB = "beta.pens.example.com"

	t.Run("resolves across multiple pens, handles URL input, and preserves console route protection", func(t *testing.T) {
		t.Parallel()
		st := hostd.DaemonStatus{
			Running: true,
			Pens: []hostd.PenSummary{
				{
					Zone:           zoneA,
					Running:        true,
					ConsoleEnabled: true,
					ConsoleFQDN:    "p000001." + zoneA,
					Shares: []hostd.ShareSpec{
						{Name: "blog", FQDN: "blog." + zoneA, Target: "http://127.0.0.1:3000"},
						{Name: "shared", FQDN: "shared." + zoneA, Target: "http://127.0.0.1:3001"},
					},
				},
				{
					Zone:    zoneB,
					Running: true,
					Shares: []hostd.ShareSpec{
						{Name: "shared", FQDN: "shared." + zoneB, Target: "http://127.0.0.1:3002"},
					},
				},
			},
		}

		var gotZone, gotFQDN, unsharedFQDN string
		var outBuf bytes.Buffer
		r := defaultShareRunner(&ui.UI{Out: &outBuf, Err: &bytes.Buffer{}})
		r.hostsBase = func() string { return t.TempDir() }
		r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) { return st, nil }
		r.ipcStopShare = func(_ context.Context, _ string, z, fqdn string) error {
			gotZone, gotFQDN = z, fqdn
			if fqdn == "p000001."+zoneA {
				return hostd.ErrCannotStopConsoleRoute
			}
			return nil
		}
		r.localSiteUnshare = func(_ context.Context, _, _, fqdn string) { unsharedFQDN = fqdn }

		// Unambiguous short name across 2 pens resolves to zoneA.
		if err := r.stop(context.Background(), "blog", options{}); err != nil {
			t.Fatalf("stop(blog): %v", err)
		}
		if gotZone != zoneA || gotFQDN != "blog."+zoneA || unsharedFQDN != "blog."+zoneA {
			t.Fatalf("got zone=%q fqdn=%q unshared=%q", gotZone, gotFQDN, unsharedFQDN)
		}

		// Full HTTPS URL input also resolves cleanly.
		if err := r.stop(context.Background(), "https://blog."+zoneA+"/", options{}); err != nil {
			t.Fatalf("stop(https url): %v", err)
		}
		if gotZone != zoneA || gotFQDN != "blog."+zoneA {
			t.Fatalf("URL stop got zone=%q fqdn=%q", gotZone, gotFQDN)
		}

		// Ambiguous short name across 2 pens refuses with --pen hint.
		if err := r.stop(context.Background(), "shared", options{}); err == nil || !strings.Contains(err.Error(), "--pen") {
			t.Fatalf("ambiguous stop err = %v, want --pen guidance", err)
		}

		// Console route error is preserved clearly.
		if err := r.stop(context.Background(), "p000001."+zoneA, options{}); err == nil || !strings.Contains(err.Error(), "remote machine console route") {
			t.Fatalf("console route stop err = %v, want console route refusal", err)
		}
	})

	t.Run("stopped hostd requires --force and offline --force updates pen.json while guarding console route", func(t *testing.T) {
		t.Parallel()
		hostsDir := t.TempDir()
		if err := hostd.SaveHostConfig(hostsDir, &hostd.HostConfig{
			Version:    hostd.HostConfigVersion,
			PrimaryPen: zoneA,
		}); err != nil {
			t.Fatal(err)
		}
		if err := hostd.SavePenConfig(hostsDir, &hostd.PenConfig{
			Version:        hostd.PenConfigVersion,
			Zone:           zoneA,
			LoginServer:    "https://alpha.gate.example.com",
			PenLocked:      true,
			OwnerMemberUID: "0195a000-0000-7000-8000-000000000042",
			ConsoleEnabled: true,
			ConsoleFQDN:    "p000001." + zoneA,
			Shares: []hostd.ShareSpec{
				{Name: "blog", FQDN: "blog." + zoneA, Target: "http://127.0.0.1:3000"},
				{Name: "docs", FQDN: "docs." + zoneA, Target: "http://127.0.0.1:4000"},
			},
		}); err != nil {
			t.Fatal(err)
		}

		var outBuf bytes.Buffer
		r := defaultShareRunner(&ui.UI{Out: &outBuf, Err: &bytes.Buffer{}})
		r.hostsBase = func() string { return hostsDir }
		r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
			return hostd.DaemonStatus{}, hostd.ErrIPCUnavailable
		}
		r.ipcStopShare = func(context.Context, string, string, string) error {
			return hostd.ErrIPCUnavailable
		}
		r.localSiteUnshare = func(context.Context, string, string, string) {}

		// Without --force -> tells user to run hogman start.
		if err := r.stop(context.Background(), "blog", options{}); err == nil || !strings.Contains(err.Error(), "hogman start") {
			t.Fatalf("stopped stop without --force err = %v", err)
		}

		// With --force on console route -> still refused!
		if err := r.stop(context.Background(), "p000001."+zoneA, options{force: true}); err == nil || !strings.Contains(err.Error(), "remote machine console route") {
			t.Fatalf("offline --force console route err = %v", err)
		}

		// With --force on user share -> removes blog cleanly from pen.json while preserving docs.
		if err := r.stop(context.Background(), "blog", options{force: true}); err != nil {
			t.Fatalf("offline --force blog: %v", err)
		}
		reloaded, err := hostd.LoadPenConfig(hostsDir, zoneA)
		if err != nil {
			t.Fatal(err)
		}
		if len(reloaded.Shares) != 1 || reloaded.Shares[0].FQDN != "docs."+zoneA {
			t.Fatalf("reloaded shares = %+v, want only docs.%s", reloaded.Shares, zoneA)
		}

		// Zero args returns exit 2 usage error.
		var errBuf bytes.Buffer
		if rc := runCLI([]string{"share", "stop"}, cliHandlers{errOut: &errBuf}); rc != 2 || !strings.Contains(errBuf.String(), "share stop <name>") {
			t.Fatalf("share stop 0 args: rc=%d err=%q", rc, errBuf.String())
		}
	})

	t.Run("IPC non-unavailable error propagates cleanly", func(t *testing.T) {
		t.Parallel()
		r := defaultShareRunner(&ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}})
		r.hostsBase = func() string { return t.TempDir() }
		r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
			return hostd.DaemonStatus{Running: true, Pens: []hostd.PenSummary{{Zone: zoneA, Running: true}}}, nil
		}
		r.ipcStopShare = func(context.Context, string, string, string) error {
			return errors.New("boom")
		}
		if err := r.stop(context.Background(), "blog", options{}); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("unexpected err = %v", err)
		}
	})
}

func TestShareCLIAutoAttestHardeningI123(t *testing.T) {
	t.Parallel()
	const zone = "alpha.pens.example.com"
	nodeHex := strings.Repeat("ef", 32)

	t.Run("rejects malicious control-supplied FQDNs before calling localSiteAttest", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			reqName     string
			privateName bool
			returned    string
		}{
			{
				name:        "dotted_private_label",
				privateName: true,
				returned:    "app.alice." + zone,
			},
			{
				name:        "punycode_private_label",
				privateName: true,
				returned:    "xn--foo." + zone,
			},
			{
				name:        "punycode_12char_private_label",
				privateName: true,
				returned:    "xn--abcdefgh." + zone,
			},
			{
				name:        "short_private_label",
				privateName: true,
				returned:    "bank." + zone,
			},
			{
				name:        "digit_leading_private_label",
				privateName: true,
				returned:    "1abcdefghijk." + zone,
			},
			{
				name:        "mismatched_named_fqdn",
				reqName:     "blog",
				privateName: false,
				returned:    "evil." + zone,
			},
			{
				name:        "mismatched_named_member_scoped_fqdn",
				reqName:     "blog",
				privateName: false,
				returned:    "blog.alice." + zone,
			},
			{
				name:        "punycode_named_fqdn",
				reqName:     "xn--foo",
				privateName: false,
				returned:    "xn--foo." + zone,
			},
			{
				name:        "wildcard_fqdn",
				privateName: true,
				returned:    "*." + zone,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var attestCalls int
				r := defaultShareRunner(&ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}})
				r.hostsBase = func() string { return t.TempDir() }
				r.configBase = func() string { return t.TempDir() }
				r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
					return hostd.DaemonStatus{
						Running: true,
						Pens:    []hostd.PenSummary{{Zone: zone, Running: true, PenLocked: true}},
					}, nil
				}
				r.ipcAddShare = func(_ context.Context, _ string, _ string, spec hostd.ShareSpec) (*hostd.ShareAddResult, error) {
					spec.FQDN = tc.returned
					spec.Name = strings.TrimSuffix(tc.returned, "."+zone)
					return &hostd.ShareAddResult{
						Share: spec,
						PendingSiteApproval: &hostd.PendingSiteApproval{
							FQDN:          tc.returned,
							NodePubKeyHex: nodeHex,
							SiteSAS:       "123-456",
						},
					}, nil
				}
				r.localSiteAttest = func(context.Context, string, string, string, string, string, string, bool, string) (bool, error) {
					attestCalls++
					return true, nil
				}

				err := r.start(context.Background(), tc.reqName, "8080", options{privateName: tc.privateName})
				if err == nil {
					t.Fatalf("%s: expected error refusing malicious FQDN %q", tc.name, tc.returned)
				}
				if attestCalls != 0 {
					t.Fatalf("%s: localSiteAttest called %d times, want 0", tc.name, attestCalls)
				}
			})
		}
	})

	t.Run("valid named and 12-char private shares send hardened PenLockSiteAttestReq flags", func(t *testing.T) {
		t.Parallel()
		configBase := t.TempDir()
		penDir := filepath.Join(configBase, zone)
		if err := os.MkdirAll(penDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := (&state.AgentConfig{
			Zone:        zone,
			LoginServer: "https://control.example.com",
			DNSServer:   "100.64.0.1",
			Hostname:    "laptop",
		}).Save(penDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(penDir, agent.PenLockIPCAddrFilename), []byte("unix:/tmp/test.sock\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// 1. Named share -> OwnerOverride=&false, EnsureServerDevice=true, RefuseRebind=true, RefuseAnyExisting=false.
		var gotNamed agent.PenLockSiteAttestReq
		attempted, err := localSiteAttestWithRPC(context.Background(), configBase, zone, "blog."+zone, nodeHex, "blog", "", false, "blog",
			func(_ context.Context, _ string, _ *state.AgentConfig, method, path string, in, _ any) error {
				if method != "POST" || path != "/pen-lock/site-attest" {
					t.Fatalf("unexpected RPC call: %s %s", method, path)
				}
				gotNamed = in.(agent.PenLockSiteAttestReq)
				return nil
			})
		if err != nil || !attempted {
			t.Fatalf("named localSiteAttestWithRPC = (%v, %v), want (true, nil)", attempted, err)
		}
		if gotNamed.OwnerOverride == nil || *gotNamed.OwnerOverride {
			t.Fatalf("named OwnerOverride = %v, want explicit &false", gotNamed.OwnerOverride)
		}
		if !gotNamed.EnsureServerDevice || !gotNamed.RefuseRebind || gotNamed.RefuseAnyExisting {
			t.Fatalf("named flags = EnsureServerDevice:%v RefuseRebind:%v RefuseAnyExisting:%v, want true/true/false",
				gotNamed.EnsureServerDevice, gotNamed.RefuseRebind, gotNamed.RefuseAnyExisting)
		}

		// 2. Valid 12-char private share -> OwnerOverride=&false, EnsureServerDevice=true, RefuseRebind=false, RefuseAnyExisting=true.
		var gotPriv agent.PenLockSiteAttestReq
		const privLabel = "k7p3m9x2q4v8"
		attempted, err = localSiteAttestWithRPC(context.Background(), configBase, zone, privLabel+"."+zone, nodeHex, privLabel, "", true, "",
			func(_ context.Context, _ string, _ *state.AgentConfig, method, path string, in, _ any) error {
				if method != "POST" || path != "/pen-lock/site-attest" {
					t.Fatalf("unexpected RPC call: %s %s", method, path)
				}
				gotPriv = in.(agent.PenLockSiteAttestReq)
				return nil
			})
		if err != nil || !attempted {
			t.Fatalf("private localSiteAttestWithRPC = (%v, %v), want (true, nil)", attempted, err)
		}
		if gotPriv.OwnerOverride == nil || *gotPriv.OwnerOverride {
			t.Fatalf("private OwnerOverride = %v, want explicit &false", gotPriv.OwnerOverride)
		}
		if !gotPriv.EnsureServerDevice || gotPriv.RefuseRebind || !gotPriv.RefuseAnyExisting {
			t.Fatalf("private flags = EnsureServerDevice:%v RefuseRebind:%v RefuseAnyExisting:%v, want true/false/true",
				gotPriv.EnsureServerDevice, gotPriv.RefuseRebind, gotPriv.RefuseAnyExisting)
		}

		// 3. Direct call to localSiteAttestWithRPC with bad private label never invokes RPC.
		rpcCalled := false
		attempted, err = localSiteAttestWithRPC(context.Background(), configBase, zone, "app.alice."+zone, nodeHex, "app.alice", "", true, "",
			func(context.Context, string, *state.AgentConfig, string, string, any, any) error {
				rpcCalled = true
				return nil
			})
		if err == nil || attempted || rpcCalled {
			t.Fatalf("invalid private label in localSiteAttestWithRPC: attempted=%v rpcCalled=%v err=%v", attempted, rpcCalled, err)
		}
	})
}

func makeTestCAPEMFile(t *testing.T, includePrivKey bool) (string, string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cli-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pinHex, err := share.CertSPKISHA256(cert)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	content := caPEM
	if includePrivKey {
		kder, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		content += string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, caPEM, pinHex
}

func TestShareCLIUpstreamTLSFlagsAndTOFU(t *testing.T) {
	t.Parallel()
	const zone = "alpha.pens.example.com"

	caFile, caPEM, pinHex := makeTestCAPEMFile(t, false)
	keyCAFile, _, _ := makeTestCAPEMFile(t, true)

	t.Run("CLI parses upstream TLS flags and rejects --insecure / --insecure-skip-verify", func(t *testing.T) {
		t.Parallel()
		var gotO options
		var errBuf bytes.Buffer
		rc := runCLI([]string{
			"share", "pve", "https://192.168.1.10:8006",
			"--upstream-cert-sha256", "sha256:" + pinHex,
			"--upstream-servername", "pve.lan",
		}, cliHandlers{
			errOut: &errBuf,
			shareStart: func(_ context.Context, name, target string, o options) error {
				if name != "pve" || target != "https://192.168.1.10:8006" {
					t.Fatalf("unexpected args (%q, %q)", name, target)
				}
				gotO = o
				return nil
			},
		})
		if rc != 0 {
			t.Fatalf("runCLI valid TLS flags rc=%d err=%q", rc, errBuf.String())
		}
		if gotO.upstreamCertSHA256 != "sha256:"+pinHex || gotO.upstreamServerName != "pve.lan" {
			t.Fatalf("parsed options = %+v", gotO)
		}

		// --upstream-ca parses cleanly too.
		errBuf.Reset()
		rc = runCLI([]string{
			"share", "nas", "https://192.168.1.20:8443",
			"--upstream-ca", caFile,
		}, cliHandlers{
			errOut: &errBuf,
			shareStart: func(_ context.Context, _, _ string, o options) error {
				gotO = o
				return nil
			},
		})
		if rc != 0 || gotO.upstreamCA != caFile {
			t.Fatalf("runCLI --upstream-ca rc=%d ca=%q err=%q", rc, gotO.upstreamCA, errBuf.String())
		}

		// Zero --insecure or --insecure-skip-verify CLI flags exist!
		for _, forbidden := range []string{"--insecure", "--insecure-skip-verify"} {
			errBuf.Reset()
			rc = runCLI([]string{"share", "pve", "https://192.168.1.10:8006", forbidden}, cliHandlers{
				errOut: &errBuf,
				shareStart: func(context.Context, string, string, options) error {
					t.Fatalf("%s must never reach shareStart", forbidden)
					return nil
				},
			})
			if rc != 2 || !strings.Contains(errBuf.String(), "unknown flag") {
				t.Fatalf("runCLI(%s) rc=%d err=%q, want rc=2 unknown flag", forbidden, rc, errBuf.String())
			}
		}
	})

	t.Run("flag validation rejects mutual exclusion, non-HTTPS, private key CA, bad servername, link-local", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name   string
			target string
			o      options
		}{
			{"pin_and_ca", "https://192.168.1.10:8006", options{upstreamCertSHA256: pinHex, upstreamCA: caFile}},
			{"pin_on_http", "http://192.168.1.10:8080", options{upstreamCertSHA256: pinHex}},
			{"ca_on_port", "3000", options{upstreamCA: caFile}},
			{"sni_on_unix", "unix:///tmp/app.sock", options{upstreamServerName: "app.lan"}},
			{"pin_on_folder", t.TempDir(), options{upstreamCertSHA256: pinHex}},
			{"bad_pin", "https://192.168.1.10:8006", options{upstreamCertSHA256: "not-hex"}},
			{"private_key_in_ca_file", "https://192.168.1.10:8006", options{upstreamCA: keyCAFile}},
			{"bad_servername_ip", "https://192.168.1.10:8006", options{upstreamServerName: "192.168.1.10"}},
			{"pin_on_link_local", "https://169.254.10.20:8443", options{upstreamCertSHA256: pinHex}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := validateShareStartSpec("pve", tc.target, tc.o); err == nil {
					t.Fatalf("validateShareStartSpec(%s) succeeded, want error", tc.name)
				}
			})
		}
	})

	untrustedProbe := &share.UpstreamTLSProbeResult{
		Trusted:       false,
		UntrustedCert: true,
		RemoteIP:      "192.168.1.10",
		SPKISHA256:    pinHex,
		Subject:       "CN=pve.lan\x1b[31m",
		Issuer:        "CN=pve.lan",
		DNSNames:      []string{"pve.lan"},
		IPAddresses:   []string{"192.168.1.10"},
		NotBefore:     time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:      time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC),
		Expired:       true,
		VerifyErr:     "x509: certificate signed by unknown authority",
	}

	makeIPCRunner := func(u *ui.UI, addCalled *int, gotSpec *hostd.ShareSpec, probeCalled *int, probeRes *share.UpstreamTLSProbeResult) *shareRunner {
		r := defaultShareRunner(u)
		r.hostsBase = func() string { return t.TempDir() }
		r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
			return hostd.DaemonStatus{Running: true, Pens: []hostd.PenSummary{{Zone: zone, Running: true}}}, nil
		}
		r.ipcAddShare = func(_ context.Context, _ string, z string, spec hostd.ShareSpec) (*hostd.ShareAddResult, error) {
			*addCalled++
			*gotSpec = spec
			spec.FQDN = spec.Name + "." + z
			return &hostd.ShareAddResult{Share: spec}, nil
		}
		r.probeUpstreamTLS = func(context.Context, string, string, bool) (*share.UpstreamTLSProbeResult, error) {
			*probeCalled++
			return probeRes, nil
		}
		return r
	}

	t.Run("interactive TTY TOFU confirm pins SPKI, sanitizes terminal escapes, and calls ipcAddShare", func(t *testing.T) {
		t.Parallel()
		var outBuf, errBuf bytes.Buffer
		var addCalled, probeCalled int
		var gotSpec hostd.ShareSpec
		u := &ui.UI{
			In:           strings.NewReader("y\n"),
			Out:          &outBuf,
			Err:          &errBuf,
			IsTerminalFn: func() bool { return true },
		}
		r := makeIPCRunner(u, &addCalled, &gotSpec, &probeCalled, untrustedProbe)
		if err := r.start(context.Background(), "pve", "https://192.168.1.10:8006", options{}); err != nil {
			t.Fatalf("interactive TOFU confirm: %v", err)
		}
		if probeCalled != 1 || addCalled != 1 {
			t.Fatalf("probeCalled=%d addCalled=%d, want 1/1", probeCalled, addCalled)
		}
		if gotSpec.UpstreamCertSHA256 != pinHex {
			t.Fatalf("pinned SPKI = %q, want %q", gotSpec.UpstreamCertSHA256, pinHex)
		}
		out := outBuf.String()
		for _, want := range []string{"192.168.1.10", "SPKI SHA-256: sha256:" + pinHex, "[EXPIRED]"} {
			if !strings.Contains(out, want) {
				t.Fatalf("TOFU output missing %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "\x1b") {
			t.Fatalf("TOFU output failed to sanitize ANSI escape from cert Subject:\n%q", out)
		}
	})

	t.Run("interactive TTY TOFU decline (n or empty Enter default) aborts without calling ipcAddShare", func(t *testing.T) {
		t.Parallel()
		for _, input := range []string{"n\n", "\n"} {
			var outBuf, errBuf bytes.Buffer
			var addCalled, probeCalled int
			var gotSpec hostd.ShareSpec
			u := &ui.UI{
				In:           strings.NewReader(input),
				Out:          &outBuf,
				Err:          &errBuf,
				IsTerminalFn: func() bool { return true },
			}
			// Even with --yes, interactive decline must abort!
			r := makeIPCRunner(u, &addCalled, &gotSpec, &probeCalled, untrustedProbe)
			err := r.start(context.Background(), "pve", "https://192.168.1.10:8006", options{yes: true})
			if err == nil || !strings.Contains(err.Error(), "not pinned") {
				t.Fatalf("input %q err = %v, want abort", input, err)
			}
			if addCalled != 0 {
				t.Fatalf("input %q called ipcAddShare %d times, want 0", input, addCalled)
			}
		}
	})

	t.Run("non-TTY with untrusted cert fails closed even with --yes", func(t *testing.T) {
		t.Parallel()
		var addCalled, probeCalled int
		var gotSpec hostd.ShareSpec
		u := &ui.UI{
			In:           strings.NewReader("y\n"),
			Out:          &bytes.Buffer{},
			Err:          &bytes.Buffer{},
			IsTerminalFn: func() bool { return false },
		}
		r := makeIPCRunner(u, &addCalled, &gotSpec, &probeCalled, untrustedProbe)
		err := r.start(context.Background(), "pve", "https://192.168.1.10:8006", options{yes: true})
		if err == nil {
			t.Fatal("non-TTY untrusted cert unexpectedly succeeded")
		}
		for _, want := range []string{"Refusing to pin without an interactive terminal", "--upstream-cert-sha256 " + pinHex, "--upstream-ca"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("non-TTY err = %q, want substring %q", err.Error(), want)
			}
		}
		if addCalled != 0 {
			t.Fatalf("non-TTY failure called ipcAddShare %d times, want 0", addCalled)
		}
	})

	t.Run("non-TTY with explicit --upstream-cert-sha256 or --upstream-ca succeeds without probing or prompting", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name    string
			o       options
			wantPin string
			wantCA  string
		}{
			{"explicit_pin", options{upstreamCertSHA256: "SHA256:" + strings.ToUpper(pinHex)}, pinHex, ""},
			{"explicit_ca", options{upstreamCA: caFile, upstreamServerName: "PVE.LAN."}, "", caPEM},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var addCalled, probeCalled int
				var gotSpec hostd.ShareSpec
				u := &ui.UI{
					Out:          &bytes.Buffer{},
					Err:          &bytes.Buffer{},
					IsTerminalFn: func() bool { return false },
				}
				r := makeIPCRunner(u, &addCalled, &gotSpec, &probeCalled, untrustedProbe)
				if err := r.start(context.Background(), "pve", "https://192.168.1.10:8006", tc.o); err != nil {
					t.Fatalf("r.start(%s): %v", tc.name, err)
				}
				if probeCalled != 0 || addCalled != 1 {
					t.Fatalf("probeCalled=%d addCalled=%d, want 0/1", probeCalled, addCalled)
				}
				if gotSpec.UpstreamCertSHA256 != tc.wantPin || gotSpec.UpstreamCAPEM != tc.wantCA {
					t.Fatalf("gotSpec = %+v", gotSpec)
				}
			})
		}
	})

	t.Run("sealed --state-dir honors TLS flags and enforces non-TTY fail-closed TOFU", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := hostd.SavePenConfig(dir, &hostd.PenConfig{
			Version:     hostd.PenConfigVersion,
			Zone:        zone,
			LoginServer: "https://alpha.gate.example.com",
		}); err != nil {
			t.Fatal(err)
		}

		// 1. Non-TTY sealed start without pin/CA fails closed on untrusted cert (even with --yes)
		//    BEFORE opening the sealed daemon!
		uNonTTY := &ui.UI{
			Out:          &bytes.Buffer{},
			Err:          &bytes.Buffer{},
			IsTerminalFn: func() bool { return false },
		}
		rFail := defaultShareRunner(uNonTTY)
		rFail.probeUpstreamTLS = func(context.Context, string, string, bool) (*share.UpstreamTLSProbeResult, error) {
			return untrustedProbe, nil
		}
		rFail.openSealedDaemon = func(string, *slog.Logger) (sealedShareDaemon, error) {
			t.Fatal("openSealedDaemon must not run when non-TTY TOFU fails closed")
			return nil, nil
		}
		err := rFail.start(context.Background(), "pve", "https://192.168.1.10:8006", options{stateDir: dir, yes: true})
		if err == nil || !strings.Contains(err.Error(), "Refusing to pin without an interactive terminal") {
			t.Fatalf("sealed non-TTY TOFU err = %v, want non-TTY refusal", err)
		}

		// 2. Non-TTY sealed start WITH explicit --upstream-ca + --upstream-servername passes normalized fields to EnsureShare.
		fakeD := &fakeSealedDaemon{}
		rCA := defaultShareRunner(uNonTTY)
		rCA.probeUpstreamTLS = func(context.Context, string, string, bool) (*share.UpstreamTLSProbeResult, error) {
			t.Fatal("probeUpstreamTLS must not run when --upstream-ca is explicit")
			return nil, nil
		}
		rCA.openSealedDaemon = func(string, *slog.Logger) (sealedShareDaemon, error) { return fakeD, nil }
		rCA.waitSignal = func(context.Context) error { return nil }
		if err := rCA.start(context.Background(), "pve", "https://192.168.1.10:8006", options{
			stateDir:           dir,
			upstreamCA:         caFile,
			upstreamServerName: "PVE.LAN.",
		}); err != nil {
			t.Fatalf("sealed start with --upstream-ca: %v", err)
		}
		if len(fakeD.ensured) != 1 || fakeD.ensured[0].UpstreamCAPEM != caPEM || fakeD.ensured[0].UpstreamServerName != "pve.lan" {
			t.Fatalf("sealed ensured = %+v", fakeD.ensured)
		}

		// 3. Non-TTY sealed start WITH explicit --upstream-cert-sha256 passes canonical pin to EnsureShare.
		fakeD2 := &fakeSealedDaemon{}
		rPin := defaultShareRunner(uNonTTY)
		rPin.openSealedDaemon = func(string, *slog.Logger) (sealedShareDaemon, error) { return fakeD2, nil }
		rPin.waitSignal = func(context.Context) error { return nil }
		if err := rPin.start(context.Background(), "pve", "https://192.168.1.10:8006", options{
			stateDir:           dir,
			upstreamCertSHA256: "sha256:" + strings.ToUpper(pinHex),
		}); err != nil {
			t.Fatalf("sealed start with --upstream-cert-sha256: %v", err)
		}
		if len(fakeD2.ensured) != 1 || fakeD2.ensured[0].UpstreamCertSHA256 != pinHex {
			t.Fatalf("sealed ensured pin = %+v", fakeD2.ensured)
		}
	})
}

func TestShareStartEnsuresLocalSharesOnlyServerBeforeIPCAddShare(t *testing.T) {
	t.Parallel()
	const zone = "demo.pens.example"
	nodeHex := strings.Repeat("b", 64)

	t.Run("runs_ensure_local_server_before_ipcAddShare_on_locked_no_console_pen", func(t *testing.T) {
		t.Parallel()
		var order []string
		r := defaultShareRunner(&ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}})
		r.hostsBase = func() string { return t.TempDir() }
		r.configBase = func() string { return t.TempDir() }
		r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
			return hostd.DaemonStatus{
				Running: true,
				Pens: []hostd.PenSummary{{
					Zone:           zone,
					Running:        true,
					PenLocked:      true,
					ConsoleEnabled: false,
					PendingConsole: false,
					NodePubKeyHex:  nodeHex,
				}},
			}, nil
		}
		r.localEnsureServerDevice = func(_ context.Context, _, gotZone, gotPub, _ string) (bool, error) {
			if gotZone != zone || gotPub != nodeHex {
				t.Errorf("localEnsureServerDevice(%q, %q), want (%q, %q)", gotZone, gotPub, zone, nodeHex)
			}
			order = append(order, "ensure-local-server")
			return true, nil
		}
		r.ipcAddShare = func(_ context.Context, _ string, _ string, spec hostd.ShareSpec) (*hostd.ShareAddResult, error) {
			order = append(order, "ipc-add-share")
			spec.Name = "blog"
			spec.FQDN = "blog." + zone
			return &hostd.ShareAddResult{
				Share: spec,
				PendingSiteApproval: &hostd.PendingSiteApproval{
					FQDN:          spec.FQDN,
					NodePubKeyHex: nodeHex,
					SiteSAS:       "123-456",
				},
			}, nil
		}
		r.localSiteAttest = func(context.Context, string, string, string, string, string, string, bool, string) (bool, error) {
			order = append(order, "local-site-attest")
			return true, nil
		}

		if err := r.start(context.Background(), "blog", "8080", options{}); err != nil {
			t.Fatalf("shareRunner.start failed: %v", err)
		}
		want := []string{"ensure-local-server", "ipc-add-share", "local-site-attest"}
		if strings.Join(order, ",") != strings.Join(want, ",") {
			t.Fatalf("call order = %v, want %v", order, want)
		}
	})

	t.Run("skips_ensure_local_server_for_console_pending_console_or_unlocked_pens", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			pen  hostd.PenSummary
		}{
			{
				name: "console_enabled",
				pen: hostd.PenSummary{
					Zone: zone, Running: true, PenLocked: true,
					ConsoleEnabled: true, ConsoleFQDN: "console." + zone, NodePubKeyHex: nodeHex,
				},
			},
			{
				name: "pending_console",
				pen: hostd.PenSummary{
					Zone: zone, Running: true, PenLocked: true,
					PendingConsole: true, NodePubKeyHex: nodeHex,
				},
			},
			{
				name: "unlocked",
				pen: hostd.PenSummary{
					Zone: zone, Running: true, PenLocked: false, NodePubKeyHex: nodeHex,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				ensureCalls := 0
				r := defaultShareRunner(&ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}})
				r.hostsBase = func() string { return t.TempDir() }
				r.configBase = func() string { return t.TempDir() }
				r.ipcStatus = func(context.Context, string) (hostd.DaemonStatus, error) {
					return hostd.DaemonStatus{Running: true, Pens: []hostd.PenSummary{tc.pen}}, nil
				}
				r.localEnsureServerDevice = func(context.Context, string, string, string, string) (bool, error) {
					ensureCalls++
					return true, nil
				}
				r.ipcAddShare = func(_ context.Context, _ string, _ string, spec hostd.ShareSpec) (*hostd.ShareAddResult, error) {
					spec.Name = "blog"
					spec.FQDN = "blog." + zone
					return &hostd.ShareAddResult{Share: spec}, nil
				}
				if err := r.start(context.Background(), "blog", "8080", options{}); err != nil {
					t.Fatalf("%s: start failed: %v", tc.name, err)
				}
				if ensureCalls != 0 {
					t.Fatalf("%s: localEnsureServerDevice called %d times, want 0", tc.name, ensureCalls)
				}
			})
		}
	})

	t.Run("localEnsureServerDeviceWithRPC_posts_ensure_local_server", func(t *testing.T) {
		t.Parallel()
		configBase := t.TempDir()
		penDir := filepath.Join(configBase, zone)
		if err := os.MkdirAll(penDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := (&state.AgentConfig{
			Zone:        zone,
			LoginServer: "https://control.example.com",
			DNSServer:   "100.64.0.1",
			Hostname:    "laptop",
		}).Save(penDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(penDir, agent.PenLockIPCAddrFilename), []byte("unix:/tmp/test.sock\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var gotReq agent.PenLockEnsureLocalServerReq
		attempted, err := localEnsureServerDeviceWithRPC(context.Background(), configBase, zone, nodeHex, "srv",
			func(_ context.Context, _ string, _ *state.AgentConfig, method, path string, in, _ any) error {
				if method != "POST" || path != "/pen-lock/ensure-local-server" {
					t.Fatalf("unexpected RPC call: %s %s", method, path)
				}
				gotReq = in.(agent.PenLockEnsureLocalServerReq)
				return nil
			})
		if err != nil || !attempted {
			t.Fatalf("localEnsureServerDeviceWithRPC = (%v, %v), want (true, nil)", attempted, err)
		}
		if gotReq.NodePubKeyHex != nodeHex || gotReq.DeviceLabel != "srv" {
			t.Fatalf("got req = %+v, want pub=%s label=srv", gotReq, nodeHex)
		}
	})
}
