package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/hostd"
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

		makeRunner := func(verbose bool, attestFn func(context.Context, string, string, string, string, string, bool, string) (bool, error)) (*shareRunner, *bytes.Buffer) {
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
		rLocal, outLocal := makeRunner(false, func(_ context.Context, _, z, fqdn, pub, label string, private bool, reqName string) (bool, error) {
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
		//    and omits Machine key / approve-site unless --verbose.
		rRemote, outRemote := makeRunner(false, func(context.Context, string, string, string, string, string, bool, string) (bool, error) {
			return false, nil
		})
		if err := rRemote.start(context.Background(), "app", "8080", options{}); err != nil {
			t.Fatalf("remote start: %v", err)
		}
		got := outRemote.String()
		if !strings.Contains(got, "Verification code:") || !strings.Contains(got, "482-915") || !strings.Contains(got, "Open Dashboard from the Hogman browser extension, or visit https://home."+zone+"/") {
			t.Fatalf("remote output missing verification code or dashboard hint:\n%s", got)
		}
		if strings.Contains(got, "Machine key:") || strings.Contains(got, "approve-site") {
			t.Fatalf("non-verbose remote output should not print Machine key or approve-site CLI:\n%s", got)
		}

		// 3. Remote server under --verbose prints Machine key and approve-site CLI command.
		rVerbose, outVerbose := makeRunner(true, func(context.Context, string, string, string, string, string, bool, string) (bool, error) {
			return false, nil
		})
		if err := rVerbose.start(context.Background(), "app", "8080", options{}); err != nil {
			t.Fatalf("remote verbose start: %v", err)
		}
		gotV := outVerbose.String()
		if !strings.Contains(gotV, "Machine key:") || !strings.Contains(gotV, "nodekey:"+nodeHex) || !strings.Contains(gotV, "approve-site --pen alpha app."+zone) {
			t.Fatalf("verbose output missing Machine key / approve-site command:\n%s", gotV)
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
				r.localSiteAttest = func(context.Context, string, string, string, string, string, bool, string) (bool, error) {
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
		attempted, err := localSiteAttestWithRPC(context.Background(), configBase, zone, "blog."+zone, nodeHex, "blog", false, "blog",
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
		attempted, err = localSiteAttestWithRPC(context.Background(), configBase, zone, privLabel+"."+zone, nodeHex, privLabel, true, "",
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
		attempted, err = localSiteAttestWithRPC(context.Background(), configBase, zone, "app.alice."+zone, nodeHex, "app.alice", true, "",
			func(context.Context, string, *state.AgentConfig, string, string, any, any) error {
				rpcCalled = true
				return nil
			})
		if err == nil || attempted || rpcCalled {
			t.Fatalf("invalid private label in localSiteAttestWithRPC: attempted=%v rpcCalled=%v err=%v", attempted, rpcCalled, err)
		}
	})
}
