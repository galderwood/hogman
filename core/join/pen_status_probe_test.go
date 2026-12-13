package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
	"github.com/galderwood/hogman/core/join/internal/updater"
)

func TestProbePenStatus(t *testing.T) {
	t.Parallel()

	var (
		code int
		ct   string
		body string
	)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/hogman/v1/network" {
			http.NotFound(w, r)
			return
		}
		if ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}))

	// 200 OK -> Active.
	code, ct, body = http.StatusOK, "application/json", `{"zone":"live.pens.example.test"}`
	st := penapi.ProbePenStatus(ts.URL, "", caPEM, 2*time.Second)
	if st.Kind != penapi.PenStatusActive || st.Err != nil {
		t.Fatalf("200 -> %+v, want Active", st)
	}

	// 410 + {"state":"deleted","since":...} -> Deleted with date.
	code, ct, body = http.StatusGone, "application/json", `{"state":"deleted","since":1796000000}`
	st = penapi.ProbePenStatus(ts.URL, "", caPEM, 2*time.Second)
	if st.Kind != penapi.PenStatusDeleted || st.Since != 1796000000 || st.SinceDate() != "2026-11-30" {
		t.Fatalf("410 deleted -> %+v (date=%q), want Deleted 2026-11-30", st, st.SinceDate())
	}

	// 410 + {"state":"deleted"} without since -> Deleted with empty date.
	code, ct, body = http.StatusGone, "application/json", `{"state":"deleted"}`
	st = penapi.ProbePenStatus(ts.URL, "", caPEM, 2*time.Second)
	if st.Kind != penapi.PenStatusDeleted || st.Since != 0 || st.SinceDate() != "" {
		t.Fatalf("410 deleted no-since -> %+v, want Deleted since=0", st)
	}

	// 410 non-JSON or wrong state MUST fail closed as Unreachable (never trigger owner bypass).
	for _, bad := range []string{"<html>410 Gone</html>", `{"state":"other"}`, `{bad`} {
		code, ct, body = http.StatusGone, "text/html", bad
		st = penapi.ProbePenStatus(ts.URL, "", caPEM, 2*time.Second)
		if st.Kind != penapi.PenStatusUnreachable {
			t.Fatalf("410 with body %q -> %+v, want Unreachable (fail closed)", bad, st)
		}
	}

	// 503 + {"state":"sleeping","since":...} -> Sleeping.
	code, ct, body = http.StatusServiceUnavailable, "application/json", `{"state":"sleeping","since":1795000000}`
	st = penapi.ProbePenStatus(ts.URL, "", caPEM, 2*time.Second)
	if st.Kind != penapi.PenStatusSleeping || st.Since != 1795000000 {
		t.Fatalf("503 sleeping JSON -> %+v, want Sleeping since=1795000000", st)
	}

	// 503 legacy HTML fallback -> Sleeping.
	code, ct, body = http.StatusServiceUnavailable, "text/html", `<!doctype html><h1>This pen is asleep</h1>`
	st = penapi.ProbePenStatus(ts.URL, "", caPEM, 2*time.Second)
	if st.Kind != penapi.PenStatusSleeping {
		t.Fatalf("503 legacy HTML -> %+v, want Sleeping", st)
	}

	// 503 generic gateway error -> Unreachable.
	code, ct, body = http.StatusServiceUnavailable, "text/plain", `upstream overloaded`
	st = penapi.ProbePenStatus(ts.URL, "", caPEM, 2*time.Second)
	if st.Kind != penapi.PenStatusUnreachable {
		t.Fatalf("503 generic -> %+v, want Unreachable", st)
	}

	// 404 -> Unreachable.
	code, ct, body = http.StatusNotFound, "text/plain", `no pen`
	st = penapi.ProbePenStatus(ts.URL, "", caPEM, 2*time.Second)
	if st.Kind != penapi.PenStatusUnreachable || st.StatusCode != http.StatusNotFound {
		t.Fatalf("404 -> %+v, want Unreachable 404", st)
	}

	// Plain HTTP URL -> Unreachable (refuses non-HTTPS).
	st = penapi.ProbePenStatus("http://example.test", "", "", time.Second)
	if st.Kind != penapi.PenStatusUnreachable {
		t.Fatalf("http URL -> %+v, want Unreachable", st)
	}
}

func TestUpdateMigrateAllSkipsSharesOfNonActivePensAndPromptsAfterLive(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	mkPen := func(name string) updater.PenTarget {
		zone := name + ".pens.example.test"
		dir := filepath.Join(tmp, "pens", zone)
		_ = os.MkdirAll(dir, 0o700)
		return updater.PenTarget{
			Zone: zone,
			Dir:  dir,
			Cfg:  &state.AgentConfig{Zone: zone, LoginServer: "https://" + name + ".gate.example.test"},
		}
	}
	plan := &updater.Plan{
		Pens: []updater.PenTarget{
			mkPen("gone"),
			mkPen("gone-keep"),
			mkPen("sleepy"),
			mkPen("offline"),
			mkPen("live"),
		},
	}

	probeByHost := map[string]penapi.PenStatus{
		"https://gone.gate.example.test":      {Kind: penapi.PenStatusDeleted, Since: 1796000000, StatusCode: 410},
		"https://gone-keep.gate.example.test": {Kind: penapi.PenStatusDeleted, StatusCode: 410},
		"https://sleepy.gate.example.test":    {Kind: penapi.PenStatusSleeping, Since: 1795000000, StatusCode: 503},
		"https://offline.gate.example.test":   {Kind: penapi.PenStatusUnreachable, StatusCode: 404, Err: fmt.Errorf("pen server returned HTTP 404")},
		"https://live.gate.example.test":      {Kind: penapi.PenStatusActive, StatusCode: 200},
	}

	// 1. Interactive TTY: live pen migrates first, dead/sleeping/offline pens NEVER restart,
	//    and deleted-pen prompts happen only after live pens finish.
	var events []string
	var stoppedPens []string
	var outBuf, errBuf bytes.Buffer

	u := &ui.UI{
		Out:          &outBuf,
		Err:          &errBuf,
		IsTerminalFn: func() bool { return true },
		ConfirmFn: func(prompt string) bool {
			events = append(events, "confirm:"+prompt)
			// Confirm removing gone, decline gone-keep.
			return strings.Contains(prompt, "gone.pens.example.test")
		},
	}
	penOps := updater.PenOps{
		IsRunning:  func(string, *state.AgentConfig) bool { return true },
		HasService: func(string) bool { return true },
		ProbeStatus: func(loginServer, _ string, _ updater.Options) penapi.PenStatus {
			return probeByHost[loginServer]
		},
		Stop: func(_ string, c *state.AgentConfig) { stoppedPens = append(stoppedPens, c.Zone) },
		StartNoWait: func(p *updater.PenTarget, _ string, _ bool, _ updater.Options) error {
			events = append(events, "pen-nowait:"+p.Zone)
			return nil
		},
		RestartNew: func(p *updater.PenTarget, _ string, _ bool, _ updater.Options) error {
			events = append(events, "pen-restart:"+p.Zone)
			return nil
		},
		RewriteService: func(_, _ string, c *state.AgentConfig) error {
			events = append(events, "pen-rewrite:"+c.Zone)
			return nil
		},
	}

	var removedDeleted []string
	o := updater.Options{
		BinaryName: "hogman",
		RemoveDeletedPen: func(zone string) error {
			events = append(events, "remove:"+zone)
			removedDeleted = append(removedDeleted, zone)
			return nil
		},
	}

	failedZones := updater.MigrateAll(plan, "/tmp/canon/hogman", "/tmp/self", nil, true, o, penOps, u)
	if strings.Join(failedZones, ",") != "offline.pens.example.test" {
		t.Fatalf("failedZones = %v, want only [offline.pens.example.test]", failedZones)
	}

	// Only live pen was restarted!
	var restarted []string
	for _, ev := range events {
		if strings.HasPrefix(ev, "pen-restart:") {
			restarted = append(restarted, ev)
		}
	}
	if strings.Join(restarted, ",") != "pen-restart:live.pens.example.test" {
		t.Fatalf("restarted = %v, want only live pen", restarted)
	}

	// Prompts happened strictly AFTER live pen finished restarting.
	livePenIdx, firstConfirmIdx := -1, -1
	for i, ev := range events {
		if ev == "pen-restart:live.pens.example.test" {
			livePenIdx = i
		}
		if strings.HasPrefix(ev, "confirm:") && firstConfirmIdx == -1 {
			firstConfirmIdx = i
		}
	}
	if livePenIdx == -1 || firstConfirmIdx == -1 || firstConfirmIdx < livePenIdx {
		t.Fatalf("deleted-pen prompt ran before live pen finished: events=%v", events)
	}
	if strings.Join(removedDeleted, ",") != "gone.pens.example.test" {
		t.Fatalf("removedDeleted = %v, want [gone.pens.example.test]", removedDeleted)
	}

	combined := outBuf.String() + "\n" + errBuf.String()
	for _, want := range []string{
		"gone.pens.example.test: skipped — this pen was deleted on 2026-11-30",
		"sleepy.pens.example.test: skipped — this pen is asleep (an owner can wake or renew it; nothing was removed).",
		"offline.pens.example.test: unreachable right now — skipped waiting so live pens can finish updating.",
		"Removed gone.pens.example.test from this computer.",
		"Kept gone-keep.pens.example.test locally. Remove it any time with: hogman leave gone-keep.pens.example.test",
	} {
		if !strings.Contains(combined, want) {
			t.Errorf("interactive output missing %q\n--- output ---\n%s", want, combined)
		}
	}

	// 2. Non-interactive (no TTY): never prompts or deletes, prints leave hint.
	outBuf.Reset()
	errBuf.Reset()
	nonTTYCalled := false
	uNonTTY := &ui.UI{
		Out:          &outBuf,
		Err:          &errBuf,
		IsTerminalFn: func() bool { return false },
		ConfirmFn:    func(string) bool { nonTTYCalled = true; return true },
	}
	oNonTTY := updater.Options{
		BinaryName:       "hogman",
		RemoveDeletedPen: func(string) error { nonTTYCalled = true; return nil },
	}
	updater.MigrateAll(plan, "/tmp/canon/hogman", "/tmp/self", nil, true, oNonTTY, penOps, uNonTTY)
	if nonTTYCalled {
		t.Fatal("non-interactive update must never prompt or auto-remove deleted pens")
	}
	if !strings.Contains(errBuf.String(), "To remove it from this computer, run: hogman leave gone.pens.example.test") {
		t.Fatalf("non-interactive output missing leave hint:\n%s", errBuf.String())
	}
}

func TestLeaveDeletedSleepingAndUnreachableViaProbe(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	cfgDir := filepath.Join(home, "hogman")

	newServer := func(status int, body string) (*httptest.Server, string) {
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(ts.Close)
		caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}))
		return ts, caPEM
	}

	goneSrv, goneCA := newServer(http.StatusGone, `{"state":"deleted","since":1796000000}`)
	bad410Srv, bad410CA := newServer(http.StatusGone, `<html>proxy 410</html>`)
	sleepSrv, sleepCA := newServer(http.StatusServiceUnavailable, `{"state":"sleeping","since":1795000000}`)
	unkSrv, unkCA := newServer(http.StatusNotFound, `no pen here`)

	writePen := func(name, url, ca string) {
		zone := name + ".pens.example.test"
		dir := filepath.Join(cfgDir, zone)
		_ = os.MkdirAll(dir, 0o700)
		b, _ := json.Marshal(state.AgentConfig{
			Zone:        zone,
			LoginServer: url,
			ControlCA:   ca,
			ProxyAddr:   "127.0.0.1:1", // unreachable local proxy so /api/me falls through to public probe
		})
		_ = os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600)
	}
	writePen("gone", goneSrv.URL, goneCA)
	writePen("bad410", bad410Srv.URL, bad410CA)
	writePen("sleepy", sleepSrv.URL, sleepCA)
	writePen("unk", unkSrv.URL, unkCA)

	mkRunner := func(terminal bool, typed map[string]string) (*leaveRunner, *[]leaveTarget, *[]string) {
		var left []leaveTarget
		var warnings []string
		r := &leaveRunner{
			ui: &ui.UI{
				Out:          &bytes.Buffer{},
				Err:          &bytes.Buffer{},
				IsTerminalFn: func() bool { return terminal },
				TypedConfirmFn: func(expected, warning string) bool {
					warnings = append(warnings, warning)
					return typed[expected] == expected
				},
			},
			configBase: func() string { return cfgDir },
			hostsBase:  func() string { return filepath.Join(home, "hogman-hosts") },
			probePenStatus: func(loginServer, caFile, caPEM string) penapi.PenStatus {
				return penapi.ProbePenStatus(loginServer, caFile, caPEM, 2*time.Second)
			},
			leaveOne: func(lt leaveTarget) error {
				left = append(left, lt)
				return nil
			},
			sweepStaleProxy: func() {},
			onTailscaleApp:  func(string) bool { return false },
		}
		return r, &left, &warnings
	}

	// 1. Confirmed 410 {"state":"deleted"} leaves cleanly WITHOUT --force and marks target.deleted = true.
	r, left, _ := mkRunner(false, nil)
	if err := r.leaveCmd([]string{"gone.pens.example.test"}, options{}); err != nil {
		t.Fatalf("leave deleted pen without --force failed: %v", err)
	}
	if len(*left) != 1 || (*left)[0].zone != "gone.pens.example.test" || !(*left)[0].deleted {
		t.Fatalf("deleted pen leave targets = %+v, want deleted=true for gone", *left)
	}

	// 2. Bare non-JSON 410 fails closed as unreachable (requires --force).
	r, left, _ = mkRunner(false, nil)
	if err := r.leaveCmd([]string{"bad410.pens.example.test"}, options{}); err == nil || !strings.Contains(err.Error(), "leave --force bad410.pens.example.test") {
		t.Fatalf("non-JSON 410 without --force: err = %v, want --force refusal", err)
	}
	if len(*left) != 0 {
		t.Fatalf("non-JSON 410 unexpectedly left: %+v", *left)
	}

	// 3. Sleeping pen (503 JSON): non-interactive refuses without --force, interactive requires exact typed name.
	r, left, _ = mkRunner(false, nil)
	err := r.leaveCmd([]string{"sleepy.pens.example.test"}, options{})
	if err == nil || !strings.Contains(err.Error(), "is asleep (an owner can still wake or renew it)") ||
		!strings.Contains(err.Error(), "hogman leave --force sleepy.pens.example.test") {
		t.Fatalf("non-interactive sleeping without --force: err = %v", err)
	}
	if err := r.leaveCmd([]string{"sleepy.pens.example.test"}, options{force: true}); err != nil {
		t.Fatalf("non-interactive sleeping with --force failed: %v", err)
	}
	if len(*left) != 1 || (*left)[0].deleted {
		t.Fatalf("sleeping --force left = %+v, want 1 target with deleted=false", *left)
	}

	r, left, warnings := mkRunner(true, map[string]string{"sleepy.pens.example.test": "wrong"})
	if err := r.leaveCmd([]string{"sleepy.pens.example.test"}, options{}); err == nil {
		t.Fatal("interactive sleeping with wrong typed name should refuse")
	}
	if len(*left) != 0 {
		t.Fatalf("interactive sleeping with wrong typed name left: %+v", *left)
	}
	if len(*warnings) != 1 || !strings.Contains((*warnings)[0], "is asleep (an owner can still wake or renew it)") {
		t.Fatalf("interactive sleeping warnings = %v", *warnings)
	}
	r, left, _ = mkRunner(true, map[string]string{"sleepy.pens.example.test": "sleepy.pens.example.test"})
	if err := r.leaveCmd([]string{"sleepy.pens.example.test"}, options{}); err != nil {
		t.Fatalf("interactive sleeping with exact typed name failed: %v", err)
	}
	if len(*left) != 1 {
		t.Fatalf("interactive sleeping left = %+v, want 1", *left)
	}

	// 4. Unreachable pen (404): refuses without --force with clear unreachable copy.
	r, left, _ = mkRunner(true, nil)
	err = r.leaveCmd([]string{"unk.pens.example.test"}, options{})
	if err == nil || !strings.Contains(err.Error(), "Couldn't reach unk.pens.example.test right now") ||
		!strings.Contains(err.Error(), "hogman leave --force unk.pens.example.test") {
		t.Fatalf("404 without --force: err = %v", err)
	}
	if len(*left) != 0 {
		t.Fatalf("404 without --force unexpectedly left: %+v", *left)
	}
}

func TestLeaveVerifiedRevokedAndDeletedAgentBypassForce(t *testing.T) {
	home := t.TempDir()
	cfgDir := filepath.Join(home, "hogman")

	// Recreated pen's gate returns HTTP 200 OK (not 410), so only the running
	// agent's authenticated /status endpoint distinguishes revoked/deleted from
	// a transient outage.
	liveGate := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"zone":"recreated.pens.example.test"}`))
	}))
	t.Cleanup(liveGate.Close)
	liveGateCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: liveGate.Certificate().Raw}))

	writeAgent := func(name string, st agent.Status) {
		t.Helper()
		zone := name + ".pens.example.test"
		dir := filepath.Join(cfgDir, zone)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		tok, err := state.WriteStatusToken(dir)
		if err != nil {
			t.Fatal(err)
		}
		st.Zone = zone
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nonce := strings.TrimSpace(r.Header.Get("X-Hogman-Challenge"))
			if nonce != "" {
				w.Header().Set("X-Hogman-Proof", state.ComputeStatusProof(tok, nonce, zone))
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(st)
		}))
		t.Cleanup(srv.Close)
		cfg := &state.AgentConfig{
			Zone:        zone,
			LoginServer: liveGate.URL,
			ProxyAddr:   strings.TrimPrefix(srv.URL, "http://"),
			ControlCA:   liveGateCA,
		}
		if err := cfg.Save(dir); err != nil {
			t.Fatal(err)
		}
	}

	writeAgent("revoked", agent.Status{Up: false, NeedsLogin: true, Error: "device is no longer authorized on this pen (NeedsLogin)"})
	writeAgent("latched-del", agent.Status{Up: false, Deleted: true, State: "deleted", Error: "pen was deleted"})
	writeAgent("transient", agent.Status{Up: false, NeedsLogin: false, Error: "dial tcp: i/o timeout"})

	mkRunner := func() (*leaveRunner, *[]leaveTarget) {
		var left []leaveTarget
		r := &leaveRunner{
			ui:         &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, IsTerminalFn: func() bool { return false }},
			configBase: func() string { return cfgDir },
			hostsBase:  func() string { return filepath.Join(home, "hogman-hosts") },
			probePenStatus: func(loginServer, caFile, caPEM string) penapi.PenStatus {
				return penapi.ProbePenStatus(loginServer, caFile, caPEM, 2*time.Second)
			},
			leaveOne:        func(lt leaveTarget) error { left = append(left, lt); return nil },
			sweepStaleProxy: func() {},
			onTailscaleApp:  func(string) bool { return false },
		}
		return r, &left
	}

	// 1. Verified NeedsLogin (device revoked / recreated pen) leaves cleanly WITHOUT --force.
	r, left := mkRunner()
	if err := r.leaveCmd([]string{"revoked.pens.example.test"}, options{}); err != nil {
		t.Fatalf("leave revoked pen without --force failed: %v", err)
	}
	if len(*left) != 1 || !(*left)[0].revoked || (*left)[0].deleted {
		t.Fatalf("revoked leave target = %+v, want revoked=true deleted=false", *left)
	}

	// 2. Verified EndpointDeleted leaves cleanly WITHOUT --force even if gate now serves 200 OK.
	r, left = mkRunner()
	if err := r.leaveCmd([]string{"latched-del.pens.example.test"}, options{}); err != nil {
		t.Fatalf("leave latched-deleted pen without --force failed: %v", err)
	}
	if len(*left) != 1 || !(*left)[0].deleted || (*left)[0].revoked {
		t.Fatalf("latched-deleted leave target = %+v, want deleted=true revoked=false", *left)
	}

	// 3. Generic transient startup error (NeedsLogin=false) STILL fails closed and demands --force.
	r, left = mkRunner()
	err := r.leaveCmd([]string{"transient.pens.example.test"}, options{})
	if err == nil || !strings.Contains(err.Error(), "leave --force transient.pens.example.test") {
		t.Fatalf("transient down pen without --force: err = %v, want --force refusal", err)
	}
	if len(*left) != 0 {
		t.Fatalf("transient down pen unexpectedly left: %+v", *left)
	}
}

func TestDoctorDownPenProbeCopy(t *testing.T) {
	home := t.TempDir()
	cfgBase := filepath.Join(home, "hogman")
	hostsDir := filepath.Join(home, "hogman-hosts")
	_ = os.MkdirAll(hostsDir, 0o700)

	for i, name := range []string{"gone", "sleepy", "unk"} {
		zone := name + ".pens.example.test"
		dir := filepath.Join(cfgBase, zone)
		_ = os.MkdirAll(dir, 0o700)
		if err := (&state.AgentConfig{
			Zone:        zone,
			LoginServer: "https://" + name + ".gate.example.test",
			ProxyAddr:   fmt.Sprintf("127.0.0.1:%d", state.PortMin+i),
		}).Save(dir); err != nil {
			t.Fatal(err)
		}
	}

	exePath := "/usr/local/bin/hogman"
	if runtime.GOOS == "windows" {
		exePath = `C:\Users\alice\hogman.exe`
	}
	rep := runDoctorWithProbe(cfgBase, hostsDir, exePath, func(cfg *state.AgentConfig) penapi.PenStatus {
		switch cfg.Zone {
		case "gone.pens.example.test":
			return penapi.PenStatus{Kind: penapi.PenStatusDeleted, StatusCode: 410}
		case "sleepy.pens.example.test":
			return penapi.PenStatus{Kind: penapi.PenStatusSleeping, StatusCode: 503}
		default:
			return penapi.PenStatus{Kind: penapi.PenStatusUnreachable, StatusCode: 404}
		}
	})

	byName := map[string]doctorCheck{}
	for _, c := range rep.Checks {
		byName[c.Name] = c
	}
	if c := byName["pen:gone.pens.example.test"]; c.Status != "fail" ||
		c.Detail != "deleted — run 'hogman leave gone.pens.example.test' to remove from this computer" {
		t.Fatalf("doctor gone check = %+v", c)
	}
	if rep.OK {
		t.Fatalf("doctor rep.OK = true with deleted pen, want false")
	}
	if c := byName["pen:sleepy.pens.example.test"]; c.Status != "warn" ||
		c.Detail != "asleep — an owner can wake or renew this pen" {
		t.Fatalf("doctor sleepy check = %+v", c)
	}
	if c := byName["pen:unk.pens.example.test"]; c.Status != "fail" ||
		c.Detail != "unreachable — if gone, run 'hogman leave --force unk.pens.example.test'" {
		t.Fatalf("doctor unk check = %+v", c)
	}
}

func TestLeaveBoundedRetryAndFailClosed(t *testing.T) {
	home := t.TempDir()
	cfgBase := filepath.Join(home, "hogman")
	hostsDir := filepath.Join(home, "hogman-hosts")
	_ = os.MkdirAll(hostsDir, 0o700)

	zone := "retry.pens.example.test"
	dir := filepath.Join(cfgBase, zone)
	_ = os.MkdirAll(dir, 0o700)
	if err := (&state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://retry.gate.example.test",
		ProxyAddr:   fmt.Sprintf("127.0.0.1:%d", state.PortMin+41),
	}).Save(dir); err != nil {
		t.Fatal(err)
	}

	isOwner := false
	okMe := penapi.MeView{IsOwner: &isOwner}
	okMe.Member.Handle = "alice"

	mkRunner := func(probe penapi.PenStatus, fetch func(*state.AgentConfig) (penapi.MeView, error)) (*leaveRunner, *[]leaveTarget) {
		var left []leaveTarget
		var out, errOut bytes.Buffer
		u := &ui.UI{
			Out:          &out,
			Err:          &errOut,
			IsTerminalFn: func() bool { return false },
		}
		r := &leaveRunner{
			ui:                  u,
			configBase:          func() string { return cfgBase },
			hostsBase:           func() string { return hostsDir },
			probePenStatus:      func(string, string, string) penapi.PenStatus { return probe },
			fetchHomeMe:         fetch,
			homeMeRetryBackoffs: []time.Duration{time.Millisecond, time.Millisecond},
			homeMeMaxBudget:     5 * time.Second,
			leaveOne:            func(lt leaveTarget) error { left = append(left, lt); return nil },
			sweepStaleProxy:     func() {},
			onTailscaleApp:      func(string) bool { return false },
		}
		return r, &left
	}

	t.Run("recovers within bounded retries when gate reports active (I-116)", func(t *testing.T) {
		calls := 0
		r, left := mkRunner(penapi.PenStatus{Kind: penapi.PenStatusActive, StatusCode: 200}, func(*state.AgentConfig) (penapi.MeView, error) {
			calls++
			if calls < 3 {
				return penapi.MeView{}, errors.New("i/o timeout during DERP reconnect backoff")
			}
			return okMe, nil
		})
		if err := r.leaveCmd([]string{zone}, options{}); err != nil {
			t.Fatalf("leaveCmd failed after transient recovery: %v", err)
		}
		if calls != 3 {
			t.Fatalf("fetchHomeMe calls = %d, want 3", calls)
		}
		if len(*left) != 1 || (*left)[0].zone != zone {
			t.Fatalf("left = %+v, want 1 target for %s", *left, zone)
		}
	})

	t.Run("fails closed after bounded retries when home remains unreachable", func(t *testing.T) {
		calls := 0
		r, left := mkRunner(penapi.PenStatus{Kind: penapi.PenStatusActive, StatusCode: 200}, func(*state.AgentConfig) (penapi.MeView, error) {
			calls++
			return penapi.MeView{}, errors.New("still offline")
		})
		err := r.leaveCmd([]string{zone}, options{})
		if err == nil || !strings.Contains(err.Error(), "leave --force "+zone) {
			t.Fatalf("persistent unreachable leave err = %v, want --force refusal", err)
		}
		if calls != 3 {
			t.Fatalf("fetchHomeMe calls = %d, want exact bounded 3", calls)
		}
		if len(*left) != 0 {
			t.Fatalf("unreachable pen unexpectedly left: %+v", *left)
		}
	})

	for _, tc := range []struct {
		name     string
		probe    penapi.PenStatus
		wantLeft int
		wantSub  string
	}{
		{"deleted", penapi.PenStatus{Kind: penapi.PenStatusDeleted, StatusCode: 410}, 1, ""},
		{"sleeping", penapi.PenStatus{Kind: penapi.PenStatusSleeping, StatusCode: 503}, 0, "is asleep"},
		{"http404", penapi.PenStatus{Kind: penapi.PenStatusUnreachable, StatusCode: 404}, 0, "leave --force"},
	} {
		t.Run("does not retry on "+tc.name, func(t *testing.T) {
			calls := 0
			r, left := mkRunner(tc.probe, func(*state.AgentConfig) (penapi.MeView, error) {
				calls++
				return penapi.MeView{}, errors.New("mesh down")
			})
			err := r.leaveCmd([]string{zone}, options{})
			if calls != 1 {
				t.Fatalf("%s: fetchHomeMe calls = %d, want 1 (no wasted retries)", tc.name, calls)
			}
			if len(*left) != tc.wantLeft {
				t.Fatalf("%s: left = %d, want %d (err=%v)", tc.name, len(*left), tc.wantLeft, err)
			}
			if tc.wantSub != "" && (err == nil || !strings.Contains(err.Error(), tc.wantSub)) {
				t.Fatalf("%s: err = %v, want substring %q", tc.name, err, tc.wantSub)
			}
		})
	}
}
