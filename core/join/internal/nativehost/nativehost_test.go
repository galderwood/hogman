package nativehost

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/platform"
	"github.com/galderwood/hogman/core/join/internal/state"
)

var nextTestPort atomic.Int32

func init() {
	span := state.PortMax - (state.PortMin + 500) + 1
	seed := (os.Getpid()*997 + int(time.Now().UnixNano()&0x7fffffff)) % span
	if seed < 0 {
		seed = -seed
	}
	nextTestPort.Store(int32(seed))
}

func nextCandidatePort() int {
	span := state.PortMax - (state.PortMin + 500) + 1
	off := int(nextTestPort.Add(1)-1) % span
	if off < 0 {
		off += span
	}
	return state.PortMin + 500 + off
}

func listenInHogmanRange(t *testing.T) (net.Listener, int) {
	t.Helper()
	span := state.PortMax - (state.PortMin + 500) + 1
	for i := 0; i < span; i++ {
		port := nextCandidatePort()
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			t.Cleanup(func() { _ = ln.Close() })
			return ln, port
		}
	}
	t.Fatal("no free port in Hogman range")
	return nil, 0
}

// unusedPortInHogmanRange reserves a unique port in the Hogman range that no
// other parallel test in this package will reuse and verifies nothing answers
// on 127.0.0.1:<port> once closed (guarding against macOS wildcard listeners).
func unusedPortInHogmanRange(t *testing.T) int {
	t.Helper()
	span := state.PortMax - (state.PortMin + 500) + 1
	for i := 0; i < span; i++ {
		port := nextCandidatePort()
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			continue
		}
		_ = ln.Close()
		conn, err := net.DialTimeout("tcp4", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			continue
		}
		return port
	}
	t.Fatal("no unused port in Hogman range")
	return 0
}

func TestIsBinary(t *testing.T) {
	t.Parallel()
	if !IsBinary("/opt/hogman/bin/hogman-native-host") {
		t.Fatal("expected hogman-native-host to match")
	}
	if !IsBinary(`hogman-native-host.exe`) {
		t.Fatal("expected hogman-native-host.exe to match")
	}
	if IsBinary("/usr/local/bin/hogman") {
		t.Fatal("hogman must not dispatch as native host")
	}
}

func TestNativeFrameLimits(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	if err := WriteFrame(&buf, Request{Op: "list_pens"}); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	raw, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	var got Request
	if err := json.Unmarshal(raw, &got); err != nil || got.Op != "list_pens" {
		t.Fatalf("decoded %+v (err=%v), want list_pens", got, err)
	}

	for _, badLen := range []uint32{0, MaxFrameBytes + 1} {
		var bad bytes.Buffer
		_ = binary.Write(&bad, binary.NativeEndian, badLen)
		if _, err := ReadFrame(&bad); err == nil {
			t.Fatalf("ReadFrame accepted invalid length %d", badLen)
		}
	}
}

func TestCollectPensStrictValidationAndSquatDetection(t *testing.T) {
	t.Parallel()
	base := t.TempDir()

	// 1. Legitimate running Hogman agent with matching status.token HMAC proof.
	ln1, port1 := listenInHogmanRange(t)
	zone1 := "farm2.pens.hogman.network"
	dir1 := filepath.Join(base, zone1)
	if err := os.MkdirAll(dir1, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg1 := &state.AgentConfig{Zone: zone1, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", port1)}
	if err := cfg1.Save(dir1); err != nil {
		t.Fatal(err)
	}
	tok1 := "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(filepath.Join(dir1, state.StatusTokenFilename), []byte(tok1), 0o600); err != nil {
		t.Fatal(err)
	}
	a1 := agent.New(cfg1, nil)
	a1.SetReady(true, nil)
	a1.StatusToken = tok1
	srv1 := &httptest.Server{Listener: ln1, Config: &http.Server{Handler: a1}}
	srv1.Start()
	defer srv1.Close()

	// 2. Squatted port: status.token exists, foreign listener fails HMAC proof.
	ln2, port2 := listenInHogmanRange(t)
	zone2 := "squat2.pens.hogman.network"
	dir2 := filepath.Join(base, zone2)
	if err := os.MkdirAll(dir2, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg2 := &state.AgentConfig{Zone: zone2, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", port2)}
	if err := cfg2.Save(dir2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, state.StatusTokenFilename), []byte("real-secret-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeSrv := &httptest.Server{
		Listener: ln2,
		Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Hogman-Proof", "forged")
			_ = json.NewEncoder(w).Encode(agent.Status{Zone: zone2, Up: true})
		})},
	}
	fakeSrv.Start()
	defer fakeSrv.Close()

	// 3. Missing status.token on disk: fails closed as Squatted.
	lnLeg, portLeg := listenInHogmanRange(t)
	zoneLeg := "legacy2.pens.hogman.network"
	dirLeg := filepath.Join(base, zoneLeg)
	if err := os.MkdirAll(dirLeg, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgLeg := &state.AgentConfig{Zone: zoneLeg, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", portLeg)}
	if err := cfgLeg.Save(dirLeg); err != nil {
		t.Fatal(err)
	}
	legAgent := agent.New(cfgLeg, nil)
	legAgent.SetReady(true, nil)
	legSrv := &httptest.Server{Listener: lnLeg, Config: &http.Server{Handler: legAgent}}
	legSrv.Start()
	defer legSrv.Close()

	// 4. Stopped agent (no listener on port) + custom non-hosted zone.
	port3 := unusedPortInHogmanRange(t)
	zone3 := "club.example.org"
	dir3 := filepath.Join(base, zone3)
	if err := os.MkdirAll(dir3, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&state.AgentConfig{Zone: zone3, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", port3)}).Save(dir3); err != nil {
		t.Fatal(err)
	}

	// 5. Spoofed directory name mismatch (must be ignored).
	spoofDir := filepath.Join(base, "zzz-spoof")
	if err := os.MkdirAll(spoofDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&state.AgentConfig{Zone: zone1, ProxyAddr: "127.0.0.1:26000"}).Save(spoofDir); err != nil {
		t.Fatal(err)
	}

	// 6. Out-of-range port (must be ignored).
	badPortDir := filepath.Join(base, "badport.pens.hogman.network")
	if err := os.MkdirAll(badPortDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&state.AgentConfig{Zone: "badport.pens.hogman.network", ProxyAddr: "127.0.0.1:8080"}).Save(badPortDir); err != nil {
		t.Fatal(err)
	}

	pens, _ := CollectPens(base)
	byZone := map[string]PenEntry{}
	for _, p := range pens {
		byZone[p.Zone] = p
	}
	if len(byZone) != 4 {
		t.Fatalf("got %d pens (%+v), want 4", len(byZone), pens)
	}
	if p := byZone[zone1]; !p.Up || p.Port != port1 || p.ConfiguredPort() != port1 || !p.Hosted || p.Squatted {
		t.Fatalf("zone1 entry = %+v, want Up=true Port=%d Hosted=true Squatted=false", p, port1)
	}
	if p := byZone[zone2]; p.Up || p.Port != 0 || p.ConfiguredPort() != port2 || !p.Squatted {
		t.Fatalf("zone2 squatted entry = %+v, want Up=false Port=0 ConfiguredPort=%d Squatted=true", p, port2)
	}
	if p := byZone[zoneLeg]; p.Up || p.Port != 0 || p.ConfiguredPort() != portLeg || !p.Hosted || !p.Squatted {
		t.Fatalf("zoneLeg missing-token entry = %+v, want Up=false Port=0 ConfiguredPort=%d Hosted=true Squatted=true", p, portLeg)
	}
	if p := byZone[zone3]; p.Up || p.Port != port3 || p.ConfiguredPort() != port3 || p.Hosted || p.Squatted {
		t.Fatalf("zone3 stopped entry = %+v, want Up=false Port=%d Hosted=false Squatted=false", p, port3)
	}

	rawWire, err := json.Marshal(Response{OK: true, Version: ProtocolVer, Pens: pens})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawWire), "configured") {
		t.Fatalf("Response JSON leaked unexported configuredPort: %s", rawWire)
	}
	var decoded struct {
		Pens []map[string]any `json:"pens"`
	}
	if err := json.Unmarshal(rawWire, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, p := range decoded.Pens {
		if p["zone"] == zone2 {
			if portVal, _ := p["port"].(float64); portVal != 0 {
				t.Fatalf("squatted pen wire port = %v, want 0 (%s)", portVal, rawWire)
			}
		}
	}
}

func TestServeListWatchCachingAndPrivacy(t *testing.T) {
	t.Parallel()
	base := t.TempDir()

	var proxyCalls atomic.Int32
	sess := &Session{
		ConfigBase: base,
		Now:        time.Now,
		DetectProxy: func(_ []*state.AgentConfig) platform.SystemProxyState {
			proxyCalls.Add(1)
			return platform.SystemProxyState{
				OSProxyConflict: true,
				OSProxyKind:     "http,pac",
				OSProxyDetail:   "HTTP proxy, PAC (http://secret-corp.example/wpad.dat?token=xyz)",
			}
		},
	}
	var inBuf, outBuf bytes.Buffer
	_ = WriteFrame(&inBuf, Request{Op: "list_pens"})
	_ = WriteFrame(&inBuf, Request{Op: "exec"})
	if err := ServeWithSession(&inBuf, &outBuf, sess, 25*time.Millisecond); err != nil {
		t.Fatalf("ServeWithSession: %v", err)
	}
	raw1, err := ReadFrame(&outBuf)
	if err != nil {
		t.Fatalf("read first frame: %v", err)
	}
	if strings.Contains(string(raw1), "secret-corp.example") || strings.Contains(string(raw1), "wpad.dat") {
		t.Fatalf("native response leaked OS PAC URL: %s", raw1)
	}
	var resp1 Response
	if err := json.Unmarshal(raw1, &resp1); err != nil || !resp1.OK || !resp1.OSProxyConflict || resp1.OSProxyKind != "http,pac" {
		t.Fatalf("resp1 = %+v (err=%v)", resp1, err)
	}
	if !ExtensionRecentlySeen(base, time.Minute) {
		t.Fatal("expected extension heartbeat to be recorded")
	}
	raw2, err := ReadFrame(&outBuf)
	if err != nil {
		t.Fatalf("read second frame: %v", err)
	}
	var resp2 Response
	if err := json.Unmarshal(raw2, &resp2); err != nil || resp2.OK || resp2.Error != "unsupported op" {
		t.Fatalf("resp2 = %+v (err=%v), want unsupported op", resp2, err)
	}

	var watchProxyCalls atomic.Int32
	watchSess := &Session{
		ConfigBase: base,
		Now:        time.Now,
		DetectProxy: func(_ []*state.AgentConfig) platform.SystemProxyState {
			watchProxyCalls.Add(1)
			return platform.SystemProxyState{}
		},
	}
	pr, pw := io.Pipe()
	or, ow := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeWithSession(pr, ow, watchSess, 20*time.Millisecond)
		_ = ow.Close()
	}()
	if err := WriteFrame(pw, Request{Op: "watch"}); err != nil {
		t.Fatal(err)
	}
	initRaw, err := ReadFrame(or)
	if err != nil {
		t.Fatalf("watch initial frame: %v", err)
	}
	var initResp Response
	if err := json.Unmarshal(initRaw, &initResp); err != nil || len(initResp.Pens) != 0 {
		t.Fatalf("initial watch = %+v (err=%v), want 0 pens", initResp, err)
	}

	time.Sleep(100 * time.Millisecond)
	port := unusedPortInHogmanRange(t)
	newZone := "newpen.pens.hogman.network"
	newDir := filepath.Join(base, newZone)
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&state.AgentConfig{Zone: newZone, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", port)}).Save(newDir); err != nil {
		t.Fatal(err)
	}

	updRaw, err := ReadFrame(or)
	if err != nil {
		t.Fatalf("watch update frame: %v", err)
	}
	var updResp Response
	if err := json.Unmarshal(updRaw, &updResp); err != nil || len(updResp.Pens) != 1 || updResp.Pens[0].Zone != newZone {
		t.Fatalf("updated watch = %+v (err=%v), want %s", updResp, err, newZone)
	}
	if got := watchProxyCalls.Load(); got != 1 {
		t.Fatalf("DetectProxy called %d times across multiple watch ticks, want 1 (cached for 30s)", got)
	}
	_ = pw.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("watch exit err: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not exit after stdin EOF")
	}
}

func TestRenderManifestsAndSavedIDs(t *testing.T) {
	t.Parallel()
	absHost := filepath.Join(t.TempDir(), "hogman-native-host")
	id := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cb, err := RenderChromeManifest(absHost, []string{id})
	if err != nil {
		t.Fatalf("RenderChromeManifest: %v", err)
	}
	if strings.Contains(string(cb), "allowed_extensions") || !strings.Contains(string(cb), `"chrome-extension://`+id+`/"`) {
		t.Fatalf("unexpected chrome manifest:\n%s", cb)
	}
	if _, err := RenderChromeManifest("relative/path", []string{id}); err == nil {
		t.Fatal("expected relative path rejection")
	}
	if _, err := RenderChromeManifest(absHost, []string{"not-valid-id"}); err == nil {
		t.Fatal("expected invalid chrome ID rejection")
	}

	ffID := "hogman-browser@hogman.network"
	fb, err := RenderFirefoxManifest(absHost, []string{ffID})
	if err != nil {
		t.Fatalf("RenderFirefoxManifest: %v", err)
	}
	if strings.Contains(string(fb), "allowed_origins") || !strings.Contains(string(fb), ffID) {
		t.Fatalf("unexpected firefox manifest:\n%s", fb)
	}
	if !ValidFirefoxExtID("{12345678-1234-1234-1234-1234567890ab}") {
		t.Fatal("expected UUID Gecko ID to be valid")
	}
	if ValidFirefoxExtID("bad id with spaces") || ValidFirefoxExtID("") {
		t.Fatal("expected invalid Gecko ID to be rejected")
	}
	if len(DefaultChromeExtIDs) != 1 || !ValidChromeExtID(DefaultChromeExtIDs[0]) {
		t.Fatalf("DefaultChromeExtIDs = %v, want 1 valid Chrome Web Store ID", DefaultChromeExtIDs)
	}
	if len(DefaultFirefoxExtIDs) != 1 || !ValidFirefoxExtID(DefaultFirefoxExtIDs[0]) {
		t.Fatalf("DefaultFirefoxExtIDs = %v, want 1 valid Firefox AMO ID", DefaultFirefoxExtIDs)
	}

	base := t.TempDir()
	want := SavedBrowserIDs{
		ChromeIDs:  []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		FirefoxIDs: []string{"hogman-browser@hogman.network"},
	}
	if err := SaveBrowserIDs(base, want); err != nil {
		t.Fatalf("SaveBrowserIDs: %v", err)
	}
	got := LoadSavedBrowserIDs(base)
	if len(got.ChromeIDs) != 1 || got.ChromeIDs[0] != want.ChromeIDs[0] || len(got.FirefoxIDs) != 1 || got.FirefoxIDs[0] != want.FirefoxIDs[0] {
		t.Fatalf("LoadSavedBrowserIDs = %+v, want %+v", got, want)
	}
}

func TestCollectPensReportsRemovedReason(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	ln, port := listenInHogmanRange(t)
	zone := "kicked1.pens.hogman.network"
	dir := filepath.Join(base, zone)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &state.AgentConfig{Zone: zone, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", port)}
	if err := cfg.Save(dir); err != nil {
		t.Fatal(err)
	}
	tok := "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(filepath.Join(dir, state.StatusTokenFilename), []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	a := agent.New(cfg, nil)
	a.SetReady(true, nil)
	a.StatusToken = tok
	a.LiveStatus = func(context.Context) (bool, bool, string, bool) {
		return false, true, "device removed from pen", true
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: a}}
	srv.Start()
	defer srv.Close()

	pens, _ := CollectPens(base)
	if len(pens) != 1 || pens[0].Up || pens[0].Squatted || pens[0].StatusReason() != "device removed from pen" {
		t.Fatalf("CollectPens = %+v, want Up=false Squatted=false StatusReason='device removed from pen'", pens)
	}
}

func TestServeWatchExitsWhenBinaryReplaced(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "hogman")
	if err := os.WriteFile(binPath, []byte("v1-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer inW.Close()
	defer outR.Close()

	sess := &Session{
		ConfigBase:      base,
		WatchBinaryPath: binPath,
		DetectProxy:     func([]*state.AgentConfig) platform.SystemProxyState { return platform.SystemProxyState{} },
		Now:             time.Now,
	}

	done := make(chan error, 1)
	go func() {
		done <- ServeWithSessionContext(context.Background(), inR, outW, sess, 25*time.Millisecond)
		_ = outW.Close()
	}()

	if err := WriteFrame(inW, Request{Op: "watch"}); err != nil {
		t.Fatalf("WriteFrame watch: %v", err)
	}
	// Read the initial watch snapshot frame.
	if _, err := ReadFrame(outR); err != nil {
		t.Fatalf("ReadFrame initial: %v", err)
	}

	// Atomically replace the watched binary (new inode / content).
	tmp := binPath + ".new"
	if err := os.WriteFile(tmp, []byte("v2-binary-updated"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, binPath); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeWithSessionContext returned error on binary change: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeWithSessionContext did not exit after watched binary was replaced")
	}
}

func TestServeWatchExitsOnContextCancel(t *testing.T) {
	t.Parallel()
	base := t.TempDir()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer inW.Close()
	defer outR.Close()

	sess := &Session{
		ConfigBase:  base,
		DetectProxy: func([]*state.AgentConfig) platform.SystemProxyState { return platform.SystemProxyState{} },
		Now:         time.Now,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- ServeWithSessionContext(ctx, inR, outW, sess, time.Hour)
		_ = outW.Close()
	}()

	if err := WriteFrame(inW, Request{Op: "watch"}); err != nil {
		t.Fatalf("WriteFrame watch: %v", err)
	}
	if _, err := ReadFrame(outR); err != nil {
		t.Fatalf("ReadFrame initial: %v", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeWithSessionContext returned error on cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeWithSessionContext did not exit promptly after context cancel")
	}
}

func TestCollectPensLegacyHogman403VsUnknownSquatter(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	canonBin := state.CanonicalBinaryPath(base)
	if err := os.MkdirAll(filepath.Dir(canonBin), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canonBin, []byte("canon"), 0o755); err != nil {
		t.Fatal(err)
	}

	make403Pen := func(zone string) string {
		ln, port := listenInHogmanRange(t)
		srv := &httptest.Server{
			Listener: ln,
			Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "forbidden", http.StatusForbidden)
			})},
		}
		srv.Start()
		t.Cleanup(srv.Close)

		dir := filepath.Join(base, zone)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := &state.AgentConfig{Zone: zone, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", port)}
		if err := cfg.Save(dir); err != nil {
			t.Fatal(err)
		}
		if _, err := state.WriteStatusToken(dir); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	legacyLiveZone := "old1.pens.hogman.network"
	legacyDeadZone := "old2.pens.hogman.network"
	canonZone := "canon1.pens.hogman.network"
	unknownZone := "unk1.pens.hogman.network"
	foreignZone := "for1.pens.hogman.network"

	legacyLiveDir := make403Pen(legacyLiveZone)
	legacyDeadDir := make403Pen(legacyDeadZone)
	make403Pen(canonZone)
	make403Pen(unknownZone)
	make403Pen(foreignZone)

	cfgBinFn := func(zone string) string {
		switch zone {
		case legacyLiveZone:
			return filepath.Join(legacyLiveDir, "hogman-join")
		case legacyDeadZone:
			return filepath.Join(legacyDeadDir, "hogman-join")
		case canonZone:
			return canonBin
		case foreignZone:
			return "/usr/bin/python3"
		default:
			return ""
		}
	}
	liveAgentFn := func(dir string) bool {
		return dir == legacyLiveDir
	}

	pens, _ := collectPensWith(base, cfgBinFn, liveAgentFn)
	byZone := map[string]PenEntry{}
	for _, p := range pens {
		byZone[p.Zone] = p
	}

	// Live legacy hogman-join job answering 403 -> LegacyAgent()=true, while wire JSON
	// stays strictly fail-closed (port=0, squatted=true, no legacyAgent field).
	lp := byZone[legacyLiveZone]
	if !lp.Squatted || lp.Port != 0 || !lp.LegacyAgent() {
		t.Fatalf("legacyLiveZone = %+v (LegacyAgent=%v), want Squatted=true Port=0 LegacyAgent=true", lp, lp.LegacyAgent())
	}
	wire, err := json.Marshal(lp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wire), `"squatted":true`) || !strings.Contains(string(wire), `"port":0`) || strings.Contains(string(wire), "legacy") {
		t.Fatalf("unexpected wire JSON for legacy pen: %s", wire)
	}

	// Stopped legacy job with foreign listener, canonical job, unknown job, and
	// foreign job answering 403 -> pure squatter (LegacyAgent()=false).
	for _, z := range []string{legacyDeadZone, canonZone, unknownZone, foreignZone} {
		p := byZone[z]
		if !p.Squatted || p.Port != 0 || p.LegacyAgent() {
			t.Fatalf("%s = %+v (LegacyAgent=%v), want Squatted=true Port=0 LegacyAgent=false", z, p, p.LegacyAgent())
		}
	}
}

func TestSnapshotAdminEndpointResolution(t *testing.T) {
	t.Parallel()

	// 1. No admin identity -> admin_host and admin_port omitted.
	baseNoID := t.TempDir()
	sessNoID := &Session{
		ConfigBase:  baseNoID,
		DetectProxy: func([]*state.AgentConfig) platform.SystemProxyState { return platform.SystemProxyState{} },
		Now:         time.Now,
	}
	respNoID := sessNoID.snapshot(false)
	if respNoID.AdminHost != "" || respNoID.AdminPort != 0 {
		t.Fatalf("without admin identity: AdminHost=%q AdminPort=%d, want empty/0", respNoID.AdminHost, respNoID.AdminPort)
	}

	// 2. Admin identity + running hosted pen -> admin_host and verified admin_port populated.
	base := t.TempDir()
	id, err := state.LoadOrCreateAdminIdentity(base)
	if err != nil {
		t.Fatal(err)
	}

	// No pens installed yet -> admin_host omitted.
	sess := &Session{
		ConfigBase:  base,
		DetectProxy: func([]*state.AgentConfig) platform.SystemProxyState { return platform.SystemProxyState{} },
		Now:         time.Now,
	}
	respEmpty := sess.snapshot(false)
	if respEmpty.AdminHost != "" || respEmpty.AdminPort != 0 {
		t.Fatalf("without pens: AdminHost=%q AdminPort=%d, want empty/0", respEmpty.AdminHost, respEmpty.AdminPort)
	}

	// Add a stopped hosted pen -> AdminHost populated, AdminPort == 0.
	stoppedPort := unusedPortInHogmanRange(t)
	stoppedZone := "stopped1.pens.hogman.network"
	stoppedDir := filepath.Join(base, stoppedZone)
	if err := os.MkdirAll(stoppedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&state.AgentConfig{Zone: stoppedZone, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", stoppedPort)}).Save(stoppedDir); err != nil {
		t.Fatal(err)
	}
	wantHosted := id.Label + ".pens.hogman.network"
	respStopped := sess.snapshot(false)
	if respStopped.AdminHost != wantHosted || respStopped.AdminPort != 0 {
		t.Fatalf("stopped hosted pen: AdminHost=%q AdminPort=%d, want %q/0", respStopped.AdminHost, respStopped.AdminPort, wantHosted)
	}

	// Add a squatted hosted pen -> still AdminPort == 0.
	lnSquat, squatPort := listenInHogmanRange(t)
	squatZone := "squatadm.pens.hogman.network"
	squatDir := filepath.Join(base, squatZone)
	if err := os.MkdirAll(squatDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&state.AgentConfig{Zone: squatZone, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", squatPort)}).Save(squatDir); err != nil {
		t.Fatal(err)
	}
	if _, err := state.WriteStatusToken(squatDir); err != nil {
		t.Fatal(err)
	}
	squatSrv := &httptest.Server{
		Listener: lnSquat,
		Config:   &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "nope", http.StatusForbidden) })},
	}
	squatSrv.Start()
	defer squatSrv.Close()

	respSquat := sess.snapshot(false)
	if respSquat.AdminHost != wantHosted || respSquat.AdminPort != 0 {
		t.Fatalf("squatted hosted pen: AdminHost=%q AdminPort=%d, want %q/0", respSquat.AdminHost, respSquat.AdminPort, wantHosted)
	}

	// Add a live verified hosted pen -> AdminHost + verified port returned.
	lnUp, upPort := listenInHogmanRange(t)
	upZone := "liveadm.pens.hogman.network"
	upDir := filepath.Join(base, upZone)
	if err := os.MkdirAll(upDir, 0o700); err != nil {
		t.Fatal(err)
	}
	upCfg := &state.AgentConfig{Zone: upZone, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", upPort)}
	if err := upCfg.Save(upDir); err != nil {
		t.Fatal(err)
	}
	tok, err := state.WriteStatusToken(upDir)
	if err != nil {
		t.Fatal(err)
	}
	a := agent.New(upCfg, nil)
	a.SetReady(true, nil)
	a.StatusToken = tok
	upSrv := &httptest.Server{Listener: lnUp, Config: &http.Server{Handler: a}}
	upSrv.Start()
	defer upSrv.Close()

	respUp := sess.snapshot(false)
	if respUp.AdminHost != wantHosted || respUp.AdminPort != upPort {
		t.Fatalf("running hosted pen: AdminHost=%q AdminPort=%d, want %q/%d", respUp.AdminHost, respUp.AdminPort, wantHosted, upPort)
	}

	// 3. Staging-only configBase resolves staging parent zone and verified port.
	stagingBase := t.TempDir()
	stagingID, err := state.LoadOrCreateAdminIdentity(stagingBase)
	if err != nil {
		t.Fatal(err)
	}
	lnStg, stgPort := listenInHogmanRange(t)
	stgZone := "alpha.pens.staging.hogman.network"
	stgDir := filepath.Join(stagingBase, stgZone)
	if err := os.MkdirAll(stgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stgCfg := &state.AgentConfig{Zone: stgZone, ProxyAddr: fmt.Sprintf("127.0.0.1:%d", stgPort)}
	if err := stgCfg.Save(stgDir); err != nil {
		t.Fatal(err)
	}
	stgTok, err := state.WriteStatusToken(stgDir)
	if err != nil {
		t.Fatal(err)
	}
	stgAgent := agent.New(stgCfg, nil)
	stgAgent.SetReady(true, nil)
	stgAgent.StatusToken = stgTok
	stgSrv := &httptest.Server{Listener: lnStg, Config: &http.Server{Handler: stgAgent}}
	stgSrv.Start()
	defer stgSrv.Close()

	stgSess := &Session{
		ConfigBase:  stagingBase,
		DetectProxy: func([]*state.AgentConfig) platform.SystemProxyState { return platform.SystemProxyState{} },
		Now:         time.Now,
	}
	respStg := stgSess.snapshot(false)
	wantStg := stagingID.Label + ".pens.staging.hogman.network"
	if respStg.AdminHost != wantStg || respStg.AdminPort != stgPort {
		t.Fatalf("staging pen: AdminHost=%q AdminPort=%d, want %q/%d", respStg.AdminHost, respStg.AdminPort, wantStg, stgPort)
	}
}
