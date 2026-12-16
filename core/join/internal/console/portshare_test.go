package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/state"
)

type fakePortShareBackend struct {
	fakeBackend

	psMu       sync.Mutex
	nextID     int64
	portShares map[string]hostd.PortShareStatus
	ensureErr  error
	stopErr    error
}

func newFakePortShareBackend(zone string, locked bool) *fakePortShareBackend {
	return &fakePortShareBackend{
		fakeBackend: fakeBackend{
			status: hostd.DaemonStatus{
				Running:    true,
				PrimaryPen: zone,
				Pens: []hostd.PenSummary{
					{
						Zone:           zone,
						Running:        true,
						Primary:        true,
						PenLocked:      locked,
						ConsoleEnabled: locked,
						ConsoleFQDN:    "box." + zone,
					},
				},
			},
		},
		portShares: make(map[string]hostd.PortShareStatus),
	}
}

func (b *fakePortShareBackend) EnsurePortShare(_ context.Context, zone string, req hostd.PortShareRequest) (*hostd.PortShareEnsureResult, error) {
	b.psMu.Lock()
	defer b.psMu.Unlock()
	if b.ensureErr != nil {
		return nil, b.ensureErr
	}
	if err := portshare.ValidatePortList(req.Ports, req.ConfirmPort, nil); err != nil {
		if errors.Is(err, portshare.ErrPortConfirmationRequired) {
			for _, p := range req.Ports {
				if lbl, ok := portshare.RequiresPortConfirmation(p); ok {
					return nil, &hostd.PortConfirmationError{
						Port:  p,
						Label: lbl,
						Code:  "port_confirmation_required",
						Msg:   err.Error(),
					}
				}
			}
		}
		return nil, err
	}
	b.nextID++
	spec := hostd.PortShareSpec{
		ID:                 b.nextID,
		Name:               req.Name,
		SubPen:             req.SubPen,
		Proto:              req.Proto,
		Ports:              append([]uint16(nil), req.Ports...),
		Note:               req.Note,
		AllowFragmentedUDP: req.AllowFragmentedUDP,
	}
	penLocked := false
	for _, p := range b.Status().Pens {
		if p.Zone == zone {
			penLocked = p.PenLocked
			break
		}
	}
	var approveCmd string
	if penLocked {
		approveCmd = fmt.Sprintf("hogman port-shares approve %s %s nodekey:0123 --pen %s", spec.Name, portshare.FormatTargetSpec(spec.Proto, spec.Ports), zone)
	}
	key := zone + ":" + spec.CanonicalKey()
	b.portShares[key] = hostd.PortShareStatus{
		Zone:                 zone,
		PortShare:            spec,
		Running:              true,
		ActiveFlows:          2,
		PenLocked:            penLocked,
		NeedsPenLockApproval: penLocked,
		ApproveCmd:           approveCmd,
	}
	return &hostd.PortShareEnsureResult{
		PortShare:            spec,
		Running:              true,
		ActiveFlows:          2,
		NeedsPenLockApproval: penLocked,
		ApproveCmd:           approveCmd,
	}, nil
}

func (b *fakePortShareBackend) StopPortShare(_ context.Context, zone, subPen, name string, id int64) error {
	b.psMu.Lock()
	defer b.psMu.Unlock()
	if b.stopErr != nil {
		return b.stopErr
	}
	for k, item := range b.portShares {
		if item.Zone != zone {
			continue
		}
		if (name != "" && item.PortShare.Name == name && item.PortShare.SubPen == subPen) ||
			(name == "" && id > 0 && item.PortShare.ID == id) {
			delete(b.portShares, k)
			return nil
		}
	}
	return hostd.ErrPortShareNotFound
}

func (b *fakePortShareBackend) ListPortShares(zone string) []hostd.PortShareStatus {
	b.psMu.Lock()
	defer b.psMu.Unlock()
	out := make([]hostd.PortShareStatus, 0, len(b.portShares))
	for _, item := range b.portShares {
		if zone != "" && item.Zone != zone {
			continue
		}
		out = append(out, item)
	}
	return out
}

func TestConsole_PortSharesAPIAndOverview(t *testing.T) {
	t.Parallel()

	const zone = "friends.pens.example.test"
	root := t.TempDir()
	cfgBase := filepath.Join(root, "hogman")
	hostsBase := filepath.Join(root, "hogman-hosts")
	if err := os.MkdirAll(filepath.Join(cfgBase, zone), 0o700); err != nil {
		t.Fatalf("mkdir cfgBase: %v", err)
	}
	// Put an internal Hogman proxy port on 19555 to ensure console blocks it.
	if err := os.WriteFile(filepath.Join(cfgBase, zone, "proxy.addr"), []byte("127.0.0.1:19555\n"), 0o600); err != nil {
		t.Fatalf("write proxy.addr: %v", err)
	}

	be := newFakePortShareBackend(zone, true)
	srv, err := NewServer(ServerOptions{
		Backend:    be,
		ConfigBase: cfgBase,
		HostsBase:  hostsBase,
		HomeDir:    root,
		Mode:       ModeLocalLoopback,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.discoverFn = func(context.Context, map[int]bool, []ActiveShareRef, bool) []LocalServer {
		return []LocalServer{}
	}
	srv.discoverUDPFn = func(context.Context, map[int]bool, bool) []LocalServer {
		return []LocalServer{}
	}
	srv.mu.Lock()
	srv.expectedHost = "127.0.0.1:43210"
	srv.sessionToken = "sess-tok"
	srv.csrfToken = "csrf-tok"
	srv.mu.Unlock()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, "http://127.0.0.1:43210"+path, rdr)
		req.Host = "127.0.0.1:43210"
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Authorization", "Bearer sess-tok")
		req.Header.Set("X-Hogman-CSRF", "csrf-tok")
		if method != http.MethodGet {
			req.Header.Set("Origin", "http://127.0.0.1:43210")
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. Confirmation-required port 25575 without confirm_port -> 409 port_confirmation_required!
	rr := doReq(http.MethodPost, "/api/port-shares", map[string]any{
		"name":  "rcon",
		"proto": "tcp",
		"ports": []uint16{25575},
	})
	if rr.Code != http.StatusConflict {
		t.Fatalf("POST /api/port-shares (25575 unconfirmed) status = %d body=%s, want 409", rr.Code, rr.Body.String())
	}
	var errBody errorResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &errBody); err != nil || errBody.Code != "port_confirmation_required" || errBody.Port != 25575 {
		t.Fatalf("unexpected 409 body: %+v", errBody)
	}

	// 2. Hard-blocked port 6379 -> 403 port_blocked; internal Hogman port 19555 -> 403 internal_port_blocked!
	rrBlocked := doReq(http.MethodPost, "/api/port-shares", map[string]any{
		"name":  "redis",
		"proto": "tcp",
		"ports": []uint16{6379},
	})
	if rrBlocked.Code != http.StatusForbidden {
		t.Fatalf("POST /api/port-shares (6379 blocked) status = %d, want 403", rrBlocked.Code)
	}
	rrInternal := doReq(http.MethodPost, "/api/port-shares", map[string]any{
		"name":  "hogman-proxy",
		"proto": "tcp",
		"ports": []uint16{19555},
	})
	if rrInternal.Code != http.StatusForbidden {
		t.Fatalf("POST /api/port-shares (19555 internal) status = %d, want 403", rrInternal.Code)
	}

	// 3. Create Valheim UDP port share -> 201 Created with needs_pen_lock_approval + approve_cmd!
	rrCreate := doReq(http.MethodPost, "/api/port-shares", map[string]any{
		"name":                 "valheim",
		"subpen":               "game-night",
		"proto":                "udp",
		"ports":                []uint16{2456, 2457},
		"note":                 "Friday server",
		"allow_fragmented_udp": true,
	})
	if rrCreate.Code != http.StatusCreated {
		t.Fatalf("POST /api/port-shares (valheim) status = %d body=%s, want 201", rrCreate.Code, rrCreate.Body.String())
	}
	var createResp portShareCreateResponse
	if err := json.Unmarshal(rrCreate.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode createResp: %v", err)
	}
	if !createResp.OK || createResp.PortShare.ID != 1 || createResp.PortShare.Name != "valheim" ||
		createResp.PortShare.SubPen != "game-night" || createResp.PortShare.Proto != "udp" ||
		!slices.Equal(createResp.PortShare.Ports, []uint16{2456, 2457}) ||
		!createResp.PortShare.AllowFragmentedUDP || !createResp.PortShare.Running ||
		createResp.PortShare.ActiveFlows != 2 || !createResp.NeedsPenLockApproval ||
		!strings.Contains(createResp.ApproveCmd, "valheim") {
		t.Fatalf("unexpected createResp: %+v", createResp)
	}

	// 4. Confirm port 25575 with confirm_port: true -> 201 Created!
	rrConfirm := doReq(http.MethodPost, "/api/port-shares", map[string]any{
		"name":         "rcon",
		"proto":        "tcp",
		"ports":        []uint16{25575},
		"confirm_port": true,
	})
	if rrConfirm.Code != http.StatusCreated {
		t.Fatalf("POST /api/port-shares (25575 confirmed) status = %d body=%s, want 201", rrConfirm.Code, rrConfirm.Body.String())
	}

	// 5. GET /api/port-shares and GET /api/overview include port_shares!
	rrList := doReq(http.MethodGet, "/api/port-shares", nil)
	if rrList.Code != http.StatusOK {
		t.Fatalf("GET /api/port-shares status = %d", rrList.Code)
	}
	var listResp portShareListResponse
	if err := json.Unmarshal(rrList.Body.Bytes(), &listResp); err != nil || len(listResp.PortShares) != 2 {
		t.Fatalf("GET /api/port-shares = (%+v, %v), want 2 items", listResp, err)
	}

	rrOv := doReq(http.MethodGet, "/api/overview", nil)
	if rrOv.Code != http.StatusOK {
		t.Fatalf("GET /api/overview status = %d", rrOv.Code)
	}
	var ov OverviewResponse
	if err := json.Unmarshal(rrOv.Body.Bytes(), &ov); err != nil || len(ov.PortShares) != 2 {
		t.Fatalf("GET /api/overview port_shares = (%d, %v), want 2", len(ov.PortShares), err)
	}

	// 6. DELETE /api/port-shares enforces Origin/CSRF and returns unshare_cmd on locked pen!
	badDel := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:43210/api/port-shares", strings.NewReader(`{"name":"valheim","subpen":"game-night"}`))
	badDel.Host = "127.0.0.1:43210"
	badDel.Header.Set("Sec-Fetch-Site", "same-origin")
	badDel.Header.Set("Authorization", "Bearer sess-tok")
	badDel.Header.Set("X-Hogman-CSRF", "csrf-tok")
	// Missing Origin header!
	badRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRR, badDel)
	if badRR.Code != http.StatusForbidden {
		t.Fatalf("DELETE without Origin status = %d, want 403", badRR.Code)
	}

	rrDel := doReq(http.MethodDelete, "/api/port-shares", map[string]any{
		"name":   "valheim",
		"subpen": "game-night",
	})
	if rrDel.Code != http.StatusOK {
		t.Fatalf("DELETE /api/port-shares status = %d body=%s, want 200", rrDel.Code, rrDel.Body.String())
	}
	var delResp portShareDeleteResponse
	if err := json.Unmarshal(rrDel.Body.Bytes(), &delResp); err != nil || !delResp.OK ||
		!strings.Contains(delResp.UnshareCmd, "hogman share stop valheim --subpen game-night") {
		t.Fatalf("unexpected deleteResp: %+v", delResp)
	}

	// Delete remaining share by ID.
	rrDelID := doReq(http.MethodDelete, "/api/port-shares", map[string]any{"id": 2})
	if rrDelID.Code != http.StatusOK {
		t.Fatalf("DELETE /api/port-shares by id status = %d body=%s, want 200", rrDelID.Code, rrDelID.Body.String())
	}
	rrListAfter := doReq(http.MethodGet, "/api/port-shares", nil)
	var afterResp portShareListResponse
	if err := json.Unmarshal(rrListAfter.Body.Bytes(), &afterResp); err != nil || len(afterResp.PortShares) != 0 {
		t.Fatalf("expected 0 port shares after delete, got %+v", afterResp)
	}
}

func TestConsole_PortsEndpointAndCuratedUDPScanner(t *testing.T) {
	t.Parallel()

	// 1. Verify ParseLsofUDPOutput filters strictly to unconnected UDP endpoints!
	lsofSample := strings.Join([]string{
		"p101",
		"cvalheim_server",
		"n*:2456",
		"n*:2457",
		"p102",
		"cbedrock_server",
		"n127.0.0.1:19132->0.0.0.0:0",
		"p103",
		"cchrome",
		"n192.168.1.5:5555->8.8.8.8:443", // connected -> MUST be rejected!
		"p104",
		"cmDNSResponder",
		"n*:5353", // system noise process
		"p105",
		"cdnsmasq",
		"n*:53", // <1024 -> MUST be rejected!
		"p106",
		"cephem_app",
		"n*:55000", // >49151 -> MUST be rejected!
		"p107",
		"cpython3",
		"n127.0.0.1:12345",
		"p108",
		"chogman",
		"n127.0.0.1:34197", // hogman own process -> MUST be excluded!
	}, "\n")
	rawLsof := ParseLsofUDPOutput(lsofSample)
	// Inject a secret inline command line on python3 to verify cleanProcessLabel strips it!
	for i := range rawLsof {
		if rawLsof[i].PID == 107 {
			rawLsof[i].Command = `python3 -c "API_SECRET=supersecret; serve()"`
		}
	}
	udpOut := AggregateUDPListeners(rawLsof, nil, false)
	byPort := make(map[int]LocalServer, len(udpOut))
	for _, s := range udpOut {
		byPort[s.Port] = s
	}

	if _, ok := byPort[5555]; ok {
		t.Fatal("connected UDP socket (5555 -> 8.8.8.8:443) must be excluded")
	}
	if _, ok := byPort[53]; ok {
		t.Fatal("UDP port < 1024 must be excluded")
	}
	if _, ok := byPort[55000]; ok {
		t.Fatal("UDP port > 49151 must be excluded")
	}
	if _, ok := byPort[5353]; ok {
		t.Fatal("mDNSResponder (systemNoiseProcesses) must be filtered when includeAll=false")
	}
	if _, ok := byPort[34197]; ok {
		t.Fatal("hogman own process must be excluded")
	}
	if v, ok := byPort[2456]; !ok || v.Proto != "udp" || v.GameLabel != "Valheim" || !v.KnownApp {
		t.Fatalf("unexpected Valheim 2456 entry: %+v", v)
	}
	if b, ok := byPort[19132]; !ok || b.Proto != "udp" || b.GameLabel != "Minecraft Bedrock" || b.Exposure != ExposureLoopback {
		t.Fatalf("unexpected Bedrock 19132 entry: %+v", b)
	}
	if py, ok := byPort[12345]; !ok || py.Proto != "udp" || py.GameLabel != "" || py.KnownApp || strings.Contains(py.Label, "supersecret") || py.Label != "python3" {
		t.Fatalf("unexpected custom python3 UDP entry (must sanitize inline secret & have empty game_label): %+v", py)
	}

	// 2. Verify ParseSSUDPOutput filters strictly UNCONN with 0.0.0.0:0 / *:* / [::]:0!
	ssSample := strings.Join([]string{
		`UNCONN 0 0 0.0.0.0:34197 0.0.0.0:* users:(("factorio",pid=201,fd=9))`,
		`UNCONN 0 0 [::]:16261 [::]:0 users:(("zomboid",pid=202,fd=10))`,
		`ESTAB  0 0 10.0.0.2:4000 8.8.8.8:53 users:(("dig",pid=203,fd=3))`,
		`UNCONN 0 0 10.0.0.2:4001 1.1.1.1:53 users:(("conn_udp",pid=204,fd=4))`,
	}, "\n")
	rawSS := ParseSSUDPOutput(ssSample)
	ssOut := AggregateUDPListeners(rawSS, nil, false)
	if len(ssOut) != 2 {
		t.Fatalf("ss UDP parsed len = %d (%+v), want 2 (Factorio 34197 + Project Zomboid 16261)", len(ssOut), ssOut)
	}
	ssByPort := map[int]LocalServer{}
	for _, s := range ssOut {
		ssByPort[s.Port] = s
	}
	if ssByPort[34197].GameLabel != "Factorio" || ssByPort[16261].GameLabel != "Project Zomboid" {
		t.Fatalf("unexpected curated game labels from ss UDP scan: %+v", ssByPort)
	}

	// 3. Verify GET /api/ports endpoint returns proto="tcp"|"udp" and curated game_label!
	const zone = "friends.pens.example.test"
	be := newFakePortShareBackend(zone, false)
	srv, err := NewServer(ServerOptions{
		Backend:    be,
		ConfigBase: t.TempDir(),
		HostsBase:  t.TempDir(),
		HomeDir:    t.TempDir(),
		Mode:       ModeLocalLoopback,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.discoverFn = func(context.Context, map[int]bool, []ActiveShareRef, bool) []LocalServer {
		return AggregateListeners([]RawListener{
			{PID: 10, Process: "java", Addr: "127.0.0.1:25565"},
			{PID: 11, Process: "node", Addr: "127.0.0.1:3000"},
		}, nil, nil, false)
	}
	srv.discoverUDPFn = func(context.Context, map[int]bool, bool) []LocalServer {
		return AggregateUDPListeners([]RawListener{
			{PID: 20, Process: "valheim_server", Addr: "0.0.0.0:2456", PeerAddr: "0.0.0.0:0"},
		}, nil, false)
	}
	srv.mu.Lock()
	srv.expectedHost = "127.0.0.1:43210"
	srv.sessionToken = "sess-tok"
	srv.csrfToken = "csrf-tok"
	srv.mu.Unlock()

	getPorts := func(query string) []LocalServer {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:43210/api/ports"+query, nil)
		req.Host = "127.0.0.1:43210"
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Authorization", "Bearer sess-tok")
		req.Header.Set("X-Hogman-CSRF", "csrf-tok")
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/ports%s status = %d body=%s", query, rr.Code, rr.Body.String())
		}
		var out portsResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode portsResponse: %v", err)
		}
		return out.Ports
	}

	// Default: TCP only, tagged proto="tcp" + game_label="Minecraft Java" on 25565!
	tcpOnly := getPorts("")
	if len(tcpOnly) != 2 {
		t.Fatalf("GET /api/ports len = %d, want 2 TCP entries", len(tcpOnly))
	}
	for _, p := range tcpOnly {
		if p.Proto != "tcp" {
			t.Fatalf("expected proto=tcp, got %+v", p)
		}
		if p.Port == 25565 && p.GameLabel != "Minecraft Java" {
			t.Fatalf("expected Minecraft Java game_label on 25565, got %+v", p)
		}
		if p.Port == 3000 && p.GameLabel != "" {
			t.Fatalf("expected empty game_label on non-game port 3000, got %+v", p)
		}
	}

	// ?udp=1: TCP + UDP!
	both := getPorts("?udp=1")
	if len(both) != 3 {
		t.Fatalf("GET /api/ports?udp=1 len = %d, want 3", len(both))
	}

	// ?proto=udp: UDP only!
	udpOnly := getPorts("?proto=udp")
	if len(udpOnly) != 1 || udpOnly[0].Proto != "udp" || udpOnly[0].Port != 2456 || udpOnly[0].GameLabel != "Valheim" {
		t.Fatalf("GET /api/ports?proto=udp = %+v, want single Valheim UDP 2456 entry", udpOnly)
	}
}

func TestConsole_GS_MED_05_WritesAndCleansConsoleAddrAndBlocksDashboardAddr(t *testing.T) {
	t.Parallel()

	const zone = "friends.pens.example.test"
	root := t.TempDir()
	cfgBase := filepath.Join(root, "hogman")
	hostsBase := filepath.Join(root, "hogman-hosts")
	if err := os.MkdirAll(cfgBase, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hostsBase, 0o700); err != nil {
		t.Fatal(err)
	}

	be := newFakePortShareBackend(zone, false)
	srv, err := NewServer(ServerOptions{
		Backend:    be,
		ConfigBase: cfgBase,
		HostsBase:  hostsBase,
		HomeDir:    root,
		Mode:       ModeLocalLoopback,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// 1. Start() MUST write <ConfigBase>/console.addr with exact bound loopback addr.
	consoleAddrPath := filepath.Join(cfgBase, state.ConsoleAddrFilename)
	raw, err := os.ReadFile(consoleAddrPath)
	if err != nil {
		_ = srv.Close()
		t.Fatalf("expected console.addr written on Start(): %v", err)
	}
	if strings.TrimSpace(string(raw)) != srv.Addr() {
		_ = srv.Close()
		t.Fatalf("console.addr = %q, want %q", strings.TrimSpace(string(raw)), srv.Addr())
	}

	// 2. Writing dashboard.addr causes ownInternalPorts() to block that port and fail closed on corruption.
	dashAddrPath := filepath.Join(cfgBase, state.DashboardAddrFilename)
	if err := state.WriteLoopbackAddrFile(dashAddrPath, "127.0.0.1:44123"); err != nil {
		_ = srv.Close()
		t.Fatalf("WriteLoopbackAddrFile(dashboard.addr): %v", err)
	}
	ports, err := srv.ownInternalPorts()
	if err != nil {
		_ = srv.Close()
		t.Fatalf("ownInternalPorts: %v", err)
	}
	if !ports[44123] {
		_ = srv.Close()
		t.Fatalf("ownInternalPorts missing dashboard.addr port 44123: %v", ports)
	}

	if err := os.WriteFile(dashAddrPath, []byte("not-valid\n"), 0o600); err != nil {
		_ = srv.Close()
		t.Fatal(err)
	}
	if _, err := srv.ownInternalPorts(); err == nil {
		_ = srv.Close()
		t.Fatal("expected ownInternalPorts to fail closed on corrupt dashboard.addr")
	}

	// 3. Close() MUST remove console.addr cleanly.
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Lstat(consoleAddrPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected console.addr removed on Close(), stat err = %v", err)
	}
}

func TestConsole_GS_INFO_02_UDPDangerousPortMetadataAndSubPenPortShareLabel(t *testing.T) {
	t.Parallel()

	// 1. AggregateUDPListeners populates DangerousToken/DangerousReason for RequiresPortConfirmation ports.
	udpOut := AggregateUDPListeners([]RawListener{
		{PID: 101, Process: "rcon_udp", Addr: "127.0.0.1:25575", PeerAddr: "0.0.0.0:0"},
		{PID: 102, Process: "ollama", Addr: "127.0.0.1:11434", PeerAddr: "0.0.0.0:0"},
		{PID: 103, Process: "valheim_server", Addr: "0.0.0.0:2456", PeerAddr: "0.0.0.0:0"},
	}, nil, false)
	byPort := make(map[int]LocalServer, len(udpOut))
	for _, s := range udpOut {
		byPort[s.Port] = s
	}
	for _, p := range []int{25575, 11434} {
		srv, ok := byPort[p]
		if !ok {
			t.Fatalf("missing UDP confirmation port %d in output: %+v", p, udpOut)
		}
		if srv.DangerousToken != fmt.Sprintf("%d", p) || srv.DangerousReason == "" || srv.KnownApp {
			t.Fatalf("UDP confirmation port %d metadata = %+v, want DangerousToken=%q non-empty DangerousReason KnownApp=false",
				p, srv, fmt.Sprintf("%d", p))
		}
	}
	if val, ok := byPort[2456]; !ok || val.DangerousToken != "" || !val.KnownApp {
		t.Fatalf("UDP curated game port 2456 = %+v, want KnownApp=true DangerousToken=''", val)
	}

	// 2. isKnownSubPenLabel fallback checks p.PortShares even when p.Shares is empty.
	const zone = "friends.pens.example.test"
	be := &fakeBackend{
		status: hostd.DaemonStatus{
			PrimaryPen: zone,
			Pens: []hostd.PenSummary{{
				Zone:    zone,
				Primary: true,
				PortShares: []hostd.PortShareSpec{{
					ID:     1,
					Name:   "valheim",
					SubPen: "game-night",
					Proto:  portshare.ProtoUDP,
					Ports:  []uint16{2456},
				}},
			}},
		},
	}
	srv, err := NewServer(ServerOptions{
		Backend:    be,
		ConfigBase: t.TempDir(),
		HostsBase:  t.TempDir(),
		HomeDir:    t.TempDir(),
		Mode:       ModeLocalLoopback,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if !srv.isKnownSubPenLabel(zone, "game-night") {
		t.Fatal("isKnownSubPenLabel must detect sub-pen slug configured only on PortShares")
	}
	if srv.isKnownSubPenLabel(zone, "unknown-subpen") {
		t.Fatal("isKnownSubPenLabel returned true for unknown sub-pen label")
	}
}
