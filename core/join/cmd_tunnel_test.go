package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

type fakeTunnelService struct {
	startFn func(ctx context.Context, pen string, req agent.TunnelStartReq) (string, *agent.TunnelInfoDTO, error)
	listFn  func(ctx context.Context, pen string) ([]cliTunnelListItem, error)
	stopFn  func(ctx context.Context, pen string, req agent.TunnelStopReq) (string, *agent.TunnelStopResp, error)
}

func (f *fakeTunnelService) Start(ctx context.Context, pen string, req agent.TunnelStartReq) (string, *agent.TunnelInfoDTO, error) {
	return f.startFn(ctx, pen, req)
}
func (f *fakeTunnelService) List(ctx context.Context, pen string) ([]cliTunnelListItem, error) {
	return f.listFn(ctx, pen)
}
func (f *fakeTunnelService) Stop(ctx context.Context, pen string, req agent.TunnelStopReq) (string, *agent.TunnelStopResp, error) {
	return f.stopFn(ctx, pen, req)
}

func TestTunnelCLI_StartListStopAndJSON(t *testing.T) {
	t.Parallel()
	const zone = "friends.pens.example.test"

	var (
		gotStartReq agent.TunnelStartReq
		gotStopReq  agent.TunnelStopReq
		out, errOut bytes.Buffer
	)
	svc := &fakeTunnelService{
		startFn: func(_ context.Context, pen string, req agent.TunnelStartReq) (string, *agent.TunnelInfoDTO, error) {
			gotStartReq = req
			return zone, &agent.TunnelInfoDTO{
				Key:         portshare.CanonicalKey(req.SubPen, req.Name),
				Name:        req.Name,
				SubPen:      req.SubPen,
				Proto:       portshare.ProtoUDP,
				RemotePorts: []uint16{2456, 2457},
				LocalAddr:   "127.0.0.1:2456",
				LocalPorts:  []uint16{2456, 2457},
				Direct:      true,
				LatencyMs:   18,
				Status:      "active",
			}, nil
		},
		listFn: func(_ context.Context, pen string) ([]cliTunnelListItem, error) {
			return []cliTunnelListItem{{
				Pen: zone,
				TunnelInfoDTO: agent.TunnelInfoDTO{
					Key:         "game-night/valheim",
					Name:        "valheim",
					SubPen:      "game-night",
					Proto:       portshare.ProtoUDP,
					RemotePorts: []uint16{2456, 2457},
					LocalAddr:   "127.0.0.1:2456",
					LocalPorts:  []uint16{2456, 2457},
					Direct:      true,
					LatencyMs:   18,
					Status:      "active",
				},
			}}, nil
		},
		stopFn: func(_ context.Context, pen string, req agent.TunnelStopReq) (string, *agent.TunnelStopResp, error) {
			gotStopReq = req
			return zone, &agent.TunnelStopResp{OK: true, Stopped: true, Name: req.Name, SubPen: req.SubPen}, nil
		},
	}

	h := cliHandlers{ui: &ui.UI{Out: &out, Err: &errOut}, out: &out, errOut: &errOut, tunnel: svc}

	// 1. Start tunnel with --subpen, --port, --pen.
	rc := runCLI([]string{"tunnel", "valheim", "--subpen", "game-night", "--port", "2456", "--pen", "friends"}, h)
	if rc != 0 {
		t.Fatalf("tunnel start rc=%d err=%q", rc, errOut.String())
	}
	if gotStartReq.Name != "valheim" || gotStartReq.SubPen != "game-night" || gotStartReq.LocalPort != 2456 {
		t.Fatalf("unexpected start req: %+v", gotStartReq)
	}
	if !strings.Contains(out.String(), "127.0.0.1:2456") || !strings.Contains(out.String(), "Direct P2P") {
		t.Fatalf("unexpected start output:\n%s", out.String())
	}

	// 2. Start tunnel --json.
	out.Reset()
	errOut.Reset()
	rc = runCLI([]string{"tunnel", "valheim", "--subpen", "game-night", "--json"}, h)
	if rc != 0 {
		t.Fatalf("tunnel start --json rc=%d err=%q", rc, errOut.String())
	}
	var parsed cliTunnelListItem
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil || parsed.LocalAddr != "127.0.0.1:2456" || !parsed.Direct {
		t.Fatalf("invalid tunnel --json output: %q err=%v", out.String(), err)
	}

	// 3. List tunnels.
	out.Reset()
	errOut.Reset()
	rc = runCLI([]string{"tunnel", "list"}, h)
	if rc != 0 || !strings.Contains(out.String(), "valheim") || !strings.Contains(out.String(), "Direct P2P") {
		t.Fatalf("tunnel list rc=%d out=%q err=%q", rc, out.String(), errOut.String())
	}

	// 4. Stop tunnel.
	out.Reset()
	errOut.Reset()
	rc = runCLI([]string{"tunnel", "stop", "valheim", "--subpen", "game-night", "--pen", "friends"}, h)
	if rc != 0 || gotStopReq.Name != "valheim" || gotStopReq.SubPen != "game-night" {
		t.Fatalf("tunnel stop rc=%d req=%+v err=%q", rc, gotStopReq, errOut.String())
	}

	// 5. Invalid port fails closed with exit 2.
	out.Reset()
	errOut.Reset()
	if rc := runCLI([]string{"tunnel", "valheim", "--port", "80"}, h); rc != 2 {
		t.Fatalf("tunnel --port 80 rc=%d, want 2", rc)
	}
}

func TestTunnelCLI_AllowHTTPWarningAndNonPersistence(t *testing.T) {
	t.Parallel()
	const zone = "friends.pens.example.test"

	base := t.TempDir()
	penDir := filepath.Join(base, zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatalf("mkdir penDir: %v", err)
	}
	cfg := &state.AgentConfig{
		Zone:        zone,
		ProxyAddr:   "127.0.0.1:41580",
		LoginServer: "https://control.example.test",
	}
	if err := cfg.Save(penDir); err != nil {
		t.Fatalf("save config: %v", err)
	}
	cfgPath := filepath.Join(penDir, "config.json")
	beforeCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read before config.json: %v", err)
	}

	var (
		gotReqs     []agent.TunnelStartReq
		out, errOut bytes.Buffer
	)
	svc := &desktopTunnelService{
		configBase: func() string { return base },
		callRPC: func(_ context.Context, _ string, _ *state.AgentConfig, method, path string, in, outPtr any) error {
			if method != http.MethodPost || path != "/pen-lock/tunnels/start" {
				t.Fatalf("unexpected RPC %s %s", method, path)
			}
			req, ok := in.(agent.TunnelStartReq)
			if !ok {
				t.Fatalf("unexpected RPC request type %T", in)
			}
			gotReqs = append(gotReqs, req)
			dst := outPtr.(*agent.TunnelInfoDTO)
			*dst = agent.TunnelInfoDTO{
				Key:         portshare.CanonicalKey(req.SubPen, req.Name),
				Name:        req.Name,
				SubPen:      req.SubPen,
				Proto:       portshare.ProtoTCP,
				RemotePorts: []uint16{25565},
				LocalAddr:   "127.0.0.1:25565",
				LocalPorts:  []uint16{25565},
				Direct:      true,
				LatencyMs:   14,
				Status:      "active",
			}
			return nil
		},
	}
	h := cliHandlers{ui: &ui.UI{Out: &out, Err: &errOut}, out: &out, errOut: &errOut, tunnel: svc}

	// 1. Default invocation without --allow-http emits NO warning on stderr.
	rc := runCLI([]string{"tunnel", "minecraft", "--pen", "friends"}, h)
	if rc != 0 {
		t.Fatalf("tunnel start without --allow-http rc=%d err=%q", rc, errOut.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("expected empty stderr without --allow-http, got %q", errOut.String())
	}
	if len(gotReqs) != 1 || gotReqs[0].AllowHTTP {
		t.Fatalf("expected AllowHTTP=false, got %+v", gotReqs)
	}

	// 2. Human mode with --allow-http emits clear browser-to-localhost SSRF & session-only warning on stderr only.
	out.Reset()
	errOut.Reset()
	rc = runCLI([]string{"tunnel", "minecraft", "--allow-http", "--pen", "friends"}, h)
	if rc != 0 {
		t.Fatalf("tunnel start --allow-http rc=%d err=%q", rc, errOut.String())
	}
	if len(gotReqs) != 2 || !gotReqs[1].AllowHTTP {
		t.Fatalf("expected AllowHTTP=true, got %+v", gotReqs)
	}
	warnText := errOut.String()
	for _, want := range []string{"Warning:", "--allow-http", "HTTP-verb guard", "browser", "local tunnel port", "session", "never persisted"} {
		if !strings.Contains(warnText, want) {
			t.Fatalf("stderr warning missing %q:\n%s", want, warnText)
		}
	}
	if strings.Contains(out.String(), "Warning:") || strings.Contains(out.String(), "--allow-http") {
		t.Fatalf("warning leaked onto stdout:\n%s", out.String())
	}

	// 3. --allow-http with --json STILL emits warning to stderr while keeping stdout strictly valid JSON!
	out.Reset()
	errOut.Reset()
	rc = runCLI([]string{"tunnel", "minecraft", "--allow-http", "--json", "--pen", "friends"}, h)
	if rc != 0 {
		t.Fatalf("tunnel start --allow-http --json rc=%d err=%q", rc, errOut.String())
	}
	if !strings.Contains(errOut.String(), "Warning:") || !strings.Contains(errOut.String(), "--allow-http") {
		t.Fatalf("expected stderr warning with --json, got %q", errOut.String())
	}
	var parsed cliTunnelListItem
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("--json stdout corrupted by --allow-http warning: %v\nstdout=%q", err, out.String())
	}
	if parsed.Name != "minecraft" || parsed.LocalAddr != "127.0.0.1:25565" {
		t.Fatalf("unexpected parsed JSON output: %+v", parsed)
	}

	// 4. Verify --allow-http is never persisted anywhere in the pen config tree.
	var files []string
	if err := filepath.WalkDir(base, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(base, p)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	}); err != nil {
		t.Fatalf("walk config base: %v", err)
	}
	wantFile := zone + "/config.json"
	if len(files) != 1 || files[0] != wantFile {
		t.Fatalf("unexpected files persisted in config base: %v (want only [%s])", files, wantFile)
	}
	afterCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read after config.json: %v", err)
	}
	if !bytes.Equal(beforeCfg, afterCfg) {
		t.Fatalf("config.json was modified by --allow-http:\nbefore=%s\nafter=%s", beforeCfg, afterCfg)
	}
}

func TestShareCLI_PortShareStartListStopAndConfirmPort(t *testing.T) {
	t.Parallel()
	const zone = "friends.pens.example.test"

	var (
		out, errOut bytes.Buffer
		addedSpec   cliPortShareSpec
		stoppedName string
		stoppedSub  string
		attested    bool
		unshared    bool
	)
	u := &ui.UI{Out: &out, Err: &errOut}
	r := &shareRunner{
		ui:         u,
		hostsBase:  func() string { return t.TempDir() },
		configBase: func() string { return t.TempDir() },
		ipcStatus: func(context.Context, string) (hostd.DaemonStatus, error) {
			return hostd.DaemonStatus{
				Running: true,
				Pens: []hostd.PenSummary{{
					Zone:          zone,
					Running:       true,
					PenLocked:     true,
					NodePubKeyHex: strings.Repeat("ab", 32),
				}},
			}, nil
		},
		ipcAddPortShare: func(_ context.Context, _, _ string, spec cliPortShareSpec) (*cliPortShareAddResult, error) {
			addedSpec = spec
			return &cliPortShareAddResult{PortShare: spec, NodePubKeyHex: strings.Repeat("ab", 32), NeedsPenLockApproval: true}, nil
		},
		ipcListPortShares: func(context.Context, string) ([]cliPenPortShares, error) {
			if addedSpec.Name == "" {
				return nil, nil
			}
			return []cliPenPortShares{{Zone: zone, Running: true, PortShares: []cliPortShareSpec{addedSpec}}}, nil
		},
		ipcStopPortShare: func(_ context.Context, _, _, name, subPen string) error {
			stoppedName = name
			stoppedSub = subPen
			return nil
		},
		localPortShareAttest: func(context.Context, string, string, string, string, string, []uint16, string, bool) (bool, error) {
			attested = true
			return true, nil
		},
		localPortShareUnshare: func(context.Context, string, string, string, string) {
			unshared = true
		},
	}

	// 1. Confirmation-required port 25575 (RCON) rejected without --confirm-port.
	if err := r.start(context.Background(), "rcon", "tcp:25575", options{}); err == nil || !strings.Contains(err.Error(), "--confirm-port") {
		t.Fatalf("expected --confirm-port guidance for RCON 25575, got: %v", err)
	}

	// 2. Hard-blocked port 6379 (Redis) rejected even WITH --confirm-port!
	if err := r.start(context.Background(), "redis", "tcp:6379", options{confirmPort: true}); err == nil {
		t.Fatalf("expected hard-blocked Redis port 6379 to fail closed")
	}

	// 3. Valid multi-port UDP share with --subpen & --allow-fragmented-udp succeeds and auto-attests.
	out.Reset()
	if err := r.start(context.Background(), "valheim", "udp:2456-2457", options{
		subPen:             "game-night",
		allowFragmentedUDP: true,
		note:               "Steam native",
	}); err != nil {
		t.Fatalf("port share start failed: %v", err)
	}
	if addedSpec.Name != "valheim" || addedSpec.SubPen != "game-night" || addedSpec.Proto != "udp" || len(addedSpec.Ports) != 2 || !addedSpec.AllowFragmentedUDP || !attested {
		t.Fatalf("unexpected addedSpec=%+v attested=%v", addedSpec, attested)
	}
	if !strings.Contains(out.String(), "hogman tunnel valheim --subpen game-night") {
		t.Fatalf("missing tunnel connect hint in output:\n%s", out.String())
	}

	// 4. `share list --json` includes the port share.
	out.Reset()
	if err := r.list(context.Background(), "", true); err != nil {
		t.Fatalf("share list --json: %v", err)
	}
	if !strings.Contains(out.String(), `"valheim"`) || !strings.Contains(out.String(), `"udp:2456-2457"`) {
		t.Fatalf("share list --json missing port share: %s", out.String())
	}

	// 5. `share stop valheim --subpen game-night` stops the port share & triggers Pen Lock unshare.
	out.Reset()
	if err := r.stop(context.Background(), "valheim", options{subPen: "game-night"}); err != nil {
		t.Fatalf("share stop: %v", err)
	}
	if stoppedName != "valheim" || stoppedSub != "game-night" || !unshared {
		t.Fatalf("stop got name=%q sub=%q unshared=%v", stoppedName, stoppedSub, unshared)
	}
}

func TestLockApprovePortShareCLI(t *testing.T) {
	t.Parallel()
	var (
		gotReq      LockApprovePortShareRequest
		out, errOut bytes.Buffer
	)
	lockSvc := &fakeLockService{
		approvePortShareFn: func(_ context.Context, pen string, req LockApprovePortShareRequest) (*LockApprovePortShareResult, error) {
			gotReq = req
			return &LockApprovePortShareResult{
				PenZone:       "friends.pens.example.test",
				Name:          req.Name,
				SubPen:        req.SubPen,
				Proto:         portshare.ProtoTCP,
				Ports:         []uint16{25565},
				NodePubKeyHex: strings.Repeat("cd", 32),
				ShareSeq:      1,
			}, nil
		},
	}
	// 1. Missing --sas MUST fail closed (exit 2, GS-CRIT-01).
	rcMissing := runCLI([]string{"lock", "approve-port-share", "minecraft", "--subpen", "game-night", "--target", "tcp:25565", "--pen", "friends"}, cliHandlers{
		ui:     &ui.UI{Out: &out, Err: &errOut},
		out:    &out,
		errOut: &errOut,
		lock:   lockSvc,
	})
	if rcMissing != 2 || !strings.Contains(errOut.String(), "--sas is required") {
		t.Fatalf("missing --sas rc=%d err=%q, want exit 2 mentioning --sas", rcMissing, errOut.String())
	}

	// 2. Valid --sas, --rebind, --confirm-port forward cleanly.
	out.Reset()
	errOut.Reset()
	rc := runCLI([]string{"lock", "approve-port-share", "minecraft", "--subpen", "game-night", "--target", "tcp:25565", "--sas", "123-456", "--rebind", "--confirm-port", "--pen", "friends"}, cliHandlers{
		ui:     &ui.UI{Out: &out, Err: &errOut},
		out:    &out,
		errOut: &errOut,
		lock:   lockSvc,
	})
	if rc != 0 {
		t.Fatalf("lock approve-port-share rc=%d err=%q", rc, errOut.String())
	}
	if gotReq.Name != "minecraft" || gotReq.SubPen != "game-night" || gotReq.Proto != "tcp" || len(gotReq.Ports) != 1 || gotReq.Ports[0] != 25565 ||
		gotReq.VerifiedPortShareSAS != "123-456" || !gotReq.Rebind || !gotReq.ConfirmPort {
		t.Fatalf("unexpected approve req: %+v", gotReq)
	}
	if !strings.Contains(out.String(), "Approved port share minecraft") {
		t.Fatalf("unexpected output: %q", out.String())
	}
}

func TestPortShareCLI_SASDisplay_PendingOutput_AndTerminalSanitization(t *testing.T) {
	t.Parallel()
	const zone = "friends.pens.example.test"

	// 1. `hogman share` prints Verification code and builds approve command locally with --sas
	//    (never echoing raw remote ApproveCmd or control escapes in notes).
	var out, errOut bytes.Buffer
	r := &shareRunner{
		ui:         &ui.UI{Out: &out, Err: &errOut},
		hostsBase:  func() string { return t.TempDir() },
		configBase: func() string { return t.TempDir() },
		ipcStatus: func(context.Context, string) (hostd.DaemonStatus, error) {
			return hostd.DaemonStatus{
				Running: true,
				Pens: []hostd.PenSummary{{
					Zone:          zone,
					Running:       true,
					PenLocked:     true,
					NodePubKeyHex: strings.Repeat("ab", 32),
				}},
			}, nil
		},
		ipcAddPortShare: func(_ context.Context, _, _ string, spec cliPortShareSpec) (*cliPortShareAddResult, error) {
			return &cliPortShareAddResult{
				PortShare:            spec,
				NodePubKeyHex:        strings.Repeat("ab", 32),
				NeedsPenLockApproval: true,
				PortShareSAS:         "482-910 (amber-cedar-falcon-river)",
				PortShareSASCode:     "482-910",
				PortShareSASWords:    "amber-cedar-falcon-river",
			}, nil
		},
		ipcListPortShares: func(context.Context, string) ([]cliPenPortShares, error) {
			return []cliPenPortShares{{
				Zone:    zone,
				Running: true,
				PortShares: []cliPortShareSpec{{
					Name:  "valheim",
					Proto: portshare.ProtoUDP,
					Ports: []uint16{2456},
					Note:  "ok\x1b[31mINJECTED\x1b[0m",
				}},
			}}, nil
		},
		localPortShareAttest: func(context.Context, string, string, string, string, string, []uint16, string, bool) (bool, error) {
			return false, nil
		},
	}

	if err := r.start(context.Background(), "valheim", "udp:2456", options{subPen: "guild"}); err != nil {
		t.Fatalf("startPortShare: %v", err)
	}
	startOut := out.String()
	if !strings.Contains(startOut, "Verification code:  482-910 (amber-cedar-falcon-river)") {
		t.Fatalf("missing Verification code in startPortShare output:\n%s", startOut)
	}
	if !strings.Contains(startOut, "hogman lock approve-port-share valheim --subpen guild --sas 482-910 --pen friends") {
		t.Fatalf("missing locally constructed --sas approve command:\n%s", startOut)
	}

	// `hogman share list` sanitizes ANSI escape sequences in Note!
	out.Reset()
	if err := r.list(context.Background(), "", false); err != nil {
		t.Fatalf("share list: %v", err)
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Fatalf("share list leaked raw ANSI escape sequence:\n%q", out.String())
	}

	// 2. `hogman pending` JSON & human output include port_share_sas_code/words,
	//    --sas approve hint, and sanitize untrusted DeviceName/Member escape sequences.
	pvSvc := &fakePenViewService{
		overview: &agent.DashboardOverviewDTO{
			Pen: agent.DashboardPenDTO{Zone: zone, ShortName: "friends", PenLockEnabled: true},
			Me:  agent.DashboardMeDTO{Handle: "alice", Role: "owner", IsOwner: true, CanSignPenLock: true},
			PortShares: []agent.DashboardPortShareDTO{{
				ID:                1,
				Name:              "minecraft",
				SubPen:            "guild",
				Proto:             portshare.ProtoTCP,
				Ports:             []uint16{25565},
				DeviceName:        "box\x1b]0;pwn\x07",
				Member:            "bob\x1b[31m",
				NeedsApproval:     true,
				PortShareSASCode:  "731-204",
				PortShareSASWords: "acorn-badge-cedar-delta",
			}},
		},
	}
	out.Reset()
	errOut.Reset()
	pvRunner := newPenViewRunner(&ui.UI{Out: &out, Err: &errOut}, pvSvc)
	if err := pvRunner.runPending(context.Background(), "friends", true); err != nil {
		t.Fatalf("pending --json: %v", err)
	}
	var pendJSON cliPendingOutputJSON
	if err := json.Unmarshal(out.Bytes(), &pendJSON); err != nil {
		t.Fatalf("unmarshal pending JSON: %v", err)
	}
	if len(pendJSON.PortShares) != 1 ||
		pendJSON.PortShares[0].PortShareSASCode != "731-204" ||
		pendJSON.PortShares[0].PortShareSASWords != "acorn-badge-cedar-delta" ||
		!strings.Contains(pendJSON.PortShares[0].ApproveHint, "--sas <6-digit-code>") ||
		strings.Contains(pendJSON.PortShares[0].ApproveHint, "731-204") {
		t.Fatalf("unexpected pending JSON port_shares: %+v", pendJSON.PortShares)
	}
	if strings.Contains(pendJSON.PortShares[0].Server, "\x1b") || strings.Contains(pendJSON.PortShares[0].Owner, "\x1b") {
		t.Fatalf("pending JSON leaked raw escape sequences: %+v", pendJSON.PortShares[0])
	}

	out.Reset()
	errOut.Reset()
	if err := pvRunner.runPending(context.Background(), "friends", false); err != nil {
		t.Fatalf("pending human: %v", err)
	}
	humanOut := out.String()
	if !strings.Contains(humanOut, "port share SAS: 731-204") ||
		!strings.Contains(humanOut, "hogman lock approve-port-share minecraft --subpen guild --sas <6-digit-code> --pen friends") ||
		strings.Contains(humanOut, "--sas 731-204") {
		t.Fatalf("pending human output missing SAS or leaked control-derived --sas into ApproveHint:\n%s", humanOut)
	}
	if strings.Contains(humanOut, "\x1b") {
		t.Fatalf("pending human output leaked ANSI escape:\n%q", humanOut)
	}

	// 3. `startPortShare` uses delegated 2-label res.PortShare.Name ("mc.bob") for attest, tunnel, and approve output,
	//    and rejects invalid/malformed res.PortShare.Name back to spec.Name.
	var attestedName string
	out.Reset()
	errOut.Reset()
	rDelegated := &shareRunner{
		ui:         &ui.UI{Out: &out, Err: &errOut},
		hostsBase:  func() string { return t.TempDir() },
		configBase: func() string { return t.TempDir() },
		ipcStatus:  r.ipcStatus,
		ipcAddPortShare: func(_ context.Context, _, _ string, spec cliPortShareSpec) (*cliPortShareAddResult, error) {
			effective := spec
			effective.Name = "mc.bob"
			return &cliPortShareAddResult{
				PortShare:            effective,
				NodePubKeyHex:        strings.Repeat("ab", 32),
				NeedsPenLockApproval: true,
				PortShareSASCode:     "111-222",
			}, nil
		},
		localPortShareAttest: func(_ context.Context, _, _, name, _, _ string, _ []uint16, _ string, _ bool) (bool, error) {
			attestedName = name
			return false, nil
		},
	}
	if err := rDelegated.start(context.Background(), "mc", "tcp:25565", options{}); err != nil {
		t.Fatalf("startPortShare(delegated): %v", err)
	}
	if attestedName != "mc.bob" {
		t.Fatalf("localPortShareAttest name = %q, want mc.bob", attestedName)
	}
	delOut := out.String()
	if !strings.Contains(delOut, "✓ mc.bob (tcp:25565)") ||
		!strings.Contains(delOut, "hogman tunnel mc.bob --pen friends") ||
		!strings.Contains(delOut, "hogman lock approve-port-share mc.bob --sas 111-222 --pen friends") {
		t.Fatalf("delegated startPortShare output did not use effectiveName mc.bob:\n%s", delOut)
	}

	// 4. `findMatchingPortShare` rejects seed-bearing argv and redacts secret-like --subpen!
	if _, _, err := r.findMatchingPortShare(context.Background(), t.TempDir(), "https://example.test/join#m=supersecretseedvalue12345", "", ""); err == nil || strings.Contains(err.Error(), "supersecretseedvalue12345") {
		t.Fatalf("expected seed-bearing rawName to be rejected without echo, got: %v", err)
	}
	if _, _, err := r.findMatchingPortShare(context.Background(), t.TempDir(), "valheim", "", "https://example.test/#d=supersecretcodevalue12345"); err == nil || strings.Contains(err.Error(), "supersecretcodevalue12345") {
		t.Fatalf("expected secret-like rawSubPen to be rejected and redacted, got: %v", err)
	}

	// 5. `tunnel` CLI redacts secret-like args on invalid input and sanitizes info.Error.
	secretArg := "https://example.test/#d=supersecretcodevalue12345"
	if _, _, err := validateTunnelNameAndSubPen(secretArg, ""); err == nil || strings.Contains(err.Error(), "supersecretcodevalue12345") {
		t.Fatalf("expected secret-like tunnel name to be rejected and redacted, got: %v", err)
	}
	label := formatTunnelStatusLabel(agent.TunnelInfoDTO{Status: "lost", Error: "bad\x1b[31mmsg"})
	if strings.Contains(label, "\x1b") {
		t.Fatalf("formatTunnelStatusLabel leaked ANSI escape: %q", label)
	}
}
