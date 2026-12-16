package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/mesh"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// Status is the JSON payload served by the local agent's /status endpoint.
type Status struct {
	Zone           string   `json:"zone"`
	Up             bool     `json:"up"`
	Enrolled       bool     `json:"enrolled,omitempty"` // true once UpNode succeeded on the control plane
	State          string   `json:"state,omitempty"`    // "deleted" once authoritative pinned-TLS 410 tombstone confirmed
	Deleted        bool     `json:"deleted,omitempty"`
	NeedsLogin     bool     `json:"needs_login,omitempty"`
	Error          string   `json:"error,omitempty"`
	IPs            []string `json:"ips,omitempty"`
	Server         bool     `json:"server,omitempty"` // the pen tagged this device a server (refused)
	BinSHA256      string   `json:"bin_sha256,omitempty"`
	DashboardReady bool     `json:"dashboard_ready,omitempty"`
	DashboardURL   string   `json:"dashboard_url,omitempty"`
}

// JoinError marks a fatal startup, Deleted, or NeedsLogin error reported by a
// running agent via its authenticated /status endpoint.
type JoinError struct {
	Msg        string
	NeedsLogin bool
	Deleted    bool
}

func (e *JoinError) Error() string { return e.Msg }

// RunOptions configures optional in-process extensions for the pen agent.
type RunOptions struct {
	NewLocalDashboard func(zone string, dashboardFQDN func() string, logger *slog.Logger) (http.Handler, func() error, error)
}

// Run is the long-running pen agent process: connect to the pen, serve the
// local HTTPS proxy, /proxy.pac, and authenticated /status endpoint.
func Run(dir string) error {
	return RunWithOptions(dir, RunOptions{})
}

// RunWithOptions runs the pen agent with optional in-process local HTTPS
// dashboard wiring.
func RunWithOptions(dir string, opts RunOptions) error {
	c, err := state.LoadAgentConfig(dir)
	if err != nil {
		return fmt.Errorf("agent config: %w", err)
	}
	c.TrustControlCA()

	// Bind the proxy port BEFORE writing agent.pid or rotating status.token so
	// a duplicate agent that fails to bind never invalidates a running agent's
	// status.token or deletes its PID file.
	ln, err := net.Listen("tcp", c.ProxyAddr)
	if err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	defer ln.Close()

	_ = fsutil.WritePIDFile(filepath.Join(dir, "agent.pid"))
	defer fsutil.RemovePIDFile(filepath.Join(dir, "agent.pid"))

	// Rotate status.token atomically on startup and intentionally keep it on
	// exit so a crashed or stopped agent never leaves status.token missing.
	statusTok, err := state.WriteStatusToken(dir)
	if err != nil {
		return fmt.Errorf("status token: %w", err)
	}

	logger := fsutil.DaemonLogger()

	penLockMgr, err := penlockrt.NewManager(dir, nil)
	if err != nil {
		return fmt.Errorf("pen lock state: %w", err)
	}
	// Fail closed immediately if a prior Pen Lock tamper/pin mismatch latched
	// a tamper marker OR if reading the marker fails with any non-ErrNotExist
	// error — a restarted service must NEVER boot unlocked (C2/L-01).
	tamperReason, terr := ReadPenLockTamperMarker(dir)
	if terr != nil && !errors.Is(terr, os.ErrNotExist) {
		return fmt.Errorf("pen lock tamper marker read failed (refusing to start): %w", terr)
	}
	if tamperReason != "" {
		return fmt.Errorf("pen lock tamper marker present (refusing to start unlocked): %s", tamperReason)
	}
	hasPendingLock, pendingErr := HasPendingPenLockJoin(dir)
	if pendingErr != nil {
		return fmt.Errorf("pen lock pending join state: %w", pendingErr)
	}
	pendingInit, pendingInitErr := penlockrt.LoadPendingPenLockInit(dir)
	if pendingInitErr != nil {
		return fmt.Errorf("pen lock pending init state: %w", pendingInitErr)
	}
	hasIncompleteInit := pendingInit != nil && !pendingInit.Completed

	rawStore, err := mesh.OpenFileStateStore(dir)
	if err != nil {
		return fmt.Errorf("open node state store: %w", err)
	}
	istate := penlockrt.NewInterceptingStateStore(rawStore)

	keyFile := filepath.Join(dir, "authkey")
	key, _ := os.ReadFile(keyFile)
	authKey := strings.TrimSpace(string(key))
	node, connMon := mesh.NewNodeWithStoreAndMonitor(dir, c, authKey, istate, logger)

	a := New(c, node)
	defer a.closeMesh()
	a.Dir = dir
	a.ConfigBase = filepath.Dir(dir)
	a.HostsBase = state.HostsBase()
	a.StatusToken = statusTok
	if id, idErr := state.LoadOrCreateAdminIdentity(a.ConfigBase); idErr != nil {
		logger.Warn("admin identity initialization failed; continuing without local HTTPS dashboard", "zone", c.Zone, "err", idErr)
	} else {
		a.SetAdminIdentity(id)
	}
	a.PenLock = penLockMgr
	a.PenLockMgr = penLockMgr
	a.StateStore = istate
	a.WakeStats = connMon.WakeStats
	a.RefreshControl = connMon.RefreshControl
	a.SetNudgeReconnect(connMon.NudgeReconnect)
	// Gate ALL proxy traffic fail-closed unconditionally before srv.Serve until
	// initial Pen Lock join/pin/init OR unlocked TKA verification completes (H2/B-1/L-01).
	_ = hasPendingLock
	a.SetPenLockGatePending(true)
	if exe, err := fsutil.ResolvedExePath(); err == nil {
		a.BinSHA256, _ = fsutil.FileSHA256(exe)
	}

	monCtx, monCancel := context.WithCancel(context.Background())
	defer monCancel()
	a.monCtx = monCtx

	// Start dedicated local-only Pen Lock IPC server completely isolated from
	// the browser proxy listener (spec §5 / M1).
	closePenLockIPC, err := a.StartPenLockIPCServer(dir)
	if err != nil {
		return fmt.Errorf("pen lock IPC: %w", err)
	}
	defer closePenLockIPC()

	if opts.NewLocalDashboard != nil {
		dashHandler, closeDash, derr := opts.NewLocalDashboard(c.Zone, a.DashboardFQDN, logger)
		if derr != nil {
			logger.Warn("local dashboard initialization failed; continuing without local HTTPS dashboard", "zone", c.Zone, "err", derr)
		} else {
			a.LocalDashboardHandler = dashHandler
			if closeDash != nil {
				defer func() { _ = closeDash() }()
			}
		}
	}

	// Serve the proxy straight away, so the setup step can watch us come up.
	srv := &http.Server{
		Handler:           a,
		ConnContext:       a.ProxyConnContext(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	srvErr := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErr <- err
		}
		close(srvErr)
	}()

	var (
		connMonMu     sync.Mutex
		connMonCancel context.CancelFunc
	)
	startConnMon := func(mon *mesh.ConnMonitor) {
		connMonMu.Lock()
		if connMonCancel != nil {
			connMonCancel()
		}
		subCtx, subCancel := context.WithCancel(monCtx)
		connMonCancel = subCancel
		connMonMu.Unlock()
		go mon.Run(subCtx)
	}
	a.ReloadMeshNode = func(rctx context.Context) error {
		newNode, newMon := mesh.NewNodeWithStoreAndMonitor(dir, c, "", istate, logger)
		a.rebindNode(newNode)
		a.WakeStats = newMon.WakeStats
		a.RefreshControl = newMon.RefreshControl
		a.SetNudgeReconnect(newMon.NudgeReconnect)
		if _, uerr := mesh.UpNode(rctx, newNode, false); uerr != nil {
			return uerr
		}
		startConnMon(newMon)
		return nil
	}
	go a.RunTombstoneMonitor(monCtx, logger)

	go func() {
		ctx, cancel := context.WithTimeout(monCtx, 2*time.Minute)
		defer cancel()
		st, err := mesh.UpNode(ctx, node, authKey != "")
		if err != nil {
			a.SetStartupFailure(err)
			logger.Error("could not join pen", "zone", c.Zone, "err", err)
			a.NotifyControlFailure()
			return
		}
		// Start ConnMonitor strictly after mesh.UpNode completes so tsnet.Server.start()
		// has initialized s.sys before runBusMonitor reads node.Sys() (data-race free).
		startConnMon(connMon)

		// Complete any staged non-first Pen Lock join (verifying pinned genesis_aum_hash
		// + verifying MemberDelegation & SigCredential + submitting SigRotation NKS &
		// DeviceAttestation) BEFORE removing authkey or opening proxy traffic (C2/C3/H2).
		if perr := a.completePendingPenLockJoin(ctx, st, logger); perr != nil {
			a.SetStartupFailure(perr)
			logger.Error("pen lock join failed", "zone", c.Zone, "err", perr)
			a.closeMesh()
			return
		}
		_ = os.Remove(keyFile) // single use, and now safely spent

		// Enforce fail-closed Layer 1 lock-pin immediately if pen is locked.
		// If an interrupted `hogman lock init` journal (pending_penlock_init.json)
		// is present, keep the proxy gate latched closed (503) while keeping the
		// mesh node + Pen Lock IPC alive so `hogman lock init` can resume cleanly (B-1).
		if hasIncompleteInit {
			a.SetPenLockGatePending(true)
			logger.Warn("pending Pen Lock init journal present; keeping proxy gated until 'hogman lock init' resumes", "zone", c.Zone)
		} else if penLockMgr.IsLocked() {
			lc, lerr := node.LocalClient()
			if lerr != nil {
				a.SetStartupFailure(lerr)
				a.closeMesh()
				return
			}
			if perr := penLockMgr.CheckLockPin(ctx, lc, a.closeMesh); perr != nil {
				a.SetStartupFailure(perr)
				logger.Error("pen lock pin verification failed", "zone", c.Zone, "err", perr)
				return
			}
			a.SetPenLockGatePending(false)
			a.startPenLockBackgroundLoops(monCtx, logger)
		} else {
			// Fail closed if TKA is unexpectedly enabled OR if TailnetLockStatus
			// cannot be verified (never silently boot unlocked on error, SF-2).
			lc, lerr := node.LocalClient()
			if lerr != nil {
				a.SetStartupFailure(fmt.Errorf("could not verify Tailnet Lock status (refusing to start unlocked): %w", lerr))
				a.closeMesh()
				return
			}
			if verr := verifyUnlockedTKAStatus(ctx, lc); verr != nil {
				a.SetStartupFailure(verr)
				a.closeMesh()
				return
			}
			a.SetPenLockGatePending(false)
		}

		a.mu.Lock()
		if a.deleted {
			a.mu.Unlock()
			return
		}
		for _, ip := range st.TailscaleIPs {
			a.ips = append(a.ips, ip.String())
		}
		a.up = true
		logger.Info("agent online", "zone", c.Zone, "ips", strings.Join(a.ips, ", "))
		// A computer joins as a personal device only. Things that serve the pen
		// are shares, each a device of its own: nothing on this computer
		// is ever exposed to the pen. If the pen made this a server (an old,
		// unmarked server link), report it; joinAlongside refuses and leaves.
		if st.Self != nil && st.Self.Tags != nil {
			for _, t := range st.Self.Tags.All() {
				if t == "tag:server" {
					a.server = true
				}
			}
		}
		isServer := a.server
		a.mu.Unlock()

		if a.LocalDashboardHandler != nil && !isServer {
			go a.runLocalDashboardCertLoop(monCtx, dir, logger)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	select {
	case <-sig:
		monCancel()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		return nil
	case err := <-srvErr:
		monCancel()
		if err != nil {
			return fmt.Errorf("proxy server: %w", err)
		}
		return nil
	}
}

// Logout tells the pen this device is leaving. Best effort. Runs in its
// own process so TrustControlCA can take effect.
func Logout(dir string) {
	c, err := state.LoadAgentConfig(dir)
	if err != nil {
		return
	}
	c.TrustControlCA()
	node := mesh.NewNode(dir, c, "")
	defer node.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := mesh.UpNode(ctx, node, false); err != nil {
		return
	}
	if lc, err := node.LocalClient(); err == nil {
		_ = lc.Logout(ctx)
	}
}
