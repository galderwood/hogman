package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// Status is the JSON payload served by the local agent's /status endpoint.
type Status struct {
	Zone       string   `json:"zone"`
	Up         bool     `json:"up"`
	Enrolled   bool     `json:"enrolled,omitempty"` // true once UpNode succeeded on the control plane
	State      string   `json:"state,omitempty"`    // "deleted" once authoritative pinned-TLS 410 tombstone confirmed
	Deleted    bool     `json:"deleted,omitempty"`
	NeedsLogin bool     `json:"needs_login,omitempty"`
	Error      string   `json:"error,omitempty"`
	IPs        []string `json:"ips,omitempty"`
	Server     bool     `json:"server,omitempty"` // the pen tagged this device a server (refused)
	BinSHA256  string   `json:"bin_sha256,omitempty"`
}

// JoinError marks a fatal startup, Deleted, or NeedsLogin error reported by a
// running agent via its authenticated /status endpoint.
type JoinError struct {
	Msg        string
	NeedsLogin bool
	Deleted    bool
}

func (e *JoinError) Error() string { return e.Msg }

// Run is the long-running pen agent process: connect to the pen, serve the
// local HTTPS proxy, /proxy.pac, and authenticated /status endpoint.
func Run(dir string) error {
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

	keyFile := filepath.Join(dir, "authkey")
	key, _ := os.ReadFile(keyFile)
	authKey := strings.TrimSpace(string(key))
	node, connMon := mesh.NewNodeWithMonitor(dir, c, authKey, logger)

	a := New(c, node)
	defer a.closeMesh()
	a.ConfigBase = filepath.Dir(dir)
	a.StatusToken = statusTok
	a.WakeStats = connMon.WakeStats
	if exe, err := fsutil.ResolvedExePath(); err == nil {
		a.BinSHA256, _ = fsutil.FileSHA256(exe)
	}

	// Serve the proxy straight away, so the setup step can watch us come up.
	srv := &http.Server{Handler: a, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	srvErr := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErr <- err
		}
		close(srvErr)
	}()

	monCtx, monCancel := context.WithCancel(context.Background())
	defer monCancel()
	go a.RunTombstoneMonitor(monCtx, logger)
	go connMon.Run(monCtx)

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
		_ = os.Remove(keyFile) // single use, and now spent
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
		a.mu.Unlock()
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
