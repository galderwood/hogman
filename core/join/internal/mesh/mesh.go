package mesh

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	// Enable WebSocket-DERP fallback when a middlebox blocks
	// Upgrade: DERP (useproxy remains pruned in core/build-tags-allowlist.txt).
	_ "tailscale.com/feature/derpwebsocket"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	ipnstore "tailscale.com/ipn/store"
	"tailscale.com/net/netns"
	"tailscale.com/tsnet"

	_ "github.com/galderwood/hogman/core/internal/tsnetguard"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// ErrDeviceRemoved is returned by UpNode when an already-enrolled device is
// rejected by Headscale and asked to re-authenticate (NeedsLogin).
var ErrDeviceRemoved = peerstatus.ErrDeviceRemoved

// NewNode constructs an embedded userspace tsnet.Server rooted at <dir>/node.
func NewNode(dir string, c *state.AgentConfig, authKey string) *tsnet.Server {
	s, _ := NewNodeWithMonitor(dir, c, authKey, nil)
	return s
}

// OpenFileStateStore opens the standard tsnet tailscaled.state file store
// under <dir>/node/tailscaled.state (creating <dir>/node with 0700 and applying
// owner-only filesystem ACLs to both the node directory and state file).
func OpenFileStateStore(dir string) (ipn.StateStore, error) {
	nodeDir := filepath.Join(dir, "node")
	if err := os.MkdirAll(nodeDir, 0o700); err != nil {
		return nil, err
	}
	if err := fsutil.RestrictOwnerOnly(nodeDir); err != nil {
		return nil, fmt.Errorf("restrict node state dir permissions: %w", err)
	}
	statePath := filepath.Join(nodeDir, "tailscaled.state")
	if _, err := os.Stat(statePath); err == nil {
		if err := fsutil.RestrictOwnerOnly(statePath); err != nil {
			return nil, fmt.Errorf("restrict tailscaled.state permissions: %w", err)
		}
	}
	st, err := ipnstore.New(func(string, ...any) {}, statePath)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(statePath); err == nil {
		if err := fsutil.RestrictOwnerOnly(statePath); err != nil {
			return nil, fmt.Errorf("restrict tailscaled.state permissions: %w", err)
		}
	}
	return st, nil
}

// ParseControlCAPool parses a PEM-encoded custom control CA certificate into
// an isolated *x509.CertPool without mutating process-global fallback roots.
// Returns (nil, nil) when pemText is empty/whitespace.
func ParseControlCAPool(pemText string) (*x509.CertPool, error) {
	trimmed := strings.TrimSpace(pemText)
	if trimmed == "" {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(trimmed)) {
		return nil, errors.New("control_ca contains no valid PEM certificate")
	}
	return pool, nil
}

// extraRootCAsStateStore wraps an ipn.StateStore so that before ipnlocal
// constructs its control client during tsnet.Server.Start(), the server's
// per-node tsd.System.ExtraRootCAs is populated with a pen-scoped CertPool.
type extraRootCAsStateStore struct {
	inner ipn.StateStore
	srv   *tsnet.Server
	pool  *x509.CertPool
	once  sync.Once
}

func (s *extraRootCAsStateStore) attachRoots() {
	s.once.Do(func() {
		if s.srv == nil || s.pool == nil {
			return
		}
		if sys := s.srv.Sys(); sys != nil && sys.ExtraRootCAs == nil {
			sys.ExtraRootCAs = s.pool
		}
	})
}

func (s *extraRootCAsStateStore) ReadState(id ipn.StateKey) ([]byte, error) {
	s.attachRoots()
	return s.inner.ReadState(id)
}

func (s *extraRootCAsStateStore) WriteState(id ipn.StateKey, bs []byte) error {
	s.attachRoots()
	return s.inner.WriteState(id, bs)
}

// NewNodeWithControlCAAndMonitor behaves like NewNodeWithMonitor and scopes an
// optional per-pen custom ControlCA CertPool strictly to this tsnet.Server's
// tsd.System (via ExtraRootCAs / tls.Config.RootCAs) without modifying
// process-global x509 fallback roots or affecting sibling pens.
func NewNodeWithControlCAAndMonitor(dir string, c *state.AgentConfig, authKey string, controlCAPool *x509.CertPool, logger *slog.Logger) (*tsnet.Server, *ConnMonitor, error) {
	if controlCAPool == nil {
		s, mon := NewNodeWithMonitor(dir, c, authKey, logger)
		return s, mon, nil
	}
	baseStore, err := OpenFileStateStore(dir)
	if err != nil {
		return nil, nil, err
	}
	wrapped := &extraRootCAsStateStore{
		inner: baseStore,
		pool:  controlCAPool,
	}
	s, mon := NewNodeWithStoreAndMonitor(dir, c, authKey, wrapped, logger)
	wrapped.srv = s
	return s, mon, nil
}

// NewNodeWithMonitor constructs an embedded userspace tsnet.Server with
// hardened control-plane TCP keepalives/user-timeout and returns a ConnMonitor
// that detects sleep/VM pauses and logs relay/control reconnect transitions.
func NewNodeWithMonitor(dir string, c *state.AgentConfig, authKey string, logger *slog.Logger) (*tsnet.Server, *ConnMonitor) {
	return NewNodeWithStoreAndMonitor(dir, c, authKey, nil, logger)
}

// NewNodeWithStoreAndMonitor behaves like NewNodeWithMonitor and attaches an
// explicit ipn.StateStore (such as penlock/runtime.InterceptingStateStore) when
// stateStore is non-nil.
func NewNodeWithStoreAndMonitor(dir string, c *state.AgentConfig, authKey string, stateStore ipn.StateStore, logger *slog.Logger) (*tsnet.Server, *ConnMonitor) {
	// On Linux 5.7+ inside containers or isolated networks with no default
	// route (such as Docker --internal bridges), tailscale's netns bindToDevice
	// falls back to SO_BINDTODEVICE("lo") unprivileged and blackholes outbound
	// dials. Opting out via HOGMAN_DISABLE_NETNS=1 keeps isolated test harnesses
	// working without weakening container network isolation or changing normal
	// host VPN bypass behavior.
	if os.Getenv("HOGMAN_DISABLE_NETNS") == "1" {
		netns.SetEnabled(false)
	}
	s := &tsnet.Server{
		Dir:        filepath.Join(dir, "node"),
		Hostname:   c.Hostname,
		ControlURL: c.LoginServer,
		AuthKey:    authKey,
		Store:      stateStore,
		Logf:       lifecycleLogFilter(c.Zone, logger),
		UserLogf:   func(string, ...any) {},
	}
	tracker := newSystemConnTracker(s, logger)
	s.SystemDial = tracker.DialContext
	if os.Getenv("HOGMAN_DEBUG") != "" {
		dbgLogger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
		s.Logf = fsutil.SlogLogf(dbgLogger, "tsnet")
		s.UserLogf = fsutil.SlogLogf(dbgLogger, "tsnet.user")
	}
	return s, NewConnMonitor(s, c.Zone, logger, tracker)
}

// UpNode brings node up and returns its status. For already-enrolled nodes
// (hasAuthKey == false), it fails fast with ErrDeviceRemoved if the control
// server rejects the device and requests interactive login, instead of
// blocking until ctx expires as tsnet.Server.Up does.
func UpNode(ctx context.Context, node *tsnet.Server, hasAuthKey bool) (*ipnstate.Status, error) {
	if hasAuthKey {
		return node.Up(ctx)
	}
	lc, err := node.LocalClient()
	if err != nil {
		return nil, fmt.Errorf("tsnet.Up: %w", err)
	}
	watcher, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		return nil, fmt.Errorf("tsnet.Up: %w", err)
	}
	defer watcher.Close()

	sawStarting := false
	for {
		n, err := watcher.Next()
		if err != nil {
			return nil, fmt.Errorf("tsnet.Up: %w", err)
		}
		if n.ErrMessage != nil && *n.ErrMessage != "" {
			return nil, fmt.Errorf("tsnet.Up: backend: %s", *n.ErrMessage)
		}
		if n.BrowseToURL != nil && *n.BrowseToURL != "" {
			return nil, ErrDeviceRemoved
		}
		if n.State == nil {
			continue
		}
		switch *n.State {
		case ipn.Starting:
			sawStarting = true
		case ipn.Running:
			sawStarting = true
			st, err := lc.Status(ctx)
			if err != nil {
				return nil, fmt.Errorf("tsnet.Up: %w", err)
			}
			if len(st.TailscaleIPs) > 0 {
				return st, nil
			}
		case ipn.NeedsLogin:
			if sawStarting {
				return nil, ErrDeviceRemoved
			}
			if st, err := lc.StatusWithoutPeers(ctx); err == nil && st != nil && st.AuthURL != "" {
				return nil, ErrDeviceRemoved
			}
		}
	}
}

func StatusHasPeerIP(st *ipnstate.Status, want netip.Addr) bool {
	return peerstatus.StatusHasPeerIP(st, want)
}

func PeerHasTag(p *ipnstate.PeerStatus, want string) bool {
	return peerstatus.PeerHasTag(p, want)
}

// ResolvePenDNSIP returns the IPv4 mesh IP of the pen's DNS server from st.
func ResolvePenDNSIP(st *ipnstate.Status, configured string) (netip.Addr, bool) {
	return peerstatus.ResolvePenDNSIP(st, configured)
}

// EvaluateLiveNodeStatus translates a running tsnet node's current Status into
// (up, needsLogin, reason).
func EvaluateLiveNodeStatus(st *ipnstate.Status, dnsServer string) (up bool, needsLogin bool, reason string) {
	return peerstatus.EvaluateLiveNodeStatus(st, dnsServer)
}

// TsnetNeedsLogin returns a probe function that checks whether node's control
// plane explicitly reports BackendState == "NeedsLogin".
func TsnetNeedsLogin(node *tsnet.Server) func(context.Context) bool {
	if node == nil {
		return nil
	}
	return func(ctx context.Context) bool {
		lc, err := node.LocalClient()
		if err != nil {
			return false
		}
		st, err := lc.StatusWithoutPeers(ctx)
		return err == nil && st != nil && st.BackendState == "NeedsLogin"
	}
}

type ipnBusWatcher interface {
	Next() (ipn.Notify, error)
	Close() error
}

// WatchNodeRemoval blocks until an already-running node is evicted by the
// control plane (BackendState == NeedsLogin or a non-empty BrowseToURL) or
// ctx is canceled. It returns ErrDeviceRemoved on eviction and nil when ctx
// is canceled.
func WatchNodeRemoval(ctx context.Context, node *tsnet.Server) error {
	if node == nil {
		<-ctx.Done()
		return nil
	}
	return watchNodeRemovalWith(ctx, func(wctx context.Context) (ipnBusWatcher, error) {
		lc, err := node.LocalClient()
		if err != nil {
			return nil, err
		}
		return lc.WatchIPNBus(wctx, ipn.NotifyInitialState)
	}, TsnetNeedsLogin(node), 2*time.Second)
}

func watchNodeRemovalWith(
	ctx context.Context,
	openWatcher func(context.Context) (ipnBusWatcher, error),
	needsLogin func(context.Context) bool,
	retryDelay time.Duration,
) error {
	if retryDelay <= 0 {
		retryDelay = 2 * time.Second
	}
	probeNeedsLogin := func() bool {
		if needsLogin == nil {
			return false
		}
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return needsLogin(pctx)
	}
	sleepOrCancel := func() bool {
		t := time.NewTimer(retryDelay)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		watcher, err := openWatcher(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if probeNeedsLogin() {
				return ErrDeviceRemoved
			}
			if !sleepOrCancel() {
				return nil
			}
			continue
		}
		for {
			n, err := watcher.Next()
			if err != nil {
				_ = watcher.Close()
				if ctx.Err() != nil {
					return nil
				}
				if probeNeedsLogin() {
					return ErrDeviceRemoved
				}
				break
			}
			if n.BrowseToURL != nil && *n.BrowseToURL != "" {
				_ = watcher.Close()
				return ErrDeviceRemoved
			}
			if n.State != nil && *n.State == ipn.NeedsLogin {
				_ = watcher.Close()
				return ErrDeviceRemoved
			}
		}
		if !sleepOrCancel() {
			return nil
		}
	}
}
