package mesh

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"tailscale.com/health"
	"tailscale.com/net/netns"
	"tailscale.com/tsconst"
	"tailscale.com/tsnet"
	"tailscale.com/util/eventbus"
	"tailscale.com/wgengine/magicsock"
)

const (
	defaultWakeTick          = 2 * time.Second
	defaultWakeJumpThreshold = 15 * time.Second
	defaultWakeCooldown      = 10 * time.Second
	controlTCPUserTimeout    = 15 * time.Second
	controlTCPKeepAliveIdle  = 15 * time.Second
	controlTCPKeepAliveInt   = 5 * time.Second
	controlTCPKeepAliveCount = 3
)

// WakeStats summarizes wake/pause connection refreshes performed by ConnMonitor.
type WakeStats struct {
	Refreshes     int       `json:"wake_refreshes,omitempty"`
	LastWakeAt    time.Time `json:"last_wake_at,omitempty"`
	LastWakeSlept string    `json:"last_wake_slept,omitempty"`
}

// systemConnTracker wraps host-network dials made by tsnet (control server
// HTTPS/Noise sockets) with aggressive TCP keepalives + Linux TCP_USER_TIMEOUT
// and tracks active connections so a detected machine wake/pause can close
// half-dead sockets immediately instead of waiting for the 120s long-poll
// watchdog timer.
type systemConnTracker struct {
	node   *tsnet.Server
	logger *slog.Logger

	mu    sync.Mutex
	conns map[*trackedConn]struct{}
}

func newSystemConnTracker(node *tsnet.Server, logger *slog.Logger) *systemConnTracker {
	return &systemConnTracker{
		node:   node,
		logger: logger,
		conns:  make(map[*trackedConn]struct{}),
	}
}

func (t *systemConnTracker) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout: 30 * time.Second,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     controlTCPKeepAliveIdle,
			Interval: controlTCPKeepAliveInt,
			Count:    controlTCPKeepAliveCount,
		},
		ControlContext: tcpUserTimeoutControl(controlTCPUserTimeout),
	}
	var dialer netns.Dialer = d
	if t.node != nil {
		if sys := t.node.Sys(); sys != nil {
			if nm, ok := sys.NetMon.GetOK(); ok && nm != nil {
				dialer = netns.FromDialer(func(string, ...any) {}, nm, d)
			}
		}
	}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(network, "tcp") {
		return conn, nil
	}
	tc := &trackedConn{Conn: conn, tracker: t}
	t.mu.Lock()
	t.conns[tc] = struct{}{}
	t.mu.Unlock()
	return tc, nil
}

// CloseActive closes all currently open tracked control TCP connections and
// returns how many were closed.
func (t *systemConnTracker) CloseActive() int {
	t.mu.Lock()
	active := make([]*trackedConn, 0, len(t.conns))
	for tc := range t.conns {
		active = append(active, tc)
		delete(t.conns, tc)
	}
	t.mu.Unlock()
	for _, tc := range active {
		_ = tc.Close()
	}
	return len(active)
}

func (t *systemConnTracker) remove(tc *trackedConn) {
	t.mu.Lock()
	delete(t.conns, tc)
	t.mu.Unlock()
}

type halfCloser interface {
	CloseRead() error
	CloseWrite() error
}

type trackedConn struct {
	net.Conn
	tracker   *systemConnTracker
	closeOnce sync.Once
	closeErr  error
}

func (c *trackedConn) Close() error {
	c.closeOnce.Do(func() {
		c.tracker.remove(c)
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *trackedConn) CloseRead() error {
	if hc, ok := c.Conn.(halfCloser); ok {
		return hc.CloseRead()
	}
	return nil
}

func (c *trackedConn) CloseWrite() error {
	if hc, ok := c.Conn.(halfCloser); ok {
		return hc.CloseWrite()
	}
	return nil
}

// ConnMonitor watches for machine sleep/VM pause wakes and logs structured
// relay/control lifecycle transitions for a running tsnet node.
type ConnMonitor struct {
	node    *tsnet.Server
	zone    string
	logger  *slog.Logger
	tracker *systemConnTracker

	TickInterval  time.Duration
	JumpThreshold time.Duration
	Cooldown      time.Duration
	Now           func() time.Time
	OnWake        func(slept time.Duration)

	mu            sync.Mutex
	refreshes     int
	lastWakeAt    time.Time
	lastWakeSlept time.Duration
}

// NewConnMonitor constructs a ConnMonitor bound to node (node may be nil in unit tests).
func NewConnMonitor(node *tsnet.Server, zone string, logger *slog.Logger, tracker *systemConnTracker) *ConnMonitor {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	m := &ConnMonitor{
		node:          node,
		zone:          zone,
		logger:        logger,
		tracker:       tracker,
		TickInterval:  defaultWakeTick,
		JumpThreshold: defaultWakeJumpThreshold,
		Cooldown:      defaultWakeCooldown,
		Now:           time.Now,
	}
	m.OnWake = m.refreshMeshOnWake
	return m
}

// WakeStats returns a snapshot of wake-triggered connection refreshes.
func (m *ConnMonitor) WakeStats() WakeStats {
	if m == nil {
		return WakeStats{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ws := WakeStats{
		Refreshes:  m.refreshes,
		LastWakeAt: m.lastWakeAt,
	}
	if m.lastWakeSlept > 0 {
		ws.LastWakeSlept = m.lastWakeSlept.Round(time.Second).String()
	}
	return ws
}

// RefreshControl closes active tracked host-network control sockets so
// controlclient immediately reconnects /machine/map and receives a fresh full
// netmap (for example, to retry a transiently failed initial TKA bootstrap).
func (m *ConnMonitor) RefreshControl() int {
	if m == nil || m.tracker == nil {
		return 0
	}
	closed := m.tracker.CloseActive()
	if closed > 0 {
		m.logger.Info("refreshing control connection", "zone", m.zone, "closed", closed)
	}
	return closed
}

// Run blocks until ctx is canceled, running both the wake/pause detector and
// the eventbus lifecycle logger.
func (m *ConnMonitor) Run(ctx context.Context) {
	if m == nil {
		return
	}
	var wg sync.WaitGroup
	if m.node != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.runBusMonitor(ctx)
		}()
	}
	m.runWakeLoop(ctx)
	wg.Wait()
}

func (m *ConnMonitor) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *ConnMonitor) runWakeLoop(ctx context.Context) {
	tick := m.TickInterval
	if tick <= 0 {
		tick = defaultWakeTick
	}
	threshold := m.JumpThreshold
	if threshold <= 0 {
		threshold = defaultWakeJumpThreshold
	}
	cooldown := m.Cooldown
	if cooldown < 0 {
		cooldown = 0
	}

	prevWall := m.now().Round(0)
	var lastTrigger time.Time
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cur := m.now()
			curWall := cur.Round(0)
			wallElapsed := curWall.Sub(prevWall)
			prevWall = curWall

			// Trigger on forward wall-clock jumps exceeding tick + threshold.
			// This catches both hypervisor/OS suspend (monotonic paused, wall
			// jumped) and process/cgroup freeze (both monotonic and wall jumped),
			// while ignoring backward NTP steps.
			if wallElapsed < tick+threshold {
				continue
			}
			if !lastTrigger.IsZero() && cooldown > 0 && cur.Sub(lastTrigger) < cooldown {
				continue
			}
			lastTrigger = cur
			m.recordWake(curWall.UTC(), wallElapsed)
			if m.OnWake != nil {
				m.OnWake(wallElapsed)
			}
		}
	}
}

func (m *ConnMonitor) recordWake(at time.Time, slept time.Duration) {
	m.mu.Lock()
	m.refreshes++
	m.lastWakeAt = at
	m.lastWakeSlept = slept
	m.mu.Unlock()
}

func (m *ConnMonitor) refreshMeshOnWake(slept time.Duration) {
	m.logger.Info("wake or pause detected; refreshing mesh connections",
		"zone", m.zone,
		"slept", slept.Round(time.Second).String(),
	)

	// 1. Close tracked host-network control sockets immediately so controlclient
	// re-establishes /machine/map in ~10ms instead of waiting up to 120s for the
	// monotonic map-poll watchdog timer.
	if m.tracker != nil {
		if closed := m.tracker.CloseActive(); closed > 0 {
			m.logger.Info("closed stale control connections after wake",
				"zone", m.zone,
				"closed", closed,
			)
		}
	}

	if m.node == nil {
		return
	}
	sys := m.node.Sys()
	if sys == nil {
		return
	}

	// 2. Nudge netmon to refresh cached interface state.
	var defaultIfIPs []netip.Prefix
	if nm, ok := sys.NetMon.GetOK(); ok && nm != nil {
		nm.InjectEvent()
		if st := nm.InterfaceState(); st != nil && st.DefaultRouteInterface != "" {
			defaultIfIPs = st.InterfaceIPs[st.DefaultRouteInterface]
		}
	}

	// 3. Rebind UDP sockets and probe/reconnect DERP relays. magicsock.Rebind()
	// pings every active DERP with a 3s timeout (closing & reconnecting dead
	// relays immediately while leaving live relays untouched), EXCEPT when no
	// default-route interface IPs are reported (some containers/sandboxes), in
	// which case Rebind skips maybeCloseDERPsOnRebind and we break DERP conns
	// directly so stale relay sockets never linger.
	if mc, ok := sys.MagicSock.GetOK(); ok && mc != nil {
		mc.Rebind()
		if len(defaultIfIPs) == 0 {
			if err := mc.DebugBreakDERPConns(); err != nil {
				m.logger.Warn("failed to reset relay connections after wake", "zone", m.zone, "err", err)
			}
		}
		mc.ReSTUN("wake-time-jump")
	}
}

func (m *ConnMonitor) runBusMonitor(ctx context.Context) {
	// Wait until tsnet.Start() initializes tsd.System and its eventbus.
	var bus *eventbus.Bus
	waitTicker := time.NewTicker(100 * time.Millisecond)
	for bus == nil {
		if sys := m.node.Sys(); sys != nil {
			if b, ok := sys.Bus.GetOK(); ok && b != nil {
				bus = b
				break
			}
		}
		select {
		case <-ctx.Done():
			waitTicker.Stop()
			return
		case <-waitTicker.C:
		}
	}
	waitTicker.Stop()

	ec := bus.Client("hogman-lifecycle")
	defer ec.Close()

	derpSub := eventbus.Subscribe[magicsock.HomeDERPChanged](ec)
	healthSub := eventbus.Subscribe[health.Change](ec)

	unhealthySince := make(map[health.WarnableCode]time.Time)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ec.Done():
			return
		case ev := <-derpSub.Events():
			if ev.Old == 0 {
				m.logger.Info("home relay selected", "zone", m.zone, "derp_region", int(ev.New))
			} else if ev.Old != ev.New {
				m.logger.Info("home relay changed", "zone", m.zone, "old_derp", int(ev.Old), "new_derp", int(ev.New))
			}
		case ev := <-healthSub.Events():
			if !ev.WarnableChanged || ev.Warnable == nil {
				continue
			}
			code := ev.Warnable.Code
			if !isConnectivityWarnable(code) {
				continue
			}
			if ev.UnhealthyState != nil {
				if _, already := unhealthySince[code]; !already {
					unhealthySince[code] = m.now().UTC()
					m.logger.Warn("mesh connectivity degraded",
						"zone", m.zone,
						"code", string(code),
						"detail", sanitizeLogLine(ev.UnhealthyState.Text),
					)
				}
			} else if since, was := unhealthySince[code]; was {
				delete(unhealthySince, code)
				m.logger.Info("mesh connectivity recovered",
					"zone", m.zone,
					"code", string(code),
					"down_for", m.now().UTC().Sub(since).Round(time.Millisecond).String(),
				)
			}
		}
	}
}

func isConnectivityWarnable(code health.WarnableCode) bool {
	switch code {
	case tsconst.HealthWarnableNotInMapPoll,
		tsconst.HealthWarnableNoDERPHome,
		tsconst.HealthWarnableNoDERPConnection,
		tsconst.HealthWarnableNetworkStatus:
		return true
	default:
		return false
	}
}

// lifecycleLogFilter returns a tsnet.Logf callback that logs only curated,
// secret-free DERP and control-plane reconnect/disconnect milestones into
// agent.log / share.log, suppressing noisy chatter and burst duplicates.
func lifecycleLogFilter(zone string, logger *slog.Logger) func(string, ...any) {
	if logger == nil {
		return func(string, ...any) {}
	}
	var (
		mu       sync.Mutex
		lastMsg  string
		lastTime time.Time
	)
	return func(format string, args ...any) {
		msg, ok := formatLifecycleLogMessage(sanitizeLogLine(fmt.Sprintf(format, args...)))
		if !ok {
			return
		}
		now := time.Now()
		mu.Lock()
		if msg == lastMsg && now.Sub(lastTime) < 5*time.Second {
			mu.Unlock()
			return
		}
		lastMsg = msg
		lastTime = now
		mu.Unlock()
		logger.Info("mesh event", "zone", zone, "msg", msg)
	}
}

func formatLifecycleLogMessage(msg string) (string, bool) {
	switch {
	case strings.Contains(msg, "magicsock: derp-") && strings.Contains(msg, "connected"):
		return msg, true
	case strings.Contains(msg, "magicsock: closing connection to derp-"):
		return msg, true
	case strings.Contains(msg, "post-rebind ping of DERP"):
		return msg, true
	case strings.Contains(msg, "map response long-poll timed out"):
		return msg, true
	case strings.Contains(msg, "TKA sync error:"):
		return sanitizeTKASyncError(msg), true
	case strings.Contains(msg, "LinkChange: all links down"):
		// Omit raw interfaces.State so local host IPs are not written to logs.
		return "all network links down", true
	case strings.Contains(msg, "LinkChange: major"):
		// Omit raw interfaces.State so local host IPs are not written to logs.
		return "major network link change detected (rebinding)", true
	default:
		return "", false
	}
}

var (
	tkaStatusBodyRE = regexp.MustCompile(`(request returned \(\d{3}\)):.*$`)
	tkaRawURLRE     = regexp.MustCompile(`https?://[^\s"'<>]+`)
	tkaSecretTokRE  = regexp.MustCompile(`(?i)\b(?:hskey-|hmp_|hmo_|tskey-|bearer\s+)\S+`)
)

// sanitizeTKASyncError preserves the upstream TKA sync stage, HTTP status code,
// and transport error class while stripping untrusted HTTP response bodies,
// URL credentials/query/fragment components, and token-like substrings.
func sanitizeTKASyncError(msg string) string {
	idx := strings.Index(msg, "TKA sync error:")
	if idx >= 0 {
		msg = msg[idx:]
	}
	msg = tkaStatusBodyRE.ReplaceAllString(msg, "$1")
	msg = tkaRawURLRE.ReplaceAllStringFunc(msg, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return "<redacted-url>"
		}
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		u.RawFragment = ""
		return u.String()
	})
	msg = tkaSecretTokRE.ReplaceAllString(msg, "<redacted>")
	msg = sanitizeLogLine(msg)
	const maxSanitizedBytes = 512
	if len(msg) > maxSanitizedBytes {
		return fmt.Sprintf("TKA sync error: <message omitted: %d bytes after sanitizing>", len(msg))
	}
	return msg
}

func sanitizeLogLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
