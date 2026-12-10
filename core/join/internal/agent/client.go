package agent

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// PickLocalAddr chooses a random port outside the OS ephemeral range
// (17000-26999), scanning forward if that port is in use, so remote web pages
// cannot predict a pen's loopback proxy port from its zone name.
func PickLocalAddr(_ string) (string, error) {
	const basePort = state.PortMin
	const span = state.PortMax - state.PortMin + 1
	var rb [4]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return "", fmt.Errorf("pick local port: %w", err)
	}
	start := int(binary.BigEndian.Uint32(rb[:]) % span)
	for i := 0; i < span; i++ {
		port := basePort + (start+i)%span
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		_ = l.Close()
		return l.Addr().String(), nil
	}
	return "", fmt.Errorf("no free local port in %d-%d", basePort, basePort+span-1)
}

// PickPACHost picks the best pen agent to serve the combined /proxy.pac URL,
// preferring an up agent, then any non-deleted verified responding agent, then
// any non-deleted entry, then remaining[0].
func PickPACHost(remaining []*state.AgentConfig) *state.AgentConfig {
	if len(remaining) == 0 {
		return nil
	}
	for _, p := range remaining {
		if st, err := State(p); err == nil && st.Up && !st.Deleted {
			return p
		}
	}
	for _, p := range remaining {
		if st, err := State(p); err == nil && !st.Deleted {
			return p
		}
	}
	for _, p := range remaining {
		if _, err := State(p); err != nil {
			return p
		}
	}
	return remaining[0]
}

// HasLegacyPenBinary reports whether dir still holds a legacy per-pen hogman-join copy.
func HasLegacyPenBinary(dir string) bool {
	p := filepath.Join(dir, state.LegacyBinaryName(runtime.GOOS))
	_, err := os.Stat(p)
	return err == nil
}

// CurrentHealthy reports whether the pen's agent is already up, passes HMAC
// status verification, and is NOT accompanied by a legacy per-pen hogman-join
// copy that still needs replacing.
func CurrentHealthy(dir string, c *state.AgentConfig) bool {
	if c == nil || HasLegacyPenBinary(dir) {
		return false
	}
	st, err := StateInDir(dir, c)
	return err == nil && st.Up
}

// ErrWaitTimeout is wrapped by WaitUpCtx when the deadline elapses before the
// pen agent comes online (distinguishing slow reconnects from fatal start errors).
var ErrWaitTimeout = errors.New("timed out waiting for pen connection")

// WaitUp polls the agent's authenticated /status endpoint until it reports Up
// or fails with a JoinError or timeout.
func WaitUp(c *state.AgentConfig, d time.Duration) (*Status, error) {
	return WaitUpCtx(context.Background(), c, d)
}

// WaitUpCtx polls the agent's authenticated /status endpoint until it reports
// Up, fails fatally, ctx is cancelled, or d elapses.
func WaitUpCtx(ctx context.Context, c *state.AgentConfig, d time.Duration) (*Status, error) {
	return WaitUpWithProgress(ctx, c, d, nil)
}

// WaitUpWithProgress behaves like WaitUpCtx and invokes onPoll (when non-nil)
// after each status probe so interactive callers can update progress text.
func WaitUpWithProgress(ctx context.Context, c *state.AgentConfig, d time.Duration, onPoll func(*Status)) (*Status, error) {
	deadline := time.Now().Add(d)
	lastStatusErr := ""
	for {
		st, err := State(c)
		if err == nil && st.Up {
			return st, nil
		}
		if onPoll != nil {
			if err == nil {
				onPoll(st)
			} else {
				onPoll(nil)
			}
		}
		if err == nil && (st.Deleted || strings.EqualFold(strings.TrimSpace(st.State), "deleted")) {
			return nil, &JoinError{
				Msg:     fmt.Sprintf("this pen was deleted — run 'hogman leave %s' to remove it from this computer", c.Zone),
				Deleted: true,
			}
		}
		if err == nil && st.Error != "" {
			// Only abort immediately on a fatal startup error (!Enrolled, e.g.
			// rejected authkey) or an explicit NeedsLogin rejection. Once the
			// device has enrolled (st.Enrolled), "not connected to pen" is a
			// transient state while the registrar's Sync loop adds this device's
			// IP to Headscale's ACL policy.
			if !st.Enrolled || st.NeedsLogin {
				return nil, &JoinError{
					Msg:        fmt.Sprintf("could not join the pen: %s", st.Error),
					NeedsLogin: st.NeedsLogin,
				}
			}
			lastStatusErr = st.Error
		}
		if err := ctx.Err(); err != nil {
			return nil, clierr.Errorf("cancelled before the pen connection came up (saved credentials were kept; re-run the same command to resume)")
		}
		if time.Now().After(deadline) {
			if lastStatusErr != "" {
				return nil, clierr.WrapErrorf(ErrWaitTimeout, "enrolled on %s, but the pen connection did not come up within %s (last status: %s).\n  Saved credentials were kept so this device is not orphaned; re-run hogman to retry, or run 'hogman leave %s' to remove it.\n  Log: %s", c.Zone, d, lastStatusErr, c.Zone, filepath.Join(state.StateDir(c.Zone), "agent.log"))
			}
			return nil, clierr.WrapErrorf(ErrWaitTimeout, "the pen connection did not come up within %s. Log: %s", d, filepath.Join(state.StateDir(c.Zone), "agent.log"))
		}
		select {
		case <-ctx.Done():
			return nil, clierr.Errorf("cancelled before the pen connection came up (saved credentials were kept; re-run the same command to resume)")
		case <-time.After(time.Second):
		}
	}
}
