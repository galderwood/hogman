package agent

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestLoopbackProxyEnforcesSameUserPeerAuthAcrossAllEndpoints(t *testing.T) {
	t.Parallel()

	zone := "demo.pens.example.test"
	var (
		verifyCalls atomic.Int32
		rejectPeer  atomic.Bool
		dialCalls   atomic.Int32
	)

	a := New(&state.AgentConfig{Zone: zone}, nil)
	a.DialMesh = func(_ context.Context, _, _ string) (net.Conn, error) {
		dialCalls.Add(1)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	a.VerifyLocalDashboardPeer = func(remoteAddr, localAddr net.Addr) error {
		verifyCalls.Add(1)
		if remoteAddr == nil || localAddr == nil {
			return errors.New("nil peer addr")
		}
		if rejectPeer.Load() {
			return errors.New("different local OS user")
		}
		return nil
	}

	srv := httptest.NewUnstartedServer(a)
	srv.Config.ConnContext = a.ProxyConnContext()
	srv.Start()
	defer srv.Close()
	a.Cfg.ProxyAddr = srv.Listener.Addr().String()

	// 1. When peer verification fails, ALL proxy endpoints MUST fail closed 403
	// before dispatching CONNECT, forward, /proxy.pac, /open, or /status.
	rejectPeer.Store(true)

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"connect", "CONNECT home." + zone + ":443 HTTP/1.1\r\nHost: home." + zone + ":443\r\n\r\n"},
		{"forward", "GET http://home." + zone + "/ HTTP/1.1\r\nHost: home." + zone + "\r\n\r\n"},
		{"pac", "GET /proxy.pac HTTP/1.1\r\nHost: " + a.Cfg.ProxyAddr + "\r\n\r\n"},
		{"open", "GET /open HTTP/1.1\r\nHost: " + a.Cfg.ProxyAddr + "\r\n\r\n"},
		{"status", "GET /status HTTP/1.1\r\nHost: " + a.Cfg.ProxyAddr + "\r\n\r\n"},
	} {
		t.Run("reject-"+tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", a.Cfg.ProxyAddr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer conn.Close()
			if _, err := io.WriteString(conn, tc.raw); err != nil {
				t.Fatalf("write request: %v", err)
			}
			br := bufio.NewReader(conn)
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read status line: %v", err)
			}
			if !strings.Contains(line, "403 Forbidden") {
				t.Fatalf("%s status = %q, want 403 Forbidden", tc.name, line)
			}
		})
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("DialMesh called %d times for rejected peer, want 0", dialCalls.Load())
	}

	// 2. When peer verification passes, ProxyConnContext verifies ONCE per
	// accepted TCP connection even across multiple keep-alive HTTP requests.
	rejectPeer.Store(false)
	verifyCalls.Store(0)

	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        1,
			MaxIdleConnsPerHost: 1,
		},
	}
	defer client.CloseIdleConnections()

	for i := 0; i < 4; i++ {
		resp, err := client.Get("http://" + a.Cfg.ProxyAddr + "/proxy.pac")
		if err != nil {
			t.Fatalf("keep-alive request %d failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("keep-alive request %d status = %d, want 200", i, resp.StatusCode)
		}
	}
	if got := verifyCalls.Load(); got != 1 {
		t.Fatalf("ProxyConnContext peer verify calls across 4 keep-alive requests = %d, want 1", got)
	}
}
