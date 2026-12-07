package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

func validateAdminSocketPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if !filepath.IsAbs(p) || p == "/" || strings.ContainsAny(p, "\x00\r\n") {
		return "", fmt.Errorf("invalid ADMIN_SOCKET %q: must be an absolute path", raw)
	}
	if filepath.Clean(p) != p {
		return "", fmt.Errorf("invalid ADMIN_SOCKET %q: must be a normalized path", raw)
	}
	return p, nil
}

// openAdminSocket opens a local 0600 Unix domain socket that accepts peer
// connections strictly from root (UID 0).
func openAdminSocket(sockPath string, logger *slog.Logger) (net.Listener, func(), error) {
	return openAdminSocketWithUID(sockPath, 0, logger)
}

// adminStatsHandler serves low-cardinality operational counters strictly on the
// local admin Unix socket. It is never mounted on the mesh or public listeners.
func adminStatsHandler(s *registrar.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != "/admin/stats" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Stats().Snapshot(s.Clock()))
	})
}

func newAdminHTTPServer(s *registrar.Service) *http.Server {
	return &http.Server{
		Handler:           adminStatsHandler(s),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
}

// startAdminStatsServer wires the optional ADMIN_SOCKET listener used by serve().
// In production allowedUID is 0 (root only).
func startAdminStatsServer(sockPath string, allowedUID uint32, s *registrar.Service, logger *slog.Logger) (*http.Server, func(), <-chan error, error) {
	p := strings.TrimSpace(sockPath)
	if p == "" {
		return nil, func() {}, nil, nil
	}
	ln, cleanup, err := openAdminSocketWithUID(p, allowedUID, logger)
	if err != nil {
		return nil, nil, nil, err
	}
	srv := newAdminHTTPServer(s)
	errCh := make(chan error, 1)
	go func() {
		if logger != nil {
			logger.Info("admin stats socket listening", "socket", p)
		}
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin stats serve: %w", err)
		}
	}()
	return srv, cleanup, errCh, nil
}
