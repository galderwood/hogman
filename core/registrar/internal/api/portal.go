package api

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/galderwood/hogman/core/registrar/internal/registrar"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

// ------------------------------------------------------------------- mesh --

type ctxKey struct{}

type caller struct {
	member *store.Member
	device *store.Device
}

func (c caller) actor() registrar.Actor { return registrar.Actor{Member: c.member} }

// MeshHandlerDirect is the member and admin API served directly on the
// embedded tsnet listener (https://home.<zone>/api/). Caller identity comes
// strictly from the WireGuard connection's RemoteAddr verified via tsnet WhoIs
// (node ID + node public key + IP, checked against SQLite); X-Forwarded-For
// and all other HTTP headers are ignored.
func MeshHandlerDirect(s *registrar.Service, resolvePeer func(ctx context.Context, remoteAddr string) (*registrar.PeerIdentity, error)) http.Handler {
	api := &meshAPI{svc: s, logger: s.Logger()}
	return recoverAndLog(api.logger, requireSameOriginAndJSON(s.Zone(), identifyDirect(s, resolvePeer, api.routes())))
}

// PortalHandler serves https://home.<zone> directly inside the registrar:
// static assets from portalDir and /api/* via apiHandler, with strict security
// headers.
func PortalHandler(zone, portalDir string, apiHandler http.Handler) http.Handler {
	return PortalHandlerWithBundle(zone, portalDir, "", apiHandler, nil)
}

// PortalHandlerWithBundle serves https://home.<zone> with an optional
// live-swappable web bundle directory (bundleDir, e.g. /srv/web/current/portal)
// that takes precedence over the rootfs fallback (portalDir) with strict
// single-symlink confinement, root-ownership/mode enforcement, and loud Error
// fallback logging.
func PortalHandlerWithBundle(zone, portalDir, bundleDir string, apiHandler http.Handler, logger *slog.Logger) http.Handler {
	return portalHandlerWithOwner(zone, portalDir, bundleDir, 0, apiHandler, logger)
}

func portalHandlerWithOwner(zone, portalDir, bundleDir string, expectedOwnerUID uint32, apiHandler http.Handler, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	wantHost := "home." + strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	fileSrv := newPortalFileServerWithOwner(portalDir, bundleDir, expectedOwnerUID, logger)
	return recoverAndLog(logger, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqHost := strings.ToLower(strings.TrimSpace(r.Host))
		if h, _, err := net.SplitHostPort(reqHost); err == nil {
			reqHost = h
		}
		if wantHost != "home." && reqHost != wantHost {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Origin-Agent-Cluster", "?1")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiHandler.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		fileSrv.ServeHTTP(w, r)
	}))
}

type noDirListingFS struct{ fs http.FileSystem }

func (n noDirListingFS) Open(name string) (http.File, error) {
	f, err := n.fs.Open(name)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if fi.IsDir() {
		idx, err := n.fs.Open(strings.TrimSuffix(name, "/") + "/index.html")
		if err != nil {
			_ = f.Close()
			return nil, os.ErrNotExist
		}
		_ = idx.Close()
	}
	return f, nil
}
