package dashboard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
)

//go:embed web/*
var webFS embed.FS

const (
	csrfHeaderName      = "X-Hogman-CSRF"
	maxJSONBodyBytes    = 64 * 1024
	launchTokenTTL      = 5 * time.Minute
	maxAuthFailures     = 16
	maxEmbeddedSessions = 32
	embeddedSessionTTL  = 12 * time.Hour
	defaultProbeWindow  = 6 * time.Second
	maxProbeWorkers     = 8

	strictCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

// ServerMode selects the transport and session bootstrap model for Server.
type ServerMode string

const (
	// ModeLocalLoopback serves the dashboard on an ephemeral 127.0.0.1 HTTP port
	// bootstrapped with a single-use #t= fragment launch token (used by `hogman ui`).
	ModeLocalLoopback ServerMode = ""
	// ModeEmbeddedHTTPS serves the dashboard directly as an http.Handler mounted
	// inside a pen agent over HTTPS (https://my.<handle>.<zone>) without #t= URLs.
	ModeEmbeddedHTTPS ServerMode = "embedded_https"
)

type sessionPair struct {
	bearer    string
	csrf      string
	expiresAt time.Time
}

// ServerOptions configures the local unified Hogman dashboard server.
type ServerOptions struct {
	Mode          ServerMode    // ModeLocalLoopback (default "") or ModeEmbeddedHTTPS
	AllowedHostFn func() string // ModeEmbeddedHTTPS: dynamic canonical expected hostname (e.g. "my.<handle>.<zone>")
	ConfigBase    string        // directory holding joined pens (defaults to state.ConfigBase() if empty)
	DefaultPen    string        // optional pen zone or short name to select initially
	Logger        *slog.Logger  // optional; defaults to slog.Default()
	CallAgentRPC  func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error
}

// Server serves the hardened unified Hogman dashboard and proxies authenticated
// dashboard actions to local joined pen agents over their dedicated Pen Lock IPC sockets.
type Server struct {
	opts          ServerOptions
	mode          ServerMode
	allowedHostFn func() string
	configBase    string
	defaultPen    string
	logger        *slog.Logger
	callAgentRPC  func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error
	nowFn         func() time.Time
	probeTimeout  time.Duration

	mu               sync.Mutex
	started          bool
	closed           bool
	addr             string
	expectedHost     string
	port             int
	launchToken      string
	launchExpiresAt  time.Time
	authFailures     int
	bearerToken      string
	csrfToken        string
	embeddedSessions []sessionPair
	listener         net.Listener
	httpSrv          *http.Server
	serveDone        chan struct{}
	stopWatch        chan struct{}

	mux     *http.ServeMux
	handler http.Handler
}

// PenSummary describes one joined pen returned by GET /api/pens.
type PenSummary struct {
	Zone              string `json:"zone"`
	ShortName         string `json:"short_name"`
	ProxyAddr         string `json:"proxy_addr"`
	DashboardURL      string `json:"dashboard_url,omitempty"`
	Running           bool   `json:"running"`
	SupportsDashboard bool   `json:"supports_dashboard"`
	PendingCount      int    `json:"pending_count"`
	Error             string `json:"error,omitempty"`
}

// PensResponse is returned by GET /api/pens.
type PensResponse struct {
	DefaultPen string       `json:"default_pen"`
	Pens       []PenSummary `json:"pens"`
}

type authExchangeRequest struct {
	Token string `json:"token"`
}

type authExchangeResponse struct {
	BearerToken string `json:"bearer_token"`
	CSRFToken   string `json:"csrf_token"`
	Mode        string `json:"mode,omitempty"`
}

type errorResponse struct {
	OK           bool   `json:"ok"`
	Error        string `json:"error"`
	Code         string `json:"code,omitempty"`
	ConfirmToken string `json:"confirm_token,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

type approveMachineRequest struct {
	NodePubKeyHex          string `json:"node_pubkey_hex"`
	MemberUID              string `json:"member_uid,omitempty"`
	Handle                 string `json:"handle,omitempty"`
	Kind                   string `json:"kind,omitempty"`
	VerifiedSAS            string `json:"verified_sas"`
	ConsoleFQDN            string `json:"console_fqdn,omitempty"`
	ConsoleShortName       string `json:"console_short_name,omitempty"`
	VerifiedConsoleSiteSAS string `json:"verified_console_site_sas,omitempty"`
	DisplayName            string `json:"display_name,omitempty"`
}

type rejectNodeRequest struct {
	NodePubKeyHex string `json:"node_pubkey_hex"`
	DeviceID      int64  `json:"device_id,omitempty"`
}

type approveSiteRequest struct {
	FQDN            string `json:"fqdn"`
	ServerTarget    string `json:"server_target,omitempty"`
	VerifiedSiteSAS string `json:"verified_site_sas"`
}

type renameSiteRequest struct {
	ShortName string `json:"short_name"`
	Note      string `json:"note"`
}

type removeSiteRequest struct {
	ShortName      string `json:"short_name,omitempty"`
	FQDN           string `json:"fqdn,omitempty"`
	RemoveDeviceID *int64 `json:"remove_device_id,omitempty"`
}

type removeDeviceRequest struct {
	DeviceID int64 `json:"device_id"`
}

type penDeleteRequest struct {
	Confirm string `json:"confirm"`
}

type inviteRequest struct {
	Handle string `json:"handle"`
	Role   string `json:"role,omitempty"`
}

type kickRequest struct {
	Handle string `json:"handle"`
	Reason string `json:"reason,omitempty"`
}

type machineOverviewRequest struct {
	ConsoleFQDN string `json:"console_fqdn"`
	All         bool   `json:"all,omitempty"`
}

type machineFoldersRequest struct {
	ConsoleFQDN string `json:"console_fqdn"`
	Path        string `json:"path,omitempty"`
}

type machineShareRequest struct {
	ConsoleFQDN            string `json:"console_fqdn"`
	Name                   string `json:"name,omitempty"`
	TargetType             string `json:"target_type,omitempty"`
	Target                 string `json:"target"`
	Note                   string `json:"note,omitempty"`
	Private                bool   `json:"private,omitempty"`
	Unlisted               bool   `json:"unlisted,omitempty"`
	PenOnly                bool   `json:"pen_only,omitempty"`
	IdentityHeaders        bool   `json:"identity_headers,omitempty"`
	ConfirmDangerousTarget string `json:"confirm_dangerous_target,omitempty"`
}

type machineStopShareRequest struct {
	ConsoleFQDN string `json:"console_fqdn"`
	Pen         string `json:"pen,omitempty"`
	Zone        string `json:"zone,omitempty"`
	FQDN        string `json:"fqdn"`
	Name        string `json:"name,omitempty"`
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NewServer constructs a hardened Hogman dashboard server.
// In ModeEmbeddedHTTPS, the returned Server's Handler() is immediately ready to
// serve without calling Start().
func NewServer(opts ServerOptions) (*Server, error) {
	switch opts.Mode {
	case ModeLocalLoopback, ModeEmbeddedHTTPS:
	default:
		return nil, fmt.Errorf("dashboard: unsupported server mode %q", opts.Mode)
	}
	configBase := strings.TrimSpace(opts.ConfigBase)
	if configBase == "" {
		configBase = state.ConfigBase()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	rpcFn := opts.CallAgentRPC
	if rpcFn == nil {
		rpcFn = agent.CallPenLockRPC
	}

	nowFn := time.Now
	var (
		launchTok       string
		launchExpiresAt time.Time
	)
	if opts.Mode == ModeLocalLoopback {
		var err error
		launchTok, err = randomHex(32)
		if err != nil {
			return nil, fmt.Errorf("dashboard: generate launch token: %w", err)
		}
		launchExpiresAt = nowFn().Add(launchTokenTTL)
	}

	s := &Server{
		opts:            opts,
		mode:            opts.Mode,
		allowedHostFn:   opts.AllowedHostFn,
		configBase:      configBase,
		defaultPen:      strings.TrimSpace(opts.DefaultPen),
		logger:          logger,
		callAgentRPC:    rpcFn,
		nowFn:           nowFn,
		probeTimeout:    defaultProbeWindow,
		launchToken:     launchTok,
		launchExpiresAt: launchExpiresAt,
	}
	s.mux = s.routes()
	s.handler = s.wrapSecurity(s.mux)
	return s, nil
}

// Start binds an ephemeral IPv4 loopback port (127.0.0.1:0) and starts serving
// the dashboard in the background. Only supported in ModeLocalLoopback.
func (s *Server) Start(ctx context.Context) error {
	if s == nil {
		return errors.New("dashboard: nil server")
	}
	if s.mode == ModeEmbeddedHTTPS {
		return errors.New("dashboard: Start is only supported in ModeLocalLoopback")
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("dashboard: server is closed")
	}
	if s.started {
		s.mu.Unlock()
		return errors.New("dashboard: server already started")
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("dashboard: listen 127.0.0.1:0: %w", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port <= 0 {
		_ = ln.Close()
		s.mu.Unlock()
		return errors.New("dashboard: failed to determine bound loopback port")
	}

	addr := fmt.Sprintf("127.0.0.1:%d", tcpAddr.Port)
	httpSrv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	serveDone := make(chan struct{})
	stopWatch := make(chan struct{})

	s.listener = ln
	s.httpSrv = httpSrv
	s.port = tcpAddr.Port
	s.addr = addr
	s.expectedHost = addr
	s.serveDone = serveDone
	s.stopWatch = stopWatch
	s.started = true
	if s.launchToken != "" {
		s.launchExpiresAt = s.nowFn().Add(launchTokenTTL)
	}
	s.mu.Unlock()

	go func() {
		defer close(serveDone)
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Warn("dashboard loopback server stopped", "err", err)
		}
	}()

	if ctx != nil && ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = s.Close()
			case <-stopWatch:
			}
		}()
	}

	return nil
}

// LaunchURL returns the single-use loopback browser launch URL carrying the
// fragment launch token ("http://127.0.0.1:<port>/#t=<64hex>"). Returns ""
// before Start, after Close, or once the single-use token has been consumed.
func (s *Server) LaunchURL() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	addr := s.addr
	tok := s.launchToken
	s.mu.Unlock()
	if addr == "" || tok == "" {
		return ""
	}
	return fmt.Sprintf("http://%s/#t=%s", addr, tok)
}

// Addr returns the bound loopback address ("127.0.0.1:<port>") after Start, or "".
func (s *Server) Addr() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Handler returns the hardened HTTP handler for direct HTTP testing.
func (s *Server) Handler() http.Handler {
	if s == nil {
		return http.NotFoundHandler()
	}
	return s.handler
}

// Close shuts down the dashboard listener and wipes in-memory session tokens
// idempotently.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.launchToken = ""
	s.bearerToken = ""
	s.csrfToken = ""
	clear(s.embeddedSessions)
	s.embeddedSessions = nil
	httpSrv := s.httpSrv
	ln := s.listener
	serveDone := s.serveDone
	stopWatch := s.stopWatch
	s.mu.Unlock()

	if stopWatch != nil {
		close(stopWatch)
	}
	var err error
	if httpSrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = httpSrv.Shutdown(shutCtx)
		cancel()
		if err != nil {
			_ = httpSrv.Close()
		}
	}
	if ln != nil {
		_ = ln.Close()
	}
	if serveDone != nil {
		<-serveDone
	}
	return err
}

func (s *Server) routes() *http.ServeMux {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		panic(err)
	}
	staticFiles := http.FileServer(http.FS(sub))

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth", s.handleAuthExchange)
	mux.HandleFunc("GET /api/pens", s.requireAPI(false, s.handleListPens))
	mux.HandleFunc("GET /api/pens/{zone}/overview", s.requireAPI(false, s.handlePenOverview))
	mux.HandleFunc("POST /api/pens/{zone}/connect-code", s.requireAPI(true, s.handleConnectCode))
	mux.HandleFunc("POST /api/pens/{zone}/approve-machine", s.requireAPI(true, s.handleApproveMachine))
	mux.HandleFunc("POST /api/pens/{zone}/reject-node", s.requireAPI(true, s.handleRejectNode))
	mux.HandleFunc("POST /api/pens/{zone}/approve-site", s.requireAPI(true, s.handleApproveSite))
	mux.HandleFunc("POST /api/pens/{zone}/rename-site", s.requireAPI(true, s.handleRenameSite))
	mux.HandleFunc("POST /api/pens/{zone}/remove-site", s.requireAPI(true, s.handleRemoveSite))
	mux.HandleFunc("POST /api/pens/{zone}/remove-device", s.requireAPI(true, s.handleRemoveDevice))
	mux.HandleFunc("POST /api/pens/{zone}/add-device", s.requireAPI(true, s.handleAddDevice))
	mux.HandleFunc("POST /api/pens/{zone}/billing/renew", s.requireAPI(true, s.handleBillingRenew))
	mux.HandleFunc("POST /api/pens/{zone}/pen/delete", s.requireAPI(true, s.handlePenDelete))
	mux.HandleFunc("GET /api/pens/{zone}/audit", s.requireAPI(false, s.handleAudit))
	mux.HandleFunc("POST /api/pens/{zone}/invite", s.requireAPI(true, s.handleInvite))
	mux.HandleFunc("POST /api/pens/{zone}/kick", s.requireAPI(true, s.handleKick))
	mux.HandleFunc("POST /api/pens/{zone}/machine/overview", s.requireAPI(true, s.handleMachineOverview))
	mux.HandleFunc("POST /api/pens/{zone}/machine/folders", s.requireAPI(true, s.handleMachineFolders))
	mux.HandleFunc("POST /api/pens/{zone}/machine/share", s.requireAPI(true, s.handleMachineShare))
	mux.HandleFunc("POST /api/pens/{zone}/machine/stop-share", s.requireAPI(true, s.handleMachineStopShare))
	mux.HandleFunc("GET /api/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, errorResponse{OK: false, Error: "not found"})
	})
	mux.Handle("GET /", staticFiles)
	return mux
}

func applyStrictSecurityHeaders(h http.Header, mode ServerMode) {
	h.Set("Content-Security-Policy", strictCSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Origin-Agent-Cluster", "?1")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	if mode == ModeEmbeddedHTTPS {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	} else {
		h.Del("Strict-Transport-Security")
	}
	for k := range h {
		if strings.EqualFold(k, "set-cookie") || strings.EqualFold(k, "set-cookie2") {
			delete(h, k)
		}
	}
}

// securityResponseWriter enforces strict security headers on every response
// (including 404/403/405/500 responses where net/http helpers might otherwise
// clear Cache-Control) and guarantees Set-Cookie is never emitted.
type securityResponseWriter struct {
	http.ResponseWriter
	mode        ServerMode
	wroteHeader bool
}

func (w *securityResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		applyStrictSecurityHeaders(w.Header(), w.mode)
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *securityResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *securityResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func hasUnsafeAPIPath(r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		return false
	}
	if strings.Contains(r.URL.Path, "..") || strings.ContainsAny(r.URL.Path, "\\\x00") {
		return true
	}
	esc := strings.ToLower(r.URL.EscapedPath())
	if strings.Contains(esc, "..") || strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c") || strings.Contains(esc, "%00") {
		return true
	}
	return false
}

func (s *Server) allowedEmbeddedHost() string {
	if s.allowedHostFn == nil {
		return ""
	}
	raw := strings.TrimSpace(s.allowedHostFn())
	if raw == "" {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(raw, "."))
	if host == "" || strings.ContainsAny(host, " \t\r\n/:@*?\\#[]") || net.ParseIP(host) != nil || !link.ValidPublicDNSName(host) {
		return ""
	}
	return host
}

func matchEmbeddedHost(reqHost, wantHost string) bool {
	if reqHost == "" || wantHost == "" {
		return false
	}
	lower := strings.ToLower(reqHost)
	if lower == wantHost {
		return true
	}
	if strings.HasSuffix(lower, ":443") {
		return lower[:len(lower)-len(":443")] == wantHost
	}
	return false
}

func hasJSONContentType(r *http.Request) bool {
	vals := r.Header.Values("Content-Type")
	if len(vals) != 1 {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(vals[0])
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func (s *Server) wrapSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &securityResponseWriter{ResponseWriter: w, mode: s.mode}
		applyStrictSecurityHeaders(sw.Header(), s.mode)

		if s.mode == ModeEmbeddedHTTPS {
			wantHost := s.allowedEmbeddedHost()
			if !matchEmbeddedHost(r.Host, wantHost) {
				writeForbidden(sw, r, "forbidden host")
				return
			}
		} else {
			// Strict Host verification blocks DNS rebinding and localhost:<port>.
			s.mu.Lock()
			wantHost := s.expectedHost
			s.mu.Unlock()
			if wantHost == "" || r.Host != wantHost {
				writeForbidden(sw, r, "forbidden host")
				return
			}
		}

		// Reject encoded slashes, backslashes, NUL bytes, or dot-dot traversal
		// on /api/* before ServeMux path cleaning can redirect or collapse them.
		if hasUnsafeAPIPath(r) {
			writeJSON(sw, http.StatusBadRequest, errorResponse{OK: false, Error: "invalid request path"})
			return
		}

		next.ServeHTTP(sw, r)
	})
}

func writeForbidden(w http.ResponseWriter, r *http.Request, msg string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusForbidden, errorResponse{OK: false, Error: msg})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, msg+"\n")
}

func hasSameOriginFetch(r *http.Request) bool {
	vals := r.Header.Values("Sec-Fetch-Site")
	if len(vals) != 1 {
		return false
	}
	return strings.ToLower(strings.TrimSpace(vals[0])) == "same-origin"
}

func hasExactOrigin(r *http.Request, want string) bool {
	vals := r.Header.Values("Origin")
	if len(vals) != 1 || want == "" {
		return false
	}
	return vals[0] == want
}

func (s *Server) expectedOrigin() string {
	if s.mode == ModeEmbeddedHTTPS {
		host := s.allowedEmbeddedHost()
		if host == "" {
			return ""
		}
		return "https://" + host
	}
	s.mu.Lock()
	host := s.expectedHost
	s.mu.Unlock()
	if host == "" {
		return ""
	}
	return "http://" + host
}

func (s *Server) verifyEmbeddedSession(gotBearer, gotCSRF []byte, hasCSRF bool) (bearerOK, pairOK bool) {
	now := s.nowFn()
	s.mu.Lock()
	var sessions []sessionPair
	if !s.closed && len(s.embeddedSessions) > 0 {
		// Prune expired sessions opportunistically so only live sessions are
		// eligible for authentication.
		live := s.embeddedSessions[:0]
		for _, sess := range s.embeddedSessions {
			if sess.expiresAt.IsZero() || !now.After(sess.expiresAt) {
				live = append(live, sess)
			}
		}
		clear(s.embeddedSessions[len(live):])
		s.embeddedSessions = live
		if len(live) > 0 {
			sessions = make([]sessionPair, len(live))
			copy(sessions, live)
		}
	}
	s.mu.Unlock()

	if len(sessions) == 0 || len(gotBearer) == 0 {
		return false, false
	}
	bearerMatched := 0
	pairMatched := 0
	for _, sess := range sessions {
		bOK := subtle.ConstantTimeCompare(gotBearer, []byte(sess.bearer))
		cOK := subtle.ConstantTimeCompare(gotCSRF, []byte(sess.csrf))
		bearerMatched |= bOK
		pairMatched |= (bOK & cOK)
	}
	return bearerMatched == 1, hasCSRF && pairMatched == 1
}

func (s *Server) requireAPI(isMutation bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hasSameOriginFetch(r) {
			writeJSON(w, http.StatusForbidden, errorResponse{
				OK:    false,
				Error: "cross-origin or missing Sec-Fetch-Site header blocked",
			})
			return
		}

		mut := isMutation || (r.Method != http.MethodGet && r.Method != http.MethodHead)
		if mut {
			if !hasExactOrigin(r, s.expectedOrigin()) {
				writeJSON(w, http.StatusForbidden, errorResponse{
					OK:    false,
					Error: "missing or invalid request origin",
				})
				return
			}
		}

		if s.mode == ModeEmbeddedHTTPS {
			authVals := r.Header.Values("Authorization")
			if len(authVals) != 1 || !strings.HasPrefix(authVals[0], "Bearer ") {
				writeJSON(w, http.StatusUnauthorized, errorResponse{
					OK:    false,
					Error: "unauthorized: reload this page to start a fresh session",
				})
				return
			}
			gotTok := []byte(authVals[0][len("Bearer "):])
			csrfVals := r.Header.Values(csrfHeaderName)
			var gotCSRF []byte
			hasCSRF := len(csrfVals) == 1
			if hasCSRF {
				gotCSRF = []byte(csrfVals[0])
			}
			bearerOK, pairOK := s.verifyEmbeddedSession(gotTok, gotCSRF, hasCSRF)
			if !bearerOK {
				writeJSON(w, http.StatusUnauthorized, errorResponse{
					OK:    false,
					Error: "unauthorized: reload this page to start a fresh session",
				})
				return
			}
			if !pairOK {
				writeJSON(w, http.StatusForbidden, errorResponse{
					OK:    false,
					Error: "missing or invalid CSRF token",
				})
				return
			}
			h(w, r)
			return
		}

		s.mu.Lock()
		wantBearer := s.bearerToken
		wantCSRF := s.csrfToken
		s.mu.Unlock()

		authVals := r.Header.Values("Authorization")
		if len(authVals) != 1 || !strings.HasPrefix(authVals[0], "Bearer ") || wantBearer == "" {
			writeJSON(w, http.StatusUnauthorized, errorResponse{
				OK:    false,
				Error: "unauthorized: open this dashboard via 'hogman ui'",
			})
			return
		}
		gotTok := authVals[0][len("Bearer "):]
		if subtle.ConstantTimeCompare([]byte(gotTok), []byte(wantBearer)) != 1 {
			writeJSON(w, http.StatusUnauthorized, errorResponse{
				OK:    false,
				Error: "unauthorized: open this dashboard via 'hogman ui'",
			})
			return
		}

		csrfVals := r.Header.Values(csrfHeaderName)
		if len(csrfVals) != 1 || wantCSRF == "" || subtle.ConstantTimeCompare([]byte(csrfVals[0]), []byte(wantCSRF)) != 1 {
			writeJSON(w, http.StatusForbidden, errorResponse{
				OK:    false,
				Error: "missing or invalid CSRF token",
			})
			return
		}

		h(w, r)
	}
}

func (s *Server) handleAuthExchange(w http.ResponseWriter, r *http.Request) {
	if !hasSameOriginFetch(r) {
		writeJSON(w, http.StatusForbidden, errorResponse{
			OK:    false,
			Error: "cross-origin or missing Sec-Fetch-Site header blocked",
		})
		return
	}
	if !hasExactOrigin(r, s.expectedOrigin()) {
		writeJSON(w, http.StatusForbidden, errorResponse{
			OK:    false,
			Error: "missing or invalid request origin",
		})
		return
	}

	if s.mode == ModeEmbeddedHTTPS {
		s.handleEmbeddedAuth(w, r)
		return
	}

	var req authExchangeRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	got := strings.TrimSpace(req.Token)
	req.Token = ""
	if got == "" {
		writeJSON(w, http.StatusUnauthorized, errorResponse{OK: false, Error: "missing launch token"})
		return
	}

	now := s.nowFn()
	s.mu.Lock()
	want := s.launchToken
	expired := want == "" || now.After(s.launchExpiresAt)
	if expired {
		s.launchToken = ""
		s.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, errorResponse{
			OK:    false,
			Error: "launch token invalid, expired, or already used; run 'hogman ui' again",
		})
		return
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		s.authFailures++
		if s.authFailures >= maxAuthFailures {
			s.launchToken = ""
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, errorResponse{
			OK:    false,
			Error: "launch token invalid, expired, or already used; run 'hogman ui' again",
		})
		return
	}

	// Single-use launch token is burned immediately upon redemption.
	s.launchToken = ""
	bearerTok, err := randomHex(32)
	if err != nil {
		s.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, errorResponse{OK: false, Error: "failed to allocate session token"})
		return
	}
	csrfTok, err := randomHex(32)
	if err != nil {
		s.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, errorResponse{OK: false, Error: "failed to allocate CSRF token"})
		return
	}
	s.bearerToken = bearerTok
	s.csrfToken = csrfTok
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, authExchangeResponse{
		BearerToken: bearerTok,
		CSRFToken:   csrfTok,
	})
}

func (s *Server) handleEmbeddedAuth(w http.ResponseWriter, r *http.Request) {
	if !hasJSONContentType(r) {
		writeJSON(w, http.StatusUnsupportedMediaType, errorResponse{
			OK:    false,
			Error: "Content-Type must be application/json",
		})
		return
	}
	var empty struct{}
	if err := decodeOptionalJSONBody(w, r, &empty); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}

	bearerTok, err := randomHex(32)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{OK: false, Error: "failed to allocate session token"})
		return
	}
	csrfTok, err := randomHex(32)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{OK: false, Error: "failed to allocate CSRF token"})
		return
	}

	now := s.nowFn()
	expiresAt := now.Add(embeddedSessionTTL)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, errorResponse{OK: false, Error: "dashboard server is closed"})
		return
	}
	// Prune expired sessions before applying the maxEmbeddedSessions cap.
	live := s.embeddedSessions[:0]
	for _, sess := range s.embeddedSessions {
		if sess.expiresAt.IsZero() || !now.After(sess.expiresAt) {
			live = append(live, sess)
		}
	}
	clear(s.embeddedSessions[len(live):])
	s.embeddedSessions = live

	newSess := sessionPair{
		bearer:    bearerTok,
		csrf:      csrfTok,
		expiresAt: expiresAt,
	}
	if len(s.embeddedSessions) >= maxEmbeddedSessions {
		copy(s.embeddedSessions, s.embeddedSessions[1:])
		s.embeddedSessions[len(s.embeddedSessions)-1] = newSess
	} else {
		s.embeddedSessions = append(s.embeddedSessions, newSess)
	}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, authExchangeResponse{
		BearerToken: bearerTok,
		CSRFToken:   csrfTok,
		Mode:        string(ModeEmbeddedHTTPS),
	})
}

func (s *Server) resolvePen(w http.ResponseWriter, r *http.Request) (state.InstalledPen, bool) {
	rawZone := strings.TrimSpace(r.PathValue("zone"))
	if rawZone == "" || strings.ContainsAny(rawZone, "/\\\x00 \t\r\n") || strings.Contains(rawZone, "..") {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "invalid pen zone"})
		return state.InstalledPen{}, false
	}
	normZone := strings.ToLower(rawZone)
	if !state.ValidPACZone(normZone) {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "invalid pen zone"})
		return state.InstalledPen{}, false
	}
	scanned := state.ScanInstalledPens(s.configBase)
	for _, p := range scanned.Pens {
		if p.Zone == normZone {
			return p, true
		}
	}
	writeJSON(w, http.StatusNotFound, errorResponse{OK: false, Error: fmt.Sprintf("pen %q is not joined on this computer", normZone)})
	return state.InstalledPen{}, false
}

func (s *Server) handleListPens(w http.ResponseWriter, r *http.Request) {
	scanned := state.ScanInstalledPens(s.configBase)
	items := make([]PenSummary, len(scanned.Pens))

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxProbeWorkers)

	for i, pen := range scanned.Pens {
		wg.Add(1)
		go func(idx int, p state.InstalledPen) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			short := link.ShortPenLabel(p.Zone)
			proxyAddr := ""
			if p.Config != nil {
				proxyAddr = p.Config.ProxyAddr
			}
			item := PenSummary{
				Zone:      p.Zone,
				ShortName: short,
				ProxyAddr: proxyAddr,
			}

			probeCtx, cancel := context.WithTimeout(r.Context(), s.probeTimeout)
			var probe overviewProbePayload
			err := s.callAgentRPC(probeCtx, p.Dir, p.Config, http.MethodGet, "/pen-lock/dashboard/overview", nil, &probe)
			cancel()

			if err == nil {
				item.Running = true
				item.SupportsDashboard = true
				item.PendingCount = probe.pendingCount()
				if fqdn := strings.TrimSpace(probe.Pen.DashboardFQDN); fqdn != "" {
					rawDashURL := "https://" + strings.ToLower(strings.TrimSuffix(fqdn, ".")) + "/"
					item.DashboardURL = validateDashboardURLForZone(rawDashURL, p.Zone)
				}
			} else {
				classifyProbeError(&item, short, err, isLoopbackProxyListening(proxyAddr))
			}
			items[idx] = item
		}(i, pen)
	}
	wg.Wait()

	defaultPen := ""
	if s.defaultPen != "" {
		for _, p := range scanned.Pens {
			loginSrv := ""
			if p.Config != nil {
				loginSrv = p.Config.LoginServer
			}
			if link.PenMatchesQuery(p.Zone, loginSrv, s.defaultPen) {
				defaultPen = p.Zone
				break
			}
		}
	}
	if defaultPen == "" && len(items) > 0 {
		for _, it := range items {
			if it.Running && it.SupportsDashboard {
				defaultPen = it.Zone
				break
			}
		}
		if defaultPen == "" {
			defaultPen = items[0].Zone
		}
	}

	writeJSON(w, http.StatusOK, PensResponse{
		DefaultPen: defaultPen,
		Pens:       items,
	})
}

// validateDashboardURLForZone strictly validates that rawURL matches
// https://my.<handle>.<exact-zone>/ with a valid lowercase RFC 1123 dashboard
// handle, no port, no query, no fragment, and no userinfo. Returns "" on any
// mismatch so callers fail closed.
func validateDashboardURLForZone(rawURL, zone string) string {
	normZone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	if normZone == "" || !state.ValidPACZone(normZone) {
		return ""
	}
	prefix := "https://my."
	suffix := "." + normZone + "/"
	if !strings.HasPrefix(rawURL, prefix) || !strings.HasSuffix(rawURL, suffix) {
		return ""
	}
	if len(rawURL) <= len(prefix)+len(suffix) {
		return ""
	}
	handle := rawURL[len(prefix) : len(rawURL)-len(suffix)]
	if !state.ValidDashboardHandle(handle) {
		return ""
	}
	canonical := prefix + handle + suffix
	if rawURL != canonical {
		return ""
	}
	return canonical
}

type overviewProbePayload struct {
	Pen struct {
		DashboardFQDN string `json:"dashboard_fqdn"`
	} `json:"pen"`
	PendingApprovals []json.RawMessage `json:"pending_approvals"`
	Machines         []struct {
		ConsoleFQDN       string `json:"console_fqdn"`
		NeedsSiteApproval bool   `json:"needs_site_approval"`
	} `json:"machines"`
	Sites []struct {
		FQDN              string `json:"fqdn"`
		Name              string `json:"name"`
		NeedsSiteApproval bool   `json:"needs_site_approval"`
	} `json:"sites"`
}

func (p overviewProbePayload) pendingCount() int {
	count := len(p.PendingApprovals)
	seenSites := make(map[string]bool)
	for _, m := range p.Machines {
		if !m.NeedsSiteApproval {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(m.ConsoleFQDN))
		if key != "" {
			if seenSites[key] {
				continue
			}
			seenSites[key] = true
		}
		count++
	}
	for _, s := range p.Sites {
		if !s.NeedsSiteApproval {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(s.FQDN))
		if key == "" {
			key = strings.ToLower(strings.TrimSpace(s.Name))
		}
		if key != "" {
			if seenSites[key] {
				continue
			}
			seenSites[key] = true
		}
		count++
	}
	return count
}

func isAgentUnreachableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return !netErr.Timeout()
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "pen lock ipc not ready") ||
		strings.Contains(lower, "could not reach running agent") ||
		strings.Contains(lower, "agent not ready") ||
		strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "connectex")
}

func isDashboardUnsupportedError(err error) bool {
	if err == nil {
		return false
	}
	var rpcErr *agent.PenLockRPCError
	if errors.As(err, &rpcErr) && rpcErr.Status == http.StatusNotFound {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(err.Error()))
	return lower == "not found" ||
		strings.Contains(lower, "404 page not found") ||
		strings.HasPrefix(lower, "404 ") ||
		strings.Contains(lower, "status 404")
}

func isLoopbackProxyListening(proxyAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(proxyAddr))
	if err != nil || (host != "127.0.0.1" && host != "::1") {
		return false
	}
	conn, err := net.DialTimeout("tcp", strings.TrimSpace(proxyAddr), 150*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func classifyProbeError(item *PenSummary, shortName string, err error, proxyListening bool) {
	if errors.Is(err, context.DeadlineExceeded) {
		item.Running = true
		item.SupportsDashboard = false
		item.Error = "Timed out contacting this pen — click Refresh to try again."
		return
	}
	if isDashboardUnsupportedError(err) {
		item.Running = true
		item.SupportsDashboard = false
		item.Error = fmt.Sprintf("This pen is running an older version of Hogman. Restart it with 'hogman start %s' or run 'hogman update' to enable the dashboard.", shortName)
		return
	}
	if isAgentUnreachableError(err) {
		if proxyListening {
			item.Running = true
			item.SupportsDashboard = false
			item.Error = fmt.Sprintf("This pen is running an older version of Hogman. Restart it with 'hogman start %s' or run 'hogman update' to enable the dashboard.", shortName)
			return
		}
		item.Running = false
		item.SupportsDashboard = false
		item.Error = fmt.Sprintf("This pen is not running right now. Start it with 'hogman start %s'.", shortName)
		return
	}
	item.Running = true
	item.SupportsDashboard = false
	item.Error = penapi.SanitizeAPIErrorMsg(err.Error())
}

func mapRPCErrorStatus(err error) int {
	if err == nil {
		return http.StatusOK
	}
	var rpcErr *agent.PenLockRPCError
	if errors.As(err, &rpcErr) && rpcErr.Status >= 400 && rpcErr.Status <= 599 {
		return rpcErr.Status
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return http.StatusGatewayTimeout
	}
	if isAgentUnreachableError(err) {
		return http.StatusServiceUnavailable
	}
	if isDashboardUnsupportedError(err) {
		return http.StatusNotImplemented
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "forbidden") ||
		strings.Contains(lower, "not an active") ||
		strings.Contains(lower, "owner signing key"):
		return http.StatusForbidden
	case strings.Contains(lower, "already exists") ||
		strings.Contains(lower, "conflict") ||
		strings.Contains(lower, "pen lock not active") ||
		strings.Contains(lower, "pen lock is not enabled"):
		return http.StatusConflict
	case strings.Contains(lower, "invalid") ||
		strings.Contains(lower, "required") ||
		strings.Contains(lower, "must be") ||
		strings.Contains(lower, "mismatch"):
		return http.StatusBadRequest
	default:
		return http.StatusBadGateway
	}
}

func (s *Server) proxyAgentJSON(w http.ResponseWriter, r *http.Request, pen state.InstalledPen, timeout time.Duration, method, rpcPath string, payload any) {
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	var raw json.RawMessage
	if err := s.callAgentRPC(ctx, pen.Dir, pen.Config, method, rpcPath, payload, &raw); err != nil {
		var rpcErr *agent.PenLockRPCError
		if errors.As(err, &rpcErr) {
			status := rpcErr.Status
			if status < 400 || status > 599 {
				status = http.StatusBadGateway
			}
			msg := penapi.SanitizeAPIErrorMsg(rpcErr.Error())
			if status == http.StatusNotFound && strings.HasPrefix(rpcPath, "/pen-lock/dashboard/") &&
				(msg == "" || strings.EqualFold(msg, "not found") || strings.Contains(strings.ToLower(msg), "404 page not found")) {
				msg = "This pen is running an older version of Hogman. Run 'hogman update' to enable the dashboard."
			}
			writeJSON(w, status, errorResponse{
				OK:           false,
				Error:        msg,
				Code:         penapi.SanitizeAPIErrorMsg(rpcErr.Code),
				ConfirmToken: penapi.SanitizeAPIErrorMsg(rpcErr.ConfirmToken),
				Reason:       penapi.SanitizeAPIErrorMsg(rpcErr.Reason),
			})
			return
		}
		msg := penapi.SanitizeAPIErrorMsg(err.Error())
		if isDashboardUnsupportedError(err) {
			msg = "This pen is running an older version of Hogman. Run 'hogman update' to enable the dashboard."
		}
		writeJSON(w, mapRPCErrorStatus(err), errorResponse{OK: false, Error: msg})
		return
	}
	writeRawJSON(w, http.StatusOK, raw)
}

func (s *Server) handlePenOverview(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	s.proxyAgentJSON(w, r, pen, 20*time.Second, http.MethodGet, "/pen-lock/dashboard/overview", nil)
}

func (s *Server) handleConnectCode(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var empty struct{}
	if err := decodeOptionalJSONBody(w, r, &empty); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/connect-code", nil)
}

func (s *Server) handleApproveMachine(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req approveMachineRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.NodePubKeyHex = strings.TrimSpace(req.NodePubKeyHex)
	req.MemberUID = strings.TrimSpace(req.MemberUID)
	req.Handle = strings.TrimSpace(req.Handle)
	req.Kind = strings.TrimSpace(req.Kind)
	req.VerifiedSAS = strings.TrimSpace(req.VerifiedSAS)
	req.ConsoleFQDN = strings.TrimSpace(req.ConsoleFQDN)
	req.ConsoleShortName = strings.TrimSpace(req.ConsoleShortName)
	req.VerifiedConsoleSiteSAS = strings.TrimSpace(req.VerifiedConsoleSiteSAS)
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	if req.NodePubKeyHex == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "node_pubkey_hex is required"})
		return
	}
	if req.VerifiedSAS == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "verified_sas is required"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 45*time.Second, http.MethodPost, "/pen-lock/dashboard/approve-machine", req)
}

func (s *Server) handleRejectNode(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req rejectNodeRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.NodePubKeyHex = strings.ToLower(strings.TrimSpace(req.NodePubKeyHex))
	if req.NodePubKeyHex == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "node_pubkey_hex is required"})
		return
	}
	if b, err := hex.DecodeString(req.NodePubKeyHex); err != nil || len(b) != 32 {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "node_pubkey_hex must be 64 hex characters"})
		return
	}
	if req.DeviceID < 0 {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "device_id must be non-negative"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/reject-node", req)
}

func (s *Server) handleApproveSite(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req approveSiteRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.FQDN = strings.TrimSpace(req.FQDN)
	req.ServerTarget = strings.TrimSpace(req.ServerTarget)
	req.VerifiedSiteSAS = strings.TrimSpace(req.VerifiedSiteSAS)
	if req.FQDN == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "fqdn is required"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/approve-site", req)
}

func (s *Server) handleRenameSite(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req renameSiteRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.ShortName = strings.TrimSpace(req.ShortName)
	req.Note = strings.TrimSpace(req.Note)
	if req.ShortName == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "short_name is required"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 20*time.Second, http.MethodPost, "/pen-lock/dashboard/rename-site", req)
}

func (s *Server) handleRemoveSite(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req removeSiteRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.ShortName = strings.TrimSpace(req.ShortName)
	req.FQDN = strings.TrimSpace(req.FQDN)
	if req.RemoveDeviceID != nil && *req.RemoveDeviceID <= 0 {
		req.RemoveDeviceID = nil
	}
	if req.ShortName == "" && req.FQDN == "" && req.RemoveDeviceID == nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "short_name, fqdn, or remove_device_id is required"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/remove-site", req)
}

func (s *Server) handleRemoveDevice(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req removeDeviceRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	if req.DeviceID <= 0 {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "device_id must be positive"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/remove-device", req)
}

func (s *Server) handleAddDevice(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var empty struct{}
	if err := decodeOptionalJSONBody(w, r, &empty); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	s.proxyAgentJSON(w, r, pen, 20*time.Second, http.MethodPost, "/pen-lock/dashboard/add-device", nil)
}

func (s *Server) handleBillingRenew(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var empty struct{}
	if err := decodeOptionalJSONBody(w, r, &empty); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	s.proxyAgentJSON(w, r, pen, 20*time.Second, http.MethodPost, "/pen-lock/dashboard/billing/renew", nil)
}

func (s *Server) handlePenDelete(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req penDeleteRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Confirm = strings.TrimSpace(req.Confirm)
	if req.Confirm == "" || utf8.RuneCountInString(req.Confirm) > 63 {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "confirm pen name is required (max 63 characters)"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 20*time.Second, http.MethodPost, "/pen-lock/dashboard/pen/delete", req)
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	s.proxyAgentJSON(w, r, pen, 20*time.Second, http.MethodGet, "/pen-lock/dashboard/audit", nil)
}

func (s *Server) handleInvite(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req inviteRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	handle := strings.ToLower(strings.TrimSpace(req.Handle))
	if handle == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "handle is required"})
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = "member"
	}
	if role != "member" && role != "admin" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "role must be member or admin"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/invite", agent.PenLockInviteReq{
		Handle: handle,
		Role:   role,
	})
}

func (s *Server) handleKick(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req kickRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	handle := strings.ToLower(strings.TrimSpace(req.Handle))
	if handle == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "handle is required"})
		return
	}
	// rpcPenLockKick decodes strictly into PenLockHandleReq (DisallowUnknownFields),
	// so only the handle field is forwarded to /pen-lock/kick.
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/kick", agent.PenLockHandleReq{
		Handle: handle,
	})
}

func validateConsoleFQDN(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if norm == "" || strings.ContainsAny(norm, " \t\r\n/:@*?\\#") || !link.ValidPublicDNSName(norm) {
		return "", errors.New("valid console_fqdn is required")
	}
	return norm, nil
}

func (s *Server) handleMachineOverview(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req machineOverviewRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	fqdn, err := validateConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.ConsoleFQDN = fqdn
	s.proxyAgentJSON(w, r, pen, 20*time.Second, http.MethodPost, "/pen-lock/dashboard/machine/overview", req)
}

func (s *Server) handleMachineFolders(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req machineFoldersRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	fqdn, err := validateConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.ConsoleFQDN = fqdn
	// Preserve req.Path verbatim so directory names with leading/trailing spaces work.
	s.proxyAgentJSON(w, r, pen, 20*time.Second, http.MethodPost, "/pen-lock/dashboard/machine/folders", req)
}

func (s *Server) handleMachineShare(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req machineShareRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	fqdn, err := validateConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.ConsoleFQDN = fqdn
	req.Name = strings.TrimSpace(req.Name)
	req.TargetType = strings.TrimSpace(req.TargetType)
	if !strings.EqualFold(req.TargetType, "folder") {
		req.Target = strings.TrimSpace(req.Target)
	}
	req.Note = strings.TrimSpace(req.Note)
	req.ConfirmDangerousTarget = strings.TrimSpace(req.ConfirmDangerousTarget)
	if strings.TrimSpace(req.Target) == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "target is required"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 45*time.Second, http.MethodPost, "/pen-lock/dashboard/machine/share", req)
}

func (s *Server) handleMachineStopShare(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req machineStopShareRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	fqdn, err := validateConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.ConsoleFQDN = fqdn
	req.FQDN = strings.TrimSpace(req.FQDN)
	req.Pen = strings.TrimSpace(req.Pen)
	req.Zone = strings.TrimSpace(req.Zone)
	req.Name = strings.TrimSpace(req.Name)
	if req.FQDN == "" && req.Name == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "fqdn is required"})
		return
	}
	if req.Pen == "" && req.Zone == "" {
		req.Pen = pen.Zone
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/machine/stop-share", req)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data in request body")
	}
	return nil
}

func decodeOptionalJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return fmt.Errorf("failed to read request body: %w", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data in request body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRawJSON(w http.ResponseWriter, status int, raw json.RawMessage) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		_, _ = w.Write([]byte("{}\n"))
		return
	}
	_, _ = w.Write(trimmed)
	_, _ = w.Write([]byte("\n"))
}
