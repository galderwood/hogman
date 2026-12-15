package console

import (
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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/galderwood/hogman/core/join/internal/hostd"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

//go:embed web/*
var webFS embed.FS

// Mode selects whether the console runs on a local ephemeral loopback port
// (`hogman ui`) or in-process inside hostd behind Pen Lock authentication.
type Mode int

const (
	ModeLocalLoopback Mode = iota
	ModeRemoteInProcess
)

// Backend abstracts the multi-pen host daemon operations exposed to the console.
type Backend interface {
	Status() hostd.DaemonStatus
	ConnectPen(ctx context.Context, req hostd.ConnectRequest) (*hostd.PenSummary, error)
	AddShare(ctx context.Context, zone string, spec hostd.ShareSpec) (*hostd.ShareAddResult, error)
	StopShare(ctx context.Context, zone, fqdn string) error
	ArmCrossPenHostProof(ctx context.Context, targetZone, nonceHex string) (string, error)
}

// Compile-time check that *hostd.Daemon implements Backend verbatim.
var _ Backend = (*hostd.Daemon)(nil)

// ParseConnectTokenFunc parses a raw setup code/link (s=... or locked-pen pen/code.<payload>)
// strictly in memory into a hostd.ConnectRequest (refusing member_seed tokens).
type ParseConnectTokenFunc func(ctx context.Context, raw string) (hostd.ConnectRequest, error)

// ServerOptions configures a local loopback or remote in-process console Server.
type ServerOptions struct {
	Backend           Backend               // required (*hostd.Daemon or test fake)
	ParseConnectToken ParseConnectTokenFunc // optional; enables POST /api/pens/connect
	ConfigBase        string
	HostsBase         string
	HomeDir           string
	Mode              Mode
	ConsoleFQDN       string // required when Mode == ModeRemoteInProcess
	Logger            *slog.Logger
}

const (
	localCSRFHeaderName  = "X-Hogman-CSRF"
	remoteCSRFHeaderName = "X-Console-CSRF"
	maxJSONBodyBytes     = 64 * 1024
	maxIPCAddrFileBytes  = 256
	launchTokenTTL       = 5 * time.Minute
	maxAuthFailures      = 16

	strictCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

	unlistedDirectoryNote = "Unlisted hides this machine from other members in the pen directory only — not secret (ACME certificates appear in public CT logs); access is enforced by Pen Lock."
)

// Server serves the authenticated local loopback or remote in-process Hogman
// machine management console.
type Server struct {
	opts        ServerOptions
	consoleFQDN string
	nowFn       func() time.Time
	discoverFn  func(ctx context.Context, exclude map[int]bool, shares []ActiveShareRef, includeAll bool) []LocalServer

	mu               sync.Mutex
	started          bool
	closed           bool
	addr             string
	expectedHost     string
	port             int
	launchToken      string
	launchExpiresAt  time.Time
	authFailures     int
	sessionToken     string
	csrfToken        string
	listener         net.Listener
	httpSrv          *http.Server
	serveDone        chan struct{}
	stopWatch        chan struct{}
	pendingApprovals map[string]PendingSiteApprovalView

	actionMu sync.Mutex
	mux      *http.ServeMux
	handler  http.Handler
}

// CallerView describes the verified Pen Lock remote console caller.
type CallerView struct {
	Handle      string `json:"handle"`
	MemberUID   string `json:"member_uid"`
	DeviceLabel string `json:"device_label,omitempty"`
	Role        string `json:"role,omitempty"`
}

// PendingSiteApprovalView describes the out-of-band Pen Lock approval required
// for a newly added share on a locked pen.
type PendingSiteApprovalView struct {
	FQDN          string `json:"fqdn"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	SiteSAS       string `json:"site_sas,omitempty"`
	ApproveCmd    string `json:"approve_cmd"`
}

// ShareView is the UI-friendly representation of an active hostd share.
type ShareView struct {
	FQDN                string                   `json:"fqdn"`
	Name                string                   `json:"name"`
	SubPen              string                   `json:"subpen,omitempty"`
	Zone                string                   `json:"zone"`
	PenShort            string                   `json:"pen_short"`
	URL                 string                   `json:"url"`
	Target              string                   `json:"target"`
	Folder              bool                     `json:"folder,omitempty"`
	Private             bool                     `json:"private,omitempty"`
	Unlisted            bool                     `json:"unlisted,omitempty"`
	PenOnly             bool                     `json:"pen_only,omitempty"`
	Note                string                   `json:"note,omitempty"`
	IdentityHeaders     bool                     `json:"identity_headers,omitempty"`
	PenLocked           bool                     `json:"pen_locked,omitempty"`
	TargetExposure      Exposure                 `json:"target_exposure,omitempty"`
	TargetPort          int                      `json:"target_port,omitempty"`
	TargetBindAddrs     []string                 `json:"target_bind_addrs,omitempty"`
	TargetLockdownTip   string                   `json:"target_lockdown_tip,omitempty"`
	PendingSiteApproval *PendingSiteApprovalView `json:"pending_site_approval,omitempty"`
}

// PenView is the UI-friendly representation of a connected hostd pen.
type PenView struct {
	Zone           string      `json:"zone"`
	ShortName      string      `json:"short_name"`
	PortalURL      string      `json:"portal_url"`
	Primary        bool        `json:"primary"`
	PenLocked      bool        `json:"pen_locked"`
	ConsoleFQDN    string      `json:"console_fqdn,omitempty"`
	ConsoleEnabled bool        `json:"console_enabled"`
	NodePubKeyHex  string      `json:"node_pubkey_hex,omitempty"`
	DeviceSAS      string      `json:"device_sas,omitempty"`
	ConsoleSiteSAS string      `json:"console_site_sas,omitempty"`
	ShareCount     int         `json:"share_count"`
	Shares         []ShareView `json:"shares,omitempty"`
}

// OverviewResponse is returned by GET /api/overview.
type OverviewResponse struct {
	Mode          string        `json:"mode"`
	Caller        *CallerView   `json:"caller,omitempty"`
	Hostname      string        `json:"hostname"`
	Platform      string        `json:"platform"`
	PrimaryPen    string        `json:"primary_pen,omitempty"`
	ConsoleFQDN   string        `json:"console_fqdn,omitempty"`
	CanConnectPen bool          `json:"can_connect_pen"`
	UnlistedNote  string        `json:"unlisted_note"`
	Shares        []ShareView   `json:"shares"`
	Servers       []LocalServer `json:"servers"`
	Pens          []PenView     `json:"pens"`
}

type authExchangeRequest struct {
	Token string `json:"token"`
}

type authExchangeResponse struct {
	Token     string `json:"token"`
	CSRFToken string `json:"csrf_token"`
	Mode      string `json:"mode"`
}

type shareCreateRequest struct {
	Zone                   string `json:"zone"`
	Name                   string `json:"name"`
	SubPen                 string `json:"subpen,omitempty"`
	Target                 string `json:"target"`
	Note                   string `json:"note"`
	Private                bool   `json:"private"`
	Unlisted               bool   `json:"unlisted"`
	PenOnly                bool   `json:"pen_only"`
	IdentityHeaders        bool   `json:"identity_headers"`
	ConfirmDangerousTarget string `json:"confirm_dangerous_target"`
}

type shareCreateResponse struct {
	OK                  bool                     `json:"ok"`
	Share               ShareView                `json:"share"`
	PendingSiteApproval *PendingSiteApprovalView `json:"pending_site_approval,omitempty"`
}

type shareStopRequest struct {
	Zone string `json:"zone"`
	FQDN string `json:"fqdn"`
	Name string `json:"name"`
}

type shareStopResponse struct {
	OK             bool   `json:"ok"`
	FQDN           string `json:"fqdn,omitempty"`
	UnshareSiteCmd string `json:"unshare_site_cmd,omitempty"`
}

type penConnectRequest struct {
	Code string `json:"code"`
}

type penHostProofRequest struct {
	Zone  string `json:"zone"`
	Nonce string `json:"nonce"`
}

type penHostProofResponse struct {
	OK                   bool   `json:"ok"`
	PrimaryZone          string `json:"primary_zone"`
	PrimaryNodePubKeyHex string `json:"primary_node_pubkey_hex"`
	TargetZone           string `json:"target_zone"`
	TargetNodePubKeyHex  string `json:"target_node_pubkey_hex"`
}

type errorResponse struct {
	OK           bool   `json:"ok"`
	Error        string `json:"error"`
	Code         string `json:"code,omitempty"`
	ConfirmToken string `json:"confirm_token,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func normalizeConsoleFQDN(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n/:@*") {
		return "", errors.New("console: valid ConsoleFQDN is required in ModeRemoteInProcess")
	}
	if strings.HasPrefix(trimmed, ".") || strings.HasSuffix(trimmed, ".") {
		return "", errors.New("console: ConsoleFQDN must not have leading or trailing dots")
	}
	norm, err := link.ValidatePenQuery(trimmed)
	if err != nil {
		return "", fmt.Errorf("console: invalid ConsoleFQDN %q: %w", raw, err)
	}
	if net.ParseIP(norm) != nil || !strings.Contains(norm, ".") {
		return "", fmt.Errorf("console: ConsoleFQDN %q must be a fully qualified DNS hostname", raw)
	}
	return norm, nil
}

// NewServer constructs a console Server for either local loopback (127.0.0.1:0)
// or remote in-process execution inside hostd behind Pen Lock authentication.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Backend == nil {
		return nil, errors.New("console: Backend is required")
	}
	if opts.Mode != ModeLocalLoopback && opts.Mode != ModeRemoteInProcess {
		return nil, fmt.Errorf("console: invalid mode %d", opts.Mode)
	}

	var consoleFQDN string
	if opts.Mode == ModeRemoteInProcess {
		var err error
		consoleFQDN, err = normalizeConsoleFQDN(opts.ConsoleFQDN)
		if err != nil {
			return nil, err
		}
	}

	if opts.ConfigBase == "" {
		opts.ConfigBase = state.ConfigBase()
	}
	if opts.HostsBase == "" {
		opts.HostsBase = state.HostsBase()
	}
	if opts.HomeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			opts.HomeDir = h
		}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	nowFn := time.Now
	var (
		launchTok string
		expiresAt time.Time
	)
	if opts.Mode == ModeLocalLoopback {
		var err error
		launchTok, err = randomHex(32)
		if err != nil {
			return nil, err
		}
		expiresAt = nowFn().Add(launchTokenTTL)
	}

	s := &Server{
		opts:             opts,
		consoleFQDN:      consoleFQDN,
		nowFn:            nowFn,
		discoverFn:       DiscoverLocalServers,
		launchToken:      launchTok,
		launchExpiresAt:  expiresAt,
		pendingApprovals: make(map[string]PendingSiteApprovalView),
	}
	s.mux = s.routes()
	s.handler = s.wrapSecurity(s.mux)
	return s, nil
}

// Start binds an ephemeral loopback port (127.0.0.1:0) and starts serving the
// local console in the background. Only valid in ModeLocalLoopback.
func (s *Server) Start(ctx context.Context) error {
	if s == nil {
		return errors.New("console: nil server")
	}
	if s.opts.Mode != ModeLocalLoopback {
		return errors.New("console: Start is only supported in ModeLocalLoopback")
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("console: server is closed")
	}
	if s.started {
		s.mu.Unlock()
		return errors.New("console: server already started")
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("console: listen 127.0.0.1:0: %w", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port <= 0 {
		_ = ln.Close()
		s.mu.Unlock()
		return errors.New("console: failed to determine bound loopback port")
	}

	addr := fmt.Sprintf("127.0.0.1:%d", tcpAddr.Port)
	httpSrv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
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
			s.opts.Logger.Warn("console loopback server stopped", "err", err)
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
// fragment launch token ("http://127.0.0.1:<port>/#t=<hex>"). Returns "" in
// ModeRemoteInProcess, before Start, or once the single-use token is consumed.
func (s *Server) LaunchURL() string {
	if s == nil || s.opts.Mode != ModeLocalLoopback {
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

// Addr returns the bound loopback address ("127.0.0.1:<port>") in
// ModeLocalLoopback after Start, or "" otherwise.
func (s *Server) Addr() string {
	if s == nil || s.opts.Mode != ModeLocalLoopback {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Handler returns the hardened HTTP handler for ModeRemoteInProcess mounting
// inside hostd.Daemon and for direct HTTP testing.
func (s *Server) Handler() http.Handler {
	if s == nil {
		return http.NotFoundHandler()
	}
	return s.handler
}

// Close shuts down the console listener and clears in-memory session tokens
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
	s.sessionToken = ""
	s.csrfToken = ""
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
	mux.HandleFunc("GET /api/overview", s.requireAPI(false, s.handleOverview))
	mux.HandleFunc("GET /api/folders", s.requireAPI(false, s.handleFolders))
	mux.HandleFunc("POST /api/shares", s.requireAPI(true, s.handleShareCreate))
	mux.HandleFunc("POST /api/shares/stop", s.requireAPI(true, s.handleShareStop))
	mux.HandleFunc("POST /api/pens/connect", s.requireAPI(true, s.handlePenConnect))
	mux.HandleFunc("POST /api/pens/host-proof", s.requireAPI(true, s.handlePenHostProof))
	mux.Handle("GET /", staticFiles)
	return mux
}

func applyStrictSecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", strictCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	for k := range h {
		if strings.EqualFold(k, "set-cookie") || strings.EqualFold(k, "set-cookie2") {
			delete(h, k)
		}
	}
}

// securityResponseWriter preserves strict security headers (notably
// Cache-Control: no-store, which net/http's FileServer otherwise deletes on
// 404 responses) and guarantees zero Set-Cookie headers are ever written.
type securityResponseWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *securityResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		applyStrictSecurityHeaders(w.Header())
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

func (s *Server) wrapSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &securityResponseWriter{ResponseWriter: w}
		applyStrictSecurityHeaders(sw.Header())

		switch s.opts.Mode {
		case ModeLocalLoopback:
			// Strict Host verification blocks DNS rebinding and localhost:<port> access.
			s.mu.Lock()
			wantHost := s.expectedHost
			s.mu.Unlock()
			if wantHost == "" || r.Host != wantHost {
				writeForbidden(sw, r, "forbidden host")
				return
			}
		case ModeRemoteInProcess:
			// Enforce Host == ConsoleFQDN (allowing optional :443 only) AND require
			// verified Pen Lock ConsoleCaller attached by hostd.WrapConsoleAuth.
			if !matchesConsoleHost(r.Host, s.consoleFQDN) {
				writeForbidden(sw, r, "forbidden host")
				return
			}
			caller, ok := hostd.ConsoleCallerFromContext(r.Context())
			if !ok || strings.TrimSpace(caller.MemberUID) == "" {
				writeForbidden(sw, r, "forbidden: Pen Lock authentication required")
				return
			}
		default:
			writeForbidden(sw, r, "forbidden")
			return
		}

		next.ServeHTTP(sw, r)
	})
}

func matchesConsoleHost(rawHost, normConsoleFQDN string) bool {
	if rawHost == "" || normConsoleFQDN == "" {
		return false
	}
	hostOnly := rawHost
	if idx := strings.IndexByte(rawHost, ':'); idx >= 0 {
		if rawHost[idx:] != ":443" {
			return false
		}
		hostOnly = rawHost[:idx]
	}
	if strings.ContainsAny(hostOnly, " \t\r\n/@*") {
		return false
	}
	return strings.EqualFold(hostOnly, normConsoleFQDN)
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
	if s.opts.Mode == ModeRemoteInProcess {
		return "https://" + s.consoleFQDN
	}
	s.mu.Lock()
	host := s.expectedHost
	s.mu.Unlock()
	if host == "" {
		return ""
	}
	return "http://" + host
}

func (s *Server) requireAPI(isMutation bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Fail-closed Sec-Fetch-Site: same-origin on EVERY GET & POST /api/*.
		if !hasSameOriginFetch(r) {
			writeJSON(w, http.StatusForbidden, errorResponse{
				OK:    false,
				Error: "cross-origin or missing Sec-Fetch-Site header blocked",
			})
			return
		}

		// Fail-closed exact Origin on EVERY POST /api/*.
		if isMutation {
			if !hasExactOrigin(r, s.expectedOrigin()) {
				writeJSON(w, http.StatusForbidden, errorResponse{
					OK:    false,
					Error: "missing or invalid request origin",
				})
				return
			}
		}

		switch s.opts.Mode {
		case ModeLocalLoopback:
			s.mu.Lock()
			wantSess := s.sessionToken
			wantCSRF := s.csrfToken
			s.mu.Unlock()

			// Require Authorization: Bearer <session-bearer> in constant time.
			authVals := r.Header.Values("Authorization")
			if len(authVals) != 1 || !strings.HasPrefix(authVals[0], "Bearer ") || wantSess == "" {
				writeJSON(w, http.StatusUnauthorized, errorResponse{
					OK:    false,
					Error: "unauthorized: open this console via 'hogman ui'",
				})
				return
			}
			gotTok := authVals[0][len("Bearer "):]
			if subtle.ConstantTimeCompare([]byte(gotTok), []byte(wantSess)) != 1 {
				writeJSON(w, http.StatusUnauthorized, errorResponse{
					OK:    false,
					Error: "unauthorized: open this console via 'hogman ui'",
				})
				return
			}

			// Require X-Hogman-CSRF: <csrf> in constant time on EVERY authenticated /api/*.
			csrfVals := r.Header.Values(localCSRFHeaderName)
			if len(csrfVals) != 1 || wantCSRF == "" || subtle.ConstantTimeCompare([]byte(csrfVals[0]), []byte(wantCSRF)) != 1 {
				writeJSON(w, http.StatusForbidden, errorResponse{
					OK:    false,
					Error: "missing or invalid CSRF token",
				})
				return
			}

		case ModeRemoteInProcess:
			// Read caller strictly from hostd.ConsoleCallerFromContext (NEVER X-Hogman-* headers).
			caller, ok := hostd.ConsoleCallerFromContext(r.Context())
			if !ok || strings.TrimSpace(caller.MemberUID) == "" {
				writeJSON(w, http.StatusForbidden, errorResponse{
					OK:    false,
					Error: "forbidden: Pen Lock authentication required",
				})
				return
			}

			// On POST /api/*, require custom non-simple X-Console-CSRF: 1 header
			// (non-X-Hogman-* so hostd's unconditional StripHogmanHeaders stays strict).
			if isMutation {
				csrfVals := r.Header.Values(remoteCSRFHeaderName)
				if len(csrfVals) != 1 || csrfVals[0] != "1" {
					writeJSON(w, http.StatusForbidden, errorResponse{
						OK:    false,
						Error: "missing or invalid X-Console-CSRF header",
					})
					return
				}
			}

		default:
			writeJSON(w, http.StatusForbidden, errorResponse{OK: false, Error: "forbidden"})
			return
		}

		h(w, r)
	}
}

func (s *Server) handleAuthExchange(w http.ResponseWriter, r *http.Request) {
	if s.opts.Mode != ModeLocalLoopback {
		writeJSON(w, http.StatusNotFound, errorResponse{OK: false, Error: "not found"})
		return
	}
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
	sessTok, err := randomHex(32)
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
	s.sessionToken = sessTok
	s.csrfToken = csrfTok
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, authExchangeResponse{
		Token:     sessTok,
		CSRFToken: csrfTok,
		Mode:      "local",
	})
}

func (s *Server) protectedDirs() []string {
	dirs := []string{s.opts.ConfigBase, s.opts.HostsBase}
	seen := make(map[string]bool, 4)
	for _, d := range dirs {
		if c := strings.TrimSpace(d); c != "" {
			seen[filepath.Clean(c)] = true
		}
	}
	// Defense-in-depth: keep legacy sibling "hogman-shares" directories
	// protected on upgraded machines so leftover standalone share state/keys
	// can never be browsed or shared via the remote console.
	for _, base := range []string{s.opts.ConfigBase, s.opts.HostsBase} {
		trimmed := strings.TrimSpace(base)
		if trimmed == "" {
			continue
		}
		parent := filepath.Dir(filepath.Clean(trimmed))
		if parent == "" || parent == "." || parent == filepath.Dir(parent) {
			continue
		}
		legacyShares := filepath.Join(parent, "hogman-shares")
		if !seen[legacyShares] {
			seen[legacyShares] = true
			dirs = append(dirs, legacyShares)
		}
	}
	return dirs
}

func (s *Server) ownInternalPorts() (map[int]bool, error) {
	blocked := make(map[int]bool)
	s.mu.Lock()
	p := s.port
	s.mu.Unlock()
	if p > 0 {
		blocked[p] = true
	}
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if hostsBase := strings.TrimSpace(s.opts.HostsBase); hostsBase != "" {
		if portNum, err := readLoopbackAddrFile(filepath.Join(filepath.Clean(hostsBase), hostd.IPCAddrFilename), true); err != nil {
			recordErr(err)
		} else if portNum > 0 {
			blocked[portNum] = true
		}
	}

	cfgBase := strings.TrimSpace(s.opts.ConfigBase)
	if cfgBase == "" {
		return blocked, firstErr
	}

	checkedDirs := make(map[string]bool)
	inspectAddrFiles := func(dir string) {
		cleanDir := filepath.Clean(dir)
		if checkedDirs[cleanDir] {
			return
		}
		checkedDirs[cleanDir] = true
		if portNum, err := readLoopbackAddrFile(filepath.Join(cleanDir, "penlock.addr"), true); err != nil {
			recordErr(err)
		} else if portNum > 0 {
			blocked[portNum] = true
		}
		if portNum, err := readLoopbackAddrFile(filepath.Join(cleanDir, "proxy.addr"), false); err != nil {
			recordErr(err)
		} else if portNum > 0 {
			blocked[portNum] = true
		}
	}

	scanned := state.ScanInstalledPens(cfgBase)
	for _, pen := range scanned.Pens {
		if pen.Config != nil && strings.TrimSpace(pen.Config.ProxyAddr) != "" {
			if portNum := parseLoopbackEndpointPort(pen.Config.ProxyAddr); portNum > 0 {
				blocked[portNum] = true
			} else {
				recordErr(fmt.Errorf("invalid proxy_addr in %s config", pen.Zone))
			}
		}
		inspectAddrFiles(pen.Dir)
	}

	// Defense in depth: also inspect <ConfigBase> and all subdirectories even if
	// config.json is absent or unreadable.
	inspectAddrFiles(cfgBase)
	entries, err := os.ReadDir(cfgBase)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			recordErr(fmt.Errorf("read config base: %w", err))
		}
		return blocked, firstErr
	}
	for _, ent := range entries {
		if !ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		inspectAddrFiles(filepath.Join(cfgBase, ent.Name()))
	}
	return blocked, firstErr
}

// readLoopbackAddrFile reads a Hogman internal endpoint file (penlock.addr,
// proxy.addr, or hostd.addr) without silent truncation: returns (0, nil) if the
// file does not exist, or a non-nil error if the file is a symlink/non-regular,
// unreadable, exceeds maxIPCAddrFileBytes, or contains an unparseable/non-loopback
// endpoint.
func readLoopbackAddrFile(path string, allowUnix bool) (int, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("stat %s: %w", filepath.Base(path), err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("refusing symlink or non-regular %s", filepath.Base(path))
	}
	if fi.Size() > maxIPCAddrFileBytes {
		return 0, fmt.Errorf("%s exceeds %d-byte limit", filepath.Base(path), maxIPCAddrFileBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", filepath.Base(path), err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxIPCAddrFileBytes+1))
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	if len(raw) > maxIPCAddrFileBytes {
		return 0, fmt.Errorf("%s exceeds %d-byte limit", filepath.Base(path), maxIPCAddrFileBytes)
	}
	endpoint := strings.TrimSpace(string(raw))
	if endpoint == "" {
		return 0, fmt.Errorf("%s is empty", filepath.Base(path))
	}
	low := strings.ToLower(endpoint)
	if strings.HasPrefix(low, "unix:") {
		if !allowUnix {
			return 0, fmt.Errorf("unexpected unix endpoint in %s", filepath.Base(path))
		}
		sock := strings.TrimSpace(endpoint[len("unix:"):])
		if sock == "" {
			return 0, fmt.Errorf("empty unix socket path in %s", filepath.Base(path))
		}
		return 0, nil
	}
	if strings.HasPrefix(low, "tcp://") {
		endpoint = endpoint[len("tcp://"):]
	} else if strings.HasPrefix(low, "tcp:") {
		endpoint = endpoint[len("tcp:"):]
	}
	port := parseLoopbackEndpointPort(endpoint)
	if port <= 0 {
		return 0, fmt.Errorf("unparseable or non-loopback endpoint in %s", filepath.Base(path))
	}
	return port, nil
}

func parseLoopbackEndpointPort(raw string) int {
	host, pStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil || !isLoopbackHostname(host) {
		return 0
	}
	n, err := strconv.Atoi(pStr)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

func (s *Server) modeString() string {
	if s.opts.Mode == ModeRemoteInProcess {
		return "remote"
	}
	return "local"
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	includeAll := r.URL.Query().Get("all") == "1"
	resp := s.collectOverview(r.Context(), includeAll)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) collectOverview(ctx context.Context, includeAll bool) OverviewResponse {
	st := s.opts.Backend.Status()

	var callerView *CallerView
	if s.opts.Mode == ModeRemoteInProcess {
		if c, ok := hostd.ConsoleCallerFromContext(ctx); ok && c != nil {
			callerView = &CallerView{
				Handle:      c.Handle,
				MemberUID:   c.MemberUID,
				DeviceLabel: c.DeviceLabel,
				Role:        c.Role,
			}
		}
	}

	activeRefs := make([]ActiveShareRef, 0)
	liveKeys := make(map[string]bool)
	for _, p := range st.Pens {
		for _, sh := range p.Shares {
			fqdn := sh.FQDN
			if fqdn == "" && sh.Name != "" && p.Zone != "" {
				fqdn = sh.Name + "." + p.Zone
			}
			activeRefs = append(activeRefs, ActiveShareRef{
				Name:   sh.Name,
				Zone:   p.Zone,
				FQDN:   fqdn,
				Target: sh.Target,
				Folder: sh.Folder,
			})
			liveKeys[pendingKey(p.Zone, fqdn)] = true
		}
	}

	excludePorts, portErr := s.ownInternalPorts()
	if portErr != nil {
		s.opts.Logger.Warn("failed to read one or more internal Hogman port files", "err", portErr)
	}
	serversAll := s.discoverFn(ctx, excludePorts, activeRefs, true)
	srvByPort := make(map[int]LocalServer, len(serversAll))
	for _, srv := range serversAll {
		srvByPort[srv.Port] = srv
	}

	var servers []LocalServer
	if includeAll {
		servers = serversAll
	} else {
		servers = make([]LocalServer, 0, len(serversAll))
		for _, srv := range serversAll {
			if !srv.SystemNoise {
				servers = append(servers, srv)
			}
		}
	}

	// Snapshot and prune any cached pending approvals for shares that no longer exist.
	s.mu.Lock()
	for k := range s.pendingApprovals {
		if !liveKeys[k] {
			delete(s.pendingApprovals, k)
		}
	}
	pendingSnap := make(map[string]PendingSiteApprovalView, len(s.pendingApprovals))
	for k, v := range s.pendingApprovals {
		pendingSnap[k] = v
	}
	s.mu.Unlock()

	consoleFQDN := s.consoleFQDN
	pensOut := make([]PenView, 0, len(st.Pens))
	sharesOut := make([]ShareView, 0, len(activeRefs))

	for _, p := range st.Pens {
		if consoleFQDN == "" && p.ConsoleEnabled && p.ConsoleFQDN != "" {
			consoleFQDN = p.ConsoleFQDN
		}
		penShares := make([]ShareView, 0, len(p.Shares))
		for _, sh := range p.Shares {
			sv := buildShareView(p.Zone, p.PenLocked, sh, srvByPort)
			if pend, ok := pendingSnap[pendingKey(p.Zone, sv.FQDN)]; ok {
				cp := pend
				sv.PendingSiteApproval = &cp
			}
			penShares = append(penShares, sv)
			sharesOut = append(sharesOut, sv)
		}
		pensOut = append(pensOut, PenView{
			Zone:           p.Zone,
			ShortName:      link.ShortPenLabel(p.Zone),
			PortalURL:      "https://home." + p.Zone + "/",
			Primary:        p.Primary,
			PenLocked:      p.PenLocked,
			ConsoleFQDN:    p.ConsoleFQDN,
			ConsoleEnabled: p.ConsoleEnabled,
			NodePubKeyHex:  p.NodePubKeyHex,
			DeviceSAS:      p.DeviceSAS,
			ConsoleSiteSAS: p.ConsoleSiteSAS,
			ShareCount:     len(penShares),
			Shares:         penShares,
		})
	}

	sort.Slice(sharesOut, func(i, j int) bool {
		if sharesOut[i].Zone != sharesOut[j].Zone {
			return sharesOut[i].Zone < sharesOut[j].Zone
		}
		return sharesOut[i].FQDN < sharesOut[j].FQDN
	})

	hostname, _ := os.Hostname()
	return OverviewResponse{
		Mode:          s.modeString(),
		Caller:        callerView,
		Hostname:      hostname,
		Platform:      runtime.GOOS + "/" + runtime.GOARCH,
		PrimaryPen:    st.PrimaryPen,
		ConsoleFQDN:   consoleFQDN,
		CanConnectPen: s.opts.ParseConnectToken != nil,
		UnlistedNote:  unlistedDirectoryNote,
		Shares:        sharesOut,
		Servers:       servers,
		Pens:          pensOut,
	}
}

func buildShareView(zone string, penLocked bool, sh hostd.ShareSpec, srvByPort map[int]LocalServer) ShareView {
	fqdn := sh.FQDN
	if fqdn == "" && sh.Name != "" && zone != "" {
		fqdn = sh.Name + "." + zone
	}
	sv := ShareView{
		FQDN:            fqdn,
		Name:            sh.Name,
		SubPen:          sh.SubPen,
		Zone:            zone,
		PenShort:        link.ShortPenLabel(zone),
		URL:             "https://" + fqdn,
		Target:          sh.Target,
		Folder:          sh.Folder,
		Private:         sh.Private,
		Unlisted:        sh.Unlisted,
		PenOnly:         sh.PenOnly,
		Note:            sh.Note,
		IdentityHeaders: sh.IdentityHeaders,
		PenLocked:       penLocked,
	}
	if !sh.Folder {
		tp := targetPort(sh.Target)
		sv.TargetPort = tp
		if tp > 0 {
			if srv, ok := srvByPort[tp]; ok {
				sv.TargetExposure = srv.Exposure
				sv.TargetBindAddrs = srv.BindAddrs
				sv.TargetLockdownTip = srv.LockdownTip
			}
		}
	}
	return sv
}

func pendingKey(zone, fqdn string) string {
	return strings.ToLower(strings.TrimSpace(zone)) + "/" + strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
}

func (s *Server) handleFolders(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(s.opts.HomeDir) == "" {
		writeJSON(w, http.StatusInternalServerError, errorResponse{OK: false, Error: "cannot resolve home directory"})
		return
	}
	reqPath := r.URL.Query().Get("path")
	listing, err := ListFolders(s.opts.HomeDir, reqPath, s.protectedDirs()...)
	if err != nil {
		status := http.StatusBadRequest
		code := ""
		switch {
		case errors.Is(err, ErrTooManyEntries):
			status = http.StatusRequestEntityTooLarge
			code = "too_many_entries"
		case errors.Is(err, ErrFolderForbidden):
			status = http.StatusForbidden
			code = "folder_forbidden"
		}
		writeJSON(w, status, errorResponse{OK: false, Error: err.Error(), Code: code})
		return
	}
	writeJSON(w, http.StatusOK, listing)
}

func (s *Server) handleShareCreate(w http.ResponseWriter, r *http.Request) {
	var req shareCreateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Zone = strings.TrimSpace(req.Zone)
	req.Name = strings.TrimSpace(req.Name)
	req.SubPen = strings.ToLower(strings.TrimSpace(req.SubPen))
	req.Target = strings.TrimSpace(req.Target)
	req.Note = strings.TrimSpace(req.Note)
	req.ConfirmDangerousTarget = strings.TrimSpace(req.ConfirmDangerousTarget)

	if req.Zone == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "pen zone is required"})
		return
	}
	normZone, err := link.ValidatePenQuery(req.Zone)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: fmt.Sprintf("invalid pen zone %q", req.Zone)})
		return
	}
	if req.SubPen != "" {
		if err := penlock.ValidateSubPenSlug(req.SubPen); err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: fmt.Sprintf("invalid subpen slug %q", req.SubPen)})
			return
		}
	}
	if !req.Private && (req.Unlisted || req.PenOnly) {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "unlisted and pen_only are only valid on private-name shares"})
		return
	}

	var normName, normFQDN string
	if !req.Private {
		if req.Name == "" {
			writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "share name is required (or enable private random name)"})
			return
		}
		normName = strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(req.Name), "."), "."+normZone)
		if req.SubPen != "" {
			normName = strings.TrimSuffix(normName, "."+req.SubPen)
			if normName == "" || strings.Contains(normName, ".") || !share.NameRE.MatchString(normName) || share.IsReservedName(normName) {
				writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: fmt.Sprintf("invalid sub-pen share name %q", req.Name)})
				return
			}
			normName = normName + "." + req.SubPen
		} else if !share.NameRE.MatchString(normName) || share.IsReservedName(normName) {
			writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: fmt.Sprintf("invalid share name %q", req.Name)})
			return
		}
		normFQDN = normName + "." + normZone
		if req.SubPen == "" {
			if label2 := share.ExtractRouteSubPenLabel(normFQDN, normZone); label2 != "" && s.isKnownSubPenLabel(normZone, label2) {
				writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: fmt.Sprintf("share name %q targets sub-pen %q; specify subpen explicitly", req.Name, label2)})
				return
			}
		}
	}

	internalPorts, portErr := s.ownInternalPorts()
	if portErr != nil {
		s.opts.Logger.Error("refusing share creation because internal Hogman port files could not be verified", "err", portErr)
		writeJSON(w, http.StatusServiceUnavailable, errorResponse{
			OK:    false,
			Error: "cannot verify Hogman internal ports; refusing share creation until local pen state files are repaired",
			Code:  "internal_ports_unavailable",
		})
		return
	}

	validated, err := ValidateConsoleShareTarget(req.Target, TargetValidationOptions{
		HomeDir:                s.opts.HomeDir,
		ProtectedDirs:          s.protectedDirs(),
		InternalPorts:          internalPorts,
		ConfirmDangerousTarget: req.ConfirmDangerousTarget,
	})
	if err != nil {
		var pe *TargetPolicyError
		if errors.As(err, &pe) {
			writeJSON(w, pe.HTTPStatus, errorResponse{
				OK:           false,
				Error:        pe.Message,
				Code:         pe.Code,
				ConfirmToken: pe.ConfirmToken,
				Reason:       pe.Reason,
			})
			return
		}
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}

	if req.IdentityHeaders && validated.Folder {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "identity headers cannot be enabled on a folder share"})
		return
	}

	// Fail closed for --identity-headers: permit ONLY when validated.Port is
	// positively observed with verified ExposureLoopback (refuse unobserved,
	// ExposureLAN, and ExposureUnknown listeners).
	if req.IdentityHeaders {
		if validated.Port <= 0 {
			writeJSON(w, http.StatusForbidden, errorResponse{
				OK:    false,
				Error: "identity headers require a verified loopback TCP listener",
				Code:  "identity_headers_requires_verified_loopback",
			})
			return
		}
		serversAll := s.discoverFn(r.Context(), internalPorts, nil, true)
		var observed *LocalServer
		for i := range serversAll {
			if serversAll[i].Port == validated.Port {
				observed = &serversAll[i]
				break
			}
		}
		if observed == nil || observed.Exposure != ExposureLoopback {
			msg := fmt.Sprintf("refusing identity headers because port %d could not be verified as loopback-only; ensure the app is running and bound strictly to 127.0.0.1 (or use 'hogman share' on the CLI)", validated.Port)
			if observed != nil && observed.Exposure == ExposureLAN {
				msg = fmt.Sprintf("refusing identity headers because port %d is listening on your LAN (%s); bind the app to 127.0.0.1 first", validated.Port, strings.Join(observed.BindAddrs, ", "))
			} else if observed != nil && observed.Exposure == ExposureUnknown {
				msg = fmt.Sprintf("refusing identity headers because the bind address of port %d is unknown and could not be verified as loopback-only", validated.Port)
			}
			writeJSON(w, http.StatusForbidden, errorResponse{
				OK:    false,
				Error: msg,
				Code:  "identity_headers_requires_verified_loopback",
			})
			return
		}
	}

	spec := hostd.ShareSpec{
		FQDN:            normFQDN,
		Name:            normName,
		SubPen:          req.SubPen,
		Target:          validated.Target,
		Folder:          validated.Folder,
		Private:         req.Private,
		Unlisted:        req.Unlisted,
		PenOnly:         req.PenOnly,
		Note:            req.Note,
		IdentityHeaders: req.IdentityHeaders,
	}

	s.actionMu.Lock()
	res, err := s.opts.Backend.AddShare(r.Context(), normZone, spec)
	s.actionMu.Unlock()
	if err != nil {
		writeJSON(w, mapBackendErrorStatus(err), errorResponse{OK: false, Error: err.Error()})
		return
	}
	if res == nil {
		res = &hostd.ShareAddResult{Share: spec}
	}

	penLocked := false
	for _, p := range s.opts.Backend.Status().Pens {
		if strings.EqualFold(p.Zone, normZone) {
			penLocked = p.PenLocked
			break
		}
	}

	var pendingView *PendingSiteApprovalView
	if res.PendingSiteApproval != nil {
		pv := PendingSiteApprovalView{
			FQDN:          res.PendingSiteApproval.FQDN,
			NodePubKeyHex: res.PendingSiteApproval.NodePubKeyHex,
			SiteSAS:       res.PendingSiteApproval.SiteSAS,
			ApproveCmd:    res.PendingSiteApproval.ApproveCmd,
		}
		pendingView = &pv
		s.mu.Lock()
		s.pendingApprovals[pendingKey(normZone, res.Share.FQDN)] = pv
		s.mu.Unlock()
	}

	sv := buildShareView(normZone, penLocked, res.Share, nil)
	sv.PendingSiteApproval = pendingView
	writeJSON(w, http.StatusCreated, shareCreateResponse{
		OK:                  true,
		Share:               sv,
		PendingSiteApproval: pendingView,
	})
}

func (s *Server) handleShareStop(w http.ResponseWriter, r *http.Request) {
	var req shareStopRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Zone = strings.TrimSpace(req.Zone)
	req.FQDN = strings.TrimSpace(req.FQDN)
	req.Name = strings.TrimSpace(req.Name)

	if req.Zone == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "pen zone is required"})
		return
	}
	normZone, err := link.ValidatePenQuery(req.Zone)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: fmt.Sprintf("invalid pen zone %q", req.Zone)})
		return
	}

	var normFQDN string
	if req.FQDN != "" {
		cleanFQDN := strings.TrimSuffix(strings.ToLower(req.FQDN), ".")
		if cleanFQDN != "" {
			if cleanFQDN != normZone && !strings.HasSuffix(cleanFQDN, "."+normZone) {
				cleanFQDN = cleanFQDN + "." + normZone
			}
			normFQDN = cleanFQDN
		}
	} else if req.Name != "" {
		cleanName := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(req.Name), "."), "."+normZone)
		if cleanName != "" {
			normFQDN = cleanName + "." + normZone
		}
	}
	if normFQDN == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "share fqdn or name is required"})
		return
	}

	// Self-lockout guard: refuse stopping the active remote console route.
	if s.opts.Mode == ModeRemoteInProcess && strings.EqualFold(normFQDN, s.consoleFQDN) {
		writeJSON(w, http.StatusForbidden, errorResponse{
			OK:    false,
			Error: hostd.ErrCannotStopConsoleRoute.Error(),
			Code:  "cannot_stop_console_route",
		})
		return
	}

	penLocked := false
	st := s.opts.Backend.Status()
	for _, p := range st.Pens {
		if p.ConsoleEnabled && p.ConsoleFQDN != "" && strings.EqualFold(normFQDN, p.ConsoleFQDN) {
			writeJSON(w, http.StatusForbidden, errorResponse{
				OK:    false,
				Error: hostd.ErrCannotStopConsoleRoute.Error(),
				Code:  "cannot_stop_console_route",
			})
			return
		}
		if strings.EqualFold(p.Zone, normZone) {
			penLocked = p.PenLocked
		}
	}

	s.actionMu.Lock()
	err = s.opts.Backend.StopShare(r.Context(), normZone, normFQDN)
	s.actionMu.Unlock()
	if err != nil {
		writeJSON(w, mapBackendErrorStatus(err), errorResponse{OK: false, Error: err.Error()})
		return
	}

	s.mu.Lock()
	delete(s.pendingApprovals, pendingKey(normZone, normFQDN))
	s.mu.Unlock()

	resp := shareStopResponse{
		OK:   true,
		FQDN: normFQDN,
	}
	if penLocked {
		resp.UnshareSiteCmd = fmt.Sprintf("hogman sites remove %s", normFQDN)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) isKnownSubPenLabel(normZone, label string) bool {
	if s == nil || s.opts.Backend == nil || label == "" {
		return false
	}
	if kc, ok := s.opts.Backend.(interface {
		KnownSubPenForLabel(zone, label string) bool
	}); ok && kc.KnownSubPenForLabel(normZone, label) {
		return true
	}
	for _, p := range s.opts.Backend.Status().Pens {
		if !strings.EqualFold(p.Zone, normZone) {
			continue
		}
		for _, sh := range p.Shares {
			if strings.EqualFold(strings.TrimSpace(sh.SubPen), label) {
				return true
			}
		}
	}
	return false
}

func (s *Server) handlePenConnect(w http.ResponseWriter, r *http.Request) {
	if s.opts.ParseConnectToken == nil {
		writeJSON(w, http.StatusNotImplemented, errorResponse{
			OK:    false,
			Error: "connecting additional pens is not enabled on this server",
		})
		return
	}

	var req penConnectRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	code := strings.TrimSpace(req.Code)
	req.Code = ""
	if code == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "setup code is required"})
		return
	}

	connectReq, err := s.opts.ParseConnectToken(r.Context(), code)
	// Clear raw code immediately after parsing; never log or persist it.
	code = ""
	if err != nil {
		s.opts.Logger.Warn("console connect pen rejected invalid setup token")
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}

	// Critical multi-pen invariant: pens connected from the console are ALWAYS
	// shares-only secondary pens and must never expose a console or alter PrimaryPen.
	connectReq.NoConsole = true
	connectReq.ConsoleNote = ""

	s.actionMu.Lock()
	summary, err := s.opts.Backend.ConnectPen(r.Context(), connectReq)
	s.actionMu.Unlock()
	// Wipe in-memory enrollment credential immediately.
	connectReq.AuthKey = ""
	if err != nil {
		s.opts.Logger.Warn("console connect pen failed", "zone", connectReq.Zone)
		writeJSON(w, mapBackendErrorStatus(err), errorResponse{OK: false, Error: err.Error()})
		return
	}
	if summary == nil {
		summary = &hostd.PenSummary{Zone: connectReq.Zone, PenLocked: connectReq.PenLocked}
	}

	s.opts.Logger.Info("console connected secondary pen", "zone", summary.Zone, "pen_locked", summary.PenLocked)

	penShares := make([]ShareView, 0, len(summary.Shares))
	for _, sh := range summary.Shares {
		penShares = append(penShares, buildShareView(summary.Zone, summary.PenLocked, sh, nil))
	}
	writeJSON(w, http.StatusCreated, PenView{
		Zone:           summary.Zone,
		ShortName:      link.ShortPenLabel(summary.Zone),
		PortalURL:      "https://home." + summary.Zone + "/",
		Primary:        summary.Primary,
		PenLocked:      summary.PenLocked,
		ConsoleFQDN:    summary.ConsoleFQDN,
		ConsoleEnabled: summary.ConsoleEnabled,
		NodePubKeyHex:  summary.NodePubKeyHex,
		DeviceSAS:      summary.DeviceSAS,
		ConsoleSiteSAS: summary.ConsoleSiteSAS,
		ShareCount:     len(penShares),
		Shares:         penShares,
	})
}

func (s *Server) handlePenHostProof(w http.ResponseWriter, r *http.Request) {
	var req penHostProofRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	normZone, err := link.ValidatePenQuery(strings.TrimSpace(req.Zone))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: fmt.Sprintf("invalid zone: %v", err)})
		return
	}
	normZone = strings.ToLower(strings.TrimSuffix(normZone, "."))
	normNonce := strings.ToLower(strings.TrimSpace(req.Nonce))
	if len(normNonce) != 64 {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "valid 64-hex nonce is required"})
		return
	}
	if b, derr := hex.DecodeString(normNonce); derr != nil || len(b) != 32 {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "valid 64-hex nonce is required"})
		return
	}

	targetPubHex, err := s.opts.Backend.ArmCrossPenHostProof(r.Context(), normZone, normNonce)
	if err != nil {
		status := mapBackendErrorStatus(err)
		if errors.Is(err, hostd.ErrInvalidHostProofNonce) {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, errorResponse{OK: false, Error: err.Error()})
		return
	}

	st := s.opts.Backend.Status()
	primaryZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(st.PrimaryPen), "."))
	primaryPubHex := ""
	for _, p := range st.Pens {
		pz := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Zone), "."))
		if (primaryZone != "" && pz == primaryZone) || (primaryZone == "" && p.Primary) {
			primaryZone = pz
			primaryPubHex = strings.ToLower(strings.TrimSpace(p.NodePubKeyHex))
			break
		}
	}
	targetPubHex = strings.ToLower(strings.TrimSpace(targetPubHex))
	if primaryZone == "" || len(primaryPubHex) != 64 || len(targetPubHex) != 64 {
		writeJSON(w, http.StatusServiceUnavailable, errorResponse{
			OK:    false,
			Error: "host proof metadata unavailable",
		})
		return
	}

	writeJSON(w, http.StatusOK, penHostProofResponse{
		OK:                   true,
		PrimaryZone:          primaryZone,
		PrimaryNodePubKeyHex: primaryPubHex,
		TargetZone:           normZone,
		TargetNodePubKeyHex:  targetPubHex,
	})
}

func mapBackendErrorStatus(err error) int {
	switch {
	case errors.Is(err, hostd.ErrCannotStopConsoleRoute),
		errors.Is(err, hostd.ErrSecondaryCannotExposeConsole),
		errors.Is(err, hostd.ErrPenLockRequiredForConsole),
		errors.Is(err, hostd.ErrConsoleRequiresPrimaryPen):
		return http.StatusForbidden
	case errors.Is(err, hostd.ErrPenNotFound),
		errors.Is(err, hostd.ErrShareNotFound):
		return http.StatusNotFound
	case errors.Is(err, hostd.ErrShareAlreadyExists),
		errors.Is(err, hostd.ErrPenAlreadyConnected):
		return http.StatusConflict
	case errors.Is(err, hostd.ErrInvalidShareSpec),
		errors.Is(err, hostd.ErrInvalidShareFQDN),
		errors.Is(err, hostd.ErrInvalidConsoleFQDN),
		errors.Is(err, hostd.ErrInvalidZone),
		errors.Is(err, hostd.ErrOwnerMemberUIDRequired):
		return http.StatusBadRequest
	case errors.Is(err, hostd.ErrDaemonClosed),
		errors.Is(err, hostd.ErrDaemonNotStarted):
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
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

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
