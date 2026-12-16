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
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/state"
)

//go:embed web/*
var webFS embed.FS

const (
	csrfHeaderName        = "X-Hogman-CSRF"
	maxJSONBodyBytes      = 64 * 1024
	launchTokenTTL        = 5 * time.Minute
	maxAuthFailures       = 16
	maxEmbeddedSessions   = 32
	embeddedSessionTTL    = 12 * time.Hour
	defaultProbeWindow    = 6 * time.Second
	maxProbeWorkers       = 8
	hostProofCacheTTL     = 60 * time.Second
	maxHostProofCacheSize = 256

	strictCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

// ServerMode selects the transport and session bootstrap model for Server.
type ServerMode string

const (
	// ModeLocalLoopback serves the dashboard on an ephemeral 127.0.0.1 HTTP port
	// bootstrapped with a single-use #t= fragment launch token (used by `hogman ui`).
	ModeLocalLoopback ServerMode = ""
	// ModeEmbeddedHTTPS serves the dashboard directly as an http.Handler mounted
	// inside a pen agent over HTTPS (https://admin-<id>.<pensParentZone>) without #t= URLs.
	ModeEmbeddedHTTPS ServerMode = "embedded_https"
)

type sessionPair struct {
	bearer    string
	csrf      string
	expiresAt time.Time
}

type hostProofCacheKey struct {
	primaryZone  string
	consoleFQDN  string
	targetZone   string
	targetPubHex string
}

// ServerOptions configures the local unified Hogman dashboard server.
type ServerOptions struct {
	Mode          ServerMode    // ModeLocalLoopback (default "") or ModeEmbeddedHTTPS
	AllowedHostFn func() string // ModeEmbeddedHTTPS: dynamic canonical expected hostname (e.g. "admin-<id>.<pensParentZone>")
	ConfigBase    string        // directory holding joined pens (defaults to state.ConfigBase() if empty)
	DefaultPen    string        // optional pen zone or short name to select initially
	Logger        *slog.Logger  // optional; defaults to slog.Default()
	CallAgentRPC  func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error
}

// Server serves the hardened unified Hogman dashboard and proxies authenticated
// dashboard actions to local joined pen agents over their dedicated Pen Lock IPC sockets.
type Server struct {
	opts               ServerOptions
	mode               ServerMode
	allowedHostFn      func() string
	configBase         string
	explicitConfigBase bool
	defaultPen         string
	logger             *slog.Logger
	callAgentRPC       func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error
	nowFn              func() time.Time
	probeTimeout       time.Duration

	mu               sync.Mutex
	started          bool
	closed           bool
	addr             string
	addrFilePath     string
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

	hostProofMu    sync.Mutex
	hostProofCache map[hostProofCacheKey]time.Time

	mux     *http.ServeMux
	handler http.Handler
}

// PenSummary describes one joined pen returned by GET /api/pens.
type PenSummary struct {
	Zone              string `json:"zone"`
	ShortName         string `json:"short_name"`
	ProxyAddr         string `json:"proxy_addr"`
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

// ServerSubPenSummary describes one active sub-pen available as a share scope
// on a pen attached to a managed server.
type ServerSubPenSummary struct {
	Slug        string `json:"slug"`
	DisplayName string `json:"display_name"`
	IsMember    bool   `json:"is_member"`
	CanShare    bool   `json:"can_share"`
}

// ServerPenSummary describes one pen attached to a managed physical server.
type ServerPenSummary struct {
	Zone          string                `json:"zone"`
	ShortName     string                `json:"short_name"`
	Primary       bool                  `json:"primary"`
	NodePubKeyHex string                `json:"node_pubkey_hex"`
	VerifiedInPen bool                  `json:"verified_in_pen"`
	CanShare      bool                  `json:"can_share"`
	PenLocked     bool                  `json:"pen_locked"`
	ShareCount    int                   `json:"share_count"`
	SubPens       []ServerSubPenSummary `json:"subpens,omitempty"`
}

// ServerSummary describes one physical managed server returned by GET /api/servers.
type ServerSummary struct {
	ID               string             `json:"id"`
	Label            string             `json:"label"`
	Hostname         string             `json:"hostname"`
	Platform         string             `json:"platform,omitempty"`
	PrimaryZone      string             `json:"primary_zone"`
	PrimaryShortName string             `json:"primary_short_name"`
	ConsoleFQDN      string             `json:"console_fqdn"`
	ShortName        string             `json:"short_name,omitempty"`
	NodePubKeyHex    string             `json:"node_pubkey_hex,omitempty"`
	Online           bool               `json:"online"`
	CanManage        bool               `json:"can_manage"`
	OwnerHandle      string             `json:"owner_handle"`
	Pens             []ServerPenSummary `json:"pens"`
	TotalShares      int                `json:"total_shares"`
}

// ServersResponse is returned by GET /api/servers.
type ServersResponse struct {
	Servers         []ServerSummary   `json:"servers"`
	SharesOnlyLinks map[string]string `json:"shares_only_links"`
}

type serverOverviewRequest struct {
	PrimaryZone string `json:"primary_zone"`
	ConsoleFQDN string `json:"console_fqdn"`
	All         bool   `json:"all,omitempty"`
}

type serverFoldersRequest struct {
	PrimaryZone string `json:"primary_zone"`
	ConsoleFQDN string `json:"console_fqdn"`
	Path        string `json:"path,omitempty"`
}

// ServerShareRequest describes a same-pen or cross-pen share creation request
// on a managed server.
type ServerShareRequest struct {
	PrimaryZone            string `json:"primary_zone"`
	ConsoleFQDN            string `json:"console_fqdn"`
	TargetZone             string `json:"target_zone,omitempty"`
	TargetNodePubKeyHex    string `json:"target_node_pubkey_hex,omitempty"`
	Kind                   string `json:"kind,omitempty"`
	TargetType             string `json:"target_type,omitempty"`
	Target                 string `json:"target"`
	Name                   string `json:"name,omitempty"`
	SubPen                 string `json:"subpen,omitempty"`
	Note                   string `json:"note,omitempty"`
	Private                bool   `json:"private,omitempty"`
	Unlisted               bool   `json:"unlisted,omitempty"`
	PenOnly                bool   `json:"pen_only,omitempty"`
	IdentityHeaders        bool   `json:"identity_headers,omitempty"`
	ConfirmDangerousTarget string `json:"confirm_dangerous_target,omitempty"`
}

// ServerStopShareRequest describes a same-pen or cross-pen share stop request
// on a managed server.
type ServerStopShareRequest struct {
	PrimaryZone         string `json:"primary_zone"`
	ConsoleFQDN         string `json:"console_fqdn"`
	TargetZone          string `json:"target_zone,omitempty"`
	TargetNodePubKeyHex string `json:"target_node_pubkey_hex,omitempty"`
	FQDN                string `json:"fqdn"`
	Name                string `json:"name,omitempty"`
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
	OK           bool     `json:"ok"`
	Error        string   `json:"error"`
	Code         string   `json:"code,omitempty"`
	ActiveShares []string `json:"active_shares,omitempty"`
	ConfirmToken string   `json:"confirm_token,omitempty"`
	Reason       string   `json:"reason,omitempty"`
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
	SubPen                 string `json:"subpen,omitempty"`
	TargetType             string `json:"target_type,omitempty"`
	Target                 string `json:"target"`
	Note                   string `json:"note,omitempty"`
	Private                bool   `json:"private,omitempty"`
	Unlisted               bool   `json:"unlisted,omitempty"`
	PenOnly                bool   `json:"pen_only,omitempty"`
	IdentityHeaders        bool   `json:"identity_headers,omitempty"`
	ConfirmDangerousTarget string `json:"confirm_dangerous_target,omitempty"`
}

type subPenCreateRequest struct {
	Slug          string   `json:"slug"`
	DisplayName   string   `json:"display_name,omitempty"`
	Description   string   `json:"description,omitempty"`
	MemberHandles []string `json:"member_handles,omitempty"`
}

type subPenUpdateRequest struct {
	Slug        string  `json:"slug"`
	DisplayName *string `json:"display_name,omitempty"`
	Description *string `json:"description,omitempty"`
}

type subPenDeleteRequest struct {
	Slug  string `json:"slug"`
	Force bool   `json:"force,omitempty"`
}

type subPenAddMemberRequest struct {
	Slug   string `json:"slug"`
	Handle string `json:"handle"`
	Role   string `json:"role,omitempty"`
}

type subPenRemoveMemberRequest struct {
	Slug   string `json:"slug"`
	Handle string `json:"handle"`
	Force  bool   `json:"force,omitempty"`
}

type subPenSetRoleRequest struct {
	Slug   string `json:"slug"`
	Handle string `json:"handle"`
	Role   string `json:"role"`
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
	explicitConfigBase := strings.TrimSpace(opts.ConfigBase) != ""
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
		opts:               opts,
		mode:               opts.Mode,
		allowedHostFn:      opts.AllowedHostFn,
		configBase:         configBase,
		explicitConfigBase: explicitConfigBase,
		defaultPen:         strings.TrimSpace(opts.DefaultPen),
		logger:             logger,
		callAgentRPC:       rpcFn,
		nowFn:              nowFn,
		probeTimeout:       defaultProbeWindow,
		launchToken:        launchTok,
		launchExpiresAt:    launchExpiresAt,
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
	if s.explicitConfigBase && strings.TrimSpace(s.configBase) != "" {
		cand := filepath.Join(s.configBase, state.DashboardAddrFilename)
		if werr := state.WriteLoopbackAddrFile(cand, addr); werr != nil {
			s.logger.Warn("dashboard: failed to record loopback addr file", "path", cand, "err", werr)
		} else {
			s.addrFilePath = cand
		}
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
	addrFile := s.addrFilePath
	boundAddr := s.addr
	s.addrFilePath = ""
	s.mu.Unlock()

	if addrFile != "" {
		if raw, rerr := os.ReadFile(addrFile); rerr == nil && strings.TrimSpace(string(raw)) == boundAddr {
			state.RemoveLoopbackAddrFile(addrFile)
		}
	}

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
	mux.HandleFunc("GET /api/servers", s.requireAPI(false, s.handleListServers))
	mux.HandleFunc("POST /api/servers/overview", s.requireAPI(true, s.handleServerOverview))
	mux.HandleFunc("POST /api/servers/folders", s.requireAPI(true, s.handleServerFolders))
	mux.HandleFunc("POST /api/servers/share", s.requireAPI(true, s.handleServerShare))
	mux.HandleFunc("POST /api/servers/stop-share", s.requireAPI(true, s.handleServerStopShare))
	mux.HandleFunc("POST /api/servers/port-share", s.requireAPI(true, s.handleServerPortShare))
	mux.HandleFunc("POST /api/servers/port-share/stop", s.requireAPI(true, s.handleServerPortShareStop))
	mux.HandleFunc("GET /api/pens/{zone}/overview", s.requireAPI(false, s.handlePenOverview))
	mux.HandleFunc("GET /api/pens/{zone}/port-shares", s.requireAPI(false, s.handlePortShares))
	mux.HandleFunc("POST /api/pens/{zone}/approve-port-share", s.requireAPI(true, s.handleApprovePortShare))
	mux.HandleFunc("POST /api/pens/{zone}/remove-port-share", s.requireAPI(true, s.handleRemovePortShare))
	mux.HandleFunc("GET /api/pens/{zone}/tunnels", s.requireAPI(false, s.handleTunnelsList))
	mux.HandleFunc("POST /api/pens/{zone}/tunnels/start", s.requireAPI(true, s.handleTunnelsStart))
	mux.HandleFunc("POST /api/pens/{zone}/tunnels/stop", s.requireAPI(true, s.handleTunnelsStop))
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
	mux.HandleFunc("POST /api/pens/{zone}/machine/port-share", s.requireAPI(true, s.handleMachinePortShare))
	mux.HandleFunc("POST /api/pens/{zone}/machine/port-share/stop", s.requireAPI(true, s.handleMachinePortShareStop))
	mux.HandleFunc("POST /api/pens/{zone}/subpens/create", s.requireAPI(true, s.handleSubPenCreate))
	mux.HandleFunc("POST /api/pens/{zone}/subpens/update", s.requireAPI(true, s.handleSubPenUpdate))
	mux.HandleFunc("POST /api/pens/{zone}/subpens/delete", s.requireAPI(true, s.handleSubPenDelete))
	mux.HandleFunc("POST /api/pens/{zone}/subpens/add-member", s.requireAPI(true, s.handleSubPenAddMember))
	mux.HandleFunc("POST /api/pens/{zone}/subpens/remove-member", s.requireAPI(true, s.handleSubPenRemoveMember))
	mux.HandleFunc("POST /api/pens/{zone}/subpens/set-role", s.requireAPI(true, s.handleSubPenSetRole))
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

func (s *Server) resolvePenByZoneCore(rawZone string) (state.InstalledPen, *APIError) {
	rawZone = strings.TrimSpace(rawZone)
	if rawZone == "" || strings.ContainsAny(rawZone, "/\\\x00 \t\r\n") || strings.Contains(rawZone, "..") {
		return state.InstalledPen{}, &APIError{HTTPStatus: http.StatusBadRequest, Message: "invalid pen zone"}
	}
	normZone := strings.ToLower(rawZone)
	if !state.ValidPACZone(normZone) {
		return state.InstalledPen{}, &APIError{HTTPStatus: http.StatusBadRequest, Message: "invalid pen zone"}
	}
	scanned := state.ScanInstalledPens(s.configBase)
	for _, p := range scanned.Pens {
		if p.Zone == normZone {
			return p, nil
		}
	}
	return state.InstalledPen{}, &APIError{
		HTTPStatus: http.StatusNotFound,
		Message:    fmt.Sprintf("pen %q is not joined on this computer", normZone),
	}
}

func (s *Server) resolvePenByZone(w http.ResponseWriter, rawZone string) (state.InstalledPen, bool) {
	p, apiErr := s.resolvePenByZoneCore(rawZone)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return state.InstalledPen{}, false
	}
	return p, true
}

func (s *Server) resolvePen(w http.ResponseWriter, r *http.Request) (state.InstalledPen, bool) {
	return s.resolvePenByZone(w, r.PathValue("zone"))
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

type overviewProbePayload struct {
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
	PortShares []struct {
		Name          string `json:"name"`
		SubPen        string `json:"subpen"`
		NeedsApproval bool   `json:"needs_approval"`
	} `json:"port_shares"`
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
	seenPortShares := make(map[string]bool)
	for _, ps := range p.PortShares {
		if !ps.NeedsApproval {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(ps.SubPen)) + "/" + strings.ToLower(strings.TrimSpace(ps.Name))
		if key != "/" {
			if seenPortShares[key] {
				continue
			}
			seenPortShares[key] = true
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

func (s *Server) rpcToAPIError(rpcPath string, err error) *APIError {
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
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
		var activeShares []string
		if len(rpcErr.ActiveShares) > 0 {
			activeShares = make([]string, 0, len(rpcErr.ActiveShares))
			for _, s := range rpcErr.ActiveShares {
				if clean := penapi.SanitizeAPIErrorMsg(s); clean != "" {
					activeShares = append(activeShares, clean)
				}
			}
		}
		return &APIError{
			HTTPStatus:   status,
			Message:      msg,
			Code:         penapi.SanitizeAPIErrorMsg(rpcErr.Code),
			ActiveShares: activeShares,
			ConfirmToken: penapi.SanitizeAPIErrorMsg(rpcErr.ConfirmToken),
			Reason:       penapi.SanitizeAPIErrorMsg(rpcErr.Reason),
		}
	}
	msg := penapi.SanitizeAPIErrorMsg(err.Error())
	if isDashboardUnsupportedError(err) {
		msg = "This pen is running an older version of Hogman. Run 'hogman update' to enable the dashboard."
	}
	return &APIError{
		HTTPStatus: mapRPCErrorStatus(err),
		Message:    msg,
	}
}

func writeAPIError(w http.ResponseWriter, err error) {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		status := apiErr.HTTPStatus
		if status < 400 || status > 599 {
			status = http.StatusInternalServerError
		}
		writeJSON(w, status, errorResponse{
			OK:           false,
			Error:        apiErr.Message,
			Code:         apiErr.Code,
			ActiveShares: apiErr.ActiveShares,
			ConfirmToken: apiErr.ConfirmToken,
			Reason:       apiErr.Reason,
		})
		return
	}
	writeJSON(w, http.StatusInternalServerError, errorResponse{
		OK:    false,
		Error: penapi.SanitizeAPIErrorMsg(err.Error()),
	})
}

func (s *Server) writeAgentRPCError(w http.ResponseWriter, rpcPath string, err error) {
	writeAPIError(w, s.rpcToAPIError(rpcPath, err))
}

func (s *Server) proxyAgentJSON(w http.ResponseWriter, r *http.Request, pen state.InstalledPen, timeout time.Duration, method, rpcPath string, payload any) {
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	var raw json.RawMessage
	if err := s.callAgentRPC(ctx, pen.Dir, pen.Config, method, rpcPath, payload, &raw); err != nil {
		s.writeAgentRPCError(w, rpcPath, err)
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
	// The web dashboard kick modal has no reason input; keep forwarding only
	// PenLockHandleReq{Handle} to /pen-lock/kick so older agents that decode
	// strictly without a reason field remain compatible (CLI `members kick --reason`
	// sends PenLockKickReq directly).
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
	req.SubPen = strings.ToLower(strings.TrimSpace(req.SubPen))
	if req.SubPen != "" {
		if err := penlock.ValidateSubPenSlug(req.SubPen); err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
			return
		}
	}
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

const (
	maxSubPenDisplayNameRunes = 64
	maxSubPenDescriptionRunes = 240
)

func validateSubPenTextField(field, raw string, maxRunes int) (string, error) {
	s := strings.TrimSpace(raw)
	if utf8.RuneCountInString(s) > maxRunes {
		return "", fmt.Errorf("%s exceeds %d characters", field, maxRunes)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", fmt.Errorf("%s contains disallowed control characters", field)
		}
	}
	return s, nil
}

func (s *Server) handleSubPenCreate(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req subPenCreateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(req.Slug); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	var err error
	if req.DisplayName, err = validateSubPenTextField("display_name", req.DisplayName, maxSubPenDisplayNameRunes); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	if req.Description, err = validateSubPenTextField("description", req.Description, maxSubPenDescriptionRunes); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	if len(req.MemberHandles) > 0 {
		handles := make([]string, 0, len(req.MemberHandles))
		for _, h := range req.MemberHandles {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" {
				continue
			}
			if err := penlock.ValidateHandle(h); err != nil {
				writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: fmt.Sprintf("invalid member handle %q", h)})
				return
			}
			handles = append(handles, h)
		}
		req.MemberHandles = handles
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/subpens/create", req)
}

func (s *Server) handleSubPenUpdate(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req subPenUpdateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(req.Slug); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	if req.DisplayName == nil && req.Description == nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "display_name or description is required"})
		return
	}
	if req.DisplayName != nil {
		clean, err := validateSubPenTextField("display_name", *req.DisplayName, maxSubPenDisplayNameRunes)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
			return
		}
		req.DisplayName = &clean
	}
	if req.Description != nil {
		clean, err := validateSubPenTextField("description", *req.Description, maxSubPenDescriptionRunes)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
			return
		}
		req.Description = &clean
	}
	s.proxyAgentJSON(w, r, pen, 15*time.Second, http.MethodPost, "/pen-lock/dashboard/subpens/update", req)
}

func (s *Server) handleSubPenDelete(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req subPenDeleteRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(req.Slug); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/subpens/delete", req)
}

func (s *Server) handleSubPenAddMember(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req subPenAddMemberRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(req.Slug); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Handle = strings.ToLower(strings.TrimSpace(req.Handle))
	if err := penlock.ValidateHandle(req.Handle); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "valid handle is required"})
		return
	}
	req.Role = strings.ToLower(strings.TrimSpace(req.Role))
	if req.Role != "" && req.Role != "member" && req.Role != "admin" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "role must be member or admin"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/subpens/add-member", req)
}

func (s *Server) handleSubPenRemoveMember(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req subPenRemoveMemberRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(req.Slug); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Handle = strings.ToLower(strings.TrimSpace(req.Handle))
	if err := penlock.ValidateHandle(req.Handle); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "valid handle is required"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 30*time.Second, http.MethodPost, "/pen-lock/dashboard/subpens/remove-member", req)
}

func (s *Server) handleSubPenSetRole(w http.ResponseWriter, r *http.Request) {
	pen, ok := s.resolvePen(w, r)
	if !ok {
		return
	}
	var req subPenSetRoleRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if err := penlock.ValidateSubPenSlug(req.Slug); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	req.Handle = strings.ToLower(strings.TrimSpace(req.Handle))
	if err := penlock.ValidateHandle(req.Handle); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "valid handle is required"})
		return
	}
	req.Role = strings.ToLower(strings.TrimSpace(req.Role))
	if req.Role != "member" && req.Role != "admin" {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: "role must be member or admin"})
		return
	}
	s.proxyAgentJSON(w, r, pen, 15*time.Second, http.MethodPost, "/pen-lock/dashboard/subpens/set-role", req)
}

func serverSubPenSummariesForOverview(ov *agent.DashboardOverviewDTO, penCanShare bool) []ServerSubPenSummary {
	if ov == nil || len(ov.SubPens) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(ov.SubPens))
	out := make([]ServerSubPenSummary, 0, len(ov.SubPens))
	for _, sp := range ov.SubPens {
		slug := strings.ToLower(strings.TrimSpace(sp.Slug))
		if penlock.ValidateSubPenSlug(slug) != nil || seen[slug] {
			continue
		}
		seen[slug] = true
		canShare := false
		if penCanShare {
			if ov.Pen.PenLockEnabled {
				canShare = ov.Me.IsOwner && ov.Me.CanSignPenLock
			} else {
				canShare = sp.IsMember || ov.Me.IsOwner
			}
		}
		out = append(out, ServerSubPenSummary{
			Slug:        slug,
			DisplayName: strings.TrimSpace(sp.DisplayName),
			IsMember:    sp.IsMember,
			CanShare:    canShare,
		})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ------------------------------------- Multi-Pen Server Orchestrator API --

func normalizePubKeyHex64(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 64 {
		return "", false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", false
	}
	allZero := true
	for _, v := range b {
		if v != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", false
	}
	return s, true
}

func isSameMemberMachine(ov *agent.DashboardOverviewDTO, m agent.DashboardMachineDTO) bool {
	if ov == nil {
		return false
	}
	mUID := strings.TrimSpace(m.MemberUID)
	meUID := strings.TrimSpace(ov.Me.MemberUID)
	if ov.Pen.PenLockEnabled {
		// On locked pens, require strict MemberUID equality (never fall back to display handle).
		return mUID != "" && meUID != "" && mUID == meUID
	}
	if mUID != "" && meUID != "" {
		return mUID == meUID
	}
	mHandle := strings.TrimSpace(m.Member)
	meHandle := strings.TrimSpace(ov.Me.Handle)
	return mHandle != "" && meHandle != "" && strings.EqualFold(mHandle, meHandle)
}

func canShareOnPen(ov *agent.DashboardOverviewDTO, m agent.DashboardMachineDTO, isSecondary bool) bool {
	if ov == nil || !m.Approved || m.NeedsSiteApproval {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(ov.Me.BillingState), "renew_only") {
		return false
	}
	if isSecondary && !isSameMemberMachine(ov, m) {
		return false
	}
	if ov.Pen.PenLockEnabled {
		if ov.Me.CanSignPenLock {
			return true
		}
		if ov.Me.CanSignSites {
			return isSameMemberMachine(ov, m)
		}
		return false
	}
	return m.CanManage
}

func (s *Server) verifyCrossPenHostBinding(
	ctx context.Context,
	primaryPen state.InstalledPen,
	consoleFQDN string,
	targetPen state.InstalledPen,
	targetPubHex string,
	allowCache bool,
) error {
	normPrimaryZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(primaryPen.Zone), "."))
	normConsoleFQDN := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(consoleFQDN), "."))
	normTargetZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(targetPen.Zone), "."))
	normTargetPub, ok := normalizePubKeyHex64(targetPubHex)
	if normPrimaryZone == "" || normConsoleFQDN == "" || normTargetZone == "" || !ok {
		return &agent.PenLockRPCError{
			Status: http.StatusForbidden,
			Msg:    "forbidden: invalid cross-pen host proof parameters",
		}
	}

	nowFn := s.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	key := hostProofCacheKey{
		primaryZone:  normPrimaryZone,
		consoleFQDN:  normConsoleFQDN,
		targetZone:   normTargetZone,
		targetPubHex: normTargetPub,
	}
	if allowCache {
		now := nowFn()
		s.hostProofMu.Lock()
		for k, exp := range s.hostProofCache {
			if !now.Before(exp) {
				delete(s.hostProofCache, k)
			}
		}
		if exp, exists := s.hostProofCache[key]; exists && now.Before(exp) {
			s.hostProofMu.Unlock()
			return nil
		}
		s.hostProofMu.Unlock()
	}

	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return fmt.Errorf("generate host proof nonce: %w", err)
	}
	nonceHex := hex.EncodeToString(nonceBytes[:])

	var armResp agent.DashboardMachineArmHostProofResp
	if err := s.callAgentRPC(ctx, primaryPen.Dir, primaryPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/arm-host-proof", agent.DashboardMachineArmHostProofReq{
		ConsoleFQDN: normConsoleFQDN,
		TargetZone:  normTargetZone,
		Nonce:       nonceHex,
	}, &armResp); err != nil {
		return err
	}
	if !armResp.OK {
		return &agent.PenLockRPCError{
			Status: http.StatusForbidden,
			Msg:    "forbidden: primary console rejected cross-pen host proof arming",
		}
	}
	armPrimaryPubHex, ok := normalizePubKeyHex64(armResp.PrimaryNodePubKeyHex)
	if !ok {
		return &agent.PenLockRPCError{
			Status: http.StatusForbidden,
			Msg:    "forbidden: primary pen returned invalid primary_node_pubkey_hex",
		}
	}
	armTargetPubHex, ok := normalizePubKeyHex64(armResp.TargetNodePubKeyHex)
	if !ok || subtle.ConstantTimeCompare([]byte(armTargetPubHex), []byte(normTargetPub)) != 1 {
		return &agent.PenLockRPCError{
			Status: http.StatusForbidden,
			Msg:    "forbidden: cross-pen host proof target node key mismatch",
		}
	}

	var verResp agent.DashboardMachineVerifyHostProofResp
	if err := s.callAgentRPC(ctx, targetPen.Dir, targetPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/verify-host-proof", agent.DashboardMachineVerifyHostProofReq{
		PrimaryZone:          normPrimaryZone,
		PrimaryNodePubKeyHex: armPrimaryPubHex,
		TargetNodePubKeyHex:  normTargetPub,
		Nonce:                nonceHex,
	}, &verResp); err != nil {
		return err
	}
	if !verResp.OK || !verResp.Verified {
		return &agent.PenLockRPCError{
			Status: http.StatusForbidden,
			Msg:    "forbidden: target pen rejected cross-pen host proof",
		}
	}

	now := nowFn()
	s.hostProofMu.Lock()
	if s.hostProofCache == nil {
		s.hostProofCache = make(map[hostProofCacheKey]time.Time)
	}
	for k, exp := range s.hostProofCache {
		if !now.Before(exp) {
			delete(s.hostProofCache, k)
		}
	}
	if _, exists := s.hostProofCache[key]; !exists && len(s.hostProofCache) >= maxHostProofCacheSize {
		var (
			oldestKey hostProofCacheKey
			oldestExp time.Time
			hasOldest bool
		)
		for k, exp := range s.hostProofCache {
			if !hasOldest || exp.Before(oldestExp) {
				oldestKey = k
				oldestExp = exp
				hasOldest = true
			}
		}
		if hasOldest {
			delete(s.hostProofCache, oldestKey)
		}
	}
	s.hostProofCache[key] = now.Add(hostProofCacheTTL)
	s.hostProofMu.Unlock()
	return nil
}

func findVerifiedMachineByPubKey(ov *agent.DashboardOverviewDTO, wantPubHex string) (*agent.DashboardMachineDTO, bool) {
	if ov == nil || wantPubHex == "" {
		return nil, false
	}
	for i := range ov.Machines {
		m := &ov.Machines[i]
		if !m.Approved || m.NeedsSiteApproval {
			continue
		}
		mPubHex, ok := normalizePubKeyHex64(m.NodePubKeyHex)
		if ok && mPubHex == wantPubHex {
			return m, true
		}
	}
	return nil, false
}

type remoteConsoleShareView struct {
	FQDN string `json:"fqdn"`
	Zone string `json:"zone"`
}

type remoteConsolePenView struct {
	Zone           string                   `json:"zone"`
	ShortName      string                   `json:"short_name"`
	Primary        bool                     `json:"primary"`
	PenLocked      bool                     `json:"pen_locked"`
	ConsoleFQDN    string                   `json:"console_fqdn,omitempty"`
	ConsoleEnabled bool                     `json:"console_enabled"`
	NodePubKeyHex  string                   `json:"node_pubkey_hex,omitempty"`
	ShareCount     int                      `json:"share_count"`
	Shares         []remoteConsoleShareView `json:"shares,omitempty"`
}

type remoteConsoleOverview struct {
	Hostname    string                   `json:"hostname"`
	Platform    string                   `json:"platform"`
	PrimaryPen  string                   `json:"primary_pen"`
	ConsoleFQDN string                   `json:"console_fqdn"`
	Shares      []remoteConsoleShareView `json:"shares"`
	Pens        []remoteConsolePenView   `json:"pens"`
}

func (s *Server) fetchPenOverviews(ctx context.Context, pens []state.InstalledPen) map[string]*agent.DashboardOverviewDTO {
	out := make(map[string]*agent.DashboardOverviewDTO, len(pens))
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, maxProbeWorkers)
	)
	for _, pen := range pens {
		wg.Add(1)
		go func(p state.InstalledPen) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			probeCtx, cancel := context.WithTimeout(ctx, s.probeTimeout)
			var ov agent.DashboardOverviewDTO
			err := s.callAgentRPC(probeCtx, p.Dir, p.Config, http.MethodGet, "/pen-lock/dashboard/overview", nil, &ov)
			cancel()
			if err != nil {
				return
			}
			mu.Lock()
			out[p.Zone] = &ov
			mu.Unlock()
		}(pen)
	}
	wg.Wait()
	return out
}

func countNonConsoleShares(shares []remoteConsoleShareView, filterZone string, consoleFQDNs map[string]bool) int {
	n := 0
	for _, sh := range shares {
		fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sh.FQDN), "."))
		if fqdn == "" || consoleFQDNs[fqdn] {
			continue
		}
		if filterZone != "" {
			shZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sh.Zone), "."))
			if shZone != "" && shZone != filterZone {
				continue
			}
			if shZone == "" && !strings.HasSuffix(fqdn, "."+filterZone) {
				continue
			}
		}
		n++
	}
	return n
}

// ListServers discovers managed servers across all locally joined pens,
// cryptographically verifying cross-pen host bindings over WireGuard (:41645).
func (s *Server) ListServers(ctx context.Context) (*ServersResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	scanned := state.ScanInstalledPens(s.configBase)
	installedByZone := make(map[string]state.InstalledPen, len(scanned.Pens))
	for _, p := range scanned.Pens {
		installedByZone[p.Zone] = p
	}
	overviewsByZone := s.fetchPenOverviews(ctx, scanned.Pens)

	type consoleCandidate struct {
		pen     state.InstalledPen
		penOv   *agent.DashboardOverviewDTO
		machine agent.DashboardMachineDTO
		fqdn    string
	}
	candidates := make([]consoleCandidate, 0)
	for _, p := range scanned.Pens {
		ov, ok := overviewsByZone[p.Zone]
		if !ok || ov == nil {
			continue
		}
		for _, m := range ov.Machines {
			if m.SharesOnly || !m.Approved || m.NeedsSiteApproval {
				continue
			}
			fqdn, err := validateConsoleFQDN(m.ConsoleFQDN)
			if err != nil {
				continue
			}
			candidates = append(candidates, consoleCandidate{
				pen:     p,
				penOv:   ov,
				machine: m,
				fqdn:    fqdn,
			})
		}
	}

	type consoleProbeResult struct {
		cand consoleCandidate
		ov   *remoteConsoleOverview
		err  error
	}
	results := make([]consoleProbeResult, len(candidates))
	var (
		wg  sync.WaitGroup
		sem = make(chan struct{}, maxProbeWorkers)
	)
	for i, cand := range candidates {
		wg.Add(1)
		go func(idx int, c consoleCandidate) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			probeCtx, cancel := context.WithTimeout(ctx, s.probeTimeout)
			var cov remoteConsoleOverview
			err := s.callAgentRPC(probeCtx, c.pen.Dir, c.pen.Config, http.MethodPost, "/pen-lock/dashboard/machine/overview", machineOverviewRequest{
				ConsoleFQDN: c.fqdn,
			}, &cov)
			cancel()
			if err != nil {
				results[idx] = consoleProbeResult{cand: c, err: err}
				return
			}
			results[idx] = consoleProbeResult{cand: c, ov: &cov}
		}(i, cand)
	}
	wg.Wait()

	servers := make([]ServerSummary, 0, len(results))
	sharesOnlyLinks := make(map[string]string)
	ambiguousLinks := make(map[string]bool)

	for _, res := range results {
		c := res.cand
		serverID := c.pen.Zone + "|" + c.fqdn
		primaryShort := link.ShortPenLabel(c.pen.Zone)
		primaryPubHex, hasPrimaryPub := normalizePubKeyHex64(c.machine.NodePubKeyHex)
		ownerHandle := strings.ToLower(strings.TrimSpace(c.machine.Member))
		if ownerHandle == "" {
			ownerHandle = strings.ToLower(strings.TrimSpace(c.penOv.Me.Handle))
		}
		meHandle := strings.ToLower(strings.TrimSpace(c.penOv.Me.Handle))

		if res.err != nil {
			var rpcErr *agent.PenLockRPCError
			if errors.As(res.err, &rpcErr) && (rpcErr.Status == http.StatusForbidden || rpcErr.Status == http.StatusUnauthorized) {
				// Not authorized to access this console (e.g., another member's server).
				continue
			}
			if ownerHandle != "" && meHandle != "" && ownerHandle != meHandle {
				// Offline server owned by another member: exclude from caller's "My Servers".
				continue
			}
			label := strings.TrimSpace(c.machine.DisplayName)
			if label == "" {
				label = strings.TrimSpace(c.machine.DeviceName)
			}
			if label == "" {
				label = "Server"
			}
			hostname := strings.TrimSpace(c.machine.DeviceName)
			primaryCanShare := hasPrimaryPub && canShareOnPen(c.penOv, c.machine, false)
			primaryPenSummary := ServerPenSummary{
				Zone:          c.pen.Zone,
				ShortName:     primaryShort,
				Primary:       true,
				NodePubKeyHex: primaryPubHex,
				VerifiedInPen: hasPrimaryPub && c.machine.Approved,
				CanShare:      primaryCanShare,
				PenLocked:     c.penOv.Pen.PenLockEnabled,
				ShareCount:    0,
				SubPens:       serverSubPenSummariesForOverview(c.penOv, primaryCanShare),
			}
			servers = append(servers, ServerSummary{
				ID:               serverID,
				Label:            label,
				Hostname:         hostname,
				PrimaryZone:      c.pen.Zone,
				PrimaryShortName: primaryShort,
				ConsoleFQDN:      c.fqdn,
				ShortName:        c.machine.ShortName,
				NodePubKeyHex:    primaryPubHex,
				Online:           false,
				CanManage:        c.machine.CanManage,
				OwnerHandle:      ownerHandle,
				Pens:             []ServerPenSummary{primaryPenSummary},
				TotalShares:      0,
			})
			continue
		}

		cov := res.ov
		consoleFQDNs := map[string]bool{c.fqdn: true}
		if cf := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cov.ConsoleFQDN), ".")); cf != "" {
			consoleFQDNs[cf] = true
		}
		for _, cp := range cov.Pens {
			if cf := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cp.ConsoleFQDN), ".")); cf != "" {
				consoleFQDNs[cf] = true
			}
		}

		seenZones := make(map[string]bool, len(cov.Pens)+1)
		penSummaries := make([]ServerPenSummary, 0, len(cov.Pens)+1)
		for _, cp := range cov.Pens {
			cpZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cp.Zone), "."))
			if cpZone == "" || !state.ValidPACZone(cpZone) || seenZones[cpZone] {
				continue
			}
			seenZones[cpZone] = true

			cpPubHex, hasCPPub := normalizePubKeyHex64(cp.NodePubKeyHex)
			verifiedInPen := false
			canShare := false
			penLocked := cp.PenLocked
			var matchedMachine *agent.DashboardMachineDTO

			if targetOv, exists := overviewsByZone[cpZone]; exists && hasCPPub {
				// Prevent a compromised console from spoofing a different primary pen key
				// or claiming another host/member's node_pubkey_hex on a secondary pen.
				if cpZone == c.pen.Zone {
					if !hasPrimaryPub || cpPubHex == primaryPubHex {
						if tm, ok := findVerifiedMachineByPubKey(targetOv, cpPubHex); ok {
							verifiedInPen = true
							matchedMachine = tm
							penLocked = targetOv.Pen.PenLockEnabled
							canShare = canShareOnPen(targetOv, *tm, false)
						}
					}
				} else if targetPen, installed := installedByZone[cpZone]; installed {
					if tm, ok := findVerifiedMachineByPubKey(targetOv, cpPubHex); ok && isSameMemberMachine(targetOv, *tm) {
						proofCtx, proofCancel := context.WithTimeout(ctx, s.probeTimeout)
						proofErr := s.verifyCrossPenHostBinding(proofCtx, c.pen, c.fqdn, targetPen, cpPubHex, true)
						proofCancel()
						if proofErr == nil {
							verifiedInPen = true
							matchedMachine = tm
							penLocked = targetOv.Pen.PenLockEnabled
							canShare = canShareOnPen(targetOv, *tm, true)
						}
					}
				}
			}

			shareCount := 0
			if len(cp.Shares) > 0 {
				shareCount = countNonConsoleShares(cp.Shares, cpZone, consoleFQDNs)
			} else if len(cov.Shares) > 0 {
				shareCount = countNonConsoleShares(cov.Shares, cpZone, consoleFQDNs)
			} else if cp.ShareCount > 0 {
				shareCount = cp.ShareCount
			}

			penSummaries = append(penSummaries, ServerPenSummary{
				Zone:          cpZone,
				ShortName:     link.ShortPenLabel(cpZone),
				Primary:       cp.Primary || cpZone == c.pen.Zone,
				NodePubKeyHex: cpPubHex,
				VerifiedInPen: verifiedInPen,
				CanShare:      canShare,
				PenLocked:     penLocked,
				ShareCount:    shareCount,
				SubPens:       serverSubPenSummariesForOverview(overviewsByZone[cpZone], canShare),
			})

			if verifiedInPen && matchedMachine != nil && cpPubHex != "" && (matchedMachine.SharesOnly || cpZone != c.pen.Zone) {
				linkKey := cpZone + "|" + cpPubHex
				if existingID, taken := sharesOnlyLinks[linkKey]; taken && existingID != serverID {
					delete(sharesOnlyLinks, linkKey)
					ambiguousLinks[linkKey] = true
				} else if !ambiguousLinks[linkKey] {
					sharesOnlyLinks[linkKey] = serverID
				}
			}
		}

		// Ensure the primary pen is always represented even if a console omitted pens[].
		if !seenZones[c.pen.Zone] {
			primaryCanShare := hasPrimaryPub && canShareOnPen(c.penOv, c.machine, false)
			penSummaries = append(penSummaries, ServerPenSummary{
				Zone:          c.pen.Zone,
				ShortName:     primaryShort,
				Primary:       true,
				NodePubKeyHex: primaryPubHex,
				VerifiedInPen: hasPrimaryPub && c.machine.Approved,
				CanShare:      primaryCanShare,
				PenLocked:     c.penOv.Pen.PenLockEnabled,
				ShareCount:    countNonConsoleShares(cov.Shares, c.pen.Zone, consoleFQDNs),
				SubPens:       serverSubPenSummariesForOverview(c.penOv, primaryCanShare),
			})
		}

		slices.SortFunc(penSummaries, func(a, b ServerPenSummary) int {
			if a.Primary != b.Primary {
				if a.Primary {
					return -1
				}
				return 1
			}
			return strings.Compare(a.Zone, b.Zone)
		})

		totalShares := 0
		if len(cov.Shares) > 0 {
			totalShares = countNonConsoleShares(cov.Shares, "", consoleFQDNs)
		} else {
			for _, ps := range penSummaries {
				totalShares += ps.ShareCount
			}
		}

		hostname := strings.TrimSpace(cov.Hostname)
		if hostname == "" {
			hostname = strings.TrimSpace(c.machine.DeviceName)
		}
		label := strings.TrimSpace(c.machine.DisplayName)
		if label == "" || label == "Connected computer" {
			label = hostname
		}
		if label == "" {
			label = "Server"
		}

		servers = append(servers, ServerSummary{
			ID:               serverID,
			Label:            label,
			Hostname:         hostname,
			Platform:         strings.TrimSpace(cov.Platform),
			PrimaryZone:      c.pen.Zone,
			PrimaryShortName: primaryShort,
			ConsoleFQDN:      c.fqdn,
			ShortName:        c.machine.ShortName,
			NodePubKeyHex:    primaryPubHex,
			Online:           true,
			CanManage:        c.machine.CanManage,
			OwnerHandle:      ownerHandle,
			Pens:             penSummaries,
			TotalShares:      totalShares,
		})
	}

	slices.SortFunc(servers, func(a, b ServerSummary) int {
		la := strings.ToLower(a.Label)
		lb := strings.ToLower(b.Label)
		if la != lb {
			return strings.Compare(la, lb)
		}
		if a.Hostname != b.Hostname {
			return strings.Compare(strings.ToLower(a.Hostname), strings.ToLower(b.Hostname))
		}
		if a.PrimaryZone != b.PrimaryZone {
			return strings.Compare(a.PrimaryZone, b.PrimaryZone)
		}
		return strings.Compare(a.ConsoleFQDN, b.ConsoleFQDN)
	})

	return &ServersResponse{
		Servers:         servers,
		SharesOnlyLinks: sharesOnlyLinks,
	}, nil
}

func (s *Server) handleListServers(w http.ResponseWriter, r *http.Request) {
	resp, err := s.ListServers(r.Context())
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// ServerOverview fetches a remote managed server's overview through its primary
// pen agent and enriches pens[] with cryptographic verification state.
func (s *Server) ServerOverview(ctx context.Context, primaryZone, consoleFQDN string, allPorts bool) (json.RawMessage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	primaryPen, apiErr := s.resolvePenByZoneCore(primaryZone)
	if apiErr != nil {
		return nil, apiErr
	}
	fqdn, err := validateConsoleFQDN(consoleFQDN)
	if err != nil {
		return nil, &APIError{HTTPStatus: http.StatusBadRequest, Message: err.Error()}
	}

	callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var rawObj map[string]json.RawMessage
	if err := s.callAgentRPC(callCtx, primaryPen.Dir, primaryPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/overview", machineOverviewRequest{
		ConsoleFQDN: fqdn,
		All:         allPorts,
	}, &rawObj); err != nil {
		return nil, s.rpcToAPIError("/pen-lock/dashboard/machine/overview", err)
	}
	if rawObj == nil {
		rawObj = make(map[string]json.RawMessage)
	}

	var rawPens []map[string]any
	if pensRaw, exists := rawObj["pens"]; exists && len(bytes.TrimSpace(pensRaw)) > 0 {
		_ = json.Unmarshal(pensRaw, &rawPens)
	}

	// Collect locally joined pens referenced by this console (plus primaryPen)
	// and verify each attached pen cryptographically by (zone, node_pubkey_hex).
	scanned := state.ScanInstalledPens(s.configBase)
	installedByZone := make(map[string]state.InstalledPen, len(scanned.Pens))
	for _, p := range scanned.Pens {
		installedByZone[p.Zone] = p
	}
	wantZones := map[string]bool{primaryPen.Zone: true}
	for _, rp := range rawPens {
		if zStr, ok := rp["zone"].(string); ok {
			z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zStr), "."))
			if z != "" && state.ValidPACZone(z) {
				wantZones[z] = true
			}
		}
	}
	toFetch := make([]state.InstalledPen, 0, len(wantZones))
	for z := range wantZones {
		if ip, exists := installedByZone[z]; exists {
			toFetch = append(toFetch, ip)
		}
	}
	overviewsByZone := s.fetchPenOverviews(callCtx, toFetch)

	var (
		primaryPubHex string
		hasPrimaryPub bool
		primaryMach   *agent.DashboardMachineDTO
	)
	if primaryOv := overviewsByZone[primaryPen.Zone]; primaryOv != nil {
		for i := range primaryOv.Machines {
			m := &primaryOv.Machines[i]
			if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(m.ConsoleFQDN), "."), fqdn) {
				primaryMach = m
				primaryPubHex, hasPrimaryPub = normalizePubKeyHex64(m.NodePubKeyHex)
				break
			}
		}
	}

	enrichedPens := make([]map[string]any, 0, len(rawPens)+1)
	seenZones := make(map[string]bool, len(rawPens)+1)
	for _, rp := range rawPens {
		zStr, _ := rp["zone"].(string)
		cpZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zStr), "."))
		if cpZone == "" || !state.ValidPACZone(cpZone) || seenZones[cpZone] {
			continue
		}
		seenZones[cpZone] = true

		pubStr, _ := rp["node_pubkey_hex"].(string)
		cpPubHex, hasCPPub := normalizePubKeyHex64(pubStr)
		verifiedInPen := false
		canShare := false
		penLocked, _ := rp["pen_locked"].(bool)

		if targetOv, exists := overviewsByZone[cpZone]; exists && hasCPPub {
			if cpZone == primaryPen.Zone {
				if !hasPrimaryPub || cpPubHex == primaryPubHex {
					if tm, found := findVerifiedMachineByPubKey(targetOv, cpPubHex); found {
						verifiedInPen = true
						penLocked = targetOv.Pen.PenLockEnabled
						canShare = canShareOnPen(targetOv, *tm, false)
					}
				}
			} else if targetPen, installed := installedByZone[cpZone]; installed {
				if tm, found := findVerifiedMachineByPubKey(targetOv, cpPubHex); found && isSameMemberMachine(targetOv, *tm) {
					proofCtx, proofCancel := context.WithTimeout(callCtx, s.probeTimeout)
					proofErr := s.verifyCrossPenHostBinding(proofCtx, primaryPen, fqdn, targetPen, cpPubHex, true)
					proofCancel()
					if proofErr == nil {
						verifiedInPen = true
						penLocked = targetOv.Pen.PenLockEnabled
						canShare = canShareOnPen(targetOv, *tm, true)
					}
				}
			}
		}

		entry := make(map[string]any, len(rp)+4)
		for k, v := range rp {
			entry[k] = v
		}
		// SP-MED-19 + GS-HIGH-13: Never preserve untrusted remote server console
		// subpens[] or port_shares[].
		delete(entry, "subpens")
		delete(entry, "port_shares")
		entry["zone"] = cpZone
		entry["short_name"] = link.ShortPenLabel(cpZone)
		if cpPubHex != "" {
			entry["node_pubkey_hex"] = cpPubHex
		}
		if cpZone == primaryPen.Zone {
			entry["primary"] = true
		}
		entry["verified_in_pen"] = verifiedInPen
		entry["can_share"] = canShare
		entry["pen_locked"] = penLocked
		if subPens := serverSubPenSummariesForOverview(overviewsByZone[cpZone], canShare); len(subPens) > 0 {
			entry["subpens"] = subPens
		}
		enrichedPens = append(enrichedPens, entry)
	}

	if !seenZones[primaryPen.Zone] {
		primaryOv := overviewsByZone[primaryPen.Zone]
		penLocked := primaryOv != nil && primaryOv.Pen.PenLockEnabled
		canShare := primaryMach != nil && hasPrimaryPub && canShareOnPen(primaryOv, *primaryMach, false)
		primaryEntry := map[string]any{
			"zone":            primaryPen.Zone,
			"short_name":      link.ShortPenLabel(primaryPen.Zone),
			"primary":         true,
			"node_pubkey_hex": primaryPubHex,
			"verified_in_pen": primaryMach != nil && hasPrimaryPub && primaryMach.Approved,
			"can_share":       canShare,
			"pen_locked":      penLocked,
			"share_count":     0,
		}
		if subPens := serverSubPenSummariesForOverview(primaryOv, canShare); len(subPens) > 0 {
			primaryEntry["subpens"] = subPens
		}
		enrichedPens = append(enrichedPens, primaryEntry)
	}

	slices.SortFunc(enrichedPens, func(a, b map[string]any) int {
		ap, _ := a["primary"].(bool)
		bp, _ := b["primary"].(bool)
		if ap != bp {
			if ap {
				return -1
			}
			return 1
		}
		az, _ := a["zone"].(string)
		bz, _ := b["zone"].(string)
		return strings.Compare(az, bz)
	})

	if b, err := json.Marshal(enrichedPens); err == nil {
		rawObj["pens"] = b
	}
	if b, err := json.Marshal(primaryPen.Zone); err == nil {
		rawObj["primary_zone"] = b
	}
	// GS-HIGH-13: Never trust raw remote-console port_shares; always replace
	// top-level port_shares strictly from verified primary-pen overview data
	// matching primaryPubHex (and PenLockVerified on locked pens).
	type verifiedServerPortShare struct {
		agent.DashboardPortShareDTO
		Zone string `json:"zone"`
	}
	verifiedPortShares := make([]verifiedServerPortShare, 0)
	if primaryOv := overviewsByZone[primaryPen.Zone]; primaryOv != nil && hasPrimaryPub {
		penLocked := primaryOv.Pen.PenLockEnabled
		for _, ps := range primaryOv.PortShares {
			psPub, ok := normalizePubKeyHex64(ps.NodePubKeyHex)
			if !ok || psPub != primaryPubHex {
				continue
			}
			if penLocked && (!ps.PenLockVerified || ps.NeedsApproval) {
				continue
			}
			verifiedPortShares = append(verifiedPortShares, verifiedServerPortShare{
				DashboardPortShareDTO: ps,
				Zone:                  primaryPen.Zone,
			})
		}
	}
	if b, err := json.Marshal(verifiedPortShares); err == nil {
		rawObj["port_shares"] = b
	}
	encoded, err := json.Marshal(rawObj)
	if err != nil {
		return nil, &APIError{HTTPStatus: http.StatusInternalServerError, Message: "failed to encode server overview"}
	}
	return json.RawMessage(encoded), nil
}

func (s *Server) handleServerOverview(w http.ResponseWriter, r *http.Request) {
	var req serverOverviewRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	raw, err := s.ServerOverview(r.Context(), req.PrimaryZone, req.ConsoleFQDN, req.All)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeRawJSON(w, http.StatusOK, raw)
}

// ServerFolders lists browseable folders on a remote managed server.
func (s *Server) ServerFolders(ctx context.Context, primaryZone, consoleFQDN, dirPath string) (json.RawMessage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	primaryPen, apiErr := s.resolvePenByZoneCore(primaryZone)
	if apiErr != nil {
		return nil, apiErr
	}
	fqdn, err := validateConsoleFQDN(consoleFQDN)
	if err != nil {
		return nil, &APIError{HTTPStatus: http.StatusBadRequest, Message: err.Error()}
	}
	callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var raw json.RawMessage
	if err := s.callAgentRPC(callCtx, primaryPen.Dir, primaryPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/folders", machineFoldersRequest{
		ConsoleFQDN: fqdn,
		Path:        dirPath,
	}, &raw); err != nil {
		return nil, s.rpcToAPIError("/pen-lock/dashboard/machine/folders", err)
	}
	return raw, nil
}

func (s *Server) handleServerFolders(w http.ResponseWriter, r *http.Request) {
	var req serverFoldersRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	raw, err := s.ServerFolders(r.Context(), req.PrimaryZone, req.ConsoleFQDN, req.Path)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeRawJSON(w, http.StatusOK, raw)
}

// ServerShare creates a share on a managed server, delegating same-pen targets
// directly to the primary pen agent and orchestrating fresh WireGuard host
// proof-of-possession + 3-step split-plane verification/attestation for
// cross-pen targets.
func (s *Server) ServerShare(ctx context.Context, req ServerShareRequest) (*agent.DashboardMachineShareResp, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	primaryPen, apiErr := s.resolvePenByZoneCore(req.PrimaryZone)
	if apiErr != nil {
		return nil, apiErr
	}
	fqdn, err := validateConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		return nil, &APIError{HTTPStatus: http.StatusBadRequest, Message: err.Error()}
	}

	targetType := strings.TrimSpace(req.Kind)
	if targetType == "" {
		targetType = strings.TrimSpace(req.TargetType)
	}
	targetType = strings.ToLower(targetType)
	if targetType != "" && targetType != "folder" && targetType != "port" && targetType != "url" {
		return nil, &APIError{HTTPStatus: http.StatusBadRequest, Message: "kind must be folder, port, or url"}
	}
	target := req.Target
	if targetType != "folder" {
		target = strings.TrimSpace(target)
	}
	if strings.TrimSpace(target) == "" {
		return nil, &APIError{HTTPStatus: http.StatusBadRequest, Message: "target is required"}
	}

	req.Name = strings.TrimSpace(req.Name)
	req.SubPen = strings.ToLower(strings.TrimSpace(req.SubPen))
	if req.SubPen != "" {
		if err := penlock.ValidateSubPenSlug(req.SubPen); err != nil {
			return nil, &APIError{HTTPStatus: http.StatusBadRequest, Message: err.Error()}
		}
	}
	req.Note = strings.TrimSpace(req.Note)
	req.ConfirmDangerousTarget = strings.TrimSpace(req.ConfirmDangerousTarget)
	rawTargetZone := strings.ToLower(strings.TrimSpace(req.TargetZone))

	// Same-pen share: delegate directly to primary pen's existing machine/share RPC.
	if rawTargetZone == "" || rawTargetZone == primaryPen.Zone {
		callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		var resp agent.DashboardMachineShareResp
		if err := s.callAgentRPC(callCtx, primaryPen.Dir, primaryPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/share", machineShareRequest{
			ConsoleFQDN:            fqdn,
			Name:                   req.Name,
			SubPen:                 req.SubPen,
			TargetType:             targetType,
			Target:                 target,
			Note:                   req.Note,
			Private:                req.Private,
			Unlisted:               req.Unlisted,
			PenOnly:                req.PenOnly,
			IdentityHeaders:        req.IdentityHeaders,
			ConfirmDangerousTarget: req.ConfirmDangerousTarget,
		}, &resp); err != nil {
			return nil, s.rpcToAPIError("/pen-lock/dashboard/machine/share", err)
		}
		return &resp, nil
	}

	// Cross-pen share: split-plane orchestration across targetPen and primaryPen.
	targetPen, apiErr := s.resolvePenByZoneCore(rawTargetZone)
	if apiErr != nil {
		return nil, apiErr
	}
	targetPubHex, ok := normalizePubKeyHex64(req.TargetNodePubKeyHex)
	if !ok {
		return nil, &APIError{
			HTTPStatus: http.StatusBadRequest,
			Message:    "valid 64-hex target_node_pubkey_hex is required for cross-pen share",
		}
	}

	// 0. Cryptographically prove that primaryPen's console and targetPen's
	// targetPubHex reside on the same hostd daemon (fresh uncached challenge!).
	proofCtx, proofCancel := context.WithTimeout(ctx, 15*time.Second)
	err = s.verifyCrossPenHostBinding(proofCtx, primaryPen, fqdn, targetPen, targetPubHex, false)
	proofCancel()
	if err != nil {
		return nil, s.rpcToAPIError("/pen-lock/dashboard/machine/verify-host-proof", err)
	}

	// 1. Pre-flight on target pen (fails closed before touching the console).
	preCtx, preCancel := context.WithTimeout(ctx, 20*time.Second)
	var preResp agent.DashboardMachinePreflightShareResp
	err = s.callAgentRPC(preCtx, targetPen.Dir, targetPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/preflight-share", agent.DashboardMachinePreflightShareReq{
		TargetNodePubKeyHex: targetPubHex,
		Name:                req.Name,
		SubPen:              req.SubPen,
		Private:             req.Private,
	}, &preResp)
	preCancel()
	if err != nil {
		return nil, s.rpcToAPIError("/pen-lock/dashboard/machine/preflight-share", err)
	}

	// 2. Relay share creation to the console via primary pen agent.
	relayCtx, relayCancel := context.WithTimeout(ctx, 45*time.Second)
	var relayResp agent.DashboardMachineRelayShareResp
	err = s.callAgentRPC(relayCtx, primaryPen.Dir, primaryPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/relay-share", agent.DashboardMachineRelayShareReq{
		ConsoleFQDN:            fqdn,
		TargetZone:             targetPen.Zone,
		Name:                   req.Name,
		SubPen:                 req.SubPen,
		Kind:                   targetType,
		TargetType:             targetType,
		Target:                 target,
		Note:                   req.Note,
		Private:                req.Private,
		Unlisted:               req.Unlisted,
		PenOnly:                req.PenOnly,
		IdentityHeaders:        req.IdentityHeaders,
		ConfirmDangerousTarget: req.ConfirmDangerousTarget,
	}, &relayResp)
	relayCancel()
	if err != nil {
		return nil, s.rpcToAPIError("/pen-lock/dashboard/machine/relay-share", err)
	}

	shareFQDN := strings.TrimSpace(relayResp.ShareFQDN)
	if shareFQDN == "" {
		shareFQDN = strings.TrimSpace(relayResp.FQDN)
	}
	shareURL := strings.TrimSpace(relayResp.URL)
	if shareURL == "" && shareFQDN != "" {
		shareURL = "https://" + shareFQDN + "/"
	}
	pendingPubHex := strings.TrimSpace(relayResp.NodePubKeyHex)
	if pendingPubHex == "" && relayResp.PendingSiteApproval != nil {
		pendingPubHex = strings.TrimSpace(relayResp.PendingSiteApproval.NodePubKeyHex)
	}

	// 3. Complete Pen Lock SiteAttestation on target pen agent.
	attCtx, attCancel := context.WithTimeout(ctx, 30*time.Second)
	var attestResp agent.DashboardMachineAttestShareResp
	err = s.callAgentRPC(attCtx, targetPen.Dir, targetPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/attest-share", agent.DashboardMachineAttestShareReq{
		TargetNodePubKeyHex:  targetPubHex,
		ShareFQDN:            shareFQDN,
		RequestedName:        req.Name,
		SubPen:               req.SubPen,
		Private:              req.Private,
		PendingNodePubKeyHex: pendingPubHex,
	}, &attestResp)
	attCancel()
	if err != nil {
		status := mapRPCErrorStatus(err)
		var rpcErr *agent.PenLockRPCError
		isFQDNMismatch := errors.As(err, &rpcErr) && rpcErr.Code == "share_fqdn_mismatch"
		if status == http.StatusBadRequest || status == http.StatusForbidden || status == http.StatusConflict || isFQDNMismatch {
			return nil, s.rpcToAPIError("/pen-lock/dashboard/machine/attest-share", err)
		}
		// SP-LOW-11: Never return 200 OK if relay-share returned a shareFQDN
		// outside targetPen.Zone or inconsistent with req.SubPen.
		normReturnedFQDN := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(shareFQDN), "."))
		if penlock.ValidateSiteFQDNForOwner(normReturnedFQDN, targetPen.Zone) != nil {
			return nil, &APIError{
				HTTPStatus: http.StatusBadGateway,
				Message:    fmt.Sprintf("remote machine returned invalid share fqdn %q for %s", shareFQDN, targetPen.Zone),
			}
		}
		if req.SubPen != "" {
			if labels, lerr := penlock.SiteRelativeLabels(normReturnedFQDN, targetPen.Zone); lerr != nil || len(labels) != 2 || labels[1] != req.SubPen {
				return nil, &APIError{
					HTTPStatus: http.StatusConflict,
					Message:    fmt.Sprintf("remote machine returned share fqdn %q outside sub-pen %q", shareFQDN, req.SubPen),
					Code:       "share_fqdn_mismatch",
				}
			}
		}
		return &agent.DashboardMachineShareResp{
			OK:            true,
			Share:         relayResp.Share,
			FQDN:          shareFQDN,
			URL:           shareURL,
			Attested:      false,
			AttestWarning: fmt.Sprintf("Share was created on the server, but automatic Pen Lock approval on %s failed: %s", link.ShortPenLabel(targetPen.Zone), penapi.SanitizeAPIErrorMsg(err.Error())),
		}, nil
	}

	finalFQDN := attestResp.FQDN
	if finalFQDN == "" {
		finalFQDN = shareFQDN
	}
	finalURL := attestResp.URL
	if finalURL == "" {
		finalURL = shareURL
	}
	return &agent.DashboardMachineShareResp{
		OK:            true,
		Share:         relayResp.Share,
		FQDN:          finalFQDN,
		URL:           finalURL,
		Attested:      attestResp.Attested,
		AttestWarning: attestResp.AttestWarning,
	}, nil
}

func (s *Server) handleServerShare(w http.ResponseWriter, r *http.Request) {
	var req ServerShareRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	resp, err := s.ServerShare(r.Context(), req)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// ServerStopShare stops a share on a managed server, delegating same-pen targets
// directly to the primary pen agent and orchestrating fresh WireGuard host
// proof-of-possession + 3-step split-plane verification/tombstone for cross-pen
// targets.
func (s *Server) ServerStopShare(ctx context.Context, req ServerStopShareRequest) (*agent.DashboardMachineStopShareResp, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	primaryPen, apiErr := s.resolvePenByZoneCore(req.PrimaryZone)
	if apiErr != nil {
		return nil, apiErr
	}
	fqdn, err := validateConsoleFQDN(req.ConsoleFQDN)
	if err != nil {
		return nil, &APIError{HTTPStatus: http.StatusBadRequest, Message: err.Error()}
	}

	req.FQDN = strings.TrimSpace(req.FQDN)
	req.Name = strings.TrimSpace(req.Name)
	if req.FQDN == "" && req.Name == "" {
		return nil, &APIError{HTTPStatus: http.StatusBadRequest, Message: "fqdn is required"}
	}
	rawTargetZone := strings.ToLower(strings.TrimSpace(req.TargetZone))

	// Same-pen stop: delegate directly to primary pen's existing machine/stop-share RPC.
	if rawTargetZone == "" || rawTargetZone == primaryPen.Zone {
		callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		var resp agent.DashboardMachineStopShareResp
		if err := s.callAgentRPC(callCtx, primaryPen.Dir, primaryPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/stop-share", machineStopShareRequest{
			ConsoleFQDN: fqdn,
			Zone:        primaryPen.Zone,
			FQDN:        req.FQDN,
			Name:        req.Name,
		}, &resp); err != nil {
			return nil, s.rpcToAPIError("/pen-lock/dashboard/machine/stop-share", err)
		}
		return &resp, nil
	}

	// Cross-pen stop: verify on target -> relay stop on primary -> tombstone on target.
	targetPen, apiErr := s.resolvePenByZoneCore(rawTargetZone)
	if apiErr != nil {
		return nil, apiErr
	}
	targetPubHex, ok := normalizePubKeyHex64(req.TargetNodePubKeyHex)
	if !ok {
		return nil, &APIError{
			HTTPStatus: http.StatusBadRequest,
			Message:    "valid 64-hex target_node_pubkey_hex is required for cross-pen stop-share",
		}
	}

	// 0. Cryptographically prove that primaryPen's console and targetPen's
	// targetPubHex reside on the same hostd daemon (fresh uncached challenge!).
	proofCtx, proofCancel := context.WithTimeout(ctx, 15*time.Second)
	err = s.verifyCrossPenHostBinding(proofCtx, primaryPen, fqdn, targetPen, targetPubHex, false)
	proofCancel()
	if err != nil {
		return nil, s.rpcToAPIError("/pen-lock/dashboard/machine/verify-host-proof", err)
	}

	// 1. Verify active site binding & server authorization on target pen.
	verCtx, verCancel := context.WithTimeout(ctx, 20*time.Second)
	var verifyResp agent.DashboardMachineVerifyStopShareResp
	err = s.callAgentRPC(verCtx, targetPen.Dir, targetPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/verify-stop-share", agent.DashboardMachineVerifyStopShareReq{
		TargetNodePubKeyHex: targetPubHex,
		FQDN:                req.FQDN,
		Name:                req.Name,
	}, &verifyResp)
	verCancel()
	if err != nil {
		return nil, s.rpcToAPIError("/pen-lock/dashboard/machine/verify-stop-share", err)
	}

	shareFQDN := strings.TrimSpace(verifyResp.FQDN)
	if shareFQDN == "" {
		shareFQDN = req.FQDN
	}

	// 2. Relay stop-share to the console via primary pen agent.
	relayCtx, relayCancel := context.WithTimeout(ctx, 30*time.Second)
	var relayResp agent.DashboardMachineRelayStopShareResp
	err = s.callAgentRPC(relayCtx, primaryPen.Dir, primaryPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/relay-stop-share", agent.DashboardMachineRelayStopShareReq{
		ConsoleFQDN: fqdn,
		TargetZone:  targetPen.Zone,
		FQDN:        shareFQDN,
		Name:        verifyResp.ForwardName,
	}, &relayResp)
	relayCancel()
	if err != nil {
		return nil, s.rpcToAPIError("/pen-lock/dashboard/machine/relay-stop-share", err)
	}

	// 3. Best-effort Pen Lock site unshare tombstone on target pen agent.
	unshareCtx, unshareCancel := context.WithTimeout(ctx, 20*time.Second)
	var unshareResp agent.DashboardMachineUnshareSiteResp
	err = s.callAgentRPC(unshareCtx, targetPen.Dir, targetPen.Config, http.MethodPost, "/pen-lock/dashboard/machine/unshare-site", agent.DashboardMachineUnshareSiteReq{
		TargetNodePubKeyHex: targetPubHex,
		FQDN:                shareFQDN,
	}, &unshareResp)
	unshareCancel()
	if err != nil {
		return &agent.DashboardMachineStopShareResp{
			OK:              true,
			UnsharedPenLock: false,
			Warning:         fmt.Sprintf("Stopped share on server, but Pen Lock cleanup on %s failed: %s", link.ShortPenLabel(targetPen.Zone), penapi.SanitizeAPIErrorMsg(err.Error())),
		}, nil
	}
	return &agent.DashboardMachineStopShareResp{
		OK:              true,
		UnsharedPenLock: unshareResp.UnsharedPenLock,
		Warning:         unshareResp.Warning,
	}, nil
}

func (s *Server) handleServerStopShare(w http.ResponseWriter, r *http.Request) {
	var req ServerStopShareRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{OK: false, Error: err.Error()})
		return
	}
	resp, err := s.ServerStopShare(r.Context(), req)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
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
