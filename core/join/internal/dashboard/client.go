package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/console"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// APIError represents an error returned by local dashboard orchestration with
// its HTTP status and structured remote error metadata preserved for both HTTP
// handlers and headless CLI callers.
type APIError struct {
	HTTPStatus   int
	Message      string
	Code         string
	ActiveShares []string
	ConfirmToken string
	Reason       string
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// ServerOverviewPen describes one connected pen in a ServerOverview response,
// enriched with cryptographic verification and share permissions.
type ServerOverviewPen struct {
	Zone           string                `json:"zone"`
	ShortName      string                `json:"short_name"`
	Primary        bool                  `json:"primary"`
	PenLocked      bool                  `json:"pen_locked"`
	ConsoleFQDN    string                `json:"console_fqdn,omitempty"`
	ConsoleEnabled bool                  `json:"console_enabled"`
	NodePubKeyHex  string                `json:"node_pubkey_hex,omitempty"`
	VerifiedInPen  bool                  `json:"verified_in_pen"`
	CanShare       bool                  `json:"can_share"`
	ShareCount     int                   `json:"share_count"`
	Shares         []console.ShareView   `json:"shares,omitempty"`
	SubPens        []ServerSubPenSummary `json:"subpens,omitempty"`
}

// ServerOverview is the typed view decoded from Client.ServerOverview.
type ServerOverview struct {
	Mode          string                `json:"mode,omitempty"`
	Hostname      string                `json:"hostname"`
	Platform      string                `json:"platform,omitempty"`
	PrimaryZone   string                `json:"primary_zone,omitempty"`
	PrimaryPen    string                `json:"primary_pen,omitempty"`
	ConsoleFQDN   string                `json:"console_fqdn,omitempty"`
	CanConnectPen bool                  `json:"can_connect_pen,omitempty"`
	Shares        []console.ShareView   `json:"shares"`
	Servers       []console.LocalServer `json:"servers"`
	Pens          []ServerOverviewPen   `json:"pens"`
}

// DecodeServerOverview parses the raw JSON payload returned by ServerOverview
// into a typed ServerOverview structure.
func DecodeServerOverview(raw json.RawMessage) (*ServerOverview, error) {
	var ov ServerOverview
	if err := json.Unmarshal(raw, &ov); err != nil {
		return nil, err
	}
	return &ov, nil
}

// DecodeServerFolders parses the raw JSON payload returned by ServerFolders
// into a typed console.FolderListing structure.
func DecodeServerFolders(raw json.RawMessage) (*console.FolderListing, error) {
	var listing console.FolderListing
	if err := json.Unmarshal(raw, &listing); err != nil {
		return nil, err
	}
	return &listing, nil
}

// ClientOptions configures a headless local dashboard orchestration Client.
type ClientOptions struct {
	ConfigBase   string
	Logger       *slog.Logger
	CallAgentRPC func(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error
	ProbeTimeout time.Duration
	NowFn        func() time.Time
}

// Client exposes the multi-pen / My Servers orchestration API without binding
// HTTP listeners, registering browser routes, or minting auth tokens.
type Client struct {
	srv *Server
}

// NewClient constructs a headless local dashboard Client using configBase
// (or state.ConfigBase() when empty).
func NewClient(configBase string) *Client {
	return NewClientWithOptions(ClientOptions{ConfigBase: configBase})
}

// NewClientWithOptions constructs a headless local dashboard Client with
// explicit dependencies (for custom config directories or testing).
func NewClientWithOptions(opts ClientOptions) *Client {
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
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	probeTimeout := opts.ProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = defaultProbeWindow
	}
	return &Client{
		srv: &Server{
			configBase:   configBase,
			logger:       logger,
			callAgentRPC: rpcFn,
			nowFn:        nowFn,
			probeTimeout: probeTimeout,
		},
	}
}

var errNilDashboardClient = errors.New("dashboard client is not initialized")

// ListServers discovers managed servers across all locally joined pens,
// cryptographically verifying cross-pen host bindings over WireGuard (:41645).
func (c *Client) ListServers(ctx context.Context) (*ServersResponse, error) {
	if c == nil || c.srv == nil {
		return nil, errNilDashboardClient
	}
	return c.srv.ListServers(ctx)
}

// ServerOverview fetches a remote managed server's overview through its primary
// pen agent and enriches attached pens with cryptographic verification state.
func (c *Client) ServerOverview(ctx context.Context, primaryZone, consoleFQDN string, allPorts bool) (json.RawMessage, error) {
	if c == nil || c.srv == nil {
		return nil, errNilDashboardClient
	}
	return c.srv.ServerOverview(ctx, primaryZone, consoleFQDN, allPorts)
}

// ServerFolders lists browseable folders on a remote managed server through its
// primary pen agent.
func (c *Client) ServerFolders(ctx context.Context, primaryZone, consoleFQDN, dirPath string) (json.RawMessage, error) {
	if c == nil || c.srv == nil {
		return nil, errNilDashboardClient
	}
	return c.srv.ServerFolders(ctx, primaryZone, consoleFQDN, dirPath)
}

// ServerShare creates a share on a managed server, using the exact same
// WireGuard host proof-of-possession and 3-step split-plane orchestration as
// the local web dashboard for cross-pen targets.
func (c *Client) ServerShare(ctx context.Context, req ServerShareRequest) (*agent.DashboardMachineShareResp, error) {
	if c == nil || c.srv == nil {
		return nil, errNilDashboardClient
	}
	return c.srv.ServerShare(ctx, req)
}

// ServerStopShare stops a share on a managed server, using the exact same
// WireGuard host proof-of-possession and 3-step split-plane orchestration as
// the local web dashboard for cross-pen targets.
func (c *Client) ServerStopShare(ctx context.Context, req ServerStopShareRequest) (*agent.DashboardMachineStopShareResp, error) {
	if c == nil || c.srv == nil {
		return nil, errNilDashboardClient
	}
	return c.srv.ServerStopShare(ctx, req)
}
