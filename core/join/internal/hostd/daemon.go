package hostd

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"

	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/bridge"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/share"
	"github.com/galderwood/hogman/core/join/internal/state"
)

const (
	hostdDefaultConsoleNoteFallback  = "Connected computer"
	hostdDefaultConsoleNoteMaxRunes  = 64
	hostdPinSyncPollAttempts         = 30
	hostdPinSyncPollInterval         = time.Second
	hostdPenLockSyncInterval         = 5 * time.Minute
	hostdRollbackAPITimeout          = 10 * time.Second
	hostdMeshUpTimeout               = 2 * time.Minute
	hostdNameClaimRetryWindow        = 90 * time.Second
	hostdDeferredConsoleRetryInitial = 2 * time.Second
	hostdDeferredConsoleRetryMax     = 15 * time.Second
	wgInternalMaxConnsPerPeerIP      = 8
	wgInternalMaxTotalConns          = 64
	wgInternalReadTimeout            = 10 * time.Second
	wgInternalWriteTimeout           = 10 * time.Second
)

// defaultConsoleNote returns this computer's short hostname (stripped of any
// .local or domain suffix, trimmed, and bounded to 64 printable runes) as the
// default unlisted console display name, falling back to "Connected computer".
func defaultConsoleNote() string {
	host, err := os.Hostname()
	if err != nil {
		return hostdDefaultConsoleNoteFallback
	}
	return formatDefaultConsoleNote(host)
}

func formatDefaultConsoleNote(raw string) string {
	host := strings.TrimSpace(raw)
	if idx := strings.IndexByte(host, '.'); idx >= 0 {
		host = host[:idx]
	}
	host = strings.TrimSpace(host)
	var b strings.Builder
	count := 0
	for _, r := range host {
		if !unicode.IsPrint(r) {
			continue
		}
		if count >= hostdDefaultConsoleNoteMaxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return hostdDefaultConsoleNoteFallback
	}
	return cleaned
}

// Sentinel errors returned by Daemon lifecycle operations.
var (
	ErrDaemonClosed         = errors.New("hostd: daemon is closed")
	ErrDaemonAlreadyStarted = errors.New("hostd: daemon already started")
	ErrDaemonNotStarted     = errors.New("hostd: daemon not started")
	ErrInvalidShareSpec     = errors.New("hostd: invalid share specification")
)

// PenLockVerifier extends share.PenLockVerifier with the read-only TKA state ID,
// device attestation verification (for server self-attestation binding), and
// verified site-resolution queries needed by hostd to compute SAS codes, bind
// remote console ownership, and detect shares awaiting Pen Lock site approval.
type PenLockVerifier interface {
	share.PenLockVerifier
	VerifyDevice(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error)
	TKAStateID() ([penlock.StateIDSize]byte, error)
	ResolveVerifiedSite(fqdn string, nowUnix int64) (verify.SiteResolution, error)
}

// PenRuntime is the minimal seam between Daemon and a single connected pen's
// live WireGuard/tsnet mesh node, Pen Lock manager, and listeners.
type PenRuntime interface {
	MeshHTTPClient() *http.Client
	PenLockVerifier() PenLockVerifier
	NodePublicKey() ([penlock.PubKeySize]byte, error)
	PeerLookup() PeerLookupFunc
	ListenTLS(tlsCfg *tls.Config) (net.Listener, error)
	StartWGInternalServer(ctx context.Context, hostProofHandler, subPenNotifyHandler http.Handler) error
	SyncPenLock(ctx context.Context) error
	Close() error
}

// Optional hooks implemented by production tsnetPenRuntime (and optional test fakes).
type needsLoginChecker interface {
	CheckNeedsLogin(ctx context.Context) bool
}

type removalWatcher interface {
	WatchRemoval(ctx context.Context) error
}

type sessionInvalidationBinder interface {
	SetSessionInvalidationHooks(onPenLockChange func(), onLockPinViolation func())
}

// PenRuntimeOpenParams provides the per-pen directory, non-secret config, and
// strictly in-memory initial enrollment credentials to PenRuntimeOpener.
// AuthKey is consumed strictly in memory during enrollment and never persisted.
type PenRuntimeOpenParams struct {
	PenDir     string
	Config     PenConfig
	AuthKey    string
	PendingPin *share.PendingSharePin
	Logger     *slog.Logger
	Now        func() time.Time
}

// PenRuntimeOpener constructs and connects a PenRuntime for one pen.
type PenRuntimeOpener func(ctx context.Context, params PenRuntimeOpenParams) (PenRuntime, error)

// DaemonConfig configures a multi-pen multiplexed hostd Daemon.
type DaemonConfig struct {
	HostsBase      string
	ConfigBase     string
	ConsoleHandler http.Handler
	RouterCfg      RouterConfig
	Logger         *slog.Logger
	Now            func() time.Time
	OpenPenRuntime PenRuntimeOpener

	// NewHostCertManager optionally overrides per-hostname CertManager creation
	// inside each pen's isolated MultiCertManager (for deterministic tests).
	// When nil, production *share.CertManager instances are created.
	NewHostCertManager func(share.ACMEConfig) (HostCertHandle, error)
}

// ConnectRequest carries parameters for enrolling this machine on a pen.
// AuthKey is consumed strictly in memory and never persisted or logged.
type ConnectRequest struct {
	Zone           string
	LoginServer    string
	DNSServer      string
	ControlCA      string
	Hostname       string
	AuthKey        string
	PendingPin     *share.PendingSharePin
	PenLocked      bool
	OwnerMemberUID string
	NoConsole      bool
	ConsoleNote    string
}

// PenSummary describes a connected pen's current status, console state, SAS
// fingerprints, and active shares.
type PenSummary struct {
	Zone                 string                `json:"zone"`
	Running              bool                  `json:"running"`
	Primary              bool                  `json:"primary"`
	PenLocked            bool                  `json:"pen_locked"`
	OwnerMemberUID       string                `json:"owner_member_uid,omitempty"`
	ConsoleFQDN          string                `json:"console_fqdn,omitempty"`
	ConsoleEnabled       bool                  `json:"console_enabled"`
	PendingConsole       bool                  `json:"pending_console,omitempty"`
	NodePubKeyHex        string                `json:"node_pubkey_hex,omitempty"`
	DeviceSAS            string                `json:"device_sas,omitempty"`
	ConsoleSiteSAS       string                `json:"console_site_sas,omitempty"`
	Shares               []ShareSpec           `json:"shares,omitempty"`
	PortShares           []PortShareSpec       `json:"port_shares,omitempty"`
	PendingSiteApprovals []PendingSiteApproval `json:"pending_site_approvals,omitempty"`
}

// PortConfirmationError is returned when a port share targets a sensitive port
// (11434, 25575, 1080, 3128, 8118) without ConfirmPort == true.
type PortConfirmationError struct {
	Port  uint16
	Label string
	Code  string
	Msg   string
}

func (e *PortConfirmationError) Error() string {
	if e == nil {
		return ""
	}
	return e.Msg
}

func (e *PortConfirmationError) Unwrap() error {
	return portshare.ErrPortConfirmationRequired
}

// PortShareRequest carries parameters for Daemon.EnsurePortShare.
type PortShareRequest struct {
	Name               string   `json:"name"`
	SubPen             string   `json:"subpen,omitempty"`
	Proto              string   `json:"proto"`
	Ports              []uint16 `json:"ports"`
	Note               string   `json:"note,omitempty"`
	AllowFragmentedUDP bool     `json:"allow_fragmented_udp,omitempty"`
	ConfirmPort        bool     `json:"confirm_port,omitempty"`
}

// PendingPortShareApproval describes the out-of-band Pen Lock approval required
// for a newly added port share on a locked pen.
type PendingPortShareApproval struct {
	Name              string `json:"name"`
	SubPen            string `json:"subpen,omitempty"`
	NodePubKeyHex     string `json:"node_pubkey_hex"`
	PortShareSAS      string `json:"port_share_sas,omitempty"`
	PortShareSASCode  string `json:"port_share_sas_code,omitempty"`
	PortShareSASWords string `json:"port_share_sas_words,omitempty"`
	ApproveCmd        string `json:"approve_cmd"`
}

// PortShareEnsureResult is returned by Daemon.EnsurePortShare.
type PortShareEnsureResult struct {
	PortShare                PortShareSpec             `json:"port_share"`
	Running                  bool                      `json:"running"`
	ActiveFlows              int                       `json:"active_flows"`
	NeedsPenLockApproval     bool                      `json:"needs_pen_lock_approval,omitempty"`
	ApproveCmd               string                    `json:"approve_cmd,omitempty"`
	PendingPortShareApproval *PendingPortShareApproval `json:"pending_port_share_approval,omitempty"`
}

// PortShareStatus is a live status snapshot for one configured port share.
type PortShareStatus struct {
	Zone                 string        `json:"zone"`
	PortShare            PortShareSpec `json:"port_share"`
	Running              bool          `json:"running"`
	ActiveFlows          int           `json:"active_flows"`
	PenLocked            bool          `json:"pen_locked,omitempty"`
	NeedsPenLockApproval bool          `json:"needs_pen_lock_approval,omitempty"`
	ApproveCmd           string        `json:"approve_cmd,omitempty"`
}

// PendingSiteApproval describes the out-of-band Pen Lock approval required for
// a newly added share on a locked pen.
type PendingSiteApproval struct {
	FQDN          string `json:"fqdn"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	SiteSAS       string `json:"site_sas,omitempty"`
	ApproveCmd    string `json:"approve_cmd"`
}

// ShareAddResult is returned by Daemon.AddShare.
type ShareAddResult struct {
	Share               ShareSpec            `json:"share"`
	PendingSiteApproval *PendingSiteApproval `json:"pending_site_approval,omitempty"`
}

// DaemonStatus is the point-in-time summary of all pens managed by Daemon.
type DaemonStatus struct {
	Running    bool         `json:"running"`
	PrimaryPen string       `json:"primary_pen,omitempty"`
	Pens       []PenSummary `json:"pens"`
}

type penRunner struct {
	zone         string
	penDir       string
	runtime      PenRuntime
	certs        *MultiCertManager
	router       *Router
	portShareSrv *portShareServer
	proofs       *hostProofStore
	subPenCache  *unlockedSubPenCache
	onDemandSync *share.PenLockOnDemandSyncGate
	ln           net.Listener
	httpSrv      *http.Server

	ctx        context.Context
	cancel     context.CancelFunc
	serveDone  chan struct{}
	watchDone  chan struct{}
	deferDone  chan struct{}
	netmapDone chan struct{}

	stopServingOnce sync.Once
	closeOnce       sync.Once
	closeErr        error
}

func (r *penRunner) stopServing() {
	if r == nil {
		return
	}
	r.stopServingOnce.Do(func() {
		if r.portShareSrv != nil {
			r.portShareSrv.Close()
		}
		if r.httpSrv != nil {
			_ = r.httpSrv.Close()
		}
		if r.ln != nil {
			_ = r.ln.Close()
		}
		if r.serveDone != nil {
			<-r.serveDone
		}
		if r.router != nil {
			r.router.Close()
		}
	})
}

func (r *penRunner) close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		if r.cancel != nil {
			r.cancel()
		}
		r.stopServing()
		if r.netmapDone != nil {
			<-r.netmapDone
		}
		if r.watchDone != nil {
			<-r.watchDone
		}
		if r.deferDone != nil {
			<-r.deferDone
		}
		if r.certs != nil {
			r.certs.Close()
		}
		if r.runtime != nil {
			r.closeErr = r.runtime.Close()
		}
	})
	return r.closeErr
}

// Daemon orchestrates multiple isolated penRunners (one tag:server mesh node,
// one isolated per-pen MultiCertManager, one strict SNI==Host Router, and
// optional Pen Lock verification + :41645 revlog gossip per connected pen).
type Daemon struct {
	hostsBase                   string
	configBase                  string
	routerCfg                   RouterConfig
	logger                      *slog.Logger
	now                         func() time.Time
	openPenRuntime              PenRuntimeOpener
	usingDefaultRT              bool
	newHostCertManager          func(share.ACMEConfig) (HostCertHandle, error)
	deferredConsoleRetryInitial time.Duration
	deferredConsoleRetryMax     time.Duration
	portShareBudget             *portShareBudget

	// Lock hierarchy: opMu MUST always be acquired before mu.
	// mu is NEVER held across network, filesystem, or PenRuntime calls.
	opMu sync.Mutex

	mu                    sync.RWMutex
	lifeCtx               context.Context
	lifeCancel            context.CancelFunc
	started               bool
	closed                bool
	consoleHandler        http.Handler
	consoleHandlerFactory func(consoleFQDN string) (http.Handler, func() error, error)
	consoleFactoryCloser  func() error
	state                 *LifecycleState
	configs               map[string]*PenConfig
	runners               map[string]*penRunner
	ipc                   *ipcServer
}

// NewDaemon loads persisted hostd.json and per-pen pen.json files under
// cfg.HostsBase, validates all Option A multi-pen invariants, and returns an
// initialized Daemon ready for SetConsoleHandler and Start.
func NewDaemon(cfg DaemonConfig) (*Daemon, error) {
	if strings.TrimSpace(cfg.HostsBase) == "" {
		return nil, errors.New("hostd: hosts base directory is required")
	}
	cleanBase := filepath.Clean(cfg.HostsBase)
	ls, configs, err := LoadAllLifecycle(cleanBase)
	if err != nil {
		return nil, err
	}
	if err := ls.CheckInvariants(); err != nil {
		return nil, err
	}

	logger := cfg.Logger
	if logger == nil {
		logger = fsutil.DaemonLogger()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	opener := cfg.OpenPenRuntime
	usingDefault := false
	if opener == nil {
		opener = defaultOpenPenRuntime
		usingDefault = true
	}

	cleanConfigBase := ""
	if strings.TrimSpace(cfg.ConfigBase) != "" {
		cleanConfigBase = filepath.Clean(cfg.ConfigBase)
	} else if usingDefault {
		cleanConfigBase = filepath.Clean(state.ConfigBase())
	}

	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	return &Daemon{
		hostsBase:          cleanBase,
		configBase:         cleanConfigBase,
		routerCfg:          normalizeRouterConfig(cfg.RouterCfg),
		logger:             logger,
		now:                nowFn,
		openPenRuntime:     opener,
		usingDefaultRT:     usingDefault,
		newHostCertManager: cfg.NewHostCertManager,
		portShareBudget:    newPortShareBudget(defaultMaxDaemonUDPFlows, defaultMaxDaemonTCPConns, currentNofileLimit()),
		lifeCtx:            lifeCtx,
		lifeCancel:         lifeCancel,
		consoleHandler:     cfg.ConsoleHandler,
		state:              ls,
		configs:            configs,
		runners:            make(map[string]*penRunner),
	}, nil
}

// SetConsoleHandler binds or updates the in-process remote console HTTP
// handler. On an already-running primary pen with console enabled, the live
// console route is updated atomically while preserving WrapConsoleAuth.
func (d *Daemon) SetConsoleHandler(h http.Handler) {
	if d == nil {
		return
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.consoleHandler = h
	primaryZone := d.state.PrimaryPen
	var (
		primaryRunner *penRunner
		consoleFQDN   string
		ownerUID      string
	)
	if primaryZone != "" {
		if ps := d.state.Pens[primaryZone]; ps != nil && ps.ConsoleEnabled && ps.ConsoleFQDN != "" {
			primaryRunner = d.runners[primaryZone]
			consoleFQDN = ps.ConsoleFQDN
			ownerUID = ps.OwnerMemberUID
		}
	}
	d.mu.Unlock()

	if primaryRunner == nil || primaryRunner.router == nil || primaryRunner.runtime == nil {
		return
	}
	wrapped, err := d.wrapConsoleForRouter(
		primaryRunner.router,
		d.resolveConsoleInner(h),
		consoleFQDN,
		ownerUID,
		primaryRunner.runtime,
	)
	if err != nil {
		d.logger.Warn("hostd: could not re-wrap live console handler", "zone", primaryZone, "err", err)
		return
	}
	if err := primaryRunner.router.SetAuthenticatedConsoleRoute(consoleFQDN, wrapped); err != nil {
		d.logger.Warn("hostd: could not update live console route", "zone", primaryZone, "fqdn", consoleFQDN, "err", err)
	}
}

// SetConsoleHandlerFactory registers an optional factory invoked when a
// deferred remote console activates after Pen Lock approval and no console
// handler has been bound yet.
func (d *Daemon) SetConsoleHandlerFactory(fn func(consoleFQDN string) (http.Handler, func() error, error)) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.consoleHandlerFactory = fn
	d.mu.Unlock()
}

func (d *Daemon) wrapConsoleForRouter(
	router *Router,
	inner http.Handler,
	consoleFQDN string,
	ownerUID string,
	rt PenRuntime,
) (http.Handler, error) {
	if rt == nil {
		return nil, errors.New("hostd: nil PenRuntime")
	}
	selfPub, err := rt.NodePublicKey()
	if err != nil {
		return nil, fmt.Errorf("hostd: resolve server node public key: %w", err)
	}
	if selfPub == ([penlock.PubKeySize]byte{}) {
		return nil, errors.New("hostd: server node public key is zero")
	}
	consoleSem, consoleTimeout := router.ConsoleSemaphore()
	return WrapConsoleAuth(inner, ConsoleAuthConfig{
		OwnerMemberUID:        ownerUID,
		ConsoleFQDN:           consoleFQDN,
		SelfNodePubKey:        selfPub,
		Verifier:              rt.PenLockVerifier(),
		Lookup:                rt.PeerLookup(),
		OnDemandSync:          rt.SyncPenLock,
		Now:                   d.now,
		ConsoleSem:            consoleSem,
		ConsoleAcquireTimeout: consoleTimeout,
	})
}

func (d *Daemon) resolveConsoleInner(h http.Handler) http.Handler {
	if h != nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRouterError(w, http.StatusServiceUnavailable, "1", "console unavailable\n")
	})
}

func (d *Daemon) operationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	opCtx, cancel := context.WithCancel(ctx)
	d.mu.RLock()
	lifeCtx := d.lifeCtx
	d.mu.RUnlock()
	stop := context.AfterFunc(lifeCtx, cancel)
	return opCtx, func() {
		stop()
		cancel()
	}
}

// Start opens penRunners for every persisted pen, mounts the remote console
// route ONLY on PrimaryPen (wrapped in WrapConsoleAuth + ConsoleConnContext),
// mounts all persisted share routes with isolated transports / os.OpenRoot
// folders, registers all active FQDNs on each pen's MultiCertManager, starts
// :41645 WG revlog gossip on locked pens, and starts :443 HTTPS listeners.
func (d *Daemon) Start(ctx context.Context) error {
	if d == nil {
		return ErrDaemonClosed
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return ErrDaemonClosed
	}
	if d.started {
		d.mu.RUnlock()
		return ErrDaemonAlreadyStarted
	}
	if err := d.state.CheckInvariants(); err != nil {
		d.mu.RUnlock()
		return err
	}
	primaryZone := d.state.PrimaryPen
	consoleInner := d.resolveConsoleInner(d.consoleHandler)
	zones := make([]string, 0, len(d.configs))
	cfgs := make(map[string]*PenConfig, len(d.configs))
	existingRunners := make(map[string]bool, len(d.runners))
	for z, c := range d.configs {
		zones = append(zones, z)
		cfgs[z] = clonePenConfig(c)
	}
	for z := range d.runners {
		existingRunners[z] = true
	}
	d.mu.RUnlock()

	sort.Strings(zones)

	opCtx, cancel := d.operationContext(ctx)
	defer cancel()

	opened := make(map[string]*penRunner, len(zones))
	deferredCertZones := make(map[string]bool)
	rollback := func() {
		for _, r := range opened {
			_ = r.close()
		}
	}

	for _, zone := range zones {
		if existingRunners[zone] {
			continue
		}
		cfg := cfgs[zone]
		isPrimary := primaryZone != "" && zone == primaryZone
		if cfg.ConsoleEnabled && !isPrimary {
			rollback()
			return fmt.Errorf("%w: pen %s has ConsoleEnabled without being PrimaryPen", ErrInvariantViolation, zone)
		}
		runner, deferredCert, err := d.startPersistedPenRunner(opCtx, cfg, isPrimary, consoleInner)
		if err != nil {
			rollback()
			return err
		}
		opened[zone] = runner
		if deferredCert {
			deferredCertZones[zone] = true
		}
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		rollback()
		return ErrDaemonClosed
	}
	for zone, runner := range opened {
		d.runners[zone] = runner
	}
	d.started = true
	d.mu.Unlock()

	for zone, runner := range opened {
		d.startRemovalWatcher(runner)
		if cfg := cfgs[zone]; cfg != nil {
			if cfg.PendingConsole && !cfg.ConsoleEnabled {
				d.startDeferredConsoleWorker(runner, zone, cfg.PendingConsoleNote)
			} else if deferredCertZones[zone] && cfg.ConsoleEnabled && cfg.ConsoleFQDN != "" {
				d.startDeferredConsoleCertWorker(runner, zone, cfg.ConsoleFQDN)
			}
		}
	}
	return nil
}

func (d *Daemon) startPersistedPenRunner(
	ctx context.Context,
	cfg *PenConfig,
	isPrimary bool,
	consoleInner http.Handler,
) (*penRunner, bool, error) {
	penDir, err := state.HostPenDir(d.hostsBase, cfg.Zone)
	if err != nil {
		return nil, false, err
	}
	acmeDir, err := state.HostPenACMEDir(d.hostsBase, cfg.Zone)
	if err != nil {
		return nil, false, err
	}

	rt, err := d.openPenRuntime(ctx, PenRuntimeOpenParams{
		PenDir: penDir,
		Config: *clonePenConfig(cfg),
		Logger: d.logger,
		Now:    d.now,
	})
	if err != nil {
		return nil, false, fmt.Errorf("hostd: open pen %s runtime: %w", cfg.Zone, err)
	}

	verifier := rt.PenLockVerifier()
	if cfg.PenLocked && (verifier == nil || !verifier.IsLocked()) {
		_ = rt.Close()
		return nil, false, fmt.Errorf("%w: persisted pen %s requires active Pen Lock", ErrPenLockRequiredForConsole, cfg.Zone)
	}
	if verifier != nil && verifier.IsLocked() {
		if syncErr := rt.SyncPenLock(ctx); syncErr != nil {
			d.logger.Warn("hostd: initial pen lock sync failed; using cached state", "zone", cfg.Zone, "err", syncErr)
		}
	}

	certs, err := NewMultiCertManager(MultiACMEConfig{
		Zone:               cfg.Zone,
		StorageDir:         acmeDir,
		MeshClient:         rt.MeshHTTPClient(),
		Logger:             d.logger,
		NewHostCertManager: d.newHostCertManager,
	})
	if err != nil {
		_ = rt.Close()
		return nil, false, err
	}

	router := NewRouter(d.routerCfg)
	router.SetZone(cfg.Zone)
	var subPenCache *unlockedSubPenCache
	var onDemandSync *share.PenLockOnDemandSyncGate
	var psSrvPtr atomic.Pointer[portShareServer]
	if verifier == nil || !verifier.IsLocked() {
		subPenCache = newUnlockedSubPenCache(
			cfg.Zone,
			rt.MeshHTTPClient(),
			d.now,
			func() {
				router.SweepUnlockedSubPenSessions(subPenCache.IsHandleAllowedCached, subPenCache.KnownSubPenForLabel)
				if ps := psSrvPtr.Load(); ps != nil {
					ps.SweepUnlockedSubPen()
				}
			},
			func() bool {
				return d.hasSubPenShares(cfg.Zone)
			},
		)
	} else {
		onDemandSync = share.NewPenLockOnDemandSyncGate(rt.SyncPenLock, d.now)
	}
	cleanupAll := func() {
		router.Close()
		certs.Close()
		_ = rt.Close()
	}

	deferredConsoleCert := false
	if cfg.ConsoleEnabled && isPrimary {
		if !cfg.PenLocked || verifier == nil || !verifier.IsLocked() {
			cleanupAll()
			return nil, false, fmt.Errorf("%w: %s", ErrPenLockRequiredForConsole, cfg.Zone)
		}
		wrappedConsole, err := d.wrapConsoleForRouter(router, consoleInner, cfg.ConsoleFQDN, cfg.OwnerMemberUID, rt)
		if err != nil {
			cleanupAll()
			return nil, false, err
		}
		if err := router.SetAuthenticatedConsoleRoute(cfg.ConsoleFQDN, wrappedConsole); err != nil {
			cleanupAll()
			return nil, false, err
		}
		if err := certs.AddHost(ctx, cfg.ConsoleFQDN); err != nil {
			if cfg.PenLocked && penapi.IsPendingPenLockError(err) {
				deferredConsoleCert = true
				d.logger.Info("hostd: deferring console TLS certificate until Pen Lock approval completes", "zone", cfg.Zone, "fqdn", cfg.ConsoleFQDN)
			} else {
				cleanupAll()
				return nil, false, err
			}
		}
	}

	for _, spec := range cfg.Shares {
		h, cleanup, err := d.buildShareHandler(cfg.Zone, spec, rt, router, subPenCache, onDemandSync)
		if err != nil {
			cleanupAll()
			return nil, false, err
		}
		if err := router.SetAuthenticatedShareRoute(spec.FQDN, h, cleanup); err != nil {
			if cleanup != nil {
				cleanup()
			}
			cleanupAll()
			return nil, false, err
		}
		if err := certs.AddHost(ctx, spec.FQDN); err != nil {
			cleanupAll()
			return nil, false, err
		}
	}

	runner, err := d.launchPenRunner(cfg.Zone, penDir, cfg.OwnerMemberUID, cfg.PortShares, rt, certs, router, subPenCache, &psSrvPtr, onDemandSync)
	if err != nil {
		cleanupAll()
		return nil, false, err
	}
	return runner, deferredConsoleCert, nil
}

func (d *Daemon) hasSubPenShares(zone string) bool {
	if d == nil {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.state == nil {
		return false
	}
	ps := d.state.Pens[zone]
	if ps == nil {
		return false
	}
	for _, sh := range ps.Shares {
		if sh.SubPen != "" || share.ExtractRouteSubPenLabel(sh.FQDN, zone) != "" {
			return true
		}
	}
	for _, psh := range ps.PortShares {
		if psh.SubPen != "" {
			return true
		}
	}
	return false
}

// KnownSubPenForLabel reports whether label matches a known sub-pen slug on
// zone (from locked Pen Lock state, the unlocked sub-pen membership cache, or
// any configured sub-pen share on that pen).
func (d *Daemon) KnownSubPenForLabel(zone, label string) bool {
	if d == nil {
		return false
	}
	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return false
	}
	normLabel := strings.ToLower(strings.TrimSpace(label))
	if normLabel == "" {
		return false
	}
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return false
	}
	runner := d.runners[normZone]
	var ps *PenState
	if d.state != nil {
		ps = d.state.Pens[normZone]
	}
	hasConfigured := false
	if ps != nil {
		for _, sh := range ps.Shares {
			if strings.EqualFold(sh.SubPen, normLabel) {
				hasConfigured = true
				break
			}
		}
		if !hasConfigured {
			for _, psh := range ps.PortShares {
				if strings.EqualFold(psh.SubPen, normLabel) {
					hasConfigured = true
					break
				}
			}
		}
	}
	d.mu.RUnlock()
	if hasConfigured {
		return true
	}
	if runner != nil {
		if runner.runtime != nil {
			if v := runner.runtime.PenLockVerifier(); v != nil && v.IsLocked() && v.KnownSubPenForLabel(normLabel) {
				return true
			}
		}
		if runner.subPenCache != nil && runner.subPenCache.KnownSubPenForLabel(normLabel) {
			return true
		}
	}
	return false
}

func (d *Daemon) launchPenRunner(
	zone string,
	penDir string,
	ownerMemberUID string,
	initialPortShares []PortShareSpec,
	rt PenRuntime,
	certs *MultiCertManager,
	router *Router,
	subPenCache *unlockedSubPenCache,
	psSrvPtr *atomic.Pointer[portShareServer],
	onDemandSync *share.PenLockOnDemandSyncGate,
) (*penRunner, error) {
	d.mu.RLock()
	lifeCtx := d.lifeCtx
	closed := d.closed
	d.mu.RUnlock()
	if closed {
		return nil, ErrDaemonClosed
	}

	runCtx, runCancel := context.WithCancel(lifeCtx)
	proofs := newHostProofStore(d.now)
	hostProofHandler := newHostProofHTTPHandler(proofs, makeHostProofPeerAuthorizer(rt, d.now))

	verifier := rt.PenLockVerifier()
	var shareVerifier share.PenLockVerifier
	if verifier != nil {
		shareVerifier = verifier
	}
	selfPub, _ := rt.NodePublicKey()
	lookup := rt.PeerLookup()

	psCfg := portShareServerConfig{
		Zone:            zone,
		SelfNodePubKey:  selfPub,
		Verifier:        verifier,
		Lookup:          lookup,
		SubPenCache:     subPenCache,
		OnDemandSync:    onDemandSync,
		Budget:          d.portShareBudget,
		InternalPortsFn: d.collectInternalPorts,
		Now:             d.now,
		Logger:          d.logger,
	}
	psrt, hasPSRT := rt.(portShareRuntime)
	if hasPSRT {
		psCfg.StatusFn = psrt.Status
		psCfg.PingDisco = psrt.PingDisco
		psCfg.ListenUDP = psrt.ListenPortShareUDP
	}
	portShareSrv := newPortShareServer(runCtx, psCfg)
	for _, ps := range initialPortShares {
		portShareSrv.SetRoute(ps)
	}
	if psSrvPtr != nil {
		psSrvPtr.Store(portShareSrv)
	}

	onLockedSweep := func() {
		nowUnix := d.now().Unix()
		router.SweepRevokedSessionsWithSelf(shareVerifier, selfPub, nowUnix)
		portShareSrv.SweepLocked(nowUnix)
	}
	subPenNotifyHandler := newSubPenNotifyHTTPHandler(rt, ownerMemberUID, subPenCache, onLockedSweep, d.now)
	if err := rt.StartWGInternalServer(runCtx, hostProofHandler, subPenNotifyHandler); err != nil {
		portShareSrv.Close()
		runCancel()
		return nil, fmt.Errorf("hostd: start internal WireGuard listener for %s: %w", zone, err)
	}

	if binder, ok := rt.(sessionInvalidationBinder); ok {
		binder.SetSessionInvalidationHooks(
			onLockedSweep,
			func() {
				router.CloseAllSessions()
				portShareSrv.CloseAllSessions()
			},
		)
	}

	var netmapDone chan struct{}
	if hasPSRT {
		psTCP, err := psrt.ListenPortShareTCP()
		if err != nil {
			portShareSrv.Close()
			runCancel()
			return nil, fmt.Errorf("hostd: listen port-share TCP :%d for %s: %w", portshare.MuxPort, zone, err)
		}
		var psUDP net.PacketConn
		selfV4, hasSelfV4 := psrt.SelfMeshIPv4()
		if hasSelfV4 {
			psUDP, err = psrt.ListenPortShareUDP(selfV4)
			if err != nil {
				_ = psTCP.Close()
				portShareSrv.Close()
				runCancel()
				return nil, fmt.Errorf("hostd: listen port-share UDP %s:%d for %s: %w", selfV4, portshare.MuxPort, zone, err)
			}
		}
		if err := portShareSrv.Start(psTCP, psUDP, selfV4); err != nil {
			_ = psTCP.Close()
			if psUDP != nil {
				_ = psUDP.Close()
			}
			portShareSrv.Close()
			runCancel()
			return nil, fmt.Errorf("hostd: start port-share server for %s: %w", zone, err)
		}
		netmapDone = make(chan struct{})
		go func() {
			defer close(netmapDone)
			_ = psrt.WatchNetmapChanges(runCtx, portShareSrv.HandleNetmapEvent)
		}()
	}

	if subPenCache != nil {
		go subPenCache.runPeriodic(runCtx)
	}
	tlsCfg := WrapTLSConfigWithPeerPin(certs.TLSConfig(), shareVerifier, lookup)
	ln, err := rt.ListenTLS(tlsCfg.Clone())
	if err != nil {
		runCancel()
		portShareSrv.Close()
		if netmapDone != nil {
			<-netmapDone
		}
		return nil, fmt.Errorf("hostd: listen TLS for %s: %w", zone, err)
	}

	connCtx := ConsoleConnContext(shareVerifier, lookup)
	srv := NewMultiplexedHTTPServer(router, tlsCfg, connCtx)
	srv.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)

	serveDone := make(chan struct{})
	runner := &penRunner{
		zone:         zone,
		penDir:       penDir,
		runtime:      rt,
		certs:        certs,
		router:       router,
		portShareSrv: portShareSrv,
		proofs:       proofs,
		subPenCache:  subPenCache,
		onDemandSync: onDemandSync,
		ln:           ln,
		httpSrv:      srv,
		ctx:          runCtx,
		cancel:       runCancel,
		serveDone:    serveDone,
		netmapDone:   netmapDone,
	}

	go func() {
		defer close(serveDone)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			d.logger.Warn("hostd: multiplexed HTTPS listener stopped", "zone", zone, "err", err)
		}
	}()

	return runner, nil
}

func (d *Daemon) startRemovalWatcher(runner *penRunner) {
	if runner == nil || runner.runtime == nil {
		return
	}
	rw, ok := runner.runtime.(removalWatcher)
	if !ok {
		return
	}
	watchDone := make(chan struct{})
	runner.watchDone = watchDone
	go func() {
		defer close(watchDone)
		err := rw.WatchRemoval(runner.ctx)
		if err == nil || runner.ctx.Err() != nil {
			return
		}
		if errors.Is(err, mesh.ErrDeviceRemoved) {
			d.logger.Warn("hostd: device removed from pen; disconnecting pen without promoting secondary", "zone", runner.zone)
			d.mu.RLock()
			lifeCtx := d.lifeCtx
			closed := d.closed
			d.mu.RUnlock()
			if !closed {
				go func() {
					if kerr := d.handleRunnerKicked(lifeCtx, runner); kerr != nil && !errors.Is(kerr, ErrPenNotFound) && !errors.Is(kerr, ErrDaemonClosed) {
						d.logger.Warn("hostd: handle kicked pen failed", "zone", runner.zone, "err", kerr)
					}
				}()
			}
		}
	}()
}

// handleRunnerKicked disconnects runner.zone only if runner is still the active
// runner registered for that zone, preventing a stale WatchRemoval goroutine
// from tearing down a freshly reconnected runner for the same pen.
func (d *Daemon) handleRunnerKicked(ctx context.Context, runner *penRunner) error {
	if d == nil || runner == nil {
		return nil
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()

	d.mu.RLock()
	if d.closed || d.runners[runner.zone] != runner {
		d.mu.RUnlock()
		return nil
	}
	d.mu.RUnlock()
	return d.disconnectPenLocked(ctx, runner.zone, false)
}

// ConnectPen enrolls this machine on a new pen, enforcing the Option A
// LifecycleState gate BEFORE mutating disk or mesh:
//   - If no primary pen exists and NoConsole is false: requires PenLocked == true
//     and a valid UUIDv7 OwnerMemberUID, claims a private unlisted pen_only
//     console hostname via POST /api/names, and mounts it wrapped in WrapConsoleAuth.
//   - If a primary pen already exists (or NoConsole is true): connects shares-only
//     without exposing a console route.
//
// AuthKey is consumed strictly in memory and never persisted or logged.
func (d *Daemon) ConnectPen(ctx context.Context, req ConnectRequest) (*PenSummary, error) {
	authKey := strings.TrimSpace(req.AuthKey)
	req.AuthKey = ""
	defer func() { authKey = "" }()

	if d == nil {
		return nil, ErrDaemonClosed
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return nil, ErrDaemonClosed
	}
	trialState := d.state.Clone()
	existingPrimary := d.state.PrimaryPen
	hasPendingPrimary := false
	for _, cfg := range d.configs {
		if cfg != nil && cfg.PendingConsole {
			hasPendingPrimary = true
			break
		}
	}
	consoleInner := d.resolveConsoleInner(d.consoleHandler)
	d.mu.RUnlock()

	normZone, err := lifecycleNormalizeZone(req.Zone)
	if err != nil {
		return nil, err
	}
	ownerUID := strings.TrimSpace(req.OwnerMemberUID)
	willHaveConsole := existingPrimary == "" && !hasPendingPrimary && !req.NoConsole

	// HGA-003: On a Pen-Lock-enabled pen, OwnerMemberUID MUST be cryptographically
	// pinned in the server connect token (never sourced from untrusted /api/me).
	if req.PenLocked {
		if ownerUID == "" {
			return nil, fmt.Errorf("%w: %s (pinned owner_member_uid required in Pen Lock server token)", ErrOwnerMemberUIDRequired, normZone)
		}
		if err := penlock.ValidateUUIDv7(ownerUID); err != nil {
			return nil, fmt.Errorf("hostd: invalid OwnerMemberUID: %w", err)
		}
	}

	// Enforce LifecycleState.ConnectPen fail-closed BEFORE creating directories
	// or calling into the mesh.
	if willHaveConsole {
		if ownerUID != "" {
			if err := penlock.ValidateUUIDv7(ownerUID); err != nil {
				return nil, fmt.Errorf("hostd: invalid OwnerMemberUID: %w", err)
			}
		}
		probeFQDN := "console-probe." + normZone
		if _, err := trialState.ConnectPen(ConnectPenInput{
			Zone:           normZone,
			PenLocked:      req.PenLocked,
			OwnerMemberUID: ownerUID,
			ConsoleFQDN:    probeFQDN,
			NoConsole:      false,
		}); err != nil {
			return nil, err
		}
	} else {
		if _, err := trialState.ConnectPen(ConnectPenInput{
			Zone:           normZone,
			PenLocked:      req.PenLocked,
			OwnerMemberUID: ownerUID,
			NoConsole:      true,
		}); err != nil {
			return nil, err
		}
	}

	penDir, err := state.HostPenDir(d.hostsBase, normZone)
	if err != nil {
		return nil, err
	}
	acmeDir, err := state.HostPenACMEDir(d.hostsBase, normZone)
	if err != nil {
		return nil, err
	}
	if err := storeCheckNotSymlinkIfExists(d.hostsBase, true); err != nil {
		return nil, err
	}
	if err := storeCheckNotSymlinkIfExists(penDir, true); err != nil {
		return nil, err
	}
	// Clean any stale leftover directory from an earlier crashed enrollment
	// (normZone is verified not connected and neither hostsBase nor penDir is a
	// symlink). Refuse to remove if an unexpected pen.json is present.
	if _, statErr := os.Lstat(penDir); statErr == nil {
		if _, cfgErr := os.Lstat(filepath.Join(penDir, state.HostPenConfigFilename)); cfgErr == nil {
			return nil, fmt.Errorf("%w: unexpected existing %s for %s", ErrPenAlreadyConnected, state.HostPenConfigFilename, normZone)
		}
		if err := os.RemoveAll(penDir); err != nil {
			return nil, err
		}
	}
	if err := storeCheckNotSymlinkIfExists(acmeDir, true); err != nil {
		return nil, err
	}

	if err := os.MkdirAll(d.hostsBase, 0o700); err != nil {
		return nil, err
	}
	if err := fsutil.RestrictOwnerOnly(d.hostsBase); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		return nil, err
	}
	if err := fsutil.RestrictOwnerOnly(penDir); err != nil {
		_ = safeRemovePenDir(d.hostsBase, penDir)
		return nil, err
	}
	if err := os.MkdirAll(acmeDir, 0o700); err != nil {
		_ = safeRemovePenDir(d.hostsBase, penDir)
		return nil, err
	}
	if err := fsutil.RestrictOwnerOnly(acmeDir); err != nil {
		_ = safeRemovePenDir(d.hostsBase, penDir)
		return nil, err
	}

	opCtx, cancel := d.operationContext(ctx)
	defer cancel()

	var (
		committed          bool
		savedHostCfg       bool
		rt                 PenRuntime
		certs              *MultiCertManager
		router             *Router
		runner             *penRunner
		claimedConsoleName string
	)
	defer func() {
		if committed {
			return
		}
		if runner != nil {
			runner.stopServing()
		} else if router != nil {
			router.Close()
		}
		if rt != nil && rt.MeshHTTPClient() != nil {
			if claimedConsoleName != "" {
				rctx, rcancel := context.WithTimeout(context.Background(), hostdRollbackAPITimeout)
				_, _ = penapi.HomeAPICtx(rctx, rt.MeshHTTPClient(), normZone, http.MethodDelete, "/names/"+url.PathEscape(claimedConsoleName), nil, nil)
				rcancel()
			}
			// Clean up the newly enrolled server device slot on the control server
			// before closing rt so a failed ConnectPen does not leave an orphan device.
			dctx, dcancel := context.WithTimeout(context.Background(), hostdRollbackAPITimeout)
			_ = penapi.DeleteSelfDevice(dctx, rt.MeshHTTPClient(), normZone, 0, nil)
			dcancel()
		}
		if runner != nil {
			_ = runner.close()
		} else {
			if certs != nil {
				certs.Close()
			}
			if rt != nil {
				_ = rt.Close()
			}
		}
		if savedHostCfg {
			_ = SaveHostConfig(d.hostsBase, &HostConfig{
				Version:    HostConfigVersion,
				PrimaryPen: existingPrimary,
			})
		}
		_ = safeRemovePenDir(d.hostsBase, penDir)
	}()

	penCfg := &PenConfig{
		Version:        PenConfigVersion,
		Zone:           normZone,
		LoginServer:    strings.TrimSpace(req.LoginServer),
		DNSServer:      strings.TrimSpace(req.DNSServer),
		Hostname:       strings.TrimSpace(req.Hostname),
		ControlCA:      strings.TrimSpace(req.ControlCA),
		PenLocked:      req.PenLocked,
		OwnerMemberUID: ownerUID,
		ConsoleFQDN:    "",
		ConsoleEnabled: false,
	}

	rt, err = d.openPenRuntime(opCtx, PenRuntimeOpenParams{
		PenDir:     penDir,
		Config:     *clonePenConfig(penCfg),
		AuthKey:    authKey,
		PendingPin: req.PendingPin,
		Logger:     d.logger,
		Now:        d.now,
	})
	authKey = ""
	if err != nil {
		return nil, fmt.Errorf("hostd: enroll pen %s: %w", normZone, err)
	}

	verifier := rt.PenLockVerifier()
	if req.PenLocked && (verifier == nil || !verifier.IsLocked()) {
		return nil, fmt.Errorf("%w: runtime for %s is not Pen-Locked", ErrPenLockRequiredForConsole, normZone)
	}
	if verifier != nil && verifier.IsLocked() {
		penCfg.PenLocked = true
		if syncErr := rt.SyncPenLock(opCtx); syncErr != nil {
			d.logger.Warn("hostd: initial pen lock sync failed; using cached state", "zone", normZone, "err", syncErr)
		}
	}

	// HGA-003: On Pen-Lock-enabled pens, OwnerMemberUID MUST come strictly from
	// the offline token pin (fail closed if missing — never accept unpinned
	// /api/me). When /api/me is reachable, cross-check and fail closed if the
	// control server returns a different member_uid than the pinned ownerUID.
	if penCfg.PenLocked {
		if ownerUID == "" {
			return nil, fmt.Errorf("%w: %s (pinned owner_member_uid required in Pen Lock server token)", ErrOwnerMemberUIDRequired, normZone)
		}
		if err := penlock.ValidateUUIDv7(ownerUID); err != nil {
			return nil, fmt.Errorf("hostd: invalid OwnerMemberUID: %w", err)
		}
		if willHaveConsole && rt.MeshHTTPClient() != nil {
			if meUID, meErr := d.fetchOwnerMemberUIDFromMe(opCtx, rt.MeshHTTPClient(), normZone); meErr == nil && meUID != "" && meUID != ownerUID {
				return nil, fmt.Errorf("hostd: control server /api/me member_uid does not match pinned owner_member_uid")
			}
		}
	}
	if willHaveConsole {
		if ownerUID == "" {
			return nil, fmt.Errorf("%w: %s", ErrOwnerMemberUIDRequired, normZone)
		}
		if err := penlock.ValidateUUIDv7(ownerUID); err != nil {
			return nil, fmt.Errorf("hostd: invalid OwnerMemberUID: %w", err)
		}
	}

	var (
		deferredConsole     bool
		deferredConsoleNote string
		deferredConsoleCert bool
	)
	if willHaveConsole {
		note := strings.TrimSpace(req.ConsoleNote)
		if note == "" {
			note = defaultConsoleNote()
		}
		label, fqdn, err := d.claimPrivateNameImmediate(opCtx, rt.MeshHTTPClient(), normZone, true, true, note)
		if err != nil {
			if penCfg.PenLocked && penapi.IsPendingPenLockError(err) {
				deferredConsole = true
				deferredConsoleNote = note
				penCfg.PendingConsole = true
				penCfg.PendingConsoleNote = note
				d.logger.Info("hostd: deferring console name claim until Pen Lock approval completes", "zone", normZone)
			} else {
				return nil, fmt.Errorf("hostd: claim console name on %s: %w", normZone, err)
			}
		} else {
			claimedConsoleName = label
			penCfg.ConsoleFQDN = fqdn
			penCfg.ConsoleEnabled = true
		}
	}

	d.mu.RLock()
	nextState := d.state.Clone()
	d.mu.RUnlock()

	if _, err := nextState.ConnectPen(ConnectPenInput{
		Zone:           normZone,
		PenLocked:      penCfg.PenLocked,
		OwnerMemberUID: penCfg.OwnerMemberUID,
		ConsoleFQDN:    penCfg.ConsoleFQDN,
		NoConsole:      !penCfg.ConsoleEnabled,
	}); err != nil {
		return nil, err
	}
	if err := nextState.CheckInvariants(); err != nil {
		return nil, err
	}

	certs, err = NewMultiCertManager(MultiACMEConfig{
		Zone:               normZone,
		StorageDir:         acmeDir,
		MeshClient:         rt.MeshHTTPClient(),
		Logger:             d.logger,
		NewHostCertManager: d.newHostCertManager,
	})
	if err != nil {
		return nil, err
	}

	router = NewRouter(d.routerCfg)
	router.SetZone(normZone)
	var subPenCache *unlockedSubPenCache
	var onDemandSync *share.PenLockOnDemandSyncGate
	var psSrvPtr atomic.Pointer[portShareServer]
	if verifier == nil || !verifier.IsLocked() {
		subPenCache = newUnlockedSubPenCache(
			normZone,
			rt.MeshHTTPClient(),
			d.now,
			func() {
				router.SweepUnlockedSubPenSessions(subPenCache.IsHandleAllowedCached, subPenCache.KnownSubPenForLabel)
				if ps := psSrvPtr.Load(); ps != nil {
					ps.SweepUnlockedSubPen()
				}
			},
			func() bool {
				return d.hasSubPenShares(normZone)
			},
		)
	} else {
		onDemandSync = share.NewPenLockOnDemandSyncGate(rt.SyncPenLock, d.now)
	}
	if penCfg.ConsoleEnabled {
		wrappedConsole, err := d.wrapConsoleForRouter(router, consoleInner, penCfg.ConsoleFQDN, penCfg.OwnerMemberUID, rt)
		if err != nil {
			return nil, err
		}
		if err := router.SetAuthenticatedConsoleRoute(penCfg.ConsoleFQDN, wrappedConsole); err != nil {
			return nil, err
		}
		if err := certs.AddHost(opCtx, penCfg.ConsoleFQDN); err != nil {
			if penCfg.PenLocked && penapi.IsPendingPenLockError(err) {
				deferredConsoleCert = true
				d.logger.Info("hostd: deferring console TLS certificate until Pen Lock approval completes", "zone", normZone, "fqdn", penCfg.ConsoleFQDN)
			} else {
				return nil, err
			}
		}
	}

	runner, err = d.launchPenRunner(normZone, penDir, penCfg.OwnerMemberUID, penCfg.PortShares, rt, certs, router, subPenCache, &psSrvPtr, onDemandSync)
	if err != nil {
		return nil, err
	}

	d.mu.RLock()
	closedBeforeSave := d.closed
	d.mu.RUnlock()
	if closedBeforeSave {
		return nil, ErrDaemonClosed
	}

	if err := SavePenConfig(d.hostsBase, penCfg); err != nil {
		return nil, err
	}
	if err := SaveHostConfig(d.hostsBase, &HostConfig{
		Version:    HostConfigVersion,
		PrimaryPen: nextState.PrimaryPen,
	}); err != nil {
		return nil, err
	}
	savedHostCfg = true

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, ErrDaemonClosed
	}
	d.state = nextState
	d.configs[normZone] = clonePenConfig(penCfg)
	d.runners[normZone] = runner
	committed = true
	d.mu.Unlock()

	d.startRemovalWatcher(runner)
	if deferredConsole {
		d.startDeferredConsoleWorker(runner, normZone, deferredConsoleNote)
	} else if deferredConsoleCert {
		d.startDeferredConsoleCertWorker(runner, normZone, penCfg.ConsoleFQDN)
	}
	return d.buildPenSummary(nextState.Pens[normZone], runner), nil
}

// DisconnectPen stops the penRunner for zone, removes it from LifecycleState
// (never auto-promoting secondary pens), optionally self-deletes the device on
// the mesh, persists hostd.json, and removes <HostsBase>/<zone>.
func (d *Daemon) DisconnectPen(ctx context.Context, zone string, deleteDevice bool) error {
	if d == nil {
		return ErrDaemonClosed
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()
	return d.disconnectPenLocked(ctx, zone, deleteDevice)
}

// HandlePrimaryPenKicked handles external removal or kick of any pen (including
// the primary pen) cleanly without ever auto-promoting a secondary pen.
func (d *Daemon) HandlePrimaryPenKicked(ctx context.Context, zone string) error {
	if d == nil {
		return ErrDaemonClosed
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()
	return d.disconnectPenLocked(ctx, zone, false)
}

func (d *Daemon) disconnectPenLocked(ctx context.Context, zone string, deleteDevice bool) error {
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return ErrDaemonClosed
	}
	nextState := d.state.Clone()
	d.mu.RUnlock()

	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return err
	}
	if err := nextState.RemoveOrKickPen(normZone); err != nil {
		return err
	}
	if err := nextState.CheckInvariants(); err != nil {
		return err
	}
	penDir, err := state.HostPenDir(d.hostsBase, normZone)
	if err != nil {
		return err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return ErrDaemonClosed
	}
	wasPrimary := d.state.PrimaryPen == normZone
	runner := d.runners[normZone]
	delete(d.runners, normZone)
	delete(d.configs, normZone)
	d.state = nextState
	d.mu.Unlock()

	// Stop serving traffic immediately so no requests arrive during teardown.
	if runner != nil {
		runner.stopServing()
	}

	var deleteErr error
	if deleteDevice && runner != nil && runner.runtime != nil {
		if hc := runner.runtime.MeshHTTPClient(); hc != nil {
			opCtx, cancel := d.operationContext(ctx)
			var checkNeedsLogin func(context.Context) bool
			if nlc, ok := runner.runtime.(needsLoginChecker); ok {
				checkNeedsLogin = nlc.CheckNeedsLogin
			}
			res := penapi.DeleteSelfDevice(opCtx, hc, normZone, 0, checkNeedsLogin)
			cancel()
			if res.Outcome != penapi.SelfDeleteRemoved {
				if res.Err != nil {
					deleteErr = fmt.Errorf("hostd: delete device on %s: %w", normZone, res.Err)
				} else {
					deleteErr = fmt.Errorf("hostd: delete device on %s did not confirm removal", normZone)
				}
			}
		}
	}

	var closeErr error
	if runner != nil {
		closeErr = runner.close()
	}

	saveErr := SaveHostConfig(d.hostsBase, &HostConfig{
		Version:    HostConfigVersion,
		PrimaryPen: nextState.PrimaryPen,
	})
	var removeErr error
	// If SaveHostConfig failed while disconnecting PrimaryPen, keep penDir so
	// disk stays consistent with hostd.json instead of bricking next startup.
	if saveErr == nil || !wasPrimary {
		removeErr = safeRemovePenDir(d.hostsBase, penDir)
	}

	return errors.Join(deleteErr, closeErr, saveErr, removeErr)
}

// SetPrimaryPenLocal is the strictly local-CLI transition that promotes a
// connected Pen-Locked pen to PrimaryPen, enables its remote console wrapped in
// WrapConsoleAuth, demotes any previous primary pen's console route (while
// leaving its app shares serving uninterrupted), and persists hostd.json and
// pen.json atomically.
func (d *Daemon) SetPrimaryPenLocal(ctx context.Context, zone string) (*PenSummary, error) {
	if d == nil {
		return nil, ErrDaemonClosed
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()

	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return nil, err
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return nil, ErrDaemonClosed
	}
	targetState, exists := d.state.Pens[normZone]
	if !exists || targetState == nil {
		d.mu.RUnlock()
		return nil, fmt.Errorf("%w: %s", ErrPenNotFound, normZone)
	}
	targetCfg := clonePenConfig(d.configs[normZone])
	targetRunner := d.runners[normZone]
	oldPrimaryZone := d.state.PrimaryPen
	var (
		oldPrimaryCfg    *PenConfig
		oldPrimaryRunner *penRunner
		oldConsoleFQDN   string
		oldOwnerUID      string
	)
	if oldPrimaryZone != "" && oldPrimaryZone != normZone {
		oldPrimaryCfg = clonePenConfig(d.configs[oldPrimaryZone])
		oldPrimaryRunner = d.runners[oldPrimaryZone]
		if oldState := d.state.Pens[oldPrimaryZone]; oldState != nil {
			oldConsoleFQDN = oldState.ConsoleFQDN
			oldOwnerUID = oldState.OwnerMemberUID
		}
	}
	if oldPrimaryZone == normZone && targetState.Primary && targetState.ConsoleEnabled && targetState.ConsoleFQDN != "" {
		snap := clonePenState(targetState)
		d.mu.RUnlock()
		return d.buildPenSummary(snap, targetRunner), nil
	}
	targetShares := make(map[string]struct{}, len(targetState.Shares))
	for k := range targetState.Shares {
		targetShares[k] = struct{}{}
	}
	nextState := d.state.Clone()
	consoleInner := d.resolveConsoleInner(d.consoleHandler)
	targetPenLocked := targetState.PenLocked
	ownerUID := strings.TrimSpace(targetState.OwnerMemberUID)
	d.mu.RUnlock()

	if !targetPenLocked {
		return nil, fmt.Errorf("%w: %s", ErrPenLockRequiredForConsole, normZone)
	}
	if targetRunner == nil || targetRunner.runtime == nil {
		return nil, ErrDaemonNotStarted
	}
	verifier := targetRunner.runtime.PenLockVerifier()
	if verifier == nil || !verifier.IsLocked() {
		return nil, fmt.Errorf("%w: runtime for %s is not Pen-Locked", ErrPenLockRequiredForConsole, normZone)
	}

	opCtx, cancel := d.operationContext(ctx)
	defer cancel()

	// HGA-003: Never derive OwnerMemberUID from unverified control GET /api/me.
	// If an existing pre-HGA-003 shares-only pen.json lacks OwnerMemberUID,
	// derive it strictly from a locally verified Pen Lock KindServer
	// DeviceAttestation for NodePublicKey (failing closed on ambiguity or absence).
	_ = targetRunner.runtime.SyncPenLock(opCtx)
	selfPub, selfErr := targetRunner.runtime.NodePublicKey()
	hasSelf := selfErr == nil && selfPub != ([penlock.PubKeySize]byte{})
	if ownerUID == "" {
		if !hasSelf {
			return nil, fmt.Errorf("%w: %s (self node key unavailable for Pen Lock attestation check)", ErrOwnerMemberUIDRequired, normZone)
		}
		selfDev, verr := verifier.VerifyDevice(selfPub, d.now().Unix())
		if verr != nil {
			return nil, fmt.Errorf("%w: %s (locally verified KindServer attestation required: %v)", ErrOwnerMemberUIDRequired, normZone, verr)
		}
		if selfDev.Attestation.Kind != penlock.KindServer || penlock.ValidateUUIDv7(selfDev.Attestation.MemberID) != nil {
			return nil, fmt.Errorf("%w: %s (locally verified self attestation is not a valid KindServer binding)", ErrOwnerMemberUIDRequired, normZone)
		}
		ownerUID = selfDev.Attestation.MemberID
	} else {
		if err := penlock.ValidateUUIDv7(ownerUID); err != nil {
			return nil, fmt.Errorf("hostd: invalid OwnerMemberUID: %w", err)
		}
		if hasSelf {
			type memberBoundVerifier interface {
				VerifyDeviceForMember(nodePub [penlock.PubKeySize]byte, expectedMemberUID string, nowUnix int64) (verify.VerifiedDevice, error)
			}
			var (
				selfDev verify.VerifiedDevice
				verr    error
			)
			if mv, ok := verifier.(memberBoundVerifier); ok {
				selfDev, verr = mv.VerifyDeviceForMember(selfPub, ownerUID, d.now().Unix())
			} else {
				selfDev, verr = verifier.VerifyDevice(selfPub, d.now().Unix())
			}
			if verr == nil && selfDev.Attestation.Kind == penlock.KindServer && selfDev.Attestation.MemberID != ownerUID {
				return nil, fmt.Errorf("hostd: locally verified KindServer attestation member_uid conflicts with pinned OwnerMemberUID")
			}
		}
	}

	prevTargetCfg := clonePenConfig(targetCfg)
	var prevOldCfg *PenConfig
	if oldPrimaryCfg != nil {
		prevOldCfg = clonePenConfig(oldPrimaryCfg)
	}

	var (
		claimedLabel    string
		consoleFQDN     string
		addedCert       bool
		clearedOldRoute bool
		mountedRoute    bool
		savedTargetCfg  bool
		savedOldCfg     bool
		savedHostCfg    bool
		committed       bool
	)
	defer func() {
		if committed {
			return
		}
		if savedHostCfg {
			_ = SaveHostConfig(d.hostsBase, &HostConfig{
				Version:    HostConfigVersion,
				PrimaryPen: oldPrimaryZone,
			})
		}
		if savedOldCfg && prevOldCfg != nil {
			_ = SavePenConfig(d.hostsBase, prevOldCfg)
		}
		if savedTargetCfg && prevTargetCfg != nil {
			_ = SavePenConfig(d.hostsBase, prevTargetCfg)
		}
		if mountedRoute && targetRunner.router != nil {
			targetRunner.router.ClearConsoleRoute()
		}
		if clearedOldRoute && oldPrimaryRunner != nil && oldPrimaryRunner.router != nil && oldConsoleFQDN != "" && oldPrimaryRunner.runtime != nil {
			if restored, werr := d.wrapConsoleForRouter(
				oldPrimaryRunner.router,
				consoleInner,
				oldConsoleFQDN,
				oldOwnerUID,
				oldPrimaryRunner.runtime,
			); werr == nil {
				_ = oldPrimaryRunner.router.SetAuthenticatedConsoleRoute(oldConsoleFQDN, restored)
			}
		}
		if addedCert && targetRunner.certs != nil && consoleFQDN != "" {
			_ = targetRunner.certs.RemoveHost(consoleFQDN, true)
		}
		if claimedLabel != "" && targetRunner.runtime.MeshHTTPClient() != nil {
			rctx, rcancel := context.WithTimeout(context.Background(), hostdRollbackAPITimeout)
			_, _ = penapi.HomeAPICtx(rctx, targetRunner.runtime.MeshHTTPClient(), normZone, http.MethodDelete, "/names/"+url.PathEscape(claimedLabel), nil, nil)
			rcancel()
		}
	}()

	label, fqdn, err := d.claimPrivateName(opCtx, targetRunner.runtime.MeshHTTPClient(), normZone, true, true, defaultConsoleNote())
	if err != nil {
		return nil, fmt.Errorf("hostd: claim console name on %s: %w", normZone, err)
	}
	// Check collision with active share routes BEFORE arming rollback DELETE so
	// a colliding mesh response can never delete an active share's DNS record.
	if _, collides := targetShares[fqdn]; collides {
		return nil, fmt.Errorf("%w: %s is already bound to a share", ErrShareAlreadyExists, fqdn)
	}
	claimedLabel = label
	consoleFQDN = fqdn

	if err := nextState.SetPrimaryPenLocal(normZone, consoleFQDN, ownerUID); err != nil {
		return nil, err
	}
	if err := nextState.CheckInvariants(); err != nil {
		return nil, err
	}

	wrappedConsole, err := d.wrapConsoleForRouter(targetRunner.router, consoleInner, consoleFQDN, ownerUID, targetRunner.runtime)
	if err != nil {
		return nil, err
	}

	if err := targetRunner.certs.AddHost(opCtx, consoleFQDN); err != nil {
		return nil, err
	}
	addedCert = true

	d.mu.RLock()
	closedBeforeSwap := d.closed
	d.mu.RUnlock()
	if closedBeforeSwap {
		return nil, ErrDaemonClosed
	}

	// Clear old primary's console route BEFORE mounting the new primary's console
	// route so there is zero dual-console window; old primary's app shares remain
	// serving uninterrupted, and old console cert/DNS are only purged after commit.
	if oldPrimaryRunner != nil && oldPrimaryRunner.router != nil && oldConsoleFQDN != "" {
		oldPrimaryRunner.router.ClearConsoleRoute()
		clearedOldRoute = true
	}

	if err := targetRunner.router.SetAuthenticatedConsoleRoute(consoleFQDN, wrappedConsole); err != nil {
		return nil, err
	}
	mountedRoute = true

	targetCfg.PenLocked = true
	targetCfg.OwnerMemberUID = ownerUID
	targetCfg.ConsoleFQDN = consoleFQDN
	targetCfg.ConsoleEnabled = true

	if oldPrimaryCfg != nil {
		oldPrimaryCfg.ConsoleFQDN = ""
		oldPrimaryCfg.ConsoleEnabled = false
	}

	d.mu.RLock()
	closedBeforeSave := d.closed
	d.mu.RUnlock()
	if closedBeforeSave {
		return nil, ErrDaemonClosed
	}

	if err := SavePenConfig(d.hostsBase, targetCfg); err != nil {
		return nil, err
	}
	savedTargetCfg = true
	if oldPrimaryCfg != nil {
		if err := SavePenConfig(d.hostsBase, oldPrimaryCfg); err != nil {
			return nil, err
		}
		savedOldCfg = true
	}
	if err := SaveHostConfig(d.hostsBase, &HostConfig{
		Version:    HostConfigVersion,
		PrimaryPen: normZone,
	}); err != nil {
		return nil, err
	}
	savedHostCfg = true

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, ErrDaemonClosed
	}
	d.state = nextState
	d.configs[normZone] = clonePenConfig(targetCfg)
	if oldPrimaryCfg != nil {
		d.configs[oldPrimaryZone] = clonePenConfig(oldPrimaryCfg)
	}
	committed = true
	d.mu.Unlock()

	// Purge old primary's console cert and DNS record only AFTER commit succeeds.
	if oldPrimaryRunner != nil && oldConsoleFQDN != "" {
		if oldPrimaryRunner.certs != nil {
			_ = oldPrimaryRunner.certs.RemoveHost(oldConsoleFQDN, true)
		}
		if oldPrimaryRunner.runtime != nil && oldPrimaryRunner.runtime.MeshHTTPClient() != nil {
			oldLabel := strings.TrimSuffix(oldConsoleFQDN, "."+oldPrimaryZone)
			rctx, rcancel := context.WithTimeout(context.Background(), hostdRollbackAPITimeout)
			_, _ = penapi.HomeAPICtx(rctx, oldPrimaryRunner.runtime.MeshHTTPClient(), oldPrimaryZone, http.MethodDelete, "/names/"+url.PathEscape(oldLabel), nil, nil)
			rcancel()
		}
	}

	return d.buildPenSummary(nextState.Pens[normZone], targetRunner), nil
}

// AddShare validates spec, claims the name via the multiplexed POST /api/names
// contract, provisions a per-hostname cert via MultiCertManager, mounts an
// isolated share handler on the pen's Router, and persists pen.json. On locked
// pens, it checks ResolveVerifiedSite and populates PendingSiteApproval when
// the new FQDN is not yet attested to this server's NodePublic key.
func (d *Daemon) AddShare(ctx context.Context, zone string, spec ShareSpec) (*ShareAddResult, error) {
	if d == nil {
		return nil, ErrDaemonClosed
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()
	return d.addShareLocked(ctx, zone, spec)
}

// EnsureShare idempotently ensures spec is active on zone. If a matching share
// already exists in persisted state (same FQDN for named shares, or the existing
// persisted private share for Private: true without an explicit FQDN), it reuses
// that share without failing with ErrShareAlreadyExists or claiming a duplicate
// private label — updating target/note/options in place if they changed.
func (d *Daemon) EnsureShare(ctx context.Context, zone string, spec ShareSpec) (*ShareAddResult, error) {
	if d == nil {
		return nil, ErrDaemonClosed
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()

	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return nil, err
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return nil, ErrDaemonClosed
	}
	penState, exists := d.state.Pens[normZone]
	if !exists || penState == nil {
		d.mu.RUnlock()
		return nil, fmt.Errorf("%w: %s", ErrPenNotFound, normZone)
	}
	penCfg := clonePenConfig(d.configs[normZone])
	runner := d.runners[normZone]
	nextState := d.state.Clone()
	existingConsoleFQDN := penState.ConsoleFQDN
	existingShares := make(map[string]ShareSpec, len(penState.Shares))
	for k, v := range penState.Shares {
		existingShares[k] = v
	}
	d.mu.RUnlock()

	if runner == nil || runner.runtime == nil {
		return nil, ErrDaemonNotStarted
	}

	spec.Target = strings.TrimSpace(spec.Target)
	spec.Note = strings.TrimSpace(spec.Note)
	spec.UpstreamHost = strings.TrimSpace(spec.UpstreamHost)
	spec.SubPen = strings.ToLower(strings.TrimSpace(spec.SubPen))
	if spec.SubPen != "" {
		if err := penlock.ValidateSubPenSlug(spec.SubPen); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidShareSpec, err)
		}
	}
	if spec.Target == "" {
		return nil, fmt.Errorf("%w: target is required", ErrInvalidShareSpec)
	}
	if !spec.Private && (spec.Unlisted || spec.PenOnly) {
		return nil, fmt.Errorf("%w: unlisted and pen_only are only valid on private shares", ErrInvalidShareSpec)
	}
	if err := validateShareTargetSpec(&spec); err != nil {
		return nil, err
	}

	var (
		existing ShareSpec
		found    bool
	)
	if !spec.Private {
		_, _, requestedFQDN, err := resolveNamedShareLabelWithSubPen(spec.Name, spec.FQDN, spec.SubPen, normZone)
		if err != nil {
			return nil, err
		}
		if existingConsoleFQDN != "" && strings.EqualFold(requestedFQDN, existingConsoleFQDN) {
			return nil, fmt.Errorf("%w: %s is reserved for the remote console", ErrShareAlreadyExists, requestedFQDN)
		}
		if sh, ok := existingShares[requestedFQDN]; ok {
			if sh.Private {
				return nil, fmt.Errorf("%w: %s is already configured as a private share", ErrInvalidShareSpec, requestedFQDN)
			}
			if sh.SubPen != spec.SubPen {
				return nil, fmt.Errorf("%w: cannot change subpen of existing share %s", ErrInvalidShareSpec, requestedFQDN)
			}
			existing = sh
			found = true
		}
	} else if strings.TrimSpace(spec.FQDN) != "" {
		normFQDN, err := lifecycleNormalizeFQDN(spec.FQDN, normZone)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidShareFQDN, err)
		}
		if _, err := validateShareSubPenFQDN(spec.SubPen, normFQDN, normZone, false); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidShareSpec, err)
		}
		if existingConsoleFQDN != "" && strings.EqualFold(normFQDN, existingConsoleFQDN) {
			return nil, fmt.Errorf("%w: %s is reserved for the remote console", ErrShareAlreadyExists, normFQDN)
		}
		if sh, ok := existingShares[normFQDN]; ok {
			if !sh.Private {
				return nil, fmt.Errorf("%w: %s is not a private share", ErrInvalidShareSpec, normFQDN)
			}
			if sh.SubPen != spec.SubPen {
				return nil, fmt.Errorf("%w: cannot change subpen of existing share %s", ErrInvalidShareSpec, normFQDN)
			}
			existing = sh
			found = true
		}
	} else {
		var privShares []ShareSpec
		for _, sh := range existingShares {
			if sh.Private && sh.SubPen == spec.SubPen {
				privShares = append(privShares, sh)
			}
		}
		sort.Slice(privShares, func(i, j int) bool { return privShares[i].FQDN < privShares[j].FQDN })
		switch len(privShares) {
		case 1:
			existing = privShares[0]
			found = true
		case 0:
			// Claim a fresh private share via addShareLocked below.
		default:
			var matched []ShareSpec
			for _, sh := range privShares {
				if sh.Target == spec.Target && sh.Folder == spec.Folder &&
					sh.UpstreamHost == spec.UpstreamHost && sh.IdentityHeaders == spec.IdentityHeaders &&
					sh.UpstreamCertSHA256 == spec.UpstreamCertSHA256 &&
					sh.UpstreamCAPEM == spec.UpstreamCAPEM &&
					sh.UpstreamServerName == spec.UpstreamServerName {
					matched = append(matched, sh)
				}
			}
			if len(matched) == 1 {
				existing = matched[0]
				found = true
			} else {
				return nil, fmt.Errorf("%w: multiple private shares already exist on %s; specify an FQDN or use separate state directories", ErrInvalidShareSpec, normZone)
			}
		}
	}

	if !found {
		return d.addShareLocked(ctx, normZone, spec)
	}

	opCtx, cancel := d.operationContext(ctx)
	defer cancel()

	desired := existing
	desired.Target = spec.Target
	desired.Folder = spec.Folder
	desired.Note = spec.Note
	desired.UpstreamHost = spec.UpstreamHost
	desired.IdentityHeaders = spec.IdentityHeaders
	desired.UpstreamCertSHA256 = spec.UpstreamCertSHA256
	desired.UpstreamCAPEM = spec.UpstreamCAPEM
	desired.UpstreamServerName = spec.UpstreamServerName

	if desired == existing {
		if err := runner.certs.AddHost(opCtx, existing.FQDN); err != nil {
			return nil, err
		}
		res := &ShareAddResult{Share: existing}
		if pending := d.checkPendingSiteApproval(normZone, existing.FQDN, runner.runtime); pending != nil {
			res.PendingSiteApproval = pending
		}
		return res, nil
	}

	if desired.Note != existing.Note {
		claimLabel := existing.Name
		if existing.SubPen != "" {
			claimLabel = strings.TrimSuffix(existing.Name, "."+existing.SubPen)
		}
		if err := d.claimNamedShare(opCtx, runner.runtime.MeshHTTPClient(), normZone, claimLabel, existing.SubPen, desired.Note); err != nil {
			return nil, fmt.Errorf("hostd: update share note for %s on %s: %w", existing.Name, normZone, err)
		}
	}

	nextState.Pens[normZone].Shares[desired.FQDN] = desired
	if err := nextState.CheckInvariants(); err != nil {
		return nil, err
	}

	h, cleanup, err := d.buildShareHandler(normZone, desired, runner.runtime, runner.router, runner.subPenCache, runner.onDemandSync)
	if err != nil {
		return nil, err
	}

	if err := runner.certs.AddHost(opCtx, desired.FQDN); err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}

	d.mu.RLock()
	closedBeforeSave := d.closed
	d.mu.RUnlock()
	if closedBeforeSave {
		if cleanup != nil {
			cleanup()
		}
		return nil, ErrDaemonClosed
	}

	prevPenCfg := clonePenConfig(penCfg)
	replaced := false
	for i := range penCfg.Shares {
		if penCfg.Shares[i].FQDN == desired.FQDN {
			penCfg.Shares[i] = desired
			replaced = true
			break
		}
	}
	if !replaced {
		penCfg.Shares = append(penCfg.Shares, desired)
		sort.Slice(penCfg.Shares, func(i, j int) bool { return penCfg.Shares[i].FQDN < penCfg.Shares[j].FQDN })
	}
	if err := SavePenConfig(d.hostsBase, penCfg); err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}

	if err := runner.router.SetAuthenticatedShareRoute(desired.FQDN, h, cleanup); err != nil {
		if cleanup != nil {
			cleanup()
		}
		if prevPenCfg != nil {
			_ = SavePenConfig(d.hostsBase, prevPenCfg)
		}
		return nil, err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, ErrDaemonClosed
	}
	d.state = nextState
	d.configs[normZone] = clonePenConfig(penCfg)
	d.mu.Unlock()

	res := &ShareAddResult{Share: desired}
	if pending := d.checkPendingSiteApproval(normZone, desired.FQDN, runner.runtime); pending != nil {
		res.PendingSiteApproval = pending
	}
	return res, nil
}

func (d *Daemon) addShareLocked(ctx context.Context, zone string, spec ShareSpec) (*ShareAddResult, error) {

	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return nil, err
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return nil, ErrDaemonClosed
	}
	penState, exists := d.state.Pens[normZone]
	if !exists || penState == nil {
		d.mu.RUnlock()
		return nil, fmt.Errorf("%w: %s", ErrPenNotFound, normZone)
	}
	penCfg := clonePenConfig(d.configs[normZone])
	runner := d.runners[normZone]
	nextState := d.state.Clone()
	existingConsoleFQDN := penState.ConsoleFQDN
	existingShares := make(map[string]struct{}, len(penState.Shares))
	configuredSubPens := make(map[string]struct{})
	for k, sh := range penState.Shares {
		existingShares[k] = struct{}{}
		if sh.SubPen != "" {
			configuredSubPens[strings.ToLower(sh.SubPen)] = struct{}{}
		}
	}
	d.mu.RUnlock()

	if runner == nil || runner.runtime == nil {
		return nil, ErrDaemonNotStarted
	}

	spec.Target = strings.TrimSpace(spec.Target)
	spec.Note = strings.TrimSpace(spec.Note)
	spec.UpstreamHost = strings.TrimSpace(spec.UpstreamHost)
	spec.SubPen = strings.ToLower(strings.TrimSpace(spec.SubPen))
	if spec.SubPen != "" {
		if err := penlock.ValidateSubPenSlug(spec.SubPen); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidShareSpec, err)
		}
	}
	if spec.Target == "" {
		return nil, fmt.Errorf("%w: target is required", ErrInvalidShareSpec)
	}
	if !spec.Private && (spec.Unlisted || spec.PenOnly) {
		return nil, fmt.Errorf("%w: unlisted and pen_only are only valid on private shares", ErrInvalidShareSpec)
	}
	if err := validateShareTargetSpec(&spec); err != nil {
		return nil, err
	}

	var requestedClaimLabel string
	var requestedFullName string
	var requestedFQDN string
	if !spec.Private {
		claimLabel, fullName, fqdn, err := resolveNamedShareLabelWithSubPen(spec.Name, spec.FQDN, spec.SubPen, normZone)
		if err != nil {
			return nil, err
		}
		if existingConsoleFQDN != "" && strings.EqualFold(fqdn, existingConsoleFQDN) {
			return nil, fmt.Errorf("%w: %s is reserved for the remote console", ErrShareAlreadyExists, fqdn)
		}
		if _, dup := existingShares[fqdn]; dup {
			return nil, fmt.Errorf("%w: %s", ErrShareAlreadyExists, fqdn)
		}
		// Reject creating a SubPen == "" share whose 2nd label matches a known
		// sub-pen slug so sub-pen isolation cannot be bypassed by omitting SubPen.
		if spec.SubPen == "" {
			if label2 := share.ExtractRouteSubPenLabel(fqdn, normZone); label2 != "" {
				if _, ok := configuredSubPens[label2]; ok {
					return nil, fmt.Errorf("%w: share %s targets sub-pen %q; specify subpen explicitly", ErrInvalidShareSpec, fqdn, label2)
				}
				if v := runner.runtime.PenLockVerifier(); v != nil && v.IsLocked() {
					if v.KnownSubPenForLabel(label2) {
						return nil, fmt.Errorf("%w: share %s targets sub-pen %q; specify subpen explicitly", ErrInvalidShareSpec, fqdn, label2)
					}
				} else if runner.subPenCache != nil {
					if !runner.subPenCache.KnownSubPenForLabel(label2) {
						qctx, qcancel := d.operationContext(ctx)
						_ = runner.subPenCache.RefreshCoalesced(qctx, false)
						qcancel()
					}
					if runner.subPenCache.KnownSubPenForLabel(label2) {
						return nil, fmt.Errorf("%w: share %s targets sub-pen %q; specify subpen explicitly", ErrInvalidShareSpec, fqdn, label2)
					}
				}
			}
		}
		requestedClaimLabel = claimLabel
		requestedFullName = fullName
		requestedFQDN = fqdn
	} else if strings.TrimSpace(spec.FQDN) != "" {
		normFQDN, err := lifecycleNormalizeFQDN(spec.FQDN, normZone)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidShareFQDN, err)
		}
		if _, err := validateShareSubPenFQDN(spec.SubPen, normFQDN, normZone, false); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidShareSpec, err)
		}
		if existingConsoleFQDN != "" && strings.EqualFold(normFQDN, existingConsoleFQDN) {
			return nil, fmt.Errorf("%w: %s is reserved for the remote console", ErrShareAlreadyExists, normFQDN)
		}
		if _, dup := existingShares[normFQDN]; dup {
			return nil, fmt.Errorf("%w: %s", ErrShareAlreadyExists, normFQDN)
		}
	}

	opCtx, cancel := d.operationContext(ctx)
	defer cancel()

	prevPenCfg := clonePenConfig(penCfg)
	var (
		claimedLabel string
		finalFQDN    string
		addedCert    bool
		mountedRoute bool
		savedPenCfg  bool
		committed    bool
	)
	defer func() {
		if committed {
			return
		}
		if savedPenCfg && prevPenCfg != nil {
			_ = SavePenConfig(d.hostsBase, prevPenCfg)
		}
		if mountedRoute && runner.router != nil && finalFQDN != "" {
			_ = runner.router.RemoveShareRoute(finalFQDN)
		}
		if addedCert && runner.certs != nil && finalFQDN != "" {
			_ = runner.certs.RemoveHost(finalFQDN, true)
		}
		if claimedLabel != "" && runner.runtime.MeshHTTPClient() != nil {
			rctx, rcancel := context.WithTimeout(context.Background(), hostdRollbackAPITimeout)
			_, _ = penapi.HomeAPICtx(rctx, runner.runtime.MeshHTTPClient(), normZone, http.MethodDelete, "/names/"+url.PathEscape(claimedLabel), nil, nil)
			rcancel()
		}
	}()

	if spec.Private {
		label, fqdn, err := d.claimPrivateNameWithSubPen(opCtx, runner.runtime.MeshHTTPClient(), normZone, spec.SubPen, spec.Unlisted, spec.PenOnly, spec.Note, true)
		if err != nil {
			return nil, fmt.Errorf("hostd: claim private share name on %s: %w", normZone, err)
		}
		// Check collision with active console or share FQDNs BEFORE arming
		// rollback DELETE so a colliding mesh response cannot delete an active
		// console or share DNS record.
		if existingConsoleFQDN != "" && strings.EqualFold(fqdn, existingConsoleFQDN) {
			return nil, fmt.Errorf("%w: %s is reserved for the remote console", ErrShareAlreadyExists, fqdn)
		}
		if _, dup := existingShares[fqdn]; dup {
			return nil, fmt.Errorf("%w: %s", ErrShareAlreadyExists, fqdn)
		}
		claimedLabel = label
		finalFQDN = fqdn
		spec.Name = label
		spec.FQDN = fqdn
	} else {
		if err := d.claimNamedShare(opCtx, runner.runtime.MeshHTTPClient(), normZone, requestedClaimLabel, spec.SubPen, spec.Note); err != nil {
			return nil, fmt.Errorf("hostd: claim share name %s on %s: %w", requestedFullName, normZone, err)
		}
		claimedLabel = requestedFullName
		finalFQDN = requestedFQDN
		spec.Name = requestedFullName
		spec.FQDN = requestedFQDN
	}

	if err := nextState.AddShare(normZone, spec); err != nil {
		return nil, err
	}
	if err := nextState.CheckInvariants(); err != nil {
		return nil, err
	}

	h, cleanup, err := d.buildShareHandler(normZone, spec, runner.runtime, runner.router, runner.subPenCache, runner.onDemandSync)
	if err != nil {
		return nil, err
	}

	if err := runner.certs.AddHost(opCtx, finalFQDN); err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	addedCert = true

	if err := runner.router.SetAuthenticatedShareRoute(finalFQDN, h, cleanup); err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	mountedRoute = true

	d.mu.RLock()
	closedBeforeSave := d.closed
	d.mu.RUnlock()
	if closedBeforeSave {
		return nil, ErrDaemonClosed
	}

	penCfg.Shares = append(penCfg.Shares, spec)
	sort.Slice(penCfg.Shares, func(i, j int) bool { return penCfg.Shares[i].FQDN < penCfg.Shares[j].FQDN })
	if err := SavePenConfig(d.hostsBase, penCfg); err != nil {
		return nil, err
	}
	savedPenCfg = true

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, ErrDaemonClosed
	}
	d.state = nextState
	d.configs[normZone] = clonePenConfig(penCfg)
	committed = true
	d.mu.Unlock()

	if (spec.SubPen != "" || share.ExtractRouteSubPenLabel(finalFQDN, normZone) != "") && runner.subPenCache != nil {
		go func(c *unlockedSubPenCache, runCtx context.Context) {
			_ = c.RefreshCoalesced(runCtx, true)
		}(runner.subPenCache, runner.ctx)
	}

	res := &ShareAddResult{Share: spec}
	if pending := d.checkPendingSiteApproval(normZone, finalFQDN, runner.runtime); pending != nil {
		res.PendingSiteApproval = pending
	}
	return res, nil
}

// StopShare removes a share route from zone. It calls LifecycleState.StopShare
// FIRST to guarantee the active remote console route is rejected with
// ErrCannotStopConsoleRoute without side effects, then removes the route from
// Router, purges the host certificate from MultiCertManager, releases the name
// via DELETE /api/names/{name}, and persists pen.json.
func (d *Daemon) StopShare(ctx context.Context, zone, fqdn string) error {
	if d == nil {
		return ErrDaemonClosed
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()

	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return err
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return ErrDaemonClosed
	}
	nextState := d.state.Clone()
	penCfg := clonePenConfig(d.configs[normZone])
	runner := d.runners[normZone]
	d.mu.RUnlock()

	// Accept either a full FQDN or a relative share name (1-label parent share
	// or 2-label <share>.<subpen> / <share>.<handle> short name) under normZone.
	// Resolving short names before LifecycleState.StopShare preserves the console
	// route self-lockout guard even when the console's short label is passed.
	targetFQDN := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	if targetFQDN != "" && targetFQDN != normZone && !strings.HasSuffix(targetFQDN, "."+normZone) {
		targetFQDN = targetFQDN + "." + normZone
	}

	// Enforce LifecycleState.StopShare FIRST (self-lockout guard on ConsoleFQDN).
	if err := nextState.StopShare(normZone, targetFQDN); err != nil {
		return err
	}
	if err := nextState.CheckInvariants(); err != nil {
		return err
	}

	normFQDN := targetFQDN
	shareName := strings.TrimSuffix(normFQDN, "."+normZone)

	if runner != nil && runner.router != nil {
		if err := runner.router.RemoveShareRoute(normFQDN); err != nil {
			return err
		}
	}

	var certErr error
	if runner != nil && runner.certs != nil {
		certErr = runner.certs.RemoveHost(normFQDN, true)
	}

	var apiErr error
	if runner != nil && runner.runtime != nil && runner.runtime.MeshHTTPClient() != nil {
		opCtx, cancel := d.operationContext(ctx)
		code, err := penapi.HomeAPICtx(opCtx, runner.runtime.MeshHTTPClient(), normZone, http.MethodDelete, "/names/"+url.PathEscape(shareName), nil, nil)
		cancel()
		if err != nil && code != http.StatusNotFound {
			apiErr = fmt.Errorf("hostd: release share name %s on %s: %w", shareName, normZone, err)
		}
	}

	if penCfg != nil {
		filtered := make([]ShareSpec, 0, len(penCfg.Shares))
		for _, sh := range penCfg.Shares {
			if sh.FQDN != normFQDN {
				filtered = append(filtered, sh)
			}
		}
		penCfg.Shares = filtered
		if err := SavePenConfig(d.hostsBase, penCfg); err != nil {
			return errors.Join(err, certErr, apiErr)
		}
	}

	d.mu.Lock()
	if !d.closed {
		d.state = nextState
		if penCfg != nil {
			d.configs[normZone] = clonePenConfig(penCfg)
		}
	}
	d.mu.Unlock()

	return errors.Join(certErr, apiErr)
}

// collectInternalPorts dynamically gathers currently configured Hogman
// proxy, console, dashboard, penlock, and hostd IPC loopback ports (never
// statically banning 17000-26999, which would break Minecraft 25565 and
// Bedrock 19132). Fails closed if any discovered internal *.addr file is
// symlinked, non-regular, oversized, unreadable, or malformed.
func (d *Daemon) collectInternalPorts() (map[uint16]bool, error) {
	ports := make(map[uint16]bool)
	if d == nil {
		return ports, nil
	}
	var roots []string
	if d.hostsBase != "" {
		roots = append(roots, d.hostsBase)
	}
	if d.configBase != "" {
		roots = append(roots, d.configBase)
	}
	if len(roots) > 0 {
		discovered, err := state.CollectInstalledInternalPortsStrict(roots...)
		if err != nil {
			return nil, err
		}
		for p := range discovered {
			ports[p] = true
		}
	}
	if addr := d.IPCAddr(); strings.HasPrefix(addr, "tcp:") {
		_, pStr, err := net.SplitHostPort(strings.TrimPrefix(addr, "tcp:"))
		if err == nil {
			if n, perr := strconv.Atoi(pStr); perr == nil && n >= 1 && n <= 65535 {
				ports[uint16(n)] = true
			}
		}
	}
	return ports, nil
}

// EnsurePortShare validates, registers on control via POST /api/port-shares,
// persists to pen.json, updates the live :41646 router table, and returns live
// status plus any required Pen Lock approval command.
func (d *Daemon) EnsurePortShare(ctx context.Context, zone string, req PortShareRequest) (*PortShareEnsureResult, error) {
	if d == nil {
		return nil, ErrDaemonClosed
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()

	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return nil, err
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return nil, ErrDaemonClosed
	}
	penState, exists := d.state.Pens[normZone]
	if !exists || penState == nil {
		d.mu.RUnlock()
		return nil, fmt.Errorf("%w: %s", ErrPenNotFound, normZone)
	}
	penCfg := clonePenConfig(d.configs[normZone])
	runner := d.runners[normZone]
	nextState := d.state.Clone()
	existingPortShares := make(map[string]PortShareSpec, len(penState.PortShares))
	configuredSubPens := make(map[string]struct{})
	for _, sh := range penState.Shares {
		if sh.SubPen != "" {
			configuredSubPens[strings.ToLower(sh.SubPen)] = struct{}{}
		}
	}
	for k, ps := range penState.PortShares {
		existingPortShares[k] = ps.Clone()
		if ps.SubPen != "" {
			configuredSubPens[strings.ToLower(ps.SubPen)] = struct{}{}
		}
	}
	d.mu.RUnlock()

	if runner == nil || runner.runtime == nil {
		return nil, ErrDaemonNotStarted
	}

	normSubPen := strings.ToLower(strings.TrimSpace(req.SubPen))
	normName := strings.ToLower(strings.TrimSpace(req.Name))
	normProto := strings.ToLower(strings.TrimSpace(req.Proto))
	normNote := strings.TrimSpace(req.Note)

	if err := penlock.ValidatePortShareNameForOwner(normSubPen, normName); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPortShareSpec, err)
	}
	isKnownSubPen := func(slug string) bool {
		if _, ok := configuredSubPens[slug]; ok {
			return true
		}
		if v := runner.runtime.PenLockVerifier(); v != nil && v.IsLocked() {
			return v.KnownSubPenForLabel(slug)
		}
		if runner.subPenCache != nil {
			if !runner.subPenCache.KnownSubPenForLabel(slug) {
				qctx, qcancel := d.operationContext(ctx)
				_ = runner.subPenCache.RefreshCoalesced(qctx, false)
				qcancel()
			}
			return runner.subPenCache.KnownSubPenForLabel(slug)
		}
		return false
	}
	if normSubPen == "" {
		if err := checkParentPortShareSubPenCollision(normName, isKnownSubPen); err != nil {
			return nil, err
		}
	}

	if err := portshare.ValidateProto(normProto); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPortShareSpec, err)
	}

	ports := append([]uint16(nil), req.Ports...)
	internalPorts, err := d.collectInternalPorts()
	if err != nil {
		return nil, fmt.Errorf("hostd: verify internal ports: %w", err)
	}
	if err := portshare.ValidatePortList(ports, req.ConfirmPort, internalPorts); err != nil {
		if errors.Is(err, portshare.ErrPortConfirmationRequired) {
			for _, p := range ports {
				if label, ok := portshare.RequiresPortConfirmation(p); ok {
					return nil, &PortConfirmationError{
						Port:  p,
						Label: label,
						Code:  "port_confirmation_required",
						Msg:   err.Error(),
					}
				}
			}
		}
		return nil, fmt.Errorf("%w: %w", ErrInvalidPortShareSpec, err)
	}

	desired := PortShareSpec{
		Name:               normName,
		SubPen:             normSubPen,
		Proto:              normProto,
		Ports:              ports,
		Note:               normNote,
		AllowFragmentedUDP: req.AllowFragmentedUDP,
	}
	key := desired.CanonicalKey()

	existing, hasExisting := existingPortShares[key]
	if hasExisting &&
		existing.ID > 0 &&
		existing.Proto == desired.Proto &&
		slices.Equal(existing.Ports, desired.Ports) &&
		existing.Note == desired.Note &&
		existing.AllowFragmentedUDP == desired.AllowFragmentedUDP {
		if runner.portShareSrv != nil {
			runner.portShareSrv.SetRoute(existing)
		}
		return d.buildPortShareEnsureResult(normZone, existing, runner), nil
	}

	opCtx, cancel := d.operationContext(ctx)
	defer cancel()

	var (
		createdOnControlID int64
		committed          bool
	)
	defer func() {
		if committed || createdOnControlID <= 0 || runner.runtime.MeshHTTPClient() == nil {
			return
		}
		rctx, rcancel := context.WithTimeout(context.Background(), hostdRollbackAPITimeout)
		_, _ = penapi.DeletePortShare(rctx, runner.runtime.MeshHTTPClient(), normZone, createdOnControlID)
		rcancel()
	}()

	if hc := runner.runtime.MeshHTTPClient(); hc != nil {
		createReq := penapi.CreatePortShareReq{
			Name:               desired.Name,
			SubPen:             desired.SubPen,
			Proto:              desired.Proto,
			Ports:              desired.Ports,
			Note:               desired.Note,
			AllowFragmentedUDP: desired.AllowFragmentedUDP,
			ConfirmPort:        req.ConfirmPort,
		}
		dto, code, cerr := penapi.CreatePortShare(opCtx, hc, normZone, createReq)
		if cerr != nil {
			var he *penapi.HomeAPIError
			if errors.As(cerr, &he) && he.Status == http.StatusConflict && he.Code == "port_confirmation_required" {
				var confPort uint16
				var confLabel string
				for _, p := range desired.Ports {
					if lbl, ok := portshare.RequiresPortConfirmation(p); ok {
						confPort = p
						confLabel = lbl
						break
					}
				}
				return nil, &PortConfirmationError{
					Port:  confPort,
					Label: confLabel,
					Code:  "port_confirmation_required",
					Msg:   he.Msg,
				}
			}
			// If updating an existing port share and control enforces unique (subpen, name),
			// remove the previous control record and retry CreatePortShare once.
			if hasExisting && existing.ID > 0 && code == http.StatusConflict {
				if delCode, derr := penapi.DeletePortShare(opCtx, hc, normZone, existing.ID); derr == nil || delCode == http.StatusNotFound {
					dto, _, cerr = penapi.CreatePortShare(opCtx, hc, normZone, createReq)
				}
			}
			if cerr != nil {
				return nil, fmt.Errorf("hostd: register port share %s on %s: %w", key, normZone, cerr)
			}
		}
		if dto.ID > 0 {
			desired.ID = dto.ID
			createdOnControlID = dto.ID
		}
		if cName := strings.ToLower(strings.TrimSpace(dto.Name)); cName != "" && cName != desired.Name {
			// Accept a control-returned rename ONLY for the delegated non-owner
			// handle-suffix form ("<desired.Name>.<handle>") on a single-label
			// parent-pen share; fail closed on any other rename.
			delegatedSuffix := desired.SubPen == "" &&
				!strings.Contains(desired.Name, ".") &&
				strings.HasPrefix(cName, desired.Name+".")
			if !delegatedSuffix {
				return nil, fmt.Errorf("%w: control returned unexpected port share name %q for requested %q", ErrInvalidPortShareSpec, cName, desired.Name)
			}
			if err := penlock.ValidatePortShareNameForOwner(desired.SubPen, cName); err != nil {
				return nil, fmt.Errorf("%w: control returned invalid port share name %q: %w", ErrInvalidPortShareSpec, cName, err)
			}
			if err := checkParentPortShareSubPenCollision(cName, isKnownSubPen); err != nil {
				return nil, err
			}
			nextKey := portshare.CanonicalKey(desired.SubPen, cName)
			if existingCollision, collides := existingPortShares[nextKey]; collides && existingCollision.CanonicalKey() != key {
				return nil, fmt.Errorf("%w: control returned port share name %q colliding with existing share", ErrPortShareAlreadyExists, cName)
			}
			desired.Name = cName
			key = nextKey
		}
	}

	normalized, err := nextState.UpsertPortShare(normZone, desired)
	if err != nil {
		return nil, err
	}
	if err := nextState.CheckInvariants(); err != nil {
		return nil, err
	}

	d.mu.RLock()
	closedBeforeSave := d.closed
	d.mu.RUnlock()
	if closedBeforeSave {
		return nil, ErrDaemonClosed
	}

	replaced := false
	for i := range penCfg.PortShares {
		if penCfg.PortShares[i].CanonicalKey() == key {
			penCfg.PortShares[i] = normalized.Clone()
			replaced = true
			break
		}
	}
	if !replaced {
		penCfg.PortShares = append(penCfg.PortShares, normalized.Clone())
		sort.Slice(penCfg.PortShares, func(i, j int) bool {
			return penCfg.PortShares[i].CanonicalKey() < penCfg.PortShares[j].CanonicalKey()
		})
	}
	if err := SavePenConfig(d.hostsBase, penCfg); err != nil {
		return nil, err
	}

	if runner.portShareSrv != nil {
		runner.portShareSrv.SetRoute(normalized)
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, ErrDaemonClosed
	}
	d.state = nextState
	d.configs[normZone] = clonePenConfig(penCfg)
	committed = true
	d.mu.Unlock()

	if normalized.SubPen != "" && runner.subPenCache != nil {
		go func(c *unlockedSubPenCache, runCtx context.Context) {
			_ = c.RefreshCoalesced(runCtx, true)
		}(runner.subPenCache, runner.ctx)
	}

	return d.buildPortShareEnsureResult(normZone, normalized, runner), nil
}

// StopPortShare removes a scoped TCP/UDP port share from zone by (subPen, name)
// or optional control ID, immediately sweeps active TCP/UDP flows on :41646,
// deletes the record on control via DELETE /api/port-shares/{id}, and persists pen.json.
func (d *Daemon) StopPortShare(ctx context.Context, zone, subPen, name string, id int64) error {
	if d == nil {
		return ErrDaemonClosed
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()

	normZone, err := lifecycleNormalizeZone(zone)
	if err != nil {
		return err
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return ErrDaemonClosed
	}
	nextState := d.state.Clone()
	penCfg := clonePenConfig(d.configs[normZone])
	runner := d.runners[normZone]
	d.mu.RUnlock()

	psState, exists := nextState.Pens[normZone]
	if !exists || psState == nil {
		return fmt.Errorf("%w: %s", ErrPenNotFound, normZone)
	}

	normSubPen := strings.ToLower(strings.TrimSpace(subPen))
	normName := strings.ToLower(strings.TrimSpace(name))
	if normName == "" && id > 0 {
		for _, cand := range psState.PortShares {
			if cand.ID == id && (normSubPen == "" || cand.SubPen == normSubPen) {
				normSubPen = cand.SubPen
				normName = cand.Name
				break
			}
		}
	}
	if normName == "" {
		return fmt.Errorf("%w: port share not found", ErrPortShareNotFound)
	}
	key := portshare.CanonicalKey(normSubPen, normName)
	existing, ok := psState.PortShares[key]
	if !ok {
		return fmt.Errorf("%w: %s", ErrPortShareNotFound, key)
	}
	if id > 0 && existing.ID > 0 && existing.ID != id {
		return fmt.Errorf("%w: id %d does not match %s", ErrPortShareNotFound, id, key)
	}

	removed, err := nextState.StopPortShare(normZone, normSubPen, normName)
	if err != nil {
		return err
	}
	if err := nextState.CheckInvariants(); err != nil {
		return err
	}

	// Remove from live :41646 router and sweep all active TCP/UDP flows immediately.
	if runner != nil && runner.portShareSrv != nil {
		runner.portShareSrv.RemoveRoute(removed.SubPen, removed.Name)
	}

	deleteID := removed.ID
	if deleteID <= 0 && id > 0 {
		deleteID = id
	}
	var apiErr error
	if deleteID > 0 && runner != nil && runner.runtime != nil && runner.runtime.MeshHTTPClient() != nil {
		opCtx, cancel := d.operationContext(ctx)
		code, derr := penapi.DeletePortShare(opCtx, runner.runtime.MeshHTTPClient(), normZone, deleteID)
		cancel()
		if derr != nil && code != http.StatusNotFound {
			apiErr = fmt.Errorf("hostd: delete port share %d on %s: %w", deleteID, normZone, derr)
		}
	}

	if penCfg != nil {
		filtered := make([]PortShareSpec, 0, len(penCfg.PortShares))
		for _, ps := range penCfg.PortShares {
			if ps.CanonicalKey() != key {
				filtered = append(filtered, ps)
			}
		}
		penCfg.PortShares = filtered
		if err := SavePenConfig(d.hostsBase, penCfg); err != nil {
			return errors.Join(err, apiErr)
		}
	}

	d.mu.Lock()
	if !d.closed {
		d.state = nextState
		if penCfg != nil {
			d.configs[normZone] = clonePenConfig(penCfg)
		}
	}
	d.mu.Unlock()

	return apiErr
}

// ListPortShares returns a sorted live snapshot of configured port shares for
// zone (or across all connected pens when zone is empty).
func (d *Daemon) ListPortShares(zone string) []PortShareStatus {
	if d == nil {
		return []PortShareStatus{}
	}
	var filterZone string
	if strings.TrimSpace(zone) != "" {
		z, err := lifecycleNormalizeZone(zone)
		if err != nil {
			return []PortShareStatus{}
		}
		filterZone = z
	}

	d.mu.RLock()
	type snapPen struct {
		zone      string
		penLocked bool
		specs     []PortShareSpec
		runner    *penRunner
	}
	var pens []snapPen
	for z, ps := range d.state.Pens {
		if ps == nil {
			continue
		}
		if filterZone != "" && z != filterZone {
			continue
		}
		specs := make([]PortShareSpec, 0, len(ps.PortShares))
		for _, item := range ps.PortShares {
			specs = append(specs, item.Clone())
		}
		sort.Slice(specs, func(i, j int) bool {
			return specs[i].CanonicalKey() < specs[j].CanonicalKey()
		})
		pens = append(pens, snapPen{
			zone:      z,
			penLocked: ps.PenLocked,
			specs:     specs,
			runner:    d.runners[z],
		})
	}
	d.mu.RUnlock()

	sort.Slice(pens, func(i, j int) bool { return pens[i].zone < pens[j].zone })

	out := make([]PortShareStatus, 0)
	for _, p := range pens {
		for _, spec := range p.specs {
			running := p.runner != nil && (p.runner.portShareSrv != nil && p.runner.portShareSrv.Running() || p.runner.runtime != nil)
			activeFlows := 0
			if p.runner != nil && p.runner.portShareSrv != nil {
				activeFlows = p.runner.portShareSrv.ActiveFlowsForShare(spec.SubPen, spec.Name)
			}
			var needsApproval bool
			var approveCmd string
			if p.runner != nil && p.runner.runtime != nil {
				if pending := d.checkPendingPortShareApproval(p.zone, spec, p.runner.runtime); pending != nil {
					needsApproval = true
					approveCmd = pending.ApproveCmd
				}
			}
			out = append(out, PortShareStatus{
				Zone:                 p.zone,
				PortShare:            spec,
				Running:              running,
				ActiveFlows:          activeFlows,
				PenLocked:            p.penLocked,
				NeedsPenLockApproval: needsApproval,
				ApproveCmd:           approveCmd,
			})
		}
	}
	return out
}

func (d *Daemon) buildPortShareEnsureResult(zone string, spec PortShareSpec, runner *penRunner) *PortShareEnsureResult {
	running := runner != nil && (runner.portShareSrv != nil && runner.portShareSrv.Running() || runner.runtime != nil)
	activeFlows := 0
	if runner != nil && runner.portShareSrv != nil {
		activeFlows = runner.portShareSrv.ActiveFlowsForShare(spec.SubPen, spec.Name)
	}
	res := &PortShareEnsureResult{
		PortShare:   spec.Clone(),
		Running:     running,
		ActiveFlows: activeFlows,
	}
	if runner != nil && runner.runtime != nil {
		if pending := d.checkPendingPortShareApproval(zone, spec, runner.runtime); pending != nil {
			res.NeedsPenLockApproval = true
			res.ApproveCmd = pending.ApproveCmd
			res.PendingPortShareApproval = pending
		}
	}
	return res
}

func (d *Daemon) checkPendingPortShareApproval(zone string, spec PortShareSpec, rt PenRuntime) *PendingPortShareApproval {
	if rt == nil {
		return nil
	}
	verifier := rt.PenLockVerifier()
	if verifier == nil || !verifier.IsLocked() {
		return nil
	}
	nodePub, err := rt.NodePublicKey()
	if err != nil || nodePub == ([penlock.PubKeySize]byte{}) {
		return nil
	}
	if resolver, ok := verifier.(portShareAttestationResolver); ok {
		if vp, rerr := resolver.ResolveVerifiedPortShare(spec.SubPen, spec.Name, d.now().Unix()); rerr == nil &&
			!vp.IsTombstone &&
			vp.NodePubKey == nodePub &&
			vp.Attestation.Proto == spec.Proto &&
			slices.Equal(vp.Attestation.Ports, spec.Ports) {
			return nil
		}
	}
	nodePubHex := hex.EncodeToString(nodePub[:])
	pending := &PendingPortShareApproval{
		Name:          spec.Name,
		SubPen:        spec.SubPen,
		NodePubKeyHex: nodePubHex,
	}
	cmd := fmt.Sprintf("hogman lock approve-port-share %s", spec.Name)
	if spec.SubPen != "" {
		cmd += " --subpen " + spec.SubPen
	}
	if stateID, serr := verifier.TKAStateID(); serr == nil && stateID != ([penlock.StateIDSize]byte{}) {
		if sas, sasErr := penlock.ComputePortShareSAS(zone, stateID, nodePub, spec.SubPen, spec.Name, spec.Proto, spec.Ports); sasErr == nil {
			pending.PortShareSAS = sas.String()
			pending.PortShareSASCode = sas.Numeric
			pending.PortShareSASWords = sas.WordsString()
			cmd += " --sas " + sas.Numeric
		}
	}
	if zone != "" {
		cmd += " --pen " + zone
	}
	pending.ApproveCmd = cmd
	return pending
}

// FormatPortShareUnshareCmd returns the out-of-band Pen Lock unshare command
// for removing a port share attestation on a locked pen.
func FormatPortShareUnshareCmd(zone, subPen, name string) string {
	normName := strings.ToLower(strings.TrimSpace(name))
	if normName == "" {
		return ""
	}
	cmd := fmt.Sprintf("hogman share stop %s", normName)
	if sp := strings.ToLower(strings.TrimSpace(subPen)); sp != "" {
		cmd += " --subpen " + sp
	}
	if z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), ".")); z != "" {
		cmd += " --pen " + z
	}
	return cmd
}

// Status returns a point-in-time snapshot of all connected pens, primary pen
// selection, console metadata, SAS codes, and active shares.
func (d *Daemon) Status() DaemonStatus {
	if d == nil {
		return DaemonStatus{}
	}
	d.mu.RLock()
	running := d.started && !d.closed
	primaryPen := d.state.PrimaryPen
	zones := make([]string, 0, len(d.state.Pens))
	snaps := make(map[string]*PenState, len(d.state.Pens))
	runners := make(map[string]*penRunner, len(d.state.Pens))
	for z, ps := range d.state.Pens {
		zones = append(zones, z)
		snaps[z] = clonePenState(ps)
		runners[z] = d.runners[z]
	}
	d.mu.RUnlock()

	sort.Strings(zones)
	pens := make([]PenSummary, 0, len(zones))
	for _, z := range zones {
		if sum := d.buildPenSummary(snaps[z], runners[z]); sum != nil {
			pens = append(pens, *sum)
		}
	}
	return DaemonStatus{
		Running:    running,
		PrimaryPen: primaryPen,
		Pens:       pens,
	}
}

// Close shuts down the local control IPC server, all active penRunners, HTTPS
// listeners, cert managers, share transports, and mesh runtimes idempotently.
func (d *Daemon) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	cancel := d.lifeCancel
	ipc := d.ipc
	d.ipc = nil
	d.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	var errs []error
	// Shut down the local IPC listener and remove hostd.addr/hostd.token/hostd.sock
	// BEFORE acquiring opMu so in-flight IPC requests drain without deadlocking,
	// while retaining hostd.lock until all penRunners have closed.
	if ipc != nil {
		if err := ipc.closeServer(); err != nil {
			errs = append(errs, err)
		}
	}

	d.opMu.Lock()
	defer d.opMu.Unlock()

	d.mu.Lock()
	if d.ipc != nil && ipc == nil {
		ipc = d.ipc
		d.ipc = nil
	}
	runners := make([]*penRunner, 0, len(d.runners))
	for z, r := range d.runners {
		runners = append(runners, r)
		delete(d.runners, z)
	}
	consoleCloser := d.consoleFactoryCloser
	d.consoleFactoryCloser = nil
	d.mu.Unlock()

	if ipc != nil {
		if err := ipc.closeServer(); err != nil {
			errs = append(errs, err)
		}
	}

	for _, r := range runners {
		if err := r.close(); err != nil {
			errs = append(errs, err)
		}
	}
	if consoleCloser != nil {
		if err := consoleCloser(); err != nil {
			errs = append(errs, err)
		}
	}
	if ipc != nil {
		ipc.releaseLock()
	}
	return errors.Join(errs...)
}

func (d *Daemon) buildPenSummary(ps *PenState, runner *penRunner) *PenSummary {
	if ps == nil {
		return nil
	}
	d.mu.RLock()
	pendingConsole := false
	if cfg := d.configs[ps.Zone]; cfg != nil {
		pendingConsole = cfg.PendingConsole
	}
	d.mu.RUnlock()

	shares := make([]ShareSpec, 0, len(ps.Shares))
	for _, sh := range ps.Shares {
		shares = append(shares, sh)
	}
	sort.Slice(shares, func(i, j int) bool { return shares[i].FQDN < shares[j].FQDN })

	portShares := make([]PortShareSpec, 0, len(ps.PortShares))
	for _, psh := range ps.PortShares {
		portShares = append(portShares, psh.Clone())
	}
	sort.Slice(portShares, func(i, j int) bool {
		return portShares[i].CanonicalKey() < portShares[j].CanonicalKey()
	})

	sum := &PenSummary{
		Zone:           ps.Zone,
		Running:        runner != nil,
		Primary:        ps.Primary,
		PenLocked:      ps.PenLocked,
		OwnerMemberUID: ps.OwnerMemberUID,
		ConsoleFQDN:    ps.ConsoleFQDN,
		ConsoleEnabled: ps.ConsoleEnabled,
		PendingConsole: pendingConsole,
		Shares:         shares,
		PortShares:     portShares,
	}

	if runner == nil || runner.runtime == nil {
		return sum
	}
	nodePub, err := runner.runtime.NodePublicKey()
	if err != nil || nodePub == ([penlock.PubKeySize]byte{}) {
		return sum
	}
	sum.NodePubKeyHex = hex.EncodeToString(nodePub[:])

	verifier := runner.runtime.PenLockVerifier()
	if verifier == nil || !verifier.IsLocked() {
		return sum
	}
	for _, sh := range shares {
		if pending := d.checkPendingSiteApproval(ps.Zone, sh.FQDN, runner.runtime); pending != nil {
			sum.PendingSiteApprovals = append(sum.PendingSiteApprovals, *pending)
		}
	}
	stateID, err := verifier.TKAStateID()
	if err != nil || stateID == ([penlock.StateIDSize]byte{}) {
		return sum
	}
	if devSAS, err := penlock.ComputeDeviceSAS(ps.Zone, stateID, nodePub, penlock.KindServer); err == nil {
		sum.DeviceSAS = devSAS.String()
	}
	if ps.ConsoleEnabled && ps.ConsoleFQDN != "" {
		if siteSAS, err := penlock.ComputeSiteSAS(ps.Zone, stateID, nodePub, ps.ConsoleFQDN); err == nil {
			sum.ConsoleSiteSAS = siteSAS.String()
		}
	}
	return sum
}

func (d *Daemon) checkPendingSiteApproval(zone, fqdn string, rt PenRuntime) *PendingSiteApproval {
	if rt == nil {
		return nil
	}
	verifier := rt.PenLockVerifier()
	if verifier == nil || !verifier.IsLocked() {
		return nil
	}
	nodePub, err := rt.NodePublicKey()
	if err != nil || nodePub == ([penlock.PubKeySize]byte{}) {
		return nil
	}
	if res, rerr := verifier.ResolveVerifiedSite(fqdn, d.now().Unix()); rerr == nil && res.NodePubKey == nodePub {
		return nil
	}
	nodePubHex := hex.EncodeToString(nodePub[:])
	pending := &PendingSiteApproval{
		FQDN:          fqdn,
		NodePubKeyHex: nodePubHex,
		ApproveCmd:    fmt.Sprintf("hogman sites approve %s nodekey:%s", fqdn, nodePubHex),
	}
	if stateID, err := verifier.TKAStateID(); err == nil && stateID != ([penlock.StateIDSize]byte{}) {
		if sas, sasErr := penlock.ComputeSiteSAS(zone, stateID, nodePub, fqdn); sasErr == nil {
			pending.SiteSAS = sas.String()
			pending.ApproveCmd = fmt.Sprintf("hogman sites approve %s nodekey:%s --sas %s", fqdn, nodePubHex, sas.Numeric)
		}
	}
	return pending
}

func (d *Daemon) buildShareHandler(
	zone string,
	spec ShareSpec,
	rt PenRuntime,
	router *Router,
	subPenChecker share.SubPenAccessChecker,
	onDemandSync *share.PenLockOnDemandSyncGate,
) (http.Handler, func(), error) {
	normZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	normFQDN := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(spec.FQDN), "."))
	name := strings.TrimSuffix(normFQDN, "."+normZone)
	if normFQDN == "" || name == normFQDN {
		name = strings.TrimSpace(spec.Name)
	}
	sc := &state.ShareConfig{
		Name:               name,
		SubPen:             spec.SubPen,
		PrivateName:        spec.Private,
		Zone:               zone,
		Target:             spec.Target,
		Folder:             spec.Folder,
		Note:               spec.Note,
		UpstreamHost:       spec.UpstreamHost,
		IdentityHeaders:    spec.IdentityHeaders,
		UpstreamCertSHA256: spec.UpstreamCertSHA256,
		UpstreamCAPEM:      spec.UpstreamCAPEM,
		UpstreamServerName: spec.UpstreamServerName,
	}

	var (
		lookup   PeerLookupFunc
		resolve  share.PeerResolver
		verifier share.PenLockVerifier
	)
	if rt != nil {
		lookup = rt.PeerLookup()
		if lookup != nil {
			resolve = func(ctx context.Context, remoteAddr string) (*share.PeerIdentity, error) {
				_, who, err := lookup(ctx, remoteAddr)
				if err != nil {
					return nil, err
				}
				if who == nil || who.Node == nil || who.Node.Expired || who.Node.UnsignedPeerAPIOnly {
					return nil, errors.New("hostd: unverified or expired peer")
				}
				return share.PeerIdentityFromWhoIs(remoteAddr, who), nil
			}
		}
		if v := rt.PenLockVerifier(); v != nil {
			verifier = v
		}
	}

	var tr *http.Transport
	if !spec.Folder {
		// Pass pool/timeout bounds for every non-folder share (including all
		// unix://, loopback, and LAN targets); share.NewHandlerWithOptions
		// clones a fresh transport copying only these safe bounds and always
		// enforces the target-appropriate safe dialer.
		tr = NewLoopbackShareTransport(d.routerCfg.MaxConnsPerShareHost)
		if d.routerCfg.MaxIdleConnsPerShare > 0 {
			tr.MaxIdleConnsPerHost = d.routerCfg.MaxIdleConnsPerShare
			tr.MaxIdleConns = d.routerCfg.MaxIdleConnsPerShare
		}
	}

	var (
		sessions     *share.SessionTracker
		postAuthWrap func(http.Handler) http.Handler
	)
	if router != nil {
		sessions = router.Sessions()
		postAuthWrap = router.NewShareConcurrencyMiddleware()
	}

	return share.NewHandlerWithOptions(sc, share.HandlerOptions{
		Resolve:       resolve,
		Verifier:      verifier,
		Lookup:        lookup,
		Now:           d.now,
		Transport:     tr,
		Sessions:      sessions,
		SubPenChecker: subPenChecker,
		OnDemandSync:  onDemandSync,
		PostAuthWrap:  postAuthWrap,
	})
}

func (d *Daemon) claimPrivateName(
	ctx context.Context,
	hc *http.Client,
	zone string,
	unlisted bool,
	penOnly bool,
	note string,
) (label string, fqdn string, err error) {
	return d.claimPrivateNameWithSubPen(ctx, hc, zone, "", unlisted, penOnly, note, true)
}

func (d *Daemon) claimPrivateNameImmediate(
	ctx context.Context,
	hc *http.Client,
	zone string,
	unlisted bool,
	penOnly bool,
	note string,
) (label string, fqdn string, err error) {
	return d.claimPrivateNameWithSubPen(ctx, hc, zone, "", unlisted, penOnly, note, false)
}

func (d *Daemon) claimPrivateNameWithSubPen(
	ctx context.Context,
	hc *http.Client,
	zone string,
	subPen string,
	unlisted bool,
	penOnly bool,
	note string,
	retryPendingPenLock bool,
) (label string, fqdn string, err error) {
	if hc == nil {
		return "", "", errors.New("mesh HTTP client unavailable")
	}
	subPen = strings.ToLower(strings.TrimSpace(subPen))
	payload := map[string]any{
		"private": true,
		"new":     true,
		"note":    note,
	}
	if subPen != "" {
		payload["subpen"] = subPen
	}
	if unlisted {
		payload["unlisted"] = true
	}
	if penOnly {
		payload["pen_only"] = true
	}

	var resp struct {
		Name string `json:"name"`
	}
	call := func() (int, error) {
		resp.Name = ""
		return penapi.HomeAPICtx(ctx, hc, zone, http.MethodPost, "/names", payload, &resp)
	}
	if err := d.runNameClaimWithOptions(ctx, call, retryPendingPenLock); err != nil {
		return "", "", err
	}
	lbl := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(resp.Name)), "."+zone)
	if subPen != "" {
		parts := strings.Split(lbl, ".")
		if len(parts) != 2 || parts[1] != subPen || !share.NameRE.MatchString(parts[0]) || share.IsReservedName(parts[0]) {
			return "", "", fmt.Errorf("pen returned invalid sub-pen private name %q for subpen %q", resp.Name, subPen)
		}
	} else {
		if strings.Contains(lbl, ".") || !share.NameRE.MatchString(lbl) || share.IsReservedName(lbl) {
			return "", "", fmt.Errorf("pen returned invalid private name %q", resp.Name)
		}
	}
	normFQDN, err := lifecycleNormalizeFQDN(lbl+"."+zone, zone)
	if err != nil {
		return "", "", err
	}
	return lbl, normFQDN, nil
}

func (d *Daemon) claimNamedShare(
	ctx context.Context,
	hc *http.Client,
	zone string,
	label string,
	subPen string,
	note string,
) error {
	if hc == nil {
		return errors.New("mesh HTTP client unavailable")
	}
	payload := map[string]string{
		"name": label,
		"note": note,
	}
	if sp := strings.ToLower(strings.TrimSpace(subPen)); sp != "" {
		payload["subpen"] = sp
	}
	return d.runNameClaim(ctx, func() (int, error) {
		return penapi.HomeAPICtx(ctx, hc, zone, http.MethodPost, "/names", payload, nil)
	})
}

func (d *Daemon) fetchOwnerMemberUIDFromMe(ctx context.Context, hc *http.Client, zone string) (string, error) {
	if hc == nil {
		return "", errors.New("hostd: mesh HTTP client unavailable")
	}
	var resp struct {
		Member struct {
			UID string `json:"uid"`
		} `json:"member"`
	}
	call := func() (int, error) {
		resp.Member.UID = ""
		return penapi.HomeAPICtx(ctx, hc, zone, http.MethodGet, "/me", nil, &resp)
	}
	if err := d.runNameClaim(ctx, call); err != nil {
		return "", fmt.Errorf("hostd: fetch owner member UID on %s: %w", zone, err)
	}
	uid := strings.TrimSpace(resp.Member.UID)
	if uid == "" {
		return "", fmt.Errorf("%w: %s (/api/me did not return member.uid)", ErrOwnerMemberUIDRequired, zone)
	}
	if err := penlock.ValidateUUIDv7(uid); err != nil {
		return "", fmt.Errorf("hostd: invalid OwnerMemberUID from /api/me on %s: %w", zone, err)
	}
	return uid, nil
}

func (d *Daemon) runNameClaim(ctx context.Context, fn func() (int, error)) error {
	return d.runNameClaimWithOptions(ctx, fn, true)
}

func (d *Daemon) runNameClaimWithOptions(ctx context.Context, fn func() (int, error), retryPendingPenLock bool) error {
	if d.usingDefaultRT {
		return share.UntilOK(ctx, hostdNameClaimRetryWindow, func() (bool, error) {
			code, err := fn()
			if err == nil {
				return false, nil
			}
			retryable := code == 0 || penapi.IsNotEnrolledError(err) || (retryPendingPenLock && penapi.IsPendingPenLockError(err))
			return retryable, err
		})
	}
	_, err := fn()
	return err
}

func (d *Daemon) deferredRetryBounds() (time.Duration, time.Duration) {
	initial := d.deferredConsoleRetryInitial
	if initial <= 0 {
		initial = hostdDeferredConsoleRetryInitial
	}
	maxWait := d.deferredConsoleRetryMax
	if maxWait <= 0 {
		maxWait = hostdDeferredConsoleRetryMax
	}
	if maxWait < initial {
		maxWait = initial
	}
	return initial, maxWait
}

func sleepDeferredContext(ctx context.Context, wait time.Duration) bool {
	if wait <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (d *Daemon) tryLockOpContext(ctx context.Context) bool {
	for {
		if ctx.Err() != nil {
			return false
		}
		if d.opMu.TryLock() {
			if ctx.Err() != nil {
				d.opMu.Unlock()
				return false
			}
			return true
		}
		if !sleepDeferredContext(ctx, 5*time.Millisecond) {
			return false
		}
	}
}

func (d *Daemon) startDeferredConsoleWorker(runner *penRunner, zone, note string) {
	if d == nil || runner == nil || runner.runtime == nil {
		return
	}
	deferDone := make(chan struct{})
	runner.deferDone = deferDone
	go func() {
		defer close(deferDone)
		initial, maxWait := d.deferredRetryBounds()
		wait := initial
		for {
			if !sleepDeferredContext(runner.ctx, wait) {
				return
			}
			d.mu.RLock()
			active := !d.closed && d.runners[zone] == runner
			hasPrimary := d.state.PrimaryPen != ""
			cfg := d.configs[zone]
			stillPending := active && !hasPrimary && cfg != nil && cfg.PendingConsole && !cfg.ConsoleEnabled
			d.mu.RUnlock()
			if !stillPending {
				return
			}

			if strings.TrimSpace(note) == "" {
				note = defaultConsoleNote()
			}
			label, fqdn, err := d.claimPrivateNameImmediate(runner.ctx, runner.runtime.MeshHTTPClient(), zone, true, true, note)
			if err != nil {
				if runner.ctx.Err() != nil {
					return
				}
				if penapi.IsPendingPenLockError(err) {
					d.logger.Debug("hostd: console name claim still awaiting Pen Lock approval", "zone", zone, "retry_in", wait)
				} else {
					d.logger.Warn("hostd: deferred console name claim retry", "zone", zone, "retry_in", wait, "err", err)
				}
				wait *= 2
				if wait > maxWait {
					wait = maxWait
				}
				continue
			}

			activated, err := d.activateDeferredConsole(runner, zone, label, fqdn)
			if err != nil {
				if runner.ctx.Err() != nil {
					return
				}
				d.logger.Warn("hostd: deferred console activation failed; will retry", "zone", zone, "fqdn", fqdn, "err", err)
				wait *= 2
				if wait > maxWait {
					wait = maxWait
				}
				continue
			}
			if !activated {
				return
			}
			d.retryDeferredConsoleCertLoop(runner, zone, fqdn, false)
			return
		}
	}()
}

func (d *Daemon) activateDeferredConsole(runner *penRunner, zone, label, fqdn string) (bool, error) {
	rollbackName := func() {
		if runner.runtime == nil || runner.runtime.MeshHTTPClient() == nil || label == "" {
			return
		}
		rctx, rcancel := context.WithTimeout(context.Background(), hostdRollbackAPITimeout)
		_, _ = penapi.HomeAPICtx(rctx, runner.runtime.MeshHTTPClient(), zone, http.MethodDelete, "/names/"+url.PathEscape(label), nil, nil)
		rcancel()
	}

	if runner.runtime != nil {
		syncCtx, syncCancel := context.WithTimeout(runner.ctx, 10*time.Second)
		_ = runner.runtime.SyncPenLock(syncCtx)
		syncCancel()
	}

	if !d.tryLockOpContext(runner.ctx) {
		rollbackName()
		return false, nil
	}
	defer d.opMu.Unlock()

	d.mu.RLock()
	if d.closed || d.runners[zone] != runner || d.state.PrimaryPen != "" {
		d.mu.RUnlock()
		rollbackName()
		return false, nil
	}
	curCfg := d.configs[zone]
	if curCfg == nil || !curCfg.PendingConsole || curCfg.ConsoleEnabled {
		d.mu.RUnlock()
		rollbackName()
		return false, nil
	}
	penCfg := clonePenConfig(curCfg)
	nextState := d.state.Clone()
	curHandler := d.consoleHandler
	factory := d.consoleHandlerFactory
	d.mu.RUnlock()

	if err := nextState.SetPrimaryPenLocal(zone, fqdn, penCfg.OwnerMemberUID); err != nil {
		rollbackName()
		return false, err
	}
	if err := nextState.CheckInvariants(); err != nil {
		rollbackName()
		return false, err
	}

	var createdCloser func() error
	consoleInner := curHandler
	if consoleInner == nil && factory != nil {
		fh, closer, err := factory(fqdn)
		if err != nil {
			rollbackName()
			return false, err
		}
		consoleInner = fh
		createdCloser = closer
	}

	wrappedConsole, err := d.wrapConsoleForRouter(runner.router, d.resolveConsoleInner(consoleInner), fqdn, penCfg.OwnerMemberUID, runner.runtime)
	if err != nil {
		if createdCloser != nil {
			_ = createdCloser()
		}
		rollbackName()
		return false, err
	}
	if err := runner.router.SetAuthenticatedConsoleRoute(fqdn, wrappedConsole); err != nil {
		if createdCloser != nil {
			_ = createdCloser()
		}
		rollbackName()
		return false, err
	}

	penCfg.ConsoleFQDN = fqdn
	penCfg.ConsoleEnabled = true
	penCfg.PendingConsole = false
	penCfg.PendingConsoleNote = ""

	if err := SavePenConfig(d.hostsBase, penCfg); err != nil {
		runner.router.ClearConsoleRoute()
		if createdCloser != nil {
			_ = createdCloser()
		}
		rollbackName()
		return false, err
	}
	if err := SaveHostConfig(d.hostsBase, &HostConfig{
		Version:    HostConfigVersion,
		PrimaryPen: nextState.PrimaryPen,
	}); err != nil {
		_ = SavePenConfig(d.hostsBase, curCfg)
		runner.router.ClearConsoleRoute()
		if createdCloser != nil {
			_ = createdCloser()
		}
		rollbackName()
		return false, err
	}

	var oldCloser func() error
	d.mu.Lock()
	if d.closed || d.runners[zone] != runner {
		d.mu.Unlock()
		runner.router.ClearConsoleRoute()
		if createdCloser != nil {
			_ = createdCloser()
		}
		return false, nil
	}
	d.state = nextState
	d.configs[zone] = clonePenConfig(penCfg)
	if createdCloser != nil {
		if d.consoleHandler == nil {
			d.consoleHandler = consoleInner
			oldCloser = d.consoleFactoryCloser
			d.consoleFactoryCloser = createdCloser
		} else {
			oldCloser = createdCloser
		}
	}
	d.mu.Unlock()

	if oldCloser != nil {
		_ = oldCloser()
	}
	d.logger.Info("hostd: deferred remote console activated after Pen Lock approval", "zone", zone, "fqdn", fqdn)
	return true, nil
}

func (d *Daemon) startDeferredConsoleCertWorker(runner *penRunner, zone, fqdn string) {
	if d == nil || runner == nil || runner.certs == nil || fqdn == "" {
		return
	}
	deferDone := make(chan struct{})
	runner.deferDone = deferDone
	go func() {
		defer close(deferDone)
		d.retryDeferredConsoleCertLoop(runner, zone, fqdn, true)
	}()
}

func (d *Daemon) retryDeferredConsoleCertLoop(runner *penRunner, zone, fqdn string, sleepFirst bool) {
	initial, maxWait := d.deferredRetryBounds()
	wait := initial
	for {
		if sleepFirst {
			if !sleepDeferredContext(runner.ctx, wait) {
				return
			}
		}
		sleepFirst = true

		d.mu.RLock()
		active := !d.closed && d.runners[zone] == runner
		cfg := d.configs[zone]
		stillTarget := active && cfg != nil && cfg.ConsoleEnabled && strings.EqualFold(cfg.ConsoleFQDN, fqdn)
		d.mu.RUnlock()
		if !stillTarget {
			return
		}

		err := runner.certs.AddHost(runner.ctx, fqdn)
		if err == nil {
			d.logger.Info("hostd: deferred console TLS certificate ready", "zone", zone, "fqdn", fqdn)
			return
		}
		if runner.ctx.Err() != nil {
			return
		}
		if penapi.IsPendingPenLockError(err) {
			d.logger.Debug("hostd: console TLS certificate still awaiting Pen Lock approval", "zone", zone, "fqdn", fqdn, "retry_in", wait)
		} else {
			d.logger.Warn("hostd: deferred console TLS certificate retry", "zone", zone, "fqdn", fqdn, "retry_in", wait, "err", err)
		}
		wait *= 2
		if wait > maxWait {
			wait = maxWait
		}
	}
}

func validateShareTargetSpec(spec *ShareSpec) error {
	if spec == nil {
		return fmt.Errorf("%w: share spec is required", ErrInvalidShareSpec)
	}
	if spec.UpstreamHost != "" {
		if spec.Folder || !strings.HasPrefix(spec.Target, "unix://") {
			return fmt.Errorf("%w: --upstream-host is only supported for unix:// share targets", ErrInvalidShareSpec)
		}
		if strings.ContainsAny(spec.UpstreamHost, " \t\r\n/\\@") || strings.Contains(spec.UpstreamHost, "://") {
			return fmt.Errorf("%w: invalid --upstream-host %q (expected a bare hostname or host:port)", ErrInvalidShareSpec, spec.UpstreamHost)
		}
	}
	if spec.IdentityHeaders {
		if err := share.ValidateIdentityTarget(spec.Target, spec.Folder); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidShareSpec, err)
		}
	}
	normPin, normCA, normSNI, err := share.ValidateUpstreamTLSOptions(
		spec.Target,
		spec.Folder,
		spec.UpstreamCertSHA256,
		spec.UpstreamCAPEM,
		spec.UpstreamServerName,
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidShareSpec, err)
	}
	spec.UpstreamCertSHA256 = normPin
	spec.UpstreamCAPEM = normCA
	spec.UpstreamServerName = normSNI
	if spec.Folder {
		fi, err := os.Stat(spec.Target)
		if err != nil || !fi.IsDir() {
			return fmt.Errorf("%w: folder target %q is not an accessible directory", ErrInvalidShareSpec, spec.Target)
		}
		return nil
	}
	if strings.HasPrefix(spec.Target, "unix://") {
		if _, err := bridge.ValidateUnixSocketPath(strings.TrimPrefix(spec.Target, "unix://")); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidShareSpec, err)
		}
		return nil
	}
	u, err := url.Parse(spec.Target)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("%w: malformed target URL %q", ErrInvalidShareSpec, spec.Target)
	}
	if u.User != nil {
		return fmt.Errorf("%w: target must not contain credentials", ErrInvalidShareSpec)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: target %q must use http://, https://, or unix://", ErrInvalidShareSpec, spec.Target)
	}
	if p := u.Port(); p != "" {
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%w: target %q has invalid port %q", ErrInvalidShareSpec, spec.Target, p)
		}
	}
	if share.IsBlockedMetadataHost(u.Hostname()) {
		return fmt.Errorf("%w: cloud metadata target %q forbidden", ErrInvalidShareSpec, spec.Target)
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		if spec.UpstreamCertSHA256 != "" || spec.UpstreamCAPEM != "" {
			if !share.IsAllowedPinnedHTTPSIP(ip) {
				return fmt.Errorf("%w: pinned or custom-CA HTTPS target %q must be a loopback or private LAN address (RFC 1918 / ULA)", ErrInvalidShareSpec, spec.Target)
			}
		} else if !share.IsAllowedIP(ip) {
			return fmt.Errorf("%w: target %q is not a local or private LAN address", ErrInvalidShareSpec, spec.Target)
		}
	}
	return nil
}

func safeRemovePenDir(hostsBase, penDir string) error {
	if err := storeCheckDirStrict(hostsBase); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := storeCheckNotSymlinkIfExists(penDir, true); err != nil {
		return err
	}
	return os.RemoveAll(penDir)
}

func resolveNamedShareLabelWithSubPen(rawName, rawFQDN, subPen, normZone string) (claimLabel, fullName, fqdn string, err error) {
	subPen = strings.ToLower(strings.TrimSpace(subPen))
	if subPen == "" {
		lbl, f, err := resolveNamedShareLabel(rawName, rawFQDN, normZone)
		return lbl, lbl, f, err
	}
	if err := penlock.ValidateSubPenSlug(subPen); err != nil {
		return "", "", "", fmt.Errorf("%w: %v", ErrInvalidShareSpec, err)
	}
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawName), "."))
	rawF := strings.TrimSpace(rawFQDN)
	if name == "" && rawF != "" {
		normFQDN, ferr := lifecycleNormalizeFQDN(rawF, normZone)
		if ferr != nil {
			return "", "", "", fmt.Errorf("%w: %v", ErrInvalidShareFQDN, ferr)
		}
		name = strings.TrimSuffix(normFQDN, "."+normZone)
	} else {
		name = strings.TrimSuffix(name, "."+normZone)
	}
	name = strings.TrimSuffix(name, "."+subPen)
	if name == "" || strings.Contains(name, ".") || !share.NameRE.MatchString(name) || share.IsReservedName(name) {
		return "", "", "", fmt.Errorf("%w: invalid sub-pen share label %q", ErrInvalidShareFQDN, rawName)
	}
	fullName = name + "." + subPen
	normFQDN, ferr := lifecycleNormalizeFQDN(fullName+"."+normZone, normZone)
	if ferr != nil {
		return "", "", "", fmt.Errorf("%w: %v", ErrInvalidShareFQDN, ferr)
	}
	if rawF != "" {
		checkFQDN, ferr := lifecycleNormalizeFQDN(rawF, normZone)
		if ferr != nil || checkFQDN != normFQDN {
			return "", "", "", fmt.Errorf("%w: share FQDN %q does not match %q", ErrInvalidShareFQDN, rawFQDN, normFQDN)
		}
	}
	return name, fullName, normFQDN, nil
}

func resolveNamedShareLabel(rawName, rawFQDN, normZone string) (string, string, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawName), "."))
	fqdn := strings.TrimSpace(rawFQDN)

	if name == "" && fqdn != "" {
		normFQDN, err := lifecycleNormalizeFQDN(fqdn, normZone)
		if err != nil {
			return "", "", fmt.Errorf("%w: %v", ErrInvalidShareFQDN, err)
		}
		name = strings.TrimSuffix(normFQDN, "."+normZone)
	} else {
		name = strings.TrimSuffix(name, "."+normZone)
	}
	if !share.NameRE.MatchString(name) || share.IsReservedName(name) {
		return "", "", fmt.Errorf("%w: invalid share name %q", ErrInvalidShareFQDN, rawName)
	}
	normFQDN, err := lifecycleNormalizeFQDN(name+"."+normZone, normZone)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidShareFQDN, err)
	}
	if fqdn != "" {
		checkFQDN, err := lifecycleNormalizeFQDN(fqdn, normZone)
		if err != nil || checkFQDN != normFQDN {
			return "", "", fmt.Errorf("%w: share FQDN %q does not match name %q", ErrInvalidShareFQDN, rawFQDN, name)
		}
	}
	return name, normFQDN, nil
}

func clonePenConfig(c *PenConfig) *PenConfig {
	if c == nil {
		return nil
	}
	cp := *c
	if len(c.Shares) > 0 {
		cp.Shares = append([]ShareSpec(nil), c.Shares...)
	}
	if len(c.PortShares) > 0 {
		cp.PortShares = make([]PortShareSpec, len(c.PortShares))
		for i, ps := range c.PortShares {
			cp.PortShares[i] = ps.Clone()
		}
	}
	return &cp
}

func clonePenState(ps *PenState) *PenState {
	if ps == nil {
		return nil
	}
	cp := *ps
	cp.Shares = make(map[string]ShareSpec, len(ps.Shares))
	for k, v := range ps.Shares {
		cp.Shares[k] = v
	}
	cp.PortShares = make(map[string]PortShareSpec, len(ps.PortShares))
	for k, v := range ps.PortShares {
		cp.PortShares[k] = v.Clone()
	}
	return &cp
}

// ---------------------------------------------------------------------------
// Production PenRuntime implementation (tsnet + penlockrt.Manager + :41645)
// ---------------------------------------------------------------------------

type penLockManagerAdapter struct {
	mgr          *penlockrt.Manager
	syncFn       func(context.Context) error
	onDemandSync *share.PenLockOnDemandSyncGate
}

func (a *penLockManagerAdapter) SyncPenLock(ctx context.Context) error {
	if a == nil || a.syncFn == nil {
		return nil
	}
	return a.syncFn(ctx)
}

func (a *penLockManagerAdapter) TryOnDemandSync(ctx context.Context) bool {
	if a == nil || a.onDemandSync == nil {
		return false
	}
	return a.onDemandSync.TryOnDemandSync(ctx)
}

func (a *penLockManagerAdapter) IsLocked() bool {
	return a != nil && a.mgr != nil && a.mgr.IsLocked()
}

func (a *penLockManagerAdapter) VerifyShareCaller(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	if a == nil || a.mgr == nil {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	return a.mgr.VerifyShareCaller(nodePub, nowUnix)
}

func (a *penLockManagerAdapter) VerifySubPenAccess(slug, memberID string, nowUnix int64) error {
	if a == nil || a.mgr == nil {
		return verify.ErrAuthorityNotReady
	}
	return a.mgr.VerifySubPenAccess(slug, memberID, nowUnix)
}

func (a *penLockManagerAdapter) KnownSubPenForLabel(label string) bool {
	if a == nil || a.mgr == nil {
		return false
	}
	return a.mgr.KnownSubPenForLabel(label)
}

func (a *penLockManagerAdapter) IsVerifiedMemberHandle(label string) bool {
	if a == nil || a.mgr == nil {
		return false
	}
	return a.mgr.IsVerifiedMemberHandle(label)
}

func (a *penLockManagerAdapter) VerifyDevice(nodePub [penlock.PubKeySize]byte, nowUnix int64) (verify.VerifiedDevice, error) {
	if a == nil || a.mgr == nil {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	return a.mgr.VerifyDevice(nodePub, nowUnix)
}

func (a *penLockManagerAdapter) VerifyDeviceForMember(nodePub [penlock.PubKeySize]byte, expectedMemberUID string, nowUnix int64) (verify.VerifiedDevice, error) {
	if a == nil || a.mgr == nil {
		return verify.VerifiedDevice{}, verify.ErrAuthorityNotReady
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	return a.mgr.VerifyDeviceForMember(nodePub, expectedMemberUID, nowUnix)
}

func (a *penLockManagerAdapter) CoreNodePubKey() [penlock.PubKeySize]byte {
	if a == nil || a.mgr == nil {
		return [penlock.PubKeySize]byte{}
	}
	return a.mgr.CoreNodePubKey()
}

// LockPinViolation preserves fast-fail lock-pin checking in auth.go.
func (a *penLockManagerAdapter) LockPinViolation() error {
	if a == nil || a.mgr == nil {
		return nil
	}
	return a.mgr.LockPinViolation()
}

func (a *penLockManagerAdapter) TKAStateID() ([penlock.StateIDSize]byte, error) {
	if a == nil || a.mgr == nil {
		return [penlock.StateIDSize]byte{}, verify.ErrAuthorityNotReady
	}
	_, snap, _, err := a.mgr.Snapshots()
	if err != nil {
		return [penlock.StateIDSize]byte{}, err
	}
	return snap.TKAStateID, nil
}

func (a *penLockManagerAdapter) ResolveVerifiedSite(fqdn string, nowUnix int64) (verify.SiteResolution, error) {
	if a == nil || a.mgr == nil {
		return verify.SiteResolution{}, verify.ErrAuthorityNotReady
	}
	return a.mgr.ResolveVerifiedSite(fqdn, nowUnix)
}

func (a *penLockManagerAdapter) ResolveVerifiedPortShare(subPenSlug, name string, nowUnix int64) (verify.VerifiedPortShare, error) {
	if a == nil || a.mgr == nil {
		return verify.VerifiedPortShare{}, verify.ErrAuthorityNotReady
	}
	return a.mgr.ResolveVerifiedPortShare(subPenSlug, name, nowUnix)
}

type tsnetPenRuntime struct {
	zone         string
	penDir       string
	node         *tsnet.Server
	hc           *http.Client
	mgr          *penlockrt.Manager
	logger       *slog.Logger
	nowFn        func() time.Time
	nodePub      [penlock.PubKeySize]byte
	onDemandSync *share.PenLockOnDemandSyncGate

	ctx                context.Context
	cancel             context.CancelFunc
	wg                 sync.WaitGroup
	mu                 sync.Mutex
	selfV4             netip.Addr
	revLogSrv          *http.Server
	revLogLn           net.Listener
	onPenLockChange    func()
	onLockPinViolation func()
	closeOnce          sync.Once
	closeErr           error
}

func (r *tsnetPenRuntime) SetSessionInvalidationHooks(onPenLockChange func(), onLockPinViolation func()) {
	r.mu.Lock()
	r.onPenLockChange = onPenLockChange
	r.onLockPinViolation = onLockPinViolation
	r.mu.Unlock()
}

func (r *tsnetPenRuntime) notifyPenLockChange() {
	r.mu.Lock()
	fn := r.onPenLockChange
	r.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (r *tsnetPenRuntime) notifyLockPinViolation() {
	r.mu.Lock()
	fn := r.onLockPinViolation
	r.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func defaultOpenPenRuntime(ctx context.Context, params PenRuntimeOpenParams) (PenRuntime, error) {
	authKey := strings.TrimSpace(params.AuthKey)
	params.AuthKey = ""
	defer func() { authKey = "" }()

	logger := params.Logger
	if logger == nil {
		logger = fsutil.DaemonLogger()
	}

	hostname := strings.TrimSpace(params.Config.Hostname)
	if hostname == "" {
		hostname = "hostd"
	}
	ac := &state.AgentConfig{
		Zone:        params.Config.Zone,
		LoginServer: params.Config.LoginServer,
		DNSServer:   params.Config.DNSServer,
		Hostname:    hostname,
		ControlCA:   params.Config.ControlCA,
	}
	controlCAPool, err := mesh.ParseControlCAPool(params.Config.ControlCA)
	if err != nil {
		return nil, fmt.Errorf("invalid control_ca for pen %s: %w", params.Config.Zone, err)
	}

	// penlockrt.Manager reads/writes only penlock.json (public pins & verified
	// attestations/revlogs); zero Pen Lock / TKA signing keys are ever stored on
	// disk (per-pen tsnet node keys and per-pen ACME account keys remain isolated
	// in owner-only 0700/0600 per-pen directories).
	mgr, err := penlockrt.NewManager(params.PenDir, params.Now)
	if err != nil {
		return nil, fmt.Errorf("invalid pen lock state: %w", err)
	}

	node, connMon, err := mesh.NewNodeWithControlCAAndMonitor(params.PenDir, ac, authKey, controlCAPool, logger)
	if err != nil {
		return nil, fmt.Errorf("initialize pen %s node: %w", params.Config.Zone, err)
	}
	upCtx, upCancel := context.WithTimeout(ctx, hostdMeshUpTimeout)
	st, err := mesh.UpNode(upCtx, node, authKey != "")
	upCancel()
	node.AuthKey = ""
	authKey = ""
	if err != nil {
		_ = node.Close()
		return nil, fmt.Errorf("join pen %s: %w", params.Config.Zone, err)
	}

	isServer := false
	if st != nil && st.Self != nil && st.Self.Tags != nil {
		for _, tag := range st.Self.Tags.All() {
			if tag == "tag:server" {
				isServer = true
				break
			}
		}
	}
	if !isServer {
		_ = node.Close()
		return nil, errors.New("hostd requires a tag:server enrollment key")
	}

	var closeNodeOnce sync.Once
	closeNode := func() { closeNodeOnce.Do(func() { _ = node.Close() }) }

	var refreshControl func()
	if connMon != nil {
		refreshControl = func() { connMon.RefreshControl() }
	}
	if err := verifyHostPenLock(ctx, params.PenDir, params.Config.Zone, params.Config.PenLocked, params.PendingPin, node, closeNode, refreshControl, mgr); err != nil {
		closeNode()
		return nil, err
	}

	var nodePub [penlock.PubKeySize]byte
	if st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() {
		nodePub = penlock.NodePublicBytes(st.Self.PublicKey)
	}
	selfV4, _ := extractSelfMeshIPv4FromStatus(st)

	meshAgent := agent.New(ac, node)
	if mgr.IsLocked() {
		meshAgent.PenLock = mgr
		meshAgent.PenLockMgr = mgr
	}
	pool, err := penapi.TestACMECAPool()
	if err != nil {
		_ = node.Close()
		return nil, err
	}
	hc := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext:         func(dctx context.Context, _, addr string) (net.Conn, error) { return meshAgent.Dial(dctx, addr) },
			TLSClientConfig:     &tls.Config{RootCAs: pool},
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     15 * time.Second,
		},
	}

	rtCtx, rtCancel := context.WithCancel(context.Background())
	nowFn := params.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	rt := &tsnetPenRuntime{
		zone:    params.Config.Zone,
		penDir:  params.PenDir,
		node:    node,
		hc:      hc,
		mgr:     mgr,
		logger:  logger,
		nowFn:   nowFn,
		nodePub: nodePub,
		selfV4:  selfV4,
		ctx:     rtCtx,
		cancel:  rtCancel,
	}
	rt.onDemandSync = share.NewPenLockOnDemandSyncGate(rt.SyncPenLock, nowFn)

	rt.wg.Add(1)
	go func() {
		defer rt.wg.Done()
		connMon.Run(rtCtx)
	}()

	if mgr.IsLocked() {
		lc, lerr := node.LocalClient()
		if lerr != nil {
			_ = rt.Close()
			return nil, fmt.Errorf("pen lock local client: %w", lerr)
		}
		onPinFail := func() {
			rt.notifyLockPinViolation()
			_ = node.Close()
		}
		if err := mgr.CheckLockPin(ctx, lc, onPinFail); err != nil {
			_ = rt.Close()
			return nil, fmt.Errorf("pen lock verification failed: %w", err)
		}
		rt.wg.Add(1)
		go func() {
			defer rt.wg.Done()
			_ = mgr.RunLockPinGuard(rtCtx, lc, penlockrt.DefaultLockPinGuardInterval, onPinFail)
		}()
		rt.wg.Add(1)
		go func() {
			defer rt.wg.Done()
			ticker := time.NewTicker(hostdPenLockSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-rtCtx.Done():
					return
				case <-ticker.C:
					sctx, scancel := context.WithTimeout(rtCtx, 20*time.Second)
					if _, serr := mgr.SyncFromControl(sctx, hc, params.Config.Zone); serr != nil {
						logger.Warn("hostd: periodic pen lock sync failed", "zone", params.Config.Zone, "err", serr)
					}
					scancel()
					// Unconditionally sweep live sessions on every periodic tick so
					// expired attestations/policies are evicted even while offline.
					rt.notifyPenLockChange()
				}
			}
		}()
	}

	return rt, nil
}

func verifyHostPenLock(
	ctx context.Context,
	penDir string,
	zone string,
	requireLocked bool,
	pending *share.PendingSharePin,
	node *tsnet.Server,
	closeNode func(),
	refreshControl func(),
	mgr *penlockrt.Manager,
) error {
	wipeNodeAndPin := func() {
		if closeNode != nil {
			closeNode()
		}
		_ = os.RemoveAll(filepath.Join(penDir, "node"))
		_ = penlockrt.WipePenLockState(penDir)
	}

	lc, err := node.LocalClient()
	if err != nil {
		return fmt.Errorf("pen lock local client: %w", err)
	}

	if pending != nil && !mgr.IsLocked() {
		if pending.PenZone != "" && pending.PenZone != zone {
			wipeNodeAndPin()
			return fmt.Errorf("pen lock pending pin zone %q does not match %q", pending.PenZone, zone)
		}
		genBytes, hexErr := hex.DecodeString(strings.TrimSpace(pending.GenesisAUMHash))
		if hexErr != nil || len(genBytes) != 32 {
			wipeNodeAndPin()
			return errors.New("pen lock pending pin has invalid genesis_aum_hash")
		}
		var expectedGen [32]byte
		copy(expectedGen[:], genBytes)

		var corePub [32]byte
		if trimmedCore := strings.TrimSpace(pending.CoreNodePubKey); trimmedCore != "" {
			cb, cerr := hex.DecodeString(trimmedCore)
			if cerr != nil || len(cb) != 32 {
				wipeNodeAndPin()
				return errors.New("pen lock pending pin has invalid core_node_pubkey")
			}
			copy(corePub[:], cb)
		}

		var pinErr error
		for attempt := range hostdPinSyncPollAttempts {
			if corePub == ([32]byte{}) {
				qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
				netSt, serr := lc.Status(qctx)
				qcancel()
				if serr != nil {
					pinErr = fmt.Errorf("resolve core peer status: %w", serr)
				} else {
					resolvedCore, rerr := share.ResolveShareCoreNodePubKey(netSt)
					if rerr != nil {
						pinErr = rerr
						if !errors.Is(rerr, share.ErrCorePeerNotSynced) {
							break
						}
					} else {
						corePub = resolvedCore
					}
				}
			}
			if corePub != ([32]byte{}) {
				pinErr = mgr.VerifyNonFirstGenesisPin(ctx, lc, expectedGen, zone, corePub)
				if pinErr == nil || !errors.Is(pinErr, penlockrt.ErrTKAStillSyncing) {
					break
				}
				if refreshControl != nil && (attempt == 5 || attempt == 13 || attempt == 21) {
					fsutil.DaemonLogger().Warn("retrying stalled hostd Pen Lock TKA bootstrap via control reconnect", "zone", zone, "attempt", attempt+1)
					refreshControl()
				}
			}
			if attempt+1 < hostdPinSyncPollAttempts {
				t := time.NewTimer(hostdPinSyncPollInterval)
				select {
				case <-ctx.Done():
					t.Stop()
					pinErr = ctx.Err()
					goto pinDone
				case <-t.C:
				}
			}
		}
	pinDone:
		if pinErr != nil {
			wipeNodeAndPin()
			return fmt.Errorf("pen lock genesis pin verification failed: %w", pinErr)
		}
	}

	if requireLocked && !mgr.IsLocked() {
		return fmt.Errorf("%w: %s has no verified Pen Lock pin", ErrPenLockRequiredForConsole, zone)
	}

	if !mgr.IsLocked() {
		var (
			tkaSt *ipnstate.TailnetLockStatus
			serr  error
		)
		for attempt := range 3 {
			qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
			tkaSt, serr = lc.TailnetLockStatus(qctx)
			qcancel()
			if serr == nil && tkaSt != nil {
				break
			}
			if attempt+1 < 3 {
				t := time.NewTimer(500 * time.Millisecond)
				select {
				case <-ctx.Done():
					t.Stop()
					return fmt.Errorf("could not verify Tailnet Lock status (refusing to serve unlocked): %w", ctx.Err())
				case <-t.C:
				}
			}
		}
		if serr != nil || tkaSt == nil {
			if serr == nil {
				serr = errors.New("nil TailnetLockStatus")
			}
			return fmt.Errorf("could not verify Tailnet Lock status (refusing to serve unlocked): %w", serr)
		}
		if tkaSt.Enabled {
			return fmt.Errorf("pen %s has Pen Lock enabled, but hostd is missing a verified local pin (%s)", zone, penlockrt.PinStateFilename)
		}
	}
	return nil
}

func (r *tsnetPenRuntime) MeshHTTPClient() *http.Client {
	return r.hc
}

func (r *tsnetPenRuntime) PenLockVerifier() PenLockVerifier {
	if r.mgr == nil {
		return nil
	}
	return &penLockManagerAdapter{mgr: r.mgr, syncFn: r.SyncPenLock, onDemandSync: r.onDemandSync}
}

func (r *tsnetPenRuntime) NodePublicKey() ([penlock.PubKeySize]byte, error) {
	if r.nodePub != ([penlock.PubKeySize]byte{}) {
		return r.nodePub, nil
	}
	lc, err := r.node.LocalClient()
	if err != nil {
		return [penlock.PubKeySize]byte{}, err
	}
	qctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	st, err := lc.StatusWithoutPeers(qctx)
	if err != nil {
		return [penlock.PubKeySize]byte{}, err
	}
	if st == nil || st.Self == nil || st.Self.PublicKey.IsZero() {
		return [penlock.PubKeySize]byte{}, errors.New("hostd: node public key unavailable")
	}
	return penlock.NodePublicBytes(st.Self.PublicKey), nil
}

func (r *tsnetPenRuntime) PeerLookup() PeerLookupFunc {
	return NewTsnetPeerLookup(r.node)
}

func (r *tsnetPenRuntime) ListenTLS(tlsCfg *tls.Config) (net.Listener, error) {
	rawLn, err := r.node.Listen("tcp", ":443")
	if err != nil {
		return nil, err
	}
	return tls.NewListener(NewPeerConnLimitListener(rawLn, DefaultMaxConnsPerPeerIP), tlsCfg), nil
}

func extractSelfMeshIPv4FromAddrs(ips []netip.Addr) (netip.Addr, bool) {
	for _, raw := range ips {
		ip := raw.Unmap()
		if ip.IsValid() && ip.Is4() && link.InMeshRanges(ip) {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func extractSelfMeshIPv4FromPrefixes(pfxs []netip.Prefix) (netip.Addr, bool) {
	for _, pfx := range pfxs {
		if !pfx.IsValid() {
			continue
		}
		ip := pfx.Addr().Unmap()
		if ip.IsValid() && ip.Is4() && link.InMeshRanges(ip) {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func extractSelfMeshIPv4FromStatus(st *ipnstate.Status) (netip.Addr, bool) {
	if st == nil {
		return netip.Addr{}, false
	}
	if ip, ok := extractSelfMeshIPv4FromAddrs(st.TailscaleIPs); ok {
		return ip, true
	}
	if st.Self != nil {
		return extractSelfMeshIPv4FromAddrs(st.Self.TailscaleIPs)
	}
	return netip.Addr{}, false
}

func (r *tsnetPenRuntime) SelfMeshIPv4() (netip.Addr, bool) {
	r.mu.Lock()
	ip := r.selfV4
	r.mu.Unlock()
	if ip.IsValid() && ip.Is4() && link.InMeshRanges(ip) {
		return ip, true
	}
	lc, err := r.node.LocalClient()
	if err != nil {
		return netip.Addr{}, false
	}
	qctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	st, serr := lc.StatusWithoutPeers(qctx)
	cancel()
	if serr != nil {
		return netip.Addr{}, false
	}
	ip, ok := extractSelfMeshIPv4FromStatus(st)
	if !ok {
		return netip.Addr{}, false
	}
	r.mu.Lock()
	r.selfV4 = ip
	r.mu.Unlock()
	return ip, true
}

func (r *tsnetPenRuntime) ListenPortShareTCP() (net.Listener, error) {
	rawLn, err := r.node.Listen("tcp", fmt.Sprintf(":%d", portshare.MuxPort))
	if err != nil {
		return nil, err
	}
	return NewPeerAndGlobalConnLimitListener(rawLn, portShareTCPMaxConnsPerPeer, portShareTCPMaxGlobalConns), nil
}

// ListenPortShareUDP binds :41646 UDP strictly on the node's explicit mesh IPv4
// address (tailscale.com@v1.106.3 tsnet.Server.ListenPacket unconditionally
// rejects an empty host IP like ":41646").
func (r *tsnetPenRuntime) ListenPortShareUDP(selfV4 netip.Addr) (net.PacketConn, error) {
	selfV4 = selfV4.Unmap()
	if !selfV4.IsValid() || !selfV4.Is4() || !link.InMeshRanges(selfV4) {
		return nil, fmt.Errorf("hostd: invalid mesh IPv4 %v for :%d UDP listener", selfV4, portshare.MuxPort)
	}
	return r.node.ListenPacket("udp4", netip.AddrPortFrom(selfV4, portshare.MuxPort).String())
}

func (r *tsnetPenRuntime) Status(ctx context.Context) (*ipnstate.Status, error) {
	lc, err := r.node.LocalClient()
	if err != nil {
		return nil, err
	}
	return lc.Status(ctx)
}

func (r *tsnetPenRuntime) PingDisco(ctx context.Context, ip netip.Addr) (*ipnstate.PingResult, error) {
	lc, err := r.node.LocalClient()
	if err != nil {
		return nil, err
	}
	return lc.Ping(ctx, ip.Unmap(), tailcfg.PingDisco)
}

// WatchNetmapChanges subscribes to the IPN bus for initial status, self-IP
// updates, and peer-set deltas so hostd can immediately invalidate peerIP auth
// caches, sweep changed/removed (peerIP -> nodePub) TCP/UDP flows, and re-bind
// the :41646 UDP listener if selfV4 changes.
//
// Note: in tailscale.com@v1.106.3, NotifyInitialNetMap was replaced by
// ObsoleteNotifyInitialNetMap (rejected by ValidateNotifyWatchOpt); subscribing
// to NotifyInitialStatus | NotifyPeerChanges | NotifyPeerPatches delivers the
// full initial status plus every self-address and peer-set mutation.
func (r *tsnetPenRuntime) WatchNetmapChanges(ctx context.Context, onEvent func(netmapChangeEvent)) error {
	if r == nil || r.node == nil || onEvent == nil {
		<-ctx.Done()
		return nil
	}
	const retryDelay = 2 * time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		lc, err := r.node.LocalClient()
		if err == nil {
			watcher, werr := lc.WatchIPNBus(ctx, ipn.NotifyInitialStatus|ipn.NotifyPeerChanges|ipn.NotifyPeerPatches)
			if werr == nil {
				for {
					n, nerr := watcher.Next()
					if nerr != nil {
						_ = watcher.Close()
						if ctx.Err() != nil {
							return nil
						}
						// Fail-safe invalidation on watch stream reset.
						onEvent(netmapChangeEvent{PeersChanged: true})
						break
					}
					for _, ev := range notifyToNetmapEvents(n, func(ip netip.Addr) {
						r.mu.Lock()
						r.selfV4 = ip
						r.mu.Unlock()
					}) {
						onEvent(ev)
					}
				}
			}
		}
		t := time.NewTimer(retryDelay)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// notifyToNetmapEvents translates an IPN bus Notify message into zero or more
// netmapChangeEvents. It handles InitialStatus, SelfChange (unconditionally
// emitting valid mesh IPv4 so previously failed rebindUDP calls retry against
// portShareServer's bound selfV4), and ALL peer/profile change fields
// (PeersChanged, PeersRemoved, PeerChangedPatch, UserProfiles).
func notifyToNetmapEvents(n ipn.Notify, updateSelf func(netip.Addr)) []netmapChangeEvent {
	var events []netmapChangeEvent
	if n.InitialStatus != nil {
		var ev netmapChangeEvent
		ev.PeersChanged = true
		ev.Status = n.InitialStatus
		if ip, ok := extractSelfMeshIPv4FromStatus(n.InitialStatus); ok {
			if updateSelf != nil {
				updateSelf(ip)
			}
			ev.NewSelfV4 = ip
		}
		events = append(events, ev)
	}
	if n.SelfChange != nil {
		if ip, ok := extractSelfMeshIPv4FromPrefixes(n.SelfChange.Addresses); ok {
			if updateSelf != nil {
				updateSelf(ip)
			}
			events = append(events, netmapChangeEvent{NewSelfV4: ip})
		}
	}
	if len(n.PeersChanged) > 0 || len(n.PeersRemoved) > 0 || len(n.PeerChangedPatch) > 0 || len(n.UserProfiles) > 0 {
		events = append(events, netmapChangeEvent{PeersChanged: true})
	}
	return events
}

func (r *tsnetPenRuntime) StartWGInternalServer(ctx context.Context, hostProofHandler, subPenNotifyHandler http.Handler) error {
	lc, err := r.node.LocalClient()
	if err != nil {
		return err
	}
	rawLn, err := r.node.Listen("tcp", fmt.Sprintf(":%d", penlockrt.RevLogWGPort))
	if err != nil {
		return err
	}
	ln := NewPeerAndGlobalConnLimitListener(rawLn, wgInternalMaxConnsPerPeerIP, wgInternalMaxTotalConns)

	mux := http.NewServeMux()
	if hostProofHandler != nil {
		mux.Handle(penlockrt.HostProofPath, hostProofHandler)
	}
	if subPenNotifyHandler != nil {
		mux.Handle(penlockrt.SubPenNotifyPath, subPenNotifyHandler)
	}
	if r.mgr != nil && r.mgr.IsLocked() {
		resolveRevPeer := func(pctx context.Context, remoteAddr string) ([penlock.PubKeySize]byte, bool, error) {
			var zero [penlock.PubKeySize]byte
			hostStr := remoteAddr
			if h, _, serr := net.SplitHostPort(remoteAddr); serr == nil {
				hostStr = h
			}
			ip, perr := netip.ParseAddr(strings.TrimSpace(hostStr))
			if perr != nil {
				return zero, false, errors.New("invalid peer addr")
			}
			ip = ip.Unmap()
			if ip == peerstatus.PenCoreIPv4 {
				return zero, true, nil
			}
			qctx, qcancel := context.WithTimeout(pctx, 2*time.Second)
			defer qcancel()
			st, serr := lc.Status(qctx)
			if serr != nil {
				return zero, false, serr
			}
			pub, uerr := share.UniquePeerNodeKeyForIP(st, ip, r.mgr.CoreNodePubKey())
			if uerr != nil {
				return zero, false, uerr
			}
			who, werr := lc.WhoIs(qctx, remoteAddr)
			if werr != nil || who == nil || who.Node == nil || who.Node.UnsignedPeerAPIOnly || who.Node.IsTagged() || who.Node.Expired || penlock.NodePublicBytes(who.Node.Key) != pub {
				return zero, false, errors.New("unverified revlog peer")
			}
			return pub, false, nil
		}
		subPenSyncer := newSubPenRevLogSyncer(r.ctx, subPenRevLogSyncCooldown, r.nowFn, func(syncCtx context.Context) {
			sctx, scancel := context.WithTimeout(syncCtx, subPenNotifySyncTimeout)
			defer scancel()
			_ = r.SyncPenLock(sctx)
		})
		revLogHandler := penlockrt.NewRevLogHandlerWithCallback(r.mgr, resolveRevPeer, makeRevLogPostCallback(r.notifyPenLockChange, subPenSyncer))
		mux.Handle(penlockrt.RevLogPath, revLogHandler)
	}

	srv := &http.Server{
		Handler:           mux,
		ReadTimeout:       wgInternalReadTimeout,
		WriteTimeout:      wgInternalWriteTimeout,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}

	r.mu.Lock()
	r.revLogSrv = srv
	r.revLogLn = ln
	r.mu.Unlock()

	stopWatch := context.AfterFunc(ctx, func() {
		_ = srv.Close()
	})
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer stopWatch()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			r.logger.Warn("hostd: pen internal WireGuard listener stopped", "zone", r.zone, "err", err)
		}
	}()
	return nil
}

func (r *tsnetPenRuntime) SyncPenLock(ctx context.Context) error {
	if r.mgr == nil || !r.mgr.IsLocked() {
		return nil
	}
	_, err := r.mgr.SyncFromControl(ctx, r.hc, r.zone)
	r.notifyPenLockChange()
	return err
}

func (r *tsnetPenRuntime) CheckNeedsLogin(ctx context.Context) bool {
	probe := mesh.TsnetNeedsLogin(r.node)
	if probe == nil {
		return false
	}
	return probe(ctx)
}

func (r *tsnetPenRuntime) WatchRemoval(ctx context.Context) error {
	return mesh.WatchNodeRemoval(ctx, r.node)
}

func (r *tsnetPenRuntime) Close() error {
	r.closeOnce.Do(func() {
		r.cancel()
		r.mu.Lock()
		srv := r.revLogSrv
		ln := r.revLogLn
		r.mu.Unlock()
		if srv != nil {
			_ = srv.Close()
		}
		if ln != nil {
			_ = ln.Close()
		}
		if r.hc != nil {
			r.hc.CloseIdleConnections()
		}
		if r.node != nil {
			r.closeErr = r.node.Close()
		}
		r.wg.Wait()
	})
	return r.closeErr
}
