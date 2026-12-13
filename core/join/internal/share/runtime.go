package share

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/agent"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/mesh"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/state"
	"github.com/galderwood/hogman/core/join/internal/ui"
)

// permanentError marks failures where automatic restarts cannot help (such as
// a refused share name, removed device, or invalid config).
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// deviceRemovedError wraps mesh.ErrDeviceRemoved with the same concise
// user-facing status string used for removed personal pen agents.
type deviceRemovedError struct{}

func (deviceRemovedError) Error() string { return "device removed from pen" }
func (deviceRemovedError) Unwrap() error { return mesh.ErrDeviceRemoved }

func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &permanentError{err: err}
}

func IsPermanent(err error) bool {
	var p *permanentError
	return errors.As(err, &p)
}

func ExitCode(err error) int {
	if err == nil || IsPermanent(err) {
		return 0
	}
	return 1
}

func IsPermanentNameStatus(code int) bool {
	return code >= 400 && code < 500 && code != http.StatusRequestTimeout && code != http.StatusTooManyRequests
}

func IsPermanentNodeError(hasAuthKey bool, backendState string, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, mesh.ErrDeviceRemoved) {
		return true
	}
	if !hasAuthKey && backendState == "NeedsLogin" {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{"invalid authkey", "authkey expired", "auth key", "not authorized", "unauthorized", "node not found", "needslogin"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// OpenNode brings a share's own device onto the pen and returns it with a
// client for reaching the pen through it.
func OpenNode(ctx context.Context, dir string, c *state.ShareConfig) (*tsnet.Server, *agent.Agent, *http.Client, error) {
	node, a, hc, _, err := openNodeWithMonitor(ctx, dir, c, nil)
	return node, a, hc, err
}

func openNodeWithMonitor(ctx context.Context, dir string, c *state.ShareConfig, logger *slog.Logger) (*tsnet.Server, *agent.Agent, *http.Client, *mesh.ConnMonitor, error) {
	ac := c.AgentConfig()
	ac.TrustControlCA()
	key, _ := os.ReadFile(filepath.Join(dir, "authkey"))
	authKey := strings.TrimSpace(string(key))
	node, connMon := mesh.NewNodeWithMonitor(dir, ac, authKey, logger)
	upCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	st, err := mesh.UpNode(upCtx, node, authKey != "")
	if err != nil {
		var backendState string
		if lc, lerr := node.LocalClient(); lerr == nil {
			sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
			if status, serr := lc.StatusWithoutPeers(sctx); serr == nil && status != nil {
				backendState = status.BackendState
			}
			scancel()
		}
		node.Close()
		if errors.Is(err, mesh.ErrDeviceRemoved) || (authKey == "" && backendState == "NeedsLogin") {
			return nil, nil, nil, nil, Permanent(deviceRemovedError{})
		}
		out := clierr.Errorf("the share could not join the pen: %v", err)
		if IsPermanentNodeError(authKey != "", backendState, err) {
			return nil, nil, nil, nil, Permanent(out)
		}
		return nil, nil, nil, nil, out
	}
	_ = os.Remove(filepath.Join(dir, "authkey")) // single use, and now spent
	server := false
	if st.Self != nil && st.Self.Tags != nil {
		for _, t := range st.Self.Tags.All() {
			server = server || t == "tag:server"
		}
	}
	if !server {
		node.Close()
		return nil, nil, nil, nil, Permanent(clierr.Errorf("that link adds a personal device, which can't be visited. Use a one-time setup link (from your dashboard → Connected computers → + Connect a computer)"))
	}
	a := agent.New(ac, node)
	pool, err := penapi.TestACMECAPool()
	if err != nil {
		node.Close()
		return nil, nil, nil, nil, Permanent(err)
	}
	hc := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext:         func(ctx context.Context, _, addr string) (net.Conn, error) { return a.Dial(ctx, addr) },
			TLSClientConfig:     &tls.Config{RootCAs: pool},
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     15 * time.Second,
		},
	}
	return node, a, hc, connMon, nil
}

// UntilOK retries fn while the pen is still catching up with a new device
// (its access rules follow a few seconds behind).
func UntilOK(ctx context.Context, d time.Duration, fn func() (retry bool, err error)) error {
	deadline := time.Now().Add(d)
	for {
		retry, err := fn()
		if err == nil || !retry || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// ClaimName registers c's name on the pen (allocating a random private label
// via POST /api/names {"private": true} when c.PrivateName && c.Name == "").
func ClaimName(ctx context.Context, hc *http.Client, c *state.ShareConfig, dir string) (int, error) {
	var lastCode int
	err := UntilOK(ctx, 90*time.Second, func() (bool, error) {
		if c.PrivateName && c.Name == "" {
			var resp struct {
				Name string `json:"name"`
			}
			body := map[string]any{"private": true, "note": c.Note}
			code, err := penapi.HomeAPI(hc, c.Zone, "POST", "/names", body, &resp)
			lastCode = code
			if err != nil {
				return code == 0 || strings.Contains(err.Error(), "not enrolled"), err
			}
			label := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(resp.Name)), "."+c.Zone)
			if !NameRE.MatchString(label) || IsReservedName(label) {
				return false, fmt.Errorf("pen returned invalid private name %q", resp.Name)
			}
			c.Name = label
			if saveErr := c.Save(dir); saveErr != nil {
				return false, saveErr
			}
			return false, nil
		}
		code, err := penapi.HomeAPI(hc, c.Zone, "POST", "/names", map[string]string{"name": c.Name, "note": c.Note}, nil)
		lastCode = code
		if err == nil {
			return false, nil
		}
		// Not through the pen's rules yet, or not recorded yet: wait.
		return code == 0 || strings.Contains(err.Error(), "not enrolled"), err
	})
	return lastCode, err
}

// ClaimPrivateNameBootstrap enrolls a new --private-name server in a staging
// directory, claims its random label, saves share.json, and closes tsnet cleanly
// so the caller can move the directory to ShareDir(zone, label) without renaming
// open state files.
func ClaimPrivateNameBootstrap(ctx context.Context, stagingDir string, c *state.ShareConfig) error {
	mgr, err := penlockrt.NewManager(stagingDir, nil)
	if err != nil {
		return Permanent(fmt.Errorf("invalid pen lock state: %w", err))
	}
	node, shareAgent, hc, connMon, err := openNodeWithMonitor(ctx, stagingDir, c, fsutil.DaemonLogger())
	if err != nil {
		return err
	}
	if err := ensureSharePenLock(ctx, stagingDir, c.Zone, node, connMon, mgr); err != nil {
		_ = node.Close()
		return err
	}
	if mgr.IsLocked() {
		shareAgent.PenLock = mgr
	}
	lastCode, err := ClaimName(ctx, hc, c, stagingDir)
	if err != nil {
		cleanCtx, cleanCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		if derr := GiveBackDeviceWith(cleanCtx, hc, c, 0, mesh.TsnetNeedsLogin(node)); derr != nil {
			fsutil.DaemonLogger().Warn("share bootstrap cleanup failed", "err", derr)
		}
		cleanCancel()
		_ = node.Close()
		out := clierr.Errorf("could not claim a private name on %s: %v", c.Zone, err)
		if ctx.Err() == nil && IsPermanentNameStatus(lastCode) {
			return Permanent(out)
		}
		return out
	}
	_ = node.Close()
	return nil
}

const (
	shareReadyMarker         = ".ready"
	pendingSharePinFilename  = "pending_penlock_pin.json"
	sharePinSyncPollAttempts = 30
	sharePinSyncPollInterval = time.Second
)

// PendingSharePin holds the out-of-band genesis_aum_hash (and optional pinned
// core node key) staged when creating a share on a locked pen, before the
// share's own tsnet node completes VerifyNonFirstGenesisPin.
type PendingSharePin struct {
	PenZone        string `json:"pen_zone"`
	GenesisAUMHash string `json:"genesis_aum_hash"`
	CoreNodePubKey string `json:"core_node_pubkey,omitempty"`
}

func savePendingSharePin(dir string, pin *PendingSharePin) error {
	if pin == nil {
		return nil
	}
	raw, err := json.MarshalIndent(pin, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return fsutil.WriteFileAtomic(filepath.Join(dir, pendingSharePinFilename), raw, 0o600)
}

func loadPendingSharePin(dir string) (*PendingSharePin, error) {
	raw, err := os.ReadFile(filepath.Join(dir, pendingSharePinFilename))
	if err != nil {
		return nil, err
	}
	var pin PendingSharePin
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pin); err != nil {
		return nil, fmt.Errorf("decode %s: %w", pendingSharePinFilename, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("trailing data in %s", pendingSharePinFilename)
	}
	return &pin, nil
}

func removePendingSharePin(dir string) error {
	if err := os.Remove(filepath.Join(dir, pendingSharePinFilename)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ensureSharePenLock enforces C4 fail-closed Pen Lock initialization on shares:
//   - If pending_penlock_pin.json exists and mgr is not yet locked, runs
//     VerifyNonFirstGenesisPin against the staged genesis_aum_hash before any
//     share traffic, name claim, or ACME request is allowed. On mismatch or
//     timeout, closes node and wipes <dir>/node + penlock state while leaving
//     pending_penlock_pin.json in place so restart can never boot unlocked.
//   - If mgr is still unlocked, checks lc.TailnetLockStatus: if TKA is enabled
//     on the pen without a local pin, refuses to serve unlocked (fail closed).
func ensureSharePenLock(ctx context.Context, dir, zone string, node *tsnet.Server, connMon *mesh.ConnMonitor, mgr *penlockrt.Manager) error {
	if mgr == nil || node == nil {
		return nil
	}
	lc, err := node.LocalClient()
	if err != nil {
		return Permanent(fmt.Errorf("pen lock local client: %w", err))
	}
	var refreshControl func()
	if connMon != nil {
		refreshControl = func() { connMon.RefreshControl() }
	}
	return ensureSharePenLockWithClient(ctx, dir, zone, lc, func() { _ = node.Close() }, refreshControl, mgr)
}

type sharePenLockClient interface {
	penlockrt.LocalTKAClient
	Status(ctx context.Context) (*ipnstate.Status, error)
}

func ensureSharePenLockWithClient(
	ctx context.Context,
	dir, zone string,
	lc sharePenLockClient,
	closeNode func(),
	refreshControl func(),
	mgr *penlockrt.Manager,
) error {
	return ensureSharePenLockWithInterval(ctx, dir, zone, lc, closeNode, refreshControl, mgr, sharePinSyncPollInterval)
}

func ensureSharePenLockWithInterval(
	ctx context.Context,
	dir, zone string,
	lc sharePenLockClient,
	closeNode func(),
	refreshControl func(),
	mgr *penlockrt.Manager,
	pollInterval time.Duration,
) error {
	if pollInterval <= 0 {
		pollInterval = sharePinSyncPollInterval
	}
	if mgr == nil || lc == nil {
		return nil
	}
	pending, loadErr := loadPendingSharePin(dir)
	if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		if closeNode != nil {
			closeNode()
		}
		return Permanent(fmt.Errorf("pen lock pending pin unreadable: %w", loadErr))
	}

	if pending != nil && !mgr.IsLocked() {
		if pending.PenZone != "" && pending.PenZone != zone {
			if closeNode != nil {
				closeNode()
			}
			_ = os.RemoveAll(filepath.Join(dir, "node"))
			_ = penlockrt.WipePenLockState(dir)
			return Permanent(fmt.Errorf("pen lock pending pin zone %q does not match share zone %q", pending.PenZone, zone))
		}
		genBytes, hexErr := hex.DecodeString(strings.TrimSpace(pending.GenesisAUMHash))
		if hexErr != nil || len(genBytes) != 32 {
			if closeNode != nil {
				closeNode()
			}
			_ = os.RemoveAll(filepath.Join(dir, "node"))
			_ = penlockrt.WipePenLockState(dir)
			return Permanent(errors.New("pen lock pending pin has invalid genesis_aum_hash"))
		}
		var expectedGen [32]byte
		copy(expectedGen[:], genBytes)
		var corePub [32]byte
		if trimmedCore := strings.TrimSpace(pending.CoreNodePubKey); trimmedCore != "" {
			cb, cerr := hex.DecodeString(trimmedCore)
			if cerr != nil || len(cb) != 32 {
				if closeNode != nil {
					closeNode()
				}
				_ = os.RemoveAll(filepath.Join(dir, "node"))
				_ = penlockrt.WipePenLockState(dir)
				return Permanent(errors.New("pen lock pending pin has invalid core_node_pubkey"))
			}
			copy(corePub[:], cb)
		}

		var pinErr error
		for attempt := range sharePinSyncPollAttempts {
			if corePub == ([32]byte{}) {
				qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
				netSt, serr := lc.Status(qctx)
				qcancel()
				if serr != nil {
					pinErr = fmt.Errorf("resolve core peer status: %w", serr)
				} else {
					resolvedCore, rerr := ResolveShareCoreNodePubKey(netSt)
					if rerr != nil {
						pinErr = rerr
						if !errors.Is(rerr, ErrCorePeerNotSynced) {
							break
						}
					} else {
						corePub = resolvedCore
					}
				}
			}
			if corePub != ([32]byte{}) {
				pinErr = mgr.VerifyNonFirstGenesisPin(ctx, lc, expectedGen, zone, corePub)
				if pinErr == nil {
					break
				}
				if !errors.Is(pinErr, penlockrt.ErrTKAStillSyncing) {
					break
				}
				// Upstream ipnlocal swallows transient errors on initial
				// /machine/tka/bootstrap and only retries on the next full
				// netmap. On stalled sync, bounce the control TCP socket on a
				// bounded schedule to force a fresh full MapResponse.
				if refreshControl != nil && (attempt == 5 || attempt == 13 || attempt == 21) {
					fsutil.DaemonLogger().Warn("retrying stalled share Pen Lock TKA bootstrap via control reconnect", "zone", zone, "attempt", attempt+1)
					refreshControl()
				}
			}
			if attempt+1 < sharePinSyncPollAttempts {
				t := time.NewTimer(pollInterval)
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
			if closeNode != nil {
				closeNode()
			}
			_ = os.RemoveAll(filepath.Join(dir, "node"))
			_ = os.Remove(filepath.Join(dir, "authkey"))
			_ = penlockrt.WipePenLockState(dir)
			return Permanent(fmt.Errorf("pen lock genesis pin verification failed: %w", pinErr))
		}
		_ = removePendingSharePin(dir)
	}

	if !mgr.IsLocked() {
		var (
			st   *ipnstate.TailnetLockStatus
			serr error
		)
		for attempt := range 3 {
			qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
			st, serr = lc.TailnetLockStatus(qctx)
			qcancel()
			if serr == nil && st != nil {
				break
			}
			if attempt+1 < 3 {
				t := time.NewTimer(500 * time.Millisecond)
				select {
				case <-ctx.Done():
					t.Stop()
					if closeNode != nil {
						closeNode()
					}
					return fmt.Errorf("could not verify Tailnet Lock status (refusing to serve unlocked): %w", ctx.Err())
				case <-t.C:
				}
			}
		}
		if serr != nil || st == nil {
			if closeNode != nil {
				closeNode()
			}
			if serr == nil {
				serr = errors.New("nil TailnetLockStatus")
			}
			return fmt.Errorf("could not verify Tailnet Lock status (refusing to serve unlocked): %w", serr)
		}
		if st.Enabled {
			if closeNode != nil {
				closeNode()
			}
			return Permanent(clierr.Errorf("this pen has Pen Lock enabled, but this share is missing a verified local Pen Lock pin (%s); re-enroll the share from a locked pen device", penlockrt.PinStateFilename))
		}
	}
	return nil
}

// publishLocalSiteAttest calls a co-located personal membership agent's local
// Pen Lock IPC endpoint (POST /pen-lock/site-attest) when present on this host.
// It returns (false, nil) when no local personal membership agent IPC is
// running for the pen (i.e. headless server).
func publishLocalSiteAttest(ctx context.Context, penDir, fqdn string, serverNodePub [penlock.PubKeySize]byte, deviceLabel string) (bool, error) {
	if penDir == "" || fqdn == "" || serverNodePub == ([penlock.PubKeySize]byte{}) {
		return false, nil
	}
	if _, err := os.Stat(filepath.Join(penDir, agent.PenLockIPCAddrFilename)); err != nil {
		return false, nil
	}
	penCfg, err := state.LoadAgentConfig(penDir)
	if err != nil || penCfg == nil {
		return false, nil
	}
	attestCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req := agent.PenLockSiteAttestReq{
		FQDN:               fqdn,
		NodePubKeyHex:      hex.EncodeToString(serverNodePub[:]),
		DeviceLabel:        strings.TrimSpace(deviceLabel),
		EnsureServerDevice: true,
	}
	var resp agent.PenLockSiteAttestResp
	if err := agent.CallPenLockRPC(attestCtx, penDir, penCfg, http.MethodPost, "/pen-lock/site-attest", req, &resp); err != nil {
		return true, err
	}
	return true, nil
}

// publishLocalSiteUnshare calls a co-located personal membership agent's local
// Pen Lock IPC endpoint (POST /pen-lock/site-unshare) to publish a signed
// SiteAttestation unshare tombstone when tearing down a share on a locked pen.
// It returns (false, nil) when no local personal membership agent IPC exists.
func publishLocalSiteUnshare(ctx context.Context, penDir, fqdn string) (bool, error) {
	if penDir == "" || fqdn == "" {
		return false, nil
	}
	if _, err := os.Stat(filepath.Join(penDir, agent.PenLockIPCAddrFilename)); err != nil {
		return false, nil
	}
	penCfg, err := state.LoadAgentConfig(penDir)
	if err != nil || penCfg == nil {
		return false, nil
	}
	unshareCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var resp agent.PenLockSiteUnshareResp
	if err := agent.CallPenLockRPC(unshareCtx, penDir, penCfg, http.MethodPost, "/pen-lock/site-unshare", agent.PenLockSiteUnshareReq{FQDN: fqdn}, &resp); err != nil {
		return true, err
	}
	return true, nil
}

func ensureShareSiteAttestation(
	ctx context.Context,
	penDir string,
	c *state.ShareConfig,
	node *tsnet.Server,
	hc *http.Client,
	mgr *penlockrt.Manager,
	u *ui.UI,
) {
	if c == nil || c.Name == "" || c.Zone == "" || node == nil || mgr == nil || !mgr.IsLocked() {
		return
	}
	lc, err := node.LocalClient()
	if err != nil {
		return
	}
	qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
	st, err := lc.StatusWithoutPeers(qctx)
	qcancel()
	if err != nil || st == nil || st.Self == nil || st.Self.PublicKey.IsZero() {
		return
	}
	selfPub := penlock.NodePublicBytes(st.Self.PublicKey)
	fqdn := c.FQDN()
	if res, rerr := mgr.ResolveVerifiedSite(fqdn, time.Now().Unix()); rerr == nil && res.NodePubKey == selfPub {
		return
	}
	hasLocal, aerr := publishLocalSiteAttest(ctx, penDir, fqdn, selfPub, c.Name)
	if hasLocal && aerr == nil {
		if hc != nil {
			sctx, scancel := context.WithTimeout(ctx, 10*time.Second)
			_, _ = mgr.SyncFromControl(sctx, hc, c.Zone)
			scancel()
		}
		fsutil.DaemonLogger().Info("published Pen Lock site attestation", "fqdn", fqdn, "zone", c.Zone)
		return
	}

	var sasDisplay string
	if _, snap, _, serr := mgr.Snapshots(); serr == nil {
		if sas, sasErr := penlock.ComputeSiteSAS(c.Zone, snap.TKAStateID, selfPub, fqdn); sasErr == nil {
			sasDisplay = sas.String()
		}
	}
	nodeKeyRef := st.Self.PublicKey.String()
	if hasLocal && aerr != nil {
		fsutil.DaemonLogger().Warn("automatic Pen Lock site attestation failed; manual approval required", "fqdn", fqdn, "zone", c.Zone, "site_sas", sasDisplay, "err", aerr)
		if u != nil {
			u.Note("Pen Lock could not automatically sign %s (%v).", fqdn, aerr)
			if sasDisplay != "" {
				u.Note("  Site SAS: %s", sasDisplay)
			}
			u.Note("  Approve from an owner or owning member device: hogman lock approve-site %s %s", fqdn, nodeKeyRef)
		}
		return
	}
	fsutil.DaemonLogger().Info("headless share awaiting Pen Lock site approval", "fqdn", fqdn, "zone", c.Zone, "site_sas", sasDisplay, "node_key", nodeKeyRef)
	if u != nil {
		u.Say("Pen Lock: %s requires site approval before pen members can open it.", fqdn)
		if sasDisplay != "" {
			u.Say("  Site SAS: %s", u.HighlightSAS(sasDisplay))
		}
		u.Say("  Approve from an owner or owning member device: hogman lock approve-site %s %s", fqdn, nodeKeyRef)
	}
}

// acmeDirForShare returns the shared per-computer ACME storage directory for
// standard shares under state.SharesBase(), and falls back to <dir>/acme for
// explicit --state-dir shares (such as read-only sealed sidecar containers
// where HOME is /nonexistent and only --state-dir is writable).
func acmeDirForShare(dir string) string {
	cleanDir := filepath.Clean(dir)
	cleanBase := filepath.Clean(state.SharesBase())
	rel, err := filepath.Rel(cleanBase, cleanDir)
	if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return state.ShareACMEDir()
	}
	return filepath.Join(cleanDir, "acme")
}

func purgeShareCertWarn(dir, fqdn string) {
	if fqdn == "" {
		return
	}
	if err := PurgeCachedShareCert(acmeDirForShare(dir), fqdn); err != nil {
		fsutil.DaemonLogger().Warn("could not purge cached share certificate", "fqdn", fqdn, "err", err)
	}
}

func isFreshShare(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, shareReadyMarker)); err == nil {
		return false
	}
	// Older shares kept their certificates under <dir>/acme/certificates.
	if _, err := os.Stat(filepath.Join(dir, "acme", "certificates")); err == nil {
		return false
	}
	return true
}

// Serve runs a share until ctx ends. ready is called once its name and
// certificate are in place.
func Serve(ctx context.Context, dir string, u *ui.UI, ready func(*state.ShareConfig)) error {
	mgr, err := penlockrt.NewManager(dir, nil)
	if err != nil {
		state.WriteShareStatus(dir, "error", fmt.Sprintf("invalid pen lock state: %v", err))
		return Permanent(err)
	}
	return ServeWithPenLock(ctx, dir, u, ready, mgr)
}

// ServeWithPenLock runs a share until ctx ends, wiring pre-TLS ConnContext peer
// pinning and unconditional Pen Lock caller verification when verifier is non-nil.
func ServeWithPenLock(ctx context.Context, dir string, u *ui.UI, ready func(*state.ShareConfig), verifier PenLockVerifier) error {
	c, err := state.LoadShare(dir)
	if err != nil {
		state.WriteShareStatus(dir, "error", err.Error())
		return Permanent(err)
	}
	unlock, err := fsutil.AcquireShareLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	// Foreground or background, the pid file says a share is running, so list,
	// stop and a second start all see it. Refuse to clobber a live process whose
	// status indicates it is actively starting or up (ignoring stale PIDs from
	// a prior crash whose PID number may have been recycled by the OS).
	if existing := PID(dir); existing != 0 && existing != os.Getpid() {
		if st := state.ReadShareStatus(dir); st.State == "up" || st.State == "starting" {
			return clierr.Errorf("%s is already running (process %d)", c.URL(), existing)
		}
	}
	pidFile := filepath.Join(dir, "share.pid")
	_ = fsutil.WritePIDFile(pidFile)
	defer fsutil.RemovePIDFile(pidFile)
	sp := u.Spin("Connecting to %s", c.Zone)
	defer sp.Stop()
	setPhase := func(detail string) {
		state.WriteShareStatusDetail(dir, "starting", detail, "")
		sp.Update("%s", detail)
	}
	setPhase("Connecting to the pen")
	fail := func(err error) error {
		sp.Stop()
		state.WriteShareStatus(dir, "error", err.Error())
		return err
	}

	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	legacyACMEDir := filepath.Join(dir, "acme")
	fresh := isFreshShare(dir) // never got as far as a certificate
	node, shareAgent, hc, connMon, err := openNodeWithMonitor(runCtx, dir, c, fsutil.DaemonLogger())
	if err != nil {
		return fail(err)
	}
	defer node.Close()
	go connMon.Run(runCtx)

	var (
		penLockMgr *penlockrt.Manager
		revLogSrv  *http.Server
	)
	if mgr, ok := verifier.(*penlockrt.Manager); ok && mgr != nil {
		if perr := ensureSharePenLock(runCtx, dir, c.Zone, node, connMon, mgr); perr != nil {
			return fail(perr)
		}
	}
	if mgr, ok := verifier.(*penlockrt.Manager); ok && mgr != nil && mgr.IsLocked() {
		penLockMgr = mgr
		shareAgent.PenLock = mgr
		lc, lerr := node.LocalClient()
		if lerr != nil {
			return fail(Permanent(fmt.Errorf("pen lock local client: %w", lerr)))
		}
		if perr := mgr.CheckLockPin(runCtx, lc, func() { _ = node.Close() }); perr != nil {
			return fail(Permanent(fmt.Errorf("pen lock verification failed: %w", perr)))
		}
		go func() {
			_ = mgr.RunLockPinGuard(runCtx, lc, penlockrt.DefaultLockPinGuardInterval, func() { _ = node.Close() })
		}()
		// Best-effort initial and periodic sync of Layer 2 state + revlog from home.<zone>.
		syncCtx, syncCancel := context.WithTimeout(runCtx, 15*time.Second)
		if _, serr := mgr.SyncFromControl(syncCtx, hc, c.Zone); serr != nil {
			fsutil.DaemonLogger().Warn("share initial pen-lock state sync failed; using local cache", "zone", c.Zone, "err", serr)
		}
		syncCancel()
		go func() {
			ticker := time.NewTicker(5 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					sctx, scancel := context.WithTimeout(runCtx, 20*time.Second)
					if _, serr := mgr.SyncFromControl(sctx, hc, c.Zone); serr != nil {
						fsutil.DaemonLogger().Warn("share periodic pen-lock sync failed", "zone", c.Zone, "err", serr)
					}
					scancel()
				}
			}
		}()

		// Dedicated WireGuard-only RevocationLog push/pull listener on :41645.
		lnRev, rerr := node.Listen("tcp", fmt.Sprintf(":%d", penlockrt.RevLogWGPort))
		if rerr != nil {
			return fail(fmt.Errorf("pen lock revlog listener: %w", rerr))
		}
		resolveRevPeer := func(pctx context.Context, remoteAddr string) ([penlock.PubKeySize]byte, bool, error) {
			var zero [penlock.PubKeySize]byte
			hostStr := remoteAddr
			if h, _, serr := net.SplitHostPort(remoteAddr); serr == nil {
				hostStr = h
			}
			ip, perr := netip.ParseAddr(hostStr)
			if perr != nil {
				return zero, false, fmt.Errorf("invalid peer addr")
			}
			ip = ip.Unmap()
			if ip == penCoreIPv4 {
				return zero, true, nil
			}
			qctx, qcancel := context.WithTimeout(pctx, 2*time.Second)
			defer qcancel()
			st, serr := lc.Status(qctx)
			if serr != nil {
				return zero, false, serr
			}
			pub, uerr := UniquePeerNodeKeyForIP(st, ip, mgr.CoreNodePubKey())
			if uerr != nil {
				return zero, false, uerr
			}
			who, werr := lc.WhoIs(qctx, remoteAddr)
			if werr != nil || who == nil || who.Node == nil || who.Node.UnsignedPeerAPIOnly || who.Node.IsTagged() || who.Node.Expired || penlock.NodePublicBytes(who.Node.Key) != pub {
				return zero, false, errors.New("unverified revlog peer")
			}
			return pub, false, nil
		}
		revLogSrv = &http.Server{
			Handler:           penlockrt.NewRevLogHandler(mgr, resolveRevPeer),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		}
		go func() {
			if err := revLogSrv.Serve(lnRev); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fsutil.DaemonLogger().Warn("share pen-lock revlog listener stopped", "zone", c.Zone, "err", err)
			}
		}()
		defer func() {
			_ = revLogSrv.Close()
		}()
	}
	_ = penLockMgr

	// Name ourselves (allocating a private random label if needed).
	setPhase("Claiming site name")
	hadName := c.Name != ""
	lastCode, err := ClaimName(ctx, hc, c, dir)
	if err != nil {
		if fresh {
			// A brand-new share that can't have its name: take its device back
			// out, so nothing is left behind on the pen or here.
			cleanCtx, cleanCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			if derr := GiveBackDeviceWith(cleanCtx, hc, c, 0, mesh.TsnetNeedsLogin(node)); derr != nil {
				fsutil.DaemonLogger().Warn("share cleanup failed", "fqdn", c.FQDN(), "err", derr)
			}
			cleanCancel()
			node.Close()
			_ = penlockrt.WipePenLockState(dir)
			_ = removePendingSharePin(dir)
			_ = os.RemoveAll(filepath.Join(dir, "node"))
			_ = os.Remove(filepath.Join(dir, "share.json"))
		}
		targetName := c.FQDN()
		if !hadName && c.Name == "" {
			targetName = "a private name on " + c.Zone
		}
		out := clierr.Errorf("could not claim %s: %v", targetName, err)
		if ctx.Err() == nil && IsPermanentNameStatus(lastCode) {
			return fail(Permanent(out))
		}
		return fail(out)
	}
	if !hadName && c.PrivateName {
		u.Say("%s", FormatPrivateNameNotice(c.FQDN()))
	}
	if penLockMgr != nil && penLockMgr.IsLocked() {
		ensureShareSiteAttestation(runCtx, state.StateDir(c.Zone), c, node, hc, penLockMgr, u)
	}

	handlerVerifier := verifier
	if penLockMgr != nil && penLockMgr.IsLocked() {
		mgrRef := penLockMgr
		handlerVerifier = WrapPenLockSyncer(verifier, func(sctx context.Context) error {
			_, serr := mgrRef.SyncFromControl(sctx, hc, c.Zone)
			return serr
		})
	}
	h, closeH, err := newHandlerWithPenLock(c, TsnetPeerResolver(node), handlerVerifier, newPeerLookup(node), nil)
	if err != nil {
		if fresh {
			UndoFresh(hc, node, dir, c)
		}
		return fail(err)
	}
	defer closeH()
	ln443, err := node.Listen("tcp", ":443")
	if err != nil {
		if fresh {
			UndoFresh(hc, node, dir, c)
		}
		return fail(err)
	}
	quiet := slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)

	acmeStorageDir := acmeDirForShare(dir)
	if merr := MigrateLegacyACMEStorage(ctx, legacyACMEDir, acmeStorageDir); merr != nil {
		fsutil.DaemonLogger().Warn("share ACME storage migration failed", "fqdn", c.FQDN(), "err", merr)
	}
	acmeCfg := ACMEConfigFromEnv(c.Zone, c.FQDN(), acmeStorageDir, hc)
	acmeCfg.RetryStateDir = legacyACMEDir
	cm, err := NewCertManager(acmeCfg)
	if err != nil {
		_ = ln443.Close()
		if fresh {
			UndoFresh(hc, node, dir, c)
		}
		return fail(err)
	}
	defer cm.Close()
	setPhase("Getting HTTPS certificate")
	if err := cm.EnsureWithBackoff(ctx); err != nil {
		_ = ln443.Close()
		permanent := IsNonRetryableCertErr(err) && ctx.Err() == nil
		out := clierr.Errorf("no certificate for %s: %v", c.FQDN(), err)
		if fresh {
			cm.Close()
			clean := UndoFresh(hc, node, dir, c)
			out = FormatFreshCertError(c.FQDN(), c.Name, c.Zone, err, clean)
			return fail(Permanent(out))
		}
		if permanent {
			return fail(Permanent(out))
		}
		return fail(out)
	}
	_ = fsutil.WriteFileAtomic(filepath.Join(dir, shareReadyMarker), []byte("ok\n"), 0o600)
	go cm.RunFailoverLoop(runCtx)
	tlsSrv := &http.Server{
		Handler:           h,
		TLSConfig:         cm.TLSConfig(),
		ReadHeaderTimeout: 20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          quiet,
	}
	if verifier != nil {
		tlsSrv.ConnContext = PenLockConnContext(node, verifier)
	}
	srvErr := make(chan error, 1)
	go func() {
		if err := tlsSrv.ServeTLS(ln443, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErr <- err
		}
		close(srvErr)
	}()
	defer tlsSrv.Close()
	state.WriteShareStatus(dir, "up", "")
	sp.Stop()
	if ready != nil {
		ready(c)
	}
	return waitServeLoop(runCtx, dir, c.URL(), c.Zone, tlsSrv, srvErr, func(wctx context.Context) error {
		return mesh.WatchNodeRemoval(wctx, node)
	}, fail)
}

func waitServeLoop(
	ctx context.Context,
	dir, shareURL, zone string,
	tlsSrv *http.Server,
	srvErr <-chan error,
	watchRemoval func(context.Context) error,
	fail func(error) error,
) error {
	watchCtx, watchCancel := context.WithCancel(ctx)
	defer watchCancel()

	evictErr := make(chan error, 1)
	if watchRemoval != nil {
		go func() {
			if err := watchRemoval(watchCtx); err != nil {
				evictErr <- err
			}
		}()
	}

	select {
	case <-ctx.Done():
		if tlsSrv != nil {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = tlsSrv.Shutdown(shutCtx)
			shutCancel()
		}
		state.WriteShareStatus(dir, "stopped", "")
		return nil
	case err := <-srvErr:
		if err != nil {
			return fail(err)
		}
		state.WriteShareStatus(dir, "stopped", "")
		return nil
	case err := <-evictErr:
		if tlsSrv != nil {
			_ = tlsSrv.Close()
		}
		if errors.Is(err, mesh.ErrDeviceRemoved) {
			fsutil.DaemonLogger().Warn("share device removed from pen; stopping share", "url", shareURL, "zone", zone)
			return fail(Permanent(deviceRemovedError{}))
		}
		return fail(err)
	}
}

// RunProcess is the background process entrypoint (`__share-run DIR`).
func RunProcess(dir string, u *ui.UI) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return Serve(ctx, dir, u, func(c *state.ShareConfig) {
		fsutil.DaemonLogger().Info("share online", "url", c.URL(), "target", c.Showing())
	})
}

func retryAfterHint(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	mins := int((d + time.Minute - 1) / time.Minute)
	if mins < 1 {
		mins = 1
	}
	if mins <= 120 {
		if mins == 1 {
			return "try again in about 1 minute"
		}
		return fmt.Sprintf("try again in about %d minutes", mins)
	}
	hours := int((d + time.Hour - 1) / time.Hour)
	if hours < 48 {
		return fmt.Sprintf("try again in about %d hours", hours)
	}
	days := int((d + 24*time.Hour - 1) / (24 * time.Hour))
	return fmt.Sprintf("try again in about %d days", days)
}

func FormatFreshCertError(fqdn, name, zone string, err error, cleanRollback bool) error {
	var me *penapi.HomeAPIError
	rollbackNote := fmt.Sprintf("Nothing was left behind: the name %s is free again.", name)
	if !cleanRollback {
		rollbackNote = fmt.Sprintf("Cleanup could not be fully confirmed; check your dashboard for %s before sharing again.", zone)
	}
	if errors.As(err, &me) && me.Status == http.StatusTooManyRequests {
		if hint := retryAfterHint(me.RetryAfter); hint != "" {
			return clierr.Errorf("no certificate for %s: %s (%s)\n  %s Wait and share again\n  (if you used a one-time server link, get a fresh one).", fqdn, me.Msg, hint, rollbackNote)
		}
		return clierr.Errorf("no certificate for %s: %s\n  %s Wait and share again\n  (if you used a one-time server link, get a fresh one).", fqdn, me.Msg, rollbackNote)
	}
	return clierr.Errorf("no certificate for %s: %v\n  %s Fix the problem above,\n  then share again with a fresh share link (this one is used up).", fqdn, err, rollbackNote)
}

func GiveBackWith(ctx context.Context, hc *http.Client, c *state.ShareConfig, checkNeedsLogin func(context.Context) bool, u *ui.UI) error {
	var me penapi.MeView
	err := UntilOK(ctx, 60*time.Second, func() (bool, error) {
		code, err := penapi.HomeAPICtx(ctx, hc, c.Zone, "GET", "/me", nil, &me)
		return code == 0, err
	})
	if err != nil {
		return clierr.Errorf("could not reach home.%s from the share: %v", c.Zone, err)
	}
	if code, err := penapi.HomeAPICtx(ctx, hc, c.Zone, "DELETE", "/names/"+url.PathEscape(c.Name), nil, nil); err != nil && code != 404 {
		return clierr.Errorf("could not give back %s: %v", c.FQDN(), err)
	}
	u.Note("gave back the name %s", c.FQDN())
	if err := GiveBackDeviceWith(ctx, hc, c, me.ThisDevice.ID, checkNeedsLogin); err != nil {
		return err
	}
	u.Note("removed its server from your devices")
	return nil
}

// UndoFresh gives a brand-new share's name back and takes its server out of the
// pen, then forgets it here. Reports whether both server-side cleanup steps were
// confirmed so callers do not claim "nothing was left behind" on partial failure.
func UndoFresh(hc *http.Client, node io.Closer, dir string, c *state.ShareConfig) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var checkNL func(context.Context) bool
	if ts, ok := node.(*tsnet.Server); ok {
		checkNL = mesh.TsnetNeedsLogin(ts)
	}
	logger := fsutil.DaemonLogger()
	nameOK := true
	if code, err := penapi.HomeAPICtx(ctx, hc, c.Zone, "DELETE", "/names/"+url.PathEscape(c.Name), nil, nil); err != nil && code != 404 {
		nameOK = false
		logger.Warn("could not release share name", "fqdn", c.FQDN(), "err", err)
	}
	devOK := true
	if err := GiveBackDeviceWith(ctx, hc, c, 0, checkNL); err != nil {
		devOK = false
		logger.Warn("could not remove share device", "fqdn", c.FQDN(), "err", err)
	}
	_ = node.Close()
	_ = penlockrt.WipePenLockState(dir)
	_ = removePendingSharePin(dir)
	for _, f := range []string{"node", "acme", "share.json", "authkey", shareReadyMarker} {
		_ = os.RemoveAll(filepath.Join(dir, f))
	}
	if c != nil && c.Name != "" && c.Zone != "" {
		purgeShareCertWarn(dir, c.FQDN())
	}
	return nameOK && devOK
}

// GiveBackDeviceWith removes the share's own device from the pen, optionally
// using a pre-fetched deviceID and NeedsLogin control-plane fallback probe.
func GiveBackDeviceWith(ctx context.Context, hc *http.Client, c *state.ShareConfig, deviceID int64, checkNeedsLogin func(context.Context) bool) error {
	res := penapi.DeleteSelfDevice(ctx, hc, c.Zone, deviceID, checkNeedsLogin)
	switch res.Outcome {
	case penapi.SelfDeleteRemoved:
		return nil
	case penapi.SelfDeleteCanceled:
		return res.Err
	case penapi.SelfDeleteLookupFailed:
		return clierr.Errorf("could not reach home.%s from the share: %v", c.Zone, res.Err)
	case penapi.SelfDeleteMissingID:
		return clierr.Errorf("home.%s did not report this share's device ID", c.Zone)
	case penapi.SelfDeleteUnconfirmed:
		return clierr.Errorf("could not confirm removal of the share's server on %s; check Devices in your dashboard", c.Zone)
	default:
		return clierr.Errorf("the pen would not remove the share's server: %v", res.Err)
	}
}
