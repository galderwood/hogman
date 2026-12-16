package mobile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tka"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

const (
	iosPinStateMaxBytes        = 2 << 20 // 2 MiB serialized PinState cap on iOS
	iosStateResponseMaxBytes   = 1 << 20 // 1 MiB GET /api/pen-lock/state cap on iOS (50 MiB Jetsam ceiling)
	otherStateResponseMaxBytes = 2 << 20

	mobilePenLockSyncInterval        = 5 * time.Minute
	mobilePenLockAutoResignInterval  = 1 * time.Hour
	mobilePenLockDeviceTTLSeconds    = int64(180 * 24 * 60 * 60)
	mobilePenLockSiteTTLSeconds      = int64(180 * 24 * 60 * 60)
	mobilePenLockPortShareTTLSeconds = int64(180 * 24 * 60 * 60)
	mobilePenLockDelegationTTLSecs   = int64(180 * 24 * 60 * 60)
	mobilePenLockSubPenTTLSeconds    = int64(180 * 24 * 60 * 60)
	mobileGenesisRetryInterval       = 500 * time.Millisecond
	mobileGenesisMaxAttempts         = 60
)

// mobilePenLockCaps returns the platform-appropriate serialized PinState and
// GET /api/pen-lock/state response byte ceilings. iOS enforces a strict 1 MiB
// HTTP state response cap to stay comfortably inside NetworkExtension's 50 MiB
// Jetsam limit.
func mobilePenLockCaps(goos string) (maxPinBytes int, maxRespBytes int64) {
	if goos == "ios" {
		return iosPinStateMaxBytes, iosStateResponseMaxBytes
	}
	return DefaultMobilePinStateMaxBytes, otherStateResponseMaxBytes
}

// localBackendTKAClient adapts *ipnlocal.LocalBackend directly to
// penlockrt.LocalTKAClient with zero local.Client IPC overhead.
type localBackendTKAClient struct {
	lb *ipnlocal.LocalBackend
}

var _ penlockrt.LocalTKAClient = (*localBackendTKAClient)(nil)

func (c *localBackendTKAClient) TailnetLockStatus(ctx context.Context) (*ipnstate.TailnetLockStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil || c.lb == nil {
		return nil, errors.New("mobile: local backend unavailable")
	}
	st := c.lb.TailnetLockStatus()
	if st == nil {
		return nil, errors.New("mobile: nil TailnetLockStatus")
	}
	return st, nil
}

func (c *localBackendTKAClient) TailnetLockInit(ctx context.Context, keys []tka.Key, disablementValues [][]byte, supportDisablement []byte) (*ipnstate.TailnetLockStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil || c.lb == nil {
		return nil, errors.New("mobile: local backend unavailable")
	}
	if err := c.lb.TailnetLockInit(keys, disablementValues, supportDisablement); err != nil {
		return nil, err
	}
	return c.lb.TailnetLockStatus(), nil
}

func (c *localBackendTKAClient) TailnetLockLog(ctx context.Context, maxEntries int) ([]ipnstate.TailnetLockUpdate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil || c.lb == nil {
		return nil, errors.New("mobile: local backend unavailable")
	}
	return c.lb.TailnetLockLog(maxEntries)
}

func (c *localBackendTKAClient) TailnetLockSign(ctx context.Context, nodeKey key.NodePublic, rotationPublic []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c == nil || c.lb == nil {
		return errors.New("mobile: local backend unavailable")
	}
	return c.lb.TailnetLockSign(nodeKey, rotationPublic)
}

func (c *localBackendTKAClient) TailnetLockModify(ctx context.Context, addKeys, removeKeys []tka.Key) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c == nil || c.lb == nil {
		return errors.New("mobile: local backend unavailable")
	}
	return c.lb.TailnetLockModify(addKeys, removeKeys)
}

func (c *localBackendTKAClient) TailnetLockDisable(ctx context.Context, secret []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c == nil || c.lb == nil {
		return errors.New("mobile: local backend unavailable")
	}
	return c.lb.TailnetLockDisable(secret)
}

// mobilePendingPenLockJoin is persisted encrypted in penlock.pending_join.enc
// during mobile Join for non-first Pen Lock tokens until runPenLockWorker
// verifies genesis_aum_hash and completes delegated self-signing.
type mobilePendingPenLockJoin struct {
	PenZone          string `json:"pen_zone"`
	GenesisAUMHash   string `json:"genesis_aum_hash"` // 64 lowercase hex
	MemberUID        string `json:"member_uid,omitempty"`
	Handle           string `json:"handle,omitempty"`
	SigCredential    string `json:"sig_credential,omitempty"`    // standard base64
	MemberDelegation string `json:"member_delegation,omitempty"` // standard base64
}

func savePendingPenLockJoinBlob(store *EncryptedStateStore, p *mobilePendingPenLockJoin) error {
	if store == nil || p == nil || strings.TrimSpace(p.PenZone) == "" || len(p.GenesisAUMHash) != penlock.HashSize*2 {
		return errors.New("mobile: invalid pending pen-lock join metadata")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	defer clear(raw)
	return store.WritePenLockBlob(PenLockBlobPendingJoin, raw)
}

func loadPendingPenLockJoinBlob(store *EncryptedStateStore) (*mobilePendingPenLockJoin, error) {
	if store == nil {
		return nil, nil
	}
	raw, err := store.ReadPenLockBlob(PenLockBlobPendingJoin)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var p mobilePendingPenLockJoin
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("mobile: corrupt pending join blob: %w", err)
	}
	if err := penlock.ValidatePenZone(p.PenZone); err != nil {
		return nil, fmt.Errorf("mobile: invalid pen_zone in pending join blob: %w", err)
	}
	if len(p.GenesisAUMHash) != penlock.HashSize*2 {
		return nil, errors.New("mobile: invalid genesis_aum_hash in pending join blob")
	}
	if _, err := hex.DecodeString(p.GenesisAUMHash); err != nil {
		return nil, errors.New("mobile: invalid genesis_aum_hash hex in pending join blob")
	}
	return &p, nil
}

func saveMemberPrivBlob(store *EncryptedStateStore, priv ed25519.PrivateKey) error {
	if store == nil || len(priv) != ed25519.PrivateKeySize {
		return errors.New("mobile: invalid member private key")
	}
	return store.WritePenLockBlob(PenLockBlobMemberPriv, priv)
}

func loadMemberPrivBlob(store *EncryptedStateStore) (ed25519.PrivateKey, error) {
	if store == nil {
		return nil, errors.New("mobile: state store unavailable")
	}
	raw, err := store.ReadPenLockBlob(PenLockBlobMemberPriv)
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PrivateKeySize {
		clear(raw)
		return nil, penlockrt.ErrInvalidMemberKey
	}
	derived := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
	if !bytes.Equal(raw, derived) {
		clear(raw)
		clear(derived)
		return nil, penlockrt.ErrInvalidMemberKey
	}
	clear(derived)
	return ed25519.PrivateKey(raw), nil
}

func (at *activeTunnel) now() time.Time {
	if at != nil && at.clockFn != nil {
		return at.clockFn()
	}
	return time.Now()
}

func (at *activeTunnel) getTKAClient() penlockrt.LocalTKAClient {
	if at == nil {
		return nil
	}
	if at.tkaClient != nil {
		return at.tkaClient
	}
	if at.lb != nil {
		return &localBackendTKAClient{lb: at.lb}
	}
	return nil
}

func (at *activeTunnel) getStatus() *ipnstate.Status {
	if at == nil {
		return nil
	}
	if at.statusFn != nil {
		return at.statusFn()
	}
	if at.lb != nil {
		return at.lb.Status()
	}
	return nil
}

func (at *activeTunnel) getPenLockSummary() *PenLockSummary {
	if at == nil {
		return nil
	}
	at.penLockSummaryMu.RLock()
	s := clonePenLockSummary(at.penLockSummary)
	at.penLockSummaryMu.RUnlock()
	return s
}

func (at *activeTunnel) setPenLockSummary(c *Controller, s *PenLockSummary) {
	if at == nil {
		return
	}
	cp := clonePenLockSummary(s)
	at.penLockSummaryMu.Lock()
	at.penLockSummary = cp
	at.penLockSummaryMu.Unlock()

	if c != nil {
		c.mu.Lock()
		if c.active == at && c.lastStat.State != "error" && c.lastStat.State != "removed" {
			c.lastStat.PenLock = clonePenLockSummary(cp)
		}
		c.mu.Unlock()
	}
}

func (at *activeTunnel) newPenHTTPClient(meta *PenMeta) (*http.Client, func(), error) {
	if at == nil {
		return nil, nil, errors.New("tunnel not active")
	}
	if at.tunnelHTTPClientFn != nil {
		hc, err := at.tunnelHTTPClientFn()
		return hc, func() {}, err
	}
	at.mu.Lock()
	selfIPv4 := at.selfIPv4
	routesConfirmed := at.routesConfirmed
	at.mu.Unlock()
	if !routesConfirmed {
		return nil, nil, errors.New("pen tunnel routes are not confirmed yet")
	}
	var tunName string
	if at.swappable != nil {
		tunName, _ = at.swappable.Name()
	}
	dialer, err := newTunnelBoundDialer(selfIPv4, tunName, 10*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("bind pen-lock HTTP request to tunnel: %w", err)
	}
	tlsCfg := &tls.Config{
		ServerName: "home." + at.zone,
		MinVersion: tls.VersionTLS12,
	}
	if allowCustomControlCA && meta != nil && meta.ControlCA != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if pool.AppendCertsFromPEM([]byte(meta.ControlCA)) {
			tlsCfg.RootCAs = pool
		}
	}
	coreAddr := net.JoinHostPort(peerstatus.PenCoreIPv4.String(), "443")
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", coreAddr)
		},
		TLSClientConfig: tlsCfg,
	}
	hc := &http.Client{
		Timeout:   15 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return hc, tr.CloseIdleConnections, nil
}

func (at *activeTunnel) newPenWGDialer() (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	if at == nil {
		return nil, errors.New("tunnel not active")
	}
	if at.tunnelWGDialerFn != nil {
		return at.tunnelWGDialerFn()
	}
	at.mu.Lock()
	selfIPv4 := at.selfIPv4
	routesConfirmed := at.routesConfirmed
	at.mu.Unlock()
	if !routesConfirmed {
		return nil, errors.New("pen tunnel routes are not confirmed yet")
	}
	var tunName string
	if at.swappable != nil {
		tunName, _ = at.swappable.Name()
	}
	dialer, err := newTunnelBoundDialer(selfIPv4, tunName, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("bind pen-lock revlog dialer to tunnel: %w", err)
	}
	wantPort := strconv.Itoa(penlockrt.RevLogWGPort)
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid revlog peer address %q: %w", addr, err)
		}
		if port != wantPort {
			return nil, fmt.Errorf("refusing revlog dial to non-%s port %q", wantPort, port)
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return nil, fmt.Errorf("invalid revlog peer IP %q: %w", host, err)
		}
		ip = ip.Unmap()
		if !isMeshCGNATIPv4(ip) || ip == peerstatus.PenCoreIPv4 {
			return nil, fmt.Errorf("refusing revlog dial to disallowed IP %s", ip)
		}
		return dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), wantPort))
	}, nil
}

// runPenLockWorker owns all mobile Pen Lock lifecycle work decoupled from
// watchTunnel so StopTunnel is never stalled by slow Layer 2 HTTP sync.
func (c *Controller) runPenLockWorker(at *activeTunnel, meta *PenMeta) {
	defer close(at.penLockDone)
	if at == nil || at.penLockMgr == nil || at.penLockCtx == nil {
		return
	}

	// Wait until watchTunnel confirms Running && OS routes applied (or stop).
	if at.readyCh != nil {
		select {
		case <-at.readyCh:
		case <-at.penLockCtx.Done():
			return
		}
	}

	var failOnce sync.Once
	armDropAll := func() {
		at.lockViolated.Store(true)
		at.penLockLocked.Store(true)
		at.penLockGatePending.Store(true)
		if at.sniFilter != nil {
			at.sniFilter.SetLockState(nil, true, true, [penlock.PubKeySize]byte{})
		}
		if at.dnsStub != nil {
			at.dnsStub.SetPenLock(nil, func() (bool, bool) { return true, true })
		}
	}
	triggerFailClosed := func(err error, wipeForTamper bool) {
		failOnce.Do(func() {
			if err == nil {
				err = penlockrt.ErrLockPinViolation
			}
			armDropAll()
			if wipeForTamper {
				writeTamperBlobAndWipeNonTamper(at.store, at.penDir, err.Error())
			}
			summary := &PenLockSummary{
				Locked:   true,
				State:    "error",
				Warnings: []string{err.Error()},
			}
			at.penLockSummaryMu.Lock()
			at.penLockSummary = clonePenLockSummary(summary)
			at.penLockSummaryMu.Unlock()

			c.mu.Lock()
			if c.active == at {
				c.lastStat = TunnelStatus{
					State:   "error",
					Zone:    at.zone,
					Portal:  at.portal,
					Error:   err.Error(),
					PenLock: clonePenLockSummary(summary),
				}
			}
			c.mu.Unlock()

			if at.cancel != nil {
				at.cancel()
			}
			if at.penLockCancel != nil {
				at.penLockCancel()
			}
			go c.stopTunnelOnLockViolationAndWipe(at, err, wipeForTamper)
		})
	}
	lockPinCloseFn := func() {
		v := at.penLockMgr.LockPinViolation()
		if v == nil {
			v = penlockrt.ErrLockPinViolation
		}
		triggerFailClosed(v, false)
	}

	tkaClient := at.getTKAClient()

	// Case A: Pending non-first Pen Lock join staged by Join.
	pending, pendingErr := loadPendingPenLockJoinBlob(at.store)
	if pendingErr != nil {
		triggerFailClosed(fmt.Errorf("pen lock pending join corrupt: %w", pendingErr), true)
		return
	}
	if pending != nil {
		if err, isTamper := c.completeMobilePendingJoin(at, meta, tkaClient, pending); err != nil {
			if at.penLockCtx.Err() != nil {
				return
			}
			triggerFailClosed(err, isTamper)
			return
		}
		// Pending join succeeded and persisted PinState; fall into locked background loops.
		c.runLockedPenLockLoops(at, meta, tkaClient, lockPinCloseFn, triggerFailClosed)
		return
	}

	// Case B: Already locked pen.
	if at.penLockMgr.IsLocked() {
		if err := at.penLockMgr.CheckLockPin(at.penLockCtx, tkaClient, lockPinCloseFn); err != nil {
			if at.penLockCtx.Err() != nil {
				return
			}
			triggerFailClosed(err, false)
			return
		}
		at.penLockLocked.Store(true)
		at.penLockGatePending.Store(false)
		if at.sniFilter != nil {
			at.sniFilter.SetLockState(at.penLockMgr, true, false, at.penLockMgr.CoreNodePubKey())
		}
		c.runLockedPenLockLoops(at, meta, tkaClient, lockPinCloseFn, triggerFailClosed)
		return
	}

	// Case C: Unlocked pen — keep DNS & SNI gates closed until initial TKA
	// verification passes, then periodically re-check so mid-session Pen Lock
	// activation on the control plane cannot go undetected.
	if err := verifyMobileUnlockedTKAStatus(at.penLockCtx, tkaClient); err != nil {
		if at.penLockCtx.Err() != nil {
			return
		}
		triggerFailClosed(err, false)
		return
	}
	at.penLockLocked.Store(false)
	at.penLockGatePending.Store(false)
	if at.sniFilter != nil {
		at.sniFilter.SetLockState(nil, false, false, [penlock.PubKeySize]byte{})
	}

	guardInterval := at.lockPinGuardInterval
	if guardInterval <= 0 {
		guardInterval = penlockrt.DefaultLockPinGuardInterval
	}
	ticker := time.NewTicker(guardInterval)
	defer ticker.Stop()
	for {
		select {
		case <-at.penLockCtx.Done():
			return
		case <-ticker.C:
			if err := verifyMobileUnlockedTKAStatus(at.penLockCtx, tkaClient); err != nil {
				if at.penLockCtx.Err() != nil {
					return
				}
				triggerFailClosed(err, false)
				return
			}
		}
	}
}

func (c *Controller) completeMobilePendingJoin(
	at *activeTunnel,
	meta *PenMeta,
	tkaClient penlockrt.LocalTKAClient,
	pending *mobilePendingPenLockJoin,
) (err error, isTamper bool) {
	if pending.PenZone != at.zone {
		return fmt.Errorf("pen lock join zone mismatch: %s != %s", pending.PenZone, at.zone), true
	}
	gb, derr := hex.DecodeString(pending.GenesisAUMHash)
	if derr != nil || len(gb) != penlock.HashSize {
		return errors.New("invalid pending genesis_aum_hash"), true
	}
	var wantGenesis [penlock.HashSize]byte
	copy(wantGenesis[:], gb)

	retryDelay := at.genesisRetryInterval
	if retryDelay <= 0 {
		retryDelay = mobileGenesisRetryInterval
	}
	maxAttempts := at.genesisMaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = mobileGenesisMaxAttempts
	}

	// Resolve verified core peer (100.64.0.1/32 + tag:infra), retrying briefly
	// only while the netmap has not yet delivered the core peer.
	var (
		corePub [penlock.PubKeySize]byte
		st      *ipnstate.Status
		coreErr error
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		st = at.getStatus()
		_, corePub, coreErr = peerstatus.ResolveCoreNodePeer(st)
		if coreErr == nil {
			break
		}
		if !errors.Is(coreErr, peerstatus.ErrCorePeerNotSynced) && st != nil {
			return fmt.Errorf("resolve core node key for pen lock pin: %w", coreErr), true
		}
		if attempt+1 < maxAttempts {
			t := time.NewTimer(retryDelay)
			select {
			case <-at.penLockCtx.Done():
				t.Stop()
				return at.penLockCtx.Err(), false
			case <-t.C:
			}
		}
	}
	if coreErr != nil {
		return fmt.Errorf("resolve core node key for pen lock pin: %w", coreErr), !errors.Is(coreErr, peerstatus.ErrCorePeerNotSynced)
	}

	// Verify non-first genesis_aum_hash pin; retry ONLY on ErrTKAStillSyncing
	// and abort immediately with tamper wipe on ErrGenesisPinMismatch.
	var pinErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		pinErr = at.penLockMgr.VerifyNonFirstGenesisPin(at.penLockCtx, tkaClient, wantGenesis, at.zone, corePub)
		if pinErr == nil {
			break
		}
		if !errors.Is(pinErr, penlockrt.ErrTKAStillSyncing) {
			break
		}
		if attempt+1 < maxAttempts {
			t := time.NewTimer(retryDelay)
			select {
			case <-at.penLockCtx.Done():
				t.Stop()
				return at.penLockCtx.Err(), false
			case <-t.C:
			}
		}
	}
	if pinErr != nil {
		if at.penLockCtx.Err() != nil {
			return at.penLockCtx.Err(), false
		}
		if errors.Is(pinErr, penlockrt.ErrTKAStillSyncing) {
			return fmt.Errorf("pen lock genesis verification timed out while TKA still syncing: %w", pinErr), false
		}
		return fmt.Errorf("pen lock genesis verification failed: %w", pinErr), true
	}

	// Genesis matched: arm verified corePub on sniFilter while keeping gatePending=true
	// so ONLY 100.64.0.1:443 (home.<zone>) and :41645 revlog gossip are permitted
	// while all user DNS and user :443 traffic remains fail-closed.
	at.penLockLocked.Store(true)
	at.penLockGatePending.Store(true)
	if at.sniFilter != nil {
		at.sniFilter.SetLockState(at.penLockMgr, true, true, corePub)
	}

	hc, closeIdle, err := at.newPenHTTPClient(meta)
	if err != nil {
		return err, false
	}
	defer closeIdle()

	// Best-effort initial Layer 2 sync from control AND direct WG :41645 server
	// revlog gossip (both permitted now that corePub is pinned, while gatePending
	// still blocks user DNS and user :443) BEFORE verifying MemberDelegation so
	// revoked delegations or keys withheld by control are observed immediately.
	syncCtx, syncCancel := context.WithTimeout(at.penLockCtx, 20*time.Second)
	_, _ = at.penLockMgr.SyncFromControl(syncCtx, hc, at.zone)
	at.sniFilter.PurgeInvalidVerifiedFlows()
	if dialWG, derr := at.newPenWGDialer(); derr == nil {
		if pinBefore, _, revBefore, serr := at.penLockMgr.Snapshots(); serr == nil {
			if ips := activeVerifiedServerPeerIPs(st, pinBefore, revBefore); len(ips) > 0 {
				release := at.allowRevLogPeerIPs(st, ips)
				_, _ = at.penLockMgr.PullRevLogsFromServers(syncCtx, dialWG, ips)
				release()
				at.sniFilter.PurgeInvalidVerifiedFlows()
			}
		}
	}
	syncCancel()

	// Seed-bearing invite: cryptographically verify BOTH MemberDelegation AND
	// SigCredential against tka.Authority BEFORE signing with member_priv.
	if pending.SigCredential != "" && pending.MemberDelegation != "" {
		memberPriv, lerr := loadMemberPrivBlob(at.store)
		if lerr != nil {
			return fmt.Errorf("load encrypted member private key: %w", lerr), true
		}
		defer clear(memberPriv)
		memberPub := memberPriv.Public().(ed25519.PublicKey)

		if st == nil || st.Self == nil || st.Self.PublicKey.IsZero() {
			return errors.New("self node public key unavailable for SigRotation"), true
		}
		sigCredRaw, err := base64.StdEncoding.DecodeString(pending.SigCredential)
		if err != nil {
			return fmt.Errorf("decode sig_credential: %w", err), true
		}
		var sigCred tka.NodeKeySignature
		if err := sigCred.Unserialize(sigCredRaw); err != nil {
			return fmt.Errorf("unserialize sig_credential: %w", err), true
		}
		delRaw, err := base64.StdEncoding.DecodeString(pending.MemberDelegation)
		if err != nil {
			return fmt.Errorf("decode member_delegation: %w", err), true
		}

		pinSnap, snap, rev, err := at.penLockMgr.Snapshots()
		if err != nil {
			return fmt.Errorf("pen lock snapshots for bundle verification: %w", err), true
		}
		nowUnix := at.now().Unix()
		del, err := verify.VerifyMemberDelegation(snap, rev, delRaw, nowUnix, pinSnap.OwnerWatermarkUnix)
		if err != nil {
			return fmt.Errorf("verify MemberDelegation against TKA authority: %w", err), true
		}
		if !bytes.Equal(del.MemberPubKey, memberPub) ||
			del.MemberID != pending.MemberUID ||
			!strings.EqualFold(del.Handle, pending.Handle) ||
			!slices.Contains(del.AllowedKinds, penlock.KindPersonal) {
			return errors.New("MemberDelegation identity or member_pubkey does not match local join bundle"), true
		}
		if err := verifySigCredentialAgainstAuthority(snap, sigCred, memberPub); err != nil {
			return fmt.Errorf("verify SigCredential against TKA authority: %w", err), true
		}

		_, rotBytes, err := penlock.SignRotationNKS(memberPriv, st.Self.PublicKey, sigCred, nil)
		if err != nil {
			return fmt.Errorf("sign member SigRotation NKS: %w", err), true
		}
		subCtx, subCancel := context.WithTimeout(at.penLockCtx, 20*time.Second)
		err = penlockrt.SubmitNKS(subCtx, hc, at.zone, st.Self.PublicKey.String(), rotBytes)
		subCancel()
		if err != nil {
			return fmt.Errorf("submit member SigRotation NKS: %w", err), false
		}

		selfRaw32 := penlock.NodePublicBytes(st.Self.PublicKey)
		attExp := nowUnix + mobilePenLockDeviceTTLSeconds
		if del.ExpiresAt < attExp {
			attExp = del.ExpiresAt
		}
		if attExp <= nowUnix {
			return errors.New("MemberDelegation already expired before DeviceAttestation signing"), true
		}
		deviceLabel := ""
		if meta != nil {
			deviceLabel = meta.Hostname
		}
		attRaw, err := penlock.SignDeviceAttestation(memberPriv, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     at.zone,
			TKAStateID:  snap.TKAStateID[:],
			NodePubKey:  selfRaw32[:],
			MemberID:    del.MemberID,
			Handle:      del.Handle,
			Kind:        penlock.KindPersonal,
			DeviceLabel: deviceLabel,
			RoleEpoch:   1,
			TKAHead:     snap.Head[:],
			IssuedAt:    nowUnix,
			ExpiresAt:   attExp,
			Delegation:  delRaw,
		})
		if err != nil {
			return fmt.Errorf("sign delegated personal DeviceAttestation: %w", err), true
		}
		pushCtx, pushCancel := context.WithTimeout(at.penLockCtx, 20*time.Second)
		err = penlockrt.PushStateToControl(pushCtx, hc, at.zone, penlockrt.StateUploadPayload{
			MemberDelegations:  []string{pending.MemberDelegation},
			DeviceAttestations: []string{base64.StdEncoding.EncodeToString(attRaw)},
		})
		pushCancel()
		if err != nil {
			return fmt.Errorf("upload initial member Pen Lock attestation: %w", err), false
		}
		_ = at.penLockMgr.MergeLocalDeviceAttestation(attRaw)
	}

	postCtx, postCancel := context.WithTimeout(at.penLockCtx, 15*time.Second)
	_, _ = at.penLockMgr.SyncFromControl(postCtx, hc, at.zone)
	postCancel()
	at.sniFilter.PurgeInvalidVerifiedFlows()

	if err := at.store.DeletePenLockBlob(PenLockBlobPendingJoin); err != nil {
		return fmt.Errorf("clear pending join blob: %w", err), false
	}

	// Pull direct WG :41645 revlogs from verified non-revoked server peers BEFORE
	// clearing gatePending so user DNS and user :443 traffic cannot bypass
	// revocations withheld by control.
	if dialWG, derr := at.newPenWGDialer(); derr == nil {
		if pinNow, _, revNow, serr := at.penLockMgr.Snapshots(); serr == nil {
			stNow := at.getStatus()
			if ips := activeVerifiedServerPeerIPs(stNow, pinNow, revNow); len(ips) > 0 {
				pullCtx, pullCancel := context.WithTimeout(at.penLockCtx, 15*time.Second)
				release := at.allowRevLogPeerIPs(stNow, ips)
				_, _ = at.penLockMgr.PullRevLogsFromServers(pullCtx, dialWG, ips)
				release()
				pullCancel()
				at.sniFilter.PurgeInvalidVerifiedFlows()
			}
		}
	}

	at.penLockGatePending.Store(false)
	if at.sniFilter != nil {
		at.sniFilter.SetLockState(at.penLockMgr, true, false, corePub)
	}
	c.refreshPenLockSummaryAndMeta(at, tkaClient)
	return nil, false
}

func (c *Controller) runLockedPenLockLoops(
	at *activeTunnel,
	meta *PenMeta,
	tkaClient penlockrt.LocalTKAClient,
	lockPinCloseFn func(),
	triggerFailClosed func(error, bool),
) {
	guardInterval := at.lockPinGuardInterval
	if guardInterval <= 0 {
		guardInterval = penlockrt.DefaultLockPinGuardInterval
	}
	syncInterval := at.syncInterval
	if syncInterval <= 0 {
		syncInterval = mobilePenLockSyncInterval
	}
	autoResignInterval := at.autoResignInterval
	if autoResignInterval <= 0 {
		autoResignInterval = mobilePenLockAutoResignInterval
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Loop 1: Continuous fail-closed Layer 1 lock-pin guard.
	go func() {
		defer wg.Done()
		err := at.penLockMgr.RunLockPinGuard(at.penLockCtx, tkaClient, guardInterval, lockPinCloseFn)
		if err != nil && at.penLockCtx.Err() == nil {
			triggerFailClosed(err, false)
		}
	}()

	// Loop 2: Periodic Layer 2 control sync, WG :41645 revlog gossip pull, and
	// guarded hourly autoResign for active Owner signing keys.
	go func() {
		defer wg.Done()
		syncOnce := func() {
			sctx, scancel := context.WithTimeout(at.penLockCtx, 20*time.Second)
			defer scancel()
			if hc, closeIdle, herr := at.newPenHTTPClient(meta); herr == nil {
				_, _ = at.penLockMgr.SyncFromControl(sctx, hc, at.zone)
				closeIdle()
				at.sniFilter.PurgeInvalidVerifiedFlows()
			}
			if dialWG, derr := at.newPenWGDialer(); derr == nil {
				if st := at.getStatus(); st != nil {
					if pin, _, rev, serr := at.penLockMgr.Snapshots(); serr == nil {
						if ips := activeVerifiedServerPeerIPs(st, pin, rev); len(ips) > 0 {
							release := at.allowRevLogPeerIPs(st, ips)
							_, _ = at.penLockMgr.PullRevLogsFromServers(sctx, dialWG, ips)
							release()
							at.sniFilter.PurgeInvalidVerifiedFlows()
						}
					}
				}
			}
			c.refreshPenLockSummaryAndMeta(at, tkaClient)
		}

		autoResignOnce := func() {
			if at.store == nil {
				return
			}
			_, snap, _, err := at.penLockMgr.Snapshots()
			if err != nil {
				return
			}
			_, edPriv, err := penlockrt.ReadNetworkLockKeyFromStateStore(at.store)
			if err != nil {
				return
			}
			defer clear(edPriv)
			var keyID [penlock.PubKeySize]byte
			copy(keyID[:], edPriv.Public().(ed25519.PublicKey))
			if _, active := snap.ActiveKeyIDs[keyID]; !active || snap.PermanentlyRemovedKeyIDs[keyID] {
				return
			}
			hc, closeIdle, herr := at.newPenHTTPClient(meta)
			if herr != nil {
				return
			}
			defer closeIdle()
			dialWG, derr := at.newPenWGDialer()
			if derr != nil {
				return
			}
			rctx, rcancel := context.WithTimeout(at.penLockCtx, 30*time.Second)
			defer rcancel()
			pullFn := func(pctx context.Context) error {
				st := at.getStatus()
				if st == nil {
					return errors.New("tunnel netmap status unavailable")
				}
				pin, _, rev, serr := at.penLockMgr.Snapshots()
				if serr != nil {
					return serr
				}
				ips := activeVerifiedServerPeerIPs(st, pin, rev)
				if len(ips) == 0 {
					return nil
				}
				release := at.allowRevLogPeerIPs(st, ips)
				_, perr := at.penLockMgr.PullRevLogsFromServers(pctx, dialWG, ips)
				release()
				at.sniFilter.PurgeInvalidVerifiedFlows()
				return perr
			}
			pushFn := func(pctx context.Context, up penlockrt.StateUploadPayload) error {
				return penlockrt.PushStateToControl(pctx, hc, at.zone, up)
			}
			if _, rerr := at.penLockMgr.RunAutoResign(rctx, edPriv, pullFn, pushFn); rerr == nil {
				c.refreshPenLockSummaryAndMeta(at, tkaClient)
			}
		}

		syncOnce()
		syncTicker := time.NewTicker(syncInterval)
		defer syncTicker.Stop()
		resignTicker := time.NewTicker(autoResignInterval)
		defer resignTicker.Stop()
		for {
			select {
			case <-at.penLockCtx.Done():
				return
			case <-syncTicker.C:
				syncOnce()
			case <-resignTicker.C:
				autoResignOnce()
			}
		}
	}()

	wg.Wait()
}

func (c *Controller) refreshPenLockSummaryAndMeta(at *activeTunnel, tkaClient penlockrt.LocalTKAClient) {
	if at == nil || at.penLockMgr == nil || at.lockViolated.Load() {
		return
	}
	if at.penLockCtx != nil && at.penLockCtx.Err() != nil {
		return
	}
	var tkaSt *ipnstate.TailnetLockStatus
	if tkaClient != nil {
		qctx, qcancel := context.WithTimeout(at.penLockCtx, 5*time.Second)
		tkaSt, _ = tkaClient.TailnetLockStatus(qctx)
		qcancel()
	}
	full := computePenLockStatus(
		at.zone,
		at.penLockMgr,
		at.store,
		tkaSt,
		at.getStatus(),
		at.penLockGatePending.Load(),
		false,
		"",
		at.now().Unix(),
	)
	summary := &PenLockSummary{
		Locked:             full.Locked,
		State:              full.State,
		SASNumeric:         full.SASNumeric,
		SASWords:           full.SASWords,
		IsOwnerSigner:      full.IsOwnerSigner,
		Warnings:           slices.Clone(full.Warnings),
		ReviveRequired:     full.ReviveRequired,
		EarliestExpiryUnix: full.EarliestExpiryUnix,
	}
	if at.penDir != "" {
		persistAdvisoryPenMeta(at.penDir, full.Locked, full.IsOwnerSigner, full.EarliestExpiryUnix)
	}
	at.setPenLockSummary(c, summary)
}

func persistAdvisoryPenMeta(dir string, locked, isOwner bool, earliestExpiry int64) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	m, err := loadPenMeta(dir)
	if err != nil || m == nil {
		return
	}
	if m.PenLock == locked && m.PenLockIsOwner == isOwner && m.PenLockEarliestExpiryUnix == earliestExpiry {
		return
	}
	m.PenLock = locked
	m.PenLockIsOwner = isOwner
	m.PenLockEarliestExpiryUnix = earliestExpiry
	_ = savePenMeta(dir, m)
}

func (c *Controller) stopTunnelOnLockViolationAndWipe(at *activeTunnel, err error, wipeForTamper bool) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	errMsg := penlockrt.ErrLockPinViolation.Error()
	if err != nil {
		errMsg = err.Error()
	}
	errStat := TunnelStatus{
		State:  "error",
		Zone:   at.zone,
		Portal: at.portal,
		Error:  errMsg,
		PenLock: &PenLockSummary{
			Locked:   true,
			State:    "error",
			Warnings: []string{errMsg},
		},
	}

	c.mu.Lock()
	stillActive := c.active == at
	c.mu.Unlock()
	if stillActive {
		c.stopTunnelLockedWithStatus(errStat)
		if wipeForTamper && at != nil && at.penDir != "" {
			wipeNonTamperPenFiles(at.penDir)
		}
	}
}

func writeTamperBlobAndWipeNonTamper(store *EncryptedStateStore, dir, reason string) {
	msg := strings.TrimSpace(reason)
	if msg == "" {
		msg = "pen lock verification failed"
	}
	if store != nil {
		_ = store.WritePenLockBlob(PenLockBlobTamper, []byte(msg))
		_ = store.DeletePenLockBlob(PenLockBlobState)
		_ = store.DeletePenLockBlob(PenLockBlobPendingJoin)
		_ = store.DeletePenLockBlob(PenLockBlobMemberPriv)
	}
	if dir != "" {
		wipeNonTamperPenFiles(dir)
	}
}

func wipeNonTamperPenFiles(dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	_ = os.Remove(filepath.Join(dir, encryptedStoreFilename))
	_ = os.Remove(filepath.Join(dir, encryptedAuthKeyFile))
	_ = os.RemoveAll(filepath.Join(dir, "profile-data"))
	_ = os.RemoveAll(filepath.Join(dir, "tka-profiles"))
	for _, kind := range []string{PenLockBlobState, PenLockBlobPendingJoin, PenLockBlobMemberPriv} {
		_ = os.Remove(filepath.Join(dir, "penlock."+kind+".enc"))
	}
	if matches, gerr := filepath.Glob(filepath.Join(dir, ".hogman-tmp-*")); gerr == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}
	_ = penlockrt.WipePenLockState(dir)
	penlockrt.RemovePendingPenLockInit(dir)
}

func verifyMobileUnlockedTKAStatus(ctx context.Context, lc penlockrt.LocalTKAClient) error {
	if lc == nil {
		return errors.New("could not verify Tailnet Lock status (refusing to start unlocked): nil local TKA client")
	}
	var (
		tkaSt *ipnstate.TailnetLockStatus
		terr  error
	)
	for attempt := range 5 {
		qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
		tkaSt, terr = lc.TailnetLockStatus(qctx)
		qcancel()
		if terr == nil && tkaSt != nil {
			break
		}
		if attempt+1 < 5 {
			t := time.NewTimer(500 * time.Millisecond)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
		}
	}
	if terr != nil || tkaSt == nil {
		if terr == nil {
			terr = errors.New("nil TailnetLockStatus")
		}
		return fmt.Errorf("could not verify Tailnet Lock status (refusing to start unlocked): %w", terr)
	}
	if tkaSt.Enabled {
		return errors.New("pen has Pen Lock enabled, but this device has no verified local Pen Lock pin")
	}
	return nil
}

// verifySigCredentialAgainstAuthority cryptographically verifies that sigCred
// is a valid Layer 1 tka.SigCredential wrapping expectedMemberPub and signed by
// a currently active, non-removed authority key in snap.
func verifySigCredentialAgainstAuthority(snap verify.AuthoritySnapshot, sigCred tka.NodeKeySignature, expectedMemberPub ed25519.PublicKey) error {
	if sigCred.SigKind != tka.SigCredential {
		return fmt.Errorf("unexpected SigKind %v, want SigCredential", sigCred.SigKind)
	}
	if sigCred.Nested != nil || len(sigCred.Pubkey) != 0 {
		return errors.New("SigCredential must not carry nested signature or node pubkey")
	}
	if !bytes.Equal(sigCred.WrappingPubkey, expectedMemberPub) {
		return errors.New("SigCredential WrappingPubkey does not match local member_pubkey")
	}
	if len(sigCred.KeyID) != penlock.PubKeySize {
		return errors.New("SigCredential has invalid KeyID length")
	}
	var kid [penlock.PubKeySize]byte
	copy(kid[:], sigCred.KeyID)
	signerPub, err := snap.ActiveKey(kid)
	if err != nil {
		return fmt.Errorf("SigCredential signer key not active: %w", err)
	}
	sigHash := sigCred.SigHash()
	if !ed25519.Verify(signerPub, sigHash[:], sigCred.Signature) {
		return penlock.ErrInvalidSignature
	}
	return nil
}

// allowRevLogPeerIPs opens a temporary, ref-counted OutboundSNIFilter TCP
// :41645 lease scoped strictly to the verified (IPv4 -> NodePubKey) server
// peers in ips for the duration of one revlog gossip RPC.
func (at *activeTunnel) allowRevLogPeerIPs(st *ipnstate.Status, ips []netip.Addr) func() {
	if at == nil || at.sniFilter == nil || st == nil || len(ips) == 0 {
		return func() {}
	}
	verifiedAll, err := peerstatus.VerifiedPeerMap(st)
	if err != nil || len(verifiedAll) == 0 {
		return func() {}
	}
	targets := make(map[netip.Addr][penlock.PubKeySize]byte, len(ips))
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		if pub, ok := verifiedAll[ip]; ok && !pub.IsZero() {
			targets[ip] = penlock.NodePublicBytes(pub)
		}
	}
	return at.sniFilter.AllowRevLogTargets(targets)
}

// activeVerifiedServerPeerIPs derives server-peer IPv4 addresses for direct WG
// :41645 revlog gossip strictly from locally verified, non-revoked server
// DeviceAttestations resolved via UniquePeerIPForNodeKey, unioned with
// verified non-revoked tag:server peers.
func activeVerifiedServerPeerIPs(st *ipnstate.Status, pin *penlockrt.PinState, rev verify.RevocationState) []netip.Addr {
	if st == nil {
		return nil
	}
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	addIP := func(ip netip.Addr) {
		u := ip.Unmap()
		if !isMeshCGNATIPv4(u) || u == peerstatus.PenCoreIPv4 || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}
	if pin != nil {
		var corePub [penlock.PubKeySize]byte
		if b, err := hex.DecodeString(pin.CoreNodePubKey); err == nil && len(b) == penlock.PubKeySize {
			copy(corePub[:], b)
		}
		for _, b64 := range pin.DeviceAttestations {
			raw, derr := base64.StdEncoding.DecodeString(b64)
			if derr != nil {
				continue
			}
			att, aerr := penlock.DecodeDeviceAttestation(raw)
			if aerr != nil || att.Kind != penlock.KindServer || len(att.NodePubKey) != penlock.PubKeySize {
				continue
			}
			var nk [penlock.PubKeySize]byte
			copy(nk[:], att.NodePubKey)
			if corePub != ([penlock.PubKeySize]byte{}) && nk == corePub {
				continue
			}
			if rev.IsNodePubKeyRevoked(nk) || rev.IsMemberPermanentlyRevoked(att.MemberID) {
				continue
			}
			if ip, uerr := peerstatus.UniquePeerIPForNodeKey(st, nk); uerr == nil {
				addIP(ip)
			}
		}
	}
	for _, p := range st.Peer {
		if p == nil || p.Expired || p.PublicKey.IsZero() {
			continue
		}
		if !peerstatus.PeerHasTag(p, "tag:server") {
			continue
		}
		nk := penlock.NodePublicBytes(p.PublicKey)
		if rev.IsNodePubKeyRevoked(nk) {
			continue
		}
		if ip, uerr := peerstatus.UniquePeerIPForNodeKey(st, nk); uerr == nil {
			addIP(ip)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// readSelfNodePublicFromStateStore extracts the persisted WireGuard self
// NodePublic from an ipn.StateStore so offline Pen Lock status can still compute
// the local device SAS when no tunnel is running.
func readSelfNodePublicFromStateStore(st *EncryptedStateStore) (key.NodePublic, bool) {
	if st == nil {
		return key.NodePublic{}, false
	}
	tryProfile := func(profKey ipn.StateKey) (key.NodePublic, bool) {
		k := ipn.StateKey(strings.TrimSpace(string(profKey)))
		if k == "" {
			return key.NodePublic{}, false
		}
		raw, err := st.ReadState(k)
		if errors.Is(err, ipn.ErrStateNotExist) && !strings.HasPrefix(string(k), "profile-") {
			raw, err = st.ReadState(ipn.StateKey("profile-" + string(k)))
		}
		if err != nil || len(bytes.TrimSpace(raw)) == 0 {
			return key.NodePublic{}, false
		}
		defer clear(raw)
		var env struct {
			Config *struct {
				PrivateNodeKey key.NodePrivate `json:"PrivateNodeKey"`
			} `json:"Config"`
		}
		if err := json.Unmarshal(raw, &env); err != nil || env.Config == nil || env.Config.PrivateNodeKey.IsZero() {
			return key.NodePublic{}, false
		}
		pub := env.Config.PrivateNodeKey.Public()
		env.Config.PrivateNodeKey = key.NodePrivate{}
		return pub, !pub.IsZero()
	}

	for _, ptrKey := range []ipn.StateKey{ipn.CurrentProfileStateKey, ipn.ServerModeStartKey} {
		rawPtr, err := st.ReadState(ptrKey)
		if err != nil {
			continue
		}
		if pub, ok := tryProfile(ipn.StateKey(rawPtr)); ok {
			return pub, true
		}
	}
	if rawProfiles, err := st.ReadState(ipn.KnownProfilesStateKey); err == nil && len(bytes.TrimSpace(rawProfiles)) > 0 {
		var known map[ipn.ProfileID]ipn.LoginProfile
		if json.Unmarshal(rawProfiles, &known) == nil && len(known) == 1 {
			for _, lp := range known {
				if pub, ok := tryProfile(lp.Key); ok {
					return pub, true
				}
			}
		}
	}
	return key.NodePublic{}, false
}

// earliestActiveExpiryUnix returns the minimum non-zero ExpiresAt across all
// non-revoked cached DeviceAttestations, MemberDelegations, and non-tombstone
// SiteAttestations so inactive pens can surface renewal-due and >180d revival
// prompts from PenMeta without opening EncryptedStateStore.
func earliestActiveExpiryUnix(pin *penlockrt.PinState, rev verify.RevocationState) int64 {
	if pin == nil {
		return 0
	}
	var earliest int64
	consider := func(exp int64) {
		if exp <= 0 {
			return
		}
		if earliest == 0 || exp < earliest {
			earliest = exp
		}
	}
	for _, b64 := range pin.DeviceAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		att, err := penlock.DecodeDeviceAttestation(raw)
		if err != nil || len(att.NodePubKey) != penlock.PubKeySize {
			continue
		}
		var nk [penlock.PubKeySize]byte
		copy(nk[:], att.NodePubKey)
		if rev.IsMemberPermanentlyRevoked(att.MemberID) || rev.IsNodePubKeyRevoked(nk) {
			continue
		}
		consider(att.ExpiresAt)
	}
	for _, b64 := range pin.MemberDelegations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		del, err := penlock.DecodeMemberDelegation(raw)
		if err != nil || len(del.MemberPubKey) != penlock.PubKeySize {
			continue
		}
		var mp [penlock.PubKeySize]byte
		copy(mp[:], del.MemberPubKey)
		if rev.IsMemberPermanentlyRevoked(del.MemberID) || rev.IsMemberPubKeyRevoked(mp) {
			continue
		}
		consider(del.ExpiresAt)
	}
	for _, b64 := range pin.SiteAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		sa, err := penlock.DecodeSiteAttestation(raw)
		if err != nil || len(sa.NodePubKey) != penlock.PubKeySize {
			continue
		}
		var nk [penlock.PubKeySize]byte
		copy(nk[:], sa.NodePubKey)
		if rev.IsMemberPermanentlyRevoked(sa.MemberID) ||
			rev.IsSiteRevoked(sa.FQDN, sa.SiteSeq) ||
			rev.IsNodePubKeyRevoked(nk) ||
			pin.MinObservedSiteSeq[sa.FQDN] > sa.SiteSeq {
			continue
		}
		consider(sa.ExpiresAt)
	}
	for _, b64 := range pin.PortShareAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		ps, err := penlock.DecodePortShareAttestation(raw)
		if err != nil || len(ps.NodePubKey) != penlock.PubKeySize {
			continue
		}
		if len(ps.Delegation) == 0 {
			signerHex := hex.EncodeToString(ps.SignerKeyID)
			if pin.PermanentlyRemovedKeyIDs[signerHex] {
				continue
			}
			if _, active := pin.ActiveKeys[signerHex]; !active {
				continue
			}
		} else {
			var mp [penlock.PubKeySize]byte
			copy(mp[:], ps.SignerKeyID)
			if rev.IsMemberPubKeyRevoked(mp) {
				continue
			}
			del, derr := penlock.DecodeMemberDelegation(ps.Delegation)
			if derr != nil {
				continue
			}
			ownerHex := hex.EncodeToString(del.SignerKeyID)
			if pin.PermanentlyRemovedKeyIDs[ownerHex] {
				continue
			}
			if _, active := pin.ActiveKeys[ownerHex]; !active {
				continue
			}
		}
		var nk [penlock.PubKeySize]byte
		copy(nk[:], ps.NodePubKey)
		key := ps.CanonicalKey()
		if rev.IsMemberPermanentlyRevoked(ps.MemberID) ||
			rev.IsPortShareRevoked(key, ps.ShareSeq) ||
			rev.IsNodePubKeyRevoked(nk) ||
			(ps.SubPenSlug != "" && rev.IsSubPenDeleted(ps.SubPenSlug)) ||
			pin.MinObservedPortShareSeq[key] > ps.ShareSeq {
			continue
		}
		consider(ps.ExpiresAt)
	}
	return earliest
}
