package mobile

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

// checkPenLockOwnerGuard inspects local encrypted Pen Lock state (never trusting
// the control server) and fails closed with coded errors "sole_owner_signing_key"
// or "active_owner_signing_key" whenever destroying dir would destroy an active
// Pen Lock Owner signing key or when Pen Lock state cannot be verified.
func (c *Controller) checkPenLockOwnerGuard(dir, zone string, stateKey []byte) error {
	c.mu.Lock()
	at := c.active
	c.mu.Unlock()

	if at != nil && at.zone == zone && at.penLockMgr != nil {
		if !at.penLockMgr.IsLocked() {
			return nil
		}
		return evalOwnerLogoutGuard(at.penLockMgr, at.store, zone)
	}

	if hasInit, err := penlockrt.HasPendingPenLockInit(dir); err != nil || hasInit {
		return newCodedError("sole_owner_signing_key", fmt.Sprintf("this device holds pending Pen Lock Owner init state for %s; confirm force removal to proceed", zone))
	}
	stateBlobPath := filepath.Join(dir, "penlock."+PenLockBlobState+".enc")
	if _, err := os.Stat(stateBlobPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if _, derr := os.Stat(dir); errors.Is(derr, os.ErrNotExist) {
				return nil
			}
			meta, merr := loadPenMeta(dir)
			if merr != nil {
				return newCodedError("sole_owner_signing_key", fmt.Sprintf("cannot verify Pen Lock metadata for %s: %v", zone, merr))
			}
			if meta.PenLock && meta.PenLockIsOwner {
				return newCodedError("sole_owner_signing_key", fmt.Sprintf("Pen Lock state is missing for Owner pen %s; confirm force removal to proceed", zone))
			}
			return nil
		}
		return newCodedError("sole_owner_signing_key", fmt.Sprintf("cannot verify Pen Lock signing key custody for %s: %v", zone, err))
	}
	encStore, err := NewEncryptedStateStore(dir, zone, stateKey)
	if err != nil {
		return newCodedError("sole_owner_signing_key", fmt.Sprintf("cannot open encrypted Pen Lock state for %s: %v", zone, err))
	}
	defer encStore.Close()

	maxPinBytes, _ := mobilePenLockCaps(runtime.GOOS)
	mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, maxPinBytes), nil)
	if err != nil {
		return newCodedError("sole_owner_signing_key", fmt.Sprintf("cannot verify Pen Lock state for %s: %v", zone, err))
	}
	if !mgr.IsLocked() {
		return nil
	}
	return evalOwnerLogoutGuard(mgr, encStore, zone)
}

func evalOwnerLogoutGuard(mgr *penlockrt.Manager, store *EncryptedStateStore, zone string) error {
	if mgr == nil || !mgr.IsLocked() {
		return nil
	}
	_, edPriv, err := penlockrt.ReadNetworkLockKeyFromStateStore(store)
	if err != nil {
		return newCodedError("sole_owner_signing_key", fmt.Sprintf("cannot verify local Pen Lock Owner signing key for %s: %v", zone, err))
	}
	var keyID [penlock.PubKeySize]byte
	copy(keyID[:], edPriv.Public().(ed25519.PublicKey))
	clear(edPriv)

	if errors.Is(mgr.CheckOwnerLogoutGuard(keyID), penlockrt.ErrSoleOwnerSigningKey) {
		return newCodedError("sole_owner_signing_key", fmt.Sprintf("this device holds the sole active Pen Lock Owner signing key for %s; add a second Owner device first or explicitly confirm owner key loss", zone))
	}
	if isActive, _ := mgr.IsActiveAuthorityKey(keyID); isActive {
		return newCodedError("active_owner_signing_key", fmt.Sprintf("this device holds an active Pen Lock Owner signing key for %s; remove this key from another Owner device first or explicitly confirm owner key loss", zone))
	}
	return nil
}

// Leave removes this device from zone. When the tunnel is currently connected
// to zone, it checks sole-owner lockout protection (unless force is true) and
// calls DELETE /api/devices/<self> before removing local state.
func (c *Controller) Leave(dataDir string, stateKey []byte, zone string, force bool) error {
	if err := checkMaxLen("data_dir", dataDir, MaxDataDirBytes); err != nil {
		return err
	}
	if err := validateStateKey(stateKey); err != nil {
		return err
	}
	zone, err := validateZoneName(zone)
	if err != nil {
		return err
	}
	dir := penDirPath(dataDir, zone)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return fmt.Errorf("this device is not in pen %s", zone)
	}

	if !force {
		if err := c.checkPenLockOwnerGuard(dir, zone, stateKey); err != nil {
			return err
		}
	}

	c.mu.Lock()
	at := c.active
	stat := c.lastStat
	c.mu.Unlock()

	if at != nil && at.zone == zone && stat.State == "connected" && !stat.NeedsLogin {
		at.mu.Lock()
		penDNS := at.penDNS
		selfIPv4 := at.selfIPv4
		routesConfirmed := at.routesConfirmed
		at.mu.Unlock()
		tunName, _ := at.swappable.Name()
		checkNeedsLogin := func(_ context.Context) bool {
			if at.lb == nil {
				return false
			}
			st := at.lb.StatusWithoutPeers()
			return st != nil && st.BackendState == "NeedsLogin"
		}
		if err := selfDeleteOverTunnel(zone, selfIPv4, penDNS, tunName, routesConfirmed, force, checkNeedsLogin); err != nil && !force {
			return err
		}
		return c.stopZoneAndRemoveDir(zone, dir, stateKey, force)
	} else if !force && (at == nil || at.zone != zone || !stat.NeedsLogin) {
		// Mirror desktop leave: if the pen server authoritatively reports 410
		// deleted, clean local removal is safe without typed force confirmation.
		if meta, merr := loadPenMeta(dir); merr == nil && meta.LoginServer != "" {
			st := probePenStatusFn(meta.LoginServer, "", effectiveControlCA(meta), 4*time.Second)
			switch st.Kind {
			case penapi.PenStatusDeleted:
				return c.stopZoneAndRemoveDir(zone, dir, stateKey, force)
			case penapi.PenStatusSleeping:
				return fmt.Errorf("%s is currently asleep; confirm force leave by typing %s to remove it from this device", zone, zone)
			}
		}
		return fmt.Errorf("connect to %s first so this device can be removed cleanly, or confirm force leave by typing %s", zone, zone)
	}

	return c.stopZoneAndRemoveDir(zone, dir, stateKey, force)
}

func (c *Controller) stopZoneAndRemoveDir(zone, dir string, stateKey []byte, force bool) error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	if !force {
		if err := c.checkPenLockOwnerGuard(dir, zone, stateKey); err != nil {
			return err
		}
	}

	c.mu.Lock()
	activeSameZone := c.active != nil && c.active.zone == zone
	c.mu.Unlock()
	if activeSameZone {
		c.stopTunnelLocked()
	}
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	unlock, lerr := fsutil.AcquireFileLock(dir, engineLockFilename)
	if lerr != nil {
		return fmt.Errorf("cannot remove pen %s while another process holds its state lock: %w", zone, lerr)
	}
	// Delete all pen files while holding .engine.lock so another process cannot
	// acquire the lock and write new state that gets wiped after unlock.
	var removeErr error
	if err := WipeAllPenLockFiles(dir); err != nil && removeErr == nil {
		removeErr = err
	}
	if entries, rerr := os.ReadDir(dir); rerr == nil {
		for _, entry := range entries {
			if entry.Name() == engineLockFilename {
				continue
			}
			if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) && removeErr == nil {
				removeErr = err
			}
		}
	} else if !errors.Is(rerr, os.ErrNotExist) && removeErr == nil {
		removeErr = rerr
	}
	lockPath := filepath.Join(dir, engineLockFilename)
	_ = os.Remove(lockPath)
	dirRemoved := os.Remove(dir) == nil
	unlock()
	if !dirRemoved {
		_ = os.Remove(lockPath)
		if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) && removeErr == nil {
			removeErr = err
		}
	}
	return removeErr
}

func selfDeleteOverTunnel(zone string, selfIPv4, homeIP netip.Addr, tunName string, routesConfirmed, force bool, checkNeedsLogin func(context.Context) bool) error {
	if !routesConfirmed {
		return errors.New("pen tunnel routes are not confirmed yet")
	}
	if !homeIP.IsValid() || !homeIP.Is4() {
		return errors.New("pen home server IP is not available")
	}
	dialer, err := newTunnelBoundDialer(selfIPv4, tunName, 5*time.Second)
	if err != nil {
		return fmt.Errorf("bind leave request to pen tunnel: %w", err)
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", net.JoinHostPort(homeIP.String(), "443"))
		},
		TLSClientConfig: &tls.Config{
			ServerName: "home." + zone,
			MinVersion: tls.VersionTLS12,
		},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{
		Timeout:   8 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var me penapi.MeView
	if _, err := penapi.HomeAPICtx(ctx, hc, zone, http.MethodGet, "/me", nil, &me); err != nil {
		return fmt.Errorf("could not verify membership on %s: %w", zone, err)
	}
	if !force && isSoleOwnerLastDevice(&me) {
		return fmt.Errorf("you are the sole owner of %s and this is your last personal device; add another owner first, or confirm force leave by typing %s", zone, zone)
	}
	if me.ThisDevice.ID <= 0 {
		return errors.New("pen did not report this device's ID")
	}
	delCtx, delCancel := context.WithTimeout(context.Background(), penapi.SelfDeleteTimeout+penapi.ConfirmDeleteTimeout)
	defer delCancel()
	res := penapi.DeleteSelfDevice(delCtx, hc, zone, me.ThisDevice.ID, checkNeedsLogin)
	switch res.Outcome {
	case penapi.SelfDeleteRemoved:
		return nil
	case penapi.SelfDeleteUnconfirmed:
		return fmt.Errorf("could not confirm removal of this device from %s; try again or confirm force leave by typing %s", zone, zone)
	default:
		if res.Err != nil {
			return fmt.Errorf("could not remove device from %s: %w", zone, res.Err)
		}
		return fmt.Errorf("could not remove device from %s", zone)
	}
}

// isSoleOwnerLastDevice matches desktop leaveRiskFromMe: fails closed when
// IsOwner is nil (older registrar) and requires another live personal device
// distinct from ThisDevice.ID before allowing unforced owner leave.
func isSoleOwnerLastDevice(me *penapi.MeView) bool {
	if me == nil || me.IsOwner == nil {
		return true
	}
	if !*me.IsOwner {
		return false
	}
	if me.Owners != nil && *me.Owners > 1 {
		return false
	}
	for _, d := range me.Devices {
		if d.Kind == "personal" && d.RemovedAt == nil && d.ID != me.ThisDevice.ID {
			return false
		}
	}
	return true
}
