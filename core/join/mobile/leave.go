package mobile

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/galderwood/hogman/core/join/internal/penapi"
)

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
		return c.stopZoneAndRemoveDir(zone, dir)
	} else if !force && (at == nil || at.zone != zone || !stat.NeedsLogin) {
		// Mirror desktop leave: if the pen server authoritatively reports 410
		// deleted, clean local removal is safe without typed force confirmation.
		if meta, merr := loadPenMeta(dir); merr == nil && meta.LoginServer != "" {
			st := probePenStatusFn(meta.LoginServer, "", meta.ControlCA, 4*time.Second)
			switch st.Kind {
			case penapi.PenStatusDeleted:
				return c.stopZoneAndRemoveDir(zone, dir)
			case penapi.PenStatusSleeping:
				return fmt.Errorf("%s is currently asleep; confirm force leave by typing %s to remove it from this device", zone, zone)
			}
		}
		return fmt.Errorf("connect to %s first so this device can be removed cleanly, or confirm force leave by typing %s", zone, zone)
	}

	return c.stopZoneAndRemoveDir(zone, dir)
}

func (c *Controller) stopZoneAndRemoveDir(zone, dir string) error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	c.mu.Lock()
	activeSameZone := c.active != nil && c.active.zone == zone
	c.mu.Unlock()
	if activeSameZone {
		c.stopTunnelLocked()
	}
	return os.RemoveAll(dir)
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
	hc := &http.Client{Timeout: 8 * time.Second, Transport: tr}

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
