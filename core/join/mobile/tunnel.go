package mobile

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"tailscale.com/control/controlclient"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	tsdns "tailscale.com/net/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tsd"
	"tailscale.com/types/logid"
	"tailscale.com/util/eventbus"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/router"

	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

// StartTunnel activates the split-tunnel engine for zone. If another pen tunnel
// is already running, it is stopped cleanly first.
func (c *Controller) StartTunnel(dataDir string, stateKey []byte, zone string, mtu int, upstreamDNS []netip.Addr, cb TunnelCallbacks) error {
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
	if mtu <= 0 {
		mtu = DefaultTunnelMTU
	}
	if mtu < MinTunnelMTU || mtu > MaxTunnelMTU {
		return fmt.Errorf("mtu must be between %d and %d (got %d)", MinTunnelMTU, MaxTunnelMTU, mtu)
	}

	// Tune Go GC aggressively on iOS to stay well below the 50 MB Jetsam ceiling.
	if runtime.GOOS == "ios" {
		debug.SetMemoryLimit(iosMemoryLimit)
		debug.SetGCPercent(iosGCPercent)
	}
	// Android and iOS app sandboxes leave HOME, XDG_CACHE_HOME, and TMPDIR unset
	// (with cwd="/"), which causes Tailscale's logpolicy to panic when probing
	// for a writable state directory. Point them inside the app's private dataDir.
	if runtime.GOOS == "android" || runtime.GOOS == "ios" {
		runtimeDir := filepath.Join(dataDir, "runtime")
		if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
			return fmt.Errorf("create runtime dir: %w", err)
		}
		for _, k := range []string{"TS_LOGS_DIR", "TMPDIR", "XDG_CACHE_HOME", "HOME"} {
			if os.Getenv(k) == "" {
				_ = os.Setenv(k, runtimeDir)
			}
		}
	}

	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	c.stopTunnelLocked()

	dir := penDirPath(dataDir, zone)
	meta, err := loadPenMeta(dir)
	if err != nil {
		return fmt.Errorf("pen %s is not enrolled: %w", zone, err)
	}

	var extraCAs *x509.CertPool
	if allowCustomControlCA && meta.ControlCA != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(meta.ControlCA)) {
			return errors.New("stored control CA is invalid PEM")
		}
		extraCAs = pool
	}

	var (
		committed     bool
		encStore      *EncryptedStateStore
		bus           *eventbus.Bus
		netMon        *netmon.Monitor
		swappable     *SwappableTUN
		eng           wgengine.Engine
		dnsStub       *SplitDNSStub
		sniFilter     *OutboundSNIFilter
		lb            *ipnlocal.LocalBackend
		cancel        context.CancelFunc
		penLockCancel context.CancelFunc
	)
	defer func() {
		if committed {
			return
		}
		if penLockCancel != nil {
			penLockCancel()
		}
		if cancel != nil {
			cancel()
		}
		if dnsStub != nil {
			dnsStub.Close()
		}
		if sniFilter != nil {
			sniFilter.Close()
		}
		if lb != nil {
			lb.Shutdown()
		}
		if eng != nil {
			eng.Close()
		}
		if swappable != nil {
			_ = swappable.Close()
		}
		if netMon != nil {
			_ = netMon.Close()
		}
		if bus != nil {
			bus.Close()
		}
		if encStore != nil {
			encStore.Close()
		}
		registerPlatformProtectFunc(nil)
	}()

	encStore, err = NewEncryptedStateStore(dir, zone, stateKey)
	if err != nil {
		return err
	}

	// Fail closed immediately if a prior Pen Lock tamper/pin mismatch latched
	// an encrypted tamper blob — never boot an impacted pen unlocked.
	if tamperRaw, terr := encStore.ReadPenLockBlob(PenLockBlobTamper); terr == nil {
		reason := strings.TrimSpace(string(tamperRaw))
		clear(tamperRaw)
		if reason == "" {
			reason = "Pen Lock verification failed; re-enroll to recover"
		}
		return newCodedError("pen_lock_tampered", fmt.Sprintf("pen lock tampered: %s", reason))
	} else if !errors.Is(terr, os.ErrNotExist) {
		return newCodedError("pen_lock_tampered", fmt.Sprintf("pen lock tamper state unreadable: %v", terr))
	}

	maxPinBytes, maxRespBytes := mobilePenLockCaps(runtime.GOOS)
	penLockMgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, maxPinBytes), c.now)
	if err != nil {
		return fmt.Errorf("pen lock state: %w", err)
	}
	penLockMgr.MaxStateResponseBytes = maxRespBytes

	hasPendingJoin := false
	if pendingRaw, perr := encStore.ReadPenLockBlob(PenLockBlobPendingJoin); perr == nil {
		clear(pendingRaw)
		hasPendingJoin = true
	} else if !errors.Is(perr, os.ErrNotExist) {
		return fmt.Errorf("pen lock pending join state: %w", perr)
	}
	// H1: Never degrade an enrolled Pen Lock pen to unlocked if penlock.state.enc
	// was deleted or lost out-of-band without a pending join staged.
	if meta.PenLock && !penLockMgr.IsLocked() && !hasPendingJoin {
		return newCodedError("pen_lock_tampered", "pen lock pin state missing for locked pen; re-enroll to recover")
	}

	authPath := filepath.Join(dir, encryptedAuthKeyFile)
	authKey := ""
	if rawKey, err := loadEncryptedSecret(authPath, stateKey, []byte("hogman-authkey:"+zone)); err == nil {
		authKey = strings.TrimSpace(string(rawKey))
		clear(rawKey)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("load pending enrollment key: %w", err)
	}

	registerPlatformProtectFunc(cb.ProtectFD)

	sys := tsd.NewSystem()
	sys.ExtraRootCAs = extraCAs
	bus = sys.Bus.Get()
	netMon, err = netmon.New(bus, noopLogf)
	if err != nil {
		return fmt.Errorf("netmon: %w", err)
	}

	dialer := &tsdial.Dialer{Logf: noopLogf}
	dialer.SetBus(bus)

	swappable = NewSwappableTUN(mtu)
	fakeRouter := router.NewFake(noopLogf)
	noopDNS, err := tsdns.NewNoopManager()
	if err != nil {
		return fmt.Errorf("dns manager: %w", err)
	}

	eng, err = wgengine.NewUserspaceEngine(noopLogf, wgengine.Config{
		Tun:           swappable,
		Router:        fakeRouter,
		DNS:           noopDNS,
		EventBus:      bus,
		NetMon:        netMon,
		Dialer:        dialer,
		SetSubsystem:  sys.Set,
		ControlKnobs:  sys.ControlKnobs(),
		HealthTracker: sys.HealthTracker.Get(),
		ExtraRootCAs:  extraCAs,
		Metrics:       sys.UserMetricsRegistry(),
	})
	if err != nil {
		return fmt.Errorf("wgengine: %w", err)
	}
	sys.Set(eng)
	sys.Set(encStore)

	dnsStub = NewSplitDNSStub(zone, cb.ProtectFD)
	dnsStub.SetMTU(mtu)
	if u, err := url.Parse(meta.LoginServer); err == nil && u.Hostname() != "" {
		dnsStub.SetLoginHost(u.Hostname())
	}
	if len(upstreamDNS) == 0 {
		upstreamDNS = systemUpstreamDNS()
	}
	dnsStub.UpdateUpstream(upstreamDNS)

	at := &activeTunnel{
		zone:       zone,
		portal:     meta.Portal,
		penDir:     dir,
		mtu:        mtu,
		bus:        bus,
		swappable:  swappable,
		dnsStub:    dnsStub,
		netMon:     netMon,
		eng:        eng,
		store:      encStore,
		reconfigFn: cb.ReconfigVPN,
		penLockMgr: penLockMgr,
		readyCh:    make(chan struct{}, 1),
	}

	tundev := sys.Tun.Get()
	dnsStub.AttachTunnel(tundev)
	sniFilter = NewOutboundSNIFilter(zone)
	sniFilter.AttachTunnel(tundev)
	at.sniFilter = sniFilter

	// Arm Pen Lock fail-closed DNS & SNI gates BEFORE tundev.Start() for ALL
	// pens (locked, pending-join, and unlocked) so zero outbound traffic can
	// leak before CheckLockPin / VerifyNonFirstGenesisPin /
	// verifyMobileUnlockedTKAStatus completes.
	dnsStub.SetPenLock(penLockMgr, func() (bool, bool) {
		return at.penLockLocked.Load(), at.penLockGatePending.Load()
	})
	at.penLockLocked.Store(penLockMgr.IsLocked())
	at.penLockGatePending.Store(true)
	// Pass zero coreNodePub pre-gate so zero packets (not even 100.64.0.1:443
	// or :41645) can escape before verification completes.
	sniFilter.SetLockState(penLockMgr, penLockMgr.IsLocked(), true, [penlock.PubKeySize]byte{})
	if penLockMgr.IsLocked() || hasPendingJoin {
		at.penLockSummary = &PenLockSummary{
			Locked: penLockMgr.IsLocked(),
			State:  "syncing",
		}
	}
	tundev.Start()

	privLogID, err := logid.NewPrivateID()
	if err != nil {
		return fmt.Errorf("logid: %w", err)
	}
	lb, err = ipnlocal.NewLocalBackend(noopLogf, privLogID.Public(), sys, controlclient.LoginDefault|controlclient.LocalBackendStartKeyOSNeutral)
	if err != nil {
		return fmt.Errorf("local backend: %w", err)
	}
	lb.SetVarRoot(dir)

	prefs := ipn.NewPrefs()
	prefs.Hostname = meta.Hostname
	prefs.WantRunning = true
	prefs.ControlURL = meta.LoginServer
	prefs.CorpDNS = false
	prefs.RouteAll = false

	if err := lb.Start(ipn.Options{
		UpdatePrefs: prefs,
		AuthKey:     authKey,
	}); err != nil {
		return fmt.Errorf("start backend: %w", err)
	}

	ctx, tunCancel := context.WithCancel(context.Background())
	cancel = tunCancel
	plCtx, plCancel := context.WithCancel(context.Background())
	penLockCancel = plCancel
	if authKey != "" && lb.State() == ipn.NeedsLogin {
		if err := lb.StartLoginInteractive(ctx); err != nil {
			plCancel()
			penLockCancel = nil
			tunCancel()
			cancel = nil
			return fmt.Errorf("start login: %w", err)
		}
	}
	at.ctx = ctx
	at.cancel = tunCancel
	at.done = make(chan struct{})
	at.penLockCtx = plCtx
	at.penLockCancel = plCancel
	at.penLockDone = make(chan struct{})
	at.lb = lb
	at.tkaClient = &localBackendTKAClient{lb: lb}
	committed = true

	c.mu.Lock()
	c.active = at
	c.lastStat = TunnelStatus{
		State:   "connecting",
		Zone:    zone,
		Portal:  meta.Portal,
		PenLock: clonePenLockSummary(at.penLockSummary),
	}
	c.mu.Unlock()

	go c.watchTunnel(at, meta, authKey != "")
	go c.runPenLockWorker(at, meta)
	return nil
}

func (c *Controller) watchTunnel(at *activeTunnel, meta *PenMeta, hadAuthKey bool) {
	defer close(at.done)

	// Freshly enrolled devices start in NeedsLogin while Headscale exchanges the
	// one-time authkey; already-enrolled devices start authorized, so NeedsLogin
	// immediately indicates removal.
	sawStarting := !hadAuthKey
	at.lb.WatchNotifications(at.ctx, ipn.NotifyInitialState, nil, func(n *ipn.Notify) bool {
		if at.ctx.Err() != nil {
			return false
		}
		if n.ErrMessage != nil && *n.ErrMessage != "" {
			if st := probePenStatusFn(meta.LoginServer, "", effectiveControlCA(meta), 3*time.Second); st.Kind == penapi.PenStatusDeleted {
				c.setStatusIfActive(at, TunnelStatus{
					State:      "removed",
					Zone:       at.zone,
					Portal:     at.portal,
					NeedsLogin: true,
					Error:      fmt.Sprintf("%s has been deleted", at.zone),
				})
				return false
			} else if st.Kind == penapi.PenStatusSleeping {
				c.setStatusIfActive(at, TunnelStatus{
					State:  "error",
					Zone:   at.zone,
					Portal: at.portal,
					Error:  fmt.Sprintf("%s is currently asleep", at.zone),
				})
				return false
			}
			c.setStatusIfActive(at, TunnelStatus{
				State:  "error",
				Zone:   at.zone,
				Portal: at.portal,
				Error:  *n.ErrMessage,
			})
			return true
		}
		if n.State != nil {
			switch *n.State {
			case ipn.Starting, ipn.Running:
				sawStarting = true
			case ipn.NeedsLogin:
				if sawStarting {
					c.setStatusIfActive(at, TunnelStatus{
						State:      "removed",
						Zone:       at.zone,
						Portal:     at.portal,
						NeedsLogin: true,
						Error:      peerstatus.ErrDeviceRemoved.Error(),
					})
					return false
				}
			}
		}
		if n.BrowseToURL != nil && *n.BrowseToURL != "" {
			errMsg := peerstatus.ErrDeviceRemoved.Error()
			if hadAuthKey && !sawStarting {
				errMsg = "enrollment key was rejected or expired; create a new device link in your dashboard for " + at.zone
			}
			c.setStatusIfActive(at, TunnelStatus{
				State:      "removed",
				Zone:       at.zone,
				Portal:     at.portal,
				NeedsLogin: true,
				Error:      errMsg,
			})
			return false
		}

		st := at.lb.Status()
		if st == nil {
			return true
		}
		if st.BackendState == "NeedsLogin" && sawStarting {
			c.setStatusIfActive(at, TunnelStatus{
				State:      "removed",
				Zone:       at.zone,
				Portal:     at.portal,
				NeedsLogin: true,
				Error:      peerstatus.ErrDeviceRemoved.Error(),
			})
			return false
		}
		if st.BackendState != "Running" {
			return true
		}

		// Delete pending one-time authkey as soon as Headscale enrollment succeeds.
		_ = os.Remove(filepath.Join(at.penDir, encryptedAuthKeyFile))

		// Enforce personal-device role even for legacy unmarked keys: personal
		// devices are always user-owned and untagged, so reject any tagged Self
		// node (e.g. tag:server, tag:infra), expire it on Headscale via Logout,
		// tear down the tunnel, and wipe local pen state so reconnect cannot
		// re-register the node.
		if selfHasDisallowedTags(st.Self) {
			errMsg := "that is a server or tagged key; mobile devices join as personal devices only"
			if at.lb != nil {
				logoutCtx, cancel := context.WithTimeout(at.ctx, 5*time.Second)
				_ = at.lb.Logout(logoutCtx, ipnauth.Self)
				cancel()
			}
			c.setStatusIfActive(at, TunnelStatus{
				State:  "error",
				Zone:   at.zone,
				Portal: at.portal,
				Error:  errMsg,
			})
			go c.purgeRejectedPen(at, errMsg)
			return false
		}

		plan := ComputeTunnelPlan(st, meta.DNSServer)
		if !plan.SelfIPv4.IsValid() {
			return true
		}

		reconfig := TunnelReconfig{
			Zone:       at.zone,
			SelfIPv4:   plan.SelfIPv4.String(),
			DNSIP:      addrString(plan.PenDNS),
			DNSStubIP:  SplitDNSStubIP.String(),
			MTU:        at.mtu,
			PeerRoutes: plan.PeerRoutes,
		}

		at.mu.Lock()
		changed := !reconfigEqual(at.lastReconfig, reconfig)
		confirmed := at.routesConfirmed
		at.mu.Unlock()

		if at.sniFilter != nil {
			at.sniFilter.UpdatePen(at.zone, plan.PenDNS, plan.VerifiedPeers)
			at.sniFilter.PurgeInvalidVerifiedFlows()
		}

		if changed {
			// Fail closed while OS VPN routes are being applied or updated.
			confirmed = false
			at.dnsStub.UpdatePen(plan.SelfIPv4, plan.PenDNS, plan.VerifiedPeers, false)
			if at.reconfigFn != nil {
				fd := at.reconfigFn(reconfig)
				switch {
				case fd >= 0:
					if err := at.swappable.AttachFD(fd); err != nil {
						at.mu.Lock()
						at.routesConfirmed = false
						at.mu.Unlock()
						c.setStatusIfActive(at, TunnelStatus{
							State:  "error",
							Zone:   at.zone,
							Portal: at.portal,
							Error:  fmt.Sprintf("attach TUN fd: %v", err),
						})
						return false
					}
					confirmed = true
				case fd == -1:
					confirmed = true
				default:
					at.mu.Lock()
					at.routesConfirmed = false
					at.mu.Unlock()
					c.setStatusIfActive(at, TunnelStatus{
						State:  "error",
						Zone:   at.zone,
						Portal: at.portal,
						Error:  "platform VPN configuration failed",
					})
					return false
				}
			} else {
				confirmed = true
			}
		}

		at.mu.Lock()
		if changed {
			at.lastReconfig = reconfig
		}
		at.penDNS = plan.PenDNS
		at.selfIPv4 = plan.SelfIPv4
		at.routesConfirmed = confirmed
		at.mu.Unlock()

		at.dnsStub.UpdatePen(plan.SelfIPv4, plan.PenDNS, plan.VerifiedPeers, confirmed)
		if confirmed && at.readyCh != nil {
			select {
			case at.readyCh <- struct{}{}:
			default:
			}
		}

		c.setStatusIfActive(at, TunnelStatus{
			State:      "connected",
			Zone:       at.zone,
			Portal:     at.portal,
			SelfIPv4:   reconfig.SelfIPv4,
			DNSIP:      reconfig.DNSIP,
			PeerRoutes: plan.PeerRoutes,
		})
		return true
	})
}

func (c *Controller) setStatusIfActive(at *activeTunnel, st TunnelStatus) {
	if at == nil || at.lockViolated.Load() {
		return
	}
	if st.PenLock == nil {
		st.PenLock = at.getPenLockSummary()
	}
	c.mu.Lock()
	if c.active == at && !at.lockViolated.Load() {
		c.lastStat = st
	}
	c.mu.Unlock()
}

func selfHasDisallowedTags(self *ipnstate.PeerStatus) bool {
	return self != nil && self.Tags != nil && self.Tags.Len() > 0
}

// purgeRejectedPen tears down a tunnel rejected for carrying server/node tags,
// preserves the error status so the platform VPN tears down cleanly, and wipes
// the pen directory (encrypted state + profile-data) under lifecycleMu so the
// next connect cannot re-register the node.
func (c *Controller) purgeRejectedPen(at *activeTunnel, errMsg string) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	c.mu.Lock()
	stillActive := c.active == at
	c.mu.Unlock()
	if stillActive {
		c.stopTunnelLockedWithStatus(TunnelStatus{
			State:  "error",
			Zone:   at.zone,
			Portal: at.portal,
			Error:  errMsg,
		})
	}

	c.mu.Lock()
	samePenActive := c.active != nil && c.active.penDir == at.penDir
	c.mu.Unlock()
	if !samePenActive && at.penDir != "" {
		_ = os.RemoveAll(at.penDir)
	}
}

// UpdateNetwork refreshes the upstream DNS servers used by the mobile
// split-DNS stub and nudges netmon/WireGuard on network link changes.
func (c *Controller) UpdateNetwork(upstreamDNS []netip.Addr, linkChanged bool) {
	c.mu.Lock()
	at := c.active
	c.mu.Unlock()
	if at == nil {
		return
	}
	if len(upstreamDNS) == 0 {
		upstreamDNS = systemUpstreamDNS()
	}
	at.dnsStub.UpdateUpstream(upstreamDNS)
	if linkChanged && at.netMon != nil {
		at.netMon.InjectEvent()
	}
}

// Status returns a snapshot of the active tunnel status.
func (c *Controller) Status() TunnelStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.lastStat
	if len(st.PeerRoutes) > 0 {
		cp := make([]string, len(st.PeerRoutes))
		copy(cp, st.PeerRoutes)
		st.PeerRoutes = cp
	}
	st.PenLock = clonePenLockSummary(st.PenLock)
	return st
}

// StopTunnel tears down the active tunnel (if any) and wipes the in-memory DEK.
func (c *Controller) StopTunnel() {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	c.stopTunnelLocked()
}

func (c *Controller) stopTunnelLocked() {
	c.stopTunnelLockedWithStatus(TunnelStatus{State: "disconnected"})
}

func (c *Controller) stopTunnelLockedWithStatus(finalStat TunnelStatus) {
	c.mu.Lock()
	at := c.active
	c.active = nil
	c.lastStat = finalStat
	c.mu.Unlock()

	if at == nil {
		return
	}
	if at.penLockCancel != nil {
		at.penLockCancel()
	}
	if at.cancel != nil {
		at.cancel()
	}
	if at.dnsStub != nil {
		at.dnsStub.Close()
	}
	if at.sniFilter != nil {
		at.sniFilter.Close()
	}
	deadline := time.NewTimer(6 * time.Second)
	defer deadline.Stop()
	if at.penLockDone != nil {
		select {
		case <-at.penLockDone:
		case <-deadline.C:
		}
	}
	if at.done != nil {
		select {
		case <-at.done:
		case <-deadline.C:
		}
	}
	if at.lb != nil {
		at.lb.Shutdown()
	}
	if at.eng != nil {
		at.eng.Close()
	}
	if at.swappable != nil {
		_ = at.swappable.Close()
	}
	if at.netMon != nil {
		_ = at.netMon.Close()
	}
	if at.bus != nil {
		at.bus.Close()
	}
	if at.store != nil {
		at.store.Close()
	}
	registerPlatformProtectFunc(nil)
}
