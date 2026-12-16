package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tka"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
	"github.com/galderwood/hogman/core/join/internal/portshare"
	"github.com/galderwood/hogman/core/join/internal/state"
)

const (
	// PendingPenLockJoinFilename stores non-secret pending non-first Pen Lock
	// join bootstrap artifacts until agent.Run verifies genesis_aum_hash and
	// finishes self-signing NKS + DeviceAttestation.
	PendingPenLockJoinFilename = "pending_penlock_join.json"

	// PenLockTamperMarkerFilename is written (0600) whenever a Pen Lock genesis
	// pin mismatch or pre-init tamper is detected so a restarted agent can never
	// fail open into an unlocked state (C2).
	PenLockTamperMarkerFilename = "penlock_tamper.lock"

	// PenLockIPCAddrFilename records the dedicated local-only Pen Lock IPC
	// endpoint ("unix:<path>" or "tcp:127.0.0.1:<port>"), completely isolated
	// from the browser proxy port (spec §5 / M1).
	PenLockIPCAddrFilename = "penlock.addr"

	// PenLockIPCSockFilename is the 0600 Unix domain socket name used on Unix
	// hosts whenever the socket path fits within the OS sun_path ceiling.
	PenLockIPCSockFilename = "penlock.sock"

	maxLocalPenLockRPCBodyBytes   = 64 << 10
	maxLocalPenLockRPCRespBytes   = 2 << 20
	maxPendingPenLockJoinBytes    = 64 << 10
	maxPenLockTamperMarkerBytes   = 4096
	penLockSyncInterval           = 5 * time.Minute
	penLockAutoResignInterval     = 1 * time.Hour
	penLockCoreReadyPollInterval  = 100 * time.Millisecond
	penLockCoreReadyTimeout       = 15 * time.Second
	penLockSelfAttestMaxAttempts  = 5
	penLockSelfAttestInitialWait  = 200 * time.Millisecond
	penLockDeviceTTLSeconds       = int64(180 * 24 * 60 * 60)
	penLockDelegationTTLSeconds   = int64(180 * 24 * 60 * 60)
	penLockSiteTTLSeconds         = int64(180 * 24 * 60 * 60)
	penLockSubPenPolicyTTLSeconds = int64(180 * 24 * 60 * 60)
	maxRPCNonceRetention          = 10 * time.Minute
	maxRPCNonceEntries            = 4096
)

var (
	// errOwnerSelfAttestNotAuthority indicates this device does not hold an
	// active, non-removed TKA owner authority key (for example, regular member
	// devices or removed owner keys).
	errOwnerSelfAttestNotAuthority = errors.New("penlock: local device is not an active owner authority")
	// errOwnerSelfAttestPermanent marks fail-closed identity, revocation, or
	// state verification errors that must not be retried blindly.
	errOwnerSelfAttestPermanent = errors.New("penlock: owner self-attestation rejected")
)

// PendingPenLockJoin holds non-secret bootstrap metadata staged by `hogman join`
// for a non-first Pen Lock join. Private key material (member_priv.key) is
// stored separately via penlock/runtime.SaveMemberPrivateKey (0600).
type PendingPenLockJoin struct {
	PenZone          string `json:"pen_zone"`
	GenesisAUMHash   string `json:"genesis_aum_hash"` // 64 lowercase hex
	MemberUID        string `json:"member_uid,omitempty"`
	Handle           string `json:"handle,omitempty"`
	SigCredential    string `json:"sig_credential,omitempty"`    // standard base64
	MemberDelegation string `json:"member_delegation,omitempty"` // standard base64
}

// SavePendingPenLockJoin atomically writes pending_penlock_join.json (0600).
func SavePendingPenLockJoin(dir string, p *PendingPenLockJoin) error {
	if p == nil || strings.TrimSpace(p.PenZone) == "" || len(p.GenesisAUMHash) != penlock.HashSize*2 {
		return errors.New("agent: invalid pending pen-lock join metadata")
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(filepath.Join(dir, PendingPenLockJoinFilename), raw, 0o600)
}

// LoadPendingPenLockJoin reads pending_penlock_join.json if present.
// Returns (nil, nil) if the file does not exist.
func LoadPendingPenLockJoin(dir string) (*PendingPenLockJoin, error) {
	raw, err := penlockrt.ReadRegularFileNoFollow(filepath.Join(dir, PendingPenLockJoinFilename), maxPendingPenLockJoinBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	defer clear(raw)
	if err != nil {
		return nil, err
	}
	var p PendingPenLockJoin
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("agent: corrupt %s: %w", PendingPenLockJoinFilename, err)
	}
	if err := penlock.ValidatePenZone(p.PenZone); err != nil {
		return nil, fmt.Errorf("agent: invalid pen_zone in %s: %w", PendingPenLockJoinFilename, err)
	}
	if _, err := hex.DecodeString(p.GenesisAUMHash); err != nil || len(p.GenesisAUMHash) != penlock.HashSize*2 {
		return nil, fmt.Errorf("agent: invalid genesis_aum_hash in %s", PendingPenLockJoinFilename)
	}
	return &p, nil
}

// RemovePendingPenLockJoin deletes pending_penlock_join.json if present.
func RemovePendingPenLockJoin(dir string) {
	if dir != "" {
		_ = os.Remove(filepath.Join(dir, PendingPenLockJoinFilename))
	}
}

// HasPendingPenLockJoin reports whether a regular pending_penlock_join.json
// exists in dir, failing closed on symlinks or non-regular files (L-01).
func HasPendingPenLockJoin(dir string) (bool, error) {
	if strings.TrimSpace(dir) == "" {
		return false, nil
	}
	return penlockrt.CheckRegularNoFollow(filepath.Join(dir, PendingPenLockJoinFilename))
}

// WritePenLockTamperMarker writes a 0600 latched tamper marker in dir so a
// service restart cannot silently fall back to unlocked operation after a
// failed Pen Lock genesis check (C2).
func WritePenLockTamperMarker(dir, reason string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	msg := strings.TrimSpace(reason)
	if msg == "" {
		msg = "pen lock verification failed"
	}
	return fsutil.WriteFileAtomic(filepath.Join(dir, PenLockTamperMarkerFilename), []byte(msg+"\n"), 0o600)
}

// ReadPenLockTamperMarker reads penlock_tamper.lock without following symlinks
// and enforcing a strict size cap (L-01).
// Returns ("", nil) when no tamper marker exists.
func ReadPenLockTamperMarker(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", nil
	}
	raw, err := penlockrt.ReadRegularFileNoFollow(filepath.Join(dir, PenLockTamperMarkerFilename), maxPenLockTamperMarkerBytes)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// RemovePenLockTamperMarker clears penlock_tamper.lock during explicit re-enrollment or leave.
func RemovePenLockTamperMarker(dir string) {
	if dir != "" {
		_ = os.Remove(filepath.Join(dir, PenLockTamperMarkerFilename))
	}
}

func (a *Agent) meshHTTPClient() (*http.Client, error) {
	pool, err := penapi.TestACMECAPool()
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return a.Dial(ctx, addr)
			},
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}, nil
}

func (a *Agent) controlSyncHTTPClient() (*http.Client, error) {
	pool, err := penapi.TestACMECAPool()
	if err != nil {
		return nil, err
	}
	wantHost := "home." + strings.ToLower(strings.TrimSuffix(a.Cfg.Zone, "."))
	return &http.Client{
		Timeout: agentOnDemandSyncTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				if !strings.EqualFold(strings.TrimSuffix(host, "."), wantHost) || port != "443" {
					return nil, fmt.Errorf("%w: control sync restricted to %s:443", errLockedPolicyDenied, wantHost)
				}
				return a.dialLocked(ctx, wantHost, "443")
			},
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}, nil
}

func (a *Agent) bootstrapCoreHTTPClient() (*http.Client, error) {
	pool, err := penapi.TestACMECAPool()
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return a.dialVerifiedCoreForBootstrap(ctx, addr)
			},
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}, nil
}

// resolveCoreNodePeer selects the pen's shared core node strictly by the
// 100.64.0.1/32 1:1 AllowedIPs + tag:infra invariant, delegating to peerstatus.
func resolveCoreNodePeer(st *ipnstate.Status) (key.NodePublic, [penlock.PubKeySize]byte, error) {
	return peerstatus.ResolveCoreNodePeer(st)
}

// verifyUnlockedTKAStatus checks TailnetLockStatus when a device has no local
// penlock.json pin, retrying briefly on transient errors and failing closed if
// TKA is enabled OR status remains unreadable (SF-2 / spec §3).
func verifyUnlockedTKAStatus(ctx context.Context, lc penlockrt.LocalTKAClient) error {
	if lc == nil {
		return errors.New("could not verify Tailnet Lock status (refusing to start unlocked): nil local client")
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
				return fmt.Errorf("could not verify Tailnet Lock status (refusing to start unlocked): %w", ctx.Err())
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
		return errors.New("pen has Pen Lock enabled, but this device has no verified local Pen Lock pin (penlock.json)")
	}
	return nil
}

func resolveCoreNodePubKey(st *ipnstate.Status) ([penlock.PubKeySize]byte, error) {
	_, raw32, err := resolveCoreNodePeer(st)
	return raw32, err
}

// activeVerifiedServerPeerIPs derives server-peer IPv4 addresses for direct WG
// :41645 revlog push/pull strictly from verified local Layer 2 DeviceAttestations
// (kind == "server") resolved via UniquePeerIPForNodeKey, unioned with netmap
// tag:server peers so a compromised control plane stripping tag:server cannot
// blind kick propagation or server-peer gossip (H5).
func activeVerifiedServerPeerIPs(st *ipnstate.Status, pin *penlockrt.PinState) []netip.Addr {
	if st == nil {
		return nil
	}
	coreIP := netip.MustParseAddr("100.64.0.1")
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	addIP := func(ip netip.Addr) {
		u := ip.Unmap()
		if !u.IsValid() || !u.Is4() || u == coreIP || !link.InMeshRanges(u) || seen[u] {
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
			if ip, uerr := UniquePeerIPForNodeKey(st, nk); uerr == nil {
				addIP(ip)
			}
		}
	}
	for _, p := range st.Peer {
		if p == nil || p.Expired || p.PublicKey.IsZero() {
			continue
		}
		isServer := false
		if p.Tags != nil {
			for _, tag := range p.Tags.All() {
				if tag == "tag:server" {
					isServer = true
					break
				}
			}
		}
		if !isServer {
			continue
		}
		if ip, uerr := UniquePeerIPForNodeKey(st, penlock.NodePublicBytes(p.PublicKey)); uerr == nil {
			addIP(ip)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

func (a *Agent) failClosedPendingJoin(reason string) {
	a.closeMesh()
	if a.Dir != "" {
		_ = os.RemoveAll(filepath.Join(a.Dir, "node"))
		_ = penlockrt.WipePenLockState(a.Dir)
		_ = WritePenLockTamperMarker(a.Dir, reason)
	}
}

// completePendingPenLockJoin verifies non-first genesis_aum_hash pinning and,
// when a pre-mesh invite bundle + member_priv.key were staged, cryptographically
// verifies MemberDelegation + SigCredential against tka.Authority before
// self-signing and submitting the single-hop SigRotation NKS + delegated
// personal DeviceAttestation (with ExpiresAt clamped <= del.ExpiresAt) (C2/C3).
func (a *Agent) completePendingPenLockJoin(ctx context.Context, st *ipnstate.Status, logger *slog.Logger) error {
	if a.Dir == "" || a.PenLockMgr == nil || a.Node == nil {
		return nil
	}
	lc, err := a.Node.LocalClient()
	if err != nil {
		return fmt.Errorf("local client for pen lock genesis pin: %w", err)
	}
	return a.completePendingPenLockJoinWithDeps(ctx, st, lc, a.bootstrapCoreHTTPClient, a.Node.Dial, logger)
}

func (a *Agent) completePendingPenLockJoinWithDeps(
	ctx context.Context,
	st *ipnstate.Status,
	lc penlockrt.LocalTKAClient,
	getHC func() (*http.Client, error),
	dialFn func(context.Context, string, string) (net.Conn, error),
	logger *slog.Logger,
) error {
	if a.Dir == "" || a.PenLockMgr == nil || lc == nil {
		return nil
	}
	pending, err := LoadPendingPenLockJoin(a.Dir)
	if err != nil {
		a.failClosedPendingJoin(err.Error())
		return err
	}
	if pending == nil {
		return nil
	}
	if pending.PenZone != a.Cfg.Zone {
		err := fmt.Errorf("pen lock join zone mismatch: %s != %s", pending.PenZone, a.Cfg.Zone)
		a.failClosedPendingJoin(err.Error())
		return err
	}
	var wantGenesis [penlock.HashSize]byte
	gb, err := hex.DecodeString(pending.GenesisAUMHash)
	if err != nil || len(gb) != penlock.HashSize {
		err := errors.New("invalid pending genesis_aum_hash")
		a.failClosedPendingJoin(err.Error())
		return err
	}
	copy(wantGenesis[:], gb)

	corePub, err := resolveCoreNodePubKey(st)
	if err != nil {
		return fmt.Errorf("resolve core node key for pen lock pin: %w", err)
	}

	// Verify non-first genesis_aum_hash pin; keep polling ONLY on transient
	// ErrTKAStillSyncing and abort immediately on cryptographic ErrGenesisPinMismatch (C2).
	var pinErr error
	for attempt := 0; attempt < 30; attempt++ {
		pinErr = a.PenLockMgr.VerifyNonFirstGenesisPin(ctx, lc, wantGenesis, a.Cfg.Zone, corePub)
		if pinErr == nil {
			break
		}
		if !errors.Is(pinErr, penlockrt.ErrTKAStillSyncing) {
			break
		}
		if a.RefreshControl != nil && (attempt == 6 || attempt == 14 || attempt == 22) {
			if logger != nil {
				logger.Warn("retrying stalled Pen Lock TKA bootstrap via control reconnect", "zone", a.Cfg.Zone, "attempt", attempt+1)
			}
			a.RefreshControl()
		}
		select {
		case <-ctx.Done():
			a.failClosedPendingJoin(ctx.Err().Error())
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if pinErr != nil {
		a.failClosedPendingJoin(fmt.Sprintf("pen lock genesis verification failed: %v", pinErr))
		return fmt.Errorf("pen lock genesis verification failed: %w", pinErr)
	}

	// Use bootstrapCoreHTTPClient (restricted exclusively to pinned core
	// home.<zone>:443 AFTER VerifyNonFirstGenesisPin) so 1-person invite joins
	// complete while penLockGatePending stays true for all user proxy traffic (SF-1).
	if getHC == nil {
		err := errors.New("bootstrap control HTTP client provider unavailable")
		a.failClosedPendingJoin(err.Error())
		return err
	}
	hc, err := getHC()
	if err != nil {
		a.failClosedPendingJoin(err.Error())
		return err
	}

	// Best-effort initial sync + revlog pull BEFORE verifying invite bundle so
	// revoked delegations/keys are observed immediately.
	if _, serr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); serr != nil && logger != nil {
		logger.Warn("initial pen-lock sync during join failed", "zone", a.Cfg.Zone, "err", serr)
	}
	pinBeforeBundle := a.PenLockMgr.PinStateSnapshot()
	if dialFn != nil {
		if ips := activeVerifiedServerPeerIPs(st, &pinBeforeBundle); len(ips) > 0 {
			_, _ = a.PenLockMgr.PullRevLogsFromServers(ctx, dialFn, ips)
		}
	}

	// If a member invite bundle was staged, cryptographically verify BOTH
	// MemberDelegation AND SigCredential against tka.Authority BEFORE signing
	// anything with member_priv.key (C3).
	if pending.SigCredential != "" && pending.MemberDelegation != "" {
		memberPriv, lerr := penlockrt.LoadMemberPrivateKey(a.Dir)
		if lerr != nil {
			a.failClosedPendingJoin(lerr.Error())
			return fmt.Errorf("load member private key: %w", lerr)
		}
		defer clear(memberPriv)
		memberPub := memberPriv.Public().(ed25519.PublicKey)

		if st == nil || st.Self == nil || st.Self.PublicKey.IsZero() {
			err := errors.New("self node public key unavailable for SigRotation")
			a.failClosedPendingJoin(err.Error())
			return err
		}
		sigCredRaw, err := base64.StdEncoding.DecodeString(pending.SigCredential)
		if err != nil {
			a.failClosedPendingJoin("decode sig_credential failed")
			return fmt.Errorf("decode sig_credential: %w", err)
		}
		var sigCred tka.NodeKeySignature
		if err := sigCred.Unserialize(sigCredRaw); err != nil {
			a.failClosedPendingJoin("unserialize sig_credential failed")
			return fmt.Errorf("unserialize sig_credential: %w", err)
		}
		delRaw, err := base64.StdEncoding.DecodeString(pending.MemberDelegation)
		if err != nil {
			a.failClosedPendingJoin("decode member_delegation failed")
			return fmt.Errorf("decode member_delegation: %w", err)
		}

		pinSnap, snap, rev, err := a.PenLockMgr.Snapshots()
		if err != nil {
			a.failClosedPendingJoin(err.Error())
			return fmt.Errorf("pen lock snapshots for bundle verification: %w", err)
		}
		nowUnix := a.now().Unix()
		del, err := verify.VerifyMemberDelegation(snap, rev, delRaw, nowUnix, pinSnap.OwnerWatermarkUnix)
		if err != nil {
			a.failClosedPendingJoin(fmt.Sprintf("forged or invalid MemberDelegation: %v", err))
			return fmt.Errorf("verify MemberDelegation against TKA authority: %w", err)
		}
		if !bytes.Equal(del.MemberPubKey, memberPub) ||
			del.MemberID != pending.MemberUID ||
			!strings.EqualFold(del.Handle, pending.Handle) ||
			!slices.Contains(del.AllowedKinds, penlock.KindPersonal) {
			err := errors.New("MemberDelegation identity or member_pubkey does not match local join bundle")
			a.failClosedPendingJoin(err.Error())
			return err
		}
		if err := verifySigCredentialAgainstAuthority(snap, sigCred, memberPub); err != nil {
			a.failClosedPendingJoin(fmt.Sprintf("forged or invalid SigCredential: %v", err))
			return fmt.Errorf("verify SigCredential against TKA authority: %w", err)
		}
		if err := penlockrt.SaveMemberSigCredential(a.Dir, sigCred.Serialize()); err != nil {
			a.failClosedPendingJoin(fmt.Sprintf("persist verified SigCredential failed: %v", err))
			return fmt.Errorf("persist verified SigCredential: %w", err)
		}

		_, rotBytes, err := penlock.SignRotationNKS(memberPriv, st.Self.PublicKey, sigCred, nil)
		if err != nil {
			a.failClosedPendingJoin(err.Error())
			return fmt.Errorf("sign member SigRotation NKS: %w", err)
		}
		if err := penlockrt.SubmitNKS(ctx, hc, a.Cfg.Zone, st.Self.PublicKey.String(), rotBytes); err != nil {
			return fmt.Errorf("submit member SigRotation NKS: %w", err)
		}

		selfRaw32 := penlock.NodePublicBytes(st.Self.PublicKey)
		attExp := nowUnix + penLockDeviceTTLSeconds
		if del.ExpiresAt < attExp {
			attExp = del.ExpiresAt
		}
		if attExp <= nowUnix {
			err := errors.New("MemberDelegation already expired before DeviceAttestation signing")
			a.failClosedPendingJoin(err.Error())
			return err
		}
		attRaw, err := penlock.SignDeviceAttestation(memberPriv, penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     a.Cfg.Zone,
			TKAStateID:  snap.TKAStateID[:],
			NodePubKey:  selfRaw32[:],
			MemberID:    del.MemberID,
			Handle:      del.Handle,
			Kind:        penlock.KindPersonal,
			DeviceLabel: a.Cfg.Hostname,
			RoleEpoch:   1,
			TKAHead:     snap.Head[:],
			IssuedAt:    nowUnix,
			ExpiresAt:   attExp,
			Delegation:  delRaw,
		})
		if err != nil {
			a.failClosedPendingJoin(err.Error())
			return fmt.Errorf("sign delegated personal DeviceAttestation: %w", err)
		}
		if err := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
			MemberDelegations:  []string{pending.MemberDelegation},
			DeviceAttestations: []string{base64.StdEncoding.EncodeToString(attRaw)},
		}); err != nil {
			return fmt.Errorf("upload initial member Pen Lock attestation: %w", err)
		}
	}

	if _, serr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); serr != nil && logger != nil {
		logger.Warn("post-join pen-lock sync failed", "zone", a.Cfg.Zone, "err", serr)
	}
	RemovePendingPenLockJoin(a.Dir)
	RemovePenLockTamperMarker(a.Dir)
	return nil
}

// verifySigCredentialAgainstAuthority cryptographically verifies that sigCred
// is a valid Layer 1 tka.SigCredential wrapping expectedMemberPub and signed by
// a currently active, non-removed authority key in snap (C3).
func verifySigCredentialAgainstAuthority(snap verify.AuthoritySnapshot, sigCred tka.NodeKeySignature, expectedMemberPub ed25519.PublicKey) error {
	if sigCred.SigKind != tka.SigCredential {
		return fmt.Errorf("unexpected SigKind %v, want SigCredential", sigCred.SigKind)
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

// liveTKAClient dynamically resolves the current *tsnet.Server's LocalClient
// on each call so RunLockPinGuard never polls a stale node after ReloadMeshNode (N-1).
type liveTKAClient struct {
	a *Agent
}

func (c liveTKAClient) client() (penlockrt.LocalTKAClient, error) {
	node := c.a.currentNode()
	if node == nil {
		return nil, errors.New("agent mesh node unavailable")
	}
	return node.LocalClient()
}

func (c liveTKAClient) TailnetLockStatus(ctx context.Context) (*ipnstate.TailnetLockStatus, error) {
	lc, err := c.client()
	if err != nil {
		return nil, err
	}
	return lc.TailnetLockStatus(ctx)
}

func (c liveTKAClient) TailnetLockInit(ctx context.Context, keys []tka.Key, disablementValues [][]byte, supportDisablement []byte) (*ipnstate.TailnetLockStatus, error) {
	lc, err := c.client()
	if err != nil {
		return nil, err
	}
	return lc.TailnetLockInit(ctx, keys, disablementValues, supportDisablement)
}

func (c liveTKAClient) TailnetLockLog(ctx context.Context, maxEntries int) ([]ipnstate.TailnetLockUpdate, error) {
	lc, err := c.client()
	if err != nil {
		return nil, err
	}
	return lc.TailnetLockLog(ctx, maxEntries)
}

func (c liveTKAClient) TailnetLockSign(ctx context.Context, nodeKey key.NodePublic, rotationPublic []byte) error {
	lc, err := c.client()
	if err != nil {
		return err
	}
	return lc.TailnetLockSign(ctx, nodeKey, rotationPublic)
}

func (c liveTKAClient) TailnetLockModify(ctx context.Context, addKeys, removeKeys []tka.Key) error {
	lc, err := c.client()
	if err != nil {
		return err
	}
	return lc.TailnetLockModify(ctx, addKeys, removeKeys)
}

func (c liveTKAClient) TailnetLockDisable(ctx context.Context, secret []byte) error {
	lc, err := c.client()
	if err != nil {
		return err
	}
	return lc.TailnetLockDisable(ctx, secret)
}

// startPenLockBackgroundLoops starts the fail-closed lock-pin guard, periodic
// control + WG :41645 server-peer revlog sync, and guarded periodic autoResign
// (M4) at most once per Agent.
func (a *Agent) startPenLockBackgroundLoops(monCtx context.Context, logger *slog.Logger) {
	if a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() || a.currentNode() == nil {
		return
	}
	a.penLockLoopOnce.Do(func() {
		go func() {
			err := a.PenLockMgr.RunLockPinGuard(monCtx, liveTKAClient{a: a}, penlockrt.DefaultLockPinGuardInterval, a.closeMesh)
			if err != nil && !errors.Is(err, context.Canceled) {
				a.SetStartupFailure(err)
				if logger != nil {
					logger.Error("pen lock pin guard violation; mesh closed", "zone", a.Cfg.Zone, "err", err)
				}
			}
		}()
		go func() {
			hc, err := a.meshHTTPClient()
			if err != nil {
				return
			}
			syncOnce := func() {
				sctx, scancel := context.WithTimeout(monCtx, 20*time.Second)
				defer scancel()
				a.runPenLockControlSyncOnce(sctx, hc, logger)
			}
			autoResignOnce := func() {
				if a.StateStore == nil {
					return
				}
				_, snap, _, err := a.PenLockMgr.Snapshots()
				if err != nil {
					return
				}
				tlPriv, edPriv, keyID, err := a.localOwnerKey()
				if err != nil {
					return
				}
				defer clear(edPriv)
				// Best-effort zeroing of Go struct value; stack/value copies cannot be guaranteed zeroed by the runtime (N-5).
				defer func() { tlPriv = key.TLPrivate{} }()
				_ = tlPriv
				if _, active := snap.ActiveKeyIDs[keyID]; !active || snap.PermanentlyRemovedKeyIDs[keyID] {
					return
				}
				rctx, rcancel := context.WithTimeout(monCtx, 30*time.Second)
				defer rcancel()
				pullFn := func(pctx context.Context) error {
					node := a.currentNode()
					if node == nil {
						return errors.New("mesh node unavailable")
					}
					curLC, lerr := node.LocalClient()
					if lerr != nil {
						return lerr
					}
					st, serr := curLC.Status(pctx)
					if serr != nil {
						return serr
					}
					pin := a.PenLockMgr.PinStateSnapshot()
					ips := activeVerifiedServerPeerIPs(st, &pin)
					if len(ips) == 0 {
						return nil
					}
					_, perr := a.PenLockMgr.PullRevLogsFromServers(pctx, node.Dial, ips)
					return perr
				}
				pushFn := func(pctx context.Context, up penlockrt.StateUploadPayload) error {
					return penlockrt.PushStateToControl(pctx, hc, a.Cfg.Zone, up)
				}
				if rep, rerr := a.PenLockMgr.RunAutoResign(rctx, edPriv, pullFn, pushFn); rerr != nil {
					if logger != nil {
						logger.Warn("pen lock autoResign skipped", "zone", a.Cfg.Zone, "err", rerr)
					}
				} else if rep != nil && rep.ResignedDevices+rep.ResignedDelegations+rep.ResignedSites+rep.ResignedPortShares+rep.ResignedSubPenPolicies > 0 && logger != nil {
					logger.Info("pen lock autoResign refreshed artifacts", "zone", a.Cfg.Zone,
						"devices", rep.ResignedDevices, "delegations", rep.ResignedDelegations, "sites", rep.ResignedSites, "port_shares", rep.ResignedPortShares, "subpens", rep.ResignedSubPenPolicies)
				}
			}

			syncOnce()
			syncTicker := time.NewTicker(penLockSyncInterval)
			defer syncTicker.Stop()
			resignTicker := time.NewTicker(penLockAutoResignInterval)
			defer resignTicker.Stop()
			for {
				select {
				case <-monCtx.Done():
					return
				case <-syncTicker.C:
					syncOnce()
				case <-resignTicker.C:
					autoResignOnce()
				}
			}
		}()
	})
}

// ------------------------------------------------------------ local RPC API --

// PenLockRPCRequest/Response DTOs shared between Agent's mutual-HMAC-authenticated
// loopback `/pen-lock/*` endpoints and `hogman lock` CLI (`lock_service.go`).

type PenLockAuthorityKeyDTO struct {
	KeyID      string `json:"key_id"`
	Votes      uint   `json:"votes"`
	Label      string `json:"label,omitempty"`
	ThisDevice bool   `json:"this_device,omitempty"`
}

type PenLockRevLogSummaryDTO struct {
	TotalEntries   int `json:"total_entries"`
	RevokedMembers int `json:"revoked_members"`
	RevokedDevices int `json:"revoked_devices"`
	RevokedSites   int `json:"revoked_sites"`
	ActiveSigners  int `json:"active_signers"`
}

type PenLockStatusDTO struct {
	Enabled            bool                     `json:"enabled"`
	PenZone            string                   `json:"pen_zone"`
	GenesisAUMHash     string                   `json:"genesis_aum_hash,omitempty"`
	TKAHead            string                   `json:"tka_head,omitempty"`
	TKAStateIDHex      string                   `json:"tka_state_id_hex,omitempty"`
	NodePubKeyHex      string                   `json:"node_pubkey_hex,omitempty"`
	DeviceKind         string                   `json:"device_kind,omitempty"`
	SASDisplay         string                   `json:"sas,omitempty"`
	LockedOut          bool                     `json:"locked_out,omitempty"`
	DeviceSAS          string                   `json:"device_sas,omitempty"`
	ActiveKeys         []PenLockAuthorityKeyDTO `json:"active_keys,omitempty"`
	RevLog             PenLockRevLogSummaryDTO  `json:"revlog"`
	LastSyncedUnix     int64                    `json:"last_synced_unix,omitempty"`
	EarliestExpiryUnix int64                    `json:"earliest_expiry_unix,omitempty"`
	ClockWatermarkUnix int64                    `json:"clock_watermark_unix,omitempty"`
	Warnings           []string                 `json:"warnings,omitempty"`
}

type PenLockInitReq struct {
	Confirmed bool `json:"confirmed"`
}

type PenLockInitResp struct {
	PenZone              string   `json:"pen_zone"`
	GenesisAUMHash       string   `json:"genesis_aum_hash"`
	TKAHead              string   `json:"tka_head"`
	AuthorityKeyID       string   `json:"authority_key_id"`
	TKAStateIDHex        string   `json:"tka_state_id_hex"`
	NodePubKeyHex        string   `json:"node_pubkey_hex"`
	DisablementSecretHex string   `json:"disablement_secret_hex,omitempty"`
	BackupKeyHint        string   `json:"backup_key_hint,omitempty"`
	Warnings             []string `json:"warnings,omitempty"`
}

type PenLockInviteReq struct {
	Handle string `json:"handle"`
	Role   string `json:"role"`
}

type PenLockInviteResp struct {
	PenZone       string `json:"pen_zone"`
	Handle        string `json:"handle"`
	Role          string `json:"role"`
	Token         string `json:"token"`
	ExpiresAtUnix int64  `json:"expires_at_unix"`
}

type PenLockConnectCodeResp struct {
	Token     string `json:"token"`
	PenZone   string `json:"pen_zone"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

type PenLockLookupApprovalReq struct {
	Target string `json:"target"`
}

type PenLockPendingDeviceDTO struct {
	PenZone       string `json:"pen_zone"`
	Target        string `json:"target"`
	Handle        string `json:"handle"`
	MemberUID     string `json:"member_uid,omitempty"`
	KnownMember   bool   `json:"known_member,omitempty"`
	DeviceName    string `json:"device_name"`
	Kind          string `json:"kind"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	NodeKeyText   string `json:"node_key_text"`
	TKAStateIDHex string `json:"tka_state_id_hex"`
	SiteFQDN      string `json:"site_fqdn,omitempty"`
}

type PenLockApproveReq struct {
	Target        string `json:"target"`
	VerifiedSAS   string `json:"verified_sas"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	MemberUID     string `json:"member_uid,omitempty"`
	Handle        string `json:"handle,omitempty"`
	Kind          string `json:"kind"`
}

type PenLockApproveResp struct {
	PenZone     string `json:"pen_zone"`
	Target      string `json:"target"`
	Handle      string `json:"handle"`
	DeviceName  string `json:"device_name"`
	Kind        string `json:"kind"`
	VerifiedSAS string `json:"verified_sas"`
	TKAHead     string `json:"tka_head"`
}

type PenLockHandleReq struct {
	Handle string `json:"handle"`
}

type PenLockKickReq struct {
	Handle string `json:"handle"`
	Reason string `json:"reason,omitempty"`
}

type PenLockKickResp struct {
	PenZone               string   `json:"pen_zone"`
	Handle                string   `json:"handle"`
	MemberID              string   `json:"member_id"`
	RevLogSeq             uint64   `json:"revlog_seq"`
	DirectPushAttempted   int      `json:"direct_push_attempted"`
	DirectPushSucceeded   int      `json:"direct_push_succeeded"`
	ControlRelaySynced    bool     `json:"control_relay_synced"`
	RegistrarKicked       bool     `json:"registrar_kicked"`
	JournalCleanupWarning string   `json:"journal_cleanup_warning,omitempty"`
	FailedDirectPushHosts []string `json:"failed_direct_push_hosts,omitempty"`
}

type PenLockDemoteResp struct {
	PenZone               string   `json:"pen_zone"`
	Handle                string   `json:"handle"`
	MemberID              string   `json:"member_id"`
	PreviousRole          string   `json:"previous_role"`
	NewRole               string   `json:"new_role"`
	NewRoleEpoch          uint64   `json:"new_role_epoch"`
	RevLogSeq             uint64   `json:"revlog_seq"`
	DirectPushAttempted   int      `json:"direct_push_attempted"`
	DirectPushSucceeded   int      `json:"direct_push_succeeded"`
	ControlRelaySynced    bool     `json:"control_relay_synced"`
	FailedDirectPushHosts []string `json:"failed_direct_push_hosts,omitempty"`
}

type PenLockLookupSiteApprovalReq struct {
	FQDN   string `json:"fqdn"`
	Target string `json:"target"`
}

type PenLockPendingSiteDTO struct {
	PenZone       string `json:"pen_zone"`
	FQDN          string `json:"fqdn"`
	Target        string `json:"target"`
	DeviceName    string `json:"device_name"`
	Handle        string `json:"handle"`
	MemberUID     string `json:"member_uid,omitempty"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	NodeKeyText   string `json:"node_key_text"`
	TKAStateIDHex string `json:"tka_state_id_hex"`
	NextSiteSeq   uint64 `json:"next_site_seq"`
	IsOwnerSigner bool   `json:"is_owner_signer"`
}

var errSiteBindingConflict = errors.New("site attestation binding conflict")

type PenLockSiteAttestReq struct {
	FQDN               string `json:"fqdn"`
	NodePubKeyHex      string `json:"node_pubkey_hex"`
	OwnerOverride      *bool  `json:"owner_override,omitempty"`
	ExpectedSAS        string `json:"expected_sas,omitempty"`
	ExpectedSubPen     string `json:"expected_subpen,omitempty"`
	MemberUID          string `json:"member_uid,omitempty"`
	DeviceLabel        string `json:"device_label,omitempty"`
	EnsureServerDevice bool   `json:"ensure_server_device,omitempty"`
	RefuseRebind       bool   `json:"refuse_rebind,omitempty"`
	RefuseAnyExisting  bool   `json:"refuse_any_existing,omitempty"`
}

type PenLockSiteAttestResp struct {
	PenZone       string `json:"pen_zone"`
	FQDN          string `json:"fqdn"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	MemberID      string `json:"member_id"`
	SiteSeq       uint64 `json:"site_seq"`
	OwnerOverride bool   `json:"owner_override"`
	Delegated     bool   `json:"delegated"`
	VerifiedSAS   string `json:"verified_sas,omitempty"`
	TKAHead       string `json:"tka_head"`
}

type PenLockSiteUnshareReq struct {
	FQDN          string `json:"fqdn"`
	OwnerOverride *bool  `json:"owner_override,omitempty"`
}

type PenLockSiteUnshareResp struct {
	PenZone   string `json:"pen_zone"`
	FQDN      string `json:"fqdn"`
	MemberID  string `json:"member_id"`
	SiteSeq   uint64 `json:"site_seq"`
	Delegated bool   `json:"delegated"`
	TKAHead   string `json:"tka_head"`
}

type PenLockEnsureLocalServerReq struct {
	NodePubKeyHex string `json:"node_pubkey_hex"`
	DeviceLabel   string `json:"device_label,omitempty"`
}

type PenLockEnsureLocalServerResp struct {
	PenZone         string `json:"pen_zone"`
	NodePubKeyHex   string `json:"node_pubkey_hex"`
	MemberID        string `json:"member_id,omitempty"`
	Delegated       bool   `json:"delegated,omitempty"`
	AlreadyApproved bool   `json:"already_approved,omitempty"`
}

type PenLockRevEntrySummaryDTO struct {
	EntryHashHex string   `json:"entry_hash_hex"`
	Seq          uint64   `json:"seq"`
	IssuedAtUnix int64    `json:"issued_at_unix"`
	Targets      []string `json:"targets"`
	UnseenServer bool     `json:"unseen_server,omitempty"`
}

type PenLockRemoveKeyReq struct {
	KeyID                   string   `json:"key_id"`
	Reason                  string   `json:"reason"`
	Confirmed               bool     `json:"confirmed,omitempty"`
	CarryForwardEntryHashes []string `json:"carry_forward_entry_hashes,omitempty"`
	TargetNodePubKeyHex     string   `json:"target_node_pubkey_hex,omitempty"`
}

type PenLockRemoveKeyPlanDTO struct {
	PenZone                       string                      `json:"pen_zone"`
	KeyID                         string                      `json:"key_id"`
	KeyLabel                      string                      `json:"key_label,omitempty"`
	TKAStateIDHex                 string                      `json:"tka_state_id_hex"`
	NodePubKeyHex                 string                      `json:"node_pubkey_hex,omitempty"`
	LocalRevocationsToCarry       int                         `json:"local_revocations_to_carry"`
	UnseenServerRevocations       int                         `json:"unseen_server_revocations"`
	RevocationEntries             []PenLockRevEntrySummaryDTO `json:"revocation_entries,omitempty"`
	AffectedMemberDelegations     []string                    `json:"affected_member_delegations,omitempty"`
	AffectedDeviceAttestations    []string                    `json:"affected_device_attestations,omitempty"`
	AffectedSiteAttestations      []string                    `json:"affected_site_attestations,omitempty"`
	AffectedPortShareAttestations []string                    `json:"affected_port_share_attestations,omitempty"`
	AffectedSubPenPolicies        []string                    `json:"affected_subpen_policies,omitempty"`
	AffectedSigCredentials        []string                    `json:"affected_sig_credentials,omitempty"`
}

type PenLockRemoveKeyResp struct {
	PenZone                string   `json:"pen_zone"`
	KeyID                  string   `json:"key_id"`
	Reason                 string   `json:"reason"`
	TKAHead                string   `json:"tka_head"`
	CarriedForwardCount    int      `json:"carried_forward_count"`
	ResignedDelegations    int      `json:"resigned_delegations"`
	ResignedDevices        int      `json:"resigned_devices"`
	ResignedSites          int      `json:"resigned_sites"`
	ResignedPortShares     int      `json:"resigned_port_shares,omitempty"`
	ResignedSubPenPolicies int      `json:"resigned_subpen_policies,omitempty"`
	RevokedDelegations     int      `json:"revoked_delegations"`
	RevokedDevices         int      `json:"revoked_devices"`
	RevokedSites           int      `json:"revoked_sites"`
	RevokedPortShares      int      `json:"revoked_port_shares,omitempty"`
	AffectedSubPenPolicies []string `json:"affected_subpen_policies,omitempty"`
	RotatedSigCredentials  int      `json:"rotated_sig_credentials"`
	DirectPushAttempted    int      `json:"direct_push_attempted"`
	DirectPushSucceeded    int      `json:"direct_push_succeeded"`
	FailedDirectPushHosts  []string `json:"failed_direct_push_hosts,omitempty"`
}

type PenLockRelinkServerDTO struct {
	DeviceLabel   string `json:"device_label,omitempty"`
	NodePubKeyHex string `json:"node_pubkey_hex"`
	NodeKeyText   string `json:"node_key_text"`
	SASNumeric    string `json:"sas_numeric"`
	SASWords      string `json:"sas_words"`
	SASDisplay    string `json:"sas_display"`
}

type PenLockRelinkSiteDTO struct {
	FQDN                string `json:"fqdn"`
	ServerNodePubKeyHex string `json:"server_node_pubkey_hex"`
	CurrentSiteSeq      uint64 `json:"current_site_seq"`
	NextSiteSeq         uint64 `json:"next_site_seq"`
	SiteSASDisplay      string `json:"site_sas_display,omitempty"`
}

type PenLockRelinkPlanDTO struct {
	PenZone                    string                   `json:"pen_zone"`
	Handle                     string                   `json:"handle"`
	MemberID                   string                   `json:"member_id"`
	UnattestedPrePenLock       bool                     `json:"unattested_pre_penlock,omitempty"`
	Servers                    []PenLockRelinkServerDTO `json:"servers,omitempty"`
	Sites                      []PenLockRelinkSiteDTO   `json:"sites,omitempty"`
	LostPersonalDevices        []string                 `json:"lost_personal_devices,omitempty"`
	OldMemberPubKeys           int                      `json:"old_member_pubkeys"`
	RevocationTargetsHash      string                   `json:"revocation_targets_hash"`
	ResumingPendingRevocations bool                     `json:"resuming_pending_revocations,omitempty"`
	PendingRevocations         int                      `json:"pending_revocations,omitempty"`
	MemberRevoked              bool                     `json:"member_revoked,omitempty"`
}

type PenLockRelinkConfirmedServer struct {
	NodePubKeyHex string `json:"node_pubkey_hex"`
	VerifiedSAS   string `json:"verified_sas"`
}

type PenLockRelinkConfirmedSite struct {
	FQDN                string `json:"fqdn"`
	ServerNodePubKeyHex string `json:"server_node_pubkey_hex"`
	NextSiteSeq         uint64 `json:"next_site_seq"`
}

type PenLockRelinkReq struct {
	Handle                         string                         `json:"handle"`
	Confirmed                      bool                           `json:"confirmed,omitempty"`
	ConfirmedMemberUID             string                         `json:"confirmed_member_uid,omitempty"`
	ConfirmedServers               []PenLockRelinkConfirmedServer `json:"confirmed_servers,omitempty"`
	ConfirmedSites                 []PenLockRelinkConfirmedSite   `json:"confirmed_sites,omitempty"`
	ConfirmedRevocationTargetsHash string                         `json:"confirmed_revocation_targets_hash,omitempty"`
	Resume                         bool                           `json:"resume,omitempty"`
}

type PenLockRelinkResp struct {
	PenZone               string   `json:"pen_zone"`
	Handle                string   `json:"handle"`
	MemberID              string   `json:"member_id"`
	ResignedServers       []string `json:"resigned_servers,omitempty"`
	ResignedSites         []string `json:"resigned_sites,omitempty"`
	OwnerOverride         bool     `json:"owner_override"`
	RevokedOldPubKeys     int      `json:"revoked_old_pubkeys"`
	PendingRevocations    int      `json:"pending_revocations,omitempty"`
	RevocationError       string   `json:"revocation_error,omitempty"`
	RevocationSyncWarning string   `json:"revocation_sync_warning,omitempty"`
	JournalSaved          bool     `json:"journal_saved,omitempty"`
	Resumed               bool     `json:"resumed,omitempty"`
	MemberRevoked         bool     `json:"member_revoked,omitempty"`
	TokenExpired          bool     `json:"token_expired,omitempty"`
	Token                 string   `json:"token,omitempty"`
	ExpiresAtUnix         int64    `json:"expires_at_unix,omitempty"`
}

type PenLockConfirmReq struct {
	Confirmed bool `json:"confirmed"`
}

type PenLockReviveMemberDTO struct {
	Handle   string `json:"handle"`
	MemberID string `json:"member_id"`
	Role     string `json:"role"`
}

type PenLockReviveDeviceDTO struct {
	Handle        string `json:"handle"`
	DeviceName    string `json:"device_name"`
	Kind          string `json:"kind"`
	NodeKey       string `json:"node_key"`
	ExpiredAtUnix int64  `json:"expired_at_unix"`
}

type PenLockReviveSiteDTO struct {
	FQDN          string `json:"fqdn"`
	Handle        string `json:"handle"`
	NodeKey       string `json:"node_key"`
	ExpiredAtUnix int64  `json:"expired_at_unix"`
}

type PenLockReviveSubPenDTO struct {
	Slug          string `json:"slug"`
	PolicySeq     uint64 `json:"policy_seq"`
	MemberCount   int    `json:"member_count"`
	ExpiredAtUnix int64  `json:"expired_at_unix"`
}

type PenLockRevivePortShareDTO struct {
	Name          string   `json:"name"`
	SubPen        string   `json:"subpen,omitempty"`
	Proto         string   `json:"proto"`
	Ports         []uint16 `json:"ports"`
	NodeKey       string   `json:"node_key"`
	ExpiredAtUnix int64    `json:"expired_at_unix"`
}

type PenLockRevivePlanDTO struct {
	PenZone        string                      `json:"pen_zone"`
	Members        []PenLockReviveMemberDTO    `json:"members,omitempty"`
	Devices        []PenLockReviveDeviceDTO    `json:"devices,omitempty"`
	Sites          []PenLockReviveSiteDTO      `json:"sites,omitempty"`
	PortShares     []PenLockRevivePortShareDTO `json:"port_shares,omitempty"`
	SubPenPolicies []PenLockReviveSubPenDTO    `json:"subpen_policies,omitempty"`
}

type PenLockReviveResp struct {
	PenZone                string `json:"pen_zone"`
	ResignedMembers        int    `json:"resigned_members"`
	ResignedDevices        int    `json:"resigned_devices"`
	ResignedSites          int    `json:"resigned_sites"`
	ResignedPortShares     int    `json:"resigned_port_shares,omitempty"`
	ResignedSubPenPolicies int    `json:"resigned_subpen_policies,omitempty"`
	NewExpiresAtUnix       int64  `json:"new_expires_at_unix"`
	TKAHead                string `json:"tka_head"`
}

// StartPenLockIPCServer binds a dedicated local-only listener for Pen Lock
// signing RPCs completely isolated from the browser proxy port (spec §5 / M1).
// On Unix, ALWAYS binds a 0600 Unix domain socket (either <dir>/penlock.sock
// when within the OS sun_path limit, or a private 0700 temp-dir socket) and
// NEVER falls back to TCP. Only on Windows does it bind an ephemeral
// 127.0.0.1:0 listener. Atomically writes the endpoint into 0600 <dir>/penlock.addr.
func (a *Agent) StartPenLockIPCServer(dir string) (func(), error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("agent: empty dir for pen lock IPC")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var (
		ln          net.Listener
		addrLine    string
		sockPath    string
		sockTempDir string
		err         error
	)
	if runtime.GOOS == "windows" {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		addrLine = "tcp:" + ln.Addr().String()
	} else {
		cand := filepath.Join(dir, PenLockIPCSockFilename)
		if len(cand) <= 100 {
			ln, err = listenUnixPrivate(cand)
			if err != nil {
				return nil, fmt.Errorf("bind Unix pen lock IPC socket %s: %w", cand, err)
			}
			sockPath = cand
			addrLine = "unix:" + cand
		} else {
			tmpDir, terr := os.MkdirTemp("", "hpl-")
			if terr != nil {
				return nil, fmt.Errorf("create private Unix pen lock IPC dir: %w", terr)
			}
			shortCand := filepath.Join(tmpDir, "s.sock")
			if len(shortCand) > 100 {
				_ = os.RemoveAll(tmpDir)
				return nil, fmt.Errorf("unix pen lock IPC socket path %q exceeds OS limit", shortCand)
			}
			ln, err = listenUnixPrivate(shortCand)
			if err != nil {
				_ = os.RemoveAll(tmpDir)
				return nil, fmt.Errorf("bind Unix pen lock IPC socket %s: %w", shortCand, err)
			}
			sockTempDir = tmpDir
			sockPath = shortCand
			addrLine = "unix:" + shortCand
		}
	}

	addrFile := filepath.Join(dir, PenLockIPCAddrFilename)
	if err := fsutil.WriteFileAtomic(addrFile, []byte(addrLine+"\n"), 0o600); err != nil {
		_ = ln.Close()
		if sockPath != "" {
			_ = os.Remove(sockPath)
		}
		if sockTempDir != "" {
			_ = os.RemoveAll(sockTempDir)
		}
		return nil, err
	}

	srv := &http.Server{
		Handler:           a.PenLockIPCHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	cleanup := func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		_ = os.Remove(addrFile)
		if sockPath != "" {
			_ = os.Remove(sockPath)
		}
		if sockTempDir != "" {
			_ = os.RemoveAll(sockTempDir)
		}
	}
	return cleanup, nil
}

// PenLockIPCHandler returns the dedicated HTTP handler mounted ONLY on the
// isolated local Pen Lock IPC listener (never on the browser proxy listener).
func (a *Agent) PenLockIPCHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/pen-lock/") {
			http.NotFound(w, r)
			return
		}
		a.handlePenLockRPC(w, r)
	})
}

func (a *Agent) consumeRPCNonce(nonce string) bool {
	if !state.ValidStatusNonce(nonce) {
		return false
	}
	now := a.now()
	a.rpcNonceMu.Lock()
	defer a.rpcNonceMu.Unlock()
	if a.rpcNonces == nil {
		a.rpcNonces = make(map[string]time.Time)
	}
	if _, replayed := a.rpcNonces[nonce]; replayed {
		return false
	}
	if len(a.rpcNonces) >= maxRPCNonceEntries {
		for k, ts := range a.rpcNonces {
			if now.Sub(ts) > maxRPCNonceRetention {
				delete(a.rpcNonces, k)
			}
		}
		if len(a.rpcNonces) >= maxRPCNonceEntries {
			var oldestKey string
			var oldestTime time.Time
			first := true
			for k, ts := range a.rpcNonces {
				if first || ts.Before(oldestTime) {
					oldestKey = k
					oldestTime = ts
					first = false
				}
			}
			if !first {
				delete(a.rpcNonces, oldestKey)
			}
		}
	}
	a.rpcNonces[nonce] = now
	return true
}

// computePenLockIPCProof computes a domain-separated HMAC-SHA256 over the
// challenge nonce, pen zone, HTTP method, URL request target (path + optional
// query string), and SHA-256 request body hash so every local Pen Lock IPC
// request/response is bound to its exact endpoint, query parameters, and
// payload (N-2).
func computePenLockIPCProof(label, tok, nonce, zone, method, path string, body []byte) string {
	bodySum := sha256.Sum256(body)
	mac := hmac.New(sha256.New, []byte(tok))
	_, _ = mac.Write([]byte(label))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(nonce))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(zone))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(method))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(path))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(hex.EncodeToString(bodySum[:])))
	return hex.EncodeToString(mac.Sum(nil))
}

func computePenLockIPCClientProof(tok, nonce, zone, method, path string, body []byte) string {
	return computePenLockIPCProof("penlock-ipc-req-v1", tok, nonce, zone, method, path, body)
}

func computePenLockIPCServerProof(tok, nonce, zone, method, path string, body []byte) string {
	return computePenLockIPCProof("penlock-ipc-resp-v1", tok, nonce, zone, method, path, body)
}

// PenLockRPCError captures a non-2xx HTTP error returned by a local Pen Lock
// or Dashboard IPC endpoint, preserving structured fields (such as 409
// dangerous-target confirmation metadata) alongside the error message.
type PenLockRPCError struct {
	Status       int
	Msg          string
	Code         string
	ActiveShares []string
	ConfirmToken string
	Reason       string
}

func (e *PenLockRPCError) Error() string { return e.Msg }

// CallPenLockRPC invokes an authenticated `/pen-lock/*` endpoint strictly over
// the running pen agent's dedicated local Pen Lock IPC endpoint (<dir>/penlock.addr),
// never over the browser proxy port (spec §5 / M1).
func CallPenLockRPC(ctx context.Context, dir string, cfg *state.AgentConfig, method, path string, in, out any) error {
	if cfg == nil || strings.TrimSpace(cfg.Zone) == "" {
		return errors.New("agent config missing zone")
	}
	addrBytes, err := os.ReadFile(filepath.Join(dir, PenLockIPCAddrFilename))
	if err != nil {
		return fmt.Errorf("pen lock IPC not ready for %s (run 'hogman start %s'): %w", cfg.Zone, cfg.Zone, err)
	}
	endpoint := strings.TrimSpace(string(addrBytes))
	var (
		tr     *http.Transport
		reqURL string
	)
	switch {
	case strings.HasPrefix(endpoint, "unix:"):
		sockPath := strings.TrimPrefix(endpoint, "unix:")
		tr = &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, "unix", sockPath)
			},
		}
		reqURL = "http://penlock.local" + path
	case strings.HasPrefix(endpoint, "tcp:"):
		if runtime.GOOS != "windows" {
			return fmt.Errorf("refusing TCP pen lock IPC address on %s (Unix socket required)", runtime.GOOS)
		}
		tcpAddr := strings.TrimPrefix(endpoint, "tcp:")
		host, _, serr := net.SplitHostPort(tcpAddr)
		if serr != nil || (host != "127.0.0.1" && host != "::1") {
			return fmt.Errorf("refusing non-loopback pen lock IPC address %q", tcpAddr)
		}
		tr = &http.Transport{Proxy: nil, DisableKeepAlives: true}
		reqURL = "http://" + tcpAddr + path
	default:
		return fmt.Errorf("invalid pen lock IPC endpoint for %s", cfg.Zone)
	}

	tokBytes, err := os.ReadFile(filepath.Join(dir, state.StatusTokenFilename))
	if err != nil {
		return fmt.Errorf("agent not ready for %s: %w", cfg.Zone, err)
	}
	defer clear(tokBytes)
	tok := strings.TrimSpace(string(tokBytes))
	if tok == "" {
		return fmt.Errorf("agent status token empty for %s", cfg.Zone)
	}
	nonce, err := state.GenerateHexToken(16)
	if err != nil {
		return err
	}
	var (
		reqBody    []byte
		bodyReader io.Reader
	)
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		defer clear(raw)
		reqBody = raw
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return err
	}
	reqTarget := req.URL.RequestURI()
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Hogman-Challenge", nonce)
	req.Header.Set("X-Hogman-Client-Proof", computePenLockIPCClientProof(tok, nonce, cfg.Zone, method, reqTarget, reqBody))

	hc := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach running agent for %s (run 'hogman start %s'): %w", cfg.Zone, cfg.Zone, err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxLocalPenLockRPCRespBytes+1))
	if err != nil {
		return err
	}
	defer clear(rawResp)
	if len(rawResp) > maxLocalPenLockRPCRespBytes {
		return errors.New("agent RPC response exceeded maximum allowed size")
	}
	wantProof := computePenLockIPCServerProof(tok, nonce, cfg.Zone, method, reqTarget, reqBody)
	if !hmac.Equal([]byte(strings.TrimSpace(resp.Header.Get("X-Hogman-Proof"))), []byte(wantProof)) {
		return fmt.Errorf("agent identity verification failed for %s", cfg.Zone)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody struct {
			Error        string   `json:"error"`
			Code         string   `json:"code"`
			ActiveShares []string `json:"active_shares"`
			ConfirmToken string   `json:"confirm_token"`
			Reason       string   `json:"reason"`
		}
		if json.Unmarshal(rawResp, &errBody) == nil && errBody.Error != "" {
			return &PenLockRPCError{
				Status:       resp.StatusCode,
				Msg:          errBody.Error,
				Code:         errBody.Code,
				ActiveShares: errBody.ActiveShares,
				ConfirmToken: errBody.ConfirmToken,
				Reason:       errBody.Reason,
			}
		}
		msg := strings.TrimSpace(string(rawResp))
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return &PenLockRPCError{
			Status: resp.StatusCode,
			Msg:    msg,
		}
	}
	if out != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, out); err != nil {
			return fmt.Errorf("decode agent RPC response: %w", err)
		}
	}
	return nil
}

func writePenLockRPCJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writePenLockRPCError(w http.ResponseWriter, status int, msg string) {
	writePenLockRPCJSON(w, status, map[string]string{"error": msg})
}

func decodePenLockRPCBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Method != http.MethodPost {
		writePenLockRPCError(w, http.StatusMethodNotAllowed, "POST required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLocalPenLockRPCBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writePenLockRPCError(w, http.StatusBadRequest, "failed to read request body")
		return false
	}
	defer clear(raw)
	if len(bytes.TrimSpace(raw)) == 0 {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writePenLockRPCError(w, http.StatusBadRequest, "invalid JSON request")
		return false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writePenLockRPCError(w, http.StatusBadRequest, "trailing JSON data rejected")
		return false
	}
	return true
}

// handlePenLockRPC serves mutual-HMAC-authenticated dedicated IPC `/pen-lock/*`
// operations for the local `hogman lock` CLI.
func (a *Agent) handlePenLockRPC(w http.ResponseWriter, r *http.Request) {
	if rejectBrowserProbe(w, r) {
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Cache-Control", "no-store")

	// Read bounded body once so IPC HMAC covers exact method, path, and body hash (N-2).
	r.Body = http.MaxBytesReader(w, r.Body, maxLocalPenLockRPCBodyBytes)
	rawBody, berr := io.ReadAll(r.Body)
	if berr != nil {
		writePenLockRPCError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	defer clear(rawBody)
	r.Body = io.NopCloser(bytes.NewReader(rawBody))

	reqTarget := r.URL.RequestURI()
	nonce := strings.TrimSpace(r.Header.Get("X-Hogman-Challenge"))
	clientProof := strings.TrimSpace(r.Header.Get("X-Hogman-Client-Proof"))
	wantClientProof := computePenLockIPCClientProof(a.StatusToken, nonce, a.Cfg.Zone, r.Method, reqTarget, rawBody)
	if a.StatusToken == "" || clientProof == "" ||
		!hmac.Equal([]byte(clientProof), []byte(wantClientProof)) ||
		!a.consumeRPCNonce(nonce) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("X-Hogman-Proof", computePenLockIPCServerProof(a.StatusToken, nonce, a.Cfg.Zone, r.Method, reqTarget, rawBody))

	if a.PenLockMgr == nil {
		writePenLockRPCError(w, http.StatusServiceUnavailable, "pen lock runtime unavailable in this agent")
		return
	}
	// /pen-lock/status, /pen-lock/init (resuming after a closed mesh in B-1),
	// /pen-lock/init/ack (M-3), /pen-lock/reset-clock-watermark, and local
	// tunnel list/stop operate even when the mesh node is currently closed.
	if a.currentNode() == nil &&
		r.URL.Path != "/pen-lock/status" &&
		r.URL.Path != "/pen-lock/init" &&
		r.URL.Path != "/pen-lock/init/ack" &&
		r.URL.Path != "/pen-lock/reset-clock-watermark" &&
		r.URL.Path != "/pen-lock/tunnels" &&
		r.URL.Path != "/pen-lock/tunnels/stop" {
		writePenLockRPCError(w, http.StatusServiceUnavailable, "pen lock runtime unavailable in this agent")
		return
	}

	switch r.URL.Path {
	case "/pen-lock/status":
		if r.Method != http.MethodGet {
			writePenLockRPCError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		a.rpcPenLockStatus(w, r)
	case "/pen-lock/init":
		a.rpcPenLockInit(w, r)
	case "/pen-lock/init/ack":
		a.rpcPenLockInitAck(w, r)
	case "/pen-lock/invite":
		a.rpcPenLockInvite(w, r)
	case "/pen-lock/connect-code":
		a.rpcPenLockConnectCode(w, r)
	case "/pen-lock/lookup-approval":
		a.rpcPenLockLookupApproval(w, r)
	case "/pen-lock/approve":
		a.rpcPenLockApprove(w, r)
	case "/pen-lock/lookup-site-approval":
		a.rpcPenLockLookupSiteApproval(w, r)
	case "/pen-lock/site-attest":
		a.rpcPenLockSiteAttest(w, r)
	case "/pen-lock/ensure-local-server":
		a.rpcPenLockEnsureLocalServer(w, r)
	case "/pen-lock/site-unshare":
		a.rpcPenLockSiteUnshare(w, r)
	case "/pen-lock/kick":
		a.rpcPenLockKick(w, r)
	case "/pen-lock/demote":
		a.rpcPenLockDemote(w, r)
	case "/pen-lock/lookup-remove-key":
		a.rpcPenLockLookupRemoveKey(w, r)
	case "/pen-lock/remove-key":
		a.rpcPenLockRemoveKey(w, r)
	case "/pen-lock/plan-relink":
		a.rpcPenLockPlanRelink(w, r)
	case "/pen-lock/relink":
		a.rpcPenLockRelink(w, r)
	case "/pen-lock/ack-relink-token":
		a.rpcPenLockAckRelinkToken(w, r)
	case "/pen-lock/reset-clock-watermark":
		a.rpcPenLockResetClockWatermark(w, r)
	case "/pen-lock/plan-revive":
		a.rpcPenLockPlanRevive(w, r)
	case "/pen-lock/revive":
		a.rpcPenLockRevive(w, r)
	case "/pen-lock/dashboard/overview":
		if r.Method != http.MethodGet {
			writePenLockRPCError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		a.rpcDashboardOverview(w, r)
	case "/pen-lock/dashboard/approve-machine":
		a.rpcDashboardApproveMachine(w, r)
	case "/pen-lock/dashboard/reject-node":
		a.rpcDashboardRejectNode(w, r)
	case "/pen-lock/dashboard/approve-site":
		a.rpcDashboardApproveSite(w, r)
	case "/pen-lock/dashboard/rename-site":
		a.rpcDashboardRenameSite(w, r)
	case "/pen-lock/dashboard/remove-site":
		a.rpcDashboardRemoveSite(w, r)
	case "/pen-lock/dashboard/remove-device":
		a.rpcDashboardRemoveDevice(w, r)
	case "/pen-lock/dashboard/add-device":
		a.rpcDashboardAddDevice(w, r)
	case "/pen-lock/dashboard/billing/renew":
		a.rpcDashboardBillingRenew(w, r)
	case "/pen-lock/dashboard/pen/delete":
		a.rpcDashboardPenDelete(w, r)
	case "/pen-lock/dashboard/audit":
		if r.Method != http.MethodGet {
			writePenLockRPCError(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		a.rpcDashboardAudit(w, r)
	case "/pen-lock/dashboard/machine/overview":
		a.rpcDashboardMachineOverview(w, r)
	case "/pen-lock/dashboard/machine/folders":
		a.rpcDashboardMachineFolders(w, r)
	case "/pen-lock/dashboard/machine/share":
		a.rpcDashboardMachineShare(w, r)
	case "/pen-lock/dashboard/machine/stop-share":
		a.rpcDashboardMachineStopShare(w, r)
	case "/pen-lock/dashboard/machine/preflight-share":
		a.rpcDashboardMachinePreflightShare(w, r)
	case "/pen-lock/dashboard/machine/relay-share":
		a.rpcDashboardMachineRelayShare(w, r)
	case "/pen-lock/dashboard/machine/attest-share":
		a.rpcDashboardMachineAttestShare(w, r)
	case "/pen-lock/dashboard/machine/verify-stop-share":
		a.rpcDashboardMachineVerifyStopShare(w, r)
	case "/pen-lock/dashboard/machine/relay-stop-share":
		a.rpcDashboardMachineRelayStopShare(w, r)
	case "/pen-lock/dashboard/machine/unshare-site":
		a.rpcDashboardMachineUnshareSite(w, r)
	case "/pen-lock/dashboard/machine/arm-host-proof":
		a.rpcDashboardMachineArmHostProof(w, r)
	case "/pen-lock/dashboard/machine/verify-host-proof":
		a.rpcDashboardMachineVerifyHostProof(w, r)
	case "/pen-lock/dashboard/subpens/create":
		a.rpcDashboardSubPenCreate(w, r)
	case "/pen-lock/dashboard/subpens/update":
		a.rpcDashboardSubPenUpdate(w, r)
	case "/pen-lock/dashboard/subpens/delete":
		a.rpcDashboardSubPenDelete(w, r)
	case "/pen-lock/dashboard/subpens/add-member":
		a.rpcDashboardSubPenAddMember(w, r)
	case "/pen-lock/dashboard/subpens/remove-member":
		a.rpcDashboardSubPenRemoveMember(w, r)
	case "/pen-lock/dashboard/subpens/set-role":
		a.rpcDashboardSubPenSetRole(w, r)
	case "/pen-lock/port-share-attest":
		a.rpcPenLockPortShareAttest(w, r)
	case "/pen-lock/port-share-unshare":
		a.rpcPenLockPortShareUnshare(w, r)
	case "/pen-lock/dashboard/port-shares":
		a.rpcDashboardPortShares(w, r)
	case "/pen-lock/dashboard/machine/port-share":
		a.rpcDashboardMachinePortShare(w, r)
	case "/pen-lock/dashboard/machine/port-share/stop":
		a.rpcDashboardMachinePortShareStop(w, r)
	case "/pen-lock/dashboard/approve-port-share":
		a.rpcDashboardApprovePortShare(w, r)
	case "/pen-lock/dashboard/remove-port-share":
		a.rpcDashboardRemovePortShare(w, r)
	case "/pen-lock/tunnels/start":
		a.rpcTunnelsStart(w, r)
	case "/pen-lock/tunnels/stop":
		a.rpcTunnelsStop(w, r)
	case "/pen-lock/tunnels":
		a.rpcTunnelsList(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (a *Agent) localOwnerKey() (key.TLPrivate, ed25519.PrivateKey, [penlock.PubKeySize]byte, error) {
	var keyID [penlock.PubKeySize]byte
	if a.StateStore == nil {
		return key.TLPrivate{}, nil, keyID, errors.New("tailscale state store bridge unavailable")
	}
	tlPriv, edPriv, err := a.StateStore.NetworkLockKey()
	if err != nil {
		return key.TLPrivate{}, nil, keyID, fmt.Errorf("read local NetworkLockKey: %w", err)
	}
	copy(keyID[:], edPriv.Public().(ed25519.PublicKey))
	return tlPriv, edPriv, keyID, nil
}

func (a *Agent) rpcPenLockStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	var (
		lc       penlockrt.LocalTKAClient
		statusFn func(context.Context) (*ipnstate.Status, error)
	)
	if node := a.currentNode(); node != nil {
		if c, err := node.LocalClient(); err == nil {
			lc = c
			statusFn = c.StatusWithoutPeers
		}
	}
	out := a.executePenLockStatus(ctx, lc, statusFn)
	writePenLockRPCJSON(w, http.StatusOK, out)
}

func (a *Agent) executePenLockStatus(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
) PenLockStatusDTO {
	out := PenLockStatusDTO{
		PenZone:    a.Cfg.Zone,
		DeviceKind: penlock.KindPersonal,
	}
	var (
		selfRaw32 [penlock.PubKeySize]byte
		tkaSt     *ipnstate.TailnetLockStatus
	)
	if statusFn != nil {
		if st, serr := statusFn(ctx); serr == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() {
			selfRaw32 = penlock.NodePublicBytes(st.Self.PublicKey)
			out.NodePubKeyHex = hex.EncodeToString(selfRaw32[:])
		}
	}
	if lc != nil {
		if ts, terr := lc.TailnetLockStatus(ctx); terr == nil && ts != nil {
			tkaSt = ts
			out.Enabled = tkaSt.Enabled
			if tkaSt.Head != nil {
				h := *tkaSt.Head
				out.TKAHead = hex.EncodeToString(h[:])
			}
			var selfPub []byte
			if !tkaSt.PublicKey.IsZero() {
				selfPub = tkaSt.PublicKey.Verifier()
			}
			for _, tk := range tkaSt.TrustedKeys {
				kid := hex.EncodeToString(tk.Key.Verifier())
				out.ActiveKeys = append(out.ActiveKeys, PenLockAuthorityKeyDTO{
					KeyID:      kid,
					Votes:      tk.Votes,
					ThisDevice: len(selfPub) > 0 && bytes.Equal(tk.Key.Verifier(), selfPub),
				})
			}
		}
	}

	var (
		snap    verify.AuthoritySnapshot
		hasSnap bool
	)
	if a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		out.Enabled = true
		pin := a.PenLockMgr.PinStateSnapshot()
		out.GenesisAUMHash = pin.GenesisAUMHash
		if pin.HeadAUMHash != "" {
			out.TKAHead = pin.HeadAUMHash
		}
		out.TKAStateIDHex = pin.TKAStateID
		out.LastSyncedUnix = pin.LastSyncedUnix
		out.ClockWatermarkUnix = pin.OwnerWatermarkUnix
		var (
			revState verify.RevocationState
			hasRev   bool
		)
		if _, s, rev, err := a.PenLockMgr.Snapshots(); err == nil {
			snap = s
			hasSnap = true
			revState = rev
			hasRev = true
			out.RevLog = PenLockRevLogSummaryDTO{
				TotalEntries:   len(pin.RevocationEntries),
				RevokedMembers: len(rev.RevokedMembers),
				RevokedDevices: len(rev.RevokedNodePubKeys),
				RevokedSites:   len(rev.RevokedSites),
				ActiveSigners:  len(rev.Signers),
			}
		}
		nowUnix := a.now().Unix()
		warns := a.PenLockMgr.Warnings(nowUnix)
		if warns.StaleWarning {
			out.Warnings = append(out.Warnings, "Pen Lock state has not synced in over 24 hours")
		}
		if warns.RevLogGap {
			out.Warnings = append(out.Warnings, "Revocation log gap detected; peers may be blocked until synced")
		}
		if warns.EquivocationDetected {
			out.Warnings = append(out.Warnings, "Signer equivocation detected in RevocationLog")
		}
		if warns.Reconciling {
			out.Warnings = append(out.Warnings, "Pen Lock state reconciling")
		}
		for _, exp := range warns.ExpiringSoonWarnings {
			if out.EarliestExpiryUnix == 0 || exp.ExpiresAt < out.EarliestExpiryUnix {
				out.EarliestExpiryUnix = exp.ExpiresAt
			}
			if exp.Expired {
				out.Warnings = append(out.Warnings, fmt.Sprintf("%s %s expired", exp.Kind, exp.Subject))
			} else {
				out.Warnings = append(out.Warnings, fmt.Sprintf("%s %s expires soon", exp.Kind, exp.Subject))
			}
		}
		if v := a.PenLockMgr.LockPinViolation(); v != nil {
			out.Warnings = append(out.Warnings, v.Error())
		}
		if a.Dir != "" {
			if pi, piErr := penlockrt.LoadPendingPenLockInit(a.Dir); piErr == nil && pi != nil && pi.Completed {
				out.Warnings = append(out.Warnings, "Pen Lock disablement secret has not been acknowledged; re-run 'hogman lock init' to confirm backup and clear pending_penlock_init.json")
			}
			a.relinkMu.Lock()
			pr, prErr := penlockrt.LoadPendingPenLockRelink(a.Dir)
			if prErr != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("Pending Pen Lock relink journal (%s) is unreadable: %v", penlockrt.PendingPenLockRelinkFilename, prErr))
			} else if pr != nil {
				if pr.PenZone != a.Cfg.Zone {
					out.Warnings = append(out.Warnings, fmt.Sprintf("Pending Pen Lock relink journal zone %q does not match %q", pr.PenZone, a.Cfg.Zone))
				} else {
					if pr.Token != "" {
						expired := pr.ExpiresAtUnix > 0 && nowUnix >= pr.ExpiresAtUnix
						revoked := hasRev && revState.IsMemberPermanentlyRevoked(pr.MemberID)
						if expired || revoked {
							pr.Token = ""
							if serr := penlockrt.SavePendingPenLockRelink(a.Dir, pr); serr != nil {
								out.Warnings = append(out.Warnings, fmt.Sprintf("Failed to scrub expired/invalidated token from %s: %v", penlockrt.PendingPenLockRelinkFilename, serr))
							}
						}
					}
					remCount := len(pr.PendingTargets)
					if hasRev {
						remCount = len(filterUnrevokedTargets(revState, pr.PendingTargets))
					}
					out.Warnings = append(out.Warnings, fmt.Sprintf("Pending Pen Lock relink revocations for %q (%d remaining); run 'hogman members relink %s --resume' to finish revoking old keys", pr.Handle, remCount, pr.Handle))
					if pr.Token != "" {
						out.Warnings = append(out.Warnings, fmt.Sprintf("Pending Pen Lock relink journal (%s) still holds a seed-bearing re-link token for %q on disk; acknowledge or run 'hogman members relink %s --resume' to scrub it", penlockrt.PendingPenLockRelinkFilename, pr.Handle, pr.Handle))
					}
				}
			}
			a.relinkMu.Unlock()
		}
		if out.TKAStateIDHex != "" && out.NodePubKeyHex != "" {
			sidRaw, err1 := hex.DecodeString(out.TKAStateIDHex)
			npRaw, err2 := hex.DecodeString(out.NodePubKeyHex)
			if err1 == nil && err2 == nil && len(sidRaw) == penlock.StateIDSize && len(npRaw) == penlock.PubKeySize {
				var sid [penlock.StateIDSize]byte
				var np [penlock.PubKeySize]byte
				copy(sid[:], sidRaw)
				copy(np[:], npRaw)
				if sas, serr := penlock.ComputeDeviceSAS(a.Cfg.Zone, sid, np, out.DeviceKind); serr == nil {
					out.SASDisplay = sas.String()
				}
			}
		}
	}
	// Upstream ipnlocal.TailnetLockStatus always allocates a non-nil
	// NodeKeySignature struct even when empty/unverified; NodeKeySigned is the
	// authoritative boolean from authority.NodeKeyAuthorized.
	if out.Enabled && tkaSt != nil && !tkaSt.NodeKeySigned {
		out.LockedOut = true
		var zeroStateID [penlock.StateIDSize]byte
		var zeroPub [penlock.PubKeySize]byte
		if hasSnap && snap.TKAStateID != zeroStateID && selfRaw32 != zeroPub {
			if sas, serr := penlock.ComputeDeviceSAS(a.Cfg.Zone, snap.TKAStateID, selfRaw32, penlock.KindPersonal); serr == nil {
				out.DeviceSAS = sas.String()
			}
		}
	}
	return out
}

func (a *Agent) rpcPenLockInit(w http.ResponseWriter, r *http.Request) {
	var req PenLockInitReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	if !req.Confirmed {
		writePenLockRPCError(w, http.StatusBadRequest, "explicit confirmation required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	if a.StateStore == nil {
		writePenLockRPCError(w, http.StatusInternalServerError, "tailscale state store bridge unavailable")
		return
	}
	// If a prior interrupted init latched the mesh closed, reconnect cleanly before resuming (B-1).
	if a.isMeshClosed() && a.ReloadMeshNode != nil {
		if rerr := a.ReloadMeshNode(ctx); rerr != nil {
			writePenLockRPCError(w, http.StatusServiceUnavailable, fmt.Sprintf("reconnect node for Pen Lock init resume: %v", rerr))
			return
		}
	}
	node := a.currentNode()
	if node == nil {
		writePenLockRPCError(w, http.StatusServiceUnavailable, "pen node is not online")
		return
	}
	lc, err := node.LocalClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	st, err := lc.Status(ctx)
	if err != nil || st == nil || st.Self == nil || st.Self.PublicKey.IsZero() {
		writePenLockRPCError(w, http.StatusServiceUnavailable, "pen node is not online")
		return
	}

	writeOwnerKey := func(kOwner key.TLPrivate) error {
		return penlockrt.WriteNetworkLockKeyToStateStore(a.StateStore, kOwner)
	}
	reloadNode := func(rctx context.Context) (penlockrt.LocalTKAClient, error) {
		if a.ReloadMeshNode != nil {
			if rerr := a.ReloadMeshNode(rctx); rerr != nil {
				return nil, rerr
			}
		}
		cur := a.currentNode()
		if cur == nil {
			return nil, errors.New("post-reload mesh node unavailable")
		}
		return cur.LocalClient()
	}

	resp, httpStatus, err := a.executePenLockInit(ctx, a.Dir, lc, st, writeOwnerKey, reloadNode)
	if err != nil {
		writePenLockRPCError(w, httpStatus, err.Error())
		return
	}

	logger := fsutil.DaemonLogger()
	if corePub := a.PenLockMgr.CoreNodePubKey(); corePub != ([penlock.PubKeySize]byte{}) {
		if werr := waitForVerifiedCorePeer(ctx, a.liveNodeStatus, corePub, penLockCoreReadyPollInterval); werr != nil {
			logger.Warn("post-init core peer not yet visible in netmap; attempting initial owner self attestation", "zone", a.Cfg.Zone, "err", werr)
		}
	}

	a.initialSubPenSeedPending.Store(true)
	if hc, herr := a.meshHTTPClient(); herr != nil {
		logger.Warn("initial owner self device attestation deferred; background sync will retry", "zone", a.Cfg.Zone, "err", herr)
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("initial sub-pen policy signing deferred (mesh client unavailable: %v); background sync will retry", herr))
	} else {
		if aerr := a.publishInitialOwnerDeviceAttestation(ctx, hc, logger, penLockSelfAttestMaxAttempts, penLockSelfAttestInitialWait); aerr != nil {
			logger.Warn("initial owner self device attestation deferred; background sync will retry", "zone", a.Cfg.Zone, "err", aerr)
		}
		if serr := a.publishInitialSubPenPoliciesWithBackoff(ctx, hc, logger, penLockSelfAttestMaxAttempts, penLockSelfAttestInitialWait); serr != nil {
			logger.Warn("initial sub-pen policy signing deferred; background sync will retry", "zone", a.Cfg.Zone, "err", serr)
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("initial sub-pen policy signing failed (%v); background sync will retry", serr))
		} else {
			a.initialSubPenSeedPending.Store(false)
		}
	}

	if a.monCtx != nil {
		a.startPenLockBackgroundLoops(a.monCtx, logger)
	}

	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) liveNodeStatus(ctx context.Context) (*ipnstate.Status, error) {
	statusFn := a.localNodeStatusFn()
	if statusFn == nil {
		return nil, errors.New("pen node is not online")
	}
	return statusFn(ctx)
}

// waitForVerifiedCorePeer polls statusFn until st.Self carries a non-zero
// NodePublic key and the pinned core peer (corePub) is present in st.Peer with
// exact unique /32 mesh IPv4 100.64.0.1. After PenLockInit burns K_boot and
// signs core under K_owner, Tailscale's TKA filter transiently excludes core
// from st.Peer until control delivers the updated netmap containing core's new
// NKS.
func waitForVerifiedCorePeer(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	corePub [penlock.PubKeySize]byte,
	pollInterval time.Duration,
) error {
	if statusFn == nil {
		return errors.New("penlock: local status unavailable")
	}
	if corePub == ([penlock.PubKeySize]byte{}) {
		return errors.New("penlock: zero core node public key")
	}
	if pollInterval <= 0 {
		pollInterval = penLockCoreReadyPollInterval
	}
	waitCtx, cancel := context.WithTimeout(ctx, penLockCoreReadyTimeout)
	defer cancel()
	if err := waitCtx.Err(); err != nil {
		return fmt.Errorf("waiting for verified core peer in netmap: %w", err)
	}

	var lastErr error
	checkOnce := func() bool {
		qctx, qcancel := context.WithTimeout(waitCtx, 2*time.Second)
		curSt, err := statusFn(qctx)
		qcancel()
		if err != nil {
			lastErr = err
			return false
		}
		if curSt == nil || curSt.Self == nil || curSt.Self.PublicKey.IsZero() {
			lastErr = errors.New("penlock: local node status missing self public key")
			return false
		}
		ip, err := peerstatus.UniquePeerIPForNodeKey(curSt, corePub)
		if err != nil {
			lastErr = err
			return false
		}
		if ip.Unmap() != peerstatus.PenCoreIPv4 {
			lastErr = fmt.Errorf("penlock: verified core peer resolved to %s, want %s", ip, peerstatus.PenCoreIPv4)
			return false
		}
		return true
	}

	if checkOnce() {
		return nil
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-waitCtx.Done():
			if lastErr != nil {
				return fmt.Errorf("waiting for verified core peer in netmap: %w (last check: %w)", waitCtx.Err(), lastErr)
			}
			return fmt.Errorf("waiting for verified core peer in netmap: %w", waitCtx.Err())
		case <-ticker.C:
			if checkOnce() {
				return nil
			}
		}
	}
}

// runPenLockControlSyncOnce runs one cycle of control + server-peer revlog sync
// and, once control sync succeeds, self-heals a missing direct owner self
// DeviceAttestation on active owner devices.
func (a *Agent) runPenLockControlSyncOnce(ctx context.Context, hc *http.Client, logger *slog.Logger) {
	_, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)
	if syncErr != nil && logger != nil {
		logger.Warn("pen lock control sync failed", "zone", a.Cfg.Zone, "err", syncErr)
	}
	if node := a.currentNode(); node != nil {
		if curLC, lerr := node.LocalClient(); lerr == nil {
			if st, serr := curLC.Status(ctx); serr == nil {
				pin := a.PenLockMgr.PinStateSnapshot()
				if ips := activeVerifiedServerPeerIPs(st, &pin); len(ips) > 0 {
					_, _ = a.PenLockMgr.PullRevLogsFromServers(ctx, node.Dial, ips)
				}
			}
		}
	}
	if syncErr == nil {
		if aerr := a.ensureOwnerSelfDeviceAttestation(ctx, hc, logger); aerr != nil && !errors.Is(aerr, errOwnerSelfAttestNotAuthority) {
			if logger != nil {
				logger.Warn("pen lock owner self device attestation failed", "zone", a.Cfg.Zone, "err", aerr)
			}
		}
		if a.initialSubPenSeedPending.Load() {
			if serr := a.publishInitialSubPenPolicies(ctx, hc, logger); serr != nil {
				if logger != nil {
					logger.Warn("pen lock deferred initial sub-pen policy signing retry failed", "zone", a.Cfg.Zone, "err", serr)
				}
			} else {
				a.initialSubPenSeedPending.Store(false)
			}
		}
	}
}

// publishInitialOwnerDeviceAttestation retries ensureOwnerSelfDeviceAttestation
// with bounded exponential backoff across transient network/control errors.
// Permanent policy/identity failures return immediately without retrying.
func (a *Agent) publishInitialOwnerDeviceAttestation(
	ctx context.Context,
	hc *http.Client,
	logger *slog.Logger,
	maxAttempts int,
	initialBackoff time.Duration,
) error {
	if maxAttempts <= 0 {
		maxAttempts = penLockSelfAttestMaxAttempts
	}
	if initialBackoff <= 0 {
		initialBackoff = penLockSelfAttestInitialWait
	}
	backoff := initialBackoff
	var lastErr error
	for attempt := range maxAttempts {
		lastErr = a.ensureOwnerSelfDeviceAttestation(ctx, hc, logger)
		if lastErr == nil {
			return nil
		}
		if errors.Is(lastErr, errOwnerSelfAttestPermanent) || errors.Is(lastErr, errOwnerSelfAttestNotAuthority) {
			return lastErr
		}
		if attempt+1 >= maxAttempts {
			break
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w (last error: %w)", ctx.Err(), lastErr)
		case <-timer.C:
		}
		backoff *= 2
	}
	return lastErr
}

// ensureOwnerSelfDeviceAttestation ensures an active Pen Lock owner device has
// a verified direct self DeviceAttestation published to control and synced into
// the local PenLockMgr. It is strictly fail-closed:
//   - Fails closed without touching control unless this device holds an active,
//     non-removed TKA owner authority key and its live NodePublic key is not
//     revoked.
//   - Returns nil immediately (zero HTTP requests) when VerifyShareCaller
//     already verifies this device.
//   - Refuses to overwrite non-missing VerifyShareCaller failures (revoked,
//     expired existing attestation handled by autoResign, lock-pin violation,
//     revlog gap, or clock regression).
//   - Verifies control confirms is_owner == true, resolves a valid UUIDv7
//     member_uid (preferring /api/me member.uid with /api/admin/members
//     fallback), rejects revoked members, and enforces the C6 local-pin
//     member identity cross-check before signing and publishing.
func (a *Agent) ensureOwnerSelfDeviceAttestation(ctx context.Context, hc *http.Client, logger *slog.Logger) error {
	if a == nil || a.Cfg == nil || a.PenLockMgr == nil || !a.PenLockMgr.IsLocked() {
		return fmt.Errorf("%w: %w", errOwnerSelfAttestPermanent, verify.ErrAuthorityNotReady)
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return fmt.Errorf("%w: snapshot Pen Lock state: %w", errOwnerSelfAttestPermanent, err)
	}
	if pin == nil || !pin.Enabled {
		return fmt.Errorf("%w: %w", errOwnerSelfAttestPermanent, verify.ErrAuthorityNotReady)
	}

	tlPriv, edPriv, keyID, err := a.localOwnerKey()
	if err != nil {
		return fmt.Errorf("%w: %w", errOwnerSelfAttestNotAuthority, err)
	}
	defer clear(edPriv)
	// Best-effort zeroing of Go struct value; stack/value copies cannot be guaranteed zeroed by the runtime (N-5).
	defer func() { tlPriv = key.TLPrivate{} }()
	_ = tlPriv
	if _, active := snap.ActiveKeyIDs[keyID]; !active || snap.PermanentlyRemovedKeyIDs[keyID] {
		return fmt.Errorf("%w: %w", errOwnerSelfAttestNotAuthority, verify.ErrUnknownAuthorityKey)
	}

	st, err := a.liveNodeStatus(ctx)
	if err != nil {
		return fmt.Errorf("read local node status: %w", err)
	}
	if st == nil || st.Self == nil || st.Self.PublicKey.IsZero() {
		return errors.New("penlock: local node status missing self public key")
	}
	selfRaw32 := penlock.NodePublicBytes(st.Self.PublicKey)
	if selfRaw32 == ([penlock.PubKeySize]byte{}) {
		return errors.New("penlock: zero local node public key")
	}
	if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && selfRaw32 == snap.CoreNodePubKey {
		return fmt.Errorf("%w: %w", errOwnerSelfAttestPermanent, verify.ErrCoreNodeForbidden)
	}
	if rev.IsNodePubKeyRevoked(selfRaw32) {
		return fmt.Errorf("%w: self node public key is revoked: %w", errOwnerSelfAttestPermanent, verify.ErrRevoked)
	}

	nowUnix := a.now().Unix()
	if _, verr := a.PenLockMgr.VerifyShareCaller(selfRaw32, nowUnix); verr == nil {
		return nil
	} else if !errors.Is(verr, penlockrt.ErrAttestationNotFound) {
		return fmt.Errorf("%w: existing self attestation check failed: %w", errOwnerSelfAttestPermanent, verr)
	}

	if rev.HasActiveGap(snap) {
		return fmt.Errorf("%w: %w", errOwnerSelfAttestPermanent, verify.ErrRevLogGap)
	}
	if err := verify.CheckClock(nowUnix, pin.OwnerWatermarkUnix); err != nil {
		return fmt.Errorf("%w: %w", errOwnerSelfAttestPermanent, err)
	}

	if hc == nil {
		return errors.New("penlock: mesh HTTP client unavailable")
	}

	var me penapi.MeView
	if code, err := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodGet, "/me", nil, &me); err != nil {
		return fmt.Errorf("fetch /api/me (HTTP %d): %w", code, err)
	}
	if me.IsOwner == nil || !*me.IsOwner {
		return fmt.Errorf("%w: control /api/me does not confirm owner role", errOwnerSelfAttestPermanent)
	}
	handle := strings.ToLower(strings.TrimSpace(me.Member.Handle))
	if err := penlock.ValidateHandle(handle); err != nil {
		return fmt.Errorf("%w: invalid owner handle from /api/me: %w", errOwnerSelfAttestPermanent, err)
	}

	memberUID := strings.TrimSpace(me.Member.UID)
	if memberUID == "" {
		var members []adminMemberRecord
		if code, err := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodGet, "/admin/members", nil, &members); err != nil {
			return fmt.Errorf("fetch /api/admin/members (HTTP %d): %w", code, err)
		}
		for _, m := range members {
			if strings.EqualFold(strings.TrimSpace(m.Handle), handle) {
				cand := strings.TrimSpace(m.UID)
				if memberUID != "" && cand != memberUID {
					return fmt.Errorf("%w: ambiguous member_uid for handle %q in /api/admin/members", errOwnerSelfAttestPermanent, handle)
				}
				memberUID = cand
			}
		}
	}
	if err := penlock.ValidateUUIDv7(memberUID); err != nil {
		return fmt.Errorf("%w: invalid owner member_uid %q: %w", errOwnerSelfAttestPermanent, memberUID, err)
	}
	if rev.IsMemberRevoked(memberUID, 1) {
		return fmt.Errorf("%w: member %s is revoked: %w", errOwnerSelfAttestPermanent, memberUID, verify.ErrRevoked)
	}
	if _, cerr := crossCheckMemberIdentityAgainstLocalPin(pin, memberUID, handle); cerr != nil {
		return fmt.Errorf("%w: C6 member identity cross-check failed: %w", errOwnerSelfAttestPermanent, cerr)
	}

	deviceLabel := strings.TrimSpace(a.Cfg.Hostname)
	if deviceLabel == "" {
		deviceLabel = strings.TrimSpace(st.Self.HostName)
	}
	attRaw, err := penlock.SignDeviceAttestation(edPriv, penlock.DeviceAttestation{
		Version:     penlock.SchemaVersion,
		PenZone:     a.Cfg.Zone,
		TKAStateID:  snap.TKAStateID[:],
		NodePubKey:  selfRaw32[:],
		MemberID:    memberUID,
		Handle:      handle,
		Kind:        penlock.KindPersonal,
		DeviceLabel: deviceLabel,
		Role:        penlock.RoleOwner,
		RoleEpoch:   1,
		TKAHead:     snap.Head[:],
		IssuedAt:    nowUnix,
		ExpiresAt:   nowUnix + penLockDeviceTTLSeconds,
	})
	if err != nil {
		return fmt.Errorf("%w: sign owner self DeviceAttestation: %w", errOwnerSelfAttestPermanent, err)
	}

	if err := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
		DeviceAttestations: []string{base64.StdEncoding.EncodeToString(attRaw)},
	}); err != nil {
		return fmt.Errorf("push owner self DeviceAttestation: %w", err)
	}
	if _, err := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); err != nil {
		return fmt.Errorf("sync Pen Lock state after owner self-attestation: %w", err)
	}
	if _, err := a.PenLockMgr.VerifyShareCaller(selfRaw32, a.now().Unix()); err != nil {
		return fmt.Errorf("verify owner self DeviceAttestation after sync: %w", err)
	}
	if logger != nil {
		logger.Info("published owner self DeviceAttestation", "zone", a.Cfg.Zone, "handle", handle)
	}
	return nil
}

// rpcPenLockInitAck completes the M-3 two-phase disablement-secret handoff by
// removing pending_penlock_init.json ONLY AFTER the CLI has displayed
// DisablementSecretHex to the user and acknowledged receipt.
func (a *Agent) rpcPenLockInitAck(w http.ResponseWriter, r *http.Request) {
	var req PenLockConfirmReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	journal, err := penlockrt.LoadPendingPenLockInit(a.Dir)
	if err != nil {
		writePenLockRPCError(w, http.StatusConflict, fmt.Sprintf("unreadable pending Pen Lock init journal: %v", err))
		return
	}
	if journal == nil {
		writePenLockRPCJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	if !journal.Completed {
		writePenLockRPCError(w, http.StatusConflict, "cannot acknowledge incomplete Pen Lock init journal")
		return
	}
	penlockrt.RemovePendingPenLockInit(a.Dir)
	writePenLockRPCJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// executePenLockInit runs the crash-safe, resumable Pattern B K_boot genesis
// ceremony (B-1):
//  1. Persists K_owner + disablement secret + K_boot public key in 0600
//     pending_penlock_init.json BEFORE calling TailnetLockInit (or resumes from
//     an existing journal on retry so key material is never lost).
//  2. Persists a provisional penlock.json immediately after genesis verifies
//     and BEFORE burning K_boot so a rejected burn never leaves the device
//     running unlocked with K_boot's blind NeedSignatures.
//  3. On ANY failure after journaling (ready timeout, Ctrl-C, burn rejection,
//     StateStore persist failure, reload/sign error), latches fail-closed
//     (SetPenLockGatePending(true) + closeMesh) WITHOUT deleting <dir>/node,
//     pending_penlock_init.json, or penlock.json so retry resumes cleanly.
func (a *Agent) executePenLockInit(
	ctx context.Context,
	dir string,
	lc penlockrt.LocalTKAClient,
	st *ipnstate.Status,
	writeOwnerKey func(key.TLPrivate) error,
	reloadNode func(context.Context) (penlockrt.LocalTKAClient, error),
) (*PenLockInitResp, int, error) {
	if st == nil || st.Self == nil || st.Self.PublicKey.IsZero() {
		return nil, http.StatusServiceUnavailable, errors.New("pen node is not online")
	}
	selfNP := st.Self.PublicKey

	latchFailClosedPreserveKeys := func(cause error, writeTamper bool) {
		a.SetPenLockGatePending(true)
		a.closeMesh()
		if writeTamper && dir != "" {
			_ = WritePenLockTamperMarker(dir, cause.Error())
		}
		a.SetStartupFailure(cause)
	}

	// Step 1 (H-6 / B-1): Load existing crash-safe init journal BEFORE calling
	// resolveCoreNodePeer(st) so a post-burn resume (when core is filtered from
	// the netmap after K_boot removal) can recover CoreNodePubKeyHex from disk.
	journal, err := penlockrt.LoadPendingPenLockInit(dir)
	if err != nil {
		return nil, http.StatusConflict, fmt.Errorf("unreadable pending Pen Lock init journal (preserving keys; inspect %s): %w", penlockrt.PendingPenLockInitFilename, err)
	}

	// M-3: If genesis already completed and is only awaiting two-phase ack of
	// DisablementSecretHex, return the stored response idempotently.
	if journal != nil && journal.Completed {
		if journal.PenZone != a.Cfg.Zone {
			return nil, http.StatusConflict, fmt.Errorf("pending Pen Lock init journal zone %q does not match %q", journal.PenZone, a.Cfg.Zone)
		}
		if a.PenLockMgr.IsLocked() {
			if lc != nil {
				if err := a.PenLockMgr.CheckLockPin(ctx, lc, a.closeMesh); err != nil {
					latchFailClosedPreserveKeys(err, false)
					return nil, http.StatusConflict, fmt.Errorf("post-init CheckLockPin failed: %w", err)
				}
			}
			a.SetPenLockGatePending(false)
			latestPin := a.PenLockMgr.PinStateSnapshot()
			authKeyID := journal.AuthorityKeyID
			if authKeyID == "" {
				var kOwnerTmp key.TLPrivate
				if uerr := kOwnerTmp.UnmarshalText([]byte(journal.OwnerTLPrivate)); uerr == nil && !kOwnerTmp.IsZero() {
					if edTmp, eerr := penlock.TLPrivateToEd25519(kOwnerTmp); eerr == nil {
						authKeyID = hex.EncodeToString(edTmp.Public().(ed25519.PublicKey))
						clear(edTmp)
					}
					kOwnerTmp = key.TLPrivate{}
				}
			}
			nodePubHex := journal.NodePubKeyHex
			if nodePubHex == "" {
				selfRaw32 := penlock.NodePublicBytes(selfNP)
				nodePubHex = hex.EncodeToString(selfRaw32[:])
			}
			return &PenLockInitResp{
				PenZone:              a.Cfg.Zone,
				GenesisAUMHash:       latestPin.GenesisAUMHash,
				TKAHead:              latestPin.HeadAUMHash,
				AuthorityKeyID:       authKeyID,
				TKAStateIDHex:        latestPin.TKAStateID,
				NodePubKeyHex:        nodePubHex,
				DisablementSecretHex: journal.DisablementSecretHex,
				BackupKeyHint:        "Store your disablement secret offline and add a second Owner device soon — Hogman has no server-side key recovery.",
			}, http.StatusOK, nil
		}
	}

	coreNP, corePub, coreErr := resolveCoreNodePeer(st)
	if coreErr != nil {
		if journal != nil && journal.CoreNodePubKeyHex != "" {
			parsedCore, parsedPub, ok := parseNodeKeyCandidate(journal.CoreNodePubKeyHex)
			if !ok {
				return nil, http.StatusConflict, errors.New("pending Pen Lock init journal has invalid core_node_pubkey_hex")
			}
			coreNP = parsedCore
			corePub = parsedPub
		} else {
			return nil, http.StatusServiceUnavailable, coreErr
		}
	}

	var (
		kOwner    key.TLPrivate
		disSecret []byte
	)
	// Best-effort zeroing of Go struct value; stack/value copies cannot be guaranteed zeroed by the runtime (N-5).
	defer func() { kOwner = key.TLPrivate{} }()
	defer func() { clear(disSecret) }()

	if journal != nil {
		if journal.PenZone != a.Cfg.Zone {
			return nil, http.StatusConflict, fmt.Errorf("pending Pen Lock init journal zone %q does not match %q", journal.PenZone, a.Cfg.Zone)
		}
		if err := kOwner.UnmarshalText([]byte(journal.OwnerTLPrivate)); err != nil || kOwner.IsZero() {
			return nil, http.StatusConflict, errors.New("pending Pen Lock init journal has invalid owner key")
		}
		disSecret, err = hex.DecodeString(journal.DisablementSecretHex)
		if err != nil || len(disSecret) != 32 {
			return nil, http.StatusConflict, errors.New("pending Pen Lock init journal has invalid disablement secret")
		}
		if parsedCore, parsedPub, ok := parseNodeKeyCandidate(journal.CoreNodePubKeyHex); ok {
			coreNP = parsedCore
			corePub = parsedPub
		}
	} else {
		preStatus, serr := lc.TailnetLockStatus(ctx)
		if serr != nil {
			return nil, http.StatusServiceUnavailable, fmt.Errorf("pre-init TailnetLockStatus: %w", serr)
		}
		if preStatus == nil {
			return nil, http.StatusConflict, fmt.Errorf("%w: nil TailnetLockStatus", penlockrt.ErrGenesisTamper)
		}
		if preStatus.Enabled {
			latchFailClosedPreserveKeys(penlockrt.ErrGenesisPreInitialized, true)
			return nil, http.StatusConflict, penlockrt.ErrGenesisPreInitialized
		}
		if preStatus.PublicKey.IsZero() {
			return nil, http.StatusConflict, fmt.Errorf("%w: live node has no disposable bootstrap NetworkLockKey", penlockrt.ErrGenesisTamper)
		}
		bootPub := bytes.Clone(preStatus.PublicKey.Verifier())
		if len(bootPub) != ed25519.PublicKeySize {
			return nil, http.StatusConflict, fmt.Errorf("%w: invalid disposable bootstrap public key", penlockrt.ErrGenesisTamper)
		}

		kOwner = key.NewTLPrivate()
		ownerText, merr := kOwner.MarshalText()
		if merr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("marshal K_owner: %w", merr)
		}
		disSecret = make([]byte, 32)
		if _, rerr := rand.Read(disSecret); rerr != nil {
			clear(ownerText)
			return nil, http.StatusInternalServerError, fmt.Errorf("generate disablement secret: %w", rerr)
		}
		journal = &penlockrt.PendingPenLockInit{
			PenZone:              a.Cfg.Zone,
			OwnerTLPrivate:       string(ownerText),
			DisablementSecretHex: hex.EncodeToString(disSecret),
			BootKeyHex:           hex.EncodeToString(bootPub),
			CoreNodePubKeyHex:    hex.EncodeToString(corePub[:]),
		}
		clear(ownerText)
		if dir != "" {
			if serr := penlockrt.SavePendingPenLockInit(dir, journal); serr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("persist pre-init key journal: %w", serr)
			}
		}
	}

	edPriv, err := penlock.TLPrivateToEd25519(kOwner)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	defer clear(edPriv)
	var keyID [penlock.PubKeySize]byte
	copy(keyID[:], edPriv.Public().(ed25519.PublicKey))

	// Gate proxy traffic fail-closed for the duration of genesis init.
	a.SetPenLockGatePending(true)

	disValue := tka.DisablementKDF(disSecret)
	pinState, _, err := penlockrt.ExecuteKBootGenesisWithOptions(
		ctx,
		lc,
		a.Cfg.Zone,
		kOwner,
		corePub,
		nil,
		[][]byte{disValue},
		&penlockrt.KBootGenesisOptions{
			ResumeBootKeyHex:     journal.BootKeyHex,
			ResumeGenesisAUMHash: journal.GenesisAUMHash,
			OnProvisionalPin: func(provisional *penlockrt.PinState) error {
				if serr := a.PenLockMgr.SetPinState(provisional); serr != nil {
					return serr
				}
				journal.GenesisAUMHash = provisional.GenesisAUMHash
				journal.TKAStateIDHex = provisional.TKAStateID
				if dir != "" {
					return penlockrt.SavePendingPenLockInit(dir, journal)
				}
				return nil
			},
		},
	)
	if err != nil {
		// NEVER delete <dir>/node or pending_penlock_init.json! Latch fail-closed
		// so the device cannot run unlocked while preserving K_owner & disablement secret (B-1).
		latchFailClosedPreserveKeys(err, errors.Is(err, penlockrt.ErrGenesisPreInitialized) || errors.Is(err, penlockrt.ErrGenesisTamper))
		return nil, http.StatusConflict, fmt.Errorf("%w (K_owner and disablement secret preserved in %s; re-run 'hogman lock init' to resume)", err, penlockrt.PendingPenLockInitFilename)
	}

	// Persist persistent K_owner into StateStore, reload the live tsnet backend
	// so it signs under K_owner (instead of burned K_boot), and explicitly sign
	// ONLY selfNodeKey and verified core (100.64.0.1) under K_owner (C1/B-1).
	if err := writeOwnerKey(kOwner); err != nil {
		latchFailClosedPreserveKeys(err, false)
		return nil, http.StatusInternalServerError, fmt.Errorf("persist owner NetworkLockKey (preserved in %s; re-run 'hogman lock init' to resume): %w", penlockrt.PendingPenLockInitFilename, err)
	}
	lc2, err := reloadNode(ctx)
	if err != nil {
		latchFailClosedPreserveKeys(err, false)
		return nil, http.StatusInternalServerError, fmt.Errorf("reload node with K_owner (preserved in %s; re-run 'hogman lock init' to resume): %w", penlockrt.PendingPenLockInitFilename, err)
	}
	if err := lc2.TailnetLockSign(ctx, selfNP, nil); err != nil {
		latchFailClosedPreserveKeys(err, false)
		return nil, http.StatusBadGateway, fmt.Errorf("sign self node under K_owner (preserved in %s; re-run 'hogman lock init' to resume): %w", penlockrt.PendingPenLockInitFilename, err)
	}
	if !coreNP.IsZero() {
		if err := lc2.TailnetLockSign(ctx, coreNP, nil); err != nil {
			latchFailClosedPreserveKeys(err, false)
			return nil, http.StatusBadGateway, fmt.Errorf("sign core node under K_owner (preserved in %s; re-run 'hogman lock init' to resume): %w", penlockrt.PendingPenLockInitFilename, err)
		}
	}
	if err := a.PenLockMgr.SetPinState(pinState); err != nil {
		latchFailClosedPreserveKeys(err, false)
		return nil, http.StatusInternalServerError, fmt.Errorf("persist pen lock pin (preserved in %s; re-run 'hogman lock init' to resume): %w", penlockrt.PendingPenLockInitFilename, err)
	}
	if err := a.PenLockMgr.CheckLockPin(ctx, lc2, a.closeMesh); err != nil {
		latchFailClosedPreserveKeys(err, false)
		return nil, http.StatusConflict, fmt.Errorf("post-init CheckLockPin failed (preserved in %s; re-run 'hogman lock init' to resume): %w", penlockrt.PendingPenLockInitFilename, err)
	}

	// Ceremony finalized: open proxy gate and retain pending_penlock_init.json
	// marked Completed=true (0600 owner-only) until CLI invokes POST /pen-lock/init/ack
	// AFTER printing DisablementSecretHex to stdout (M-3).
	selfRaw32 := penlock.NodePublicBytes(selfNP)
	latestPin := a.PenLockMgr.PinStateSnapshot()
	authKeyHex := hex.EncodeToString(keyID[:])
	nodePubHex := hex.EncodeToString(selfRaw32[:])
	a.SetPenLockGatePending(false)
	if dir != "" {
		journal.Completed = true
		journal.GenesisAUMHash = latestPin.GenesisAUMHash
		journal.TKAStateIDHex = latestPin.TKAStateID
		journal.AuthorityKeyID = authKeyHex
		journal.NodePubKeyHex = nodePubHex
		if serr := penlockrt.SavePendingPenLockInit(dir, journal); serr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("persist completed Pen Lock init journal: %w", serr)
		}
		RemovePenLockTamperMarker(dir)
	}

	return &PenLockInitResp{
		PenZone:              a.Cfg.Zone,
		GenesisAUMHash:       latestPin.GenesisAUMHash,
		TKAHead:              latestPin.HeadAUMHash,
		AuthorityKeyID:       authKeyHex,
		TKAStateIDHex:        latestPin.TKAStateID,
		NodePubKeyHex:        nodePubHex,
		DisablementSecretHex: hex.EncodeToString(disSecret),
		BackupKeyHint:        "Store your disablement secret offline and add a second Owner device soon — Hogman has no server-side key recovery.",
	}, http.StatusOK, nil
}

func (a *Agent) rpcPenLockInvite(w http.ResponseWriter, r *http.Request) {
	var req PenLockInviteReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	handle := strings.ToLower(strings.TrimSpace(req.Handle))
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = penlock.RoleMember
	}
	if err := penlock.ValidateHandle(handle); err != nil || penlock.IsReservedSiteLabel(handle) {
		writePenLockRPCError(w, http.StatusBadRequest, "invalid or reserved handle")
		return
	}
	if role != penlock.RoleMember && role != penlock.RoleAdmin {
		writePenLockRPCError(w, http.StatusBadRequest, "role must be member or admin")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	pin, snap, _, err := a.PenLockMgr.Snapshots()
	if err != nil {
		writePenLockRPCError(w, http.StatusConflict, fmt.Sprintf("pen lock not active: %v", err))
		return
	}
	tlPriv, edPriv, keyID, err := a.localOwnerKey()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer clear(edPriv)
	// Best-effort zeroing of Go struct value; stack/value copies cannot be guaranteed zeroed by the runtime (N-5).
	defer func() { tlPriv = key.TLPrivate{} }()
	if _, active := snap.ActiveKeyIDs[keyID]; !active {
		writePenLockRPCError(w, http.StatusForbidden, "this device is not an active Pen Lock Owner signing key")
		return
	}
	hc, err := a.meshHTTPClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// 1. Mint underlying registrar invite first to get invite_id + raw redeem token.
	var invResp struct {
		ID        int64  `json:"id"`
		Code      string `json:"code"`
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if _, err := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodPost, "/invites", map[string]any{
		"role": role,
		"note": "pen-lock:" + handle,
	}, &invResp); err != nil {
		writePenLockRPCError(w, http.StatusBadGateway, fmt.Sprintf("mint invite: %v", err))
		return
	}
	rawCode := strings.TrimSpace(invResp.Code)
	if rawCode == "" {
		rawCode = strings.TrimSpace(invResp.Token)
	}
	if invResp.ID <= 0 || rawCode == "" {
		writePenLockRPCError(w, http.StatusBadGateway, "control returned incomplete invite")
		return
	}

	// 2. Reserve immutable (member_uid, handle) slot bound to invResp.ID.
	pm, err := penlockrt.ReservePendingMember(ctx, hc, a.Cfg.Zone, penlockrt.PendingMemberRequest{
		Handle:   handle,
		Role:     role,
		InviteID: invResp.ID,
	})
	if err != nil {
		_, _ = penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodDelete, fmt.Sprintf("/invites/%d", invResp.ID), nil, nil)
		writePenLockRPCError(w, http.StatusConflict, fmt.Sprintf("reserve pending member: %v", err))
		return
	}

	// 3. Generate fresh CSPRNG 32-byte member_seed, derive member_priv/member_pub.
	var memberSeed [ed25519.SeedSize]byte
	if _, err := rand.Read(memberSeed[:]); err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, "CSPRNG failure")
		return
	}
	defer clear(memberSeed[:])
	memberPriv := ed25519.NewKeyFromSeed(memberSeed[:])
	defer clear(memberPriv)
	memberPub := memberPriv.Public().(ed25519.PublicKey)

	// 4. Sign Layer 1 SigCredential via penlock.SignCredentialNKS + Layer 2 MemberDelegation via edPriv.
	_, sigCredBytes, err := penlock.SignCredentialNKS(tlPriv, memberPub)
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, fmt.Sprintf("sign SigCredential: %v", err))
		return
	}

	nowUnix := a.now().Unix()
	delExp := nowUnix + penLockDelegationTTLSeconds
	delRaw, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      a.Cfg.Zone,
		TKAStateID:   snap.TKAStateID[:],
		MemberID:     pm.MemberUID,
		Handle:       handle,
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      snap.Head[:],
		IssuedAt:     nowUnix,
		ExpiresAt:    delExp,
	})
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, fmt.Sprintf("sign MemberDelegation: %v", err))
		return
	}

	bundleExp := invResp.ExpiresAt
	if bundleExp <= nowUnix || bundleExp > delExp {
		bundleExp = delExp
	}
	if err := penlockrt.SubmitInviteBundle(ctx, hc, a.Cfg.Zone, penlockrt.InviteBundlePayload{
		TokenHash:        penlock.HashInviteToken(rawCode),
		MemberUID:        pm.MemberUID,
		Handle:           handle,
		SigCredential:    base64.StdEncoding.EncodeToString(sigCredBytes),
		MemberDelegation: base64.StdEncoding.EncodeToString(delRaw),
		ExpiresAt:        bundleExp,
	}); err != nil {
		_, _ = penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodDelete, fmt.Sprintf("/invites/%d", invResp.ID), nil, nil)
		writePenLockRPCError(w, http.StatusBadGateway, fmt.Sprintf("upload invite bundle: %v", err))
		return
	}

	// 5. Encode non-URL token: <pen>/<rawCode>.<b64(genesis_aum_hash || member_seed)>
	var genesis32 [penlock.HashSize]byte
	gb, _ := hex.DecodeString(pin.GenesisAUMHash)
	copy(genesis32[:], gb)
	tokenStr, err := penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            a.tokenPenIdentifier(),
		Code:           rawCode,
		GenesisAUMHash: genesis32,
		MemberSeed:     memberSeed[:],
	})
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, fmt.Sprintf("format join token: %v", err))
		return
	}

	writePenLockRPCJSON(w, http.StatusCreated, PenLockInviteResp{
		PenZone:       a.Cfg.Zone,
		Handle:        handle,
		Role:          role,
		Token:         tokenStr,
		ExpiresAtUnix: bundleExp,
	})
}

// tokenPenIdentifier returns the pen prefix for non-URL Pen Lock join/connect/relink
// tokens (<pen>/<code>.<payload>). Production pens on the default gate domain keep
// the compact single-label form (<pen>), while non-production gate domains (such as
// staging or local dev) emit the full gate host (<pen>.gate.<domain>) so `hogman join`
// and `hogman connect` reach the right control server without requiring HOGMAN_GATE_DOMAIN.
func (a *Agent) tokenPenIdentifier() string {
	short := link.ShortPenLabel(a.Cfg.Zone)
	if host := link.HostOf(a.Cfg.LoginServer); host != "" &&
		net.ParseIP(host) == nil &&
		link.ValidPublicDNSName(host) &&
		host != short+"."+link.DefaultGateDomain {
		return host
	}
	return short
}

func (a *Agent) rpcPenLockConnectCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePenLockRPCError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	hc, err := a.meshHTTPClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, status, err := a.executePenLockConnectCode(ctx, hc)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, status, resp)
}

func (a *Agent) executePenLockConnectCode(ctx context.Context, hc *http.Client) (*PenLockConnectCodeResp, int, error) {
	var statusFn func(context.Context) (*ipnstate.Status, error)
	if a.Node != nil {
		if lc, err := a.Node.LocalClient(); err == nil {
			statusFn = lc.Status
		}
	}
	return a.executePenLockConnectCodeWithDeps(ctx, statusFn, hc)
}

func (a *Agent) executePenLockConnectCodeWithDeps(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
) (*PenLockConnectCodeResp, int, error) {
	if a.PenLockMgr == nil {
		return nil, http.StatusServiceUnavailable, errors.New("pen lock runtime unavailable in this agent")
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, fmt.Errorf("pen lock not active: %w", err)
	}
	if pin == nil || !pin.Enabled {
		return nil, http.StatusConflict, errors.New("pen lock is not enabled on this pen")
	}
	gb, err := hex.DecodeString(strings.TrimSpace(pin.GenesisAUMHash))
	if err != nil || len(gb) != penlock.HashSize {
		return nil, http.StatusConflict, errors.New("pen lock pin is missing a valid genesis_aum_hash")
	}
	var genesis32 [penlock.HashSize]byte
	copy(genesis32[:], gb)
	if genesis32 == ([penlock.HashSize]byte{}) {
		return nil, http.StatusConflict, errors.New("pen lock pin has zero genesis_aum_hash")
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}

	// HGA-003: Resolve the enrolling member's UUIDv7 strictly from locally
	// verified Pen Lock state (never trusting unverified control /api/me) so
	// the offline server connect token cryptographically pins owner_member_uid.
	resolveLocalOwnerUID := func(curPin *penlockrt.PinState, curSnap verify.AuthoritySnapshot, curRev verify.RevocationState) string {
		nowUnix := a.now().Unix()
		if statusFn != nil {
			if st, serr := statusFn(ctx); serr == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() {
				selfRaw := penlock.NodePublicBytes(st.Self.PublicKey)
				if vd, verr := curPin.ResolveVerifiedDevice(curSnap, curRev, selfRaw, nowUnix); verr == nil &&
					vd.Attestation.Kind == penlock.KindPersonal &&
					penlock.ValidateUUIDv7(vd.Attestation.MemberID) == nil {
					return vd.Attestation.MemberID
				}
			}
		}
		if a.Dir != "" {
			if memberPriv, merr := penlockrt.LoadMemberPrivateKey(a.Dir); merr == nil {
				memberPub := memberPriv.Public().(ed25519.PublicKey)
				clear(memberPriv)
				if delB64, ok := curPin.MemberDelegations[hex.EncodeToString(memberPub)]; ok {
					if delRaw, derr := base64.StdEncoding.DecodeString(delB64); derr == nil {
						if del, verr := verify.VerifyMemberDelegation(curSnap, curRev, delRaw, nowUnix, curPin.OwnerWatermarkUnix); verr == nil &&
							bytes.Equal(del.MemberPubKey, memberPub) &&
							penlock.ValidateUUIDv7(del.MemberID) == nil {
							return del.MemberID
						}
					}
				}
			}
		}
		return ""
	}
	ownerMemberUID := resolveLocalOwnerUID(pin, snap, rev)
	if ownerMemberUID == "" && a.Cfg != nil && a.Cfg.Zone != "" {
		if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr == nil {
			if p2, s2, r2, serr := a.PenLockMgr.Snapshots(); serr == nil && p2 != nil {
				ownerMemberUID = resolveLocalOwnerUID(p2, s2, r2)
			}
		}
	}
	if penlock.ValidateUUIDv7(ownerMemberUID) != nil {
		return nil, http.StatusConflict, errors.New("cannot mint server setup code: locally verified personal device attestation or member delegation is required to pin owner_member_uid")
	}

	var devResp struct {
		Code      string `json:"code"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if _, err := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodPost, "/devices", map[string]any{
		"kind": penlock.KindServer,
	}, &devResp); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("mint server setup code: %w", err)
	}
	rawCode := strings.TrimSpace(devResp.Code)
	if rawCode == "" {
		return nil, http.StatusBadGateway, errors.New("control returned incomplete server setup code")
	}

	// Pin strictly to our locally verified pin.GenesisAUMHash and locally
	// verified ownerMemberUID (never trusting the control server) and emit a
	// seed-less 48-byte owner-pinned server token (HGA-003).
	tokenStr, err := penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            a.tokenPenIdentifier(),
		Code:           rawCode,
		GenesisAUMHash: genesis32,
		OwnerMemberUID: ownerMemberUID,
	})
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("format connect code token: %w", err)
	}
	return &PenLockConnectCodeResp{
		Token:     tokenStr,
		PenZone:   a.Cfg.Zone,
		ExpiresAt: devResp.ExpiresAt,
	}, http.StatusCreated, nil
}

// crossCheckMemberIdentityAgainstLocalPin checks (memberUID, handle) against
// already-verified local PinState artifacts so a compromised control server
// cannot relabel an existing member's handle onto another member's UID (C6).
func crossCheckMemberIdentityAgainstLocalPin(pin *penlockrt.PinState, memberUID, handle string) (known bool, err error) {
	if pin == nil {
		return false, nil
	}
	normHandle := strings.ToLower(strings.TrimSpace(handle))
	check := func(gotUID, gotHandle string) error {
		gH := strings.ToLower(strings.TrimSpace(gotHandle))
		if memberUID != "" && gotUID == memberUID {
			known = true
			if normHandle != "" && gH != "" && gH != normHandle {
				return fmt.Errorf("control-reported handle %q conflicts with locally verified handle %q for member_uid %s", normHandle, gH, memberUID)
			}
		}
		if normHandle != "" && gH == normHandle {
			known = true
			if memberUID != "" && gotUID != "" && gotUID != memberUID {
				return fmt.Errorf("control-reported member_uid %s conflicts with locally verified member_uid %s for handle %q", memberUID, gotUID, normHandle)
			}
		}
		return nil
	}
	for _, b64 := range pin.DeviceAttestations {
		if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
			if att, aerr := penlock.DecodeDeviceAttestation(raw); aerr == nil {
				if cerr := check(att.MemberID, att.Handle); cerr != nil {
					return false, cerr
				}
			}
		}
	}
	for _, b64 := range pin.MemberDelegations {
		if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
			if del, aerr := penlock.DecodeMemberDelegation(raw); aerr == nil {
				if cerr := check(del.MemberID, del.Handle); cerr != nil {
					return false, cerr
				}
			}
		}
	}
	return known, nil
}

// normalizeNumericSAS normalizes "123-456", "123456", or "123-456 (words...)"
// to canonical "123-456" for constant-time comparison against DeviceSAS.Numeric (C6).
func normalizeNumericSAS(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		s = s[:idx]
	}
	digits := make([]byte, 0, 6)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			digits = append(digits, c)
		} else if c != '-' {
			return "", false
		}
	}
	if len(digits) != 6 {
		return "", false
	}
	return string(digits[:3]) + "-" + string(digits[3:]), true
}

type adminDeviceRecord struct {
	ID        int64  `json:"id"`
	MemberID  int64  `json:"member_id"`
	MemberUID string `json:"member_uid"`
	Member    string `json:"member"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	NodeKey   string `json:"node_key"`
}

type adminMemberRecord struct {
	UID    string `json:"uid"`
	Handle string `json:"handle"`
	Role   string `json:"role"`
	Status string `json:"status,omitempty"`
}

func parseNodeKeyCandidate(raw string) (key.NodePublic, [penlock.PubKeySize]byte, bool) {
	var zero [penlock.PubKeySize]byte
	s := strings.TrimSpace(raw)
	if s == "" {
		return key.NodePublic{}, zero, false
	}
	var parsed key.NodePublic
	if strings.HasPrefix(strings.ToLower(s), "nodekey:") {
		if err := parsed.UnmarshalText([]byte(strings.ToLower(s))); err == nil && !parsed.IsZero() {
			return parsed, penlock.NodePublicBytes(parsed), true
		}
		return key.NodePublic{}, zero, false
	}
	lower := strings.ToLower(s)
	if len(lower) == penlock.PubKeySize*2 {
		if b, err := hex.DecodeString(lower); err == nil && len(b) == penlock.PubKeySize {
			if err := parsed.UnmarshalText([]byte("nodekey:" + lower)); err == nil && !parsed.IsZero() {
				return parsed, penlock.NodePublicBytes(parsed), true
			}
		}
	}
	return key.NodePublic{}, zero, false
}

func stripNodesSuffix(name, zone string) string {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if zone != "" {
		lz := strings.ToLower(zone)
		n = strings.TrimSuffix(n, ".nodes."+lz)
		n = strings.TrimSuffix(n, "."+lz)
	}
	return n
}

func matchesDeviceTarget(target, zone string, np key.NodePublic, raw32 [penlock.PubKeySize]byte, names ...string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	if !np.IsZero() {
		if strings.EqualFold(target, np.String()) || strings.EqualFold(target, hex.EncodeToString(raw32[:])) {
			return true
		}
		if _, targetPub, ok := parseNodeKeyCandidate(target); ok && targetPub == raw32 {
			return true
		}
	}
	normTarget := strings.ToLower(strings.TrimSuffix(target, "."))
	shortTarget := stripNodesSuffix(normTarget, zone)
	for _, name := range names {
		normName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if normName == "" {
			continue
		}
		if normTarget == normName {
			return true
		}
		if shortTarget != "" && shortTarget == stripNodesSuffix(normName, zone) {
			return true
		}
		if strings.HasPrefix(normName, normTarget+".") {
			return true
		}
	}
	return false
}

func (a *Agent) findApprovalCandidate(ctx context.Context, target string) (*PenLockPendingDeviceDTO, key.NodePublic, []byte, string, error) {
	lc, err := a.Node.LocalClient()
	if err != nil {
		return nil, key.NodePublic{}, nil, "", err
	}
	hc, _ := a.meshHTTPClient()
	return a.executeFindApprovalCandidate(ctx, lc, lc.Status, hc, target)
}

func (a *Agent) executeFindApprovalCandidate(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	target string,
) (*PenLockPendingDeviceDTO, key.NodePublic, []byte, string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, key.NodePublic{}, nil, "", errors.New("target device or node key is required")
	}
	pin, snap, _, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, key.NodePublic{}, nil, "", err
	}
	tkaSt, err := lc.TailnetLockStatus(ctx)
	if err != nil {
		return nil, key.NodePublic{}, nil, "", err
	}
	st, err := statusFn(ctx)
	if err != nil {
		return nil, key.NodePublic{}, nil, "", err
	}

	var (
		adminDevs    []adminDeviceRecord
		adminMembers []adminMemberRecord
	)
	if hc != nil {
		devCode, devErr := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodGet, "/admin/devices", nil, &adminDevs)
		if devErr == nil && devCode == http.StatusOK {
			_, _ = penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodGet, "/admin/members", nil, &adminMembers)
		}
		if devErr != nil || devCode != http.StatusOK || len(adminDevs) == 0 {
			var meResp dashboardMeAPIResp
			if mcode, merr := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodGet, "/me", nil, &meResp); merr == nil && mcode == http.StatusOK {
				meHandle := strings.ToLower(strings.TrimSpace(meResp.Member.Handle))
				meUID := strings.TrimSpace(meResp.Member.UID)
				if meHandle != "" || meUID != "" {
					adminMembers = append(adminMembers, adminMemberRecord{
						UID:    meUID,
						Handle: meHandle,
						Role:   strings.ToLower(strings.TrimSpace(meResp.Member.Role)),
						Status: strings.TrimSpace(meResp.Member.Status),
					})
				}
				for _, d := range meResp.Devices {
					if d.RemovedAt != nil {
						continue
					}
					h := strings.ToLower(strings.TrimSpace(d.Member))
					if h == "" {
						h = meHandle
					}
					uid := strings.TrimSpace(d.MemberUID)
					if uid == "" {
						uid = meUID
					}
					adminDevs = append(adminDevs, adminDeviceRecord{
						ID:        d.ID,
						MemberID:  d.MemberID,
						MemberUID: uid,
						Member:    h,
						Kind:      d.Kind,
						Name:      d.Name,
						NodeKey:   d.NodeKey,
					})
				}
			}
		}
	}

	var (
		matchedNP        key.NodePublic
		matchedName      string
		matchedKind      = penlock.KindPersonal
		matchedHandle    string
		matchedMemberUID string
	)

	// 1. Search TKA FilteredPeers (visible pending servers/peers).
	for _, fp := range tkaSt.FilteredPeers {
		if fp.NodeKey.IsZero() {
			continue
		}
		raw32 := penlock.NodePublicBytes(fp.NodeKey)
		if matchesDeviceTarget(target, a.Cfg.Zone, fp.NodeKey, raw32, fp.Name) {
			matchedNP = fp.NodeKey
			matchedName = stripNodesSuffix(fp.Name, a.Cfg.Zone)
			break
		}
	}

	// 2. Search GET /api/admin/devices (finds pending personal devices hidden
	//    from Owner netmaps by policy.go, H-5).
	if matchedNP.IsZero() {
		for _, d := range adminDevs {
			dNP, dRaw32, hasKey := parseNodeKeyCandidate(d.NodeKey)
			if !hasKey {
				continue
			}
			if matchesDeviceTarget(target, a.Cfg.Zone, dNP, dRaw32, d.Name) {
				matchedNP = dNP
				matchedName = stripNodesSuffix(d.Name, a.Cfg.Zone)
				matchedHandle = strings.ToLower(strings.TrimSpace(d.Member))
				matchedMemberUID = strings.TrimSpace(d.MemberUID)
				if d.Kind == penlock.KindServer || d.Kind == penlock.KindPersonal {
					matchedKind = d.Kind
				}
				break
			}
		}
	}

	// 3. Search live netmap peers.
	if matchedNP.IsZero() && st != nil {
		for _, p := range st.Peer {
			if p == nil || p.PublicKey.IsZero() {
				continue
			}
			raw32 := penlock.NodePublicBytes(p.PublicKey)
			if matchesDeviceTarget(target, a.Cfg.Zone, p.PublicKey, raw32, p.HostName, p.DNSName) {
				matchedNP = p.PublicKey
				matchedName = stripNodesSuffix(p.HostName, a.Cfg.Zone)
				if p.Tags != nil {
					for _, tag := range p.Tags.All() {
						if tag == "tag:server" {
							matchedKind = penlock.KindServer
						}
					}
				}
				break
			}
		}
	}

	// 4. Direct nodekey:<hex> or 64-hex pubkey fallback.
	if matchedNP.IsZero() {
		if parsed, _, ok := parseNodeKeyCandidate(target); ok {
			matchedNP = parsed
			matchedName = target
		} else {
			return nil, key.NodePublic{}, nil, "", fmt.Errorf("device %q not found in pending, admin, or live peers", target)
		}
	}

	matchedRaw32 := penlock.NodePublicBytes(matchedNP)

	// Enrich advisory handle/member_uid/kind from /api/admin/devices strictly by
	// exact node_key match FIRST, falling back to stripped hostname match (H-5).
	var enrichedDev *adminDeviceRecord
	for i := range adminDevs {
		if _, dRaw32, ok := parseNodeKeyCandidate(adminDevs[i].NodeKey); ok && dRaw32 == matchedRaw32 {
			enrichedDev = &adminDevs[i]
			break
		}
	}
	if enrichedDev == nil {
		shortMatched := stripNodesSuffix(matchedName, a.Cfg.Zone)
		shortTarget := stripNodesSuffix(target, a.Cfg.Zone)
		for i := range adminDevs {
			shortDev := stripNodesSuffix(adminDevs[i].Name, a.Cfg.Zone)
			if shortDev != "" && (shortDev == shortMatched || shortDev == shortTarget) {
				enrichedDev = &adminDevs[i]
				break
			}
		}
	}
	if enrichedDev != nil {
		if h := strings.ToLower(strings.TrimSpace(enrichedDev.Member)); h != "" {
			matchedHandle = h
		}
		if uid := strings.TrimSpace(enrichedDev.MemberUID); uid != "" {
			matchedMemberUID = uid
		}
		if enrichedDev.Kind == penlock.KindServer || enrichedDev.Kind == penlock.KindPersonal {
			matchedKind = enrichedDev.Kind
		}
		if shortDev := stripNodesSuffix(enrichedDev.Name, a.Cfg.Zone); shortDev != "" {
			matchedName = shortDev
		}
	}

	// Cross-fill member_uid <-> handle from /api/admin/members when one is missing.
	for _, m := range adminMembers {
		if matchedMemberUID == "" && matchedHandle != "" && strings.EqualFold(m.Handle, matchedHandle) {
			matchedMemberUID = strings.TrimSpace(m.UID)
		}
		if matchedHandle == "" && matchedMemberUID != "" && m.UID == matchedMemberUID {
			matchedHandle = strings.ToLower(strings.TrimSpace(m.Handle))
		}
	}

	// Cross-check immediately against verified local PinState (C6).
	knownMember, cerr := crossCheckMemberIdentityAgainstLocalPin(pin, matchedMemberUID, matchedHandle)
	if cerr != nil {
		return nil, key.NodePublic{}, nil, "", cerr
	}

	dto := &PenLockPendingDeviceDTO{
		PenZone:       a.Cfg.Zone,
		Target:        target,
		Handle:        matchedHandle,
		MemberUID:     matchedMemberUID,
		KnownMember:   knownMember,
		DeviceName:    matchedName,
		Kind:          matchedKind,
		NodePubKeyHex: hex.EncodeToString(matchedRaw32[:]),
		NodeKeyText:   matchedNP.String(),
		TKAStateIDHex: pin.TKAStateID,
	}
	_ = snap
	return dto, matchedNP, nil, matchedMemberUID, nil
}

func (a *Agent) rpcPenLockLookupApproval(w http.ResponseWriter, r *http.Request) {
	var req PenLockLookupApprovalReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	dto, _, _, _, err := a.findApprovalCandidate(ctx, req.Target)
	if err != nil {
		writePenLockRPCError(w, http.StatusNotFound, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, dto)
}

func (a *Agent) rpcPenLockApprove(w http.ResponseWriter, r *http.Request) {
	var req PenLockApproveReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	lc, err := a.Node.LocalClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hc, err := a.meshHTTPClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, fmt.Sprintf("mesh client for attestation upload: %v", err))
		return
	}
	resp, status, err := a.executePenLockApprove(ctx, lc, lc.Status, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

// resolveLocalDeviceApprover selects either this device's active Owner authority
// key (direct Layer 1 + Layer 2 signing) or its verified delegated member key,
// Layer 1 SigCredential, and Layer 2 MemberDelegation (delegated self-service
// approval for the member's own personal devices and servers).
// Caller MUST zeroize signerPriv via defer clear(signerPriv).
func (a *Agent) resolveLocalDeviceApprover(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	nowUnix int64,
) (isOwner bool, signerPriv ed25519.PrivateKey, sigCred *tka.NodeKeySignature, del *penlock.MemberDelegation, delRaw []byte, err error) {
	if _, edPriv, keyID, kerr := a.localOwnerKey(); kerr == nil {
		if _, active := snap.ActiveKeyIDs[keyID]; active && !snap.PermanentlyRemovedKeyIDs[keyID] {
			return true, edPriv, nil, nil, nil, nil
		}
		clear(edPriv)
	}
	if a.Dir == "" || pin == nil {
		return false, nil, nil, nil, nil, errors.New("this device is not an active Owner signing key and has no delegated member credentials")
	}
	memberPriv, merr := penlockrt.LoadMemberPrivateKey(a.Dir)
	if merr != nil {
		return false, nil, nil, nil, nil, errors.New("this device is neither an active Owner signing key nor a delegated Member signing device")
	}
	memberPub := memberPriv.Public().(ed25519.PublicKey)

	loadedSigCred, serr := penlockrt.LoadMemberSigCredential(a.Dir)
	if serr != nil {
		clear(memberPriv)
		return false, nil, nil, nil, nil, fmt.Errorf("local member SigCredential unavailable: %v", serr)
	}
	if verr := verifySigCredentialAgainstAuthority(snap, loadedSigCred, memberPub); verr != nil {
		clear(memberPriv)
		return false, nil, nil, nil, nil, fmt.Errorf("local member SigCredential is not valid: %v", verr)
	}

	delB64, ok := pin.MemberDelegations[hex.EncodeToString(memberPub)]
	if !ok {
		clear(memberPriv)
		return false, nil, nil, nil, nil, errors.New("local MemberDelegation not found in Pen Lock state (sync state first)")
	}
	raw, derr := base64.StdEncoding.DecodeString(delB64)
	if derr != nil {
		clear(memberPriv)
		return false, nil, nil, nil, nil, errors.New("cached local MemberDelegation is corrupt")
	}
	verifiedDel, verr := verify.VerifyMemberDelegation(snap, rev, raw, nowUnix, pin.OwnerWatermarkUnix)
	if verr != nil {
		clear(memberPriv)
		return false, nil, nil, nil, nil, fmt.Errorf("local MemberDelegation is not valid: %v", verr)
	}
	if !bytes.Equal(verifiedDel.MemberPubKey, memberPub) {
		clear(memberPriv)
		return false, nil, nil, nil, nil, errors.New("cached local MemberDelegation does not match local member key")
	}
	return false, memberPriv, &loadedSigCred, &verifiedDel, raw, nil
}

func (a *Agent) executePenLockApprove(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req PenLockApproveReq,
) (*PenLockApproveResp, int, error) {
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	if rev.HasActiveGap(snap) {
		return nil, http.StatusConflict, fmt.Errorf("cannot approve device while revocation log has an active gap: %w", verify.ErrRevLogGap)
	}
	nowUnix := a.now().Unix()
	isOwner, signerPriv, sigCred, del, delRaw, err := a.resolveLocalDeviceApprover(pin, snap, rev, nowUnix)
	if err != nil {
		return nil, http.StatusForbidden, err
	}
	defer clear(signerPriv)

	// C6 / H-5: Bind approval strictly to confirmed (NodePubKeyHex, MemberUID,
	// Handle, Kind) and FAIL CLOSED if member_uid or handle is empty so Layer 1
	// is never signed while silently skipping Layer 2 DeviceAttestation.
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != penlock.KindPersonal && kind != penlock.KindServer {
		return nil, http.StatusBadRequest, errors.New("confirmed kind must be personal or server")
	}
	nodePubHex := strings.ToLower(strings.TrimSpace(req.NodePubKeyHex))
	nodePubBytes, hexErr := hex.DecodeString(nodePubHex)
	if hexErr != nil || len(nodePubBytes) != penlock.PubKeySize {
		return nil, http.StatusBadRequest, errors.New("confirmed node_pubkey_hex (64 hex) is required")
	}
	var raw32 [penlock.PubKeySize]byte
	copy(raw32[:], nodePubBytes)
	handle := strings.ToLower(strings.TrimSpace(req.Handle))
	memberUID := strings.TrimSpace(req.MemberUID)

	if handle == "" {
		return nil, http.StatusBadRequest, errors.New("confirmed handle is required for Layer 2 DeviceAttestation")
	}
	if err := penlock.ValidateHandle(handle); err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid handle: %v", err)
	}
	if memberUID == "" {
		return nil, http.StatusBadRequest, errors.New("confirmed member_uid is required for Layer 2 DeviceAttestation")
	}
	if err := penlock.ValidateUUIDv7(memberUID); err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid member_uid: %v", err)
	}
	if _, cerr := crossCheckMemberIdentityAgainstLocalPin(pin, memberUID, handle); cerr != nil {
		return nil, http.StatusConflict, cerr
	}

	// Reject corePub, self, revoked node_pubkey, or permanently revoked member (C6).
	if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && raw32 == snap.CoreNodePubKey {
		return nil, http.StatusForbidden, errors.New("refusing to approve shared core node key as a member device")
	}
	if rev.IsNodePubKeyRevoked(raw32) {
		return nil, http.StatusConflict, errors.New("refusing to approve a revoked node_pubkey")
	}
	if rev.IsMemberPermanentlyRevoked(memberUID) {
		return nil, http.StatusConflict, errors.New("refusing to approve a device for a permanently revoked member")
	}

	// Verify SAS in constant time against canonical 6-digit numeric SAS (C6).
	wantSAS, err := penlock.ComputeDeviceSAS(a.Cfg.Zone, snap.TKAStateID, raw32, kind)
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("compute SAS: %v", err)
	}
	gotSAS, sasOK := normalizeNumericSAS(req.VerifiedSAS)
	if !sasOK || subtle.ConstantTimeCompare([]byte(gotSAS), []byte(wantSAS.Numeric)) != 1 {
		return nil, http.StatusBadRequest, errors.New("verified SAS does not match target device")
	}

	tkaSt, err := lc.TailnetLockStatus(ctx)
	if err != nil {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("TailnetLockStatus: %v", err)
	}
	st, err := statusFn(ctx)
	if err != nil {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("Status: %v", err)
	}
	if st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() && penlock.NodePublicBytes(st.Self.PublicKey) == raw32 {
		return nil, http.StatusForbidden, errors.New("refusing to self-approve local node via approve RPC")
	}

	// Strict non-owner delegated scoping BEFORE any Layer 1 or Layer 2 signing.
	var delegatedAttExp int64
	if !isOwner {
		delHandle := strings.ToLower(strings.TrimSpace(del.Handle))
		if memberUID != del.MemberID || handle != delHandle {
			return nil, http.StatusForbidden, fmt.Errorf("delegated member key can only approve devices belonging to %s", delHandle)
		}
		if !slices.Contains(del.AllowedKinds, kind) {
			return nil, http.StatusForbidden, fmt.Errorf("local MemberDelegation does not permit approving %s devices", kind)
		}
		if directB64, hasDirect := pin.DeviceAttestations["direct:"+nodePubHex]; hasDirect {
			if directRaw, derr := base64.StdEncoding.DecodeString(directB64); derr == nil {
				if _, verr := verify.VerifyDeviceAttestation(snap, rev, directRaw, raw32, nowUnix, pin.OwnerWatermarkUnix); verr == nil {
					return nil, http.StatusConflict, errors.New("cannot downgrade an owner-signed device attestation with a delegated member key")
				}
			}
		}
		delegatedAttExp = nowUnix + penLockDeviceTTLSeconds
		if del.ExpiresAt < delegatedAttExp {
			delegatedAttExp = del.ExpiresAt
		}
		if delegatedAttExp <= nowUnix {
			return nil, http.StatusForbidden, errors.New("local MemberDelegation has expired")
		}
	}

	// Resolve exact key.NodePublic matching confirmed raw32 from TKA/netmap peers
	// or directly from confirmed 32-byte pubkey (for policy-hidden personal devices).
	var targetNP key.NodePublic
	var deviceName string
	for _, fp := range tkaSt.FilteredPeers {
		if !fp.NodeKey.IsZero() && penlock.NodePublicBytes(fp.NodeKey) == raw32 {
			targetNP = fp.NodeKey
			deviceName = stripNodesSuffix(fp.Name, a.Cfg.Zone)
			break
		}
	}
	if targetNP.IsZero() && st != nil {
		for _, p := range st.Peer {
			if p != nil && !p.PublicKey.IsZero() && penlock.NodePublicBytes(p.PublicKey) == raw32 {
				targetNP = p.PublicKey
				deviceName = stripNodesSuffix(p.HostName, a.Cfg.Zone)
				break
			}
		}
	}
	if targetNP.IsZero() {
		parsed, parsedRaw, ok := parseNodeKeyCandidate(nodePubHex)
		if !ok || parsedRaw != raw32 {
			return nil, http.StatusNotFound, errors.New("confirmed node_pubkey not found in pending or live peers")
		}
		targetNP = parsed
		deviceName = stripNodesSuffix(req.Target, a.Cfg.Zone)
	}

	roleEpoch := uint64(1)
	if isOwner {
		if minEp := rev.RevokedMembers[memberUID].MinRoleEpoch; minEp > roleEpoch {
			roleEpoch = minEp
		}
	}

	var attRaw []byte
	if isOwner {
		if err := lc.TailnetLockSign(ctx, targetNP, nil); err != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("TailnetLockSign: %v", err)
		}
		if hc == nil {
			return nil, http.StatusInternalServerError, errors.New("mesh client for attestation upload unavailable")
		}
		att := penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     a.Cfg.Zone,
			TKAStateID:  snap.TKAStateID[:],
			NodePubKey:  raw32[:],
			MemberID:    memberUID,
			Handle:      handle,
			Kind:        kind,
			DeviceLabel: deviceName,
			RoleEpoch:   roleEpoch,
			TKAHead:     snap.Head[:],
			IssuedAt:    nowUnix,
			ExpiresAt:   nowUnix + penLockDeviceTTLSeconds,
		}
		if kind == penlock.KindPersonal {
			att.Role = penlock.RoleMember
		}
		var aerr error
		attRaw, aerr = penlock.SignDeviceAttestation(signerPriv, att)
		if aerr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("sign DeviceAttestation: %v", aerr)
		}
	} else {
		if hc == nil {
			return nil, http.StatusInternalServerError, errors.New("mesh client for NKS and attestation upload unavailable")
		}
		// Layer 1: single-hop SigRotation wrapping SigCredential with nextWrappingPub=nil
		// so the approved device/server NEVER receives delegation signing capability.
		_, rotBytes, rerr := penlock.SignRotationNKS(signerPriv, targetNP, *sigCred, nil)
		if rerr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("sign delegated SigRotation NKS: %v", rerr)
		}
		if serr := penlockrt.SubmitNKS(ctx, hc, a.Cfg.Zone, targetNP.String(), rotBytes); serr != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("submit delegated SigRotation NKS: %v", serr)
		}
		// Layer 2: delegated DeviceAttestation MUST have Role == "" and
		// RoleEpoch == 1 (verify.go forbids non-empty Role and non-1 RoleEpoch
		// on delegated attestations; demotion MinRoleEpoch applies only to
		// direct elevated attestations).
		att := penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     a.Cfg.Zone,
			TKAStateID:  snap.TKAStateID[:],
			NodePubKey:  raw32[:],
			MemberID:    del.MemberID,
			Handle:      del.Handle,
			Kind:        kind,
			DeviceLabel: deviceName,
			RoleEpoch:   1,
			TKAHead:     snap.Head[:],
			IssuedAt:    nowUnix,
			ExpiresAt:   delegatedAttExp,
			Delegation:  delRaw,
		}
		var aerr error
		attRaw, aerr = penlock.SignDeviceAttestation(signerPriv, att)
		if aerr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("sign delegated DeviceAttestation: %v", aerr)
		}
	}

	if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
		DeviceAttestations: []string{base64.StdEncoding.EncodeToString(attRaw)},
	}); perr != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("upload DeviceAttestation to control: %v", perr)
	}
	_ = a.PenLockMgr.MergeLocalDeviceAttestation(attRaw)
	_, _ = a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)

	return &PenLockApproveResp{
		PenZone:     a.Cfg.Zone,
		Target:      req.Target,
		Handle:      handle,
		DeviceName:  deviceName,
		Kind:        kind,
		VerifiedSAS: wantSAS.String(),
		TKAHead:     pin.HeadAUMHash,
	}, http.StatusOK, nil
}

// ------------------------------------------------ site attestation / unshare --

func normalizeSiteFQDN(rawFQDN, zone string) string {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawFQDN), "."))
	if s == "" || zone == "" {
		return s
	}
	if !strings.Contains(s, ".") {
		return s + "." + strings.ToLower(zone)
	}
	return s
}

func nextSiteSeqForFQDN(pin *penlockrt.PinState, rev verify.RevocationState, fqdn string) (uint64, error) {
	if rs, ok := rev.RevokedSites[fqdn]; ok && rs.RevokeAll {
		return 0, fmt.Errorf("site %q is permanently revoked", fqdn)
	}
	maxSeq := pin.MinObservedSiteSeq[fqdn]
	inspect := func(b64 string) {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return
		}
		if sa, err := penlock.DecodeSiteAttestation(raw); err == nil && sa.SiteSeq > maxSeq {
			maxSeq = sa.SiteSeq
		}
	}
	for _, storeKey := range []string{"direct:" + fqdn, "member:" + fqdn} {
		if b64, ok := pin.SiteAttestations[storeKey]; ok {
			inspect(b64)
		}
		for _, conflictB64 := range pin.SiteAttestationConflicts[storeKey] {
			inspect(conflictB64)
		}
	}
	if maxSeq >= math.MaxInt64 {
		return 0, fmt.Errorf("site_seq for %q reached maximum int64 ceiling", fqdn)
	}
	nextSeq := maxSeq + 1
	if minRev := rev.RevokedSites[fqdn].MinSiteSeq; minRev > nextSeq {
		if minRev > math.MaxInt64 {
			return 0, fmt.Errorf("site_seq for %q reached maximum int64 ceiling", fqdn)
		}
		nextSeq = minRev
	}
	return nextSeq, nil
}

// resolveLocalSiteSigner selects either this device's active Owner authority
// key (direct signing) or its verified delegated member private key +
// MemberDelegation (delegated signing for <app>.<handle>.<pen>).
// Caller MUST zeroize signerPriv via defer clear(signerPriv).
func (a *Agent) resolveLocalSiteSigner(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	nowUnix int64,
) (isOwner bool, signerPriv ed25519.PrivateKey, del *penlock.MemberDelegation, delRaw []byte, err error) {
	if _, edPriv, keyID, kerr := a.localOwnerKey(); kerr == nil {
		if _, active := snap.ActiveKeyIDs[keyID]; active && !snap.PermanentlyRemovedKeyIDs[keyID] {
			return true, edPriv, nil, nil, nil
		}
		clear(edPriv)
	}
	if a.Dir == "" {
		return false, nil, nil, nil, errors.New("this device is not an active Owner signing key and has no delegated member key")
	}
	memberPriv, merr := penlockrt.LoadMemberPrivateKey(a.Dir)
	if merr != nil {
		return false, nil, nil, nil, errors.New("this device is neither an active Owner signing key nor a delegated Member signing device")
	}
	memberPub := memberPriv.Public().(ed25519.PublicKey)
	delB64, ok := pin.MemberDelegations[hex.EncodeToString(memberPub)]
	if !ok {
		clear(memberPriv)
		return false, nil, nil, nil, errors.New("local MemberDelegation not found in Pen Lock state (sync state first)")
	}
	raw, derr := base64.StdEncoding.DecodeString(delB64)
	if derr != nil {
		clear(memberPriv)
		return false, nil, nil, nil, errors.New("cached local MemberDelegation is corrupt")
	}
	verifiedDel, verr := verify.VerifyMemberDelegation(snap, rev, raw, nowUnix, pin.OwnerWatermarkUnix)
	if verr != nil {
		clear(memberPriv)
		return false, nil, nil, nil, fmt.Errorf("local MemberDelegation is not valid: %v", verr)
	}
	if !slices.Contains(verifiedDel.AllowedKinds, penlock.KindServer) {
		clear(memberPriv)
		return false, nil, nil, nil, errors.New("local MemberDelegation does not permit server/site attestations")
	}
	return false, memberPriv, &verifiedDel, raw, nil
}

// resolveLocalSelfMemberIdentity extracts the local node's (memberUID, handle)
// strictly from cryptographically verified DeviceAttestations via PenLockMgr
// (zero control calls; fails closed on invalid, expired, revoked, or conflicting
// attestations).
func (a *Agent) resolveLocalSelfMemberIdentity(
	ctx context.Context,
	pin *penlockrt.PinState,
	statusFn func(context.Context) (*ipnstate.Status, error),
) (memberUID, handle string) {
	if statusFn == nil || pin == nil || a.PenLockMgr == nil {
		return "", ""
	}
	st, err := statusFn(ctx)
	if err != nil || st == nil || st.Self == nil || st.Self.PublicKey.IsZero() {
		return "", ""
	}
	selfRaw := penlock.NodePublicBytes(st.Self.PublicKey)
	vd, verr := a.PenLockMgr.VerifyDevice(selfRaw, a.now().Unix())
	if verr != nil || penlock.ValidateUUIDv7(vd.Attestation.MemberID) != nil {
		return "", ""
	}
	return vd.Attestation.MemberID, vd.Attestation.Handle
}

// lookupLocalVerifiedMemberHandle returns the locally verified handle for
// memberUID from pin.DeviceAttestations or pin.MemberDelegations.
func lookupLocalVerifiedMemberHandle(pin *penlockrt.PinState, memberUID string) (handle string, known bool) {
	if pin == nil || penlock.ValidateUUIDv7(memberUID) != nil {
		return "", false
	}
	for _, b64 := range pin.DeviceAttestations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		att, aerr := penlock.DecodeDeviceAttestation(raw)
		if aerr == nil && att.MemberID == memberUID {
			return strings.ToLower(strings.TrimSpace(att.Handle)), true
		}
	}
	for _, b64 := range pin.MemberDelegations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		del, aerr := penlock.DecodeMemberDelegation(raw)
		if aerr == nil && del.MemberID == memberUID {
			return strings.ToLower(strings.TrimSpace(del.Handle)), true
		}
	}
	return "", false
}

func (a *Agent) resolveSelfMemberIdentity(
	ctx context.Context,
	pin *penlockrt.PinState,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
) (memberUID, handle string) {
	if uid, h := a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn); uid != "" {
		return uid, h
	}
	if hc != nil {
		var me penapi.MeView
		if _, err := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodGet, "/me", nil, &me); err == nil && me.Member.Handle != "" {
			handle = strings.ToLower(strings.TrimSpace(me.Member.Handle))
			var members []adminMemberRecord
			if _, merr := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodGet, "/admin/members", nil, &members); merr == nil {
				for _, m := range members {
					if strings.EqualFold(m.Handle, handle) && penlock.ValidateUUIDv7(m.UID) == nil {
						if _, cerr := crossCheckMemberIdentityAgainstLocalPin(pin, m.UID, handle); cerr != nil {
							return "", ""
						}
						return m.UID, handle
					}
				}
			}
		}
	}
	return "", handle
}

func (a *Agent) rpcPenLockLookupSiteApproval(w http.ResponseWriter, r *http.Request) {
	var req PenLockLookupSiteApprovalReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	lc, err := a.Node.LocalClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hc, _ := a.meshHTTPClient()
	dto, status, err := a.executeLookupSiteApproval(ctx, lc, lc.Status, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, dto)
}

func (a *Agent) executeLookupSiteApproval(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req PenLockLookupSiteApprovalReq,
) (*PenLockPendingSiteDTO, int, error) {
	fqdn := normalizeSiteFQDN(req.FQDN, a.Cfg.Zone)
	if fqdn == "" {
		return nil, http.StatusBadRequest, errors.New("site fqdn is required")
	}
	if strings.TrimSpace(req.Target) == "" {
		return nil, http.StatusBadRequest, errors.New("target server device or node key is required")
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	nowUnix := a.now().Unix()
	isOwner, signerPriv, del, _, serr := a.resolveLocalSiteSigner(pin, snap, rev, nowUnix)
	if serr != nil {
		return nil, http.StatusForbidden, serr
	}
	clear(signerPriv)

	if isOwner {
		if err := penlock.ValidateSiteFQDNForOwner(fqdn, a.Cfg.Zone); err != nil {
			return nil, http.StatusBadRequest, err
		}
	} else {
		if err := penlock.ValidateSiteFQDNForDelegation(fqdn, a.Cfg.Zone, del.Handle); err != nil {
			return nil, http.StatusForbidden, err
		}
	}

	cand, targetNP, _, _, err := a.executeFindApprovalCandidate(ctx, lc, statusFn, hc, req.Target)
	if err != nil {
		return nil, http.StatusNotFound, err
	}
	raw32 := penlock.NodePublicBytes(targetNP)
	if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && raw32 == snap.CoreNodePubKey {
		return nil, http.StatusForbidden, errors.New("refusing to bind a site to shared core node key")
	}
	if rev.IsNodePubKeyRevoked(raw32) {
		return nil, http.StatusConflict, errors.New("target server node_pubkey is revoked")
	}

	// Prefer locally verified server DeviceAttestation identity if present.
	nodeHex := hex.EncodeToString(raw32[:])
	memberUID := cand.MemberUID
	handle := cand.Handle
	deviceName := cand.DeviceName
	var (
		resolvedServerVD verify.VerifiedDevice
		resolvedServerOK bool
	)
	if !isOwner {
		if vd, verr := pin.ResolveVerifiedDeviceForMember(snap, rev, raw32, del.MemberID, nowUnix); verr == nil {
			resolvedServerVD = vd
			resolvedServerOK = true
		}
	} else {
		if vd, verr := pin.ResolveVerifiedDevice(snap, rev, raw32, nowUnix); verr == nil {
			resolvedServerVD = vd
			resolvedServerOK = true
		}
	}
	if resolvedServerOK && resolvedServerVD.Attestation.Kind == penlock.KindServer {
		memberUID = resolvedServerVD.Attestation.MemberID
		handle = resolvedServerVD.Attestation.Handle
		if resolvedServerVD.Attestation.DeviceLabel != "" {
			deviceName = resolvedServerVD.Attestation.DeviceLabel
		}
	}
	if !isOwner {
		if memberUID != "" && memberUID != del.MemberID {
			return nil, http.StatusForbidden, errors.New("delegated member can only approve sites on their own server devices")
		}
		memberUID = del.MemberID
		handle = del.Handle
	}
	nextSeq, err := nextSiteSeqForFQDN(pin, rev, fqdn)
	if err != nil {
		return nil, http.StatusConflict, err
	}
	return &PenLockPendingSiteDTO{
		PenZone:       a.Cfg.Zone,
		FQDN:          fqdn,
		Target:        req.Target,
		DeviceName:    deviceName,
		Handle:        handle,
		MemberUID:     memberUID,
		NodePubKeyHex: nodeHex,
		NodeKeyText:   targetNP.String(),
		TKAStateIDHex: pin.TKAStateID,
		NextSiteSeq:   nextSeq,
		IsOwnerSigner: isOwner,
	}, http.StatusOK, nil
}

func (a *Agent) rpcPenLockSiteAttest(w http.ResponseWriter, r *http.Request) {
	var req PenLockSiteAttestReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	lc, err := a.Node.LocalClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hc, err := a.meshHTTPClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, status, err := a.executePenLockSiteAttest(ctx, lc, lc.Status, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) rpcPenLockEnsureLocalServer(w http.ResponseWriter, r *http.Request) {
	var req PenLockEnsureLocalServerReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	lc, err := a.Node.LocalClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hc, err := a.meshHTTPClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, status, err := a.executePenLockEnsureLocalServer(ctx, lc, lc.Status, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

// isLocallyManagedSharesOnlyServerNode verifies that nodePub belongs to a
// co-located shares-only (--no-console) hostd server node under a.HostsBase
// (defaulting to state.HostsBase()) for a.Cfg.Zone, refusing console-enabled
// or pending-console servers and any symlink component.
func (a *Agent) isLocallyManagedSharesOnlyServerNode(nodePub [penlock.PubKeySize]byte) bool {
	if a.Cfg == nil || a.Cfg.Zone == "" || nodePub == ([penlock.PubKeySize]byte{}) {
		return false
	}
	cleanZone, err := link.ValidatePenQuery(a.Cfg.Zone)
	if err != nil {
		return false
	}
	hostsBase := strings.TrimSpace(a.HostsBase)
	if hostsBase == "" {
		hostsBase = state.HostsBase()
	}
	if hostsBase == "" {
		return false
	}
	return isLocallyManagedSharesOnlyHostNode(hostsBase, cleanZone, nodePub)
}

func isLocallyManagedSharesOnlyHostNode(hostsBase, cleanZone string, nodePub [penlock.PubKeySize]byte) bool {
	lfi, err := os.Lstat(hostsBase)
	if err != nil || lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return false
	}
	root, err := os.OpenRoot(hostsBase)
	if err != nil {
		return false
	}
	defer root.Close()

	checkNoSymlink := func(rel string, wantDir bool) bool {
		fi, err := root.Lstat(rel)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if wantDir {
			return fi.IsDir()
		}
		return fi.Mode().IsRegular()
	}

	penConfigRel := cleanZone + "/" + state.HostPenConfigFilename
	nodeDirRel := cleanZone + "/node"
	stateRel := nodeDirRel + "/tailscaled.state"
	if !checkNoSymlink(cleanZone, true) ||
		!checkNoSymlink(penConfigRel, false) ||
		!checkNoSymlink(nodeDirRel, true) ||
		!checkNoSymlink(stateRel, false) {
		return false
	}

	const maxHostPenConfigReadBytes = 256 << 10
	cf, err := root.Open(penConfigRel)
	if err != nil {
		return false
	}
	cfi, serr := cf.Stat()
	if serr != nil || !cfi.Mode().IsRegular() {
		_ = cf.Close()
		return false
	}
	cfgRaw, rerr := io.ReadAll(io.LimitReader(cf, maxHostPenConfigReadBytes+1))
	_ = cf.Close()
	if rerr != nil || len(cfgRaw) > maxHostPenConfigReadBytes {
		return false
	}
	var pc struct {
		Zone           string `json:"zone"`
		ConsoleEnabled bool   `json:"console_enabled"`
		PendingConsole bool   `json:"pending_console"`
		ConsoleFQDN    string `json:"console_fqdn"`
	}
	if err := json.Unmarshal(cfgRaw, &pc); err != nil {
		return false
	}
	if pc.Zone != cleanZone {
		return false
	}
	// Preserve L1-remaining: remote-console servers must always go through
	// explicit out-of-band Device SAS approval.
	if pc.ConsoleEnabled || pc.PendingConsole || strings.TrimSpace(pc.ConsoleFQDN) != "" {
		return false
	}

	sf, err := root.Open(stateRel)
	if err != nil {
		return false
	}
	sfi, serr := sf.Stat()
	if serr != nil || !sfi.Mode().IsRegular() {
		_ = sf.Close()
		return false
	}
	_, hostPub, perr := penlockrt.ReadNodePublicKeyFromTailscaledStateReader(sf)
	_ = sf.Close()
	return perr == nil && hostPub == nodePub
}

// executePenLockEnsureLocalServer ensures a co-located shares-only (--no-console)
// hostd server node has Layer 1 NKS and a Layer 2 KindServer DeviceAttestation
// before `hogman share` claims a name or requests ACME certificates (HGA-006).
func (a *Agent) executePenLockEnsureLocalServer(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req PenLockEnsureLocalServerReq,
) (*PenLockEnsureLocalServerResp, int, error) {
	nodeNP, nodePub, ok := parseNodeKeyCandidate(req.NodePubKeyHex)
	if !ok {
		return nil, http.StatusBadRequest, errors.New("valid 64-hex node_pubkey_hex is required")
	}
	nodeHex := hex.EncodeToString(nodePub[:])

	if !a.isLocallyManagedSharesOnlyServerNode(nodePub) {
		return nil, http.StatusForbidden, errors.New("target node is not a co-located shares-only server for this pen")
	}

	if hc != nil {
		_, _ = a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && nodePub == snap.CoreNodePubKey {
		return nil, http.StatusForbidden, errors.New("refusing to approve shared core node key")
	}
	if rev.IsNodePubKeyRevoked(nodePub) {
		return nil, http.StatusConflict, errors.New("refusing to approve revoked server node_pubkey")
	}
	if statusFn != nil {
		if st, serr := statusFn(ctx); serr == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() && penlock.NodePublicBytes(st.Self.PublicKey) == nodePub {
			return nil, http.StatusForbidden, errors.New("refusing to self-approve personal device as server")
		}
	}

	nowUnix := a.now().Unix()
	isOwner, signerPriv, sigCred, del, delRaw, err := a.resolveLocalDeviceApprover(pin, snap, rev, nowUnix)
	if err != nil {
		return nil, http.StatusForbidden, err
	}
	defer clear(signerPriv)

	var (
		hasValidServerAtt bool
		hasDirectAtt      bool
		existingMemberID  string
	)
	for _, prefix := range []string{"direct:", "member:"} {
		if b64, exists := pin.DeviceAttestations[prefix+nodeHex]; exists {
			if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
				if vd, verr := verify.VerifyDeviceAttestation(snap, rev, raw, nodePub, nowUnix, pin.OwnerWatermarkUnix); verr == nil {
					if prefix == "direct:" {
						hasDirectAtt = true
					}
					if vd.Attestation.Kind == penlock.KindServer {
						hasValidServerAtt = true
						existingMemberID = vd.Attestation.MemberID
						break
					}
				}
			}
		}
	}

	tkaFiltered := false
	if lc != nil {
		if tkaSt, terr := lc.TailnetLockStatus(ctx); terr == nil && tkaSt != nil {
			for _, fp := range tkaSt.FilteredPeers {
				if !fp.NodeKey.IsZero() && penlock.NodePublicBytes(fp.NodeKey) == nodePub {
					tkaFiltered = true
					break
				}
			}
		}
	}

	if hasValidServerAtt && !tkaFiltered {
		if !isOwner && existingMemberID != del.MemberID {
			return nil, http.StatusForbidden, errors.New("delegated member cannot approve another member's server")
		}
		return &PenLockEnsureLocalServerResp{
			PenZone:         a.Cfg.Zone,
			NodePubKeyHex:   nodeHex,
			MemberID:        existingMemberID,
			Delegated:       !isOwner,
			AlreadyApproved: true,
		}, http.StatusOK, nil
	}

	var (
		memberID string
		handle   string
		devExp   int64
	)
	if isOwner {
		memberID, handle = a.resolveSelfMemberIdentity(ctx, pin, statusFn, hc)
		devExp = nowUnix + penLockDeviceTTLSeconds
	} else {
		if !slices.Contains(del.AllowedKinds, penlock.KindServer) {
			return nil, http.StatusForbidden, errors.New("local MemberDelegation does not permit approving server devices")
		}
		if hasDirectAtt && !hasValidServerAtt {
			return nil, http.StatusConflict, errors.New("cannot downgrade an owner-signed device attestation with a delegated member key")
		}
		memberID = del.MemberID
		handle = del.Handle
		devExp = nowUnix + penLockDeviceTTLSeconds
		if del.ExpiresAt < devExp {
			devExp = del.ExpiresAt
		}
		if devExp <= nowUnix {
			return nil, http.StatusForbidden, errors.New("local MemberDelegation has expired")
		}
	}
	if penlock.ValidateUUIDv7(memberID) != nil || handle == "" {
		return nil, http.StatusBadRequest, errors.New("could not determine valid member identity for server DeviceAttestation")
	}
	if rev.IsMemberPermanentlyRevoked(memberID) {
		return nil, http.StatusConflict, errors.New("cannot approve server for permanently revoked member")
	}

	// Layer 1 NKS signing.
	if isOwner {
		if lc == nil {
			return nil, http.StatusServiceUnavailable, errors.New("local TKA client unavailable")
		}
		if err := lc.TailnetLockSign(ctx, nodeNP, nil); err != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("TailnetLockSign: %v", err)
		}
	} else {
		if hc == nil {
			return nil, http.StatusInternalServerError, errors.New("mesh client for NKS upload unavailable")
		}
		_, rotBytes, rerr := penlock.SignRotationNKS(signerPriv, nodeNP, *sigCred, nil)
		if rerr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("sign delegated SigRotation NKS: %v", rerr)
		}
		if serr := penlockrt.SubmitNKS(ctx, hc, a.Cfg.Zone, nodeNP.String(), rotBytes); serr != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("submit delegated SigRotation NKS: %v", serr)
		}
	}

	// Layer 2 KindServer DeviceAttestation.
	if !hasValidServerAtt {
		if hc == nil {
			return nil, http.StatusInternalServerError, errors.New("mesh client for attestation upload unavailable")
		}
		roleEpoch := uint64(1)
		if minEp := rev.RevokedMembers[memberID].MinRoleEpoch; minEp > roleEpoch {
			roleEpoch = minEp
		}
		devAtt := penlock.DeviceAttestation{
			Version:     penlock.SchemaVersion,
			PenZone:     a.Cfg.Zone,
			TKAStateID:  snap.TKAStateID[:],
			NodePubKey:  nodePub[:],
			MemberID:    memberID,
			Handle:      handle,
			Kind:        penlock.KindServer,
			DeviceLabel: strings.TrimSpace(req.DeviceLabel),
			RoleEpoch:   roleEpoch,
			TKAHead:     snap.Head[:],
			IssuedAt:    nowUnix,
			ExpiresAt:   devExp,
		}
		if !isOwner {
			devAtt.Delegation = delRaw
		}
		attRaw, aerr := penlock.SignDeviceAttestation(signerPriv, devAtt)
		if aerr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("sign DeviceAttestation: %v", aerr)
		}
		if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
			DeviceAttestations: []string{base64.StdEncoding.EncodeToString(attRaw)},
		}); perr != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("upload DeviceAttestation to control: %v", perr)
		}
		_ = a.PenLockMgr.MergeLocalDeviceAttestation(attRaw)
	}

	return &PenLockEnsureLocalServerResp{
		PenZone:         a.Cfg.Zone,
		NodePubKeyHex:   nodeHex,
		MemberID:        memberID,
		Delegated:       !isOwner,
		AlreadyApproved: false,
	}, http.StatusOK, nil
}

// isLocallyManagedShareNode verifies that (fqdn, nodePub) belongs to a
// co-located hostd server node under a.HostsBase (defaulting to
// state.HostsBase()) for a.Cfg.Zone with fqdn explicitly listed in pen.json
// shares[] (and never matching console_fqdn), using os.OpenRoot + Lstat checks
// for full kernel-enforced symlink containment across every path component
// (L1-remaining / M-1 / L-1).
func (a *Agent) isLocallyManagedShareNode(fqdn string, nodePub [penlock.PubKeySize]byte) (matched bool, isPrivate bool, subPen string) {
	if a.Cfg == nil || a.Cfg.Zone == "" || nodePub == ([penlock.PubKeySize]byte{}) {
		return false, false, ""
	}
	cleanZone, err := link.ValidatePenQuery(a.Cfg.Zone)
	if err != nil {
		return false, false, ""
	}
	hostsBase := strings.TrimSpace(a.HostsBase)
	if hostsBase == "" {
		hostsBase = state.HostsBase()
	}
	if hostsBase == "" {
		return false, false, ""
	}
	return isLocallyManagedHostNode(hostsBase, cleanZone, fqdn, nodePub)
}

// isLocallyManagedHostNode verifies that (fqdn, nodePub) matches a configured
// share on a co-located hostd server node at <hostsBase>/<cleanZone>/pen.json +
// node/tailscaled.state while refusing bare/wildcard/wrong-zone FQDNs,
// console_fqdn, unconfigured FQDNs not listed in pen.json shares[], and any
// symlink component.
func isLocallyManagedHostNode(hostsBase, cleanZone, fqdn string, nodePub [penlock.PubKeySize]byte) (matched bool, isPrivate bool, subPen string) {
	normFQDN, err := link.ValidatePenQuery(fqdn)
	if err != nil || strings.Contains(normFQDN, "*") {
		return false, false, ""
	}
	suffix := "." + cleanZone
	if !strings.HasSuffix(normFQDN, suffix) || len(normFQDN) <= len(suffix) {
		return false, false, ""
	}

	lfi, err := os.Lstat(hostsBase)
	if err != nil || lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return false, false, ""
	}
	root, err := os.OpenRoot(hostsBase)
	if err != nil {
		return false, false, ""
	}
	defer root.Close()

	checkNoSymlink := func(rel string, wantDir bool) bool {
		fi, err := root.Lstat(rel)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if wantDir {
			return fi.IsDir()
		}
		return fi.Mode().IsRegular()
	}

	penConfigRel := cleanZone + "/" + state.HostPenConfigFilename
	nodeDirRel := cleanZone + "/node"
	stateRel := nodeDirRel + "/tailscaled.state"
	if !checkNoSymlink(cleanZone, true) ||
		!checkNoSymlink(penConfigRel, false) ||
		!checkNoSymlink(nodeDirRel, true) ||
		!checkNoSymlink(stateRel, false) {
		return false, false, ""
	}

	const maxHostPenConfigReadBytes = 256 << 10
	cf, err := root.Open(penConfigRel)
	if err != nil {
		return false, false, ""
	}
	cfi, serr := cf.Stat()
	if serr != nil || !cfi.Mode().IsRegular() {
		_ = cf.Close()
		return false, false, ""
	}
	cfgRaw, rerr := io.ReadAll(io.LimitReader(cf, maxHostPenConfigReadBytes+1))
	_ = cf.Close()
	if rerr != nil || len(cfgRaw) > maxHostPenConfigReadBytes {
		return false, false, ""
	}
	var pc struct {
		Zone        string `json:"zone"`
		ConsoleFQDN string `json:"console_fqdn"`
		Shares      []struct {
			FQDN    string `json:"fqdn"`
			Private bool   `json:"private"`
			SubPen  string `json:"subpen,omitempty"`
		} `json:"shares"`
	}
	if err := json.Unmarshal(cfgRaw, &pc); err != nil {
		return false, false, ""
	}
	if pc.Zone != cleanZone {
		return false, false, ""
	}

	// Never skip Site SAS for the remote console FQDN, even if it was also
	// maliciously inserted into shares[].
	normConsole := normalizeSiteFQDN(pc.ConsoleFQDN, cleanZone)
	if normConsole != "" && strings.EqualFold(normFQDN, normConsole) {
		return false, false, ""
	}

	// Require an exact normalized match in pen.json's configured shares[].
	foundShare := false
	sharePrivate := false
	shareSubPen := ""
	for _, sh := range pc.Shares {
		normShare := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sh.FQDN)), ".")
		if normShare != "" && strings.EqualFold(normFQDN, normShare) {
			sp := strings.ToLower(strings.TrimSpace(sh.SubPen))
			if sp != "" {
				if penlock.ValidateSubPenSlug(sp) != nil {
					return false, false, ""
				}
				labels, lerr := penlock.SiteRelativeLabels(normFQDN, cleanZone)
				if lerr != nil || len(labels) != 2 || labels[1] != sp {
					return false, false, ""
				}
			}
			foundShare = true
			if sh.Private {
				sharePrivate = true
			}
			shareSubPen = sp
		}
	}
	if !foundShare {
		return false, false, ""
	}

	sf, err := root.Open(stateRel)
	if err != nil {
		return false, false, ""
	}
	sfi, serr := sf.Stat()
	if serr != nil || !sfi.Mode().IsRegular() {
		_ = sf.Close()
		return false, false, ""
	}
	_, hostPub, perr := penlockrt.ReadNodePublicKeyFromTailscaledStateReader(sf)
	_ = sf.Close()
	if perr != nil || hostPub != nodePub {
		return false, false, ""
	}
	return true, sharePrivate, shareSubPen
}

func (a *Agent) executePenLockSiteAttest(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req PenLockSiteAttestReq,
) (*PenLockSiteAttestResp, int, error) {
	fqdn := normalizeSiteFQDN(req.FQDN, a.Cfg.Zone)
	if fqdn == "" {
		return nil, http.StatusBadRequest, errors.New("site fqdn is required")
	}
	// I-123: enforce co-located server auto-attest invariants agent-side so no
	// caller can bypass explicit owner_override=false, rebind/collision refusal,
	// strict owner FQDN validation, or punycode rejection.
	if req.EnsureServerDevice {
		if req.OwnerOverride == nil || *req.OwnerOverride {
			return nil, http.StatusBadRequest, errors.New("owner_override must be explicitly false for co-located server auto-attest")
		}
		if !req.RefuseRebind && !req.RefuseAnyExisting {
			return nil, http.StatusBadRequest, errors.New("refuse_rebind or refuse_any_existing is required for co-located server auto-attest")
		}
		if err := penlock.ValidateSiteFQDNForOwner(fqdn, a.Cfg.Zone); err != nil {
			return nil, http.StatusBadRequest, err
		}
		if hasPunycodeLabel(fqdn) {
			return nil, http.StatusBadRequest, errors.New("punycode (xn--) labels are not allowed for co-located server auto-attest")
		}
	}
	if hc != nil {
		if _, syncErr := a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone); syncErr != nil && (req.RefuseRebind || req.RefuseAnyExisting) {
			return nil, http.StatusConflict, fmt.Errorf("%w: failed to sync Pen Lock state before attesting %s: %v", errSiteBindingConflict, fqdn, syncErr)
		}
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	if rev.HasActiveGap(snap) {
		return nil, http.StatusConflict, fmt.Errorf("%w: cannot attest site while revocation log has an active gap: %w", errSiteBindingConflict, verify.ErrRevLogGap)
	}
	nodeNP, nodePub, ok := parseNodeKeyCandidate(req.NodePubKeyHex)
	if !ok {
		return nil, http.StatusBadRequest, errors.New("valid 64-hex node_pubkey_hex is required")
	}
	nodeHex := hex.EncodeToString(nodePub[:])
	if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && nodePub == snap.CoreNodePubKey {
		return nil, http.StatusForbidden, errors.New("refusing to bind site to shared core node key")
	}
	if rev.IsNodePubKeyRevoked(nodePub) {
		return nil, http.StatusConflict, errors.New("refusing to bind site to revoked server node_pubkey")
	}
	if statusFn != nil {
		if st, serr := statusFn(ctx); serr == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() && penlock.NodePublicBytes(st.Self.PublicKey) == nodePub {
			return nil, http.StatusForbidden, errors.New("refusing to bind site to personal device node_pubkey")
		}
	}

	nowUnix := a.now().Unix()
	if req.RefuseRebind || req.RefuseAnyExisting {
		existing, hasExisting, berr := resolveActiveSiteBinding(pin, snap, rev, fqdn, nowUnix)
		if berr != nil {
			return nil, http.StatusConflict, fmt.Errorf("%w: cannot verify existing binding for %s: %v", errSiteBindingConflict, fqdn, berr)
		}
		if hasExisting {
			if req.RefuseAnyExisting {
				return nil, http.StatusConflict, fmt.Errorf("%w: site %s collides with an existing active site", errSiteBindingConflict, fqdn)
			}
			if existing.NodePubKey != nodePub {
				return nil, http.StatusConflict, fmt.Errorf("%w: site %s is already attested to a different server", errSiteBindingConflict, fqdn)
			}
		}
	}
	isOwner, signerPriv, del, delRaw, serr := a.resolveLocalSiteSigner(pin, snap, rev, nowUnix)
	if serr != nil {
		return nil, http.StatusForbidden, serr
	}
	defer clear(signerPriv)

	var ownerOverride bool
	if isOwner {
		if err := penlock.ValidateSiteFQDNForOwner(fqdn, a.Cfg.Zone); err != nil {
			return nil, http.StatusBadRequest, err
		}
		ownerOverride = true
		if req.OwnerOverride != nil {
			ownerOverride = *req.OwnerOverride
		}
	} else {
		if req.OwnerOverride != nil && *req.OwnerOverride {
			return nil, http.StatusForbidden, errors.New("owner_override is forbidden on delegated member SiteAttestation")
		}
		if err := penlock.ValidateSiteFQDNForDelegation(fqdn, a.Cfg.Zone, del.Handle); err != nil {
			return nil, http.StatusForbidden, err
		}
		ownerOverride = false
	}

	// L1-remaining: only bypass out-of-band Site SAS and allow auto Layer 1
	// TailnetLockSign + KindServer DeviceAttestation when nodePub is verified to
	// belong to a co-located hostd server node (a.HostsBase / state.HostsBase())
	// with fqdn explicitly listed in pen.json shares[] (and never console_fqdn).
	localShareVerified := false
	localSharePrivate := false
	localShareSubPen := ""
	if req.EnsureServerDevice {
		localShareVerified, localSharePrivate, localShareSubPen = a.isLocallyManagedShareNode(fqdn, nodePub)
	}
	if localShareVerified && localSharePrivate {
		if !isValidPrivateShareFQDNForSubPen(fqdn, a.Cfg.Zone, localShareSubPen) {
			if localShareSubPen != "" {
				return nil, http.StatusBadRequest, fmt.Errorf("private sub-pen share fqdn %q must use a 12-character random label under %s", fqdn, localShareSubPen)
			}
			return nil, http.StatusBadRequest, fmt.Errorf("private share fqdn %q must use a single 12-character random label", fqdn)
		}
		if !req.RefuseAnyExisting {
			return nil, http.StatusBadRequest, errors.New("refuse_any_existing is required for private co-located server auto-attest")
		}
	}

	// Headless/remote server confirmation (L1 / H-4): require and verify
	// out-of-band ComputeSiteSAS server-side whenever !localShareVerified.
	var verifiedSASDisplay string
	if !localShareVerified && strings.TrimSpace(req.ExpectedSAS) == "" {
		return nil, http.StatusBadRequest, errors.New("verified Site SAS (expected_sas) is required")
	}
	if strings.TrimSpace(req.ExpectedSAS) != "" {
		wantSAS, sasErr := penlock.ComputeSiteSAS(a.Cfg.Zone, snap.TKAStateID, nodePub, fqdn)
		if sasErr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("compute site SAS: %v", sasErr)
		}
		gotSAS, sasOK := normalizeNumericSAS(req.ExpectedSAS)
		if !sasOK || subtle.ConstantTimeCompare([]byte(gotSAS), []byte(wantSAS.Numeric)) != 1 {
			return nil, http.StatusBadRequest, errors.New("verified Site SAS does not match target site and server")
		}
		verifiedSASDisplay = wantSAS.String()
	}

	// Resolve site MemberID & Handle (must match hosting server's verified DeviceAttestation if present).
	var (
		hasServerAtt bool
		memberID     string
		handle       string
	)
	var (
		srvVD  verify.VerifiedDevice
		srvErr error
	)
	if !isOwner {
		srvVD, srvErr = pin.ResolveVerifiedDeviceForMember(snap, rev, nodePub, del.MemberID, nowUnix)
	} else if reqUID := strings.TrimSpace(req.MemberUID); reqUID != "" && penlock.ValidateUUIDv7(reqUID) == nil {
		srvVD, srvErr = pin.ResolveVerifiedDeviceForMember(snap, rev, nodePub, reqUID, nowUnix)
	} else {
		srvVD, srvErr = pin.ResolveVerifiedDevice(snap, rev, nodePub, nowUnix)
	}
	if errors.Is(srvErr, verify.ErrDeviceAttestationConflict) {
		return nil, http.StatusConflict, errors.New("conflicting delegated DeviceAttestations for target server node_pubkey")
	}
	if srvErr == nil && srvVD.Attestation.Kind == penlock.KindServer {
		hasServerAtt = true
		memberID = srvVD.Attestation.MemberID
		handle = srvVD.Attestation.Handle
	}
	if hasServerAtt {
		if reqUID := strings.TrimSpace(req.MemberUID); reqUID != "" && reqUID != memberID {
			return nil, http.StatusConflict, errors.New("member_uid conflicts with verified server DeviceAttestation")
		}
		if !isOwner && del.MemberID != memberID {
			return nil, http.StatusForbidden, errors.New("delegated member cannot attest a site on another member's server")
		}
	} else {
		if !isOwner {
			memberID = del.MemberID
			handle = del.Handle
		} else if reqUID := strings.TrimSpace(req.MemberUID); reqUID != "" {
			if err := penlock.ValidateUUIDv7(reqUID); err != nil {
				return nil, http.StatusBadRequest, fmt.Errorf("invalid member_uid: %v", err)
			}
			// M3: never accept an unverified control-supplied member_uid; require
			// that reqUID is backed by a locally verified attestation or delegation.
			localHandle, known := lookupLocalVerifiedMemberHandle(pin, reqUID)
			if !known {
				return nil, http.StatusConflict, errors.New("member_uid is not backed by any locally verified attestation or delegation")
			}
			memberID = reqUID
			handle = localHandle
		} else {
			memberID, handle = a.resolveSelfMemberIdentity(ctx, pin, statusFn, hc)
		}
	}
	if penlock.ValidateUUIDv7(memberID) != nil {
		return nil, http.StatusBadRequest, errors.New("could not determine valid member_uid for SiteAttestation")
	}
	if rev.IsMemberPermanentlyRevoked(memberID) {
		return nil, http.StatusConflict, errors.New("cannot attest site for permanently revoked member")
	}

	// Sub-Pen SiteAttestation enforcement (§5.3, SP-CRIT-03, SP-HIGH-04, SP-MED-20):
	// Any 2-label <app>.<slug>.<zone> matching a known/deleted sub-pen OR any
	// request specifying ExpectedSubPen MUST be signed directly by the Owner,
	// requires a valid non-deleted SubPenPolicy, forces OwnerOverride=false when
	// memberID is in policy.MemberIDs, and permits OwnerOverride=true ONLY when
	// local verified self identity (never control /me) equals memberID.
	expectedSubPen := strings.ToLower(strings.TrimSpace(req.ExpectedSubPen))
	relLabels, relErr := penlock.SiteRelativeLabels(fqdn, a.Cfg.Zone)
	if expectedSubPen != "" {
		if serr := penlock.ValidateSubPenSlug(expectedSubPen); serr != nil {
			return nil, http.StatusBadRequest, fmt.Errorf("invalid expected_subpen: %v", serr)
		}
		if relErr != nil || len(relLabels) != 2 || relLabels[1] != expectedSubPen {
			return nil, http.StatusBadRequest, fmt.Errorf("site fqdn %q does not match expected sub-pen %q", fqdn, expectedSubPen)
		}
	}
	if relErr == nil && len(relLabels) == 2 {
		subSlug := relLabels[1]
		subView := penlockrt.BuildSubPenPolicyViewFromPinState(pin)
		var (
			cands  [][]byte
			minObs uint64
		)
		if subView != nil {
			cands = subView.PoliciesBySlug[subSlug]
			minObs = subView.MinObservedSeq[subSlug]
		}
		hasKnownSubPen := len(cands) > 0 || minObs > 0 || rev.HasSubPenRevocation(subSlug)
		if hasKnownSubPen || expectedSubPen != "" {
			if !isOwner {
				return nil, http.StatusForbidden, errors.New("sub-pen shares require Owner approval on a locked pen")
			}
			if rev.IsSubPenDeleted(subSlug) {
				return nil, http.StatusConflict, fmt.Errorf("cannot attest site in permanently deleted sub-pen %q", subSlug)
			}
			spRes, spErr := verify.ResolveSubPenPolicy(
				snap, rev, subSlug,
				cands, minObs,
				nowUnix, pin.OwnerWatermarkUnix,
			)
			if spErr != nil {
				return nil, http.StatusConflict, fmt.Errorf("sub-pen %q policy invalid: %v", subSlug, spErr)
			}
			inSubPen := slices.Contains(spRes.Policy.MemberIDs, memberID)
			if inSubPen {
				// SP-CRIT-03: Never stamp OwnerOverride=true on a member-authorized
				// sub-pen share so future sub-pen removal immediately revokes it.
				ownerOverride = false
			} else {
				// SP-CRIT-03: Permit OwnerOverride ONLY when selfUID is resolved
				// strictly from local verified PinState (never untrusted control /me)
				// and matches memberID; otherwise fail closed 403 regardless of
				// req.OwnerOverride default.
				selfUID, _ := a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn)
				if selfUID != "" && memberID == selfUID {
					ownerOverride = true
				} else {
					return nil, http.StatusForbidden, fmt.Errorf("member is not in sub-pen %q", subSlug)
				}
			}
		}
	}

	nextSeq, err := nextSiteSeqForFQDN(pin, rev, fqdn)
	if err != nil {
		return nil, http.StatusConflict, err
	}

	siteExp := nowUnix + penLockSiteTTLSeconds
	if !isOwner && del.ExpiresAt < siteExp {
		siteExp = del.ExpiresAt
	}
	if siteExp <= nowUnix {
		return nil, http.StatusConflict, errors.New("local MemberDelegation has expired")
	}

	sa := penlock.SiteAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       a.Cfg.Zone,
		TKAStateID:    snap.TKAStateID[:],
		FQDN:          fqdn,
		NodePubKey:    nodePub[:],
		MemberID:      memberID,
		SiteSeq:       nextSeq,
		OwnerOverride: ownerOverride,
		TKAHead:       snap.Head[:],
		IssuedAt:      nowUnix,
		ExpiresAt:     siteExp,
	}
	if !isOwner {
		sa.Delegation = delRaw
	}
	saRaw, err := penlock.SignSiteAttestation(signerPriv, sa)
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("sign SiteAttestation: %v", err)
	}

	upload := penlockrt.StateUploadPayload{
		SiteAttestations: []string{base64.StdEncoding.EncodeToString(saRaw)},
	}

	// For verified local personal-device shares running alongside this membership
	// agent, ensure the share's own server node also has a valid server
	// DeviceAttestation (and Layer 1 signature when local device is Owner) so
	// ResolveSiteWithDevice succeeds. Remote servers MUST be L1-signed explicitly
	// via 'hogman devices approve', never silently via site-attest (L1-remaining).
	var devAttRaw []byte
	if localShareVerified && !hasServerAtt && handle != "" {
		if isOwner && lc != nil {
			_ = lc.TailnetLockSign(ctx, nodeNP, nil)
		}
		devExp := nowUnix + penLockDeviceTTLSeconds
		if !isOwner && del.ExpiresAt < devExp {
			devExp = del.ExpiresAt
		}
		if devExp > nowUnix {
			roleEpoch := uint64(1)
			if isOwner {
				if minEp := rev.RevokedMembers[memberID].MinRoleEpoch; minEp > roleEpoch {
					roleEpoch = minEp
				}
			}
			devAtt := penlock.DeviceAttestation{
				Version:     penlock.SchemaVersion,
				PenZone:     a.Cfg.Zone,
				TKAStateID:  snap.TKAStateID[:],
				NodePubKey:  nodePub[:],
				MemberID:    memberID,
				Handle:      handle,
				Kind:        penlock.KindServer,
				DeviceLabel: strings.TrimSpace(req.DeviceLabel),
				RoleEpoch:   roleEpoch,
				TKAHead:     snap.Head[:],
				IssuedAt:    nowUnix,
				ExpiresAt:   devExp,
			}
			if !isOwner {
				devAtt.Delegation = delRaw
			}
			raw, derr := penlock.SignDeviceAttestation(signerPriv, devAtt)
			if derr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("sign co-located server DeviceAttestation: %v", derr)
			}
			devAttRaw = raw
			upload.DeviceAttestations = []string{base64.StdEncoding.EncodeToString(raw)}
		}
	}

	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}
	if err := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, upload); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("upload SiteAttestation to control: %v", err)
	}
	if len(devAttRaw) > 0 {
		_ = a.PenLockMgr.MergeLocalDeviceAttestation(devAttRaw)
	}
	if err := a.PenLockMgr.MergeLocalSiteAttestation(saRaw); err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("merge local SiteAttestation: %v", err)
	}

	return &PenLockSiteAttestResp{
		PenZone:       a.Cfg.Zone,
		FQDN:          fqdn,
		NodePubKeyHex: nodeHex,
		MemberID:      memberID,
		SiteSeq:       nextSeq,
		OwnerOverride: ownerOverride,
		Delegated:     !isOwner,
		VerifiedSAS:   verifiedSASDisplay,
		TKAHead:       pin.HeadAUMHash,
	}, http.StatusOK, nil
}

func (a *Agent) rpcPenLockSiteUnshare(w http.ResponseWriter, r *http.Request) {
	var req PenLockSiteUnshareReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	var statusFn func(context.Context) (*ipnstate.Status, error)
	if lc, lerr := a.Node.LocalClient(); lerr == nil {
		statusFn = lc.Status
	}
	hc, err := a.meshHTTPClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, status, err := a.executePenLockSiteUnshare(ctx, statusFn, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func (a *Agent) executePenLockSiteUnshare(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	req PenLockSiteUnshareReq,
) (*PenLockSiteUnshareResp, int, error) {
	if hc != nil {
		_, _ = a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	fqdn := normalizeSiteFQDN(req.FQDN, a.Cfg.Zone)
	if fqdn == "" {
		return nil, http.StatusBadRequest, errors.New("site fqdn is required")
	}

	nowUnix := a.now().Unix()
	isOwner, signerPriv, del, delRaw, serr := a.resolveLocalSiteSigner(pin, snap, rev, nowUnix)
	if serr != nil {
		return nil, http.StatusForbidden, serr
	}
	defer clear(signerPriv)

	var ownerOverride bool
	if isOwner {
		if err := penlock.ValidateSiteFQDNForOwner(fqdn, a.Cfg.Zone); err != nil {
			return nil, http.StatusBadRequest, err
		}
		ownerOverride = true
		if req.OwnerOverride != nil {
			ownerOverride = *req.OwnerOverride
		}
	} else {
		if req.OwnerOverride != nil && *req.OwnerOverride {
			return nil, http.StatusForbidden, errors.New("owner_override is forbidden on delegated member SiteAttestation")
		}
		if err := penlock.ValidateSiteFQDNForDelegation(fqdn, a.Cfg.Zone, del.Handle); err != nil {
			return nil, http.StatusForbidden, err
		}
		ownerOverride = false
	}

	var memberID string
	if !isOwner {
		memberID = del.MemberID
	} else {
		for _, prefix := range []string{"direct:", "member:"} {
			if b64, ok := pin.SiteAttestations[prefix+fqdn]; ok {
				if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
					if sa, aerr := penlock.DecodeSiteAttestation(raw); aerr == nil && penlock.ValidateUUIDv7(sa.MemberID) == nil {
						memberID = sa.MemberID
						break
					}
				}
			}
		}
		if memberID == "" {
			memberID, _ = a.resolveSelfMemberIdentity(ctx, pin, statusFn, hc)
		}
	}
	if penlock.ValidateUUIDv7(memberID) != nil {
		return nil, http.StatusBadRequest, errors.New("could not determine valid member_uid for unshare tombstone")
	}

	nextSeq, err := nextSiteSeqForFQDN(pin, rev, fqdn)
	if err != nil {
		return nil, http.StatusConflict, err
	}
	siteExp := nowUnix + penLockSiteTTLSeconds
	if !isOwner && del.ExpiresAt < siteExp {
		siteExp = del.ExpiresAt
	}
	if siteExp <= nowUnix {
		return nil, http.StatusConflict, errors.New("local MemberDelegation has expired")
	}

	tombstone := penlock.SiteAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       a.Cfg.Zone,
		TKAStateID:    snap.TKAStateID[:],
		FQDN:          fqdn,
		NodePubKey:    []byte{}, // empty CBOR byte string = signed unshare tombstone
		MemberID:      memberID,
		SiteSeq:       nextSeq,
		OwnerOverride: ownerOverride,
		TKAHead:       snap.Head[:],
		IssuedAt:      nowUnix,
		ExpiresAt:     siteExp,
	}
	if !isOwner {
		tombstone.Delegation = delRaw
	}
	raw, err := penlock.SignSiteAttestation(signerPriv, tombstone)
	if err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("sign SiteAttestation tombstone: %v", err)
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}
	if err := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
		SiteAttestations: []string{base64.StdEncoding.EncodeToString(raw)},
	}); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("upload SiteAttestation tombstone to control: %v", err)
	}
	if err := a.PenLockMgr.MergeLocalSiteAttestation(raw); err != nil {
		return nil, http.StatusInternalServerError, fmt.Errorf("merge local SiteAttestation tombstone: %v", err)
	}

	return &PenLockSiteUnshareResp{
		PenZone:   a.Cfg.Zone,
		FQDN:      fqdn,
		MemberID:  memberID,
		SiteSeq:   nextSeq,
		Delegated: !isOwner,
		TKAHead:   pin.HeadAUMHash,
	}, http.StatusOK, nil
}

func (a *Agent) appendAndDistributeRevocationWithClients(
	ctx context.Context,
	edPriv ed25519.PrivateKey,
	keyID [penlock.PubKeySize]byte,
	targets []penlock.RevocationTarget,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
) (seq uint64, attempted, succeeded int, controlSynced bool, err error) {
	pin, snap, _, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return 0, 0, 0, false, err
	}
	seq, prevHash, keyAddedAUM, err := a.PenLockMgr.NextRevocationParams(keyID)
	if err != nil {
		return 0, 0, 0, false, err
	}
	revRaw, err := penlock.SignRevocationEntry(edPriv, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     a.Cfg.Zone,
		TKAStateID:  snap.TKAStateID[:],
		Seq:         seq,
		PrevHash:    prevHash[:],
		KeyAddedAUM: keyAddedAUM[:],
		IssuedAt:    a.now().Unix(),
		Revocations: targets,
	})
	if err != nil {
		return 0, 0, 0, false, err
	}
	if _, _, err := a.PenLockMgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		return 0, 0, 0, false, err
	}

	// H-1 / H5: Push ONLY active-signer contiguous RevocationEntries (never
	// re-pushing historical entries from removed authority keys!) directly over
	// WG :41645 to all Layer-2-verified server peers BEFORE control relay.
	activeEntries := a.PenLockMgr.ActiveRevocationEntries()
	if statusFn != nil && dialWG != nil {
		if st, serr := statusFn(ctx); serr == nil {
			serverIPs := activeVerifiedServerPeerIPs(st, pin)
			attempted = len(serverIPs)
			if attempted > 0 && len(activeEntries) > 0 {
				succeeded, _ = penlockrt.PushRevLogsToServers(ctx, dialWG, serverIPs, activeEntries)
			}
		}
	}
	if hc != nil {
		if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
			RevocationEntries: a.PenLockMgr.ActiveRevocationEntriesBase64(),
		}); perr == nil {
			controlSynced = true
		}
	}
	return seq, attempted, succeeded, controlSynced, nil
}

var errMemberNotInLocalPin = errors.New("not found in locally verified Pen Lock state")

// findMemberUIDAndRole resolves handle strictly from verified local PinState
// artifacts (never blindly trusting untrusted /api/admin/members, H5), scanning
// all entries deterministically and preferring KindPersonal attestations for role.
// Kick, demote, and all non-relink callers MUST use this strictly local helper.
func (a *Agent) findMemberUIDAndRole(handle string) (uid, role string, err error) {
	pin := a.PenLockMgr.PinStateSnapshot()
	return findMemberUIDAndRoleInPin(&pin, handle)
}

func findMemberUIDAndRoleInPin(pin *penlockrt.PinState, handle string) (uid, role string, err error) {
	handle = strings.ToLower(strings.TrimSpace(handle))
	if pin == nil {
		return "", "", fmt.Errorf("member %q %w (sync state first)", handle, errMemberNotInLocalPin)
	}
	keys := make([]string, 0, len(pin.DeviceAttestations))
	for k := range pin.DeviceAttestations {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		raw, derr := base64.StdEncoding.DecodeString(pin.DeviceAttestations[k])
		if derr != nil {
			continue
		}
		att, aerr := penlock.DecodeDeviceAttestation(raw)
		if aerr != nil || !strings.EqualFold(att.Handle, handle) {
			continue
		}
		if uid == "" {
			uid = att.MemberID
		} else if uid != att.MemberID {
			return "", "", fmt.Errorf("conflicting verified member_ids for handle %q in local cache", handle)
		}
		if att.Kind == penlock.KindPersonal && att.Role != "" {
			role = att.Role
		}
	}
	delKeys := make([]string, 0, len(pin.MemberDelegations))
	for k := range pin.MemberDelegations {
		delKeys = append(delKeys, k)
	}
	slices.Sort(delKeys)
	for _, k := range delKeys {
		raw, derr := base64.StdEncoding.DecodeString(pin.MemberDelegations[k])
		if derr != nil {
			continue
		}
		del, aerr := penlock.DecodeMemberDelegation(raw)
		if aerr != nil || !strings.EqualFold(del.Handle, handle) {
			continue
		}
		if uid == "" {
			uid = del.MemberID
		} else if uid != del.MemberID {
			return "", "", fmt.Errorf("conflicting verified member_ids for handle %q in local cache", handle)
		}
	}
	if uid == "" {
		return "", "", fmt.Errorf("member %q %w (sync state first)", handle, errMemberNotInLocalPin)
	}
	if penlock.ValidateUUIDv7(uid) != nil {
		return "", "", fmt.Errorf("member %q has invalid verified member_id in local Pen Lock state", handle)
	}
	if role == "" {
		role = penlock.RoleMember
	}
	return uid, role, nil
}

// resolveRelinkMemberIdentity resolves a relink target's (uid, role) preferring
// strictly verified local PinState artifacts. ONLY when the handle is absent
// from local Pen Lock state (pre-Pen-Lock member with zero attestations yet),
// it falls back fail-closed to GET /api/admin/members with strict active-status,
// UUIDv7, permanent-revocation, self-target, and H5 cross-handle UID collision
// guards. Kick, demote, and all non-relink paths MUST NOT call this helper.
func (a *Agent) resolveRelinkMemberIdentity(
	ctx context.Context,
	pin *penlockrt.PinState,
	rev verify.RevocationState,
	hc *http.Client,
	selfUID, selfHandle, handle string,
) (uid, role string, unattested bool, status int, err error) {
	handle = strings.ToLower(strings.TrimSpace(handle))
	uid, role, err = findMemberUIDAndRoleInPin(pin, handle)
	if err == nil {
		return uid, role, false, http.StatusOK, nil
	}
	if !errors.Is(err, errMemberNotInLocalPin) {
		return "", "", false, http.StatusConflict, err
	}
	if hc == nil {
		return "", "", false, http.StatusServiceUnavailable, fmt.Errorf("member %q not found in locally verified Pen Lock state and mesh HTTP client is unavailable", handle)
	}
	var members []adminMemberRecord
	if _, herr := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodGet, "/admin/members", nil, &members); herr != nil {
		return "", "", false, http.StatusBadGateway, fmt.Errorf("fetch /api/admin/members: %v", herr)
	}
	var matched *adminMemberRecord
	for i := range members {
		if strings.EqualFold(strings.TrimSpace(members[i].Handle), handle) {
			if matched != nil {
				return "", "", false, http.StatusBadGateway, fmt.Errorf("ambiguous member %q in /api/admin/members", handle)
			}
			m := members[i]
			matched = &m
		}
	}
	if matched == nil {
		return "", "", false, http.StatusNotFound, fmt.Errorf("member %q not found in locally verified Pen Lock state or active pen roster", handle)
	}
	memberStatus := strings.ToLower(strings.TrimSpace(matched.Status))
	if memberStatus != "active" {
		return "", "", false, http.StatusConflict, fmt.Errorf("cannot relink member %q with status %q", handle, strings.TrimSpace(matched.Status))
	}
	uid = strings.TrimSpace(matched.UID)
	if uerr := penlock.ValidateUUIDv7(uid); uerr != nil {
		return "", "", false, http.StatusBadGateway, fmt.Errorf("control returned invalid member_uid for %q: %w", handle, uerr)
	}
	if rev.IsMemberPermanentlyRevoked(uid) {
		return "", "", false, http.StatusConflict, errors.New("cannot relink a permanently revoked member")
	}
	if (selfUID != "" && uid == selfUID) || (selfHandle != "" && strings.EqualFold(handle, selfHandle)) {
		return "", "", false, http.StatusForbidden, errors.New("cannot relink your own active Owner member from this device")
	}
	// H5 cross-handle UID collision guard: ensure NO DeviceAttestation or
	// MemberDelegation in local PinState already binds uid to any other handle
	// or binds handle to any other uid.
	known, cerr := crossCheckMemberIdentityAgainstLocalPin(pin, uid, handle)
	if cerr != nil {
		return "", "", false, http.StatusConflict, cerr
	}
	if known {
		return "", "", false, http.StatusConflict, fmt.Errorf("control-reported member_uid %s for %q collides with locally verified Pen Lock state", uid, handle)
	}
	role = strings.ToLower(strings.TrimSpace(matched.Role))
	if role == "" {
		role = penlock.RoleMember
	}
	return uid, role, true, http.StatusOK, nil
}

const revocationEntryChunkSize = 128

func (a *Agent) rpcPenLockKick(w http.ResponseWriter, r *http.Request) {
	var req PenLockKickReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	hc, _ := a.meshHTTPClient()
	var (
		statusFn func(context.Context) (*ipnstate.Status, error)
		dialWG   func(ctx context.Context, network, addr string) (net.Conn, error)
	)
	if node := a.currentNode(); node != nil {
		dialWG = node.Dial
		if lc, lerr := node.LocalClient(); lerr == nil {
			statusFn = lc.Status
		}
	}
	resp, status, err := a.executePenLockKickWithDeps(
		ctx, statusFn, dialWG, hc, req.Handle, req.Reason,
		a.appendAndDistributeRevocationWithClients,
		penlockrt.RemovePendingPenLockRelink,
	)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

func validatePenLockKickReason(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errors.New("kick reason must be valid UTF-8")
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", errors.New("kick reason must not contain control or formatting characters")
		}
	}
	reason := strings.TrimSpace(raw)
	if utf8.RuneCountInString(reason) > 256 {
		return "", errors.New("kick reason must be at most 256 characters")
	}
	return reason, nil
}

func (a *Agent) executePenLockKickWithDeps(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
	rawHandle string,
	rawReason string,
	revokeChunk relinkRevokeChunkFn,
	removeJournal func(string) error,
) (*PenLockKickResp, int, error) {
	if revokeChunk == nil {
		revokeChunk = a.appendAndDistributeRevocationWithClients
	}
	if removeJournal == nil {
		removeJournal = penlockrt.RemovePendingPenLockRelink
	}
	handle := strings.ToLower(strings.TrimSpace(rawHandle))
	if err := penlock.ValidateHandle(handle); err != nil {
		return nil, http.StatusBadRequest, err
	}
	reason, err := validatePenLockKickReason(rawReason)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}

	if hc != nil && a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		// Best-effort sync so recently joined members' verified attestations/delegations
		// are visible before kicking; still succeeds offline from local PinState + gossip.
		_, _ = a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)
	}

	pin, snap, _, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	_, edPriv, keyID, err := a.localOwnerKey()
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	defer clear(edPriv)
	if _, active := snap.ActiveKeyIDs[keyID]; !active || snap.PermanentlyRemovedKeyIDs[keyID] {
		return nil, http.StatusForbidden, errors.New("this device is not an active Owner signing key")
	}
	memberUID, _, err := a.findMemberUIDAndRole(handle)
	if err != nil {
		return nil, http.StatusNotFound, err
	}

	var selfRaw32 [penlock.PubKeySize]byte
	if statusFn != nil {
		if st, serr := statusFn(ctx); serr == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() {
			selfRaw32 = penlock.NodePublicBytes(st.Self.PublicKey)
		}
	}

	// H5 / Spec §4 line 278 / Low #5: include permanent MemberID revocation
	// PLUS all known MemberPubKeys and safe NodePubKeys belonging to the kicked
	// member (sorted deterministically, never truncated, excluding self/core/
	// cross-member/direct-poisoned node keys, and chunked cleanly at 128).
	targets := []penlock.RevocationTarget{{
		TargetType: penlock.RevTargetMember,
		MemberID:   memberUID,
	}}
	delKeys := make([]string, 0, len(pin.MemberDelegations))
	for k := range pin.MemberDelegations {
		delKeys = append(delKeys, k)
	}
	slices.Sort(delKeys)
	seenMemberPubs := map[string]bool{}
	for _, k := range delKeys {
		raw, derr := base64.StdEncoding.DecodeString(pin.MemberDelegations[k])
		if derr != nil {
			continue
		}
		del, aerr := penlock.DecodeMemberDelegation(raw)
		if aerr != nil || del.MemberID != memberUID || len(del.MemberPubKey) != penlock.PubKeySize {
			continue
		}
		mpHex := hex.EncodeToString(del.MemberPubKey)
		if !seenMemberPubs[mpHex] {
			seenMemberPubs[mpHex] = true
			targets = append(targets, penlock.RevocationTarget{
				TargetType: penlock.RevTargetMemberPubKey,
				PubKey:     bytes.Clone(del.MemberPubKey),
			})
		}
	}

	devKeys := make([]string, 0, len(pin.DeviceAttestations))
	for k := range pin.DeviceAttestations {
		devKeys = append(devKeys, k)
	}
	slices.Sort(devKeys)
	guard := newNodeRevocationGuard(pin, snap, memberUID, selfRaw32, false)
	seenNodePubs := map[string]bool{}
	for _, k := range devKeys {
		// HGA-001: Never emit RevTargetNodePubKey from uncorroborated member:*
		// delegated DeviceAttestations. RevTargetMember + RevTargetMemberPubKey
		// already permanently invalidate all of the kicked member's delegated
		// attestations without letting a malicious member weaponize Owner kick
		// against innocent members' devices.
		if !strings.HasPrefix(k, "direct:") {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(pin.DeviceAttestations[k])
		if derr != nil {
			continue
		}
		att, aerr := penlock.DecodeDeviceAttestation(raw)
		if aerr != nil || len(att.Delegation) > 0 || att.MemberID != memberUID || len(att.NodePubKey) != penlock.PubKeySize {
			continue
		}
		var nk [penlock.PubKeySize]byte
		copy(nk[:], att.NodePubKey)
		if guard.isExcluded(nk, false) {
			continue
		}
		nkHex := hex.EncodeToString(nk[:])
		if !seenNodePubs[nkHex] {
			seenNodePubs[nkHex] = true
			targets = append(targets, penlock.RevocationTarget{
				TargetType: penlock.RevTargetNodePubKey,
				PubKey:     bytes.Clone(nk[:]),
			})
		}
	}

	a.relinkMu.Lock()
	var (
		lastSeq            uint64
		totalAttempted     int
		totalSucceeded     int
		allRelayOK         = true
		journalCleanupWarn string
	)
	for start := 0; start < len(targets); start += revocationEntryChunkSize {
		end := min(start+revocationEntryChunkSize, len(targets))
		cSeq, cAtt, cSucc, cRelay, cerr := revokeChunk(ctx, edPriv, keyID, targets[start:end], statusFn, dialWG, hc)
		if cerr != nil {
			a.relinkMu.Unlock()
			return nil, http.StatusConflict, cerr
		}
		lastSeq = cSeq
		totalAttempted += cAtt
		totalSucceeded += cSucc
		if !cRelay {
			allRelayOK = false
		}
	}
	// M-4 / Should-Fix #3: Clear any pending relink journal for the kicked
	// member so kicking a member with an interrupted Step 4 relink cannot
	// deadlock future relinks, and surface any removal error clearly.
	if a.Dir != "" {
		if pr, prErr := penlockrt.LoadPendingPenLockRelink(a.Dir); prErr == nil && pr != nil &&
			pr.PenZone == a.Cfg.Zone && (pr.MemberID == memberUID || strings.EqualFold(pr.Handle, handle)) {
			if rmErr := removeJournal(a.Dir); rmErr != nil {
				journalCleanupWarn = fmt.Sprintf("failed to remove %s: %v", penlockrt.PendingPenLockRelinkFilename, rmErr)
			}
		}
	}
	a.relinkMu.Unlock()

	registrarKicked := false
	if hc != nil {
		kickBody := map[string]string{}
		if reason != "" {
			kickBody["reason"] = reason
		}
		if _, kerr := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodPost, "/admin/members/"+url.PathEscape(handle)+"/kick", kickBody, nil); kerr == nil {
			registrarKicked = true
		}
	}

	return &PenLockKickResp{
		PenZone:               a.Cfg.Zone,
		Handle:                handle,
		MemberID:              memberUID,
		RevLogSeq:             lastSeq,
		DirectPushAttempted:   totalAttempted,
		DirectPushSucceeded:   totalSucceeded,
		ControlRelaySynced:    allRelayOK,
		RegistrarKicked:       registrarKicked,
		JournalCleanupWarning: journalCleanupWarn,
	}, http.StatusOK, nil
}

func (a *Agent) rpcPenLockDemote(w http.ResponseWriter, r *http.Request) {
	var req PenLockHandleReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	handle := strings.ToLower(strings.TrimSpace(req.Handle))
	if err := penlock.ValidateHandle(handle); err != nil {
		writePenLockRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	var (
		statusFn func(context.Context) (*ipnstate.Status, error)
		dialWG   func(context.Context, string, string) (net.Conn, error)
	)
	if a.Node != nil {
		if lc, lerr := a.Node.LocalClient(); lerr == nil {
			statusFn = lc.Status
		}
		dialWG = a.Node.Dial
	}
	hc, _ := a.meshHTTPClient()
	resp, status, err := a.executePenLockDemoteWithDeps(ctx, statusFn, dialWG, hc, handle)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, status, resp)
}

func (a *Agent) executePenLockDemoteWithDeps(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(context.Context, string, string) (net.Conn, error),
	hc *http.Client,
	handle string,
) (*PenLockDemoteResp, int, error) {
	if hc != nil && a.PenLockMgr != nil && a.PenLockMgr.IsLocked() {
		// Best-effort sync so recently joined members' verified attestations are visible
		// before demoting; still succeeds offline from local PinState + gossip.
		_, _ = a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)
	}

	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	_, edPriv, keyID, err := a.localOwnerKey()
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	defer clear(edPriv)
	if _, active := snap.ActiveKeyIDs[keyID]; !active || snap.PermanentlyRemovedKeyIDs[keyID] {
		return nil, http.StatusForbidden, errors.New("this device is not an active Owner signing key")
	}
	memberUID, prevRole, err := a.findMemberUIDAndRole(handle)
	if err != nil {
		return nil, http.StatusNotFound, err
	}

	var selfRaw32 [penlock.PubKeySize]byte
	if statusFn != nil {
		if st, serr := statusFn(ctx); serr == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() {
			selfRaw32 = penlock.NodePublicBytes(st.Self.PublicKey)
		}
	}

	// HGA-002: Iterate ONLY cryptographically verified direct Owner-signed
	// DeviceAttestations ("direct:" with len(Delegation) == 0), enforce
	// newNodeRevocationGuard (protecting self, core, servers, and other members),
	// and cap maxEpoch < math.MaxInt64 so maxEpoch+1 can never overflow uint64 to 0.
	nowUnix := a.now().Unix()
	guard := newNodeRevocationGuard(pin, snap, memberUID, selfRaw32, true)
	maxEpoch := rev.RevokedMembers[memberUID].MinRoleEpoch
	devKeys := make([]string, 0, len(pin.DeviceAttestations))
	for k := range pin.DeviceAttestations {
		if strings.HasPrefix(k, "direct:") {
			devKeys = append(devKeys, k)
		}
	}
	slices.Sort(devKeys)
	var personalAtts []penlock.DeviceAttestation
	for _, k := range devKeys {
		raw, derr := base64.StdEncoding.DecodeString(pin.DeviceAttestations[k])
		if derr != nil {
			continue
		}
		vd, verr := verify.VerifyDeviceAttestationUnpinned(snap, rev, raw, nowUnix, pin.OwnerWatermarkUnix)
		if verr != nil || vd.IsDelegated || len(vd.Attestation.Delegation) != 0 || vd.Attestation.MemberID != memberUID {
			continue
		}
		att := vd.Attestation
		if att.RoleEpoch > maxEpoch {
			maxEpoch = att.RoleEpoch
		}
		var nk32 [penlock.PubKeySize]byte
		copy(nk32[:], att.NodePubKey)
		if guard.isExcluded(nk32, false) {
			continue
		}
		if att.Kind == penlock.KindPersonal && !rev.IsNodePubKeyRevoked(nk32) {
			personalAtts = append(personalAtts, att)
		}
	}
	if maxEpoch >= math.MaxInt64 {
		return nil, http.StatusConflict, errors.New("member role_epoch reached maximum int64 ceiling; cannot demote further")
	}
	// H5: Valid role_epoch >= 1, so demotion MUST bump to at least 2 (never a no-op 1).
	if maxEpoch < 1 {
		maxEpoch = 1
	}
	newEpoch := maxEpoch + 1

	targets := []penlock.RevocationTarget{{
		TargetType:   penlock.RevTargetMember,
		MemberID:     memberUID,
		MinRoleEpoch: newEpoch,
	}}
	seq, attempted, succeeded, relayOK, err := a.appendAndDistributeRevocationWithClients(ctx, edPriv, keyID, targets, statusFn, dialWG, hc)
	if err != nil {
		return nil, http.StatusConflict, err
	}

	// Re-sign verified direct personal devices at newEpoch with role="member" and notify registrar.
	if hc != nil {
		var resigned []string
		for _, att := range personalAtts {
			next := att
			next.SignerKeyID = nil
			next.Sig = nil
			next.Role = penlock.RoleMember
			next.RoleEpoch = newEpoch
			next.TKAHead = bytes.Clone(snap.Head[:])
			next.IssuedAt = nowUnix
			next.ExpiresAt = nowUnix + penLockDeviceTTLSeconds
			next.Delegation = nil
			raw, serr := penlock.SignDeviceAttestation(edPriv, next)
			if serr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("re-sign demoted device: %v", serr)
			}
			resigned = append(resigned, base64.StdEncoding.EncodeToString(raw))
		}
		if len(resigned) > 0 {
			if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
				DeviceAttestations: resigned,
			}); perr != nil {
				return nil, http.StatusBadGateway, fmt.Errorf("upload demoted device attestations: %v", perr)
			}
		}
		_, _ = penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodPost, "/admin/members/"+url.PathEscape(handle)+"/role", map[string]string{"role": penlock.RoleMember}, nil)
	}

	return &PenLockDemoteResp{
		PenZone:             a.Cfg.Zone,
		Handle:              handle,
		MemberID:            memberUID,
		PreviousRole:        prevRole,
		NewRole:             penlock.RoleMember,
		NewRoleEpoch:        newEpoch,
		RevLogSeq:           seq,
		DirectPushAttempted: attempted,
		DirectPushSucceeded: succeeded,
		ControlRelaySynced:  relayOK,
	}, http.StatusOK, nil
}

func formatRevocationTargetSummary(t penlock.RevocationTarget) string {
	switch t.TargetType {
	case penlock.RevTargetMember:
		if t.MinRoleEpoch == 0 {
			return fmt.Sprintf("kick member %s (permanent)", t.MemberID)
		}
		return fmt.Sprintf("demote member %s (min_role_epoch=%d)", t.MemberID, t.MinRoleEpoch)
	case penlock.RevTargetMemberPubKey:
		return fmt.Sprintf("revoke member_pubkey %x", t.PubKey[:min(6, len(t.PubKey))])
	case penlock.RevTargetNodePubKey:
		return fmt.Sprintf("revoke node_pubkey %x", t.PubKey[:min(6, len(t.PubKey))])
	case penlock.RevTargetSite:
		return fmt.Sprintf("revoke site %s (min_site_seq=%d)", t.FQDN, t.MinSiteSeq)
	case penlock.RevTargetSubPen:
		if t.MinPolicySeq == 0 {
			return fmt.Sprintf("delete sub-pen %s (permanent)", t.SubPenSlug)
		}
		return fmt.Sprintf("revoke sub-pen %s (min_policy_seq=%d)", t.SubPenSlug, t.MinPolicySeq)
	case penlock.RevTargetPortShare:
		key := portshare.CanonicalKey(t.SubPenSlug, t.ShareName)
		if t.MinShareSeq == 0 {
			return fmt.Sprintf("revoke port share %s (permanent)", key)
		}
		return fmt.Sprintf("revoke port share %s (min_share_seq=%d)", key, t.MinShareSeq)
	default:
		return t.TargetType
	}
}

func resolveRemovedOwnerNodePubKey(pin *penlockrt.PinState, targetKey32, selfRaw32 [penlock.PubKeySize]byte) ([penlock.PubKeySize]byte, bool) {
	var zero [penlock.PubKeySize]byte
	if pin == nil {
		return zero, false
	}
	// First preference: direct Owner personal DeviceAttestation signed by targetKey32 itself (excluding self).
	for _, b64 := range pin.DeviceAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		att, err := penlock.DecodeDeviceAttestation(raw)
		if err != nil || len(att.Delegation) != 0 || att.Kind != penlock.KindPersonal || att.Role != penlock.RoleOwner {
			continue
		}
		var nk [penlock.PubKeySize]byte
		copy(nk[:], att.NodePubKey)
		if nk == zero || nk == selfRaw32 {
			continue
		}
		if bytes.Equal(att.SignerKeyID, targetKey32[:]) {
			return nk, true
		}
	}
	// Second preference: unambiguous single other Owner personal device (e.g., attested by K_surv during onboarding).
	var otherOwners [][penlock.PubKeySize]byte
	seen := map[[penlock.PubKeySize]byte]bool{}
	for _, b64 := range pin.DeviceAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		att, err := penlock.DecodeDeviceAttestation(raw)
		if err != nil || len(att.Delegation) != 0 || att.Kind != penlock.KindPersonal || att.Role != penlock.RoleOwner {
			continue
		}
		var nk [penlock.PubKeySize]byte
		copy(nk[:], att.NodePubKey)
		if nk == zero || nk == selfRaw32 || seen[nk] {
			continue
		}
		seen[nk] = true
		otherOwners = append(otherOwners, nk)
	}
	if len(otherOwners) == 1 {
		return otherOwners[0], true
	}
	return zero, false
}

func (a *Agent) inspectKeyRemovalImpact(pin *penlockrt.PinState, targetKeyHex string, prePullHashes map[string]bool, peekedEntries [][]byte) (dels, devs, sites, portShares, subpens []string, entries []PenLockRevEntrySummaryDTO, localRevs, unseenRevs int) {
	targetKeyHex = strings.ToLower(strings.TrimSpace(targetKeyHex))
	for _, b64 := range pin.MemberDelegations {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			if del, err := penlock.DecodeMemberDelegation(raw); err == nil && hex.EncodeToString(del.SignerKeyID) == targetKeyHex {
				dels = append(dels, del.Handle)
			}
		}
	}
	for _, b64 := range pin.DeviceAttestations {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			if att, err := penlock.DecodeDeviceAttestation(raw); err == nil && len(att.Delegation) == 0 && hex.EncodeToString(att.SignerKeyID) == targetKeyHex {
				devs = append(devs, att.Handle+"/"+att.DeviceLabel)
			}
		}
	}
	for _, b64 := range pin.SiteAttestations {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			if sa, err := penlock.DecodeSiteAttestation(raw); err == nil && len(sa.Delegation) == 0 && hex.EncodeToString(sa.SignerKeyID) == targetKeyHex {
				sites = append(sites, sa.FQDN)
			}
		}
	}
	seenPortShares := make(map[string]bool)
	recordAffectedPS := func(b64 string) {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			if ps, err := penlock.DecodePortShareAttestation(raw); err == nil && len(ps.Delegation) == 0 && hex.EncodeToString(ps.SignerKeyID) == targetKeyHex {
				k := ps.CanonicalKey()
				if !seenPortShares[k] {
					seenPortShares[k] = true
					portShares = append(portShares, k)
				}
			}
		}
	}
	for _, b64 := range pin.PortShareAttestations {
		recordAffectedPS(b64)
	}
	for _, list := range pin.PortShareAttestationConflicts {
		for _, b64 := range list {
			recordAffectedPS(b64)
		}
	}
	slices.Sort(portShares)
	for _, b64 := range pin.SubPenPolicies {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			if sp, err := penlock.DecodeSubPenPolicy(raw); err == nil && hex.EncodeToString(sp.SignerKeyID) == targetKeyHex {
				subpens = append(subpens, sp.Slug)
			}
		}
	}
	seenHashes := make(map[string]bool)
	appendRev := func(raw []byte, isUnseen bool) {
		rv, err := penlock.DecodeRevocationEntry(raw)
		if err != nil || hex.EncodeToString(rv.SignerKeyID) != targetKeyHex {
			return
		}
		h := penlock.HashCanonicalEntry(raw)
		hHex := hex.EncodeToString(h[:])
		if seenHashes[hHex] {
			return
		}
		seenHashes[hHex] = true
		targets := make([]string, 0, len(rv.Revocations))
		for _, t := range rv.Revocations {
			targets = append(targets, formatRevocationTargetSummary(t))
		}
		entries = append(entries, PenLockRevEntrySummaryDTO{
			EntryHashHex: hHex,
			Seq:          rv.Seq,
			IssuedAtUnix: rv.IssuedAt,
			Targets:      targets,
			UnseenServer: isUnseen,
		})
		if isUnseen {
			unseenRevs += len(rv.Revocations)
		} else {
			localRevs += len(rv.Revocations)
		}
	}
	for _, b64 := range pin.RevocationEntries {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		h := penlock.HashCanonicalEntry(raw)
		hHex := hex.EncodeToString(h[:])
		appendRev(raw, prePullHashes != nil && !prePullHashes[hHex])
	}
	for _, raw := range peekedEntries {
		appendRev(raw, true)
	}
	slices.Sort(dels)
	slices.Sort(devs)
	slices.Sort(sites)
	slices.Sort(portShares)
	slices.Sort(subpens)
	slices.SortFunc(entries, func(a, b PenLockRevEntrySummaryDTO) int {
		if a.Seq != b.Seq {
			if a.Seq < b.Seq {
				return -1
			}
			return 1
		}
		return strings.Compare(a.EntryHashHex, b.EntryHashHex)
	})
	return dels, devs, sites, portShares, subpens, entries, localRevs, unseenRevs
}

func (a *Agent) rpcPenLockLookupRemoveKey(w http.ResponseWriter, r *http.Request) {
	var req PenLockRemoveKeyReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	keyHex := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(req.KeyID), "tlpub:"))
	keyBytes, hexErr := hex.DecodeString(keyHex)
	if hexErr != nil || len(keyBytes) != penlock.PubKeySize {
		writePenLockRPCError(w, http.StatusBadRequest, "invalid 64-hex key ID")
		return
	}
	var targetKey32 [penlock.PubKeySize]byte
	copy(targetKey32[:], keyBytes)

	pinBefore, snapBefore, _, err := a.PenLockMgr.Snapshots()
	if err != nil {
		writePenLockRPCError(w, http.StatusConflict, err.Error())
		return
	}
	if _, active := snapBefore.ActiveKeyIDs[targetKey32]; !active || snapBefore.PermanentlyRemovedKeyIDs[targetKey32] {
		writePenLockRPCError(w, http.StatusNotFound, "target key is not an active authority key")
		return
	}

	// Capture locally verified revocation entry hashes BEFORE pulling from servers
	// so Rule 3 distinguishes previously verified local entries from newly pulled ones (C5).
	prePullHashes := make(map[string]bool)
	for _, b64 := range pinBefore.RevocationEntries {
		if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
			h := penlock.HashCanonicalEntry(raw)
			prePullHashes[hex.EncodeToString(h[:])] = true
		}
	}

	// Peek server-peer revlogs read-only (NEVER ingesting/persisting unreviewed
	// entries signed by a potentially stolen key into local PinState).
	var (
		selfRaw32     [penlock.PubKeySize]byte
		peekedEntries [][]byte
	)
	if lc, lerr := a.Node.LocalClient(); lerr == nil {
		if st, serr := lc.Status(ctx); serr == nil {
			if st != nil && st.Self != nil {
				selfRaw32 = penlock.NodePublicBytes(st.Self.PublicKey)
			}
			if ips := activeVerifiedServerPeerIPs(st, pinBefore); len(ips) > 0 {
				peekedEntries, _ = a.PenLockMgr.PeekRevLogsFromServers(ctx, a.Node.Dial, ips)
			}
		}
	}

	dels, devs, sites, portShares, subpens, entries, localRevs, unseenRevs := a.inspectKeyRemovalImpact(pinBefore, keyHex, prePullHashes, peekedEntries)

	// C5: Resolve the REMOVED device's node_pubkey (never selfRaw32!).
	var targetNodeHex string
	if targetNodePub, ok := resolveRemovedOwnerNodePubKey(pinBefore, targetKey32, selfRaw32); ok {
		targetNodeHex = hex.EncodeToString(targetNodePub[:])
	}
	writePenLockRPCJSON(w, http.StatusOK, PenLockRemoveKeyPlanDTO{
		PenZone:                       a.Cfg.Zone,
		KeyID:                         keyHex,
		TKAStateIDHex:                 hex.EncodeToString(snapBefore.TKAStateID[:]),
		NodePubKeyHex:                 targetNodeHex,
		LocalRevocationsToCarry:       localRevs,
		UnseenServerRevocations:       unseenRevs,
		RevocationEntries:             entries,
		AffectedMemberDelegations:     dels,
		AffectedDeviceAttestations:    devs,
		AffectedSiteAttestations:      sites,
		AffectedPortShareAttestations: portShares,
		AffectedSubPenPolicies:        subpens,
	})
}

func (a *Agent) rpcPenLockRemoveKey(w http.ResponseWriter, r *http.Request) {
	var req PenLockRemoveKeyReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	if !req.Confirmed {
		writePenLockRPCError(w, http.StatusBadRequest, "explicit confirmation required")
		return
	}
	if req.Reason != "stolen" && req.Reason != "routine" {
		writePenLockRPCError(w, http.StatusBadRequest, "reason must be stolen or routine")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	if a.Node == nil {
		writePenLockRPCError(w, http.StatusServiceUnavailable, "mesh node unavailable")
		return
	}
	lc, err := a.Node.LocalClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusServiceUnavailable, fmt.Sprintf("mesh local client unavailable: %v", err))
		return
	}
	hc, _ := a.meshHTTPClient()
	resp, status, err := a.executePenLockRemoveKeyWithDeps(ctx, lc, lc.Status, a.Node.Dial, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, status, resp)
}

func (a *Agent) executePenLockRemoveKeyWithDeps(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(context.Context, string, string) (net.Conn, error),
	hc *http.Client,
	req PenLockRemoveKeyReq,
) (*PenLockRemoveKeyResp, int, error) {
	if !req.Confirmed {
		return nil, http.StatusBadRequest, errors.New("explicit confirmation required")
	}
	if req.Reason != "stolen" && req.Reason != "routine" {
		return nil, http.StatusBadRequest, errors.New("reason must be stolen or routine")
	}
	if lc == nil {
		return nil, http.StatusServiceUnavailable, errors.New("local TKA client unavailable")
	}

	pinInit, snapInit, _, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	_, edPriv, localKeyID, err := a.localOwnerKey()
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	defer clear(edPriv)
	if _, active := snapInit.ActiveKeyIDs[localKeyID]; !active || snapInit.PermanentlyRemovedKeyIDs[localKeyID] {
		return nil, http.StatusForbidden, errors.New("this device is not an active Owner signing key")
	}

	targetKeyHex := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(req.KeyID), "tlpub:"))
	targetKeyBytes, err := hex.DecodeString(targetKeyHex)
	if err != nil || len(targetKeyBytes) != penlock.PubKeySize {
		return nil, http.StatusBadRequest, errors.New("invalid 64-hex key ID")
	}
	var targetKey32 [penlock.PubKeySize]byte
	copy(targetKey32[:], targetKeyBytes)
	if targetKey32 == localKeyID {
		return nil, http.StatusConflict, errors.New("cannot remove this device's own active signing key; run remove-key from another Owner device")
	}
	if _, active := snapInit.ActiveKeyIDs[targetKey32]; !active || snapInit.PermanentlyRemovedKeyIDs[targetKey32] {
		return nil, http.StatusNotFound, errors.New("target key is not an active authority key")
	}

	// HGA-020: Fail closed (503) if mesh Status() fails instead of silently
	// bypassing mandatory server-peer revlog gossip before key removal.
	if statusFn == nil {
		return nil, http.StatusServiceUnavailable, errors.New("mesh status unavailable before key removal")
	}
	statusSt, serr := statusFn(ctx)
	if serr != nil || statusSt == nil {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("mesh status unavailable before key removal: %v", serr)
	}
	var selfRaw32 [penlock.PubKeySize]byte
	if statusSt.Self != nil && !statusSt.Self.PublicKey.IsZero() {
		selfRaw32 = penlock.NodePublicBytes(statusSt.Self.PublicKey)
	}
	// Rule 3 (C5): ONLY pull fresh server revlogs automatically in routine mode;
	// in stolen mode never blindly pull and re-sign unreviewed stolen-key revocations.
	if req.Reason == "routine" {
		if ips := activeVerifiedServerPeerIPs(statusSt, pinInit); len(ips) > 0 {
			if dialWG == nil {
				return nil, http.StatusServiceUnavailable, errors.New("revlog dialer unavailable before routine key removal")
			}
			if _, perr := a.PenLockMgr.PullRevLogsFromServers(ctx, dialWG, ips); perr != nil {
				return nil, http.StatusServiceUnavailable, fmt.Errorf("pull revlogs from servers before routine key removal: %v", perr)
			}
		}
	}

	pin, snap, revPre, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}

	// Collect revocations signed by targetKey32 to carry forward under localKeyID BEFORE RemoveKey.
	// Rule 3 (C5): In stolen mode, carry forward ONLY explicitly confirmed entry hashes (default NONE!).
	confirmedHashes := make(map[string]bool, len(req.CarryForwardEntryHashes))
	for _, h := range req.CarryForwardEntryHashes {
		if norm := strings.ToLower(strings.TrimSpace(h)); norm != "" {
			confirmedHashes[norm] = true
		}
	}
	seenCarryHashes := make(map[string]bool)
	var carryTargets []penlock.RevocationTarget
	collectCarry := func(raw []byte) {
		rv, aerr := penlock.DecodeRevocationEntry(raw)
		if aerr != nil || !bytes.Equal(rv.SignerKeyID, targetKey32[:]) {
			return
		}
		h := penlock.HashCanonicalEntry(raw)
		hHex := hex.EncodeToString(h[:])
		if seenCarryHashes[hHex] {
			return
		}
		if req.Reason == "stolen" && !confirmedHashes[hHex] {
			return
		}
		seenCarryHashes[hHex] = true
		carryTargets = append(carryTargets, rv.Revocations...)
	}
	for _, b64 := range pin.RevocationEntries {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		collectCarry(raw)
	}
	if req.Reason == "stolen" && len(confirmedHashes) > len(seenCarryHashes) && dialWG != nil {
		if ips := activeVerifiedServerPeerIPs(statusSt, pin); len(ips) > 0 {
			if peeked, perr := a.PenLockMgr.PeekRevLogsFromServers(ctx, dialWG, ips); perr == nil {
				for _, raw := range peeked {
					collectCarry(raw)
				}
			}
		}
	}

	resp := &PenLockRemoveKeyResp{
		PenZone: a.Cfg.Zone,
		KeyID:   targetKeyHex,
		Reason:  req.Reason,
	}

	// Carry forward revocations in batches of <= 128 targets.
	for i := 0; i < len(carryTargets); i += 128 {
		end := min(i+128, len(carryTargets))
		_, att, succ, _, rerr := a.appendAndDistributeRevocationWithClients(ctx, edPriv, localKeyID, carryTargets[i:end], statusFn, dialWG, hc)
		if rerr != nil {
			return nil, http.StatusConflict, fmt.Errorf("carry forward revocations: %v", rerr)
		}
		resp.CarriedForwardCount += end - i
		resp.DirectPushAttempted = att
		resp.DirectPushSucceeded = succ
	}

	// Refresh snapshots after carrying forward revocations so pre-removal checks
	// observe the complete monotonic revocation union.
	var revCur verify.RevocationState
	pin, snap, revCur, err = a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}

	nowUnix := a.now().Unix()
	if req.Reason == "routine" {
		if hc == nil {
			return nil, http.StatusInternalServerError, errors.New("mesh client unavailable for routine re-sign")
		}

		// HGA-004 Step 1: BEFORE removing targetKey from TKA, re-sign Layer 1
		// NodeKeySignatures under the surviving authority key for core
		// (100.64.0.1), self, and every locally verified live admitted peer in
		// statusSt.Peer (NEVER signing unapproved tkaSt.FilteredPeers or
		// conflicting/revoked peers) so TKA never drops core or peers mid-rotation.
		tkaSt, tkaErr := lc.TailnetLockStatus(ctx)
		if tkaErr != nil || tkaSt == nil || !tkaSt.Enabled {
			return nil, http.StatusServiceUnavailable, fmt.Errorf("TailnetLockStatus before routine key removal: %v", tkaErr)
		}
		registeredNodes := make(map[[penlock.PubKeySize]byte]key.NodePublic)
		if statusSt.Self != nil && !statusSt.Self.PublicKey.IsZero() {
			registeredNodes[penlock.NodePublicBytes(statusSt.Self.PublicKey)] = statusSt.Self.PublicKey
		}
		for _, p := range statusSt.Peer {
			if p != nil && !p.Expired && !p.PublicKey.IsZero() {
				registeredNodes[penlock.NodePublicBytes(p.PublicKey)] = p.PublicKey
			}
		}

		seenL1 := make(map[[penlock.PubKeySize]byte]bool)
		var l1ToSign []key.NodePublic
		queueL1 := func(raw32 [penlock.PubKeySize]byte, np key.NodePublic) {
			if raw32 == ([penlock.PubKeySize]byte{}) || seenL1[raw32] {
				return
			}
			if np.IsZero() {
				parsed, _, ok := parseNodeKeyCandidate(hex.EncodeToString(raw32[:]))
				if !ok {
					return
				}
				np = parsed
			}
			seenL1[raw32] = true
			l1ToSign = append(l1ToSign, np)
		}
		// Core (100.64.0.1) and self first.
		if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) {
			queueL1(snap.CoreNodePubKey, registeredNodes[snap.CoreNodePubKey])
		}
		if selfRaw32 != ([penlock.PubKeySize]byte{}) && !revCur.IsNodePubKeyRevoked(selfRaw32) {
			queueL1(selfRaw32, registeredNodes[selfRaw32])
		}
		// Resolve each live admitted peer via PinState.ResolveVerifiedDevice so
		// direct-over-delegated precedence and multi-member conflicts are honored
		// fail-closed (never blindly signing unattested or conflicting peers).
		peerNodeHexes := make([]string, 0, len(registeredNodes))
		peerByHex := make(map[string][penlock.PubKeySize]byte, len(registeredNodes))
		for nk := range registeredNodes {
			if seenL1[nk] {
				continue
			}
			h := hex.EncodeToString(nk[:])
			peerNodeHexes = append(peerNodeHexes, h)
			peerByHex[h] = nk
		}
		slices.Sort(peerNodeHexes)
		for _, h := range peerNodeHexes {
			nk := peerByHex[h]
			if _, verr := pin.ResolveVerifiedDevice(snap, revCur, nk, nowUnix); verr != nil {
				continue
			}
			queueL1(nk, registeredNodes[nk])
		}
		for _, np := range l1ToSign {
			if err := lc.TailnetLockSign(ctx, np, nil); err != nil {
				return nil, http.StatusBadGateway, fmt.Errorf("re-sign Layer 1 NKS for %s before routine removal: %v", np.ShortString(), err)
			}
		}

		// HGA-004 Step 2: Re-sign and upload ALL active, non-expired Layer 2
		// artifacts signed by targetKey under the surviving authority key BEFORE
		// calling TailnetLockModify(remove) so home.<zone> is guaranteed reachable
		// and expired/invalid cached artifacts are never resurrected.
		headBytes := bytes.Clone(snap.Head[:])
		var up penlockrt.StateUploadPayload
		delKeys := make([]string, 0, len(pin.MemberDelegations))
		for k := range pin.MemberDelegations {
			delKeys = append(delKeys, k)
		}
		slices.Sort(delKeys)
		for _, k := range delKeys {
			raw, derr := base64.StdEncoding.DecodeString(pin.MemberDelegations[k])
			if derr != nil {
				continue
			}
			del, verr := verify.VerifyMemberDelegation(snap, revCur, raw, nowUnix, pin.OwnerWatermarkUnix)
			if verr != nil || !bytes.Equal(del.SignerKeyID, targetKey32[:]) {
				continue
			}
			del.SignerKeyID = nil
			del.Sig = nil
			del.TKAHead = headBytes
			del.IssuedAt = nowUnix
			del.ExpiresAt = nowUnix + penLockDelegationTTLSeconds
			sraw, serr := penlock.SignMemberDelegation(edPriv, del)
			if serr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("re-sign MemberDelegation for %s: %v", del.Handle, serr)
			}
			up.MemberDelegations = append(up.MemberDelegations, base64.StdEncoding.EncodeToString(sraw))
			resp.ResignedDelegations++
		}
		devKeys := make([]string, 0, len(pin.DeviceAttestations))
		for k := range pin.DeviceAttestations {
			devKeys = append(devKeys, k)
		}
		slices.Sort(devKeys)
		for _, k := range devKeys {
			if !strings.HasPrefix(k, "direct:") {
				continue
			}
			raw, derr := base64.StdEncoding.DecodeString(pin.DeviceAttestations[k])
			if derr != nil {
				continue
			}
			vd, verr := verify.VerifyDeviceAttestationUnpinned(snap, revCur, raw, nowUnix, pin.OwnerWatermarkUnix)
			if verr != nil || vd.IsDelegated || len(vd.Attestation.Delegation) != 0 || !bytes.Equal(vd.Attestation.SignerKeyID, targetKey32[:]) {
				continue
			}
			att := vd.Attestation
			att.SignerKeyID = nil
			att.Sig = nil
			att.TKAHead = headBytes
			att.IssuedAt = nowUnix
			att.ExpiresAt = nowUnix + penLockDeviceTTLSeconds
			sraw, serr := penlock.SignDeviceAttestation(edPriv, att)
			if serr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("re-sign DeviceAttestation for %s: %v", att.Handle, serr)
			}
			up.DeviceAttestations = append(up.DeviceAttestations, base64.StdEncoding.EncodeToString(sraw))
			resp.ResignedDevices++
		}
		siteKeys := make([]string, 0, len(pin.SiteAttestations))
		for k := range pin.SiteAttestations {
			if strings.HasPrefix(k, "direct:") {
				siteKeys = append(siteKeys, k)
			}
		}
		slices.Sort(siteKeys)
		for _, k := range siteKeys {
			raw, derr := base64.StdEncoding.DecodeString(pin.SiteAttestations[k])
			if derr != nil {
				continue
			}
			sa, aerr := penlock.DecodeSiteAttestation(raw)
			if aerr != nil || len(sa.Delegation) != 0 || !bytes.Equal(sa.SignerKeyID, targetKey32[:]) {
				continue
			}
			var nk [penlock.PubKeySize]byte
			if len(sa.NodePubKey) == penlock.PubKeySize {
				copy(nk[:], sa.NodePubKey)
			}
			if revCur.IsMemberPermanentlyRevoked(sa.MemberID) || revCur.IsSiteRevoked(sa.FQDN, sa.SiteSeq) ||
				(nk != ([penlock.PubKeySize]byte{}) && revCur.IsNodePubKeyRevoked(nk)) {
				continue
			}
			// HGA-005: Skip superseded, unshared, or migrated direct:<fqdn> sites
			// (where MinObservedSiteSeq > sa.SiteSeq or ResolveSite does not select
			// this direct entry as the active winner).
			if !penlockrt.IsActiveDirectSiteWinner(pin, snap, revCur, sa, nowUnix) {
				continue
			}
			nextSeq, seqErr := nextSiteSeqForFQDN(pin, revCur, sa.FQDN)
			if seqErr != nil {
				return nil, http.StatusConflict, fmt.Errorf("re-sign SiteAttestation for %s: %v", sa.FQDN, seqErr)
			}
			sa.SignerKeyID = nil
			sa.Sig = nil
			sa.SiteSeq = nextSeq
			sa.TKAHead = headBytes
			sa.IssuedAt = nowUnix
			sa.ExpiresAt = nowUnix + penLockSiteTTLSeconds
			sraw, serr := penlock.SignSiteAttestation(edPriv, sa)
			if serr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("re-sign SiteAttestation for %s: %v", sa.FQDN, serr)
			}
			up.SiteAttestations = append(up.SiteAttestations, base64.StdEncoding.EncodeToString(sraw))
			resp.ResignedSites++
		}
		psKeys := make([]string, 0, len(pin.PortShareAttestations))
		for k := range pin.PortShareAttestations {
			if strings.HasPrefix(k, "direct:") {
				psKeys = append(psKeys, k)
			}
		}
		slices.Sort(psKeys)
		var resignedPortShareRaws [][]byte
		for _, k := range psKeys {
			raw, derr := base64.StdEncoding.DecodeString(pin.PortShareAttestations[k])
			if derr != nil {
				continue
			}
			ps, aerr := penlock.DecodePortShareAttestation(raw)
			if aerr != nil || len(ps.Delegation) != 0 || !bytes.Equal(ps.SignerKeyID, targetKey32[:]) {
				continue
			}
			var nk [penlock.PubKeySize]byte
			if len(ps.NodePubKey) == penlock.PubKeySize {
				copy(nk[:], ps.NodePubKey)
			}
			if revCur.IsMemberPermanentlyRevoked(ps.MemberID) || revCur.IsPortShareRevoked(ps.CanonicalKey(), ps.ShareSeq) ||
				(nk != ([penlock.PubKeySize]byte{}) && revCur.IsNodePubKeyRevoked(nk)) {
				continue
			}
			if !penlockrt.IsActiveDirectPortShareWinner(pin, snap, revCur, ps, nowUnix) {
				continue
			}
			nextSeq, seqErr := a.PenLockMgr.NextPortShareSeq(ps.SubPenSlug, ps.Name)
			if seqErr != nil {
				return nil, http.StatusConflict, fmt.Errorf("re-sign PortShareAttestation for %s: %v", ps.CanonicalKey(), seqErr)
			}
			ps.SignerKeyID = nil
			ps.Sig = nil
			ps.ShareSeq = nextSeq
			ps.TKAHead = headBytes
			ps.IssuedAt = nowUnix
			ps.ExpiresAt = nowUnix + penLockPortShareTTLSeconds
			sraw, serr := penlock.SignPortShareAttestation(edPriv, ps)
			if serr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("re-sign PortShareAttestation for %s: %v", ps.CanonicalKey(), serr)
			}
			up.PortShares = append(up.PortShares, base64.StdEncoding.EncodeToString(sraw))
			resignedPortShareRaws = append(resignedPortShareRaws, sraw)
			resp.ResignedPortShares++
		}
		subPenSlugs := sortedSubPenPolicySlugs(pin)
		var resignedSubPenRaws [][]byte
		for _, slug := range subPenSlugs {
			if revCur.IsSubPenDeleted(slug) {
				continue
			}
			cands := penlockrt.CollectSubPenPolicyCandidates(pin, slug)
			spRes, spErr := verify.ResolveSubPenPolicy(snap, revCur, slug, cands, pin.MinObservedSubPenSeq[slug], nowUnix, pin.OwnerWatermarkUnix)
			if spErr != nil || !bytes.Equal(spRes.Policy.SignerKeyID, targetKey32[:]) {
				continue
			}
			refreshed, berr := verify.BuildAutoResignedSubPenPolicy(spRes.Policy, snap.Head, localKeyID, nowUnix, penLockSubPenPolicyTTLSeconds)
			if berr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("build re-signed SubPenPolicy for %s: %v", slug, berr)
			}
			sraw, serr := penlock.SignSubPenPolicy(edPriv, refreshed)
			if serr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("re-sign SubPenPolicy for %s: %v", slug, serr)
			}
			up.SubPenPolicies = append(up.SubPenPolicies, base64.StdEncoding.EncodeToString(sraw))
			resignedSubPenRaws = append(resignedSubPenRaws, sraw)
			resp.ResignedSubPenPolicies++
		}
		if len(up.MemberDelegations)+len(up.DeviceAttestations)+len(up.SiteAttestations)+len(up.PortShares)+len(up.SubPenPolicies) > 0 {
			if perr := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, up); perr != nil {
				return nil, http.StatusBadGateway, fmt.Errorf("upload re-signed artifacts before routine removal: %v", perr)
			}
		}
		for _, sraw := range resignedPortShareRaws {
			if merr := a.PenLockMgr.MergeLocalPortShareAttestation(sraw); merr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("merge re-signed PortShareAttestation locally before routine removal: %v", merr)
			}
		}
		for _, sraw := range resignedSubPenRaws {
			if merr := a.PenLockMgr.MergeLocalSubPenPolicy(sraw); merr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("merge re-signed SubPenPolicy locally before routine removal: %v", merr)
			}
		}

		// HGA-004 Step 3: ONLY AFTER Layer 1 NKS re-signing and Layer 2 upload
		// succeed, remove targetKey from TKA and verify convergence + lock-pin.
		if err := lc.TailnetLockModify(ctx, nil, []tka.Key{{Kind: tka.Key25519, Public: targetKeyBytes}}); err != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("TailnetLockModify(remove): %v", err)
		}
		if err := waitForAuthorityKeyRemoved(ctx, lc, targetKeyBytes); err != nil {
			return nil, http.StatusConflict, fmt.Errorf("post-removal TKA convergence failed: %v", err)
		}
		if err := a.PenLockMgr.CheckLockPin(ctx, lc, a.closeMesh); err != nil {
			return nil, http.StatusConflict, fmt.Errorf("post-removal CheckLockPin failed: %v", err)
		}
		pinAfter, _, _, err := a.PenLockMgr.Snapshots()
		if err != nil {
			return nil, http.StatusConflict, fmt.Errorf("post-removal snapshots unavailable: %v", err)
		}
		resp.TKAHead = pinAfter.HeadAUMHash
		_, _ = a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)
		return resp, http.StatusOK, nil
	}

	// Stolen key removal: pre-validate site_seq ceilings before mutating TKA so
	// sa.SiteSeq+1 can never overflow uint64 to 0 (HGA-005).
	var revTargets []penlock.RevocationTarget
	seenRevNodes := map[[penlock.PubKeySize]byte]bool{}
	addRevNode := func(nk [penlock.PubKeySize]byte) {
		if nk == ([penlock.PubKeySize]byte{}) || nk == selfRaw32 || seenRevNodes[nk] {
			return
		}
		seenRevNodes[nk] = true
		revTargets = append(revTargets, penlock.RevocationTarget{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     bytes.Clone(nk[:]),
		})
		resp.RevokedDevices++
	}

	// C5: Explicitly revoke the stolen owner device's node_pubkey even when its
	// DeviceAttestation was signed by the surviving owner key (K_surv).
	if rawTargetNode := strings.ToLower(strings.TrimSpace(req.TargetNodePubKeyHex)); rawTargetNode != "" {
		if nb, nerr := hex.DecodeString(rawTargetNode); nerr == nil && len(nb) == penlock.PubKeySize {
			var nk [penlock.PubKeySize]byte
			copy(nk[:], nb)
			addRevNode(nk)
		}
	} else if stolenNode, ok := resolveRemovedOwnerNodePubKey(pin, targetKey32, selfRaw32); ok {
		addRevNode(stolenNode)
	}

	for _, b64 := range pin.MemberDelegations {
		if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
			if del, aerr := penlock.DecodeMemberDelegation(raw); aerr == nil && bytes.Equal(del.SignerKeyID, targetKey32[:]) {
				revTargets = append(revTargets, penlock.RevocationTarget{TargetType: penlock.RevTargetMemberPubKey, PubKey: del.MemberPubKey})
				resp.RevokedDelegations++
			}
		}
	}
	for _, b64 := range pin.DeviceAttestations {
		if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
			if att, aerr := penlock.DecodeDeviceAttestation(raw); aerr == nil && len(att.Delegation) == 0 && bytes.Equal(att.SignerKeyID, targetKey32[:]) {
				var nk [penlock.PubKeySize]byte
				copy(nk[:], att.NodePubKey)
				addRevNode(nk)
			}
		}
	}
	for _, b64 := range pin.SiteAttestations {
		if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
			if sa, aerr := penlock.DecodeSiteAttestation(raw); aerr == nil && len(sa.Delegation) == 0 && bytes.Equal(sa.SignerKeyID, targetKey32[:]) {
				// HGA-005: Never abort stolen-key removal on high SiteSeq (which
				// would let a compromised key make itself unremovable). When
				// sa.SiteSeq >= math.MaxInt64, emit MinSiteSeq: 0 (revoke-all)
				// instead of overflowing uint64.
				minSeq := uint64(0)
				if sa.SiteSeq < math.MaxInt64 {
					minSeq = sa.SiteSeq + 1
				}
				revTargets = append(revTargets, penlock.RevocationTarget{TargetType: penlock.RevTargetSite, FQDN: sa.FQDN, MinSiteSeq: minSeq})
				resp.RevokedSites++
			}
		}
	}
	// GS-MED-04: Scan BOTH PortShareAttestations and PortShareAttestationConflicts
	// signed by the stolen key, deduplicating by canonical key and tracking the
	// highest ShareSeq < math.MaxInt64. Do NOT emit RevokeAll (MinShareSeq: 0)
	// solely for ps.ShareSeq >= math.MaxInt64 because TKA key removal already
	// permanently invalidates the stolen key's signature.
	type stolenPSRev struct {
		subPen string
		name   string
		maxSeq uint64
	}
	stolenPortShares := make(map[string]*stolenPSRev)
	recordStolenPS := func(b64 string) {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			return
		}
		ps, aerr := penlock.DecodePortShareAttestation(raw)
		if aerr != nil || len(ps.Delegation) != 0 || !bytes.Equal(ps.SignerKeyID, targetKey32[:]) {
			return
		}
		if ps.ShareSeq >= math.MaxInt64 {
			return
		}
		k := ps.CanonicalKey()
		cur := stolenPortShares[k]
		if cur == nil {
			stolenPortShares[k] = &stolenPSRev{subPen: ps.SubPenSlug, name: ps.Name, maxSeq: ps.ShareSeq}
		} else if ps.ShareSeq > cur.maxSeq {
			cur.maxSeq = ps.ShareSeq
		}
	}
	for _, b64 := range pin.PortShareAttestations {
		recordStolenPS(b64)
	}
	for _, list := range pin.PortShareAttestationConflicts {
		for _, b64 := range list {
			recordStolenPS(b64)
		}
	}
	stolenPSKeys := make([]string, 0, len(stolenPortShares))
	for k := range stolenPortShares {
		stolenPSKeys = append(stolenPSKeys, k)
	}
	slices.Sort(stolenPSKeys)
	for _, k := range stolenPSKeys {
		cur := stolenPortShares[k]
		revTargets = append(revTargets, penlock.RevocationTarget{
			TargetType:  penlock.RevTargetPortShare,
			SubPenSlug:  cur.subPen,
			ShareName:   cur.name,
			MinShareSeq: cur.maxSeq + 1,
		})
		resp.RevokedPortShares++
	}
	// SP-HIGH-11: Report all non-deleted SubPenPolicies signed by the removed stolen key.
	seenAffectedSubPens := make(map[string]bool)
	recordAffectedSubPen := func(b64 string) {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			return
		}
		sp, aerr := penlock.DecodeSubPenPolicy(raw)
		if aerr != nil || !bytes.Equal(sp.SignerKeyID, targetKey32[:]) || revPre.IsSubPenDeleted(sp.Slug) {
			return
		}
		if !seenAffectedSubPens[sp.Slug] {
			seenAffectedSubPens[sp.Slug] = true
			resp.AffectedSubPenPolicies = append(resp.AffectedSubPenPolicies, sp.Slug)
		}
	}
	for _, b64 := range pin.SubPenPolicies {
		recordAffectedSubPen(b64)
	}
	for _, list := range pin.SubPenPolicyConflicts {
		for _, b64 := range list {
			recordAffectedSubPen(b64)
		}
	}
	slices.Sort(resp.AffectedSubPenPolicies)

	// Remove the stolen authority key at Layer 1 TKA, wait for convergence, and
	// verify the updated lock-pin before revoking stolen-key artifacts.
	if err := lc.TailnetLockModify(ctx, nil, []tka.Key{{Kind: tka.Key25519, Public: targetKeyBytes}}); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("TailnetLockModify(remove): %v", err)
	}
	if err := waitForAuthorityKeyRemoved(ctx, lc, targetKeyBytes); err != nil {
		return nil, http.StatusConflict, fmt.Errorf("post-removal TKA convergence failed: %v", err)
	}
	if err := a.PenLockMgr.CheckLockPin(ctx, lc, a.closeMesh); err != nil {
		return nil, http.StatusConflict, fmt.Errorf("post-removal CheckLockPin failed: %v", err)
	}
	pinAfter, _, _, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, fmt.Errorf("post-removal snapshots unavailable: %v", err)
	}
	resp.TKAHead = pinAfter.HeadAUMHash

	for i := 0; i < len(revTargets); i += 128 {
		end := min(i+128, len(revTargets))
		_, att, succ, _, rerr := a.appendAndDistributeRevocationWithClients(ctx, edPriv, localKeyID, revTargets[i:end], statusFn, dialWG, hc)
		if rerr != nil {
			return nil, http.StatusConflict, fmt.Errorf("revoke stolen-key artifacts: %v", rerr)
		}
		resp.DirectPushAttempted = att
		resp.DirectPushSucceeded = succ
	}
	if hc != nil {
		_, _ = a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)
	}
	return resp, http.StatusOK, nil
}

type relinkServerCandidate struct {
	dto     PenLockRelinkServerDTO
	nodePub [penlock.PubKeySize]byte
	att     penlock.DeviceAttestation
}

type relinkSiteCandidate struct {
	dto PenLockRelinkSiteDTO
	sa  penlock.SiteAttestation
}

type relinkPlanData struct {
	servers             []relinkServerCandidate
	sites               []relinkSiteCandidate
	lostPersonalDevices []string
	oldMemberPubKeys    int
	revTargets          []penlock.RevocationTarget
}

func (p *relinkPlanData) sortedServerPubKeysHex() []string {
	if p == nil || len(p.servers) == 0 {
		return nil
	}
	out := make([]string, len(p.servers))
	for i, s := range p.servers {
		out[i] = s.dto.NodePubKeyHex
	}
	return out
}

// nodeRevocationGuard pre-indexes PinState.DeviceAttestations so relink,
// demote, and kick strictly exclude self, shared core, cross-member devices,
// servers (when excludeServers is true), and any direct: Owner-attested node
// key referenced by a delegated (member:) attestation — while NEVER allowing a
// forged member:* delegated entry to exclude a direct: Owner-signed entry.
type nodeRevocationGuard struct {
	selfRaw32            [penlock.PubKeySize]byte
	coreNodePubKey       [penlock.PubKeySize]byte
	hasDirect            map[[penlock.PubKeySize]byte]bool
	hasDirectExcluded    map[[penlock.PubKeySize]byte]bool
	hasDelegatedExcluded map[[penlock.PubKeySize]byte]bool
}

func newNodeRevocationGuard(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	memberUID string,
	selfRaw32 [penlock.PubKeySize]byte,
	excludeServers bool,
) *nodeRevocationGuard {
	g := &nodeRevocationGuard{
		selfRaw32:            selfRaw32,
		coreNodePubKey:       snap.CoreNodePubKey,
		hasDirect:            make(map[[penlock.PubKeySize]byte]bool),
		hasDirectExcluded:    make(map[[penlock.PubKeySize]byte]bool),
		hasDelegatedExcluded: make(map[[penlock.PubKeySize]byte]bool),
	}
	if pin == nil {
		return g
	}
	for k, b64 := range pin.DeviceAttestations {
		isDirectKey := strings.HasPrefix(k, "direct:")
		var keyNK [penlock.PubKeySize]byte
		hasKeyNK := false
		if isDirectKey {
			if rawHex, herr := hex.DecodeString(strings.TrimPrefix(k, "direct:")); herr == nil && len(rawHex) == penlock.PubKeySize {
				copy(keyNK[:], rawHex)
				g.hasDirect[keyNK] = true
				hasKeyNK = true
			}
		}
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			if isDirectKey && hasKeyNK {
				g.hasDirectExcluded[keyNK] = true
			}
			continue
		}
		att, aerr := penlock.DecodeDeviceAttestation(raw)
		if aerr != nil || len(att.NodePubKey) != penlock.PubKeySize {
			if isDirectKey && hasKeyNK {
				g.hasDirectExcluded[keyNK] = true
			}
			continue
		}
		var nk [penlock.PubKeySize]byte
		copy(nk[:], att.NodePubKey)
		if isDirectKey {
			g.hasDirect[nk] = true
		}
		if att.MemberID != memberUID || (excludeServers && att.Kind == penlock.KindServer) {
			if isDirectKey {
				g.hasDirectExcluded[nk] = true
			} else {
				g.hasDelegatedExcluded[nk] = true
			}
		}
	}
	return g
}

func (g *nodeRevocationGuard) isExcluded(nk [penlock.PubKeySize]byte, isDelegatedEntry bool) bool {
	if nk == ([penlock.PubKeySize]byte{}) {
		return true
	}
	if g.selfRaw32 != ([penlock.PubKeySize]byte{}) && nk == g.selfRaw32 {
		return true
	}
	if g.coreNodePubKey != ([penlock.PubKeySize]byte{}) && nk == g.coreNodePubKey {
		return true
	}
	if g.hasDirectExcluded[nk] {
		return true
	}
	if isDelegatedEntry && (g.hasDirect[nk] || g.hasDelegatedExcluded[nk]) {
		return true
	}
	return false
}

func sortRevocationTargets(targets []penlock.RevocationTarget) {
	slices.SortFunc(targets, func(a, b penlock.RevocationTarget) int {
		if c := strings.Compare(a.TargetType, b.TargetType); c != 0 {
			return c
		}
		if c := bytes.Compare(a.PubKey, b.PubKey); c != 0 {
			return c
		}
		if c := strings.Compare(a.MemberID, b.MemberID); c != 0 {
			return c
		}
		if c := strings.Compare(a.FQDN, b.FQDN); c != 0 {
			return c
		}
		if c := cmp.Compare(a.MinRoleEpoch, b.MinRoleEpoch); c != 0 {
			return c
		}
		return cmp.Compare(a.MinSiteSeq, b.MinSiteSeq)
	})
}

// hashRevocationTargets returns a canonical domain-separated 64-hex SHA-256
// commitment over the canonically sorted revocation targets (deterministic
// even when len(targets) == 0).
func hashRevocationTargets(targets []penlock.RevocationTarget) string {
	sorted := make([]penlock.RevocationTarget, len(targets))
	copy(sorted, targets)
	sortRevocationTargets(sorted)

	h := sha256.New()
	_, _ = h.Write([]byte("hogman-penlock-relink-revtargets-v1\x00"))
	var u64 [8]byte
	writeLenBytes := func(b []byte) {
		binary.BigEndian.PutUint64(u64[:], uint64(len(b)))
		_, _ = h.Write(u64[:])
		_, _ = h.Write(b)
	}
	binary.BigEndian.PutUint64(u64[:], uint64(len(sorted)))
	_, _ = h.Write(u64[:])
	for _, t := range sorted {
		writeLenBytes([]byte(t.TargetType))
		writeLenBytes(t.PubKey)
		writeLenBytes([]byte(t.MemberID))
		writeLenBytes([]byte(t.FQDN))
		binary.BigEndian.PutUint64(u64[:], t.MinRoleEpoch)
		_, _ = h.Write(u64[:])
		binary.BigEndian.PutUint64(u64[:], t.MinSiteSeq)
		_, _ = h.Write(u64[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (p *relinkPlanData) sortedConfirmedSites() []PenLockRelinkConfirmedSite {
	if p == nil || len(p.sites) == 0 {
		return nil
	}
	out := make([]PenLockRelinkConfirmedSite, len(p.sites))
	for i, s := range p.sites {
		out[i] = PenLockRelinkConfirmedSite{
			FQDN:                s.dto.FQDN,
			ServerNodePubKeyHex: s.dto.ServerNodePubKeyHex,
			NextSiteSeq:         s.dto.NextSiteSeq,
		}
	}
	return out
}

func (p *relinkPlanData) revocationTargetsHash() string {
	if p == nil {
		return hashRevocationTargets(nil)
	}
	return hashRevocationTargets(p.revTargets)
}

// buildRelinkPlanLocked deterministically computes the cryptographically
// verified surviving server roster (via VerifyDeviceAttestationUnpinned +
// ComputeDeviceSAS), verified hosted site roster (via ResolveSite +
// ComputeSiteSAS and next site_seq), lost personal devices, and canonical
// Step 4 revocation targets for memberUID. Shared identically by POST
// /pen-lock/plan-relink and POST /pen-lock/relink so confirmation checklists
// and execution cannot drift (Spec §155 / H-1 / M-5 / Must-Fix #1).
func buildRelinkPlanLocked(
	zone string,
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	memberUID string,
	selfRaw32 [penlock.PubKeySize]byte,
	nowUnix int64,
) (*relinkPlanData, error) {
	plan := &relinkPlanData{}

	// 1. Collect unrevoked old MemberDelegation pubkeys deterministically.
	delKeys := make([]string, 0, len(pin.MemberDelegations))
	for k := range pin.MemberDelegations {
		delKeys = append(delKeys, k)
	}
	slices.Sort(delKeys)
	seenOldPubKeys := map[string]bool{}
	for _, k := range delKeys {
		raw, derr := base64.StdEncoding.DecodeString(pin.MemberDelegations[k])
		if derr != nil {
			continue
		}
		del, aerr := penlock.DecodeMemberDelegation(raw)
		if aerr != nil || del.MemberID != memberUID || len(del.MemberPubKey) != penlock.PubKeySize {
			continue
		}
		var mp [penlock.PubKeySize]byte
		copy(mp[:], del.MemberPubKey)
		if rev.IsMemberPubKeyRevoked(mp) {
			continue
		}
		mpHex := hex.EncodeToString(mp[:])
		if !seenOldPubKeys[mpHex] {
			seenOldPubKeys[mpHex] = true
			plan.oldMemberPubKeys++
			plan.revTargets = append(plan.revTargets, penlock.RevocationTarget{
				TargetType: penlock.RevTargetMemberPubKey,
				PubKey:     bytes.Clone(mp[:]),
			})
		}
	}

	// 2a. Collect cryptographically verified surviving server devices first via
	// ResolveVerifiedDeviceForMember so direct-over-delegated precedence is
	// strictly enforced and a forged member:* entry can never promote a direct:
	// KindPersonal device into a KindServer (H-1 / HGA-001).
	devKeys := make([]string, 0, len(pin.DeviceAttestations))
	seenNodeHex := make(map[string]bool)
	var candidateNodeHexes []string
	for k := range pin.DeviceAttestations {
		devKeys = append(devKeys, k)
		if _, _, nodeHex, ok := penlockrt.ParseDeviceAttestationKey(k); ok && !seenNodeHex[nodeHex] {
			seenNodeHex[nodeHex] = true
			candidateNodeHexes = append(candidateNodeHexes, nodeHex)
		}
	}
	slices.Sort(devKeys)
	slices.Sort(candidateNodeHexes)
	bestServerByNode := make(map[[penlock.PubKeySize]byte]verify.VerifiedDevice)
	for _, nodeHex := range candidateNodeHexes {
		nb, err := hex.DecodeString(nodeHex)
		if err != nil || len(nb) != penlock.PubKeySize {
			continue
		}
		var nk [penlock.PubKeySize]byte
		copy(nk[:], nb)
		vd, verr := pin.ResolveVerifiedDeviceForMember(snap, rev, nk, memberUID, nowUnix)
		if verr != nil || vd.Attestation.Kind != penlock.KindServer || vd.Attestation.MemberID != memberUID {
			continue
		}
		bestServerByNode[nk] = vd
	}

	// 2b. Collect lost direct personal devices to revoke, strictly from verified
	// direct: Owner-signed entries (mirroring executePenLockKickWithDeps;
	// RevTargetMemberPubKey already invalidates all old member:* delegated
	// devices without allowing a stolen member key to weaponize relink against
	// innocent members' devices).
	guard := newNodeRevocationGuard(pin, snap, memberUID, selfRaw32, true)
	seenOldNodeKeys := map[string]bool{}
	for _, k := range devKeys {
		if !strings.HasPrefix(k, "direct:") {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(pin.DeviceAttestations[k])
		if derr != nil {
			continue
		}
		att, aerr := penlock.DecodeDeviceAttestation(raw)
		if aerr != nil || len(att.Delegation) > 0 || att.MemberID != memberUID || att.Kind != penlock.KindPersonal || len(att.NodePubKey) != penlock.PubKeySize {
			continue
		}
		var nk [penlock.PubKeySize]byte
		copy(nk[:], att.NodePubKey)
		if rev.IsNodePubKeyRevoked(nk) {
			continue
		}
		if _, isSurvivingServer := bestServerByNode[nk]; isSurvivingServer {
			continue
		}
		if guard.isExcluded(nk, false) {
			continue
		}
		nkHex := hex.EncodeToString(nk[:])
		if !seenOldNodeKeys[nkHex] {
			seenOldNodeKeys[nkHex] = true
			plan.revTargets = append(plan.revTargets, penlock.RevocationTarget{
				TargetType: penlock.RevTargetNodePubKey,
				PubKey:     bytes.Clone(nk[:]),
			})
			lostDesc := "nodekey:" + nkHex
			if strings.TrimSpace(att.DeviceLabel) != "" {
				lostDesc = fmt.Sprintf("%s (nodekey:%s)", strings.TrimSpace(att.DeviceLabel), nkHex)
			}
			plan.lostPersonalDevices = append(plan.lostPersonalDevices, lostDesc)
		}
	}
	slices.Sort(plan.lostPersonalDevices)
	sortRevocationTargets(plan.revTargets)

	for nk, vd := range bestServerByNode {
		sas, sasErr := penlock.ComputeDeviceSAS(zone, snap.TKAStateID, nk, penlock.KindServer)
		if sasErr != nil {
			return nil, fmt.Errorf("compute server SAS: %w", sasErr)
		}
		nkHex := hex.EncodeToString(nk[:])
		plan.servers = append(plan.servers, relinkServerCandidate{
			dto: PenLockRelinkServerDTO{
				DeviceLabel:   vd.Attestation.DeviceLabel,
				NodePubKeyHex: nkHex,
				NodeKeyText:   "nodekey:" + nkHex,
				SASNumeric:    sas.Numeric,
				SASWords:      sas.WordsString(),
				SASDisplay:    sas.String(),
			},
			nodePub: nk,
			att:     vd.Attestation,
		})
	}
	slices.SortFunc(plan.servers, func(a, b relinkServerCandidate) int {
		return strings.Compare(a.dto.NodePubKeyHex, b.dto.NodePubKeyHex)
	})

	// 3. Collect all distinct candidate FQDNs across SiteAttestations and
	// SiteAttestationConflicts and resolve each through verify.ResolveSite (H-1/M-5).
	fqdnSet := make(map[string]struct{})
	addStoreKeyFQDN := func(storeKey string) {
		var fqdn string
		switch {
		case strings.HasPrefix(storeKey, "direct:"):
			fqdn = strings.TrimPrefix(storeKey, "direct:")
		case strings.HasPrefix(storeKey, "member:"):
			fqdn = strings.TrimPrefix(storeKey, "member:")
		default:
			return
		}
		if fqdn != "" {
			fqdnSet[fqdn] = struct{}{}
		}
	}
	for k := range pin.SiteAttestations {
		addStoreKeyFQDN(k)
	}
	for k := range pin.SiteAttestationConflicts {
		addStoreKeyFQDN(k)
	}
	fqdns := make([]string, 0, len(fqdnSet))
	for fqdn := range fqdnSet {
		fqdns = append(fqdns, fqdn)
	}
	slices.Sort(fqdns)

	subPenView := penlockrt.BuildSubPenPolicyViewFromPinState(pin)
	for _, fqdn := range fqdns {
		cands := penlockrt.CollectSiteCandidates(pin, fqdn)
		res, rerr := verify.ResolveSiteWithSubPens(snap, rev, fqdn, cands, pin.MinObservedSiteSeq[fqdn], nowUnix, pin.OwnerWatermarkUnix, subPenView)
		if rerr != nil || res.IsTombstone {
			continue
		}
		if res.Site.Attestation.MemberID != memberUID {
			continue
		}
		// H-1: Do not silently downgrade an intentional Owner-locked
		// owner_override: true site to owner_override: false (it is already
		// direct Owner-signed so revoking oldMemberPub does not affect it).
		if res.Site.Attestation.OwnerOverride {
			continue
		}
		// M-5: Every re-signed site MUST point to a verified surviving server.
		if _, ok := bestServerByNode[res.NodePubKey]; !ok {
			continue
		}
		nextSeq, seqErr := nextSiteSeqForFQDN(pin, rev, fqdn)
		if seqErr != nil {
			return nil, fmt.Errorf("plan site %s: %w", fqdn, seqErr)
		}
		siteSAS, sasErr := penlock.ComputeSiteSAS(zone, snap.TKAStateID, res.NodePubKey, fqdn)
		if sasErr != nil {
			return nil, fmt.Errorf("compute site SAS for %s: %w", fqdn, sasErr)
		}
		plan.sites = append(plan.sites, relinkSiteCandidate{
			dto: PenLockRelinkSiteDTO{
				FQDN:                fqdn,
				ServerNodePubKeyHex: hex.EncodeToString(res.NodePubKey[:]),
				CurrentSiteSeq:      res.Site.Attestation.SiteSeq,
				NextSiteSeq:         nextSeq,
				SiteSASDisplay:      siteSAS.String(),
			},
			sa: res.Site.Attestation,
		})
	}

	return plan, nil
}

func filterUnrevokedTargets(rev verify.RevocationState, targets []penlock.RevocationTarget) []penlock.RevocationTarget {
	if len(targets) == 0 {
		return nil
	}
	out := make([]penlock.RevocationTarget, 0, len(targets))
	for _, t := range targets {
		switch t.TargetType {
		case penlock.RevTargetMemberPubKey:
			if len(t.PubKey) == penlock.PubKeySize {
				var pub [penlock.PubKeySize]byte
				copy(pub[:], t.PubKey)
				if rev.IsMemberPubKeyRevoked(pub) {
					continue
				}
			}
		case penlock.RevTargetNodePubKey:
			if len(t.PubKey) == penlock.PubKeySize {
				var pub [penlock.PubKeySize]byte
				copy(pub[:], t.PubKey)
				if rev.IsNodePubKeyRevoked(pub) {
					continue
				}
			}
		case penlock.RevTargetMember:
			if t.MinRoleEpoch == 0 && rev.IsMemberPermanentlyRevoked(t.MemberID) {
				continue
			}
			if t.MinRoleEpoch > 0 && rev.RevokedMembers[t.MemberID].MinRoleEpoch >= t.MinRoleEpoch {
				continue
			}
		case penlock.RevTargetSite:
			if t.MinSiteSeq == 0 && rev.RevokedSites[t.FQDN].RevokeAll {
				continue
			}
			if t.MinSiteSeq > 0 && rev.RevokedSites[t.FQDN].MinSiteSeq >= t.MinSiteSeq {
				continue
			}
		case penlock.RevTargetSubPen:
			st := rev.RevokedSubPens[t.SubPenSlug]
			if t.MinPolicySeq == 0 && st.RevokeAll {
				continue
			}
			if t.MinPolicySeq > 0 && (st.RevokeAll || st.MinPolicySeq > t.MinPolicySeq ||
				(st.MinPolicySeq == t.MinPolicySeq && len(t.MinPolicyHash) == 0)) {
				continue
			}
		}
		out = append(out, t)
	}
	return out
}

func normalizeAndSortConfirmedServers(items []PenLockRelinkConfirmedServer) []PenLockRelinkConfirmedServer {
	if len(items) == 0 {
		return nil
	}
	out := make([]PenLockRelinkConfirmedServer, len(items))
	for i, s := range items {
		out[i] = PenLockRelinkConfirmedServer{
			NodePubKeyHex: strings.ToLower(strings.TrimSpace(s.NodePubKeyHex)),
			VerifiedSAS:   strings.TrimSpace(s.VerifiedSAS),
		}
	}
	slices.SortFunc(out, func(a, b PenLockRelinkConfirmedServer) int {
		if c := strings.Compare(a.NodePubKeyHex, b.NodePubKeyHex); c != 0 {
			return c
		}
		return strings.Compare(a.VerifiedSAS, b.VerifiedSAS)
	})
	return out
}

// validateRelinkResumeTargets re-derives the allowed unrevoked revocation target
// set for memberUID from current PinState and requires every remaining target in
// a resumed pending_penlock_relink.json to be a strict subset (Should-Fix #2).
func validateRelinkResumeTargets(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	memberUID string,
	selfRaw32 [penlock.PubKeySize]byte,
	journalCreatedAtUnix int64,
	newMemberPubKeyHex string,
	remaining []penlock.RevocationTarget,
) error {
	if len(remaining) == 0 {
		return nil
	}
	var newMemberPub [penlock.PubKeySize]byte
	newPubBytes, err := hex.DecodeString(newMemberPubKeyHex)
	if err != nil || len(newPubBytes) != penlock.PubKeySize {
		return errors.New("pending relink journal missing valid new_member_pubkey_hex")
	}
	copy(newMemberPub[:], newPubBytes)
	allowedMemberPubs := make(map[[penlock.PubKeySize]byte]bool)
	if pin != nil {
		for _, b64 := range pin.MemberDelegations {
			raw, derr := base64.StdEncoding.DecodeString(b64)
			if derr != nil {
				continue
			}
			del, aerr := penlock.DecodeMemberDelegation(raw)
			if aerr != nil || del.MemberID != memberUID || len(del.MemberPubKey) != penlock.PubKeySize {
				continue
			}
			var mp [penlock.PubKeySize]byte
			copy(mp[:], del.MemberPubKey)
			// Never allow a resumed journal to revoke the fresh Step 3 delegation
			// or any delegation minted strictly after the relink started.
			if mp == newMemberPub || (journalCreatedAtUnix > 0 && del.IssuedAt > journalCreatedAtUnix) {
				continue
			}
			if rev.IsMemberPubKeyRevoked(mp) {
				continue
			}
			allowedMemberPubs[mp] = true
		}
	}

	guard := newNodeRevocationGuard(pin, snap, memberUID, selfRaw32, true)
	allowedNodePubs := make(map[[penlock.PubKeySize]byte]bool)
	if pin != nil {
		for k, b64 := range pin.DeviceAttestations {
			if !strings.HasPrefix(k, "direct:") {
				continue
			}
			raw, derr := base64.StdEncoding.DecodeString(b64)
			if derr != nil {
				continue
			}
			att, aerr := penlock.DecodeDeviceAttestation(raw)
			if aerr != nil || len(att.Delegation) > 0 || att.MemberID != memberUID || att.Kind != penlock.KindPersonal || len(att.NodePubKey) != penlock.PubKeySize {
				continue
			}
			var nk [penlock.PubKeySize]byte
			copy(nk[:], att.NodePubKey)
			if rev.IsNodePubKeyRevoked(nk) {
				continue
			}
			if guard.isExcluded(nk, false) {
				continue
			}
			allowedNodePubs[nk] = true
		}
	}

	for _, tgt := range remaining {
		switch tgt.TargetType {
		case penlock.RevTargetMemberPubKey:
			if len(tgt.PubKey) != penlock.PubKeySize {
				return errors.New("pending relink journal contains unauthorized or foreign revocation target")
			}
			var mp [penlock.PubKeySize]byte
			copy(mp[:], tgt.PubKey)
			if !allowedMemberPubs[mp] {
				return errors.New("pending relink journal contains unauthorized or foreign revocation target")
			}
		case penlock.RevTargetNodePubKey:
			if len(tgt.PubKey) != penlock.PubKeySize {
				return errors.New("pending relink journal contains unauthorized or foreign revocation target")
			}
			var nk [penlock.PubKeySize]byte
			copy(nk[:], tgt.PubKey)
			if !allowedNodePubs[nk] {
				return errors.New("pending relink journal contains unauthorized or foreign revocation target")
			}
		default:
			return errors.New("pending relink journal contains unauthorized or foreign revocation target")
		}
	}
	return nil
}

func hasLocalOrActiveRevLogGap(snap verify.AuthoritySnapshot, rev verify.RevocationState, localKeyID [penlock.PubKeySize]byte) bool {
	if rev.HasActiveGap(snap) {
		return true
	}
	if sr, ok := rev.Signers[localKeyID]; ok && sr != nil && sr.HasGap {
		return true
	}
	return false
}

func normalizeAndSortConfirmedSites(items []PenLockRelinkConfirmedSite) []PenLockRelinkConfirmedSite {
	if len(items) == 0 {
		return nil
	}
	out := make([]PenLockRelinkConfirmedSite, len(items))
	for i, s := range items {
		out[i] = PenLockRelinkConfirmedSite{
			FQDN:                strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.FQDN), ".")),
			ServerNodePubKeyHex: strings.ToLower(strings.TrimSpace(s.ServerNodePubKeyHex)),
			NextSiteSeq:         s.NextSiteSeq,
		}
	}
	slices.SortFunc(out, func(a, b PenLockRelinkConfirmedSite) int {
		if c := strings.Compare(a.FQDN, b.FQDN); c != 0 {
			return c
		}
		if c := strings.Compare(a.ServerNodePubKeyHex, b.ServerNodePubKeyHex); c != 0 {
			return c
		}
		if a.NextSiteSeq < b.NextSiteSeq {
			return -1
		}
		if a.NextSiteSeq > b.NextSiteSeq {
			return 1
		}
		return 0
	})
	return out
}

func (a *Agent) rpcPenLockPlanRelink(w http.ResponseWriter, r *http.Request) {
	var req PenLockHandleReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	hc, _ := a.meshHTTPClient()
	var statusFn func(context.Context) (*ipnstate.Status, error)
	if node := a.currentNode(); node != nil {
		if localC, lerr := node.LocalClient(); lerr == nil {
			statusFn = localC.Status
		}
	}
	planDTO, status, err := a.executePlanPenLockRelink(ctx, statusFn, hc, req.Handle)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, planDTO)
}

func (a *Agent) executePlanPenLockRelink(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	hc *http.Client,
	rawHandle string,
) (*PenLockRelinkPlanDTO, int, error) {
	handle := strings.ToLower(strings.TrimSpace(rawHandle))
	if err := penlock.ValidateHandle(handle); err != nil {
		return nil, http.StatusBadRequest, err
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	_, edPriv, localKeyID, err := a.localOwnerKey()
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	clear(edPriv)
	if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
		return nil, http.StatusForbidden, errors.New("this device is not an active Owner signing key")
	}
	// H-2: Fail closed when the revocation log has an unresolved gap.
	if hasLocalOrActiveRevLogGap(snap, rev, localKeyID) {
		return nil, http.StatusServiceUnavailable, errors.New("revocation log has an unresolved gap; sync with pen peers before relinking")
	}

	var selfRaw32 [penlock.PubKeySize]byte
	if statusFn != nil {
		if st, serr := statusFn(ctx); serr == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() {
			selfRaw32 = penlock.NodePublicBytes(st.Self.PublicKey)
		}
	}
	// M1: Never allow an Owner device to relink its own member.
	selfUID, selfHandle := a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn)
	memberUID, _, unattested, status, err := a.resolveRelinkMemberIdentity(ctx, pin, rev, hc, selfUID, selfHandle, handle)
	if err != nil {
		return nil, status, err
	}
	if (selfUID != "" && memberUID == selfUID) || (selfHandle != "" && strings.EqualFold(handle, selfHandle)) {
		return nil, http.StatusForbidden, errors.New("cannot relink your own active Owner member from this device")
	}

	// M-4 / Should-Fix #3: Check an existing pending_penlock_relink.json BEFORE
	// rejecting permanently revoked members so an interrupted relink for a
	// remotely kicked member can still be resumed to clear remaining revocations
	// and remove the journal without deadlocking future relinks; auto-scrub any
	// expired or revoked seed-bearing token on disk.
	if a.Dir != "" {
		a.relinkMu.Lock()
		journal, jerr := penlockrt.LoadPendingPenLockRelink(a.Dir)
		if jerr == nil && journal != nil && journal.PenZone == a.Cfg.Zone &&
			strings.EqualFold(journal.Handle, handle) && journal.MemberID == memberUID && journal.Token != "" {
			if rev.IsMemberPermanentlyRevoked(journal.MemberID) ||
				(journal.ExpiresAtUnix > 0 && a.now().Unix() >= journal.ExpiresAtUnix) {
				journal.Token = ""
				_ = penlockrt.SavePendingPenLockRelink(a.Dir, journal)
			}
		}
		a.relinkMu.Unlock()
		if jerr != nil {
			return nil, http.StatusConflict, fmt.Errorf("unreadable pending Pen Lock relink journal (inspect %s): %w", penlockrt.PendingPenLockRelinkFilename, jerr)
		}
		if journal != nil {
			if journal.PenZone != a.Cfg.Zone {
				return nil, http.StatusConflict, fmt.Errorf("pending relink journal zone %q does not match %q", journal.PenZone, a.Cfg.Zone)
			}
			if !strings.EqualFold(journal.Handle, handle) {
				return nil, http.StatusConflict, fmt.Errorf("pending relink journal exists for %q; finish 'hogman members relink %s --resume' first", journal.Handle, journal.Handle)
			}
			if journal.MemberID != memberUID {
				return nil, http.StatusConflict, fmt.Errorf("pending relink journal member_id %s conflicts with verified member_id %s", journal.MemberID, memberUID)
			}
			remaining := filterUnrevokedTargets(rev, journal.PendingTargets)
			return &PenLockRelinkPlanDTO{
				PenZone:                    a.Cfg.Zone,
				Handle:                     journal.Handle,
				MemberID:                   journal.MemberID,
				ResumingPendingRevocations: true,
				PendingRevocations:         len(remaining),
				MemberRevoked:              rev.IsMemberPermanentlyRevoked(journal.MemberID),
			}, http.StatusOK, nil
		}
	}

	if rev.IsMemberPermanentlyRevoked(memberUID) {
		return nil, http.StatusConflict, errors.New("cannot relink a permanently revoked member")
	}

	planData, err := buildRelinkPlanLocked(a.Cfg.Zone, pin, snap, rev, memberUID, selfRaw32, a.now().Unix())
	if err != nil {
		return nil, http.StatusConflict, err
	}
	if selfRaw32 != ([penlock.PubKeySize]byte{}) {
		for _, tgt := range planData.revTargets {
			if tgt.TargetType == penlock.RevTargetNodePubKey && bytes.Equal(tgt.PubKey, selfRaw32[:]) {
				return nil, http.StatusForbidden, errors.New("refusing to revoke this Owner device during relink")
			}
		}
	}

	servers := make([]PenLockRelinkServerDTO, len(planData.servers))
	for i, s := range planData.servers {
		servers[i] = s.dto
	}
	sites := make([]PenLockRelinkSiteDTO, len(planData.sites))
	for i, s := range planData.sites {
		sites[i] = s.dto
	}
	return &PenLockRelinkPlanDTO{
		PenZone:               a.Cfg.Zone,
		Handle:                handle,
		MemberID:              memberUID,
		UnattestedPrePenLock:  unattested,
		Servers:               servers,
		Sites:                 sites,
		LostPersonalDevices:   planData.lostPersonalDevices,
		OldMemberPubKeys:      planData.oldMemberPubKeys,
		RevocationTargetsHash: planData.revocationTargetsHash(),
	}, http.StatusOK, nil
}

func (a *Agent) rpcPenLockAckRelinkToken(w http.ResponseWriter, r *http.Request) {
	var req PenLockHandleReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	status, err := a.executeAckRelinkToken(req.Handle)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *Agent) executeAckRelinkToken(rawHandle string) (int, error) {
	handle := strings.ToLower(strings.TrimSpace(rawHandle))
	if err := penlock.ValidateHandle(handle); err != nil {
		return http.StatusBadRequest, err
	}
	a.relinkMu.Lock()
	defer a.relinkMu.Unlock()
	if a.Dir == "" {
		return http.StatusOK, nil
	}
	journal, err := penlockrt.LoadPendingPenLockRelink(a.Dir)
	if err != nil {
		return http.StatusConflict, fmt.Errorf("unreadable pending Pen Lock relink journal (inspect %s): %w", penlockrt.PendingPenLockRelinkFilename, err)
	}
	if journal == nil {
		return http.StatusOK, nil
	}
	if journal.PenZone != a.Cfg.Zone {
		return http.StatusConflict, fmt.Errorf("pending relink journal zone %q does not match %q", journal.PenZone, a.Cfg.Zone)
	}
	if !strings.EqualFold(journal.Handle, handle) {
		return http.StatusConflict, fmt.Errorf("pending relink journal belongs to %q, not %q", journal.Handle, handle)
	}
	if journal.Token != "" {
		journal.Token = ""
		if serr := penlockrt.SavePendingPenLockRelink(a.Dir, journal); serr != nil {
			return http.StatusInternalServerError, fmt.Errorf("scrub token from %s: %w", penlockrt.PendingPenLockRelinkFilename, serr)
		}
	}
	return http.StatusOK, nil
}

func (a *Agent) rpcPenLockRelink(w http.ResponseWriter, r *http.Request) {
	var req PenLockRelinkReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	hc, err := a.meshHTTPClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var (
		lc       penlockrt.LocalTKAClient
		statusFn func(context.Context) (*ipnstate.Status, error)
		dialWG   func(ctx context.Context, network, addr string) (net.Conn, error)
	)
	if node := a.currentNode(); node != nil {
		dialWG = node.Dial
		if localC, lerr := node.LocalClient(); lerr == nil {
			lc = localC
			statusFn = localC.Status
		}
	}
	resp, status, err := a.executePenLockRelink(ctx, lc, statusFn, dialWG, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, resp)
}

type relinkRevokeChunkFn func(
	ctx context.Context,
	edPriv ed25519.PrivateKey,
	keyID [penlock.PubKeySize]byte,
	targets []penlock.RevocationTarget,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
) (seq uint64, attempted, succeeded int, controlSynced bool, err error)

func (a *Agent) executePenLockRelink(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
	req PenLockRelinkReq,
) (*PenLockRelinkResp, int, error) {
	return a.executePenLockRelinkWithDeps(ctx, lc, statusFn, dialWG, hc, req, a.appendAndDistributeRevocationWithClients, penlockrt.SavePendingPenLockRelink, penlockrt.RemovePendingPenLockRelink)
}

func (a *Agent) executePenLockRelinkWithRevoker(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
	req PenLockRelinkReq,
	revokeChunk relinkRevokeChunkFn,
) (*PenLockRelinkResp, int, error) {
	return a.executePenLockRelinkWithDeps(ctx, lc, statusFn, dialWG, hc, req, revokeChunk, penlockrt.SavePendingPenLockRelink, penlockrt.RemovePendingPenLockRelink)
}

func (a *Agent) executePenLockRelinkWithDeps(
	ctx context.Context,
	lc penlockrt.LocalTKAClient,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	hc *http.Client,
	req PenLockRelinkReq,
	revokeChunk relinkRevokeChunkFn,
	saveJournal func(string, *penlockrt.PendingPenLockRelink) error,
	removeJournal func(string) error,
) (*PenLockRelinkResp, int, error) {
	// L-4: Serialize relink operations so concurrent IPC calls cannot
	// double-mint tokens or race on pending_penlock_relink.json.
	a.relinkMu.Lock()
	defer a.relinkMu.Unlock()

	if revokeChunk == nil {
		revokeChunk = a.appendAndDistributeRevocationWithClients
	}
	if saveJournal == nil {
		saveJournal = penlockrt.SavePendingPenLockRelink
	}
	if removeJournal == nil {
		removeJournal = penlockrt.RemovePendingPenLockRelink
	}
	handle := strings.ToLower(strings.TrimSpace(req.Handle))
	if err := penlock.ValidateHandle(handle); err != nil {
		return nil, http.StatusBadRequest, err
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	tlPriv, edPriv, localKeyID, err := a.localOwnerKey()
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	defer clear(edPriv)
	// Best-effort zeroing of Go struct value; stack/value copies cannot be guaranteed zeroed by the runtime (N-5).
	defer func() { tlPriv = key.TLPrivate{} }()
	if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
		return nil, http.StatusForbidden, errors.New("this device is not an active Owner signing key")
	}

	var selfRaw32 [penlock.PubKeySize]byte
	if statusFn != nil {
		if st, serr := statusFn(ctx); serr == nil && st != nil && st.Self != nil && !st.Self.PublicKey.IsZero() {
			selfRaw32 = penlock.NodePublicBytes(st.Self.PublicKey)
		}
	}

	// M1: Never allow an Owner device to relink its own member (would delete and
	// revoke the caller's own active Owner device and cut off pen administration).
	// Check local PinState strictly (never trusting untrusted /api/me); Step 1 &
	// Step 2 also enforce selfRaw32 guards even if self lacks a local attestation.
	selfUID, selfHandle := a.resolveLocalSelfMemberIdentity(ctx, pin, statusFn)
	memberUID, _, unattested, status, err := a.resolveRelinkMemberIdentity(ctx, pin, rev, hc, selfUID, selfHandle, handle)
	if err != nil {
		return nil, status, err
	}
	if (selfUID != "" && memberUID == selfUID) || (selfHandle != "" && strings.EqualFold(handle, selfHandle)) {
		return nil, http.StatusForbidden, errors.New("cannot relink your own active Owner member from this device")
	}

	// L2 / M-4: Check for an existing crash-safe Step 4 relink journal BEFORE
	// checking permanent revocation or running Steps 1-3 so an interrupted
	// revocation never deletes devices or mints a second token, a kicked member's
	// pending journal can still be drained and cleared, and a different handle
	// fails closed (409).
	var (
		journal        *penlockrt.PendingPenLockRelink
		resumed        bool
		journalSaved   bool
		journalSaveErr error
	)
	if a.Dir != "" {
		existing, jerr := penlockrt.LoadPendingPenLockRelink(a.Dir)
		if jerr != nil {
			return nil, http.StatusConflict, fmt.Errorf("unreadable pending Pen Lock relink journal (inspect %s): %w", penlockrt.PendingPenLockRelinkFilename, jerr)
		}
		if existing != nil {
			if existing.PenZone != a.Cfg.Zone {
				return nil, http.StatusConflict, fmt.Errorf("pending relink journal zone %q does not match %q", existing.PenZone, a.Cfg.Zone)
			}
			if !strings.EqualFold(existing.Handle, handle) {
				return nil, http.StatusConflict, fmt.Errorf("pending relink journal exists for %q; finish 'hogman members relink %s --resume' first", existing.Handle, existing.Handle)
			}
			if existing.MemberID != memberUID {
				return nil, http.StatusConflict, fmt.Errorf("pending relink journal member_id %s conflicts with verified member_id %s", existing.MemberID, memberUID)
			}
			if !req.Resume && !req.Confirmed {
				return nil, http.StatusBadRequest, errors.New("explicit confirmation or resume flag required")
			}
			// Should-Fix #3: Auto-scrub expired or revoked seed-bearing tokens
			// from pending_penlock_relink.json on disk immediately.
			if existing.Token != "" && (rev.IsMemberPermanentlyRevoked(existing.MemberID) ||
				(existing.ExpiresAtUnix > 0 && a.now().Unix() >= existing.ExpiresAtUnix)) {
				existing.Token = ""
				_ = saveJournal(a.Dir, existing)
			}
			// H-2: Refuse resuming Step 4 while revlog has an unresolved gap,
			// preserving pending_penlock_relink.json intact on disk.
			if hasLocalOrActiveRevLogGap(snap, rev, localKeyID) {
				return nil, http.StatusServiceUnavailable, errors.New("revocation log has an unresolved gap; sync with pen peers before resuming relink revocations")
			}
			journal = existing
			resumed = true
			journalSaved = true
		}
	}
	if journal == nil {
		if rev.IsMemberPermanentlyRevoked(memberUID) {
			return nil, http.StatusConflict, errors.New("cannot relink a permanently revoked member")
		}
		if req.Resume {
			return nil, http.StatusNotFound, fmt.Errorf("no pending relink revocations found to resume for %q", handle)
		}
		// H-2: Fail closed before Steps 1-3 when revlog has an unresolved gap.
		if hasLocalOrActiveRevLogGap(snap, rev, localKeyID) {
			return nil, http.StatusServiceUnavailable, errors.New("revocation log has an unresolved gap; sync with pen peers before relinking")
		}
		// Spec §155 / Must-Fix #1 / M-2 / Low #4: Require explicit confirmation
		// bound to the exact sorted servers (with agent-side VerifiedSAS check),
		// (fqdn, server_node_pubkey_hex, next_site_seq) site tuples, and
		// canonical RevocationTargetsHash displayed in plan-relink.
		if !req.Confirmed {
			return nil, http.StatusBadRequest, errors.New("explicit confirmation required")
		}
		gotMemberUID := strings.ToLower(strings.TrimSpace(req.ConfirmedMemberUID))
		if unattested {
			if gotMemberUID == "" {
				return nil, http.StatusBadRequest, errors.New("confirmed_member_uid is required to relink an unattested pre-Pen-Lock member")
			}
			if len(gotMemberUID) != len(memberUID) || subtle.ConstantTimeCompare([]byte(gotMemberUID), []byte(memberUID)) != 1 {
				return nil, http.StatusConflict, errors.New("member_uid changed since plan; re-plan and confirm")
			}
		} else if gotMemberUID != "" {
			if len(gotMemberUID) != len(memberUID) || subtle.ConstantTimeCompare([]byte(gotMemberUID), []byte(memberUID)) != 1 {
				return nil, http.StatusConflict, errors.New("member_uid changed since plan; re-plan and confirm")
			}
		}
		if hc == nil {
			return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
		}
		nowUnix := a.now().Unix()
		planData, perr := buildRelinkPlanLocked(a.Cfg.Zone, pin, snap, rev, memberUID, selfRaw32, nowUnix)
		if perr != nil {
			return nil, http.StatusConflict, perr
		}
		if selfRaw32 != ([penlock.PubKeySize]byte{}) {
			for _, tgt := range planData.revTargets {
				if tgt.TargetType == penlock.RevTargetNodePubKey && bytes.Equal(tgt.PubKey, selfRaw32[:]) {
					return nil, http.StatusForbidden, errors.New("refusing to revoke this Owner device during relink")
				}
			}
		}
		wantServers := planData.sortedServerPubKeysHex()
		wantSites := planData.sortedConfirmedSites()
		gotServers := normalizeAndSortConfirmedServers(req.ConfirmedServers)
		var gotServerHexes []string
		if len(gotServers) > 0 {
			gotServerHexes = make([]string, len(gotServers))
			for i, s := range gotServers {
				gotServerHexes[i] = s.NodePubKeyHex
			}
		}
		gotSites := normalizeAndSortConfirmedSites(req.ConfirmedSites)
		if !slices.Equal(gotServerHexes, wantServers) || !slices.Equal(gotSites, wantSites) {
			return nil, http.StatusConflict, errors.New("relink server/site roster changed since confirmation; re-plan and verify SAS fingerprints")
		}
		// Must-Fix #1b: Verify canonical SHA-256 commitment over revTargets.
		wantRevHash := planData.revocationTargetsHash()
		gotRevHash := strings.ToLower(strings.TrimSpace(req.ConfirmedRevocationTargetsHash))
		if len(gotRevHash) != len(wantRevHash) || subtle.ConstantTimeCompare([]byte(gotRevHash), []byte(wantRevHash)) != 1 {
			return nil, http.StatusConflict, errors.New("relink revocation target set changed since confirmation; re-plan and verify")
		}
		// Low #4: Verify each surviving server's 6-digit SAS inside the agent
		// in constant time so a local IPC caller cannot bypass SAS checks.
		for i, srv := range planData.servers {
			gotSAS, sasOK := normalizeNumericSAS(gotServers[i].VerifiedSAS)
			if !sasOK || subtle.ConstantTimeCompare([]byte(gotSAS), []byte(srv.dto.SASNumeric)) != 1 {
				return nil, http.StatusBadRequest, errors.New("verified server SAS does not match surviving server")
			}
		}

		// Step 1 (H-3 / Gate 8b / I-111 / M-3): Re-sign surviving verified servers
		// (unconditional Layer 1 SigDirect + Layer 2 DeviceAttestation) & sites
		// (OwnerOverride: false, site_seq+1) directly under Owner key and upload
		// to control FIRST (zero outage).
		var (
			up            penlockrt.StateUploadPayload
			resignedSrvs  []string
			resignedSites []string
		)
		for _, srv := range planData.servers {
			if lc != nil {
				srvNP, _, ok := parseNodeKeyCandidate(srv.dto.NodePubKeyHex)
				if !ok {
					return nil, http.StatusInternalServerError, fmt.Errorf("invalid surviving server node key %q", srv.dto.NodePubKeyHex)
				}
				if serr := lc.TailnetLockSign(ctx, srvNP, nil); serr != nil {
					return nil, http.StatusBadGateway, fmt.Errorf("re-sign Layer 1 SigDirect for server %s: %v", srv.att.DeviceLabel, serr)
				}
			}
			att := srv.att
			att.SignerKeyID = nil
			att.Sig = nil
			att.TKAHead = bytes.Clone(snap.Head[:])
			att.IssuedAt = nowUnix
			att.ExpiresAt = nowUnix + penLockDeviceTTLSeconds
			att.Delegation = nil
			sraw, serr := penlock.SignDeviceAttestation(edPriv, att)
			if serr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("re-sign surviving server %s: %v", att.DeviceLabel, serr)
			}
			up.DeviceAttestations = append(up.DeviceAttestations, base64.StdEncoding.EncodeToString(sraw))
			label := srv.dto.DeviceLabel
			if label == "" {
				label = srv.dto.NodeKeyText
			}
			resignedSrvs = append(resignedSrvs, fmt.Sprintf("%s (SAS %s)", label, srv.dto.SASNumeric))
		}
		for _, site := range planData.sites {
			sa := site.sa
			sa.SignerKeyID = nil
			sa.Sig = nil
			sa.SiteSeq = site.dto.NextSiteSeq
			// I-111 / Spec §3: MUST be false so member regains namespace continuity after re-link.
			sa.OwnerOverride = false
			sa.TKAHead = bytes.Clone(snap.Head[:])
			sa.IssuedAt = nowUnix
			sa.ExpiresAt = nowUnix + penLockSiteTTLSeconds
			sa.Delegation = nil
			sraw, serr := penlock.SignSiteAttestation(edPriv, sa)
			if serr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("re-sign site %s: %v", sa.FQDN, serr)
			}
			up.SiteAttestations = append(up.SiteAttestations, base64.StdEncoding.EncodeToString(sraw))
			resignedSites = append(resignedSites, sa.FQDN)
		}
		if len(up.DeviceAttestations)+len(up.SiteAttestations) > 0 {
			if err := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, up); err != nil {
				return nil, http.StatusBadGateway, fmt.Errorf("re-sign active servers/sites: %v", err)
			}
			for _, b64 := range up.DeviceAttestations {
				if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
					_ = a.PenLockMgr.MergeLocalDeviceAttestation(raw)
				}
			}
			for _, b64 := range up.SiteAttestations {
				if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil {
					_ = a.PenLockMgr.MergeLocalSiteAttestation(raw)
				}
			}
		}

		// Step 2 (H-3 / M1 / M2): Look up the member's lost personal device(s) from
		// GET /api/admin/devices and delete them (DELETE /api/devices/{id}) BEFORE
		// calling POST /api/admin/members/{handle}/device-link so control does not
		// reject with 409 ErrMemberHasPersonalDevice.
		//
		// Security invariants (M1 / M2):
		//  - Refuse immediately (403) before deleting anything if any targeted device
		//    matches selfRaw32 (this Owner device) or CoreNodePubKey.
		//  - Never let untrusted control's /api/admin/devices list add node keys to
		//    revTargets; ONLY node keys with a local L2 DeviceAttestation for
		//    memberUID (collected in Step 1) may be permanently revoked.
		var adminDevs []adminDeviceRecord
		if _, err := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodGet, "/admin/devices", nil, &adminDevs); err != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("list devices before relink: %v", err)
		}
		var deleteDeviceIDs []int64
		for _, d := range adminDevs {
			if d.Kind != penlock.KindPersonal {
				continue
			}
			matchesMember := strings.EqualFold(strings.TrimSpace(d.Member), handle) ||
				(d.MemberUID != "" && d.MemberUID == memberUID)
			if !matchesMember {
				continue
			}
			if _, nk, ok := parseNodeKeyCandidate(d.NodeKey); ok {
				if selfRaw32 != ([penlock.PubKeySize]byte{}) && nk == selfRaw32 {
					return nil, http.StatusForbidden, errors.New("refusing to delete this Owner device during relink")
				}
				if snap.CoreNodePubKey != ([penlock.PubKeySize]byte{}) && nk == snap.CoreNodePubKey {
					return nil, http.StatusForbidden, errors.New("refusing to delete shared core node during relink")
				}
				// Never let untrusted control trick relink into deleting another member's verified device.
				k := hex.EncodeToString(nk[:])
				belongsToOther := false
				for dk, b64 := range pin.DeviceAttestations {
					_, _, keyNodeHex, keyOK := penlockrt.ParseDeviceAttestationKey(dk)
					if !keyOK || keyNodeHex != k {
						continue
					}
					if raw, berr := base64.StdEncoding.DecodeString(b64); berr == nil {
						if att, aerr := penlock.DecodeDeviceAttestation(raw); aerr == nil && att.MemberID != memberUID {
							belongsToOther = true
							break
						}
					}
				}
				if belongsToOther {
					continue
				}
			}
			if d.ID > 0 {
				deleteDeviceIDs = append(deleteDeviceIDs, d.ID)
			}
		}
		for _, devID := range deleteDeviceIDs {
			code, derr := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodDelete, fmt.Sprintf("/devices/%d", devID), nil, nil)
			if derr != nil && code != http.StatusNotFound {
				return nil, http.StatusBadGateway, fmt.Errorf("delete lost personal device %d before relink: %v", devID, derr)
			}
		}

		// Step 3 (H-3): Mint fresh member device-link + fresh member_seed +
		// SigCredential + MemberDelegation AND upload POST /api/pen-lock/invite-bundle
		// BEFORE appending revocations so a 502 never bricks the member irreversibly.
		var relinkResp struct {
			Code      string `json:"code"`
			ExpiresAt int64  `json:"expires_at"`
		}
		if _, err := penapi.HomeAPICtx(ctx, hc, a.Cfg.Zone, http.MethodPost, "/admin/members/"+url.PathEscape(handle)+"/device-link", map[string]any{}, &relinkResp); err != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("mint relink code: %v", err)
		}
		if strings.TrimSpace(relinkResp.Code) == "" {
			return nil, http.StatusBadGateway, errors.New("control returned empty relink code")
		}
		var memberSeed [ed25519.SeedSize]byte
		if _, err := rand.Read(memberSeed[:]); err != nil {
			return nil, http.StatusInternalServerError, errors.New("CSPRNG failure")
		}
		defer clear(memberSeed[:])
		memberPriv := ed25519.NewKeyFromSeed(memberSeed[:])
		defer clear(memberPriv)
		memberPub := memberPriv.Public().(ed25519.PublicKey)

		_, sigCredBytes, err := penlock.SignCredentialNKS(tlPriv, memberPub)
		if err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("sign relink SigCredential: %v", err)
		}
		delExp := nowUnix + penLockDelegationTTLSeconds
		delRaw, err := penlock.SignMemberDelegation(edPriv, penlock.MemberDelegation{
			Version:      penlock.SchemaVersion,
			PenZone:      a.Cfg.Zone,
			TKAStateID:   snap.TKAStateID[:],
			MemberID:     memberUID,
			Handle:       handle,
			MemberPubKey: memberPub,
			AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
			TKAHead:      snap.Head[:],
			IssuedAt:     nowUnix,
			ExpiresAt:    delExp,
		})
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		bundleExp := relinkResp.ExpiresAt
		if bundleExp <= nowUnix || bundleExp > delExp {
			bundleExp = delExp
		}
		if err := penlockrt.SubmitInviteBundle(ctx, hc, a.Cfg.Zone, penlockrt.InviteBundlePayload{
			TokenHash:        penlock.HashInviteToken(relinkResp.Code),
			MemberUID:        memberUID,
			Handle:           handle,
			SigCredential:    base64.StdEncoding.EncodeToString(sigCredBytes),
			MemberDelegation: base64.StdEncoding.EncodeToString(delRaw),
			ExpiresAt:        bundleExp,
		}); err != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("upload relink invite bundle: %v", err)
		}
		_ = penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, penlockrt.StateUploadPayload{
			MemberDelegations: []string{base64.StdEncoding.EncodeToString(delRaw)},
		})
		_ = a.PenLockMgr.MergeLocalMemberDelegation(delRaw)

		var genesis32 [penlock.HashSize]byte
		gb, _ := hex.DecodeString(pin.GenesisAUMHash)
		copy(genesis32[:], gb)
		tokenStr, err := penlock.FormatJoinToken(penlock.JoinToken{
			Pen:            a.tokenPenIdentifier(),
			Code:           relinkResp.Code,
			GenesisAUMHash: genesis32,
			MemberSeed:     memberSeed[:],
		})
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}

		journal = &penlockrt.PendingPenLockRelink{
			PenZone:            a.Cfg.Zone,
			Handle:             handle,
			MemberID:           memberUID,
			Token:              tokenStr,
			NewMemberPubKeyHex: hex.EncodeToString(memberPub),
			ExpiresAtUnix:      bundleExp,
			ResignedServers:    resignedSrvs,
			ResignedSites:      resignedSites,
			RevokedOldPubKeys:  0,
			PendingTargets:     planData.revTargets,
			CreatedAtUnix:      nowUnix,
		}
		// L2 / M-6: Persist pending_penlock_relink.json BEFORE chunk 0 of Step 4
		// so any crash or revocation failure preserves the minted token and
		// remaining targets. If journal persistence fails, STILL attempt Step 4
		// so revocations complete whenever possible.
		if a.Dir != "" && len(journal.PendingTargets) > 0 {
			if serr := saveJournal(a.Dir, journal); serr != nil {
				journalSaveErr = serr
				journalSaved = false
			} else {
				journalSaved = true
			}
		}
	}

	// Step 4 (H-3 / L2 / M-6 / Should-Fix #2 / Should-Fix #3): ONLY AFTER
	// Steps 1-3 succeed (or on idempotent resume), append & distribute
	// RevocationEntry chunks revoking old member_pubkey(s) and lost personal
	// node_pubkey(s). Filter against live RevocationState so resume is 100%
	// idempotent, re-validate every remaining target on Resume against PinState
	// before revoking, and ALWAYS return HTTP 200 with journal.Token (unless
	// the member has since been permanently kicked or the token expired/was
	// scrubbed) even if a chunk or journal removal fails so the minted token is
	// never lost.
	curPin, curSnap, curRev, snapErr := a.PenLockMgr.Snapshots()
	if snapErr != nil {
		curPin = pin
		curSnap = snap
		curRev = rev
	}
	remaining := filterUnrevokedTargets(curRev, journal.PendingTargets)
	if resumed {
		if verr := validateRelinkResumeTargets(curPin, curSnap, curRev, journal.MemberID, selfRaw32, journal.CreatedAtUnix, journal.NewMemberPubKeyHex, remaining); verr != nil {
			return nil, http.StatusConflict, verr
		}
	}
	if skipped := len(journal.PendingTargets) - len(remaining); skipped > 0 {
		journal.RevokedOldPubKeys += skipped
		journal.PendingTargets = remaining
		if a.Dir != "" && len(remaining) > 0 {
			if serr := saveJournal(a.Dir, journal); serr != nil {
				journalSaved = false
				if journalSaveErr == nil {
					journalSaveErr = serr
				}
			} else {
				journalSaved = true
			}
		}
	}

	var (
		revErrStr   string
		revSyncWarn string
	)
	for len(remaining) > 0 {
		chunkEnd := min(revocationEntryChunkSize, len(remaining))
		chunk := remaining[:chunkEnd]
		_, _, succ, controlSynced, rerr := revokeChunk(ctx, edPriv, localKeyID, chunk, statusFn, dialWG, hc)
		if rerr != nil {
			journal.PendingTargets = remaining
			if a.Dir != "" {
				if serr := saveJournal(a.Dir, journal); serr != nil {
					journalSaved = false
					if journalSaveErr == nil {
						journalSaveErr = serr
					}
				} else {
					journalSaved = true
				}
			}
			revErrStr = rerr.Error()
			if !journalSaved && journalSaveErr != nil {
				revErrStr = fmt.Sprintf("%s (and failed to persist %s: %v)", revErrStr, penlockrt.PendingPenLockRelinkFilename, journalSaveErr)
			}
			break
		}
		if !controlSynced && succ == 0 {
			revSyncWarn = "revocations were persisted locally, but neither control relay nor any online server acknowledged them over WireGuard; re-sync once connectivity is restored"
		}
		journal.RevokedOldPubKeys += len(chunk)
		remaining = remaining[chunkEnd:]
		if _, _, updatedRev, uerr := a.PenLockMgr.Snapshots(); uerr == nil {
			curRev = updatedRev
			filtered := filterUnrevokedTargets(updatedRev, remaining)
			if extra := len(remaining) - len(filtered); extra > 0 {
				journal.RevokedOldPubKeys += extra
			}
			remaining = filtered
		}
		journal.PendingTargets = remaining
		if len(remaining) > 0 && a.Dir != "" {
			if serr := saveJournal(a.Dir, journal); serr != nil {
				journalSaved = false
				if journalSaveErr == nil {
					journalSaveErr = serr
				}
			} else {
				journalSaved = true
			}
		}
	}
	if len(remaining) == 0 && a.Dir != "" && (resumed || journalSaved) {
		if rmErr := removeJournal(a.Dir); rmErr != nil {
			journalSaved = true
			revErrStr = fmt.Sprintf("completed revocations but failed to remove %s: %v", penlockrt.PendingPenLockRelinkFilename, rmErr)
		} else {
			journalSaved = false
		}
	}

	memberRevoked := curRev.IsMemberPermanentlyRevoked(journal.MemberID)
	tokenExpired := !memberRevoked && journal.ExpiresAtUnix > 0 && a.now().Unix() >= journal.ExpiresAtUnix
	outToken := journal.Token
	if memberRevoked || tokenExpired {
		outToken = ""
	}

	return &PenLockRelinkResp{
		PenZone:               a.Cfg.Zone,
		Handle:                journal.Handle,
		MemberID:              journal.MemberID,
		ResignedServers:       journal.ResignedServers,
		ResignedSites:         journal.ResignedSites,
		OwnerOverride:         false,
		RevokedOldPubKeys:     journal.RevokedOldPubKeys,
		PendingRevocations:    len(remaining),
		RevocationError:       revErrStr,
		RevocationSyncWarning: revSyncWarn,
		JournalSaved:          journalSaved,
		Resumed:               resumed,
		MemberRevoked:         memberRevoked,
		TokenExpired:          tokenExpired,
		Token:                 outToken,
		ExpiresAtUnix:         journal.ExpiresAtUnix,
	}, http.StatusOK, nil
}

func (a *Agent) rpcPenLockResetClockWatermark(w http.ResponseWriter, r *http.Request) {
	var req PenLockConfirmReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	if !req.Confirmed {
		writePenLockRPCError(w, http.StatusBadRequest, "explicit confirmation required")
		return
	}
	if err := a.PenLockMgr.ResetClockWatermark(a.now().Unix()); err != nil {
		writePenLockRPCError(w, http.StatusConflict, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// verifyRevivableDirectSigner verifies that a cached direct artifact's signer
// is currently active (not permanently removed) and that its signature is valid
// before reviving it (C7).
func verifyRevivableOwnerSigner(snap verify.AuthoritySnapshot, signerKeyID []byte) (ed25519.PublicKey, bool) {
	if len(signerKeyID) != penlock.PubKeySize {
		return nil, false
	}
	var kid [penlock.PubKeySize]byte
	copy(kid[:], signerKeyID)
	if snap.PermanentlyRemovedKeyIDs[kid] {
		return nil, false
	}
	pub, err := snap.ActiveKey(kid)
	if err != nil {
		return nil, false
	}
	return pub, true
}

// collectRevivableSubPenPolicy selects the highest non-deleted, non-revoked,
// conflict-free SubPenPolicy for slug signed by a revivable Owner authority key
// (even if expired during >180d dormancy).
func collectRevivableSubPenPolicy(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	slug string,
) (penlock.SubPenPolicy, bool) {
	if pin == nil || rev.IsSubPenDeleted(slug) || penlock.ValidateSubPenSlug(slug) != nil {
		return penlock.SubPenPolicy{}, false
	}
	if r, ok := rev.RevokedSubPens[slug]; ok && r.PolicyHashConflict {
		return penlock.SubPenPolicy{}, false
	}
	cands := penlockrt.CollectSubPenPolicyCandidates(pin, slug)
	if len(cands) == 0 {
		return penlock.SubPenPolicy{}, false
	}
	minObs := pin.MinObservedSubPenSeq[slug]
	var valid []penlock.SubPenPolicy
	for _, raw := range cands {
		p, err := penlock.DecodeSubPenPolicy(raw)
		if err != nil || p.Slug != slug || p.PenZone != snap.PenZone || !bytes.Equal(p.TKAStateID, snap.TKAStateID[:]) || len(p.TKAHead) != penlock.HashSize {
			continue
		}
		var head32 [penlock.HashSize]byte
		copy(head32[:], p.TKAHead)
		if !snap.IsOnCanonicalChain(head32) {
			continue
		}
		pub, ok := verifyRevivableOwnerSigner(snap, p.SignerKeyID)
		if !ok || p.VerifySignature(pub) != nil {
			continue
		}
		if rev.IsSubPenPolicyRevoked(slug, p.PolicySeq, p.ContentHash()) {
			continue
		}
		if p.PolicySeq < minObs {
			continue
		}
		valid = append(valid, p)
	}
	if len(valid) == 0 {
		return penlock.SubPenPolicy{}, false
	}
	best := valid[0]
	for _, p := range valid[1:] {
		if p.PolicySeq > best.PolicySeq {
			best = p
		}
	}
	bestHash := best.ContentHash()
	for _, p := range valid {
		if p.PolicySeq != best.PolicySeq {
			continue
		}
		if p.ContentHash() != bestHash {
			return penlock.SubPenPolicy{}, false
		}
		if p.ExpiresAt > best.ExpiresAt || (p.ExpiresAt == best.ExpiresAt && p.IssuedAt > best.IssuedAt) {
			best = p
		}
	}
	return best, true
}

func sortedSubPenPolicySlugs(pin *penlockrt.PinState) []string {
	if pin == nil {
		return nil
	}
	seen := make(map[string]bool, len(pin.SubPenPolicies)+len(pin.SubPenPolicyConflicts))
	var slugs []string
	for s := range pin.SubPenPolicies {
		if !seen[s] {
			seen[s] = true
			slugs = append(slugs, s)
		}
	}
	for s := range pin.SubPenPolicyConflicts {
		if !seen[s] {
			seen[s] = true
			slugs = append(slugs, s)
		}
	}
	slices.Sort(slugs)
	return slugs
}

func (a *Agent) buildRevivePlan(pin *penlockrt.PinState, snap verify.AuthoritySnapshot, rev verify.RevocationState) PenLockRevivePlanDTO {
	plan := PenLockRevivePlanDTO{PenZone: a.Cfg.Zone}
	seenMembers := map[string]bool{}

	for _, b64 := range pin.MemberDelegations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		del, err := penlock.DecodeMemberDelegation(raw)
		if err != nil || rev.IsMemberPermanentlyRevoked(del.MemberID) {
			continue
		}
		var mp [penlock.PubKeySize]byte
		copy(mp[:], del.MemberPubKey)
		if rev.IsMemberPubKeyRevoked(mp) {
			continue
		}
		pub, ok := verifyRevivableOwnerSigner(snap, del.SignerKeyID)
		if !ok || del.VerifySignature(pub) != nil {
			continue
		}
		if !seenMembers[del.MemberID] {
			seenMembers[del.MemberID] = true
			plan.Members = append(plan.Members, PenLockReviveMemberDTO{
				Handle:   del.Handle,
				MemberID: del.MemberID,
				Role:     penlock.RoleMember,
			})
		}
	}

	for _, b64 := range pin.DeviceAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		att, err := penlock.DecodeDeviceAttestation(raw)
		if err != nil || len(att.Delegation) != 0 || rev.IsMemberPermanentlyRevoked(att.MemberID) {
			continue
		}
		var nk32 [penlock.PubKeySize]byte
		copy(nk32[:], att.NodePubKey)
		if rev.IsNodePubKeyRevoked(nk32) {
			continue
		}
		pub, ok := verifyRevivableOwnerSigner(snap, att.SignerKeyID)
		if !ok || att.VerifySignature(pub) != nil {
			continue
		}
		effectiveRole := att.Role
		if effectiveRole == "" {
			effectiveRole = penlock.RoleMember
		}
		if minEp := rev.RevokedMembers[att.MemberID].MinRoleEpoch; att.RoleEpoch < minEp {
			if effectiveRole == penlock.RoleAdmin || effectiveRole == penlock.RoleOwner {
				effectiveRole = penlock.RoleMember
			}
		}
		if !seenMembers[att.MemberID] {
			seenMembers[att.MemberID] = true
			plan.Members = append(plan.Members, PenLockReviveMemberDTO{
				Handle:   att.Handle,
				MemberID: att.MemberID,
				Role:     effectiveRole,
			})
		}
		plan.Devices = append(plan.Devices, PenLockReviveDeviceDTO{
			Handle:        att.Handle,
			DeviceName:    att.DeviceLabel,
			Kind:          att.Kind,
			NodeKey:       "nodekey:" + hex.EncodeToString(att.NodePubKey),
			ExpiredAtUnix: att.ExpiresAt,
		})
	}
	for _, b64 := range pin.SiteAttestations {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		sa, err := penlock.DecodeSiteAttestation(raw)
		if err != nil || len(sa.Delegation) != 0 || len(sa.NodePubKey) != penlock.PubKeySize {
			continue
		}
		var nk32 [penlock.PubKeySize]byte
		copy(nk32[:], sa.NodePubKey)
		if rev.IsMemberPermanentlyRevoked(sa.MemberID) ||
			rev.IsSiteRevoked(sa.FQDN, sa.SiteSeq) ||
			rev.IsNodePubKeyRevoked(nk32) ||
			pin.MinObservedSiteSeq[sa.FQDN] > sa.SiteSeq {
			continue
		}
		pub, ok := verifyRevivableOwnerSigner(snap, sa.SignerKeyID)
		if !ok || sa.VerifySignature(pub) != nil {
			continue
		}
		plan.Sites = append(plan.Sites, PenLockReviveSiteDTO{
			FQDN:          sa.FQDN,
			Handle:        sa.MemberID,
			NodeKey:       "nodekey:" + hex.EncodeToString(sa.NodePubKey),
			ExpiredAtUnix: sa.ExpiresAt,
		})
	}
	psReviveKeys := make([]string, 0, len(pin.PortShareAttestations))
	for k := range pin.PortShareAttestations {
		if strings.HasPrefix(k, "direct:") {
			psReviveKeys = append(psReviveKeys, k)
		}
	}
	slices.Sort(psReviveKeys)
	for _, k := range psReviveKeys {
		raw, err := base64.StdEncoding.DecodeString(pin.PortShareAttestations[k])
		if err != nil {
			continue
		}
		ps, err := penlock.DecodePortShareAttestation(raw)
		if err != nil || !isRevivablePortShareCandidate(pin, snap, rev, ps) {
			continue
		}
		plan.PortShares = append(plan.PortShares, PenLockRevivePortShareDTO{
			Name:          ps.Name,
			SubPen:        ps.SubPenSlug,
			Proto:         ps.Proto,
			Ports:         slices.Clone(ps.Ports),
			NodeKey:       "nodekey:" + hex.EncodeToString(ps.NodePubKey),
			ExpiredAtUnix: ps.ExpiresAt,
		})
	}
	for _, slug := range sortedSubPenPolicySlugs(pin) {
		sp, ok := collectRevivableSubPenPolicy(pin, snap, rev, slug)
		if !ok {
			continue
		}
		plan.SubPenPolicies = append(plan.SubPenPolicies, PenLockReviveSubPenDTO{
			Slug:          sp.Slug,
			PolicySeq:     sp.PolicySeq,
			MemberCount:   len(sp.MemberIDs),
			ExpiredAtUnix: sp.ExpiresAt,
		})
	}
	return plan
}

// isRevivablePortShareCandidate validates all GS-HIGH-07 invariants before
// including a cached direct PortShareAttestation in a revive plan or batch:
// pen zone, TKAStateID, canonical chain membership, active/revivable owner
// signer, non-revoked member/node/share, winner status, and (for sub-pen port
// shares) a revivable conflict-free SubPenPolicy with membership or OwnerOverride.
func isRevivablePortShareCandidate(
	pin *penlockrt.PinState,
	snap verify.AuthoritySnapshot,
	rev verify.RevocationState,
	ps penlock.PortShareAttestation,
) bool {
	if len(ps.Delegation) != 0 || len(ps.NodePubKey) != penlock.PubKeySize {
		return false
	}
	if ps.PenZone != snap.PenZone || !bytes.Equal(ps.TKAStateID, snap.TKAStateID[:]) || len(ps.TKAHead) != penlock.HashSize {
		return false
	}
	var head32 [penlock.HashSize]byte
	copy(head32[:], ps.TKAHead)
	if !snap.IsOnCanonicalChain(head32) {
		return false
	}
	var nk32 [penlock.PubKeySize]byte
	copy(nk32[:], ps.NodePubKey)
	if rev.IsMemberPermanentlyRevoked(ps.MemberID) ||
		rev.IsPortShareRevoked(ps.CanonicalKey(), ps.ShareSeq) ||
		rev.IsNodePubKeyRevoked(nk32) ||
		!penlockrt.IsRevivableDirectPortShareWinner(pin, snap, rev, ps) {
		return false
	}
	pub, ok := verifyRevivableOwnerSigner(snap, ps.SignerKeyID)
	if !ok || ps.VerifySignature(pub) != nil {
		return false
	}
	if ps.SubPenSlug != "" {
		sp, spOK := collectRevivableSubPenPolicy(pin, snap, rev, ps.SubPenSlug)
		if !spOK {
			return false
		}
		if !ps.OwnerOverride && !slices.Contains(sp.MemberIDs, ps.MemberID) {
			return false
		}
	}
	return true
}

func (a *Agent) rpcPenLockPlanRevive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writePenLockRPCError(w, http.StatusMethodNotAllowed, "GET or POST required")
		return
	}
	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		writePenLockRPCError(w, http.StatusConflict, err.Error())
		return
	}
	writePenLockRPCJSON(w, http.StatusOK, a.buildRevivePlan(pin, snap, rev))
}

func (a *Agent) rpcPenLockRevive(w http.ResponseWriter, r *http.Request) {
	var req PenLockConfirmReq
	if !decodePenLockRPCBody(w, r, &req) {
		return
	}
	if !req.Confirmed {
		writePenLockRPCError(w, http.StatusBadRequest, "explicit confirmation required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	// HGA-020: Fail closed (503) if LocalClient() or Status() fails instead of
	// silently bypassing mandatory server-peer revlog gossip before revive.
	if a.Node == nil {
		writePenLockRPCError(w, http.StatusServiceUnavailable, "mesh node unavailable before revive")
		return
	}
	lc, lerr := a.Node.LocalClient()
	if lerr != nil {
		writePenLockRPCError(w, http.StatusServiceUnavailable, fmt.Sprintf("mesh client unavailable before revive: %v", lerr))
		return
	}
	hc, err := a.meshHTTPClient()
	if err != nil {
		writePenLockRPCError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, status, err := a.executePenLockReviveWithDeps(ctx, lc.Status, a.Node.Dial, hc, req)
	if err != nil {
		writePenLockRPCError(w, status, err.Error())
		return
	}
	writePenLockRPCJSON(w, status, resp)
}

func (a *Agent) executePenLockReviveWithDeps(
	ctx context.Context,
	statusFn func(context.Context) (*ipnstate.Status, error),
	dialWG func(context.Context, string, string) (net.Conn, error),
	hc *http.Client,
	req PenLockConfirmReq,
) (*PenLockReviveResp, int, error) {
	if !req.Confirmed {
		return nil, http.StatusBadRequest, errors.New("explicit confirmation required")
	}
	pinPre, _, _, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}

	// C7 / HGA-020: Mandatory fail-closed server-peer revlog pull before reviving a sleeping roster.
	if statusFn == nil {
		return nil, http.StatusServiceUnavailable, errors.New("mesh status unavailable before revive")
	}
	st, serr := statusFn(ctx)
	if serr != nil || st == nil {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("mesh status unavailable before revive: %v", serr)
	}
	if ips := activeVerifiedServerPeerIPs(st, pinPre); len(ips) > 0 {
		if dialWG == nil {
			return nil, http.StatusServiceUnavailable, errors.New("revlog dialer unavailable before revive")
		}
		if _, perr := a.PenLockMgr.PullRevLogsFromServers(ctx, dialWG, ips); perr != nil {
			return nil, http.StatusServiceUnavailable, fmt.Errorf("revlog gossip failed before revive: %v", perr)
		}
	}

	pin, snap, rev, err := a.PenLockMgr.Snapshots()
	if err != nil {
		return nil, http.StatusConflict, err
	}
	if rev.HasActiveGap(snap) {
		return nil, http.StatusServiceUnavailable, errors.New("cannot revive while revocation log has an active gap")
	}
	_, edPriv, localKeyID, err := a.localOwnerKey()
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	defer clear(edPriv)
	if _, active := snap.ActiveKeyIDs[localKeyID]; !active || snap.PermanentlyRemovedKeyIDs[localKeyID] {
		return nil, http.StatusForbidden, errors.New("this device is not an active Owner signing key")
	}
	if hc == nil {
		return nil, http.StatusInternalServerError, errors.New("mesh HTTP client unavailable")
	}

	nowUnix := a.now().Unix()
	newExp := nowUnix + penLockDeviceTTLSeconds
	var up penlockrt.StateUploadPayload
	seenMembers := map[string]bool{}

	// 1. Revive eligible MemberDelegations (letting member devices self-refresh cleanly).
	for _, b64 := range pin.MemberDelegations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		del, aerr := penlock.DecodeMemberDelegation(raw)
		if aerr != nil || rev.IsMemberPermanentlyRevoked(del.MemberID) {
			continue
		}
		var mp [penlock.PubKeySize]byte
		copy(mp[:], del.MemberPubKey)
		if rev.IsMemberPubKeyRevoked(mp) {
			continue
		}
		pub, ok := verifyRevivableOwnerSigner(snap, del.SignerKeyID)
		if !ok || del.VerifySignature(pub) != nil {
			continue
		}
		del.SignerKeyID = nil
		del.Sig = nil
		del.TKAHead = bytes.Clone(snap.Head[:])
		del.IssuedAt = nowUnix
		del.ExpiresAt = newExp
		sraw, serr := penlock.SignMemberDelegation(edPriv, del)
		if serr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("revive MemberDelegation for %s: %v", del.Handle, serr)
		}
		up.MemberDelegations = append(up.MemberDelegations, base64.StdEncoding.EncodeToString(sraw))
		seenMembers[del.MemberID] = true
	}

	// 2. Revive eligible direct DeviceAttestations (downgrading BOTH RoleOwner &
	//    RoleAdmin whenever att.RoleEpoch < MinRoleEpoch; skipping stolen/removed signers, C7).
	for _, b64 := range pin.DeviceAttestations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		att, aerr := penlock.DecodeDeviceAttestation(raw)
		if aerr != nil || len(att.Delegation) != 0 || rev.IsMemberPermanentlyRevoked(att.MemberID) {
			continue
		}
		var nk32 [penlock.PubKeySize]byte
		copy(nk32[:], att.NodePubKey)
		if rev.IsNodePubKeyRevoked(nk32) {
			continue
		}
		pub, ok := verifyRevivableOwnerSigner(snap, att.SignerKeyID)
		if !ok || att.VerifySignature(pub) != nil {
			continue
		}
		if minEp := rev.RevokedMembers[att.MemberID].MinRoleEpoch; att.RoleEpoch < minEp {
			att.RoleEpoch = minEp
			if att.Kind == penlock.KindPersonal && (att.Role == penlock.RoleAdmin || att.Role == penlock.RoleOwner) {
				att.Role = penlock.RoleMember
			}
		}
		att.SignerKeyID = nil
		att.Sig = nil
		att.TKAHead = bytes.Clone(snap.Head[:])
		att.IssuedAt = nowUnix
		att.ExpiresAt = newExp
		sraw, serr := penlock.SignDeviceAttestation(edPriv, att)
		if serr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("revive DeviceAttestation for %s: %v", att.Handle, serr)
		}
		up.DeviceAttestations = append(up.DeviceAttestations, base64.StdEncoding.EncodeToString(sraw))
		seenMembers[att.MemberID] = true
	}

	// 3. Revive eligible direct SiteAttestations (skipping tombstones, revoked sites,
	//    revoked hosts, superseded SiteSeq, equal-seq conflicts, and stolen/removed
	//    signers, C7 / HGA-005).
	for _, b64 := range pin.SiteAttestations {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			continue
		}
		sa, aerr := penlock.DecodeSiteAttestation(raw)
		if aerr != nil || len(sa.Delegation) != 0 || len(sa.NodePubKey) != penlock.PubKeySize {
			continue
		}
		var nk32 [penlock.PubKeySize]byte
		copy(nk32[:], sa.NodePubKey)
		if rev.IsMemberPermanentlyRevoked(sa.MemberID) ||
			rev.IsSiteRevoked(sa.FQDN, sa.SiteSeq) ||
			rev.IsNodePubKeyRevoked(nk32) ||
			!penlockrt.IsRevivableDirectSiteWinner(pin, snap, rev, sa) {
			continue
		}
		pub, ok := verifyRevivableOwnerSigner(snap, sa.SignerKeyID)
		if !ok || sa.VerifySignature(pub) != nil {
			continue
		}
		nextSeq, seqErr := nextSiteSeqForFQDN(pin, rev, sa.FQDN)
		if seqErr != nil {
			return nil, http.StatusConflict, fmt.Errorf("revive SiteAttestation for %s: %v", sa.FQDN, seqErr)
		}
		sa.SignerKeyID = nil
		sa.Sig = nil
		sa.SiteSeq = nextSeq
		sa.TKAHead = bytes.Clone(snap.Head[:])
		sa.IssuedAt = nowUnix
		sa.ExpiresAt = newExp
		sraw, serr := penlock.SignSiteAttestation(edPriv, sa)
		if serr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("revive SiteAttestation for %s: %v", sa.FQDN, serr)
		}
		up.SiteAttestations = append(up.SiteAttestations, base64.StdEncoding.EncodeToString(sraw))
	}

	// 4. Revive eligible direct PortShareAttestations (GS-HIGH-07).
	revivePSKeys := make([]string, 0, len(pin.PortShareAttestations))
	for k := range pin.PortShareAttestations {
		if strings.HasPrefix(k, "direct:") {
			revivePSKeys = append(revivePSKeys, k)
		}
	}
	slices.Sort(revivePSKeys)
	var revivedPortShareRaws [][]byte
	for _, k := range revivePSKeys {
		raw, derr := base64.StdEncoding.DecodeString(pin.PortShareAttestations[k])
		if derr != nil {
			continue
		}
		ps, aerr := penlock.DecodePortShareAttestation(raw)
		if aerr != nil || !isRevivablePortShareCandidate(pin, snap, rev, ps) {
			continue
		}
		nextSeq, seqErr := a.PenLockMgr.NextPortShareSeq(ps.SubPenSlug, ps.Name)
		if seqErr != nil {
			return nil, http.StatusConflict, fmt.Errorf("revive PortShareAttestation for %s: %v", ps.CanonicalKey(), seqErr)
		}
		ps.SignerKeyID = nil
		ps.Sig = nil
		ps.ShareSeq = nextSeq
		ps.TKAHead = bytes.Clone(snap.Head[:])
		ps.IssuedAt = nowUnix
		ps.ExpiresAt = newExp
		sraw, serr := penlock.SignPortShareAttestation(edPriv, ps)
		if serr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("revive PortShareAttestation for %s: %v", ps.CanonicalKey(), serr)
		}
		up.PortShares = append(up.PortShares, base64.StdEncoding.EncodeToString(sraw))
		revivedPortShareRaws = append(revivedPortShareRaws, sraw)
	}

	// 5. Revive eligible non-deleted SubPenPolicies (preserving PolicySeq and
	//    MemberIDs verbatim via BuildAutoResignedSubPenPolicy so ContentHash /
	//    MinPolicyHash remain intact across >180d revival, SP-HIGH-11).
	var revivedSubPenRaws [][]byte
	for _, slug := range sortedSubPenPolicySlugs(pin) {
		prior, ok := collectRevivableSubPenPolicy(pin, snap, rev, slug)
		if !ok {
			continue
		}
		refreshed, rerr := verify.BuildAutoResignedSubPenPolicy(prior, snap.Head, localKeyID, nowUnix, penLockSubPenPolicyTTLSeconds)
		if rerr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("build revived SubPenPolicy for %s: %v", slug, rerr)
		}
		sraw, serr := penlock.SignSubPenPolicy(edPriv, refreshed)
		if serr != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("revive SubPenPolicy for %s: %v", slug, serr)
		}
		up.SubPenPolicies = append(up.SubPenPolicies, base64.StdEncoding.EncodeToString(sraw))
		revivedSubPenRaws = append(revivedSubPenRaws, sraw)
	}

	if len(up.MemberDelegations)+len(up.DeviceAttestations)+len(up.SiteAttestations)+len(up.PortShares)+len(up.SubPenPolicies) > 0 {
		if err := penlockrt.PushStateToControl(ctx, hc, a.Cfg.Zone, up); err != nil {
			return nil, http.StatusBadGateway, fmt.Errorf("upload revived roster: %v", err)
		}
		for _, sraw := range revivedSubPenRaws {
			if merr := a.PenLockMgr.MergeLocalSubPenPolicy(sraw); merr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("merge revived SubPenPolicy locally: %v", merr)
			}
		}
		for _, sraw := range revivedPortShareRaws {
			if merr := a.PenLockMgr.MergeLocalPortShareAttestation(sraw); merr != nil {
				return nil, http.StatusInternalServerError, fmt.Errorf("merge revived PortShareAttestation locally: %v", merr)
			}
		}
		_, _ = a.PenLockMgr.SyncFromControl(ctx, hc, a.Cfg.Zone)
	}

	return &PenLockReviveResp{
		PenZone:                a.Cfg.Zone,
		ResignedMembers:        len(seenMembers),
		ResignedDevices:        len(up.DeviceAttestations),
		ResignedSites:          len(up.SiteAttestations),
		ResignedPortShares:     len(up.PortShares),
		ResignedSubPenPolicies: len(up.SubPenPolicies),
		NewExpiresAtUnix:       newExp,
		TKAHead:                pin.HeadAUMHash,
	}, http.StatusOK, nil
}

func waitForAuthorityKeyRemoved(ctx context.Context, lc penlockrt.LocalTKAClient, removedKey []byte) error {
	if lc == nil {
		return errors.New("nil LocalTKAClient")
	}
	checkOnce := func() (bool, error) {
		st, err := lc.TailnetLockStatus(ctx)
		if err != nil {
			return false, err
		}
		if st == nil || !st.Enabled {
			return false, penlockrt.ErrLockPinViolation
		}
		for _, k := range st.TrustedKeys {
			if bytes.Equal(k.Key.Verifier(), removedKey) {
				return false, nil
			}
		}
		return true, nil
	}
	if done, err := checkOnce(); err != nil {
		return err
	} else if done {
		return nil
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for removed authority key to clear from TrustedKeys: %w", ctx.Err())
		case <-ticker.C:
			if done, err := checkOnce(); err != nil {
				return err
			} else if done {
				return nil
			}
		}
	}
}
