package mobile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

// JoinOptions configures mobile pen enrollment, including explicit owner-key
// loss confirmation when re-enrolling over an active Pen Lock Owner device.
type JoinOptions struct {
	RawLink             string
	Handle              string
	DeviceName          string
	ControlCAPEM        string
	ConfirmOwnerKeyLoss bool
}

// Join validates rawLink, fetches network metadata, redeems an invite (#t=) or
// Pen Lock token if needed, and saves the pen metadata plus AEAD-encrypted
// enrollment credentials. stateKey must be 32 bytes; Join never retains
// stateKey after returning.
func (c *Controller) Join(dataDir string, stateKey []byte, rawLink, handle, deviceName, controlCAPEM string) (*PenMeta, error) {
	return c.JoinWithOptions(dataDir, stateKey, JoinOptions{
		RawLink:      rawLink,
		Handle:       handle,
		DeviceName:   deviceName,
		ControlCAPEM: controlCAPEM,
	})
}

// JoinWithOptions executes mobile pen enrollment with full Pen Lock support:
//   - Rejects hogman:// and seed-bearing URLs with zero secret echo.
//   - Checks local Pen Lock Owner signing-key custody BEFORE redeeming invites
//     or calling BootstrapPreMesh (unless ConfirmOwnerKeyLoss is true).
//   - Defers penlockrt.BootstrapPreMesh until after link, handle, device-name,
//     and owner-key guards pass so validation failures never consume a single-use
//     invite bundle.
//   - Wipes stale encrypted state, profile-data, tka-profiles, and all Pen Lock
//     blobs cleanly on re-enrollment, persisting PenLockBlobPendingJoin and
//     PenLockBlobMemberPriv strictly encrypted via EncryptedStateStore.
func (c *Controller) JoinWithOptions(dataDir string, stateKey []byte, opts JoinOptions) (*PenMeta, error) {
	if err := checkMaxLen("data_dir", dataDir, MaxDataDirBytes); err != nil {
		return nil, err
	}
	if err := checkMaxLen("link", opts.RawLink, MaxLinkBytes); err != nil {
		return nil, err
	}
	if err := checkMaxLen("handle", opts.Handle, MaxShortBytes); err != nil {
		return nil, err
	}
	if err := checkMaxLen("device_name", opts.DeviceName, MaxShortBytes); err != nil {
		return nil, err
	}
	if err := checkMaxLen("control_ca_pem", opts.ControlCAPEM, MaxCAPEMBytes); err != nil {
		return nil, err
	}
	if err := validateStateKey(stateKey); err != nil {
		return nil, err
	}
	controlCAPEM := strings.TrimSpace(opts.ControlCAPEM)
	if controlCAPEM != "" && !allowCustomControlCA {
		return nil, errors.New("custom control CA is disabled in release builds")
	}
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("data_dir is required")
	}

	hostname, err := resolveMobileHostname(opts.DeviceName)
	if err != nil {
		return nil, err
	}

	h := strings.ToLower(strings.TrimSpace(opts.Handle))
	if h != "" && !link.HandleRE.MatchString(h) {
		return nil, newCodedError("handle_required", "choose a handle: 2-32 lowercase letters, digits, or dashes, starting with a letter")
	}

	kind, tok, err := penlock.ClassifyJoinInput(opts.RawLink)
	if tok != nil {
		defer tok.Zeroize()
	}
	var (
		l         *link.Link
		isPenLock bool
	)
	switch kind {
	case penlock.JoinInputDisallowedURL:
		return nil, sanitizeSecretError(opts.RawLink, newCodedError("disallowed_seed_url", err.Error()))
	case penlock.JoinInputInvalidPenLock:
		return nil, sanitizeSecretError(opts.RawLink, err)
	case penlock.JoinInputPenLockSeed, penlock.JoinInputPenLockGroup:
		l, err = link.Parse(tok.Pen + "/" + tok.Code)
		if err != nil {
			return nil, sanitizeSecretError(opts.RawLink, fmt.Errorf("invalid Pen Lock join token pen/code: %w", err))
		}
		isPenLock = true
	default:
		l, err = link.Parse(opts.RawLink)
		if err != nil {
			return nil, sanitizeSecretError(opts.RawLink, err)
		}
		if l.ForShare || l.CodeHint == "s" {
			return nil, errors.New("that is a server link; mobile devices join with a personal, invite, or pen-code link")
		}
		if l.InviteToken != "" && l.CodeHint != "d" && !(l.ShortCode != "" && l.CodeHint == "" && h == "") {
			if !link.HandleRE.MatchString(h) {
				return nil, newCodedError("handle_required", "choose a handle: 2-32 lowercase letters, digits, or dashes, starting with a letter")
			}
		}
	}

	client, err := newControlHTTPClient(controlCAPEM)
	if err != nil {
		return nil, err
	}
	netInfo, err := penapi.FetchNetwork(client, l.Host)
	if err != nil {
		return nil, sanitizeSecretError(opts.RawLink, err)
	}
	zone, err := validateZoneName(netInfo.Zone)
	if err != nil {
		return nil, err
	}

	dir := penDirPath(dataDir, zone)
	if !opts.ConfirmOwnerKeyLoss {
		if err := c.checkPenLockOwnerGuard(dir, zone, stateKey); err != nil {
			return nil, err
		}
	}
	// Pre-check .engine.lock BEFORE consuming a single-use invite or pre-mesh
	// bootstrap bundle when another process holds the pen's state lock.
	c.mu.Lock()
	activeSameZonePre := c.active != nil && c.active.zone == zone
	c.mu.Unlock()
	if !activeSameZonePre {
		if _, serr := os.Stat(dir); serr == nil {
			probeUnlock, lerr := fsutil.AcquireFileLock(dir, engineLockFilename)
			if lerr != nil {
				return nil, fmt.Errorf("pen %s is currently active in another process; stop the tunnel before re-enrolling: %w", zone, lerr)
			}
			probeUnlock()
		}
	}

	var (
		pendingJoin *mobilePendingPenLockJoin
		memberPriv  ed25519.PrivateKey
	)
	defer func() {
		if len(memberPriv) > 0 {
			clear(memberPriv)
		}
	}()

	// Defer BootstrapPreMesh strictly AFTER link, handle, device-name, and
	// owner-key guards pass so validation failures never consume the single-use
	// pre-mesh invite bundle.
	if isPenLock {
		pendingJoin = &mobilePendingPenLockJoin{
			PenZone:        zone,
			GenesisAUMHash: hex.EncodeToString(tok.GenesisAUMHash[:]),
		}
		if tok.HasSeed() {
			l.IsPenCode = false
			bctx, bcancel := context.WithTimeout(context.Background(), 20*time.Second)
			bundle, berr := penlockrt.BootstrapPreMesh(bctx, client, l.Host, tok.Code)
			bcancel()
			if berr != nil {
				return nil, sanitizeSecretError(opts.RawLink, fmt.Errorf("pen lock pre-mesh bootstrap failed: %w", berr))
			}
			if bundle.PenZone != zone {
				return nil, fmt.Errorf("pen lock bootstrap zone mismatch (%s != %s)", bundle.PenZone, zone)
			}
			delRaw, derr := base64.StdEncoding.DecodeString(bundle.MemberDelegation)
			if derr != nil {
				return nil, errors.New("pen lock bootstrap returned malformed delegation")
			}
			del, derr := penlock.DecodeMemberDelegation(delRaw)
			if derr != nil {
				return nil, fmt.Errorf("pen lock bootstrap delegation schema error: %w", derr)
			}
			priv, memberPub, kerr := tok.DeriveMemberKey()
			if kerr != nil {
				return nil, sanitizeSecretError(opts.RawLink, kerr)
			}
			if del.PenZone != zone || del.MemberID != bundle.MemberUID || !strings.EqualFold(del.Handle, bundle.Handle) || !bytes.Equal(del.MemberPubKey, memberPub) {
				clear(priv)
				return nil, errors.New("pen lock bootstrap delegation does not match this invite token")
			}
			memberPriv = priv
			pendingJoin.MemberUID = bundle.MemberUID
			pendingJoin.Handle = bundle.Handle
			pendingJoin.SigCredential = bundle.SigCredential
			pendingJoin.MemberDelegation = bundle.MemberDelegation
			h = strings.ToLower(strings.TrimSpace(bundle.Handle))
		}
	}

	authKey := l.DeviceKey
	resolvedHandle := ""
	if l.InviteToken != "" {
		var en *penapi.Enrolment
		switch {
		case l.CodeHint == "d":
			// Personal device one-time codes (#d=) are bound to a member server-side.
			en, err = penapi.RedeemWithPurpose(client, l.Host, l.InviteToken, "", "personal")
		case l.ShortCode != "" && l.CodeHint == "" && h == "":
			// Bare <pen>/<code> (including seed-less Pen Lock group tokens): probe
			// with empty handle first so personal device codes redeem in one step
			// while invites/pen codes return handle_required.
			en, err = penapi.RedeemWithPurpose(client, l.Host, l.InviteToken, "", "personal")
			var re *penapi.RedeemError
			if err != nil && errors.As(err, &re) && re.Status == http.StatusBadRequest && re.Code == "handle_required" {
				return nil, newCodedError("handle_required", "choose a handle: 2-32 lowercase letters, digits, or dashes, starting with a letter")
			}
		default:
			if !link.HandleRE.MatchString(h) {
				return nil, newCodedError("handle_required", "choose a handle: 2-32 lowercase letters, digits, or dashes, starting with a letter")
			}
			en, err = penapi.RedeemWithPurpose(client, l.Host, l.InviteToken, h, "personal")
		}
		if err != nil {
			if penapi.IsInvalidToken(err) {
				return nil, errors.New(penapi.FriendlyInvalidTokenMessage(l.CodeHint, l.IsPenCode, l.ForShare))
			}
			return nil, sanitizeSecretError(opts.RawLink, err)
		}
		if en.Kind != "" && en.Kind != "personal" {
			return nil, errors.New("that is a server share code; mobile devices join as personal devices only")
		}
		authKey = en.AuthKey
		resolvedHandle = en.Handle
	}
	if strings.TrimSpace(authKey) == "" {
		return nil, errors.New("no enrollment key available")
	}

	// Hold lifecycleMu across stop-then-replace so a concurrent StartTunnel
	// cannot reopen state files while we reset encrypted state and Pen Lock blobs.
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	if !opts.ConfirmOwnerKeyLoss {
		if err := c.checkPenLockOwnerGuard(dir, zone, stateKey); err != nil {
			return nil, err
		}
	}

	c.mu.Lock()
	activeSameZone := c.active != nil && c.active.zone == zone
	c.mu.Unlock()
	if activeSameZone {
		c.stopTunnelLocked()
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	meta := &PenMeta{
		Zone:        zone,
		LoginServer: netInfo.LoginServer,
		Portal:      canonicalPortalURL(zone),
		DNSServer:   netInfo.DNSServer,
		Hostname:    hostname,
		Handle:      resolvedHandle,
		PenLock:     isPenLock,
	}
	if allowCustomControlCA && controlCAPEM != "" {
		meta.ControlCA = controlCAPEM
	}
	// Hold .engine.lock continuously across the stale-state wipe, encrypted
	// authkey and Pen Lock blob writes, and final pen.json write so no
	// concurrent process can interleave or observe partial enrollment state.
	unlockDir, lerr := fsutil.AcquireFileLock(dir, engineLockFilename)
	if lerr != nil {
		return nil, fmt.Errorf("acquire pen engine lock for re-enroll: %w", lerr)
	}
	defer unlockDir()

	// Reset stale encrypted node state, plaintext netmap cache, TKA profiles,
	// and all encrypted/plaintext Pen Lock artifacts when re-enrolling.
	_ = os.Remove(filepath.Join(dir, encryptedStoreFilename))
	_ = os.RemoveAll(filepath.Join(dir, "profile-data"))
	_ = os.RemoveAll(filepath.Join(dir, "tka-profiles"))
	_ = WipeAllPenLockFiles(dir)

	authPath := filepath.Join(dir, encryptedAuthKeyFile)
	authBytes := []byte(authKey)
	err = saveEncryptedSecret(authPath, stateKey, []byte("hogman-authkey:"+zone), authBytes)
	clear(authBytes)
	if err != nil {
		return nil, err
	}

	if isPenLock && pendingJoin != nil {
		encStore, serr := newEncryptedStateStoreWithHeldLock(dir, zone, stateKey)
		if serr != nil {
			return nil, fmt.Errorf("open encrypted store for Pen Lock join: %w", serr)
		}
		if err := savePendingPenLockJoinBlob(encStore, pendingJoin); err != nil {
			encStore.Close()
			return nil, fmt.Errorf("persist encrypted Pen Lock pending join: %w", err)
		}
		if len(memberPriv) > 0 {
			err := saveMemberPrivBlob(encStore, memberPriv)
			clear(memberPriv)
			memberPriv = nil
			if err != nil {
				encStore.Close()
				return nil, fmt.Errorf("persist encrypted member private key: %w", err)
			}
		}
		encStore.Close()
	}

	// Write pen.json last while still holding .engine.lock so readers never
	// observe metadata before authkey.enc and encrypted Pen Lock blobs exist.
	if err := savePenMeta(dir, meta); err != nil {
		return nil, err
	}
	return meta, nil
}

// ListPens returns all enrolled pens sorted by zone name.
func (c *Controller) ListPens(dataDir string) ([]PenMeta, error) {
	if err := checkMaxLen("data_dir", dataDir, MaxDataDirBytes); err != nil {
		return nil, err
	}
	pensRoot := filepath.Join(dataDir, "pens")
	entries, err := os.ReadDir(pensRoot)
	if os.IsNotExist(err) {
		return []PenMeta{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]PenMeta, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		meta, err := loadPenMeta(filepath.Join(pensRoot, e.Name()))
		if err != nil || meta.Zone == "" {
			continue
		}
		out = append(out, *meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Zone < out[j].Zone })
	return out, nil
}

func resolveMobileHostname(deviceName string) (string, error) {
	if strings.TrimSpace(deviceName) != "" {
		h, err := link.SanitizeHostname(deviceName)
		if err != nil {
			return "", err
		}
		if h != "" {
			return h, nil
		}
	}
	if runtime.GOOS == "ios" {
		return "iphone", nil
	}
	if runtime.GOOS == "android" {
		return "android", nil
	}
	return link.DefaultHostname()
}

func controlHTTPClient(caPEM string) (*http.Client, error) {
	if caPEM == "" {
		return penapi.ControlClient("")
	}
	if !allowCustomControlCA {
		return nil, errors.New("custom control CA is disabled in release builds")
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, errors.New("control_ca_pem contains no valid PEM certificate")
	}
	base, err := penapi.ControlClient("")
	if err != nil {
		return nil, err
	}
	tr := base.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	base.Transport = tr
	return base, nil
}
