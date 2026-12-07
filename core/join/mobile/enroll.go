package mobile

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penapi"
)

// ParseLink validates a join link without returning any secret tokens or keys.
func (c *Controller) ParseLink(rawLink string) (*ParsedLink, error) {
	if err := checkMaxLen("link", rawLink, MaxLinkBytes); err != nil {
		return nil, err
	}
	l, err := link.Parse(rawLink)
	if err != nil {
		return nil, err
	}
	if l.ForShare || l.CodeHint == "s" {
		return nil, errors.New("that is a server link; mobile devices join with a personal, invite, or pen-code link")
	}
	kind := "invite"
	switch {
	case l.DeviceKey != "" || l.CodeHint == "d":
		kind = "device"
	case l.CodeHint == "c":
		kind = "pen_code"
	case l.ShortCode != "" && l.CodeHint == "":
		kind = "code"
	}
	return &ParsedLink{
		Host:     l.Host,
		Kind:     kind,
		ForShare: false,
	}, nil
}

// Join validates rawLink, fetches network metadata, redeems an invite (#t=) if
// needed, and saves the pen metadata plus AEAD-encrypted one-time authkey.
// stateKey must be 32 bytes; Join never retains stateKey after returning.
func (c *Controller) Join(dataDir string, stateKey []byte, rawLink, handle, deviceName, controlCAPEM string) (*PenMeta, error) {
	if err := checkMaxLen("data_dir", dataDir, MaxDataDirBytes); err != nil {
		return nil, err
	}
	if err := checkMaxLen("link", rawLink, MaxLinkBytes); err != nil {
		return nil, err
	}
	if err := checkMaxLen("handle", handle, MaxShortBytes); err != nil {
		return nil, err
	}
	if err := checkMaxLen("device_name", deviceName, MaxShortBytes); err != nil {
		return nil, err
	}
	if err := checkMaxLen("control_ca_pem", controlCAPEM, MaxCAPEMBytes); err != nil {
		return nil, err
	}
	if err := validateStateKey(stateKey); err != nil {
		return nil, err
	}
	controlCAPEM = strings.TrimSpace(controlCAPEM)
	if controlCAPEM != "" && !allowCustomControlCA {
		return nil, errors.New("custom control CA is disabled in release builds")
	}
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("data_dir is required")
	}

	l, err := link.Parse(rawLink)
	if err != nil {
		return nil, err
	}
	if l.ForShare || l.CodeHint == "s" {
		return nil, errors.New("that is a server link; mobile devices join with a personal, invite, or pen-code link")
	}

	client, err := newControlHTTPClient(controlCAPEM)
	if err != nil {
		return nil, err
	}
	netInfo, err := penapi.FetchNetwork(client, l.Host)
	if err != nil {
		return nil, err
	}
	zone, err := validateZoneName(netInfo.Zone)
	if err != nil {
		return nil, err
	}

	authKey := l.DeviceKey
	resolvedHandle := ""
	if l.InviteToken != "" {
		h := strings.ToLower(strings.TrimSpace(handle))
		var en *penapi.Enrolment
		switch {
		case l.CodeHint == "d":
			// Personal device one-time codes (#d=) are bound to a member server-side.
			en, err = penapi.RedeemWithPurpose(client, l.Host, l.InviteToken, "", "personal")
		case l.ShortCode != "" && l.CodeHint == "" && h == "":
			// Bare <pen>/<code>: probe with empty handle first so personal device
			// codes redeem in one step while invites/pen codes return handle_required.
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
			return nil, err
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

	hostname, err := resolveMobileHostname(deviceName)
	if err != nil {
		return nil, err
	}

	// Hold lifecycleMu across stop-then-replace so a concurrent StartTunnel
	// cannot reopen state files while we reset encrypted state and netmap cache.
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	c.mu.Lock()
	activeSameZone := c.active != nil && c.active.zone == zone
	c.mu.Unlock()
	if activeSameZone {
		c.stopTunnelLocked()
	}

	dir := penDirPath(dataDir, zone)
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
	}
	if allowCustomControlCA && controlCAPEM != "" {
		meta.ControlCA = controlCAPEM
	}
	// Reset stale encrypted node state and plaintext netmap cache when re-enrolling.
	_ = os.Remove(filepath.Join(dir, encryptedStoreFilename))
	_ = os.RemoveAll(filepath.Join(dir, "profile-data"))

	if err := savePenMeta(dir, meta); err != nil {
		return nil, err
	}
	authPath := filepath.Join(dir, encryptedAuthKeyFile)
	authBytes := []byte(authKey)
	err = saveEncryptedSecret(authPath, stateKey, []byte("hogman-authkey:"+zone), authBytes)
	clear(authBytes)
	if err != nil {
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
