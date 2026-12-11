package registrar

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/shortcode"
	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

const (
	// OneTimeCodeTokenPrefix prefixes canonical 12-char one-time codes (device,
	// server-share, and single-use invite codes) on /hogman/v1/redeem.
	OneTimeCodeTokenPrefix = shortcode.OneTimeCodeTokenPrefix
	// OneTimeCodeDeviceKeyTTL is the short-lived Headscale pre-auth key lifetime
	// minted when a one-time device/share code is redeemed.
	OneTimeCodeDeviceKeyTTL = 15 * time.Minute
	pendingCodeHSKeyPrefix  = "pending:"
	// CodeHMACKeyBytes is the mandatory length of the per-pen HMAC secret used
	// to key short-code digests stored in SQLite (stored outside the database so
	// an offline SQLite leak cannot brute-force 60-bit codes).
	CodeHMACKeyBytes = 32
)

// LoadReadOnlyCodeHMACKey strictly loads a 32-byte hex-encoded HMAC key from a
// regular file (<=256 bytes), failing closed if missing or malformed.
func LoadReadOnlyCodeHMACKey(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("missing code_hmac.key path")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read code_hmac.key: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > 256 {
		return nil, errors.New("invalid code_hmac.key")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read code_hmac.key: %w", err)
	}
	k, derr := hex.DecodeString(strings.TrimSpace(string(raw)))
	if derr != nil || len(k) != CodeHMACKeyBytes {
		return nil, errors.New("corrupt code_hmac.key")
	}
	return k, nil
}

// LoadOrCreateCodeHMACKey loads an existing per-pen code_hmac.key or atomically
// generates a fresh 0600 32-byte key on first use. Corrupt existing files fail
// closed rather than silently rotating.
func LoadOrCreateCodeHMACKey(path string) ([]byte, error) {
	if _, err := os.Stat(path); err == nil {
		return LoadReadOnlyCodeHMACKey(path)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat code_hmac.key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, CodeHMACKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	encoded := []byte(hex.EncodeToString(key) + "\n")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return LoadReadOnlyCodeHMACKey(path)
		}
		return nil, err
	}
	_, werr := f.Write(encoded)
	cerr := f.Close()
	if werr != nil {
		_ = os.Remove(path)
		return nil, werr
	}
	if cerr != nil {
		_ = os.Remove(path)
		return nil, cerr
	}
	return key, nil
}

func resolveCodeHMACKey(cfg Config) ([]byte, error) {
	if len(cfg.CodeHMACKey) > 0 {
		if len(cfg.CodeHMACKey) != CodeHMACKeyBytes {
			return nil, fmt.Errorf("CodeHMACKey must be %d bytes (got %d)", CodeHMACKeyBytes, len(cfg.CodeHMACKey))
		}
		out := make([]byte, CodeHMACKeyBytes)
		copy(out, cfg.CodeHMACKey)
		return out, nil
	}
	if strings.TrimSpace(cfg.CodeHMACKeyPath) != "" {
		if cfg.CodeHMACKeyReadOnly {
			return LoadReadOnlyCodeHMACKey(cfg.CodeHMACKeyPath)
		}
		return LoadOrCreateCodeHMACKey(cfg.CodeHMACKeyPath)
	}
	if cfg.AllowMissingCodeHMACKey {
		return nil, nil
	}
	return nil, errors.New("CodeHMACKey or CodeHMACKeyPath is required")
}

// CodeHMACKeyID returns a non-secret 16-hex-char fingerprint of a 32-byte
// code_hmac.key (domain-separated SHA-256 truncated to 64 bits). Stored on
// newly minted short-code rows so startup reconciliation can expire open codes
// keyed under a previous key without revealing key material.
func CodeHMACKeyID(key []byte) string {
	if len(key) != CodeHMACKeyBytes {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("hogman-hmac-key-id-v1:"))
	h.Write(key)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

// CodeHMACKeyID returns the non-secret fingerprint of the service's active
// code_hmac.key, or "" when no key is loaded (read-only CLI mode).
func (s *Service) CodeHMACKeyID() string {
	return CodeHMACKeyID(s.codeHMACKey)
}

// ReconcileCodeHMACKey marks any open short-code rows (invites, device_keys
// with code_hash, pen_codes) whose hmac_key_id does not match the active key
// as expired/closed. Intended for registrar serve startup.
func (s *Service) ReconcileCodeHMACKey() (store.CodeHMACReconcileResult, error) {
	keyID := s.CodeHMACKeyID()
	if keyID == "" || s.st == nil {
		return store.CodeHMACReconcileResult{}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.st.ReconcileCodeHMACKey(keyID)
	if err == nil && res.PenCodesClosed > 0 {
		s.clearActivePenCode()
	}
	return res, err
}

// HashOneTimeCode computes the keyed HMAC-SHA256 hex digest stored at rest for
// one-time device, server-share, and single-use invite codes. Domain-separated
// from HashPenCode ("hogman-pencode-v2:").
func HashOneTimeCode(key []byte, zone, canonical string) string {
	if len(key) != CodeHMACKeyBytes {
		panic(fmt.Sprintf("HashOneTimeCode: invalid key length %d (want %d)", len(key), CodeHMACKeyBytes))
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("hogman-otc-v2:"))
	mac.Write([]byte(zone))
	mac.Write([]byte{0})
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// HashOneTimeCode returns the service's keyed HMAC-SHA256 digest for canonical.
func (s *Service) HashOneTimeCode(canonical string) string {
	return HashOneTimeCode(s.codeHMACKey, s.cfg.Zone, canonical)
}

// HashPenCode returns the service's keyed HMAC-SHA256 digest for canonical.
func (s *Service) HashPenCode(canonical string) string {
	return HashPenCode(s.codeHMACKey, s.cfg.Zone, canonical)
}

// DeviceCodeLink returns the fragment-only /join URL for a short one-time
// personal device (#d=) or server-share (#s=) code. The prefix is a UI hint
// only; the code's actual role is bound server-side.
func (s *Service) DeviceCodeLink(formattedCode, kind string) string {
	if kind == "server" {
		return fmt.Sprintf("https://%s/join#s=%s", s.cfg.PublicHost, formattedCode)
	}
	return fmt.Sprintf("https://%s/join#d=%s", s.cfg.PublicHost, formattedCode)
}

// InviteCodeLink returns the fragment-only /join URL for a short single-use
// invite code (#i=).
func (s *Service) InviteCodeLink(formattedCode string) string {
	return fmt.Sprintf("https://%s/join#i=%s", s.cfg.PublicHost, formattedCode)
}

func (s *Service) issueDeviceCodeCapped(m *store.Member, kind string, ttl time.Duration, baseMaxDevices, maxOpenForMember int, bypassCap bool, audit *store.AuditRecord) (*IssuedDeviceKey, error) {
	canonical, err := GeneratePenCode()
	if err != nil {
		return nil, err
	}
	formatted := FormatPenCode(canonical)
	codeHash := s.HashOneTimeCode(canonical)
	dk := &store.DeviceKey{
		MemberID:  m.ID,
		Kind:      kind,
		HSKeyID:   pendingCodeHSKeyPrefix + codeHash,
		ExpiresAt: s.clock().Add(ttl).Unix(),
		BypassCap: bypassCap,
		CodeHash:  codeHash,
		HMACKeyID: s.CodeHMACKeyID(),
	}
	if err := s.st.InsertDeviceKeyCappedAudited(dk, baseMaxDevices, maxOpenForMember, audit); err != nil {
		return nil, err
	}
	return &IssuedDeviceKey{
		ID:        dk.ID,
		Code:      formatted,
		ShortJoin: s.ShortPenJoin(formatted),
		JoinLink:  s.DeviceCodeLink(formatted, kind),
		CreatedAt: dk.CreatedAt,
		ExpiresAt: dk.ExpiresAt,
	}, nil
}

// redeemShortCode resolves any 12-char Crockford base32 code (whether passed
// with hmo_ or hmp_ prefix) strictly by its server-side hash and role:
//  1. One-time device or server-share code (device_keys.code_hash)
//  2. Single-use invite code (invites.token_hash)
//  3. Reusable pen code (pen_codes.code_hash)
//
// The client-supplied prefix (s=, d=, i=, c=, hmo_, hmp_) is never trusted.
func (s *Service) redeemShortCode(ctx context.Context, rawToken, handle, purpose string) (*Enrolment, error) {
	rawCode := strings.TrimPrefix(rawToken, OneTimeCodeTokenPrefix)
	rawCode = strings.TrimPrefix(rawCode, PenCodeTokenPrefix)
	canonical, ok := CanonicalizePenCode(rawCode)
	if !ok {
		return nil, invalidToken()
	}

	otcHash := s.HashOneTimeCode(canonical)
	if dk, err := s.st.DeviceKeyByCodeHash(otcHash); err == nil {
		return s.redeemDeviceCode(ctx, dk.ID, otcHash, purpose)
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	if _, err := s.st.InviteByHash(otcHash); err == nil {
		return s.redeemInviteByHash(ctx, otcHash, handle, purpose)
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	pcHash := s.HashPenCode(canonical)
	if pc, err := s.st.PenCodeByHash(pcHash); err == nil {
		now := s.clock().Unix()
		if !pc.IsOpenAt(now) {
			if pc.ClosedAt == nil && pc.ExpiresAt <= now {
				s.ExpirePenCodes()
			}
			return nil, invalidToken()
		}
		if pc.CreatedBy != nil {
			creator, cerr := s.st.MemberByID(*pc.CreatedBy)
			if cerr != nil || creator.Status != "active" || (creator.Role != "owner" && creator.Role != "admin") {
				return nil, invalidToken()
			}
		}
		if purpose == "share" {
			return nil, forbiddenCode("wrong_code_kind", "a pen code is for joining as a member, not sharing a site")
		}
		if strings.TrimSpace(handle) == "" {
			return nil, badCode("handle_required", "choose a handle to join this pen")
		}
		return s.redeemPenCodeByHash(ctx, pcHash, handle)
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	return nil, invalidToken()
}

func (s *Service) redeemDeviceCode(ctx context.Context, _ int64, codeHash, purpose string) (*Enrolment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := s.clock().Unix()
	dk, err := s.st.DeviceKeyByCodeHash(codeHash)
	if errors.Is(err, ErrNotFound) {
		return nil, invalidToken()
	} else if err != nil {
		return nil, err
	}
	if dk.CodeRedeemedAt != nil || dk.UsedAt != nil || dk.RevokedAt != nil || dk.ExpiresAt <= now {
		return nil, invalidToken()
	}
	m, err := s.st.MemberByID(dk.MemberID)
	if err != nil || m.Status != "active" {
		return nil, invalidToken()
	}

	// Enforce server-bound role BEFORE consuming the single-use code.
	if purpose == "personal" && dk.Kind == "server" {
		return nil, forbiddenCode("wrong_code_kind", "this is a server share code — use 'hogman share' to host a site")
	}
	if purpose == "share" && dk.Kind != "server" {
		return nil, forbiddenCode("wrong_code_kind", "this is a personal device code, not a server share code")
	}

	// Atomically verify active member/role and live-device cap (respecting
	// bypass_cap, OwnerDeviceReserve, and grandfathered emergency recovery)
	// inside SQLite BEGIN IMMEDIATE BEFORE burning code_redeemed_at.
	if err := s.st.ClaimDeviceKeyCode(dk.ID, s.cfg.MaxDevices, now); err != nil {
		if errors.Is(err, store.ErrDeviceCapReached) {
			return nil, conflictCode("network_full", "this network cannot accept new devices right now")
		}
		if errors.Is(err, store.ErrNotFound) {
			return nil, invalidToken()
		}
		return nil, err
	}

	keyTTL := OneTimeCodeDeviceKeyTTL
	if rem := time.Duration(dk.ExpiresAt-now) * time.Second; rem > 0 && rem < keyTTL {
		keyTTL = rem
	}
	var hsKey *headscale.PreAuthKey
	if dk.Kind == "server" {
		hsKey, err = s.hs.CreateKey(ctx, "", []string{"tag:server"}, keyTTL)
	} else {
		hsKey, err = s.hs.CreateKey(ctx, m.HSUserID, nil, keyTTL)
	}
	if err != nil {
		_ = s.st.UnclaimDeviceKeyCode(dk.ID)
		return nil, err
	}

	keyExp := s.clock().Add(keyTTL).Unix()
	if err := s.st.BindDeviceKeyHSKey(dk.ID, hsKey.ID, keyExp, &store.AuditRecord{
		Actor:    m.Handle,
		ActorUID: m.UID,
		Action:   "device_code.redeem",
		Target:   fmt.Sprintf("%s/%s#%d", m.Handle, dk.Kind, dk.ID),
	}); err != nil {
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_ = s.hs.ExpireKey(rbCtx, hsKey.ID)
		rbCancel()
		return nil, err
	}

	return &Enrolment{
		Handle:         m.Handle,
		Kind:           dk.Kind,
		Zone:           s.cfg.Zone,
		LoginServer:    s.LoginServer(),
		AuthKey:        hsKey.Key,
		AuthKeyExpires: keyExp,
		Portal:         "https://home." + s.cfg.Zone,
	}, nil
}
