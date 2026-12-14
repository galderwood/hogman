package state

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/acmeutil"
	"github.com/galderwood/hogman/core/join/internal/fsutil"
)

const (
	AdminIdentityDirName = "admin-identity"
	AdminIdentityKeyFile = "key.json"
	AdminCertsDirName    = "admin-certs"

	maxAdminIdentityFileBytes = 4096
)

// AdminProof is the wire proof authenticating an ACME DNS-01 operation for a
// laptop's key-bound admin-<id>.<pensParentZone> hostname.
type AdminProof = acmeutil.AdminProof

// AdminIdentity holds this computer's persistent local Ed25519 keypair used to
// derive and prove ownership of its single admin-<id>.<pensParentZone> URL.
type AdminIdentity struct {
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
	Label      string
}

type adminIdentityDisk struct {
	PubKeyB64  string `json:"pubkey_b64"`
	PrivKeyB64 string `json:"privkey_b64"`
}

// PensParentZone normalizes penZone (lowercase, strip trailing dot), splits at
// the first dot, and returns the remainder only when it has >= 2 valid DNS labels.
func PensParentZone(penZone string) (string, bool) {
	return acmeutil.PensParentZone(penZone)
}

// ValidAdminLabel reports whether label matches ^admin-[a-z2-7]{12}$.
func ValidAdminLabel(label string) bool {
	return acmeutil.ValidAdminLabel(label)
}

// DeriveAdminLabel deterministically computes the admin-<12-base32> label from pubKey.
func DeriveAdminLabel(pubKey ed25519.PublicKey) (string, error) {
	return acmeutil.DeriveAdminLabel(pubKey)
}

// AdminFQDN returns "<label>.<pensParentZone(penZone)>" or "" if invalid.
func AdminFQDN(label, penZone string) string {
	return acmeutil.AdminFQDN(label, penZone)
}

// AdminURL returns "https://<label>.<pensParentZone(penZone)>/" or "" if invalid.
func AdminURL(label, penZone string) string {
	return acmeutil.AdminURL(label, penZone)
}

// ParseAdminFQDN validates an exact "<admin-label>.<pensParentZone>" hostname.
func ParseAdminFQDN(raw string) (label, parentZone string, ok bool) {
	return acmeutil.ParseAdminFQDN(raw)
}

// VerifyAdminACMEProof verifies an AdminProof for action on challengeFQDN under pensParentZone.
func VerifyAdminACMEProof(pensParentZone, action, challengeFQDN, value string, proof *AdminProof, now time.Time) error {
	return acmeutil.VerifyAdminACMEProof(pensParentZone, action, challengeFQDN, value, proof, now)
}

// AdminCertDir returns the shared per-parent-zone local admin ACME certificate
// storage directory (<configBase>/admin-certs/<pensParentZone>).
func AdminCertDir(configBase, penZone string) (string, error) {
	base := strings.TrimSpace(configBase)
	if base == "" {
		return "", errors.New("config base directory is required")
	}
	parent, ok := PensParentZone(penZone)
	if !ok {
		return "", fmt.Errorf("pen zone %q has no valid pens parent zone", penZone)
	}
	if parent == "." || parent == ".." || strings.ContainsAny(parent, `/\`) {
		return "", fmt.Errorf("invalid pens parent zone %q", parent)
	}
	return filepath.Join(base, AdminCertsDirName, parent), nil
}

// FQDN returns this identity's admin FQDN for penZone, or "" if invalid.
func (id *AdminIdentity) FQDN(penZone string) string {
	if id == nil {
		return ""
	}
	return AdminFQDN(id.Label, penZone)
}

// URL returns this identity's HTTPS admin dashboard URL for penZone, or "" if invalid.
func (id *AdminIdentity) URL(penZone string) string {
	if id == nil {
		return ""
	}
	return AdminURL(id.Label, penZone)
}

// SignAdminACMEProof signs a key-bound ACME DNS-01 proof for action ("set",
// "delete", or "check") over challengeFQDN and value at now.
func (id *AdminIdentity) SignAdminACMEProof(action, challengeFQDN, value string, now time.Time) (*AdminProof, error) {
	if id == nil || len(id.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("admin identity is not initialized")
	}
	return acmeutil.SignAdminACMEProof(id.PrivateKey, action, challengeFQDN, value, now)
}

// AdminFQDNForConfigBase loads the existing admin identity read-only from
// configBase and returns "<label>.<pensParentZone(penZone)>", or "" if unavailable.
func AdminFQDNForConfigBase(configBase, penZone string) string {
	id, err := LoadAdminIdentity(configBase)
	if err != nil || id == nil {
		return ""
	}
	return id.FQDN(penZone)
}

// AdminURLForConfigBase loads the existing admin identity read-only from
// configBase and returns "https://<label>.<pensParentZone(penZone)>/", or "" if unavailable.
func AdminURLForConfigBase(configBase, penZone string) string {
	id, err := LoadAdminIdentity(configBase)
	if err != nil || id == nil {
		return ""
	}
	return id.URL(penZone)
}

func validateAdminIdentityDir(dir string) error {
	return ValidateOwnerOnlyDir(dir)
}

// ValidateOwnerOnlyDir verifies dir exists as a regular non-symlink directory
// owned by the current user with strict owner-only permissions/ACL.
func ValidateOwnerOnlyDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("admin directory %s is not a regular directory", dir)
	}
	if err := VerifyPathOwner(dir, fi); err != nil {
		return err
	}
	if err := VerifyFileModeOwnerOnly(dir, fi); err != nil {
		return err
	}
	if err := fsutil.VerifyOwnerOnlyACL(dir); err != nil {
		return err
	}
	return nil
}

func ensureOwnerOnlyDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("admin directory %s is not a regular directory", dir)
		}
		if err := VerifyPathOwner(dir, fi); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		fi, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("admin directory %s is not a regular directory", dir)
		}
		if err := VerifyPathOwner(dir, fi); err != nil {
			return err
		}
	}
	if err := fsutil.RestrictOwnerOnly(dir); err != nil {
		return err
	}
	return ValidateOwnerOnlyDir(dir)
}

// ValidateAndEnsureAdminCertDirs validates and creates (0700, owner-only ACL)
// BOTH <configBase>/admin-certs and <configBase>/admin-certs/<pensParentZone>,
// failing closed if either path is a symlink, non-directory, wrong owner, or
// accessible to other users.
func ValidateAndEnsureAdminCertDirs(configBase, penZone string) (string, error) {
	certDir, err := AdminCertDir(configBase, penZone)
	if err != nil {
		return "", err
	}
	base := strings.TrimSpace(configBase)
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", fmt.Errorf("create config base directory: %w", err)
	}
	rootDir := filepath.Join(base, AdminCertsDirName)
	if err := ensureOwnerOnlyDir(rootDir); err != nil {
		return "", fmt.Errorf("validate admin-certs root directory: %w", err)
	}
	if err := ensureOwnerOnlyDir(certDir); err != nil {
		return "", fmt.Errorf("validate admin-certs zone directory: %w", err)
	}
	return certDir, nil
}

// ValidateAdminCertDirPath validates an existing <configBase>/admin-certs/<parent>
// directory AND its parent <configBase>/admin-certs directory (read-only).
func ValidateAdminCertDirPath(certDir string) error {
	clean := filepath.Clean(strings.TrimSpace(certDir))
	if clean == "" || clean == "." {
		return errors.New("admin cert directory is required")
	}
	rootDir := filepath.Dir(clean)
	if filepath.Base(rootDir) != AdminCertsDirName {
		return fmt.Errorf("unexpected admin cert directory parent %s", rootDir)
	}
	if err := ValidateOwnerOnlyDir(rootDir); err != nil {
		return fmt.Errorf("validate admin-certs root directory: %w", err)
	}
	if err := ValidateOwnerOnlyDir(clean); err != nil {
		return fmt.Errorf("validate admin-certs zone directory: %w", err)
	}
	return nil
}

// LoadAdminIdentity loads this computer's local Ed25519 admin identity strictly
// read-only from <configBase>/admin-identity/key.json, enforcing symlink,
// regular-file, owner, and owner-only ACL hygiene.
func LoadAdminIdentity(configBase string) (*AdminIdentity, error) {
	base := strings.TrimSpace(configBase)
	if base == "" {
		return nil, errors.New("config base directory is required")
	}
	dir := filepath.Join(base, AdminIdentityDirName)
	if err := validateAdminIdentityDir(dir); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dir, AdminIdentityKeyFile)
	lfi, err := os.Lstat(keyPath)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("admin identity file %s is not a regular file", keyPath)
	}
	if err := verifyPathOwner(keyPath, lfi); err != nil {
		return nil, err
	}
	if err := fsutil.VerifyOwnerOnlyACL(keyPath); err != nil {
		return nil, err
	}
	f, err := openNoFollowReadOnly(keyPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !ffi.Mode().IsRegular() {
		return nil, fmt.Errorf("admin identity file %s is not a regular file", keyPath)
	}
	if err := verifyPathOwner(keyPath, ffi); err != nil {
		return nil, err
	}
	if err := VerifyFileModeOwnerOnly(keyPath, ffi); err != nil {
		return nil, err
	}
	if ffi.Size() <= 0 || ffi.Size() > maxAdminIdentityFileBytes {
		return nil, fmt.Errorf("admin identity file %s has invalid size %d", keyPath, ffi.Size())
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAdminIdentityFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxAdminIdentityFileBytes {
		return nil, fmt.Errorf("admin identity file %s exceeds %d bytes", keyPath, maxAdminIdentityFileBytes)
	}

	var disk adminIdentityDisk
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&disk); err != nil {
		return nil, fmt.Errorf("decode admin identity: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode admin identity: trailing data")
	}
	pub, err := base64.StdEncoding.DecodeString(disk.PubKeyB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("admin identity has invalid pubkey_b64")
	}
	priv, err := base64.StdEncoding.DecodeString(disk.PrivKeyB64)
	if err != nil || len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("admin identity has invalid privkey_b64")
	}
	derivedPub, ok := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(derivedPub, pub) {
		return nil, errors.New("admin identity pubkey_b64 does not match privkey_b64")
	}
	label, err := DeriveAdminLabel(ed25519.PublicKey(pub))
	if err != nil {
		return nil, err
	}
	return &AdminIdentity{
		PublicKey:  ed25519.PublicKey(pub),
		PrivateKey: ed25519.PrivateKey(priv),
		Label:      label,
	}, nil
}

// LoadOrCreateAdminIdentity loads <configBase>/admin-identity/key.json or
// atomically generates and persists a new 0600 Ed25519 keypair under an
// exclusive file lock so concurrent pen agents on first startup always converge
// on a single admin identity.
func LoadOrCreateAdminIdentity(configBase string) (*AdminIdentity, error) {
	base := strings.TrimSpace(configBase)
	if base == "" {
		return nil, errors.New("config base directory is required")
	}
	if id, err := LoadAdminIdentity(base); err == nil {
		return id, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	dir := filepath.Join(base, AdminIdentityDirName)
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("admin identity directory %s is not a regular directory", dir)
		}
		if err := verifyPathOwner(dir, fi); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create admin identity directory: %w", err)
		}
	}
	if err := fsutil.RestrictOwnerOnly(dir); err != nil {
		return nil, fmt.Errorf("restrict admin identity directory: %w", err)
	}
	if err := validateAdminIdentityDir(dir); err != nil {
		return nil, err
	}

	var unlock func()
	deadline := time.Now().Add(5 * time.Second)
	for {
		u, lerr := fsutil.AcquireFileLock(dir, "key.lock")
		if lerr == nil {
			unlock = u
			break
		}
		if !errors.Is(lerr, fsutil.ErrLocked) {
			return nil, fmt.Errorf("lock admin identity: %w", lerr)
		}
		if id, err := LoadAdminIdentity(base); err == nil {
			return id, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for admin identity lock: %w", lerr)
		}
		time.Sleep(25 * time.Millisecond)
	}
	defer unlock()

	if id, err := LoadAdminIdentity(base); err == nil {
		return id, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	keyPath := filepath.Join(dir, AdminIdentityKeyFile)
	if fi, err := os.Lstat(keyPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("admin identity file %s is not a regular file", keyPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate admin identity keypair: %w", err)
	}
	raw, err := json.MarshalIndent(adminIdentityDisk{
		PubKeyB64:  base64.StdEncoding.EncodeToString(pub),
		PrivKeyB64: base64.StdEncoding.EncodeToString(priv),
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if err := fsutil.WriteFileAtomic(keyPath, raw, 0o600); err != nil {
		return nil, fmt.Errorf("write admin identity: %w", err)
	}
	label, err := DeriveAdminLabel(pub)
	if err != nil {
		return nil, err
	}
	return &AdminIdentity{
		PublicKey:  pub,
		PrivateKey: priv,
		Label:      label,
	}, nil
}
