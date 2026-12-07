package share

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
)

const acmeRetryStateFile = "retry.json"

type acmeRetryState struct {
	Failures           int       `json:"failures"`
	NextAttempt        time.Time `json:"next_attempt"`
	ExplicitRetryAfter bool      `json:"explicit_retry_after,omitempty"`
}

// IssuedSerialsFilename stores an append-only history of leaf certificate
// serials obtained by shares using this ACME storage directory (0600), so
// `hogman audit-certs` recognizes previous renewals in CT logs.
const IssuedSerialsFilename = "issued-serials"

func (m *CertManager) recordIssuedSerial(ctx context.Context, ident, storageCertPath string) {
	if m.cfg.StorageDir == "" || m.storage == nil {
		return
	}
	raw, err := m.storage.Load(ctx, storageCertPath)
	if err != nil || len(raw) == 0 {
		return
	}
	var leaf *x509.Certificate
	for len(raw) > 0 {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || c.IsCA || c.SerialNumber == nil {
			return
		}
		leaf = c
		break
	}
	if leaf == nil {
		return
	}
	fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ident), "."))
	serial := strings.TrimLeft(strings.ToLower(leaf.SerialNumber.Text(16)), "0")
	if serial == "" {
		serial = "0"
	}
	if fqdn == "" {
		return
	}
	histPath := filepath.Join(m.cfg.StorageDir, IssuedSerialsFilename)
	line := fqdn + " " + serial
	lockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const serialsLockKey = "hogman_issued_serials"
	if err := m.storage.Lock(lockCtx, serialsLockKey); err != nil {
		m.log().Warn("acme: failed to acquire issued-serials lock; serial not recorded",
			"host", fqdn, "serial", serial, "err", err)
		return
	}
	defer func() { _ = m.storage.Unlock(context.Background(), serialsLockKey) }()
	// Best-effort dedup before appending; never block or fail certificate issuance.
	if existing, err := os.ReadFile(histPath); err == nil {
		for _, l := range strings.Split(string(existing), "\n") {
			if strings.TrimSpace(l) == line {
				return
			}
		}
	}
	f, err := os.OpenFile(histPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line + "\n")
	_ = f.Sync()
	_ = f.Close()
}

func (m *CertManager) retryStatePath() string {
	dir := m.cfg.RetryStateDir
	if dir == "" {
		dir = m.cfg.StorageDir
	}
	return filepath.Join(dir, acmeRetryStateFile)
}

func (m *CertManager) loadRetryState() acmeRetryState {
	raw, err := os.ReadFile(m.retryStatePath())
	if err != nil {
		return acmeRetryState{}
	}
	var st acmeRetryState
	if err := json.Unmarshal(raw, &st); err != nil || st.Failures < 0 {
		return acmeRetryState{}
	}
	return st
}

func (m *CertManager) saveRetryState(st acmeRetryState) {
	data, err := json.Marshal(st)
	if err != nil {
		m.log().Warn("acme: could not encode retry state", "host", m.host, "err", err)
		return
	}
	p := m.retryStatePath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		m.log().Warn("acme: could not create retry state dir", "host", m.host, "err", err)
		return
	}
	if err := fsutil.WriteFileAtomic(p, data, 0o600); err != nil {
		m.log().Warn("acme: could not save retry state", "host", m.host, "err", err)
	}
}

// PurgeCachedShareCert deletes any cached certificate and private key for fqdn
// from every issuer directory under sharedDir/certificates while leaving the
// shared ACME account under sharedDir/acme and all other FQDNs' certificates
// untouched. Called when a share's name is given back or rolled back (stop,
// leave, UndoFresh) so private keys for released names do not linger on disk.
func PurgeCachedShareCert(sharedDir, fqdn string) error {
	if sharedDir == "" {
		return nil
	}
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	if fqdn == "" {
		return nil
	}
	safeHost := certmagic.StorageKeys.Safe(fqdn)
	if safeHost == "" || safeHost == "." || safeHost == ".." || strings.ContainsAny(safeHost, `/\`) {
		return nil
	}
	certsRoot := filepath.Join(sharedDir, "certificates")
	fi, err := os.Lstat(certsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	issuers, err := os.ReadDir(certsRoot)
	if err != nil {
		return err
	}
	var firstErr error
	for _, iss := range issuers {
		issName := iss.Name()
		if issName == "" || issName == "." || issName == ".." {
			continue
		}
		issPath := filepath.Join(certsRoot, issName)
		issInfo, err := os.Lstat(issPath)
		if err != nil || !issInfo.IsDir() || issInfo.Mode()&os.ModeSymlink != 0 {
			continue
		}
		sitePath := filepath.Join(issPath, safeHost)
		if _, err := os.Lstat(sitePath); err != nil {
			continue
		}
		if err := os.RemoveAll(sitePath); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// MigrateLegacyACMEStorage copies pre-existing per-share ACME account and
// certificate files from legacyDir into the shared per-computer ACME storage
// without overwriting any file already present in sharedDir or following
// symlinks. Safe to call repeatedly; no-op if legacyDir has no acme/ or
// certificates/ subtrees.
func MigrateLegacyACMEStorage(ctx context.Context, legacyDir, sharedDir string) error {
	if legacyDir == "" || sharedDir == "" || filepath.Clean(legacyDir) == filepath.Clean(sharedDir) {
		return nil
	}
	subdirs := []string{"acme", "certificates"}
	hasAny := false
	for _, sub := range subdirs {
		if fi, err := os.Lstat(filepath.Join(legacyDir, sub)); err == nil && fi.IsDir() {
			hasAny = true
			break
		}
	}
	if !hasAny {
		return nil
	}
	if err := os.MkdirAll(sharedDir, 0o700); err != nil {
		return err
	}
	store := &certmagic.FileStorage{Path: sharedDir}
	if err := store.Lock(ctx, "hogman_acme_migrate"); err != nil {
		return err
	}
	defer func() { _ = store.Unlock(context.Background(), "hogman_acme_migrate") }()
	for _, sub := range subdirs {
		srcRoot := filepath.Join(legacyDir, sub)
		dstRoot := filepath.Join(sharedDir, sub)
		if err := copyTreeIfAbsent(srcRoot, dstRoot); err != nil {
			return err
		}
	}
	return nil
}

func copyTreeIfAbsent(srcDir, dstDir string) error {
	fi, err := os.Lstat(srcDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		name := ent.Name()
		if name == "" || name == "." || name == ".." {
			continue
		}
		srcPath := filepath.Join(srcDir, name)
		dstPath := filepath.Join(dstDir, name)
		info, err := os.Lstat(srcPath)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if info.IsDir() {
			if err := copyTreeIfAbsent(srcPath, dstPath); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() || info.Size() > 1<<20 {
			continue
		}
		if _, err := os.Lstat(dstPath); err == nil {
			continue // keep existing file in shared storage
		}
		if err := os.MkdirAll(dstDir, 0o700); err != nil {
			return err
		}
		raw, err := os.ReadFile(srcPath)
		if err != nil {
			return err
		}
		if err := fsutil.WriteFileAtomic(dstPath, raw, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (m *CertManager) clearRetryState() {
	_ = os.Remove(m.retryStatePath())
}
