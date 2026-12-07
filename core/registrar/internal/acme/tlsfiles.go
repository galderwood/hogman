package acme

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/galderwood/hogman/core/internal/atomicfile"
)

func certValidForAtLeast(dir, base string, minRemaining time.Duration) bool {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, base+".crt"), filepath.Join(dir, base+".key"))
	if err != nil || len(pair.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false
	}
	return leaf.NotAfter.After(time.Now().Add(minRemaining))
}

// EnsureOnce makes sure a valid certificate for home.<zone> is loaded or obtained
// and exported atomically into HomeTLSDir.

// WriteTLSFilesAtomic validates certPEM/keyPEM and writes <base>.key (0600)
// and <base>.crt (0644) atomically into dir.
func WriteTLSFilesAtomic(dir, base string, certPEM, keyPEM []byte) error {
	return writeTLSFilesAtomic(dir, base, certPEM, keyPEM)
}

func writeHomeTLSAtomic(dir string, certPEM, keyPEM []byte) error {
	return writeTLSFilesAtomic(dir, "home", certPEM, keyPEM)
}

func writeTLSFilesAtomic(dir, base string, certPEM, keyPEM []byte) error {
	return writeTLSFilesAtomicWithMode(dir, base, certPEM, keyPEM, 0o600)
}

func writeTLSFilesAtomicWithMode(dir, base string, certPEM, keyPEM []byte, keyMode os.FileMode) error {
	if keyMode == 0 {
		keyMode = 0o600
	}
	if keyMode != 0o600 && keyMode != 0o640 {
		return fmt.Errorf("unsupported TLS key mode %04o (want 0600 or 0640)", keyMode)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("invalid certificate/key pair: %w", err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, base+".key"), keyPEM, keyMode); err != nil {
		return err
	}
	if err := WriteFileAtomic(filepath.Join(dir, base+".crt"), certPEM, 0o644); err != nil {
		return err
	}
	return nil
}

// WriteFileAtomic writes data to dst via a same-directory temp file, fsync, and rename.
func WriteFileAtomic(dst string, data []byte, mode os.FileMode) error {
	return atomicfile.WriteFile(dst, data, mode)
}

// VerifyHomeTLS checks that home.crt and home.key in dir form a valid, unexpired keypair.
func VerifyHomeTLS(dir string) error { return VerifyTLSFiles(dir, "home") }

// VerifyTLSFiles checks that <base>.crt and <base>.key in dir form a valid, unexpired keypair.
func VerifyTLSFiles(dir, base string) error {
	certPath := filepath.Join(dir, base+".crt")
	keyPath := filepath.Join(dir, base+".key")
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	if len(pair.Certificate) == 0 {
		return fmt.Errorf("%s.crt has no certificates", base)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if time.Now().After(leaf.NotAfter) {
		return fmt.Errorf("%s certificate expired at %s", base, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}
