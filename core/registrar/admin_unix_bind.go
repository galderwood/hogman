//go:build unix

package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

var adminUnixListenMu sync.Mutex

func checkAdminSocketParentDir(sockPath string) error {
	dir := filepath.Dir(sockPath)
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat admin socket parent %s: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("admin socket parent %s must be a real directory", dir)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("refusing group- or world-writable admin socket parent %s (mode %#o)", dir, fi.Mode().Perm())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("unable to verify owner of admin socket parent %s", dir)
	}
	selfUID := uint32(os.Geteuid())
	if st.Uid != 0 && st.Uid != selfUID {
		return fmt.Errorf("admin socket parent %s owned by uid %d (want 0 or %d)", dir, st.Uid, selfUID)
	}
	return nil
}

// openAdminSocketWithUID creates a local Unix domain socket at sockPath
// atomically under a 0077 umask (mode 0600), validates the parent directory,
// wraps Accepted connections with peer-UID verification (failing closed), and
// guards exit-time unlink with os.SameFile.
func openAdminSocketWithUID(sockPath string, allowedUID uint32, logger *slog.Logger) (net.Listener, func(), error) {
	p, err := validateAdminSocketPath(sockPath)
	if err != nil {
		return nil, nil, err
	}
	if p == "" {
		return nil, func() {}, nil
	}
	if err := checkAdminSocketParentDir(p); err != nil {
		return nil, nil, err
	}
	if fi, err := os.Lstat(p); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, nil, fmt.Errorf("refusing to replace non-socket path %s (mode %s)", p, fi.Mode())
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("remove stale admin socket %s: %w", p, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("stat admin socket %s: %w", p, err)
	}

	adminUnixListenMu.Lock()
	oldMask := syscall.Umask(0o077)
	rawLn, err := net.Listen("unix", p)
	syscall.Umask(oldMask)
	adminUnixListenMu.Unlock()
	if err != nil {
		return nil, nil, fmt.Errorf("listen admin socket %s: %w", p, err)
	}
	// Disable net.UnixListener's unconditional unlink-on-close so only the
	// os.SameFile-guarded cleanup below can remove sockPath (never unlinking a
	// newer instance's socket on overlapping restart).
	if ul, ok := rawLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		_ = rawLn.Close()
		_ = os.Remove(p)
		return nil, nil, fmt.Errorf("chmod admin socket %s: %w", p, err)
	}
	createdFI, err := os.Lstat(p)
	if err != nil {
		_ = rawLn.Close()
		_ = os.Remove(p)
		return nil, nil, fmt.Errorf("lstat created admin socket %s: %w", p, err)
	}

	cleanup := func() {
		if curFI, lerr := os.Lstat(p); lerr == nil && curFI.Mode()&os.ModeSocket != 0 && os.SameFile(createdFI, curFI) {
			_ = os.Remove(p)
		}
	}
	return wrapAdminUIDListener(rawLn, allowedUID, logger), cleanup, nil
}
