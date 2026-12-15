//go:build unix

package hostd

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
)

// listenUnixPrivate creates a 0600 Unix domain socket inside an owner-only
// (0700) parent directory so there is no creation-time access window before
// chmod 0600 without mutating the process-wide umask. Callers must hold the
// hostd directory lock before invoking this function so any pre-existing socket
// at path is guaranteed stale; symlinks and non-socket entries fail closed.
func listenUnixPrivate(path string) (net.Listener, error) {
	parent := filepath.Dir(path)
	if pfi, err := os.Lstat(parent); err != nil {
		return nil, fmt.Errorf("hostd: inspect Unix socket parent dir: %w", err)
	} else if pfi.Mode()&os.ModeSymlink != 0 || !pfi.IsDir() {
		return nil, fmt.Errorf("hostd: refusing non-directory Unix socket parent %s", filepath.Base(parent))
	}
	if err := fsutil.RestrictOwnerOnly(parent); err != nil {
		return nil, fmt.Errorf("hostd: lock Unix socket parent dir 0700: %w", err)
	}
	if lfi, err := os.Lstat(path); err == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("hostd: refusing symlink socket %s", filepath.Base(path))
		}
		if lfi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("hostd: refusing non-socket entry %s", filepath.Base(path))
		}
		if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, fmt.Errorf("hostd: remove stale socket %s: %w", filepath.Base(path), rerr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if chmodErr := os.Chmod(path, 0o600); chmodErr != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, chmodErr
	}
	return ln, nil
}

// verifyUnixSocketPath ensures path exists, is not a symlink, and is a Unix
// domain socket before dialing or removing it.
func verifyUnixSocketPath(path string) error {
	lfi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("hostd: refusing symlink socket %s", filepath.Base(path))
	}
	if lfi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("hostd: refusing non-socket entry %s", filepath.Base(path))
	}
	return nil
}
