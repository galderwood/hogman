//go:build unix

package agent

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// listenUnixPrivate creates a 0600 Unix domain socket inside an owner-only
// (0700) parent directory so there is no creation-time access window before
// chmod 0600 without mutating the process-wide umask (N-3).
func listenUnixPrivate(path string) (net.Listener, error) {
	parent := filepath.Dir(path)
	if err := os.Chmod(parent, 0o700); err != nil {
		return nil, fmt.Errorf("lock Unix socket parent dir 0700: %w", err)
	}
	_ = os.Remove(path)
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
