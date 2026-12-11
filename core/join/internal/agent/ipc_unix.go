//go:build unix

package agent

import (
	"net"
	"os"
	"sync"
	"syscall"
)

var unixSocketUmaskMu sync.Mutex

// listenUnixPrivate creates a Unix domain socket under a restrictive 0177 umask
// so there is no creation-time permission window before chmod 0600 (N-3).
func listenUnixPrivate(path string) (net.Listener, error) {
	unixSocketUmaskMu.Lock()
	oldMask := syscall.Umask(0o177)
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	syscall.Umask(oldMask)
	unixSocketUmaskMu.Unlock()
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
