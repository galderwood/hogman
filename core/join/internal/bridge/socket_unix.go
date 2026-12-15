//go:build !windows

package bridge

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
)

func isAllowedOSCompatSymlink(path string) bool {
	switch path {
	case "/tmp", "/var", "/var/run", "/var/lock":
		return true
	default:
		return false
	}
}

// verifySafeAncestorDirs walks every ancestor directory strictly above dir and:
//   - rejects any symlink that is not a root-owned OS compatibility symlink
//     (/tmp, /var, /var/run, /var/lock) inside a root-owned non-group/world-writable
//     parent; and
//   - rejects any group- or world-writable ordinary ancestor directory unless
//     it is sticky and owned by root (such as /tmp or /private/tmp).
func verifySafeAncestorDirs(dir string) error {
	clean := filepath.Clean(dir)
	if clean == "/" || clean == "." {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	if len(parts) <= 1 {
		return nil
	}
	cur := "/"
	// Check ancestors strictly above dir (dir itself is never allowed to be a symlink).
	for _, seg := range parts[:len(parts)-1] {
		parentDir := cur
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if fi.Mode()&os.ModeSymlink != 0 {
			pfi, perr := os.Lstat(parentDir)
			var pst *syscall.Stat_t
			var pok bool
			if perr == nil {
				pst, pok = pfi.Sys().(*syscall.Stat_t)
			}
			if !isAllowedOSCompatSymlink(cur) || !ok || st.Uid != 0 || perr != nil || !pok || pst.Uid != 0 || pfi.Mode().Perm()&0o022 != 0 {
				return clierr.Errorf("refusing Unix socket path under untrusted symlink %q", cur)
			}
			rfi, rerr := os.Stat(cur)
			if rerr != nil {
				return rerr
			}
			rst, rok := rfi.Sys().(*syscall.Stat_t)
			if rfi.Mode().Perm()&0o022 != 0 && (!rok || rst.Uid != 0 || rfi.Mode()&os.ModeSticky == 0) {
				return clierr.Errorf("refusing Unix socket path under writable ancestor directory %q (mode %04o)", cur, rfi.Mode().Perm())
			}
			continue
		}
		if fi.Mode().Perm()&0o022 != 0 {
			if !ok || st.Uid != 0 || fi.Mode()&os.ModeSticky == 0 {
				return clierr.Errorf("refusing Unix socket path under writable ancestor directory %q (mode %04o)", cur, fi.Mode().Perm())
			}
		}
	}
	return nil
}

// VerifyUnixSocketParent verifies that parent is a real directory (not a
// symlink, with safe ancestors), is owned by the current effective UID, and is
// neither group-writable nor world-writable. (On platforms such as Kubernetes
// emptyDir volumes mounted 0777/root-owned, create a 0700 user-owned
// subdirectory inside the volume for the socket.)
func VerifyUnixSocketParent(parent string) error {
	clean := filepath.Clean(parent)
	if err := verifySafeAncestorDirs(clean); err != nil {
		return err
	}
	pfi, err := os.Lstat(clean)
	if err != nil {
		return err
	}
	if pfi.Mode()&os.ModeSymlink != 0 || !pfi.IsDir() {
		return clierr.Errorf("refusing Unix socket directory %q: must be a real directory (not a symlink)", parent)
	}
	if pfi.Mode().Perm()&0o022 != 0 {
		return clierr.Errorf("refusing group- or world-writable Unix socket directory %q (mode %04o)", parent, pfi.Mode().Perm())
	}
	if st, ok := pfi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return clierr.Errorf("refusing Unix socket directory %q: must be owned by current user", parent)
	}
	return nil
}

// ListenPrivateUnixSocket binds an AF_UNIX listener inside a private 0700
// staging directory, applies mode 0600 before exposing it, and atomically
// renames the socket inode to sockPath so there is no bind-before-chmod window.
func ListenPrivateUnixSocket(sockPath string) (net.Listener, error) {
	parent := filepath.Dir(sockPath)
	if err := VerifyUnixSocketParent(parent); err != nil {
		return nil, err
	}
	// Never overwrite a symlink or non-socket file at sockPath.
	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
			return nil, clierr.Errorf("refusing to overwrite non-socket path %s", sockPath)
		}
	}
	tmpDir, err := os.MkdirTemp(parent, ".hb")
	if err != nil {
		return nil, clierr.Errorf("cannot create private socket staging dir in %s: %v", parent, err)
	}
	tmpSock := filepath.Join(tmpDir, "s")
	ln, err := net.Listen("unix", tmpSock)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, clierr.Errorf("cannot listen on Unix socket %s: %v", sockPath, err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(tmpSock, 0o600); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(tmpDir)
		return nil, clierr.Errorf("cannot chmod Unix socket %s: %v", sockPath, err)
	}
	if err := os.Rename(tmpSock, sockPath); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(tmpDir)
		return nil, clierr.Errorf("cannot install Unix socket %s: %v", sockPath, err)
	}
	_ = os.Remove(tmpDir)
	return ln, nil
}

// ValidateUnixSocketPath checks that sockPath is a clean absolute filesystem
// Unix socket path (never an abstract Linux @socket, relative path, or "..").
func ValidateUnixSocketPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return "", clierr.Errorf("invalid Unix socket path %q", raw)
	}
	if strings.HasPrefix(raw, "@") {
		return "", clierr.Errorf("abstract Unix sockets (%q) are not allowed; use a filesystem path", raw)
	}
	if !strings.HasPrefix(raw, "/") {
		return "", clierr.Errorf("Unix socket path %q must be absolute (unix:///path/to/app.sock)", raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", clierr.Errorf("Unix socket path %q must not contain '..'", raw)
		}
	}
	clean := filepath.Clean(raw)
	if clean == "/" || strings.HasSuffix(raw, "/") {
		return "", clierr.Errorf("Unix socket path %q must name a socket file, not a directory", raw)
	}
	return clean, nil
}

// VerifyUnixSocketNoSymlink ensures neither sockPath, its parent directory,
// nor any untrusted ancestor directory is a symlink or unsafe writable
// directory, and that sockPath is an actual Unix domain socket.
func VerifyUnixSocketNoSymlink(sockPath string) error {
	parent := filepath.Dir(sockPath)
	if err := verifySafeAncestorDirs(parent); err != nil {
		return err
	}
	pfi, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	if pfi.Mode()&os.ModeSymlink != 0 || !pfi.IsDir() {
		return clierr.Errorf("refusing Unix socket %q: parent %q must be a real directory (not a symlink)", sockPath, parent)
	}
	if pfi.Mode().Perm()&0o022 != 0 {
		return clierr.Errorf("refusing Unix socket %q: parent directory %q must not be group- or world-writable (mode %04o)", sockPath, parent, pfi.Mode().Perm())
	}
	fi, err := os.Lstat(sockPath)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return clierr.Errorf("refusing Unix socket %q: symlinks are not allowed", sockPath)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return clierr.Errorf("refusing %q: not a Unix domain socket", sockPath)
	}
	return nil
}

// UnixSocketDialContext returns a DialContext that dials sockPath over AF_UNIX
// after verifying the path and parent directory are not symlinks.
func UnixSocketDialContext(sockPath string) func(context.Context, string, string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		if err := VerifyUnixSocketNoSymlink(sockPath); err != nil {
			return nil, err
		}
		return d.DialContext(ctx, "unix", sockPath)
	}
}
