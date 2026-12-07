//go:build windows

package bridge

import (
	"context"
	"net"

	"github.com/galderwood/hogman/core/internal/clierr"
)

func ValidateUnixSocketPath(raw string) (string, error) {
	return "", clierr.Errorf("unix:// share targets (%q) are only supported on Linux and macOS", raw)
}

func VerifyUnixSocketNoSymlink(sockPath string) error {
	return clierr.Errorf("unix:// share targets (%q) are only supported on Linux and macOS", sockPath)
}

func VerifyUnixSocketParent(parent string) error {
	return clierr.Errorf("unix:// share targets (%q) are only supported on Linux and macOS", parent)
}

func ListenPrivateUnixSocket(sockPath string) (net.Listener, error) {
	return nil, clierr.Errorf("unix:// share targets (%q) are only supported on Linux and macOS", sockPath)
}

func UnixSocketDialContext(sockPath string) func(context.Context, string, string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		return nil, clierr.Errorf("unix:// share targets (%q) are only supported on Linux and macOS", sockPath)
	}
}
