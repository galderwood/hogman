//go:build linux

package mesh

import (
	"context"
	"errors"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// tcpUserTimeoutControl returns a net.Dialer ControlContext hook that sets
// TCP_USER_TIMEOUT on outbound Linux TCP sockets so unacked data on a
// half-dead socket fails in d instead of waiting for Linux's default
// tcp_retries2 (~15 minutes).
func tcpUserTimeoutControl(d time.Duration) func(ctx context.Context, network, address string, c syscall.RawConn) error {
	ms := int(d.Milliseconds())
	if ms <= 0 {
		return nil
	}
	return func(_ context.Context, network, _ string, c syscall.RawConn) error {
		if !strings.HasPrefix(network, "tcp") {
			return nil
		}
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, ms)
		}); err != nil {
			return err
		}
		if sockErr != nil && !errors.Is(sockErr, unix.ENOPROTOOPT) && !errors.Is(sockErr, unix.EOPNOTSUPP) {
			return sockErr
		}
		return nil
	}
}
