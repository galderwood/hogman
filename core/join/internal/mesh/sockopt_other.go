//go:build !linux

package mesh

import (
	"context"
	"syscall"
	"time"
)

func tcpUserTimeoutControl(_ time.Duration) func(ctx context.Context, network, address string, c syscall.RawConn) error {
	return nil
}
