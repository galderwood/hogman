//go:build !linux && !darwin && !windows

package agent

import (
	"errors"
	"net"
)

func verifySameUserLoopbackTCPPeer(_, _ net.Addr) error {
	return errors.New("loopback peer UID verification unsupported on this OS")
}
