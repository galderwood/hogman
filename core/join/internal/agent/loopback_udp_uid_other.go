//go:build !linux && !darwin && !windows

package agent

import (
	"errors"
	"net/netip"
)

func verifySameUserLoopbackUDPPeer(_, _ netip.AddrPort) error {
	return errors.New("loopback UDP peer UID verification unsupported on this OS")
}
