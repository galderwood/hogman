//go:build linux

package agent

import (
	"fmt"
	"net/netip"
	"os"
)

// verifySameUserLoopbackUDPPeer verifies that every kernel UDP socket matching
// the loopback client remoteAddr sending to localAddr belongs strictly to
// os.Getuid() by inspecting /proc/net/udp and /proc/net/udp6 (catching dual-stack
// sockets and multi-UID SO_REUSEPORT bindings fail-closed).
func verifySameUserLoopbackUDPPeer(localAddr, remoteAddr netip.AddrPort) error {
	serverIP, serverPort, peerIP, peerPort, err := parseLoopbackUDPTuple(localAddr, remoteAddr)
	if err != nil {
		return err
	}
	uids, err := lookupProcNetUDPPeerUIDs(serverIP, serverPort, peerIP, peerPort)
	if err != nil {
		return err
	}
	return verifyMatchingUIDs(uids, os.Getuid())
}

func lookupProcNetUDPPeerUIDs(serverIP netip.Addr, serverPort uint16, peerIP netip.Addr, peerPort uint16) ([]int, error) {
	readTable := func(path string, isV6 bool) ([]int, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		uids, ok := parseProcNetUDPPeerUIDs(f, isV6, serverIP, serverPort, peerIP, peerPort)
		if !ok {
			return nil, fmt.Errorf("malformed %s entry", path)
		}
		return uids, nil
	}

	return mergeLinuxProcNetUDPTables(
		peerIP,
		func() ([]int, error) { return readTable("/proc/net/udp", false) },
		func() ([]int, error) { return readTable("/proc/net/udp6", true) },
	)
}
