//go:build linux

package agent

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
)

func verifySameUserLoopbackTCPPeer(remoteAddr, localAddr net.Addr) error {
	peerIP, peerPort, serverIP, serverPort, err := parseLoopbackTCPTuple(remoteAddr, localAddr)
	if err != nil {
		return err
	}
	uid, ok, err := lookupProcNetTCPPeerUID(peerIP, peerPort, serverIP, serverPort)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("loopback TCP peer not found in /proc/net/tcp")
	}
	if uid != os.Getuid() {
		return fmt.Errorf("loopback TCP peer UID %d does not match agent UID %d", uid, os.Getuid())
	}
	return nil
}

func lookupProcNetTCPPeerUID(peerIP netip.Addr, peerPort uint16, serverIP netip.Addr, serverPort uint16) (int, bool, error) {
	checkFile := func(path string, isV6 bool) (int, bool, error) {
		f, err := os.Open(path)
		if err != nil {
			return 0, false, err
		}
		defer f.Close()
		uid, ok := parseProcNetTCPPeerUID(f, isV6, peerIP, peerPort, serverIP, serverPort)
		return uid, ok, nil
	}

	if peerIP.Is4() {
		uid, ok, err := checkFile("/proc/net/tcp", false)
		if ok {
			return uid, true, nil
		}
		// Dual-stack sockets may record IPv4-mapped peers in /proc/net/tcp6.
		if uid6, ok6, err6 := checkFile("/proc/net/tcp6", true); ok6 {
			return uid6, true, nil
		} else if err != nil && err6 != nil {
			return 0, false, fmt.Errorf("read /proc/net/tcp: %w", err)
		}
		return 0, false, nil
	}
	uid, ok, err := checkFile("/proc/net/tcp6", true)
	if err != nil {
		return 0, false, fmt.Errorf("read /proc/net/tcp6: %w", err)
	}
	return uid, ok, nil
}
