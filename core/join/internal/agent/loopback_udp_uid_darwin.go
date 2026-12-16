//go:build darwin

package agent

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

// verifySameUserLoopbackUDPPeer verifies that every kernel UDP socket matching
// the loopback client remoteAddr sending to localAddr belongs strictly to
// os.Getuid() via native sysctl net.inet.udp.pcblist64 (pure Go, CGO_ENABLED=0
// compatible). Fails closed if no matching socket exists or if any SO_REUSEPORT
// co-holder belongs to a different UID.
func verifySameUserLoopbackUDPPeer(localAddr, remoteAddr netip.AddrPort) error {
	serverIP, serverPort, peerIP, peerPort, err := parseLoopbackUDPTuple(localAddr, remoteAddr)
	if err != nil {
		return err
	}
	myUIDInt := os.Getuid()
	if myUIDInt < 0 || uint64(myUIDInt) > math.MaxUint32 {
		return fmt.Errorf("invalid agent UID %d", myUIDInt)
	}
	myUID := uint32(myUIDInt)

	const maxPCBSysctlAttempts = 4
	var raw []byte
	for attempt := 0; attempt < maxPCBSysctlAttempts; attempt++ {
		raw, err = unix.SysctlRaw("net.inet.udp.pcblist64")
		if err == nil || !errors.Is(err, unix.ENOMEM) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("sysctl net.inet.udp.pcblist64: %w", err)
	}
	uids, ok := parseDarwinUDPPCBList64(raw, serverIP, serverPort, peerIP, peerPort)
	if !ok {
		return errors.New("failed to parse kernel UDP PCB table")
	}
	if len(uids) == 0 {
		return errors.New("loopback UDP peer not found in kernel UDP table")
	}
	for _, uid := range uids {
		if uid != myUID {
			return fmt.Errorf("loopback UDP peer UID %d does not match agent UID %d", uid, myUID)
		}
	}
	return nil
}
