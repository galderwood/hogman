//go:build darwin

package agent

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// verifySameUserLoopbackTCPPeer verifies that the remote client end of an
// accepted loopback TCP connection belongs to the same macOS UID as this agent
// process using native sysctl net.inet.tcp.pcblist64 (pure Go, CGO_ENABLED=0
// compatible across darwin/arm64 and darwin/amd64, zero subprocess spawning).
func verifySameUserLoopbackTCPPeer(remoteAddr, localAddr net.Addr) error {
	peerIP, peerPort, serverIP, serverPort, err := parseLoopbackTCPTuple(remoteAddr, localAddr)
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
		raw, err = unix.SysctlRaw("net.inet.tcp.pcblist64")
		if err == nil || !errors.Is(err, unix.ENOMEM) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("sysctl net.inet.tcp.pcblist64: %w", err)
	}
	peerUID, ok := parseDarwinTCPPCBList64(raw, peerIP, peerPort, serverIP, serverPort)
	if !ok {
		return errors.New("loopback TCP peer not found in kernel TCP table")
	}
	if peerUID != myUID {
		return fmt.Errorf("loopback TCP peer UID %d does not match agent UID %d", peerUID, myUID)
	}
	return nil
}
