package agent

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// parseLoopbackTCPTuple validates that remoteAddr and localAddr are concrete
// loopback TCP endpoints of the same IP family and returns their unmapped
// addresses and ports.
func parseLoopbackTCPTuple(remoteAddr, localAddr net.Addr) (peerIP netip.Addr, peerPort uint16, serverIP netip.Addr, serverPort uint16, err error) {
	if remoteAddr == nil || localAddr == nil {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("missing TCP endpoint address")
	}
	rTCP, ok := remoteAddr.(*net.TCPAddr)
	if !ok || rTCP == nil {
		rTCP, err = net.ResolveTCPAddr("tcp", remoteAddr.String())
		if err != nil {
			return netip.Addr{}, 0, netip.Addr{}, 0, fmt.Errorf("invalid remote TCP address: %w", err)
		}
	}
	lTCP, ok := localAddr.(*net.TCPAddr)
	if !ok || lTCP == nil {
		lTCP, err = net.ResolveTCPAddr("tcp", localAddr.String())
		if err != nil {
			return netip.Addr{}, 0, netip.Addr{}, 0, fmt.Errorf("invalid local TCP address: %w", err)
		}
	}
	if rTCP.Port <= 0 || rTCP.Port > 65535 || lTCP.Port <= 0 || lTCP.Port > 65535 {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("invalid TCP port")
	}
	pIP, ok := netip.AddrFromSlice(rTCP.IP)
	if !ok {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("invalid remote IP")
	}
	sIP, ok := netip.AddrFromSlice(lTCP.IP)
	if !ok {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("invalid local IP")
	}
	pIP = pIP.Unmap()
	sIP = sIP.Unmap()
	if !pIP.IsLoopback() || !sIP.IsLoopback() {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("non-loopback TCP peer rejected")
	}
	if pIP.Is4() != sIP.Is4() {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("mismatched TCP IP family")
	}
	return pIP, uint16(rTCP.Port), sIP, uint16(lTCP.Port), nil
}

// parseProcNetTCPPeerUID parses Linux /proc/net/tcp or /proc/net/tcp6 content
// and returns the owning UID for the ESTABLISHED (01) socket matching the
// exact client-side 4-tuple (local_address == peerIP:peerPort, rem_address ==
// serverIP:serverPort). Placed in OS-independent code so unit tests run on all OSes.
func parseProcNetTCPPeerUID(r io.Reader, isV6 bool, peerIP netip.Addr, peerPort uint16, serverIP netip.Addr, serverPort uint16) (int, bool) {
	sc := bufio.NewScanner(r)
	first := true
	var (
		matchedUID int
		matches    int
	)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			if strings.HasPrefix(line, "sl") {
				continue
			}
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		if fields[3] != "01" { // TCP_ESTABLISHED
			continue
		}
		locIP, locPort, ok := parseProcNetAddrPort(fields[1], isV6)
		if !ok || locPort != peerPort || locIP != peerIP {
			continue
		}
		remIP, remPort, ok := parseProcNetAddrPort(fields[2], isV6)
		if !ok || remPort != serverPort || remIP != serverIP {
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		if err != nil || uid < 0 {
			return 0, false
		}
		matches++
		if matches > 1 {
			return 0, false
		}
		matchedUID = uid
	}
	if matches != 1 {
		return 0, false
	}
	return matchedUID, true
}

func parseProcNetAddrPort(field string, isV6 bool) (netip.Addr, uint16, bool) {
	addrHex, portHex, ok := strings.Cut(field, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	p64, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !isV6 {
		if len(addrHex) != 8 {
			return netip.Addr{}, 0, false
		}
		v, err := strconv.ParseUint(addrHex, 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b), uint16(p64), true
	}
	if len(addrHex) != 32 {
		return netip.Addr{}, 0, false
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseUint(addrHex[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], uint32(v))
	}
	return netip.AddrFrom16(b).Unmap(), uint16(p64), true
}

// matchLsofEstablishedPeer parses `lsof -F pun` output and returns true iff
// exactly one distinct process owned by wantUID holds an ESTABLISHED TCP socket
// matching the exact client-side directed 4-tuple `<peerHP>-><serverHP>`
// (failing closed on 0 matches, cross-UID matches, or ambiguous multi-PID matches).
func matchLsofEstablishedPeer(out []byte, wantUID int, peerHP, serverHP string) bool {
	wantUIDStr := strconv.Itoa(wantUID)
	wantTuple := peerHP + "->" + serverHP
	curPID := ""
	curUID := ""
	matchedPID := ""
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := sc.Text()
		if len(line) < 2 {
			continue
		}
		switch line[0] {
		case 'p':
			curPID = line[1:]
			curUID = ""
		case 'u':
			curUID = line[1:]
		case 'n':
			if line[1:] != wantTuple {
				continue
			}
			if curUID != wantUIDStr || curPID == "" {
				return false
			}
			if matchedPID != "" && matchedPID != curPID {
				return false
			}
			matchedPID = curPID
		}
	}
	return matchedPID != ""
}
