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
		matchedUID   int
		matchedInode string
		matched      bool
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
		if len(fields) < 10 {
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
		inode := fields[9]
		if matched {
			// Linux /proc/net/tcp seq_file can emit the identical established
			// socket (same non-zero inode + same UID) twice during concurrent
			// hash-table churn; reject any different UID or inode fail-closed.
			if uid == matchedUID && inode != "" && inode != "0" && inode == matchedInode {
				continue
			}
			return 0, false
		}
		matched = true
		matchedUID = uid
		matchedInode = inode
	}
	if !matched {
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

const (
	linuxAFInet             = 2
	linuxAFInet6            = 10
	linuxIPProtoTCP         = 6
	linuxTCPEstablished     = 1
	linuxNetlinkSockDiag    = 4
	linuxSockDiagByFamily   = 20
	linuxNLMsgError         = 2
	linuxNLMsgFlagRequest   = 1
	linuxNLMsgHdrLen        = 16
	linuxInetDiagReqV2Len   = 56
	linuxInetDiagMsgLen     = 72
	linuxInetDiagNoCookie32 = 0xffffffff
)

// buildInetDiagReqV2 encodes a Linux NETLINK_SOCK_DIAG SOCK_DIAG_BY_FAMILY
// exact-socket lookup request (nlmsghdr + inet_diag_req_v2, 72 bytes) for an
// ESTABLISHED TCP socket matching (peerIP:peerPort -> serverIP:serverPort).
func buildInetDiagReqV2(family uint8, seq uint32, peerIP netip.Addr, peerPort uint16, serverIP netip.Addr, serverPort uint16) ([]byte, error) {
	if family != linuxAFInet && family != linuxAFInet6 {
		return nil, fmt.Errorf("unsupported inet_diag family %d", family)
	}
	buf := make([]byte, linuxNLMsgHdrLen+linuxInetDiagReqV2Len)
	// struct nlmsghdr (16 bytes, native endian)
	binary.NativeEndian.PutUint32(buf[0:4], uint32(len(buf)))
	binary.NativeEndian.PutUint16(buf[4:6], linuxSockDiagByFamily)
	binary.NativeEndian.PutUint16(buf[6:8], linuxNLMsgFlagRequest)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	binary.NativeEndian.PutUint32(buf[12:16], 0)

	// struct inet_diag_req_v2 (56 bytes at offset 16)
	req := buf[linuxNLMsgHdrLen:]
	req[0] = family
	req[1] = linuxIPProtoTCP
	req[2] = 0 // idiag_ext
	req[3] = 0 // pad
	binary.NativeEndian.PutUint32(req[4:8], 1<<linuxTCPEstablished)

	// struct inet_diag_sockid (48 bytes at req[8:56])
	binary.BigEndian.PutUint16(req[8:10], peerPort)
	binary.BigEndian.PutUint16(req[10:12], serverPort)
	if family == linuxAFInet {
		src4 := peerIP.Unmap().As4()
		dst4 := serverIP.Unmap().As4()
		copy(req[12:16], src4[:])
		copy(req[28:32], dst4[:])
	} else {
		src16 := peerIP.As16()
		dst16 := serverIP.As16()
		copy(req[12:28], src16[:])
		copy(req[28:44], dst16[:])
	}
	binary.NativeEndian.PutUint32(req[44:48], 0) // idiag_if
	binary.NativeEndian.PutUint32(req[48:52], linuxInetDiagNoCookie32)
	binary.NativeEndian.PutUint32(req[52:56], linuxInetDiagNoCookie32)
	return buf, nil
}

// parseInetDiagReply parses a single NETLINK_SOCK_DIAG reply for buildInetDiagReqV2,
// strictly validating sequence number, family, TCP_ESTABLISHED state, and the
// exact 4-tuple before returning idiag_uid.
// Returns (uid, found, nlErrno, err):
//   - found=true, err=nil: exact ESTABLISHED socket matched and uid verified
//   - found=false, nlErrno!=0, err=nil: kernel returned NLMSG_ERROR with errno (e.g. ENOENT=2)
//   - err!=nil: malformed/unexpected netlink reply
func parseInetDiagReply(buf []byte, family uint8, wantSeq uint32, peerIP netip.Addr, peerPort uint16, serverIP netip.Addr, serverPort uint16) (uid int, found bool, nlErrno int, err error) {
	if len(buf) < linuxNLMsgHdrLen {
		return 0, false, 0, errors.New("short netlink reply")
	}
	msgLen := int(binary.NativeEndian.Uint32(buf[0:4]))
	msgType := binary.NativeEndian.Uint16(buf[4:6])
	msgSeq := binary.NativeEndian.Uint32(buf[8:12])
	if msgLen < linuxNLMsgHdrLen || msgLen > len(buf) {
		return 0, false, 0, fmt.Errorf("invalid netlink message length %d (buf=%d)", msgLen, len(buf))
	}
	if msgSeq != wantSeq {
		return 0, false, 0, fmt.Errorf("unexpected netlink sequence %d (want %d)", msgSeq, wantSeq)
	}
	payload := buf[linuxNLMsgHdrLen:msgLen]
	if msgType == linuxNLMsgError {
		if len(payload) < 4 {
			return 0, false, 0, errors.New("short NLMSG_ERROR payload")
		}
		code := int(int32(binary.NativeEndian.Uint32(payload[0:4])))
		if code < 0 {
			code = -code
		}
		return 0, false, code, nil
	}
	if msgType != linuxSockDiagByFamily {
		return 0, false, 0, fmt.Errorf("unexpected netlink message type %d", msgType)
	}
	if len(payload) < linuxInetDiagMsgLen {
		return 0, false, 0, fmt.Errorf("short inet_diag_msg payload %d", len(payload))
	}
	if payload[0] != family || payload[1] != linuxTCPEstablished {
		return 0, false, 0, nil
	}
	gotSport := binary.BigEndian.Uint16(payload[4:6])
	gotDport := binary.BigEndian.Uint16(payload[6:8])
	if gotSport != peerPort || gotDport != serverPort {
		return 0, false, 0, nil
	}
	if family == linuxAFInet {
		wantSrc := peerIP.Unmap().As4()
		wantDst := serverIP.Unmap().As4()
		var gotSrc, gotDst [4]byte
		copy(gotSrc[:], payload[8:12])
		copy(gotDst[:], payload[24:28])
		if gotSrc != wantSrc || gotDst != wantDst {
			return 0, false, 0, nil
		}
	} else {
		wantSrc := peerIP.As16()
		wantDst := serverIP.As16()
		var gotSrc, gotDst [16]byte
		copy(gotSrc[:], payload[8:24])
		copy(gotDst[:], payload[24:40])
		if gotSrc != wantSrc || gotDst != wantDst {
			return 0, false, 0, nil
		}
	}
	rawUID := binary.NativeEndian.Uint32(payload[64:68])
	if rawUID > 0x7fffffff {
		return 0, false, 0, errors.New("invalid inet_diag uid")
	}
	return int(rawUID), true, 0, nil
}
