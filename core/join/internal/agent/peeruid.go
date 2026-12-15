package agent

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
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

// macOS net.inet.tcp.pcblist64 binary layout constants (#pragma pack(4),
// ABI-identical on darwin/arm64 and darwin/amd64 from XNU <netinet/in_pcb.h>,
// <netinet/tcp_var.h>, <netinet/tcp_fsm.h>, and <sys/socketvar.h>).
const (
	darwinXInpGenMinLen  = 24
	darwinXTcpCB64MinLen = 472
	darwinOffInpFPort    = 20
	darwinOffInpLPort    = 22
	darwinOffInpVFlag    = 96
	darwinOffInpFAddr6   = 100
	darwinOffInpFAddr4   = 112
	darwinOffInpLAddr6   = 116
	darwinOffInpLAddr4   = 128
	darwinOffXsoSo       = 152
	darwinOffSoUID       = 252
	darwinOffTState      = 292

	darwinInpIPv4       = 0x1
	darwinInpIPv6       = 0x2
	darwinTCPSEstab     = 4
)

// parseDarwinTCPPCBList64 parses the raw output of sysctl net.inet.tcp.pcblist64
// and returns the owning kernel socket UID (so_uid) for the ESTABLISHED TCP
// socket matching the exact client-side directed 4-tuple
// (local == peerIP:peerPort, foreign == serverIP:serverPort).
// Placed in OS-independent code so binary parsing unit tests run on all OSes.
func parseDarwinTCPPCBList64(buf []byte, peerIP netip.Addr, peerPort uint16, serverIP netip.Addr, serverPort uint16) (uint32, bool) {
	if len(buf) < darwinXInpGenMinLen {
		return 0, false
	}
	headLen := binary.LittleEndian.Uint32(buf[0:4])
	if headLen < darwinXInpGenMinLen || uint64(headLen) > uint64(len(buf)) {
		return 0, false
	}

	var (
		matchedUID   uint32
		matchedSoPtr uint64
		matched      bool
	)
	off := uint64(headLen)
	total := uint64(len(buf))
	for off+darwinXInpGenMinLen <= total {
		xlen := uint64(binary.LittleEndian.Uint32(buf[off : off+4]))
		if xlen < darwinXInpGenMinLen {
			return 0, false
		}
		if xlen == darwinXInpGenMinLen {
			// Trailing struct xinpgen terminator.
			break
		}
		if xlen > total-off {
			return 0, false
		}
		if xlen >= darwinXTcpCB64MinLen {
			rec := buf[off : off+xlen]
			state := binary.LittleEndian.Uint32(rec[darwinOffTState : darwinOffTState+4])
			if state == darwinTCPSEstab {
				// inp_lport and inp_fport are stored in network byte order (big-endian).
				fport := binary.BigEndian.Uint16(rec[darwinOffInpFPort : darwinOffInpFPort+2])
				lport := binary.BigEndian.Uint16(rec[darwinOffInpLPort : darwinOffInpLPort+2])
				if lport == peerPort && fport == serverPort {
					vflag := rec[darwinOffInpVFlag]
					var locIP, remIP netip.Addr
					switch {
					case vflag&darwinInpIPv4 != 0:
						var l4, f4 [4]byte
						copy(l4[:], rec[darwinOffInpLAddr4:darwinOffInpLAddr4+4])
						copy(f4[:], rec[darwinOffInpFAddr4:darwinOffInpFAddr4+4])
						locIP = netip.AddrFrom4(l4)
						remIP = netip.AddrFrom4(f4)
					case vflag&darwinInpIPv6 != 0:
						var l16, f16 [16]byte
						copy(l16[:], rec[darwinOffInpLAddr6:darwinOffInpLAddr6+16])
						copy(f16[:], rec[darwinOffInpFAddr6:darwinOffInpFAddr6+16])
						locIP = netip.AddrFrom16(l16).Unmap()
						remIP = netip.AddrFrom16(f16).Unmap()
					}
					if locIP.IsValid() && remIP.IsValid() && locIP == peerIP && remIP == serverIP {
						uid := binary.LittleEndian.Uint32(rec[darwinOffSoUID : darwinOffSoUID+4])
						soPtr := binary.LittleEndian.Uint64(rec[darwinOffXsoSo : darwinOffXsoSo+8])
						if matched {
							if uid == matchedUID && soPtr != 0 && soPtr == matchedSoPtr {
								off += xlen
								continue
							}
							return 0, false
						}
						matched = true
						matchedUID = uid
						matchedSoPtr = soPtr
					}
				}
			}
		}
		off += xlen
	}
	if !matched {
		return 0, false
	}
	return matchedUID, true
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
	rawLen := binary.NativeEndian.Uint32(buf[0:4])
	msgType := binary.NativeEndian.Uint16(buf[4:6])
	msgSeq := binary.NativeEndian.Uint32(buf[8:12])
	if rawLen < linuxNLMsgHdrLen || uint64(rawLen) > uint64(len(buf)) {
		return 0, false, 0, fmt.Errorf("invalid netlink message length %d (buf=%d)", rawLen, len(buf))
	}
	msgLen := int(rawLen)
	if msgSeq != wantSeq {
		return 0, false, 0, fmt.Errorf("unexpected netlink sequence %d (want %d)", msgSeq, wantSeq)
	}
	payload := buf[linuxNLMsgHdrLen:msgLen]
	if msgType == linuxNLMsgError {
		if len(payload) < 4 {
			return 0, false, 0, errors.New("short NLMSG_ERROR payload")
		}
		rawCode := binary.NativeEndian.Uint32(payload[0:4])
		var code int
		switch {
		case rawCode == 0:
			code = 0
		case rawCode > math.MaxInt32:
			mag := ^rawCode + 1
			if mag > math.MaxInt32 {
				return 0, false, 0, errors.New("invalid netlink error code")
			}
			code = int(mag)
		default:
			code = int(rawCode)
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
