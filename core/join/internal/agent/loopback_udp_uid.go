package agent

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// parseLoopbackUDPTuple validates that localAddr (agent listener) and
// remoteAddr (local game client sender) are valid loopback UDP endpoints of
// the same IP family with non-zero ports and distinct addresses.
func parseLoopbackUDPTuple(localAddr, remoteAddr netip.AddrPort) (serverIP netip.Addr, serverPort uint16, peerIP netip.Addr, peerPort uint16, err error) {
	if !localAddr.IsValid() || !remoteAddr.IsValid() {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("missing UDP endpoint address")
	}
	if localAddr.Port() == 0 || remoteAddr.Port() == 0 {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("invalid UDP port")
	}
	sIP := localAddr.Addr().Unmap()
	pIP := remoteAddr.Addr().Unmap()
	if !sIP.IsValid() || !pIP.IsValid() || sIP.Zone() != "" || pIP.Zone() != "" {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("invalid UDP IP address")
	}
	if !sIP.IsLoopback() || !pIP.IsLoopback() {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("non-loopback UDP peer rejected")
	}
	if sIP.Is4() != pIP.Is4() {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("mismatched UDP IP family")
	}
	if sIP == pIP && localAddr.Port() == remoteAddr.Port() {
		return netip.Addr{}, 0, netip.Addr{}, 0, errors.New("self-addressed UDP packet rejected")
	}
	return sIP, localAddr.Port(), pIP, remoteAddr.Port(), nil
}

// udpSocketMatchesPeer reports whether a kernel UDP socket bound to
// (sockLocalIP, sockLocalPort) with optional connected foreign endpoint
// (sockForeignIP, sockForeignPort) could have sent a datagram from
// peerIP:peerPort to serverIP:serverPort.
func udpSocketMatchesPeer(sockLocalIP netip.Addr, sockLocalPort uint16, sockForeignIP netip.Addr, sockForeignPort uint16, serverIP netip.Addr, serverPort uint16, peerIP netip.Addr, peerPort uint16) bool {
	if sockLocalPort != peerPort {
		return false
	}
	locIP := sockLocalIP.Unmap()
	if !locIP.IsValid() {
		return false
	}
	// A client socket sending from peerIP may be bound specifically to peerIP
	// (e.g. 127.0.0.1) or to the wildcard address (0.0.0.0 or dual-stack ::).
	if locIP != peerIP && !locIP.IsUnspecified() {
		return false
	}
	if sockForeignPort == 0 {
		// Unconnected UDP socket: foreign address must be unspecified (or invalid/zero).
		return !sockForeignIP.IsValid() || sockForeignIP.Unmap().IsUnspecified()
	}
	// Connected UDP socket: must be connected strictly to our listener endpoint.
	remIP := sockForeignIP.Unmap()
	return sockForeignPort == serverPort && remIP.IsValid() && remIP == serverIP
}

// parseProcNetUDPPeerUIDs parses Linux /proc/net/udp or /proc/net/udp6 content
// and returns the owning UIDs of EVERY UDP socket that could have sent a
// datagram from peerIP:peerPort to serverIP:serverPort.
// Returns (uids, ok): ok is false if any matching line is malformed.
// Placed in OS-independent code so unit tests run on all OSes.
func parseProcNetUDPPeerUIDs(r io.Reader, isV6 bool, serverIP netip.Addr, serverPort uint16, peerIP netip.Addr, peerPort uint16) ([]int, bool) {
	sc := bufio.NewScanner(r)
	first := true
	var uids []int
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
		// Linux /proc/net/udp uses st=07 (TCP_CLOSE) for unconnected UDP sockets
		// and st=01 (TCP_ESTABLISHED) for connected UDP sockets.
		if fields[3] != "07" && fields[3] != "01" {
			continue
		}
		locIP, locPort, ok := parseProcNetAddrPort(fields[1], isV6)
		if !ok {
			continue
		}
		remIP, remPort, ok := parseProcNetAddrPort(fields[2], isV6)
		if !ok {
			continue
		}
		if !udpSocketMatchesPeer(locIP, locPort, remIP, remPort, serverIP, serverPort, peerIP, peerPort) {
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		if err != nil || uid < 0 {
			return nil, false
		}
		uids = append(uids, uid)
	}
	if err := sc.Err(); err != nil {
		return nil, false
	}
	return uids, true
}

// verifyMatchingUIDs enforces fail-closed ownership across all matched sockets:
// at least one matching socket must exist, and EVERY matching socket must belong
// strictly to wantUID (defeating multi-UID SO_REUSEPORT bindings).
func verifyMatchingUIDs(uids []int, wantUID int) error {
	if len(uids) == 0 {
		return errors.New("loopback UDP peer not found in kernel UDP table")
	}
	for _, uid := range uids {
		if uid != wantUID {
			return fmt.Errorf("loopback UDP peer UID %d does not match agent UID %d", uid, wantUID)
		}
	}
	return nil
}

// macOS net.inet.udp.pcblist64 binary layout constants (#pragma pack(4),
// ABI-identical on darwin/arm64 and darwin/amd64 from XNU <netinet/in_pcb.h>
// and <sys/socketvar.h>, struct xinpcb64).
// Unlike net.inet.tcp.pcblist64 (struct xtcpcb64, which prefixes struct
// xinpcb64 with a 4-byte xt_len header), net.inet.udp.pcblist64 emits struct
// xinpcb64 directly (xi_len at offset 0).
const (
	darwinXInpCB64MinLen  = 260
	darwinUDPOffInpFPort  = 16
	darwinUDPOffInpLPort  = 18
	darwinUDPOffInpVFlag  = 92
	darwinUDPOffInpFAddr6 = 96
	darwinUDPOffInpFAddr4 = 108
	darwinUDPOffInpLAddr6 = 112
	darwinUDPOffInpLAddr4 = 124
	darwinUDPOffSoUID     = 248
)

// parseDarwinUDPPCBList64 parses the raw output of sysctl net.inet.udp.pcblist64
// and returns the owning kernel socket UID (so_uid) for EVERY matching UDP PCB
// that could have sent a datagram from peerIP:peerPort to serverIP:serverPort.
// Returns (uids, ok): ok is false if the buffer is truncated or malformed.
// Placed in OS-independent code so binary parsing unit tests run on all OSes.
func parseDarwinUDPPCBList64(buf []byte, serverIP netip.Addr, serverPort uint16, peerIP netip.Addr, peerPort uint16) ([]uint32, bool) {
	if len(buf) < darwinXInpGenMinLen {
		return nil, false
	}
	headLen := binary.LittleEndian.Uint32(buf[0:4])
	if headLen < darwinXInpGenMinLen || uint64(headLen) > uint64(len(buf)) {
		return nil, false
	}

	var uids []uint32
	sawTerminator := false
	off := uint64(headLen)
	total := uint64(len(buf))
	for off+darwinXInpGenMinLen <= total {
		xlen := uint64(binary.LittleEndian.Uint32(buf[off : off+4]))
		if xlen < darwinXInpGenMinLen {
			return nil, false
		}
		if xlen == darwinXInpGenMinLen {
			// Trailing struct xinpgen terminator.
			sawTerminator = true
			break
		}
		if xlen > total-off {
			return nil, false
		}
		if xlen >= darwinXInpCB64MinLen {
			rec := buf[off : off+xlen]
			// inp_fport and inp_lport are stored in network byte order (big-endian).
			fport := binary.BigEndian.Uint16(rec[darwinUDPOffInpFPort : darwinUDPOffInpFPort+2])
			lport := binary.BigEndian.Uint16(rec[darwinUDPOffInpLPort : darwinUDPOffInpLPort+2])
			if lport == peerPort {
				vflag := rec[darwinUDPOffInpVFlag]
				var locIP, remIP netip.Addr
				switch {
				case vflag&darwinInpIPv4 != 0:
					var l4, f4 [4]byte
					copy(l4[:], rec[darwinUDPOffInpLAddr4:darwinUDPOffInpLAddr4+4])
					copy(f4[:], rec[darwinUDPOffInpFAddr4:darwinUDPOffInpFAddr4+4])
					locIP = netip.AddrFrom4(l4)
					remIP = netip.AddrFrom4(f4)
				case vflag&darwinInpIPv6 != 0:
					var l16, f16 [16]byte
					copy(l16[:], rec[darwinUDPOffInpLAddr6:darwinUDPOffInpLAddr6+16])
					copy(f16[:], rec[darwinUDPOffInpFAddr6:darwinUDPOffInpFAddr6+16])
					locIP = netip.AddrFrom16(l16).Unmap()
					remIP = netip.AddrFrom16(f16).Unmap()
				}
				if udpSocketMatchesPeer(locIP, lport, remIP, fport, serverIP, serverPort, peerIP, peerPort) {
					uid := binary.LittleEndian.Uint32(rec[darwinUDPOffSoUID : darwinUDPOffSoUID+4])
					uids = append(uids, uid)
				}
			}
		}
		off += xlen
	}
	if !sawTerminator {
		return nil, false
	}
	return uids, true
}

const (
	winUDP4RowSize = 12 // MIB_UDPROW_OWNER_PID: dwLocalAddr(4) + dwLocalPort(4) + dwOwningPid(4)
	winUDP6RowSize = 28 // MIB_UDP6ROW_OWNER_PID: ucLocalAddr(16) + dwLocalScopeId(4) + dwLocalPort(4) + dwOwningPid(4)
)

func winNtohs16(v uint32) uint16 {
	u := uint16(v)
	return (u&0xff)<<8 | (u>>8)&0xff
}

// parseWindowsUDP4Table parses a MIB_UDPTABLE_OWNER_PID buffer returned by
// GetExtendedUdpTable(AF_INET, UDP_TABLE_OWNER_PID) and returns every owning
// PID bound to peerPort on peerIP or 0.0.0.0.
// Placed in OS-independent code so binary parsing unit tests run on all OSes.
func parseWindowsUDP4Table(buf []byte, peerIP netip.Addr, peerPort uint16) ([]uint32, bool) {
	if len(buf) < 4 {
		return nil, false
	}
	rawN := binary.LittleEndian.Uint32(buf[0:4])
	maxRows := (len(buf) - 4) / winUDP4RowSize
	if uint64(rawN) > uint64(maxRows) {
		return nil, false
	}
	n := int(rawN)
	var pids []uint32
	for i := 0; i < n; i++ {
		off := 4 + i*winUDP4RowSize
		var locBytes [4]byte
		copy(locBytes[:], buf[off:off+4])
		locPort := winNtohs16(binary.LittleEndian.Uint32(buf[off+4 : off+8]))
		if locPort != peerPort {
			continue
		}
		locIP := netip.AddrFrom4(locBytes)
		if locIP != peerIP && !locIP.IsUnspecified() {
			continue
		}
		pid := binary.LittleEndian.Uint32(buf[off+8 : off+12])
		pids = append(pids, pid)
	}
	return pids, true
}

// parseWindowsUDP6Table parses a MIB_UDP6TABLE_OWNER_PID buffer returned by
// GetExtendedUdpTable(AF_INET6, UDP_TABLE_OWNER_PID) and returns every owning
// PID bound to peerPort on peerIP (including IPv4-mapped) or ::.
func parseWindowsUDP6Table(buf []byte, peerIP netip.Addr, peerPort uint16) ([]uint32, bool) {
	if len(buf) < 4 {
		return nil, false
	}
	rawN := binary.LittleEndian.Uint32(buf[0:4])
	maxRows := (len(buf) - 4) / winUDP6RowSize
	if uint64(rawN) > uint64(maxRows) {
		return nil, false
	}
	n := int(rawN)
	var pids []uint32
	for i := 0; i < n; i++ {
		off := 4 + i*winUDP6RowSize
		var locBytes [16]byte
		copy(locBytes[:], buf[off:off+16])
		locPort := winNtohs16(binary.LittleEndian.Uint32(buf[off+20 : off+24]))
		if locPort != peerPort {
			continue
		}
		locIP := netip.AddrFrom16(locBytes).Unmap()
		if locIP != peerIP && !locIP.IsUnspecified() {
			continue
		}
		pid := binary.LittleEndian.Uint32(buf[off+24 : off+28])
		pids = append(pids, pid)
	}
	return pids, true
}

const (
	winErrNotSupported      = 50
	winErrWSAEINVAL         = 10022
	winErrWSAEAFNOSUPPORT   = 10047
	maxWindowsUDPTableBytes = 64 << 20 // 64 MiB upper sanity cap
)

// isWindowsIPv6UnsupportedCode reports whether a Win32/Winsock error code from
// GetExtendedUdpTable(AF_INET6) genuinely indicates IPv6 is disabled/unsupported
// on the host (rather than transient failure, buffer exhaustion, or permission error).
func isWindowsIPv6UnsupportedCode(code uintptr) bool {
	return code == winErrNotSupported || code == winErrWSAEINVAL || code == winErrWSAEAFNOSUPPORT
}

// nextWindowsUDPTableAllocSize adds 25% + 4 KiB growth headroom above required
// while enforcing maxWindowsUDPTableBytes (64 MiB).
func nextWindowsUDPTableAllocSize(required uint32) (uint32, bool) {
	if required == 0 || uint64(required) > maxWindowsUDPTableBytes {
		return 0, false
	}
	grown := uint64(required) + uint64(required)/4 + 4096
	if grown > maxWindowsUDPTableBytes {
		grown = maxWindowsUDPTableBytes
	}
	return uint32(grown), true
}

// mergeLinuxProcNetUDPTables merges /proc/net/udp and /proc/net/udp6 results
// fail-closed (GS-MED-12): for IPv4 peers, err4 MUST be nil, and err6 MUST be
// either nil or os.ErrNotExist (IPv6 disabled in kernel).
func mergeLinuxProcNetUDPTables(peerIP netip.Addr, readV4, readV6 func() ([]int, error)) ([]int, error) {
	if peerIP.Is4() {
		u4, err4 := readV4()
		if err4 != nil {
			return nil, fmt.Errorf("read /proc/net/udp: %w", err4)
		}
		allUIDs := append([]int(nil), u4...)
		u6, err6 := readV6()
		if err6 != nil {
			if !errors.Is(err6, os.ErrNotExist) {
				return nil, fmt.Errorf("read /proc/net/udp6: %w", err6)
			}
			return allUIDs, nil
		}
		allUIDs = append(allUIDs, u6...)
		return allUIDs, nil
	}
	u6, err6 := readV6()
	if err6 != nil {
		return nil, fmt.Errorf("read /proc/net/udp6: %w", err6)
	}
	return u6, nil
}

// mergeWindowsUDPTables merges IPv4 and IPv6 GetExtendedUdpTable results
// fail-closed (GS-MED-12): for IPv4 peers, any IPv6 table error other than
// genuine IPv6-unsupported or any malformed IPv6 table fails closed.
func mergeWindowsUDPTables(
	peerIP netip.Addr,
	peerPort uint16,
	fetch4, fetch6 func() ([]byte, uintptr, error),
) ([]uint32, error) {
	if peerIP.Is4() {
		buf4, _, err4 := fetch4()
		if err4 != nil {
			return nil, err4
		}
		p4, ok4 := parseWindowsUDP4Table(buf4, peerIP, peerPort)
		if !ok4 {
			return nil, errors.New("malformed Windows IPv4 UDP table")
		}
		all := append([]uint32(nil), p4...)
		buf6, code6, err6 := fetch6()
		if err6 != nil {
			if !isWindowsIPv6UnsupportedCode(code6) {
				return nil, err6
			}
			return all, nil
		}
		p6, ok6 := parseWindowsUDP6Table(buf6, peerIP, peerPort)
		if !ok6 {
			return nil, errors.New("malformed Windows IPv6 UDP table")
		}
		all = append(all, p6...)
		return all, nil
	}
	buf6, _, err6 := fetch6()
	if err6 != nil {
		return nil, err6
	}
	p6, ok6 := parseWindowsUDP6Table(buf6, peerIP, peerPort)
	if !ok6 {
		return nil, errors.New("malformed Windows IPv6 UDP table")
	}
	return p6, nil
}
