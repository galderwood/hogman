//go:build windows

package agent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIPHlpAPI             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIPHlpAPI.NewProc("GetExtendedTcpTable")
)

const (
	winAFInet                = 2
	winAFInet6               = 23
	tcpTableOwnerPidConns    = 4 // TCP_TABLE_OWNER_PID_CONNECTIONS
	mibTCPStateEstab         = 5 // MIB_TCP_STATE_ESTAB
	winErrInsufficientBuffer = uintptr(windows.ERROR_INSUFFICIENT_BUFFER)
	winTCP4RowSize           = 24
	winTCP6RowSize           = 56
)

func ntohs16(v uint32) uint16 {
	u := uint16(v)
	return (u&0xff)<<8 | (u>>8)&0xff
}

func verifySameUserLoopbackTCPPeer(remoteAddr, localAddr net.Addr) error {
	peerIP, peerPort, serverIP, serverPort, err := parseLoopbackTCPTuple(remoteAddr, localAddr)
	if err != nil {
		return err
	}

	pid, ok, err := lookupWindowsTCPPeerPID(peerIP, peerPort, serverIP, serverPort)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("loopback TCP peer not found in Windows TCP table")
	}
	if pid == 0 {
		return errors.New("loopback TCP peer owned by system idle process")
	}
	if selfPID := os.Getpid(); selfPID > 0 && uint64(selfPID) <= math.MaxUint32 && pid == uint32(selfPID) {
		return nil
	}

	var selfTok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &selfTok); err != nil {
		return fmt.Errorf("open current process token: %w", err)
	}
	defer selfTok.Close()
	selfUser, err := selfTok.GetTokenUser()
	if err != nil || selfUser == nil || selfUser.User.Sid == nil {
		return fmt.Errorf("read current process user SID: %w", err)
	}

	procH, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("open loopback peer process %d: %w", pid, err)
	}
	defer windows.CloseHandle(procH)

	// Guard against PID reuse between GetExtendedTcpTable and OpenProcess:
	// while procH is open Windows cannot recycle pid, so confirming the process
	// is still running AND re-verifying the exact 4-tuple still maps to pid
	// proves procH is the live process owning this TCP connection.
	const winStillActive = 259 // STILL_ACTIVE
	var exitCode uint32
	if err := windows.GetExitCodeProcess(procH, &exitCode); err != nil || exitCode != winStillActive {
		return errors.New("loopback TCP peer process exited during verification")
	}
	pidConfirm, okConfirm, errConfirm := lookupWindowsTCPPeerPID(peerIP, peerPort, serverIP, serverPort)
	if errConfirm != nil || !okConfirm || pidConfirm != pid {
		return errors.New("loopback TCP peer PID changed during verification")
	}

	var peerTok windows.Token
	if err := windows.OpenProcessToken(procH, windows.TOKEN_QUERY, &peerTok); err != nil {
		return fmt.Errorf("open loopback peer token: %w", err)
	}
	defer peerTok.Close()
	peerUser, err := peerTok.GetTokenUser()
	if err != nil || peerUser == nil || peerUser.User.Sid == nil {
		return fmt.Errorf("read loopback peer user SID: %w", err)
	}
	if !peerUser.User.Sid.Equals(selfUser.User.Sid) {
		return errors.New("loopback TCP peer belongs to a different Windows user")
	}
	return nil
}

func fetchExtendedTCPTable(af uint32) ([]byte, error) {
	var size uint32
	for attempt := 0; attempt < 4; attempt++ {
		var ptr unsafe.Pointer
		var buf []byte
		if size > 0 {
			buf = make([]byte, size)
			ptr = unsafe.Pointer(&buf[0])
		}
		ret, _, _ := procGetExtendedTcpTable.Call(
			uintptr(ptr),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE
			uintptr(af),
			uintptr(tcpTableOwnerPidConns),
			0,
		)
		if ret == 0 {
			return buf, nil
		}
		if ret == winErrInsufficientBuffer && size > 0 {
			continue
		}
		return nil, fmt.Errorf("GetExtendedTcpTable(af=%d) failed: error %d", af, ret)
	}
	return nil, fmt.Errorf("GetExtendedTcpTable(af=%d): buffer size did not stabilize", af)
}

func lookupWindowsTCPPeerPID(peerIP netip.Addr, peerPort uint16, serverIP netip.Addr, serverPort uint16) (uint32, bool, error) {
	if peerIP.Is4() {
		buf, err := fetchExtendedTCPTable(winAFInet)
		if err != nil {
			return 0, false, err
		}
		if pid, ok := matchWindowsTCP4Table(buf, peerIP, peerPort, serverIP, serverPort); ok {
			return pid, true, nil
		}
		// Check dual-stack IPv6 table for IPv4-mapped entries as fallback.
		if buf6, err6 := fetchExtendedTCPTable(winAFInet6); err6 == nil {
			if pid, ok := matchWindowsTCP6Table(buf6, peerIP, peerPort, serverIP, serverPort); ok {
				return pid, true, nil
			}
		}
		return 0, false, nil
	}
	buf, err := fetchExtendedTCPTable(winAFInet6)
	if err != nil {
		return 0, false, err
	}
	pid, ok := matchWindowsTCP6Table(buf, peerIP, peerPort, serverIP, serverPort)
	return pid, ok, nil
}

func matchWindowsTCP4Table(buf []byte, peerIP netip.Addr, peerPort uint16, serverIP netip.Addr, serverPort uint16) (uint32, bool) {
	if len(buf) < 4 {
		return 0, false
	}
	rawN := binary.LittleEndian.Uint32(buf[0:4])
	maxRows := (len(buf) - 4) / winTCP4RowSize
	if rawN == 0 || uint64(rawN) > uint64(maxRows) {
		return 0, false
	}
	n := int(rawN)
	var (
		matchedPID uint32
		matches    int
	)
	for i := 0; i < n; i++ {
		off := 4 + i*winTCP4RowSize
		st := binary.LittleEndian.Uint32(buf[off : off+4])
		if st != mibTCPStateEstab {
			continue
		}
		var locBytes, remBytes [4]byte
		copy(locBytes[:], buf[off+4:off+8])
		locPort := ntohs16(binary.LittleEndian.Uint32(buf[off+8 : off+12]))
		if locPort != peerPort || netip.AddrFrom4(locBytes) != peerIP {
			continue
		}
		copy(remBytes[:], buf[off+12:off+16])
		remPort := ntohs16(binary.LittleEndian.Uint32(buf[off+16 : off+20]))
		if remPort != serverPort || netip.AddrFrom4(remBytes) != serverIP {
			continue
		}
		matches++
		if matches > 1 {
			return 0, false
		}
		matchedPID = binary.LittleEndian.Uint32(buf[off+20 : off+24])
	}
	if matches != 1 {
		return 0, false
	}
	return matchedPID, true
}

func matchWindowsTCP6Table(buf []byte, peerIP netip.Addr, peerPort uint16, serverIP netip.Addr, serverPort uint16) (uint32, bool) {
	if len(buf) < 4 {
		return 0, false
	}
	rawN := binary.LittleEndian.Uint32(buf[0:4])
	maxRows := (len(buf) - 4) / winTCP6RowSize
	if rawN == 0 || uint64(rawN) > uint64(maxRows) {
		return 0, false
	}
	n := int(rawN)
	var (
		matchedPID uint32
		matches    int
	)
	for i := 0; i < n; i++ {
		off := 4 + i*winTCP6RowSize
		st := binary.LittleEndian.Uint32(buf[off+48 : off+52])
		if st != mibTCPStateEstab {
			continue
		}
		var locBytes, remBytes [16]byte
		copy(locBytes[:], buf[off:off+16])
		locPort := ntohs16(binary.LittleEndian.Uint32(buf[off+20 : off+24]))
		if locPort != peerPort || netip.AddrFrom16(locBytes).Unmap() != peerIP {
			continue
		}
		copy(remBytes[:], buf[off+24:off+40])
		remPort := ntohs16(binary.LittleEndian.Uint32(buf[off+44 : off+48]))
		if remPort != serverPort || netip.AddrFrom16(remBytes).Unmap() != serverIP {
			continue
		}
		matches++
		if matches > 1 {
			return 0, false
		}
		matchedPID = binary.LittleEndian.Uint32(buf[off+52 : off+56])
	}
	if matches != 1 {
		return 0, false
	}
	return matchedPID, true
}
