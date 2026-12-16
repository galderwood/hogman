//go:build windows

package agent

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetExtendedUdpTable = modIPHlpAPI.NewProc("GetExtendedUdpTable")

const udpTableOwnerPid = 1 // UDP_TABLE_OWNER_PID

// verifySameUserLoopbackUDPPeer verifies via GetExtendedUdpTable
// (UDP_TABLE_OWNER_PID) that every UDP socket matching remoteAddr's port on
// 127.0.0.1 / 0.0.0.0 (and dual-stack :: / ::ffff:127.0.0.1) belongs strictly
// to the current Windows user SID. Fails closed if no socket matches or if any
// co-bound socket belongs to another user or exited/reused PID.
func verifySameUserLoopbackUDPPeer(localAddr, remoteAddr netip.AddrPort) error {
	_, _, peerIP, peerPort, err := parseLoopbackUDPTuple(localAddr, remoteAddr)
	if err != nil {
		return err
	}

	pids, err := lookupWindowsUDPPeerPIDs(peerIP, peerPort)
	if err != nil {
		return err
	}
	if len(pids) == 0 {
		return errors.New("loopback UDP peer not found in Windows UDP table")
	}

	selfPID := os.Getpid()
	var selfUser *windows.Tokenuser
	loadSelfSID := func() (*windows.SID, error) {
		if selfUser != nil {
			return selfUser.User.Sid, nil
		}
		var selfTok windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &selfTok); err != nil {
			return nil, fmt.Errorf("open current process token: %w", err)
		}
		defer selfTok.Close()
		u, err := selfTok.GetTokenUser()
		if err != nil || u == nil || u.User.Sid == nil {
			return nil, fmt.Errorf("read current process user SID: %w", err)
		}
		selfUser = u
		return selfUser.User.Sid, nil
	}

	// Deduplicate PIDs while verifying EVERY distinct PID in the matching set
	// (so multi-user SO_REUSEADDR/SO_REUSEPORT bindings fail closed).
	seen := make(map[uint32]bool, len(pids))
	for _, pid := range pids {
		if pid == 0 {
			return errors.New("loopback UDP peer owned by system idle process")
		}
		if seen[pid] {
			continue
		}
		seen[pid] = true
		if selfPID > 0 && uint64(selfPID) <= math.MaxUint32 && pid == uint32(selfPID) {
			continue
		}
		selfSID, err := loadSelfSID()
		if err != nil {
			return err
		}
		if err := verifyWindowsUDPPeerPID(pid, selfSID, peerIP, peerPort); err != nil {
			return err
		}
	}
	return nil
}

func verifyWindowsUDPPeerPID(pid uint32, selfSID *windows.SID, peerIP netip.Addr, peerPort uint16) error {
	procH, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("open loopback UDP peer process %d: %w", pid, err)
	}
	defer windows.CloseHandle(procH)

	// Guard against PID reuse between GetExtendedUdpTable and OpenProcess.
	const winStillActive = 259 // STILL_ACTIVE
	var exitCode uint32
	if err := windows.GetExitCodeProcess(procH, &exitCode); err != nil || exitCode != winStillActive {
		return errors.New("loopback UDP peer process exited during verification")
	}
	confirmPIDs, err := lookupWindowsUDPPeerPIDs(peerIP, peerPort)
	if err != nil {
		return err
	}
	stillOwns := false
	for _, cp := range confirmPIDs {
		if cp == pid {
			stillOwns = true
			break
		}
	}
	if !stillOwns {
		return errors.New("loopback UDP peer PID changed during verification")
	}

	var peerTok windows.Token
	if err := windows.OpenProcessToken(procH, windows.TOKEN_QUERY, &peerTok); err != nil {
		return fmt.Errorf("open loopback UDP peer token: %w", err)
	}
	defer peerTok.Close()
	peerUser, err := peerTok.GetTokenUser()
	if err != nil || peerUser == nil || peerUser.User.Sid == nil {
		return fmt.Errorf("read loopback UDP peer user SID: %w", err)
	}
	if !peerUser.User.Sid.Equals(selfSID) {
		return errors.New("loopback UDP peer belongs to a different Windows user")
	}
	return nil
}

func fetchExtendedUDPTable(af uint32) ([]byte, uintptr, error) {
	var size uint32
	for attempt := 0; attempt < 4; attempt++ {
		var ptr unsafe.Pointer
		var buf []byte
		if size > 0 {
			if uint64(size) > maxWindowsUDPTableBytes {
				return nil, 0, fmt.Errorf("GetExtendedUdpTable(af=%d): buffer size %d exceeds %d-byte cap", af, size, maxWindowsUDPTableBytes)
			}
			buf = make([]byte, size)
			ptr = unsafe.Pointer(&buf[0])
		}
		ret, _, _ := procGetExtendedUdpTable.Call(
			uintptr(ptr),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE
			uintptr(af),
			uintptr(udpTableOwnerPid),
			0,
		)
		if ret == 0 {
			return buf, 0, nil
		}
		if ret == winErrInsufficientBuffer && size > 0 {
			nextSize, ok := nextWindowsUDPTableAllocSize(size)
			if !ok {
				return nil, ret, fmt.Errorf("GetExtendedUdpTable(af=%d): required buffer size %d exceeds %d-byte cap", af, size, maxWindowsUDPTableBytes)
			}
			size = nextSize
			continue
		}
		return nil, ret, fmt.Errorf("GetExtendedUdpTable(af=%d) failed: error %d", af, ret)
	}
	return nil, 0, fmt.Errorf("GetExtendedUdpTable(af=%d): buffer size did not stabilize", af)
}

func lookupWindowsUDPPeerPIDs(peerIP netip.Addr, peerPort uint16) ([]uint32, error) {
	return mergeWindowsUDPTables(
		peerIP,
		peerPort,
		func() ([]byte, uintptr, error) { return fetchExtendedUDPTable(winAFInet) },
		func() ([]byte, uintptr, error) { return fetchExtendedUDPTable(winAFInet6) },
	)
}
