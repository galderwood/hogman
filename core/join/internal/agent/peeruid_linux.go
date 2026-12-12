//go:build linux

package agent

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
)

func verifySameUserLoopbackTCPPeer(remoteAddr, localAddr net.Addr) error {
	peerIP, peerPort, serverIP, serverPort, err := parseLoopbackTCPTuple(remoteAddr, localAddr)
	if err != nil {
		return err
	}
	// Primary: atomic O(1) kernel NETLINK_SOCK_DIAG exact-4-tuple lookup
	// (avoids /proc/net/tcp seq_file races under concurrent socket churn).
	uid, ok, fallback, err := lookupNetlinkSockDiagPeerUID(peerIP, peerPort, serverIP, serverPort)
	if fallback {
		uid, ok, err = lookupProcNetTCPPeerUID(peerIP, peerPort, serverIP, serverPort)
	}
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("loopback TCP peer not found in kernel socket table")
	}
	if uid != os.Getuid() {
		return fmt.Errorf("loopback TCP peer UID %d does not match agent UID %d", uid, os.Getuid())
	}
	return nil
}

func isNetlinkDiagUnavailable(err error) bool {
	return errors.Is(err, syscall.EPROTONOSUPPORT) ||
		errors.Is(err, syscall.EAFNOSUPPORT) ||
		errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.ENOPROTOOPT)
}

func queryNetlinkInetDiagOnce(fd int, family uint8, seq uint32, peerIP netip.Addr, peerPort uint16, serverIP netip.Addr, serverPort uint16) (uid int, found bool, nlErrno int, err error) {
	req, err := buildInetDiagReqV2(family, seq, peerIP, peerPort, serverIP, serverPort)
	if err != nil {
		return 0, false, 0, err
	}
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return 0, false, 0, err
	}
	var buf [4096]byte
	for {
		n, _, err := syscall.Recvfrom(fd, buf[:], 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, false, 0, err
		}
		return parseInetDiagReply(buf[:n], family, seq, peerIP, peerPort, serverIP, serverPort)
	}
}

func lookupNetlinkSockDiagPeerUID(peerIP netip.Addr, peerPort uint16, serverIP netip.Addr, serverPort uint16) (uid int, ok bool, fallback bool, err error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, linuxNetlinkSockDiag)
	if err != nil {
		if isNetlinkDiagUnavailable(err) {
			return 0, false, true, nil
		}
		return 0, false, false, fmt.Errorf("open NETLINK_SOCK_DIAG socket: %w", err)
	}
	defer syscall.Close(fd)

	tv := syscall.Timeval{Sec: 2}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &tv)

	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		if isNetlinkDiagUnavailable(err) {
			return 0, false, true, nil
		}
		return 0, false, false, fmt.Errorf("bind NETLINK_SOCK_DIAG socket: %w", err)
	}

	if peerIP.Is4() {
		uid, found, nlErr, qerr := queryNetlinkInetDiagOnce(fd, linuxAFInet, 1, peerIP, peerPort, serverIP, serverPort)
		if qerr != nil {
			if isNetlinkDiagUnavailable(qerr) {
				return 0, false, true, nil
			}
			return 0, false, false, qerr
		}
		if found {
			return uid, true, false, nil
		}
		if nlErr != 0 && nlErr != int(syscall.ENOENT) {
			if isNetlinkDiagUnavailable(syscall.Errno(nlErr)) {
				return 0, false, true, nil
			}
			return 0, false, false, fmt.Errorf("NETLINK_SOCK_DIAG error: %w", syscall.Errno(nlErr))
		}
		// Dual-stack IPv6 sockets may hold IPv4-mapped loopback peers (::ffff:127.0.0.1).
		mappedPeer := netip.AddrFrom16(peerIP.As16())
		mappedSrv := netip.AddrFrom16(serverIP.As16())
		uid6, found6, nlErr6, qerr6 := queryNetlinkInetDiagOnce(fd, linuxAFInet6, 2, mappedPeer, peerPort, mappedSrv, serverPort)
		if qerr6 != nil {
			return 0, false, false, qerr6
		}
		if found6 {
			return uid6, true, false, nil
		}
		if nlErr6 != 0 && nlErr6 != int(syscall.ENOENT) && nlErr6 != int(syscall.EAFNOSUPPORT) {
			return 0, false, false, fmt.Errorf("NETLINK_SOCK_DIAG v6 error: %w", syscall.Errno(nlErr6))
		}
		return 0, false, false, nil
	}

	uid, found, nlErr, qerr := queryNetlinkInetDiagOnce(fd, linuxAFInet6, 1, peerIP, peerPort, serverIP, serverPort)
	if qerr != nil {
		if isNetlinkDiagUnavailable(qerr) {
			return 0, false, true, nil
		}
		return 0, false, false, qerr
	}
	if found {
		return uid, true, false, nil
	}
	if nlErr != 0 && nlErr != int(syscall.ENOENT) {
		if isNetlinkDiagUnavailable(syscall.Errno(nlErr)) {
			return 0, false, true, nil
		}
		return 0, false, false, fmt.Errorf("NETLINK_SOCK_DIAG v6 error: %w", syscall.Errno(nlErr))
	}
	return 0, false, false, nil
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
