package agent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/state"
)

func TestVerifySameUserLoopbackUDPPeer_Live(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server udp: %v", err)
	}
	defer srv.Close()
	srvAP := srv.LocalAddr().(*net.UDPAddr).AddrPort()

	// 1. Unconnected client bound specifically to 127.0.0.1:0.
	c1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen c1: %v", err)
	}
	defer c1.Close()
	c1AP := c1.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := verifySameUserLoopbackUDPPeer(srvAP, c1AP); err != nil {
		t.Fatalf("unconnected 127.0.0.1 client rejected: %v", err)
	}

	// 2. Unconnected client bound to 0.0.0.0:0 sending over 127.0.0.1.
	c2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("listen c2: %v", err)
	}
	defer c2.Close()
	c2Port := uint16(c2.LocalAddr().(*net.UDPAddr).Port)
	c2AP := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), c2Port)
	if err := verifySameUserLoopbackUDPPeer(srvAP, c2AP); err != nil {
		t.Fatalf("unconnected 0.0.0.0 client rejected: %v", err)
	}

	// 3. Connected client dialed to server 127.0.0.1:srvPort.
	c3, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial c3: %v", err)
	}
	defer c3.Close()
	c3AP := c3.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := verifySameUserLoopbackUDPPeer(srvAP, c3AP); err != nil {
		t.Fatalf("connected 127.0.0.1 client rejected: %v", err)
	}

	// 4. Closed socket must fail closed (not found in kernel table).
	c4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen c4: %v", err)
	}
	c4AP := c4.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = c4.Close()
	if err := verifySameUserLoopbackUDPPeer(srvAP, c4AP); err == nil {
		t.Fatalf("expected fail-closed error for closed UDP socket %v", c4AP)
	}

	// 5. Non-loopback, self-addressed, invalid port, mismatched family fail closed.
	if err := verifySameUserLoopbackUDPPeer(srvAP, netip.MustParseAddrPort("192.0.2.10:12345")); err == nil {
		t.Fatalf("expected error for non-loopback peer")
	}
	if err := verifySameUserLoopbackUDPPeer(srvAP, srvAP); err == nil {
		t.Fatalf("expected error for self-addressed UDP packet")
	}
	if err := verifySameUserLoopbackUDPPeer(srvAP, netip.MustParseAddrPort("127.0.0.1:0")); err == nil {
		t.Fatalf("expected error for zero remote port")
	}
	if err := verifySameUserLoopbackUDPPeer(srvAP, netip.MustParseAddrPort("[::1]:12345")); err == nil {
		t.Fatalf("expected error for mismatched IP family")
	}
}

func makeDarwinUDPPCBList64(records [][]byte) []byte {
	var out []byte
	head := make([]byte, darwinXInpGenMinLen)
	binary.LittleEndian.PutUint32(head[0:4], darwinXInpGenMinLen)
	out = append(out, head...)
	for _, rec := range records {
		out = append(out, rec...)
	}
	tail := make([]byte, darwinXInpGenMinLen)
	binary.LittleEndian.PutUint32(tail[0:4], darwinXInpGenMinLen)
	out = append(out, tail...)
	return out
}

func makeDarwinUDPPCBRecord(isV6 bool, locIP netip.Addr, locPort uint16, remIP netip.Addr, remPort uint16, uid uint32) []byte {
	rec := make([]byte, darwinXInpCB64MinLen)
	binary.LittleEndian.PutUint32(rec[0:4], darwinXInpCB64MinLen)
	binary.BigEndian.PutUint16(rec[darwinUDPOffInpFPort:darwinUDPOffInpFPort+2], remPort)
	binary.BigEndian.PutUint16(rec[darwinUDPOffInpLPort:darwinUDPOffInpLPort+2], locPort)
	if isV6 {
		rec[darwinUDPOffInpVFlag] = darwinInpIPv6
		l16 := locIP.As16()
		f16 := remIP.As16()
		copy(rec[darwinUDPOffInpLAddr6:darwinUDPOffInpLAddr6+16], l16[:])
		copy(rec[darwinUDPOffInpFAddr6:darwinUDPOffInpFAddr6+16], f16[:])
	} else {
		rec[darwinUDPOffInpVFlag] = darwinInpIPv4
		l4 := locIP.As4()
		f4 := remIP.As4()
		copy(rec[darwinUDPOffInpLAddr4:darwinUDPOffInpLAddr4+4], l4[:])
		copy(rec[darwinUDPOffInpFAddr4:darwinUDPOffInpFAddr4+4], f4[:])
	}
	binary.LittleEndian.PutUint32(rec[darwinUDPOffSoUID:darwinUDPOffSoUID+4], uid)
	return rec
}

func TestParseDarwinUDPPCBList64(t *testing.T) {
	srvIP := netip.MustParseAddr("127.0.0.1")
	peerIP := netip.MustParseAddr("127.0.0.1")
	zero4 := netip.MustParseAddr("0.0.0.0")
	zero6 := netip.MustParseAddr("::")

	// Unconnected 0.0.0.0 match + connected-elsewhere non-match.
	buf := makeDarwinUDPPCBList64([][]byte{
		makeDarwinUDPPCBRecord(false, zero4, 55001, zero4, 0, 501),
		makeDarwinUDPPCBRecord(false, peerIP, 55001, netip.MustParseAddr("127.0.0.1"), 9999, 999),
	})
	uids, ok := parseDarwinUDPPCBList64(buf, srvIP, 25565, peerIP, 55001)
	if !ok || len(uids) != 1 || uids[0] != 501 {
		t.Fatalf("got uids=%v ok=%v, want [501] true", uids, ok)
	}

	// Dual-stack IPv6 :: match.
	bufV6 := makeDarwinUDPPCBList64([][]byte{
		makeDarwinUDPPCBRecord(true, zero6, 55002, zero6, 0, 501),
	})
	uids, ok = parseDarwinUDPPCBList64(bufV6, srvIP, 25565, peerIP, 55002)
	if !ok || len(uids) != 1 || uids[0] != 501 {
		t.Fatalf("dual-stack IPv6 :: got uids=%v ok=%v, want [501] true", uids, ok)
	}

	// Multi-UID SO_REUSEPORT must return BOTH UIDs so caller fails closed.
	bufReuse := makeDarwinUDPPCBList64([][]byte{
		makeDarwinUDPPCBRecord(false, peerIP, 55003, zero4, 0, 501),
		makeDarwinUDPPCBRecord(false, zero4, 55003, zero4, 0, 502),
	})
	uids, ok = parseDarwinUDPPCBList64(bufReuse, srvIP, 25565, peerIP, 55003)
	if !ok || len(uids) != 2 {
		t.Fatalf("SO_REUSEPORT got uids=%v ok=%v, want 2 uids", uids, ok)
	}
	intUIDs := []int{int(uids[0]), int(uids[1])}
	if err := verifyMatchingUIDs(intUIDs, 501); err == nil {
		t.Fatalf("expected multi-UID SO_REUSEPORT to fail closed")
	}

	// Truncated buffer fails closed.
	if _, ok := parseDarwinUDPPCBList64(buf[:10], srvIP, 25565, peerIP, 55001); ok {
		t.Fatalf("expected truncated buffer to fail")
	}

	// GS-LOW-08: Buffer with valid header + PCB record but MISSING trailing xinpgen
	// terminator MUST fail closed (nil, false).
	noTail := buf[:len(buf)-darwinXInpGenMinLen]
	if _, ok := parseDarwinUDPPCBList64(noTail, srvIP, 25565, peerIP, 55001); ok {
		t.Fatalf("expected Darwin pcblist64 missing trailing xinpgen terminator to fail closed")
	}
}

func TestMergeLinuxProcNetUDPTables_Med12(t *testing.T) {
	t.Parallel()
	peer4 := netip.MustParseAddr("127.0.0.1")

	// Non-ENOENT error on /proc/net/udp6 MUST fail closed even when /proc/net/udp succeeded.
	if _, err := mergeLinuxProcNetUDPTables(
		peer4,
		func() ([]int, error) { return []int{1000}, nil },
		func() ([]int, error) { return nil, os.ErrPermission },
	); err == nil {
		t.Fatalf("expected non-ENOENT /proc/net/udp6 error to fail closed")
	}

	// Genuine ENOENT on /proc/net/udp6 (IPv6 disabled) succeeds with IPv4 UIDs.
	uids, err := mergeLinuxProcNetUDPTables(
		peer4,
		func() ([]int, error) { return []int{1000}, nil },
		func() ([]int, error) { return nil, os.ErrNotExist },
	)
	if err != nil || len(uids) != 1 || uids[0] != 1000 {
		t.Fatalf("ENOENT /proc/net/udp6 = (%v, %v), want ([1000], nil)", uids, err)
	}

	// Error on /proc/net/udp for IPv4 peer MUST fail closed even when /proc/net/udp6 succeeds!
	if _, err := mergeLinuxProcNetUDPTables(
		peer4,
		func() ([]int, error) { return nil, errors.New("io error") },
		func() ([]int, error) { return []int{1000}, nil },
	); err == nil {
		t.Fatalf("expected /proc/net/udp error for IPv4 peer to fail closed")
	}
}

func TestMergeWindowsUDPTablesAndHeadroom_Med12(t *testing.T) {
	t.Parallel()
	peer4 := netip.MustParseAddr("127.0.0.1")
	validV4 := makeWinUDP4Table([]struct {
		ip   [4]byte
		port uint16
		pid  uint32
	}{{ip: [4]byte{127, 0, 0, 1}, port: 51234, pid: 4242}})

	// Non-unsupported IPv6 error code (e.g. ERROR_ACCESS_DENIED=5) MUST fail closed.
	if _, err := mergeWindowsUDPTables(
		peer4, 51234,
		func() ([]byte, uintptr, error) { return validV4, 0, nil },
		func() ([]byte, uintptr, error) { return nil, 5, errors.New("access denied") },
	); err == nil {
		t.Fatalf("expected non-unsupported Windows IPv6 error to fail closed")
	}

	// Malformed IPv6 buffer (ok6 == false) MUST fail closed.
	if _, err := mergeWindowsUDPTables(
		peer4, 51234,
		func() ([]byte, uintptr, error) { return validV4, 0, nil },
		func() ([]byte, uintptr, error) { return []byte{0x01, 0x00, 0x00, 0x00}, 0, nil },
	); err == nil {
		t.Fatalf("expected malformed Windows IPv6 UDP table to fail closed")
	}

	// Genuine IPv6-unsupported codes succeed with IPv4 PIDs.
	for _, code := range []uintptr{winErrNotSupported, winErrWSAEINVAL, winErrWSAEAFNOSUPPORT} {
		pids, err := mergeWindowsUDPTables(
			peer4, 51234,
			func() ([]byte, uintptr, error) { return validV4, 0, nil },
			func() ([]byte, uintptr, error) { return nil, code, errors.New("ipv6 unsupported") },
		)
		if err != nil || len(pids) != 1 || pids[0] != 4242 {
			t.Fatalf("unsupported code %d = (%v, %v), want ([4242], nil)", code, pids, err)
		}
	}

	// Buffer headroom adds 25% + 4096 and caps at 64 MiB.
	if got, ok := nextWindowsUDPTableAllocSize(1024); !ok || got != 1024+256+4096 {
		t.Fatalf("nextWindowsUDPTableAllocSize(1024) = (%d, %v), want (%d, true)", got, ok, 1024+256+4096)
	}
	if got, ok := nextWindowsUDPTableAllocSize(maxWindowsUDPTableBytes - 100); !ok || got != maxWindowsUDPTableBytes {
		t.Fatalf("nextWindowsUDPTableAllocSize(near cap) = (%d, %v), want (%d, true)", got, ok, maxWindowsUDPTableBytes)
	}
	if _, ok := nextWindowsUDPTableAllocSize(maxWindowsUDPTableBytes + 1); ok {
		t.Fatalf("expected required size > 64 MiB to fail closed")
	}
}

func formatProcNetUDPIPv4(ip netip.Addr, port uint16) string {
	b := ip.As4()
	v := binary.NativeEndian.Uint32(b[:])
	return fmt.Sprintf("%08X:%04X", v, port)
}

func TestParseProcNetUDPPeerUIDs(t *testing.T) {
	srvIP := netip.MustParseAddr("127.0.0.1")
	peerIP := netip.MustParseAddr("127.0.0.1")
	zero4 := netip.MustParseAddr("0.0.0.0")

	table := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops",
		fmt.Sprintf("   0: %s %s 07 00000000:00000000 00:00000000 00000000  1000        0 12345 2 0 0",
			formatProcNetUDPIPv4(zero4, 41234), formatProcNetUDPIPv4(zero4, 0)),
		fmt.Sprintf("   1: %s %s 01 00000000:00000000 00:00000000 00000000  2000        0 12346 2 0 0",
			formatProcNetUDPIPv4(peerIP, 41234), formatProcNetUDPIPv4(srvIP, 9999)), // connected to different port
	}, "\n")
	uids, ok := parseProcNetUDPPeerUIDs(strings.NewReader(table), false, srvIP, 25565, peerIP, 41234)
	if !ok || len(uids) != 1 || uids[0] != 1000 {
		t.Fatalf("got uids=%v ok=%v, want [1000] true", uids, ok)
	}
	if err := verifyMatchingUIDs(uids, 1000); err != nil {
		t.Fatalf("verifyMatchingUIDs(1000) failed: %v", err)
	}

	// Multi-UID SO_REUSEPORT on same port fails closed.
	reuseTable := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops",
		fmt.Sprintf("   0: %s %s 07 00000000:00000000 00:00000000 00000000  1000        0 12345 2 0 0",
			formatProcNetUDPIPv4(peerIP, 41235), formatProcNetUDPIPv4(zero4, 0)),
		fmt.Sprintf("   1: %s %s 07 00000000:00000000 00:00000000 00000000  1001        0 12346 2 0 0",
			formatProcNetUDPIPv4(zero4, 41235), formatProcNetUDPIPv4(zero4, 0)),
	}, "\n")
	uids, ok = parseProcNetUDPPeerUIDs(strings.NewReader(reuseTable), false, srvIP, 25565, peerIP, 41235)
	if !ok || len(uids) != 2 {
		t.Fatalf("SO_REUSEPORT got uids=%v ok=%v, want 2 uids", uids, ok)
	}
	if err := verifyMatchingUIDs(uids, 1000); err == nil {
		t.Fatalf("expected multi-UID SO_REUSEPORT to fail closed")
	}

	// Missing socket fails closed.
	if err := verifyMatchingUIDs(nil, 1000); err == nil {
		t.Fatalf("expected empty UIDs to fail closed")
	}
}

func makeWinUDP4Table(rows []struct {
	ip   [4]byte
	port uint16
	pid  uint32
}) []byte {
	buf := make([]byte, 4+len(rows)*winUDP4RowSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(rows)))
	for i, r := range rows {
		off := 4 + i*winUDP4RowSize
		copy(buf[off:off+4], r.ip[:])
		var pb [4]byte
		binary.BigEndian.PutUint16(pb[0:2], r.port)
		binary.LittleEndian.PutUint32(buf[off+4:off+8], binary.LittleEndian.Uint32(pb[:]))
		binary.LittleEndian.PutUint32(buf[off+8:off+12], r.pid)
	}
	return buf
}

func TestParseWindowsUDPTable(t *testing.T) {
	peerIP := netip.MustParseAddr("127.0.0.1")
	buf := makeWinUDP4Table([]struct {
		ip   [4]byte
		port uint16
		pid  uint32
	}{
		{ip: [4]byte{127, 0, 0, 1}, port: 51234, pid: 4242},
		{ip: [4]byte{0, 0, 0, 0}, port: 51234, pid: 9999},
		{ip: [4]byte{192, 0, 2, 5}, port: 51234, pid: 7777}, // non-loopback non-wildcard ignored
	})
	pids, ok := parseWindowsUDP4Table(buf, peerIP, 51234)
	if !ok || len(pids) != 2 || pids[0] != 4242 || pids[1] != 9999 {
		t.Fatalf("got pids=%v ok=%v, want [4242 9999] true", pids, ok)
	}

	// Truncated buffer fails closed.
	if _, ok := parseWindowsUDP4Table(buf[:6], peerIP, 51234); ok {
		t.Fatalf("expected truncated Windows UDP4 table to fail")
	}

	// Dual-stack IPv6 :: matches IPv4 peerIP.
	buf6 := make([]byte, 4+winUDP6RowSize)
	binary.LittleEndian.PutUint32(buf6[0:4], 1)
	var pb [4]byte
	binary.BigEndian.PutUint16(pb[0:2], 51235)
	binary.LittleEndian.PutUint32(buf6[4+20:4+24], binary.LittleEndian.Uint32(pb[:]))
	binary.LittleEndian.PutUint32(buf6[4+24:4+28], 8888)
	pids6, ok6 := parseWindowsUDP6Table(buf6, peerIP, 51235)
	if !ok6 || len(pids6) != 1 || pids6[0] != 8888 {
		t.Fatalf("got pids6=%v ok6=%v, want [8888] true", pids6, ok6)
	}
}

func TestPickLocalAddrSkipsReservedGamePorts(t *testing.T) {
	for i := 0; i < 64; i++ {
		addr, err := PickLocalAddr("example.hogman")
		if err != nil {
			t.Fatalf("PickLocalAddr: %v", err)
		}
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			t.Fatalf("invalid addr %q: %v", addr, err)
		}
		if state.IsReservedGamePort(int(ap.Port())) {
			t.Fatalf("PickLocalAddr returned reserved game port %d", ap.Port())
		}
	}
}
