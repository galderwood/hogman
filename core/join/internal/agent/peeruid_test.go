package agent

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestPeerUIDSameUserLoopback(t *testing.T) {
	t.Parallel()

	t.Run("ipv4-real-loopback-same-user-passes", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tcp4: %v", err)
		}
		defer ln.Close()

		acceptCh := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				acceptCh <- c
			}
		}()

		cli, err := net.DialTimeout("tcp4", ln.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial tcp4: %v", err)
		}
		defer cli.Close()

		var srv net.Conn
		select {
		case srv = <-acceptCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for Accept")
		}
		defer srv.Close()

		if err := verifySameUserLoopbackTCPPeer(srv.RemoteAddr(), srv.LocalAddr()); err != nil {
			t.Fatalf("verifySameUserLoopbackTCPPeer failed for same-process IPv4 loopback conn (%s -> %s): %v",
				srv.RemoteAddr(), srv.LocalAddr(), err)
		}

		// Reversed tuple (server as peer, client as server) must fail if we pass
		// a non-existent remote port.
		bogusRemote := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1}
		if err := verifySameUserLoopbackTCPPeer(bogusRemote, srv.LocalAddr()); err == nil {
			t.Fatal("expected verifySameUserLoopbackTCPPeer to fail for non-existent peer port")
		}
	})

	t.Run("ipv6-real-loopback-same-user-passes", func(t *testing.T) {
		ln, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		defer ln.Close()

		acceptCh := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				acceptCh <- c
			}
		}()

		cli, err := net.DialTimeout("tcp6", ln.Addr().String(), 3*time.Second)
		if err != nil {
			t.Skipf("IPv6 loopback dial unavailable: %v", err)
		}
		defer cli.Close()

		var srv net.Conn
		select {
		case srv = <-acceptCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for IPv6 Accept")
		}
		defer srv.Close()

		if err := verifySameUserLoopbackTCPPeer(srv.RemoteAddr(), srv.LocalAddr()); err != nil {
			t.Fatalf("verifySameUserLoopbackTCPPeer failed for same-process IPv6 loopback conn (%s -> %s): %v",
				srv.RemoteAddr(), srv.LocalAddr(), err)
		}
	})

	t.Run("rejects-invalid-and-non-loopback-endpoints", func(t *testing.T) {
		loop4 := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 17000}
		loop6 := &net.TCPAddr{IP: net.ParseIP("::1"), Port: 17000}
		nonLoop := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 54321}
		zeroPort := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0}

		for _, tc := range []struct {
			name   string
			remote net.Addr
			local  net.Addr
		}{
			{"nil-remote", nil, loop4},
			{"nil-local", loop4, nil},
			{"non-loopback-remote", nonLoop, loop4},
			{"non-loopback-local", loop4, nonLoop},
			{"zero-port", zeroPort, loop4},
			{"family-mismatch", loop4, loop6},
		} {
			if err := verifySameUserLoopbackTCPPeer(tc.remote, tc.local); err == nil {
				t.Errorf("%s: expected error, got nil", tc.name)
			}
		}
	})
}

func formatProcNetIPv4(ip [4]byte) string {
	return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(ip[:]))
}

func formatProcNetIPv6(ip [16]byte) string {
	var b strings.Builder
	for i := 0; i < 4; i++ {
		fmt.Fprintf(&b, "%08X", binary.NativeEndian.Uint32(ip[i*4:(i+1)*4]))
	}
	return b.String()
}

func TestPeerUIDParsers(t *testing.T) {
	t.Parallel()

	t.Run("linux-proc-net-tcp-ipv4", func(t *testing.T) {
		loopHex := formatProcNetIPv4([4]byte{127, 0, 0, 1})
		peerIP := netip.MustParseAddr("127.0.0.1")
		// Client port 50000 (0xC350), Server port 17000 (0x4268).
		// Line 0 is the server's own socket (reversed 4-tuple, UID 1000).
		// Line 1 is a LISTEN socket (state 0A).
		// Line 2 is the client's socket (UID 2000).
		sample := strings.Join([]string{
			"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
			fmt.Sprintf("   0: %s:4268 %s:C350 01 00000000:00000000 00:00000000 00000000  1000        0 111", loopHex, loopHex),
			fmt.Sprintf("   1: %s:C350 %s:4268 0A 00000000:00000000 00:00000000 00000000  1000        0 112", loopHex, loopHex),
			fmt.Sprintf("   2: %s:C350 %s:4268 01 00000000:00000000 00:00000000 00000000  2000        0 113", loopHex, loopHex),
		}, "\n")
		uid, ok := parseProcNetTCPPeerUID(strings.NewReader(sample), false, peerIP, 50000, peerIP, 17000)
		if !ok || uid != 2000 {
			t.Fatalf("parseProcNetTCPPeerUID(v4) = (%d, %v), want (2000, true)", uid, ok)
		}
	})

	t.Run("linux-proc-net-tcp6-ipv6-and-mapped-v4", func(t *testing.T) {
		v6Loop := [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
		v6Hex := formatProcNetIPv6(v6Loop)
		mappedV4 := [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}
		mappedHex := formatProcNetIPv6(mappedV4)

		sample := strings.Join([]string{
			"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
			fmt.Sprintf("   0: %s:C350 %s:4268 01 00000000:00000000 00:00000000 00000000   501        0 201", v6Hex, v6Hex),
			fmt.Sprintf("   1: %s:C351 %s:4268 01 00000000:00000000 00:00000000 00000000   502        0 202", mappedHex, mappedHex),
		}, "\n")

		uid, ok := parseProcNetTCPPeerUID(strings.NewReader(sample), true, netip.MustParseAddr("::1"), 50000, netip.MustParseAddr("::1"), 17000)
		if !ok || uid != 501 {
			t.Fatalf("parseProcNetTCPPeerUID(v6) = (%d, %v), want (501, true)", uid, ok)
		}
		uid4, ok4 := parseProcNetTCPPeerUID(strings.NewReader(sample), true, netip.MustParseAddr("127.0.0.1"), 50001, netip.MustParseAddr("127.0.0.1"), 17000)
		if !ok4 || uid4 != 502 {
			t.Fatalf("parseProcNetTCPPeerUID(v4-mapped) = (%d, %v), want (502, true)", uid4, ok4)
		}
	})

	t.Run("darwin-lsof-output-matching", func(t *testing.T) {
		// Agent (UID 501) only holds the reversed server->client tuple; attacker (UID 502) holds client->server.
		crossUser := []byte(strings.Join([]string{
			"p100",
			"u501",
			"f5",
			"n127.0.0.1:17000->127.0.0.1:50000",
			"p200",
			"u502",
			"f6",
			"n127.0.0.1:50000->127.0.0.1:17000",
		}, "\n"))
		if matchLsofEstablishedPeer(crossUser, 501, "127.0.0.1:50000", "127.0.0.1:17000") {
			t.Fatal("matchLsofEstablishedPeer matched cross-user or reversed 4-tuple")
		}

		// Same user (UID 501) holding exact IPv4 and IPv6 client->server tuples.
		sameUser := []byte(strings.Join([]string{
			"p100",
			"u501",
			"f5",
			"n127.0.0.1:50000->127.0.0.1:17000",
			"f6",
			"n[::1]:50001->[::1]:17000",
		}, "\n"))
		if !matchLsofEstablishedPeer(sameUser, 501, "127.0.0.1:50000", "127.0.0.1:17000") {
			t.Fatal("matchLsofEstablishedPeer failed to match valid IPv4 same-user tuple")
		}
		if !matchLsofEstablishedPeer(sameUser, 501, "[::1]:50001", "[::1]:17000") {
			t.Fatal("matchLsofEstablishedPeer failed to match valid IPv6 same-user tuple")
		}
		// Ensure pid reset clears prior UID.
		missingUID := []byte(strings.Join([]string{
			"p100",
			"u501",
			"p101",
			"n127.0.0.1:50000->127.0.0.1:17000",
		}, "\n"))
		if matchLsofEstablishedPeer(missingUID, 501, "127.0.0.1:50000", "127.0.0.1:17000") {
			t.Fatal("matchLsofEstablishedPeer carried over UID across process boundaries")
		}
	})

	t.Run("linux-proc-net-tcp-same-inode-dup-vs-conflict", func(t *testing.T) {
		loopHex := formatProcNetIPv4([4]byte{127, 0, 0, 1})
		peerIP := netip.MustParseAddr("127.0.0.1")
		// seq_file duplicate of identical socket (same inode + same UID) succeeds.
		dupSame := strings.Join([]string{
			"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
			fmt.Sprintf("   0: %s:C350 %s:4268 01 00000000:00000000 00:00000000 00000000  1000        0 999", loopHex, loopHex),
			fmt.Sprintf("   1: %s:C350 %s:4268 01 00000000:00000000 00:00000000 00000000  1000        0 999", loopHex, loopHex),
		}, "\n")
		if uid, ok := parseProcNetTCPPeerUID(strings.NewReader(dupSame), false, peerIP, 50000, peerIP, 17000); !ok || uid != 1000 {
			t.Fatalf("same-inode dup = (%d, %v), want (1000, true)", uid, ok)
		}
		// Conflicting UID or distinct inode MUST fail closed.
		conflictUID := strings.Join([]string{
			"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
			fmt.Sprintf("   0: %s:C350 %s:4268 01 00000000:00000000 00:00000000 00000000  1000        0 999", loopHex, loopHex),
			fmt.Sprintf("   1: %s:C350 %s:4268 01 00000000:00000000 00:00000000 00000000  2000        0 999", loopHex, loopHex),
		}, "\n")
		if _, ok := parseProcNetTCPPeerUID(strings.NewReader(conflictUID), false, peerIP, 50000, peerIP, 17000); ok {
			t.Fatal("conflicting UIDs must fail closed")
		}
		conflictInode := strings.Join([]string{
			"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
			fmt.Sprintf("   0: %s:C350 %s:4268 01 00000000:00000000 00:00000000 00000000  1000        0 999", loopHex, loopHex),
			fmt.Sprintf("   1: %s:C350 %s:4268 01 00000000:00000000 00:00000000 00000000  1000        0 1000", loopHex, loopHex),
		}, "\n")
		if _, ok := parseProcNetTCPPeerUID(strings.NewReader(conflictInode), false, peerIP, 50000, peerIP, 17000); ok {
			t.Fatal("distinct inodes must fail closed")
		}
	})

	t.Run("linux-netlink-inet-diag-encode-decode", func(t *testing.T) {
		p4 := netip.MustParseAddr("127.0.0.1")
		req, err := buildInetDiagReqV2(linuxAFInet, 7, p4, 50000, p4, 17000)
		if err != nil || len(req) != linuxNLMsgHdrLen+linuxInetDiagReqV2Len {
			t.Fatalf("buildInetDiagReqV2 = len %d err %v", len(req), err)
		}
		if gotPort := binary.BigEndian.Uint16(req[linuxNLMsgHdrLen+8 : linuxNLMsgHdrLen+10]); gotPort != 50000 {
			t.Fatalf("sport = %d, want 50000", gotPort)
		}
		if gotDport := binary.BigEndian.Uint16(req[linuxNLMsgHdrLen+10 : linuxNLMsgHdrLen+12]); gotDport != 17000 {
			t.Fatalf("dport = %d, want 17000", gotDport)
		}

		// Craft valid SOCK_DIAG_BY_FAMILY reply matching (127.0.0.1:50000 -> 127.0.0.1:17000), UID 1001.
		reply := make([]byte, linuxNLMsgHdrLen+linuxInetDiagMsgLen)
		binary.NativeEndian.PutUint32(reply[0:4], uint32(len(reply)))
		binary.NativeEndian.PutUint16(reply[4:6], linuxSockDiagByFamily)
		binary.NativeEndian.PutUint32(reply[8:12], 7)
		msg := reply[linuxNLMsgHdrLen:]
		msg[0] = linuxAFInet
		msg[1] = linuxTCPEstablished
		binary.BigEndian.PutUint16(msg[4:6], 50000)
		binary.BigEndian.PutUint16(msg[6:8], 17000)
		copy(msg[8:12], []byte{127, 0, 0, 1})
		copy(msg[24:28], []byte{127, 0, 0, 1})
		binary.NativeEndian.PutUint32(msg[64:68], 1001)

		uid, found, nlErr, err := parseInetDiagReply(reply, linuxAFInet, 7, p4, 50000, p4, 17000)
		if err != nil || !found || nlErr != 0 || uid != 1001 {
			t.Fatalf("parseInetDiagReply(valid) = (%d, %v, %d, %v), want (1001, true, 0, nil)", uid, found, nlErr, err)
		}

		// Reversed 4-tuple MUST NOT match!
		if _, foundRev, _, errRev := parseInetDiagReply(reply, linuxAFInet, 7, p4, 17000, p4, 50000); errRev != nil || foundRev {
			t.Fatalf("reversed tuple should not match: found=%v err=%v", foundRev, errRev)
		}

		// Wrong sequence number MUST error.
		if _, _, _, errSeq := parseInetDiagReply(reply, linuxAFInet, 99, p4, 50000, p4, 17000); errSeq == nil {
			t.Fatal("wrong sequence number should error")
		}

		// NLMSG_ERROR with -ENOENT (-2) returns found=false, nlErrno=2, err=nil.
		errReply := make([]byte, linuxNLMsgHdrLen+4)
		binary.NativeEndian.PutUint32(errReply[0:4], uint32(len(errReply)))
		binary.NativeEndian.PutUint16(errReply[4:6], linuxNLMsgError)
		binary.NativeEndian.PutUint32(errReply[8:12], 7)
		negTwo := int32(-2)
		binary.NativeEndian.PutUint32(errReply[16:20], uint32(negTwo))
		_, foundErr, code, perr := parseInetDiagReply(errReply, linuxAFInet, 7, p4, 50000, p4, 17000)
		if perr != nil || foundErr || code != 2 {
			t.Fatalf("NLMSG_ERROR(-2) = (found=%v, code=%d, err=%v), want (false, 2, nil)", foundErr, code, perr)
		}
	})
}
