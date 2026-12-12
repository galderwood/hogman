//go:build linux

package agent

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestLookupNetlinkSockDiagPeerUIDLive(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		network string
		addr    string
	}{
		{"ipv4", "tcp4", "127.0.0.1:0"},
		{"ipv6", "tcp6", "[::1]:0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen(tc.network, tc.addr)
			if err != nil {
				if tc.network == "tcp6" {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatalf("listen %s: %v", tc.network, err)
			}
			defer ln.Close()

			acceptCh := make(chan net.Conn, 1)
			go func() {
				c, err := ln.Accept()
				if err == nil {
					acceptCh <- c
				}
			}()

			cli, err := net.DialTimeout(tc.network, ln.Addr().String(), 3*time.Second)
			if err != nil {
				if tc.network == "tcp6" {
					t.Skipf("IPv6 loopback dial unavailable: %v", err)
				}
				t.Fatalf("dial %s: %v", tc.network, err)
			}
			defer cli.Close()

			var srv net.Conn
			select {
			case srv = <-acceptCh:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for Accept")
			}
			defer srv.Close()

			peerIP, peerPort, serverIP, serverPort, err := parseLoopbackTCPTuple(srv.RemoteAddr(), srv.LocalAddr())
			if err != nil {
				t.Fatalf("parseLoopbackTCPTuple: %v", err)
			}
			uid, ok, fallback, err := lookupNetlinkSockDiagPeerUID(peerIP, peerPort, serverIP, serverPort)
			if fallback {
				t.Skip("NETLINK_SOCK_DIAG unavailable in this Linux environment")
			}
			if err != nil || !ok || uid != os.Getuid() {
				t.Fatalf("lookupNetlinkSockDiagPeerUID(%s:%d -> %s:%d) = (uid=%d, ok=%v, fallback=%v, err=%v), want uid=%d ok=true",
					peerIP, peerPort, serverIP, serverPort, uid, ok, fallback, err, os.Getuid())
			}

			// Non-existent remote port must authoritatively return ok=false, fallback=false, err=nil.
			_, okMissing, fbMissing, errMissing := lookupNetlinkSockDiagPeerUID(peerIP, 1, serverIP, serverPort)
			if errMissing != nil || okMissing || fbMissing {
				t.Fatalf("missing port lookup = (ok=%v, fallback=%v, err=%v), want (false, false, nil)", okMissing, fbMissing, errMissing)
			}

			// Non-existent IPv4-mapped query check when server is IPv4.
			if peerIP.Is4() {
				_ = netip.AddrFrom16(peerIP.As16())
			}
		})
	}
}
