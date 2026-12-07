//go:build linux

package mesh

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLinuxSystemConnSetsTCPUserTimeout(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			_, _ = c.Read(make([]byte, 1))
		}
	}()

	tracker := newSystemConnTracker(nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c, err := tracker.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()

	tc, ok := c.(*trackedConn)
	if !ok {
		t.Fatalf("conn type = %T, want *trackedConn", c)
	}
	tcpConn, ok := tc.Conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("inner conn type = %T, want *net.TCPConn", tc.Conn)
	}
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		got, gerr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT)
	}); err != nil {
		t.Fatal(err)
	}
	if gerr != nil {
		t.Skipf("TCP_USER_TIMEOUT unsupported by test kernel: %v", gerr)
	}
	want := int(controlTCPUserTimeout.Milliseconds())
	if got != want {
		t.Fatalf("TCP_USER_TIMEOUT = %d ms, want %d ms", got, want)
	}
}
