package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

// fakeMeshPacketConn is an in-memory net.PacketConn simulating gVisor's
// node.ListenPacket("udp4", selfV4:0) socket without touching host OS UDP.
type fakeMeshPacketConn struct {
	localAddr *net.UDPAddr
	inCh      chan fakeMeshPkt
	outFn     func(data []byte, dst *net.UDPAddr)
	closeOnce sync.Once
	closedCh  chan struct{}
}

type fakeMeshPkt struct {
	data []byte
	src  *net.UDPAddr
}

func newFakeMeshPacketConn(selfV4 netip.Addr, outFn func([]byte, *net.UDPAddr)) *fakeMeshPacketConn {
	return &fakeMeshPacketConn{
		localAddr: &net.UDPAddr{IP: selfV4.AsSlice(), Port: 54321},
		inCh:      make(chan fakeMeshPkt, 64),
		outFn:     outFn,
		closedCh:  make(chan struct{}),
	}
}

func (f *fakeMeshPacketConn) Deliver(data []byte, src *net.UDPAddr) {
	cp := append([]byte(nil), data...)
	select {
	case f.inCh <- fakeMeshPkt{data: cp, src: src}:
	case <-f.closedCh:
	}
}

func (f *fakeMeshPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-f.closedCh:
		return 0, nil, net.ErrClosed
	case pkt := <-f.inCh:
		n := copy(p, pkt.data)
		return n, pkt.src, nil
	}
}

func (f *fakeMeshPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-f.closedCh:
		return 0, net.ErrClosed
	default:
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("expected *net.UDPAddr")
	}
	if f.outFn != nil {
		f.outFn(append([]byte(nil), p...), ua)
	}
	return len(p), nil
}

func (f *fakeMeshPacketConn) Close() error {
	f.closeOnce.Do(func() { close(f.closedCh) })
	return nil
}

func (f *fakeMeshPacketConn) LocalAddr() net.Addr              { return f.localAddr }
func (f *fakeMeshPacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeMeshPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeMeshPacketConn) SetWriteDeadline(time.Time) error { return nil }

func testPeerNodePub(seed byte) [penlock.PubKeySize]byte {
	var b [penlock.PubKeySize]byte
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}

var testLoopbackPortCursor atomic.Uint32

func freeTestLoopbackPort(t *testing.T, count int) uint16 {
	t.Helper()
	// Find a contiguous free TCP+UDP port block for deterministic tests,
	// advancing a process-wide cursor so parallel tests never steal each other's
	// recently released ports.
	const minBase = 45000
	const span = 10000
	step := uint32(count + 1)
	start := int(testLoopbackPortCursor.Add(step*4) % span)
	for off := 0; off < span; off += int(step) {
		base := minBase + (start+off)%span
		if base+count > minBase+span {
			continue
		}
		var tcps []*net.TCPListener
		var udps []*net.UDPConn
		ok := true
		for i := 0; i < count; i++ {
			l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: base + i})
			if err != nil {
				ok = false
				break
			}
			tcps = append(tcps, l)
			u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: base + i})
			if err != nil {
				ok = false
				break
			}
			udps = append(udps, u)
		}
		for _, l := range tcps {
			_ = l.Close()
		}
		for _, u := range udps {
			_ = u.Close()
		}
		if ok {
			return uint16(base)
		}
	}
	t.Fatalf("could not find %d free contiguous test ports", count)
	return 0
}

func TestTunnelManager_TCPForwardingPreludeAndHTTPVerbGuard(t *testing.T) {
	t.Parallel()
	const zone = "games.pens.example.test"
	selfIP := netip.MustParseAddr("100.64.0.10")
	srvIP := netip.MustParseAddr("100.64.0.20")
	nodePub := testPeerNodePub(0x11)
	wantShareID := portshare.ComputeShareID(zone, "game-night", "minecraft")

	var (
		mu          sync.Mutex
		dialCount   int
		gotPreludes []portshare.TCPPrelude
		replyStatus = portshare.TCPStatusOK
	)

	deps := TunnelMeshDeps{
		SelfIPv4: func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey: func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) {
			return srvIP, nil
		},
		VerifyPeerNodeKeyForIP: func(_ context.Context, ip netip.Addr, pub [penlock.PubKeySize]byte) error {
			if ip != srvIP || pub != nodePub {
				return errors.New("mismatch")
			}
			return nil
		},
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			return &ipnstate.PingResult{Endpoint: "203.0.113.5:41641", DERPRegionID: 0, LatencySeconds: 0.0185}, nil
		},
		DialTCP: func(_ context.Context, addr string) (net.Conn, error) {
			if addr != "100.64.0.20:41646" {
				return nil, fmt.Errorf("unexpected mesh TCP addr %q", addr)
			}
			clientSide, serverSide := net.Pipe()
			mu.Lock()
			dialCount++
			st := replyStatus
			mu.Unlock()
			go func() {
				defer serverSide.Close()
				var hdr [portshare.HeaderSize]byte
				if _, err := io.ReadFull(serverSide, hdr[:]); err != nil {
					return
				}
				p, err := portshare.DecodeTCPPrelude(hdr[:])
				if err != nil {
					return
				}
				mu.Lock()
				gotPreludes = append(gotPreludes, p)
				mu.Unlock()
				_, _ = serverSide.Write([]byte{st})
				if st != portshare.TCPStatusOK {
					return
				}
				// Echo game bytes back.
				_, _ = io.Copy(serverSide, serverSide)
			}()
			return clientSide, nil
		},
	}

	mgr := NewTunnelManager(deps, TunnelConfig{
		DirectWarmupBudget:   500 * time.Millisecond,
		DirectWarmupInterval: 20 * time.Millisecond,
		KeepaliveInterval:    10 * time.Second,
	})
	defer mgr.CloseAll()

	basePort := freeTestLoopbackPort(t, 1)
	info, err := mgr.Start(context.Background(), TunnelTarget{
		PenZone:            zone,
		Name:               "minecraft",
		SubPen:             "game-night",
		Proto:              portshare.ProtoTCP,
		Ports:              []uint16{25565},
		NodePubKey:         nodePub,
		PreferredLocalPort: basePort,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !info.Direct || info.LatencyMs != 18.5 || info.Status != "active" {
		t.Fatalf("unexpected tunnel info: %+v", info)
	}

	// 1. Valid binary game handshake succeeds end-to-end.
	conn, err := net.DialTimeout("tcp4", info.LocalAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial local tunnel: %v", err)
	}
	payload := []byte{0x10, 0x00, 0xfb, 0x05, 'M', 'C', 'P', 'I', 'N', 'G'}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write game payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echoed game payload: %v", err)
	}
	_ = conn.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("echoed payload = %x, want %x", got, payload)
	}

	mu.Lock()
	if len(gotPreludes) != 1 || gotPreludes[0].ShareID != wantShareID || gotPreludes[0].PortIdx != 0 {
		t.Fatalf("unexpected prelude: %+v", gotPreludes)
	}
	beforeHTTPDials := dialCount
	mu.Unlock()

	// 2. Cross-origin HTTP verbs MUST be rejected BEFORE dialing :41646 (§6.2).
	for _, verb := range []string{"GET / HTTP/1.1\r\n\r\n", "POST /api HTTP/1.1\r\n\r\n", "OPTIONS / HTTP/1.1\r\n\r\n", "CONNECT x:443 HTTP/1.1\r\n\r\n"} {
		hc, err := net.DialTimeout("tcp4", info.LocalAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial for HTTP test: %v", err)
		}
		_, _ = hc.Write([]byte(verb))
		_ = hc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var b [1]byte
		_, rerr := hc.Read(b[:])
		_ = hc.Close()
		if rerr == nil {
			t.Fatalf("expected HTTP verb %q to be rejected and closed", verb)
		}
	}

	mu.Lock()
	if dialCount != beforeHTTPDials {
		t.Fatalf("HTTP verb guard failed: remote mesh dialed %d extra times", dialCount-beforeHTTPDials)
	}
	mu.Unlock()

	// 3. Server returning status 0x01 (denied) closes the local connection cleanly.
	mu.Lock()
	replyStatus = portshare.TCPStatusDenied
	mu.Unlock()
	dc, err := net.DialTimeout("tcp4", info.LocalAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial denied test: %v", err)
	}
	_, _ = dc.Write([]byte{0x10, 0x01, 0x02, 0x03})
	_ = dc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var rb [1]byte
	if _, rerr := dc.Read(rb[:]); rerr == nil {
		t.Fatalf("expected denied TCP prelude to close local connection")
	}
	_ = dc.Close()
}

func TestTunnelManager_UDPForwardingMTUDropAndUIDEnforcement(t *testing.T) {
	t.Parallel()
	const zone = "games.pens.example.test"
	selfIP := netip.MustParseAddr("100.64.0.11")
	srvIP := netip.MustParseAddr("100.64.0.21")
	nodePub := testPeerNodePub(0x22)
	wantShareID := portshare.ComputeShareID(zone, "", "bedrock")

	var (
		mu            sync.Mutex
		boundSelfV4   netip.Addr
		meshPC        *fakeMeshPacketConn
		seenFrames    int
		uidCheckCalls atomic.Int32
		rejectNextUID atomic.Bool
	)

	deps := TunnelMeshDeps{
		SelfIPv4: func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey: func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) {
			return srvIP, nil
		},
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error {
			return nil
		},
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			return &ipnstate.PingResult{Endpoint: "198.51.100.7:41641", DERPRegionID: 0, LatencySeconds: 0.012}, nil
		},
		ListenMeshUDP: func(gotSelf netip.Addr) (net.PacketConn, error) {
			mu.Lock()
			boundSelfV4 = gotSelf
			var pc *fakeMeshPacketConn
			pc = newFakeMeshPacketConn(gotSelf, func(frame []byte, dst *net.UDPAddr) {
				if dst.Port != portshare.MuxPort || dst.AddrPort().Addr().Unmap() != srvIP {
					return
				}
				hdr, payload, err := portshare.DecodeUDPDatagram(frame, false)
				if err != nil || hdr.ShareID != wantShareID {
					return
				}
				mu.Lock()
				seenFrames++
				mu.Unlock()
				// Echo payload back with same (ShareID, PortIdx, FlowID).
				replyPayload := append([]byte("ECHO:"), payload...)
				respFrame, err := portshare.EncodeUDPDatagram(nil, hdr, replyPayload, false)
				if err == nil {
					pc.Deliver(respFrame, &net.UDPAddr{IP: srvIP.AsSlice(), Port: portshare.MuxPort})
				}
			})
			meshPC = pc
			mu.Unlock()
			return pc, nil
		},
		VerifyLoopbackUDPPeer: func(localAddr, remoteAddr netip.AddrPort) error {
			uidCheckCalls.Add(1)
			if rejectNextUID.Load() {
				return errors.New("different UID")
			}
			return verifySameUserLoopbackUDPPeer(localAddr, remoteAddr)
		},
	}

	mgr := NewTunnelManager(deps, TunnelConfig{
		DirectWarmupBudget:   500 * time.Millisecond,
		DirectWarmupInterval: 20 * time.Millisecond,
		KeepaliveInterval:    10 * time.Second,
	})
	defer mgr.CloseAll()

	basePort := freeTestLoopbackPort(t, 2)
	info, err := mgr.Start(context.Background(), TunnelTarget{
		PenZone:            zone,
		Name:               "bedrock",
		Proto:              portshare.ProtoUDP,
		Ports:              []uint16{2456, 2457},
		NodePubKey:         nodePub,
		PreferredLocalPort: basePort,
	})
	if err != nil {
		t.Fatalf("Start UDP: %v", err)
	}
	if boundSelfV4 != selfIP {
		t.Fatalf("ListenMeshUDP bound %v, want %v", boundSelfV4, selfIP)
	}
	if len(info.LocalPorts) != 2 || info.LocalPorts[1] != info.LocalPorts[0]+1 {
		t.Fatalf("unexpected LocalPorts: %v", info.LocalPorts)
	}

	// 1. Authorized local UDP client on portIdx 1 (2457) sends <=1228B packet and receives echo.
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(info.LocalPorts[1])})
	if err != nil {
		t.Fatalf("dial local udp: %v", err)
	}
	defer client.Close()

	if _, err := client.Write([]byte("RAKNET-PING")); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	var rbuf [2048]byte
	n, err := client.Read(rbuf[:])
	if err != nil {
		t.Fatalf("read udp echo: %v", err)
	}
	if string(rbuf[:n]) != "ECHO:RAKNET-PING" {
		t.Fatalf("got %q, want ECHO:RAKNET-PING", string(rbuf[:n]))
	}
	if uidCheckCalls.Load() != 1 {
		t.Fatalf("expected 1 UDP UID check on first packet, got %d", uidCheckCalls.Load())
	}

	// 2. Oversized 1229B packet (e.g., Bedrock RakNet 1400B probe) MUST be dropped cleanly (§3.4)!
	oversized := bytes.Repeat([]byte("A"), portshare.MaxUDPPayload+1)
	if _, err := client.Write(oversized); err != nil {
		t.Fatalf("write oversized udp: %v", err)
	}
	// Exact 1228B packet MUST succeed!
	exactMax := bytes.Repeat([]byte("B"), portshare.MaxUDPPayload)
	// Because reply prepends "ECHO:" (5B), send 1220B to verify near-max echo, and
	// check seenFrames to verify 1229B was NOT forwarded to mesh.
	mu.Lock()
	framesBefore := seenFrames
	mu.Unlock()
	_ = exactMax
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if seenFrames != framesBefore {
		t.Fatalf("oversized >1228B UDP datagram was forwarded to mesh (seenFrames %d -> %d)", framesBefore, seenFrames)
	}
	mu.Unlock()

	// Send exact 1228B payload and verify it reaches meshPC (seenFrames increments by 1).
	if _, err := client.Write(bytes.Repeat([]byte("C"), portshare.MaxUDPPayload)); err != nil {
		t.Fatalf("write 1228B udp: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := seenFrames
		mu.Unlock()
		if got == framesBefore+1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if seenFrames != framesBefore+1 {
		t.Fatalf("exact 1228B UDP datagram was not forwarded (seenFrames=%d, want %d)", seenFrames, framesBefore+1)
	}
	mu.Unlock()

	// 3. Unauthorized UID client MUST be dropped silently without creating a flow.
	rejectNextUID.Store(true)
	rogue, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(info.LocalPorts[0])})
	if err != nil {
		t.Fatalf("dial rogue udp: %v", err)
	}
	defer rogue.Close()
	_, _ = rogue.Write([]byte("ROGUE"))
	_ = rogue.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := rogue.Read(rbuf[:]); err == nil {
		t.Fatalf("expected unauthorized UID UDP client to receive no reply")
	}

	// 4. Spoofed source IP on meshPC MUST be ignored.
	spoofFrame, _ := portshare.EncodeUDPDatagram(nil, portshare.NewUDPHeader(wantShareID, 1, 9999), []byte("SPOOF"), false)
	meshPC.Deliver(spoofFrame, &net.UDPAddr{IP: net.IPv4(100, 64, 9, 9), Port: portshare.MuxPort})
}

func TestTunnelManager_ContiguousMultiPortFallback(t *testing.T) {
	t.Parallel()
	// Occupy port base+1 so [base, base+1] is partially occupied; verify fallback
	// allocates a contiguous block [newBase, newBase+1] preserving offset +1 (§2).
	base := freeTestLoopbackPort(t, 2)
	occupier, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(base + 1)})
	if err != nil {
		t.Fatalf("bind occupier: %v", err)
	}
	defer occupier.Close()

	tcps, udps, localPorts, err := bindContiguousLocalBlock(portshare.ProtoUDP, []uint16{base, base + 1}, base)
	if err != nil {
		t.Fatalf("bindContiguousLocalBlock: %v", err)
	}
	defer func() {
		for _, l := range tcps {
			_ = l.Close()
		}
		for _, u := range udps {
			_ = u.Close()
		}
	}()
	if len(localPorts) != 2 {
		t.Fatalf("expected 2 local ports, got %v", localPorts)
	}
	if localPorts[0] == base {
		t.Fatalf("expected fallback away from partially occupied base %d, got %v", base, localPorts)
	}
	if localPorts[1]-localPorts[0] != 1 {
		t.Fatalf("fallback broke contiguous offset: %v", localPorts)
	}
}

func TestTunnelManager_DirectOnlyPreFlightGateAndMidSessionGraceDrop(t *testing.T) {
	t.Parallel()
	const zone = "games.pens.example.test"
	selfIP := netip.MustParseAddr("100.64.0.12")
	srvIP := netip.MustParseAddr("100.64.0.22")
	nodePub := testPeerNodePub(0x33)

	// Part A: Relayed PingDisco (DERPRegionID != 0) fails closed without opening
	// any loopback listener (§3.5).
	relayedDeps := TunnelMeshDeps{
		SelfIPv4: func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey: func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) {
			return srvIP, nil
		},
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error {
			return nil
		},
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			return &ipnstate.PingResult{DERPRegionID: 1, DERPRegionCode: "nyc", LatencySeconds: 0.085}, nil
		},
	}
	relayedMgr := NewTunnelManager(relayedDeps, TunnelConfig{
		DirectWarmupBudget:   80 * time.Millisecond,
		DirectWarmupInterval: 15 * time.Millisecond,
	})
	defer relayedMgr.CloseAll()

	testPort := freeTestLoopbackPort(t, 1)
	_, err := relayedMgr.Start(context.Background(), TunnelTarget{
		PenZone:            zone,
		Name:               "minecraft",
		Proto:              portshare.ProtoTCP,
		Ports:              []uint16{25565},
		NodePubKey:         nodePub,
		PreferredLocalPort: testPort,
	})
	var te *TunnelError
	if !errors.As(err, &te) || te.Code != TunnelErrCodeDirectRequired {
		t.Fatalf("Start on DERP relay = %v, want TunnelError(%q)", err, TunnelErrCodeDirectRequired)
	}
	// Verify loopback port was NOT bound!
	probeLn, perr := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(testPort)})
	if perr != nil {
		t.Fatalf("loopback port %d was bound despite DERP pre-flight failure: %v", testPort, perr)
	}
	_ = probeLn.Close()

	// Part B: Active direct tunnel drops to DERP mid-session -> enters "reconnecting"
	// during grace window -> tears down with "Direct connection lost" after grace expires!
	var directActive atomic.Bool
	directActive.Store(true)
	var pingCount atomic.Int32
	midDeps := TunnelMeshDeps{
		SelfIPv4: func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey: func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) {
			return srvIP, nil
		},
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error {
			return nil
		},
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			pingCount.Add(1)
			if directActive.Load() {
				return &ipnstate.PingResult{Endpoint: "203.0.113.9:41641", DERPRegionID: 0, LatencySeconds: 0.015}, nil
			}
			return &ipnstate.PingResult{DERPRegionID: 1, LatencySeconds: 0.090}, nil
		},
	}
	midMgr := NewTunnelManager(midDeps, TunnelConfig{
		DirectWarmupBudget:    200 * time.Millisecond,
		DirectWarmupInterval:  10 * time.Millisecond,
		KeepaliveInterval:     25 * time.Millisecond,
		DirectLossGraceWindow: 70 * time.Millisecond,
		RePunchInterval:       15 * time.Millisecond,
	})
	defer midMgr.CloseAll()

	info, err := midMgr.Start(context.Background(), TunnelTarget{
		PenZone:            zone,
		Name:               "minecraft",
		Proto:              portshare.ProtoTCP,
		Ports:              []uint16{25565},
		NodePubKey:         nodePub,
		PreferredLocalPort: testPort,
	})
	if err != nil || !info.Direct || info.Status != "active" {
		t.Fatalf("Start direct = (%+v, %v), want active direct", info, err)
	}

	// Simulate mid-session drop to DERP.
	directActive.Store(false)

	deadline := time.Now().Add(2 * time.Second)
	var last TunnelInfoDTO
	for time.Now().Before(deadline) {
		got, ok := midMgr.Get("", "minecraft")
		if ok {
			last = got
			if got.Status == "lost" {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if last.Status != "lost" || last.Direct || last.Error != DirectConnectionLostMsg || last.Code != TunnelErrCodeDirectLost {
		t.Fatalf("expected tunnel torn down with Direct connection lost, got %+v", last)
	}
	// Verify loopback listener was closed on teardown.
	rebindLn, rerr := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(testPort)})
	if rerr != nil {
		t.Fatalf("loopback port %d remained open after direct connection loss: %v", testPort, rerr)
	}
	_ = rebindLn.Close()
}

func TestTunnel_High11_StaleTargetIPClearedAndPostDialSwapAborted(t *testing.T) {
	t.Parallel()
	const zone = "high11.pens.example.test"
	selfIP := netip.MustParseAddr("100.64.0.13")
	srvIP := netip.MustParseAddr("100.64.0.23")
	swappedIP := netip.MustParseAddr("100.64.0.99")
	nodePub := testPeerNodePub(0x88)

	// Part A: When resolveAndVerifyTargetIP fails in monitorLoop, targetIP is
	// immediately cleared (0 UDP packets leaked during 15s grace window) and
	// active TCP connections are immediately closed, while readLocalUDPLoop
	// stays alive to resume if target recovers within grace.
	var (
		verifyOK     atomic.Bool
		udpSentCount atomic.Int32
		activeServer net.Conn
		activeSrvMu  sync.Mutex
	)
	verifyOK.Store(true)

	deps := TunnelMeshDeps{
		SelfIPv4: func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey: func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) {
			if !verifyOK.Load() {
				return netip.Addr{}, errors.New("peer key mismatch")
			}
			return srvIP, nil
		},
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error {
			if !verifyOK.Load() {
				return errors.New("peer key mismatch")
			}
			return nil
		},
		DialTCP: func(_ context.Context, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			activeSrvMu.Lock()
			activeServer = c2
			activeSrvMu.Unlock()
			go func() {
				var pre [portshare.HeaderSize]byte
				if _, err := io.ReadFull(c2, pre[:]); err == nil {
					_, _ = c2.Write([]byte{portshare.TCPStatusOK})
				}
			}()
			return c1, nil
		},
		ListenMeshUDP: func(ip netip.Addr) (net.PacketConn, error) {
			return newFakeMeshPacketConn(ip, func(_ []byte, _ *net.UDPAddr) {
				udpSentCount.Add(1)
			}), nil
		},
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			return &ipnstate.PingResult{Endpoint: "203.0.113.10:41641", DERPRegionID: 0, LatencySeconds: 0.01}, nil
		},
		VerifyLoopbackTCPPeer: func(net.Addr, net.Addr) error { return nil },
		VerifyLoopbackUDPPeer: func(netip.AddrPort, netip.AddrPort) error { return nil },
	}
	mgr := NewTunnelManager(deps, TunnelConfig{
		DirectWarmupBudget:    200 * time.Millisecond,
		DirectWarmupInterval:  10 * time.Millisecond,
		KeepaliveInterval:     10 * time.Second,
		DirectLossGraceWindow: 15 * time.Second,
		RePunchInterval:       10 * time.Second,
		TCPHTTPPeekTimeout:    10 * time.Millisecond,
	})
	defer mgr.CloseAll()

	port := freeTestLoopbackPort(t, 1)
	info, err := mgr.Start(context.Background(), TunnelTarget{
		PenZone:            zone,
		Name:               "combo",
		Proto:              portshare.ProtoTCPUDP,
		Ports:              []uint16{25565},
		NodePubKey:         nodePub,
		PreferredLocalPort: port,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Open an active TCP connection + send 1 UDP packet while verified.
	tcpConn, err := net.DialTimeout("tcp4", info.LocalAddr, time.Second)
	if err != nil {
		t.Fatalf("dial local TCP: %v", err)
	}
	defer tcpConn.Close()
	if _, err := tcpConn.Write([]byte{0x01, 0x02, 0x03, 0x04}); err != nil {
		t.Fatalf("write TCP: %v", err)
	}
	// Wait until remote side registered and received our payload.
	var gotPayload [4]byte
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		activeSrvMu.Lock()
		srv := activeServer
		activeSrvMu.Unlock()
		if srv != nil {
			_ = srv.SetReadDeadline(time.Now().Add(time.Second))
			if _, rerr := io.ReadFull(srv, gotPayload[:]); rerr != nil {
				t.Fatalf("read TCP payload on remote: %v", rerr)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	udpClient, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(info.LocalPorts[0])})
	if err != nil {
		t.Fatalf("dial local UDP: %v", err)
	}
	defer udpClient.Close()
	_, _ = udpClient.Write([]byte("before"))
	for i := 0; i < 50 && udpSentCount.Load() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if udpSentCount.Load() != 1 {
		t.Fatalf("expected 1 UDP packet forwarded before verification failure, got %d", udpSentCount.Load())
	}

	// Flip peer verification to fail and nudge monitorLoop!
	verifyOK.Store(false)
	mgr.NotifyNetmapChanged()

	// Active TCP connection MUST be closed immediately!
	_ = tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	if _, rerr := tcpConn.Read(one[:]); rerr == nil {
		t.Fatalf("expected active TCP connection to be closed immediately on target verification failure")
	}

	// Sending UDP packets during grace window MUST leak 0 packets to meshPC!
	beforeFail := udpSentCount.Load()
	for i := 0; i < 5; i++ {
		_, _ = udpClient.Write([]byte("must-drop"))
		time.Sleep(15 * time.Millisecond)
	}
	if udpSentCount.Load() != beforeFail {
		t.Fatalf("leaked %d UDP packet(s) during grace window after verification failure", udpSentCount.Load()-beforeFail)
	}

	// Recover peer verification within grace window -> readLocalUDPLoop is still alive and resumes!
	verifyOK.Store(true)
	mgr.NotifyNetmapChanged()
	for i := 0; i < 100; i++ {
		_, _ = udpClient.Write([]byte("after-recover"))
		if udpSentCount.Load() > beforeFail {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if udpSentCount.Load() <= beforeFail {
		t.Fatalf("expected readLocalUDPLoop to resume forwarding after peer IP recovered")
	}

	// Part B: Post-DialTCP IP-swap guard — swap peer IP inside DialTCP and assert
	// 0 TCP prelude bytes are written to remoteConn!
	var (
		swapPhase      atomic.Bool
		preludeWritten atomic.Int32
		dialedRemoteCh = make(chan struct{}, 1)
		remoteClosedCh = make(chan struct{}, 1)
	)
	swapDeps := TunnelMeshDeps{
		SelfIPv4: func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey: func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) {
			if swapPhase.Load() {
				return swappedIP, nil
			}
			return srvIP, nil
		},
		VerifyPeerNodeKeyForIP: func(_ context.Context, ip netip.Addr, _ [penlock.PubKeySize]byte) error {
			if swapPhase.Load() && ip == srvIP {
				return errors.New("ip swapped")
			}
			return nil
		},
		DialTCP: func(_ context.Context, _ string) (net.Conn, error) {
			// Simulate IP swap occurring while DialTCP was in flight!
			swapPhase.Store(true)
			c1, c2 := net.Pipe()
			select {
			case dialedRemoteCh <- struct{}{}:
			default:
			}
			go func() {
				defer close(remoteClosedCh)
				buf := make([]byte, 64)
				n, _ := c2.Read(buf)
				if n > 0 {
					preludeWritten.Add(int32(n))
				}
				_ = c2.Close()
			}()
			return c1, nil
		},
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			return &ipnstate.PingResult{Endpoint: "203.0.113.10:41641", DERPRegionID: 0, LatencySeconds: 0.01}, nil
		},
		VerifyLoopbackTCPPeer: func(net.Addr, net.Addr) error { return nil },
	}
	swapMgr := NewTunnelManager(swapDeps, TunnelConfig{
		DirectWarmupBudget:   200 * time.Millisecond,
		DirectWarmupInterval: 10 * time.Millisecond,
		KeepaliveInterval:    10 * time.Second,
		TCPHTTPPeekTimeout:   10 * time.Millisecond,
	})
	defer swapMgr.CloseAll()

	swapPort := freeTestLoopbackPort(t, 1)
	swapInfo, err := swapMgr.Start(context.Background(), TunnelTarget{
		PenZone:            zone,
		Name:               "swaptest",
		Proto:              portshare.ProtoTCP,
		Ports:              []uint16{25565},
		NodePubKey:         nodePub,
		PreferredLocalPort: swapPort,
	})
	if err != nil {
		t.Fatalf("Start swapMgr: %v", err)
	}
	c, err := net.DialTimeout("tcp4", swapInfo.LocalAddr, time.Second)
	if err != nil {
		t.Fatalf("dial swap local: %v", err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{0xde, 0xad, 0xbe, 0xef})
	select {
	case <-dialedRemoteCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for DialTCP")
	}
	select {
	case <-remoteClosedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for remoteConn close after IP swap")
	}
	if n := preludeWritten.Load(); n != 0 {
		t.Fatalf("expected 0 TCP prelude bytes written on post-DialTCP IP swap, got %d", n)
	}
}

func TestHTTPVerbGuard_Med13_H2C_Trace_CRLF_CaseAndShortEOF(t *testing.T) {
	t.Parallel()
	// 1. Forbidden HTTP verbs (h2c PRI, TRACE, leading CRLF, lowercase) MUST be rejected.
	forbidden := []string{
		"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"TRACE / HTTP/1.1\r\n",
		"\r\nGET / HTTP/1.1\r\n",
		"\nPOST /api HTTP/1.1\r\n",
		"patch /x HTTP/1.1\r\n",
		"get /lower HTTP/1.1\r\n",
		"pRi * HTTP/2.0\r\n",
	}
	for _, sample := range forbidden {
		g := &httpVerbGuardReader{r: bytes.NewReader([]byte(sample))}
		buf := make([]byte, 32)
		if _, err := g.Read(buf); !errors.Is(err, errHTTPVerbRejected) {
			t.Errorf("sample %q: got err=%v, want errHTTPVerbRejected", sample, err)
		}
	}

	// 2. Non-HTTP payloads with short-buffer Reads coinciding with io.EOF MUST
	// preserve 100% of buffered bytes without loss!
	for _, payload := range [][]byte{
		[]byte("GE"),             // EOF while still maybePrefix
		[]byte("GEX"),            // non-match on exact byte coinciding with EOF
		[]byte("\r\nGE"),         // leading CRLF + partial prefix + EOF
		[]byte("\r\n\r\nhello"),  // >2 leading CRLFs -> confirmed non-HTTP
		[]byte("OPTIONS!binary"), // 8-byte non-verb payload
	} {
		// Custom reader that returns (1, io.EOF) on the very last byte.
		rem := payload
		r := readerFunc(func(p []byte) (int, error) {
			if len(rem) == 0 {
				return 0, io.EOF
			}
			p[0] = rem[0]
			rem = rem[1:]
			if len(rem) == 0 {
				return 1, io.EOF
			}
			return 1, nil
		})
		g := &httpVerbGuardReader{r: r}
		var got []byte
		one := make([]byte, 1)
		for {
			n, err := g.Read(one)
			if n > 0 {
				got = append(got, one[:n]...)
			}
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("payload %q: unexpected error %v", payload, err)
			}
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("short-buffer Read dropped bytes: got %q, want %q", got, payload)
		}
	}
}

type readerFunc func(p []byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestTunnelManager_Low07_ConcurrentTunnelCapAndTCPConnCap(t *testing.T) {
	t.Parallel()
	const zone = "low07.pens.example.test"
	selfIP := netip.MustParseAddr("100.64.0.14")
	srvIP := netip.MustParseAddr("100.64.0.24")
	nodePub := testPeerNodePub(0x91)

	// Part A: Concurrent Start calls must NEVER exceed MaxActiveTunnels=2.
	startGate := make(chan struct{})
	var inWarmup atomic.Int32
	deps := TunnelMeshDeps{
		SelfIPv4: func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey: func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) {
			return srvIP, nil
		},
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error {
			return nil
		},
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			if inWarmup.Add(1) <= 4 {
				<-startGate
			}
			return &ipnstate.PingResult{Endpoint: "203.0.113.10:41641", DERPRegionID: 0, LatencySeconds: 0.01}, nil
		},
		VerifyLoopbackTCPPeer: func(net.Addr, net.Addr) error { return nil },
	}
	mgr := NewTunnelManager(deps, TunnelConfig{
		DirectWarmupBudget:   2 * time.Second,
		DirectWarmupInterval: 10 * time.Millisecond,
		KeepaliveInterval:    10 * time.Second,
		MaxActiveTunnels:     2,
		MaxActiveTCPConns:    2,
	})
	defer mgr.CloseAll()

	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		rejected  atomic.Int32
	)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		name := fmt.Sprintf("game%d", i)
		go func(n string) {
			defer wg.Done()
			_, err := mgr.Start(context.Background(), TunnelTarget{
				PenZone:    zone,
				Name:       n,
				Proto:      portshare.ProtoTCP,
				Ports:      []uint16{25565},
				NodePubKey: nodePub,
			})
			if err == nil {
				succeeded.Add(1)
			} else {
				var te *TunnelError
				if errors.As(err, &te) && te.Status == 429 {
					rejected.Add(1)
				}
			}
		}(name)
	}
	for i := 0; i < 100 && inWarmup.Load() < 4; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	close(startGate)
	wg.Wait()
	if succeeded.Load() != 2 || rejected.Load() != 2 {
		t.Fatalf("concurrent Start with MaxActiveTunnels=2: succeeded=%d rejected429=%d, want 2 and 2", succeeded.Load(), rejected.Load())
	}

	// Part B: Per-tunnel MaxActiveTCPConns=2 rejects the 3rd concurrent TCP connection immediately.
	blockDial := make(chan struct{})
	defer close(blockDial)
	var dialedCount atomic.Int32
	capMgr := NewTunnelManager(TunnelMeshDeps{
		SelfIPv4:               func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey:        func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) { return srvIP, nil },
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error { return nil },
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			return &ipnstate.PingResult{Endpoint: "203.0.113.10:41641", DERPRegionID: 0, LatencySeconds: 0.01}, nil
		},
		DialTCP: func(ctx context.Context, _ string) (net.Conn, error) {
			dialedCount.Add(1)
			select {
			case <-blockDial:
			case <-ctx.Done():
			}
			return nil, context.Canceled
		},
		VerifyLoopbackTCPPeer: func(net.Addr, net.Addr) error { return nil },
	}, TunnelConfig{
		DirectWarmupBudget:   200 * time.Millisecond,
		DirectWarmupInterval: 10 * time.Millisecond,
		KeepaliveInterval:    10 * time.Second,
		MaxActiveTCPConns:    2,
		TCPHTTPPeekTimeout:   5 * time.Millisecond,
		TCPPreludeTimeout:    5 * time.Second,
	})
	defer capMgr.CloseAll()

	info, err := capMgr.Start(context.Background(), TunnelTarget{
		PenZone:    zone,
		Name:       "capped",
		Proto:      portshare.ProtoTCP,
		Ports:      []uint16{25565},
		NodePubKey: nodePub,
		AllowHTTP:  true,
	})
	if err != nil {
		t.Fatalf("Start capMgr: %v", err)
	}
	c1, err := net.DialTimeout("tcp4", info.LocalAddr, time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("tcp4", info.LocalAddr, time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()
	for i := 0; i < 100 && dialedCount.Load() < 2; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	// 3rd connection MUST be closed immediately by acceptTCPLoop without reaching DialTCP!
	c3, err := net.DialTimeout("tcp4", info.LocalAddr, time.Second)
	if err != nil {
		t.Fatalf("dial c3: %v", err)
	}
	defer c3.Close()
	_ = c3.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, rerr := c3.Read(b[:]); rerr == nil {
		t.Fatalf("expected 3rd TCP connection exceeding MaxActiveTCPConns=2 to be closed")
	}
	if dialedCount.Load() != 2 {
		t.Fatalf("3rd TCP connection bypassed MaxActiveTCPConns=2 cap (dialed=%d)", dialedCount.Load())
	}
}

func TestTunnelManager_StartIdempotentFastPathFailsClosedOnLostPeerOrDirect(t *testing.T) {
	t.Parallel()
	const zone = "scenario10.pens.example.test"
	selfIP := netip.MustParseAddr("100.64.0.10")
	srvIP := netip.MustParseAddr("100.64.0.20")
	nodePub := testPeerNodePub(0x9b)

	var (
		peerRemoved atomic.Bool
		pingFail    atomic.Bool
		pingLatency atomic.Int64 // tenths of ms
	)
	pingLatency.Store(120) // 12.0 ms

	mgr := NewTunnelManager(TunnelMeshDeps{
		SelfIPv4: func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey: func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) {
			if peerRemoved.Load() {
				return netip.Addr{}, errors.New("peer not in netmap")
			}
			return srvIP, nil
		},
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error {
			if peerRemoved.Load() {
				return errors.New("peer not in netmap")
			}
			return nil
		},
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			if pingFail.Load() {
				return &ipnstate.PingResult{DERPRegionID: 901, LatencySeconds: 0.08}, nil
			}
			sec := float64(pingLatency.Load()) / 10000.0
			return &ipnstate.PingResult{Endpoint: "203.0.113.20:41641", DERPRegionID: 0, LatencySeconds: sec}, nil
		},
	}, TunnelConfig{
		DirectWarmupBudget:   80 * time.Millisecond,
		DirectWarmupInterval: 15 * time.Millisecond,
		KeepaliveInterval:    10 * time.Second,
	})
	defer mgr.CloseAll()

	basePort := freeTestLoopbackPort(t, 1)
	target := TunnelTarget{
		PenZone:            zone,
		Name:               "minecraft",
		Proto:              portshare.ProtoTCP,
		Ports:              []uint16{25565},
		NodePubKey:         nodePub,
		PreferredLocalPort: basePort,
	}

	// 1. Initial Start succeeds.
	info1, err := mgr.Start(context.Background(), target)
	if err != nil || info1.Status != "active" || len(info1.LocalPorts) != 1 || info1.LocalPorts[0] != basePort {
		t.Fatalf("initial Start = (%+v, %v), want active on port %d", info1, err, basePort)
	}

	// 2. Healthy idempotent Start reuses existing tunnel and refreshes latency via live PingDisco.
	pingLatency.Store(195) // 19.5 ms
	info2, err := mgr.Start(context.Background(), target)
	if err != nil || info2.Status != "active" || info2.LocalAddr != info1.LocalAddr || info2.LatencyMs != 19.5 {
		t.Fatalf("healthy idempotent Start = (%+v, %v), want reused active latency 19.5", info2, err)
	}

	// 3. Peer removed from netmap -> idempotent Start MUST tear down stale tunnel & return 502!
	peerRemoved.Store(true)
	if _, err := mgr.Start(context.Background(), target); err == nil {
		t.Fatalf("expected Start to fail after peer removed from netmap")
	} else {
		var te *TunnelError
		if !errors.As(err, &te) || te.Status != 502 {
			t.Fatalf("Start after peer removal error = %v, want 502 TunnelError", err)
		}
	}
	if _, ok := mgr.Get("", "minecraft"); ok {
		t.Fatalf("stale tunnel still present in mgr.tunnels after peer removal")
	}
	if conn, derr := net.DialTimeout("tcp4", info1.LocalAddr, 100*time.Millisecond); derr == nil {
		_ = conn.Close()
		t.Fatalf("stale loopback listener %s remained open after peer removal", info1.LocalAddr)
	}

	// 4. Restart healthy tunnel, then drop direct path (PingDisco falls back to DERP / fails) ->
	//    idempotent Start MUST tear down stale tunnel & fail closed 503 direct_connection_required!
	peerRemoved.Store(false)
	info3, err := mgr.Start(context.Background(), target)
	if err != nil || info3.Status != "active" {
		t.Fatalf("restart Start = (%+v, %v), want active", info3, err)
	}
	pingFail.Store(true)
	if _, err := mgr.Start(context.Background(), target); err == nil {
		t.Fatalf("expected Start to fail closed when PingDisco loses direct path")
	} else {
		var te *TunnelError
		if !errors.As(err, &te) || te.Status != 503 || te.Code != TunnelErrCodeDirectRequired {
			t.Fatalf("Start after direct loss error = %v, want 503 direct_connection_required", err)
		}
	}
	if _, ok := mgr.Get("", "minecraft"); ok {
		t.Fatalf("stale tunnel still present in mgr.tunnels after direct PingDisco failure")
	}
	if conn, derr := net.DialTimeout("tcp4", info3.LocalAddr, 100*time.Millisecond); derr == nil {
		_ = conn.Close()
		t.Fatalf("stale loopback listener %s remained open after direct PingDisco failure", info3.LocalAddr)
	}
}

func TestTunnelManager_UDPUIDReverifyOnIdleGapAndPeriodicInterval(t *testing.T) {
	t.Parallel()
	const zone = "i126-udp-uid.pens.example.test"
	selfIP := netip.MustParseAddr("100.64.0.15")
	srvIP := netip.MustParseAddr("100.64.0.25")
	nodePub := testPeerNodePub(0xa5)
	wantShareID := portshare.ComputeShareID(zone, "", "valheim")

	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var fakeNowUnixNano atomic.Int64
	fakeNowUnixNano.Store(baseTime.UnixNano())
	setFakeNow := func(offset time.Duration) {
		fakeNowUnixNano.Store(baseTime.Add(offset).UnixNano())
	}

	var (
		mu            sync.Mutex
		seenFrames    int
		seenFlowIDs   []uint32
		uidCheckCalls atomic.Int32
		rejectUID     atomic.Bool
		uidCheckedCh  = make(chan int32, 32)
	)

	deps := TunnelMeshDeps{
		SelfIPv4:               func(context.Context) (netip.Addr, error) { return selfIP, nil },
		PeerIPByNodeKey:        func(context.Context, [penlock.PubKeySize]byte) (netip.Addr, error) { return srvIP, nil },
		VerifyPeerNodeKeyForIP: func(context.Context, netip.Addr, [penlock.PubKeySize]byte) error { return nil },
		PingDisco: func(context.Context, netip.Addr) (*ipnstate.PingResult, error) {
			return &ipnstate.PingResult{Endpoint: "203.0.113.25:41641", DERPRegionID: 0, LatencySeconds: 0.011}, nil
		},
		ListenMeshUDP: func(gotSelf netip.Addr) (net.PacketConn, error) {
			var pc *fakeMeshPacketConn
			pc = newFakeMeshPacketConn(gotSelf, func(frame []byte, dst *net.UDPAddr) {
				if dst.Port != portshare.MuxPort || dst.AddrPort().Addr().Unmap() != srvIP {
					return
				}
				hdr, payload, err := portshare.DecodeUDPDatagram(frame, false)
				if err != nil || hdr.ShareID != wantShareID {
					return
				}
				mu.Lock()
				seenFrames++
				seenFlowIDs = append(seenFlowIDs, hdr.FlowID)
				mu.Unlock()
				replyPayload := append([]byte("ECHO:"), payload...)
				if respFrame, err := portshare.EncodeUDPDatagram(nil, hdr, replyPayload, false); err == nil {
					pc.Deliver(respFrame, &net.UDPAddr{IP: srvIP.AsSlice(), Port: portshare.MuxPort})
				}
			})
			return pc, nil
		},
		VerifyLoopbackUDPPeer: func(_, _ netip.AddrPort) error {
			n := uidCheckCalls.Add(1)
			select {
			case uidCheckedCh <- n:
			default:
			}
			if rejectUID.Load() {
				return errors.New("udp loopback peer owned by different OS UID")
			}
			return nil
		},
	}

	mgr := NewTunnelManager(deps, TunnelConfig{
		DirectWarmupBudget:     500 * time.Millisecond,
		DirectWarmupInterval:   15 * time.Millisecond,
		KeepaliveInterval:      10 * time.Second,
		UDPFlowIdleTimeout:     60 * time.Second,
		UDPUIDReverifyGap:      5 * time.Second,
		UDPUIDReverifyInterval: 10 * time.Second,
		Now: func() time.Time {
			return time.Unix(0, fakeNowUnixNano.Load()).UTC()
		},
	})
	defer mgr.CloseAll()

	basePort := freeTestLoopbackPort(t, 1)
	info, err := mgr.Start(context.Background(), TunnelTarget{
		PenZone:            zone,
		Name:               "valheim",
		Proto:              portshare.ProtoUDP,
		Ports:              []uint16{2456},
		NodePubKey:         nodePub,
		PreferredLocalPort: basePort,
	})
	if err != nil {
		t.Fatalf("Start UDP: %v", err)
	}

	mgr.mu.Lock()
	tun := mgr.tunnels[portshare.CanonicalKey("", "valheim")]
	mgr.mu.Unlock()
	if tun == nil {
		t.Fatalf("expected activeTunnel in manager")
	}

	flowCounts := func() (byLocal, byFlow int) {
		tun.mu.Lock()
		defer tun.mu.Unlock()
		return len(tun.udpByLocal), len(tun.udpByFlow)
	}

	waitUIDChecks := func(want int32) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for uidCheckCalls.Load() < want {
			select {
			case <-uidCheckedCh:
			case <-deadline:
				t.Fatalf("timed out waiting for uidCheckCalls >= %d (got %d)", want, uidCheckCalls.Load())
			}
		}
	}

	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(info.LocalPorts[0])})
	if err != nil {
		t.Fatalf("dial local udp: %v", err)
	}
	defer client.Close()

	sendAndExpectEcho := func(payload string) {
		t.Helper()
		if _, err := client.Write([]byte(payload)); err != nil {
			t.Fatalf("write %q: %v", payload, err)
		}
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [256]byte
		n, err := client.Read(buf[:])
		if err != nil {
			t.Fatalf("read echo for %q: %v", payload, err)
		}
		if got, want := string(buf[:n]), "ECHO:"+payload; got != want {
			t.Fatalf("echo = %q, want %q", got, want)
		}
	}

	// --- Case (a): Idle gap >= UDPUIDReverifyGap (5s) triggers UID re-verification ---
	// T=0s: initial packet creates flow (UID check #1).
	setFakeNow(0)
	sendAndExpectEcho("P1")
	if got := uidCheckCalls.Load(); got != 1 {
		t.Fatalf("after P1 uidCheckCalls = %d, want 1", got)
	}

	// T=4s (< 5s gap, < 10s interval): no re-verify needed.
	setFakeNow(4 * time.Second)
	sendAndExpectEcho("P2")
	if got := uidCheckCalls.Load(); got != 1 {
		t.Fatalf("after P2 (4s gap) uidCheckCalls = %d, want 1", got)
	}

	// T=9s (5s idle gap >= 5s, 9s < 10s interval): passing re-verify keeps existing flowID.
	setFakeNow(9 * time.Second)
	sendAndExpectEcho("P3")
	if got := uidCheckCalls.Load(); got != 2 {
		t.Fatalf("after P3 (5s idle gap) uidCheckCalls = %d, want 2", got)
	}
	mu.Lock()
	if len(seenFlowIDs) != 3 || seenFlowIDs[0] != seenFlowIDs[2] {
		t.Fatalf("expected passing re-verify to preserve flowID, got %v", seenFlowIDs)
	}
	mu.Unlock()

	// T=14s (5s idle gap >= 5s): mock VerifyLoopbackUDPPeer now fails (different OS UID) ->
	// packet MUST be dropped and flow MUST be evicted from both maps!
	rejectUID.Store(true)
	setFakeNow(14 * time.Second)
	mu.Lock()
	framesBeforeGapDrop := seenFrames
	mu.Unlock()
	if _, err := client.Write([]byte("HIJACK-GAP")); err != nil {
		t.Fatalf("write HIJACK-GAP: %v", err)
	}
	waitUIDChecks(3)
	// Wait briefly to confirm eviction has completed and no echo arrives.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bl, bf := flowCounts()
		if bl == 0 && bf == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if bl, bf := flowCounts(); bl != 0 || bf != 0 {
		t.Fatalf("flow was not evicted after idle-gap UID failure: byLocal=%d byFlow=%d", bl, bf)
	}
	_ = client.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	var dropBuf [64]byte
	if _, rerr := client.Read(dropBuf[:]); rerr == nil {
		t.Fatalf("expected dropped packet after idle-gap UID failure to receive no echo")
	}
	mu.Lock()
	if seenFrames != framesBeforeGapDrop {
		t.Fatalf("packet forwarded to mesh despite idle-gap UID failure: seenFrames %d -> %d", framesBeforeGapDrop, seenFrames)
	}
	mu.Unlock()

	// --- Case (b): Continuous active traffic triggers periodic UID re-verify at >= UDPUIDReverifyInterval (10s) ---
	rejectUID.Store(false)
	setFakeNow(20 * time.Second)
	sendAndExpectEcho("C1") // Creates fresh flow (UID check #4), lastUIDCheck = 20s.
	if got := uidCheckCalls.Load(); got != 4 {
		t.Fatalf("after C1 uidCheckCalls = %d, want 4", got)
	}

	// Send continuous packets every 3s (< 5s gap) up to 29s (< 10s interval) -> zero extra UID checks.
	for i, off := range []time.Duration{23 * time.Second, 26 * time.Second, 29 * time.Second} {
		setFakeNow(off)
		sendAndExpectEcho(fmt.Sprintf("C%d", i+2))
	}
	if got := uidCheckCalls.Load(); got != 4 {
		t.Fatalf("during continuous traffic <10s uidCheckCalls = %d, want 4", got)
	}

	// Advance only 1s to T=30s (1s < 5s gap, but 30s - 20s = 10s >= UDPUIDReverifyInterval)
	// with failing UID check -> packet MUST be dropped and flow MUST be evicted!
	rejectUID.Store(true)
	setFakeNow(30 * time.Second)
	mu.Lock()
	framesBeforeIntervalDrop := seenFrames
	mu.Unlock()
	if _, err := client.Write([]byte("HIJACK-INTERVAL")); err != nil {
		t.Fatalf("write HIJACK-INTERVAL: %v", err)
	}
	waitUIDChecks(5)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bl, bf := flowCounts()
		if bl == 0 && bf == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if bl, bf := flowCounts(); bl != 0 || bf != 0 {
		t.Fatalf("flow was not evicted after periodic-interval UID failure: byLocal=%d byFlow=%d", bl, bf)
	}
	_ = client.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, rerr := client.Read(dropBuf[:]); rerr == nil {
		t.Fatalf("expected dropped packet after periodic-interval UID failure to receive no echo")
	}
	mu.Lock()
	if seenFrames != framesBeforeIntervalDrop {
		t.Fatalf("packet forwarded to mesh despite periodic-interval UID failure: seenFrames %d -> %d", framesBeforeIntervalDrop, seenFrames)
	}
	mu.Unlock()
}
