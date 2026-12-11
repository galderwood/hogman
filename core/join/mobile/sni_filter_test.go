package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine/filter"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

func assertValidInboundRSTAck(t *testing.T, raw []byte, wantClientIP netip.Addr, wantClientPort uint16, wantServerIP netip.Addr, wantServerPort uint16, wantSeq, wantAck uint32) {
	t.Helper()
	if len(raw) != 40 {
		t.Fatalf("RST|ACK len = %d, want 40", len(raw))
	}
	if raw[0] != 0x45 || raw[9] != byte(ipproto.TCP) {
		t.Fatalf("invalid IPv4 header ver/ihl=%#x proto=%d", raw[0], raw[9])
	}
	if binary.BigEndian.Uint16(raw[2:4]) != 40 {
		t.Fatalf("IPv4 total len = %d, want 40", binary.BigEndian.Uint16(raw[2:4]))
	}
	// Verifying ones-complement checksum over complete IPv4 header must yield 0.
	if csum := ipChecksum(raw[:20]); csum != 0 {
		t.Fatalf("IPv4 header checksum invalid (residual %#04x != 0)", csum)
	}
	var src4, dst4 [4]byte
	copy(src4[:], raw[12:16])
	copy(dst4[:], raw[16:20])
	if netip.AddrFrom4(src4) != wantServerIP || netip.AddrFrom4(dst4) != wantClientIP {
		t.Fatalf("RST IPs = %v -> %v, want %v -> %v", netip.AddrFrom4(src4), netip.AddrFrom4(dst4), wantServerIP, wantClientIP)
	}
	// Verifying TCP pseudo-header + TCP header checksum must yield 0.
	if tcsum := tcp4Checksum(src4, dst4, raw[20:40]); tcsum != 0 {
		t.Fatalf("TCP checksum invalid (residual %#04x != 0)", tcsum)
	}
	gotSrcPort := binary.BigEndian.Uint16(raw[20:22])
	gotDstPort := binary.BigEndian.Uint16(raw[22:24])
	if gotSrcPort != wantServerPort || gotDstPort != wantClientPort {
		t.Fatalf("RST ports = %d -> %d, want %d -> %d", gotSrcPort, gotDstPort, wantServerPort, wantClientPort)
	}
	gotSeq := binary.BigEndian.Uint32(raw[24:28])
	gotAck := binary.BigEndian.Uint32(raw[28:32])
	if gotSeq != wantSeq || gotAck != wantAck {
		t.Fatalf("RST seq/ack = (%d, %d), want (%d, %d)", gotSeq, gotAck, wantSeq, wantAck)
	}
	gotFlags := packet.TCPFlag(raw[33])
	if gotFlags != (packet.TCPRst | packet.TCPAck) {
		t.Fatalf("RST flags = %#x, want RST|ACK (%#x)", gotFlags, packet.TCPRst|packet.TCPAck)
	}
}

func TestOutboundSNIFilterUnlockedPassThrough(t *testing.T) {
	t.Parallel()
	f := NewOutboundSNIFilter("bobo.pens.example.com")
	srcIP := netip.MustParseAddr("100.64.0.12")
	dstIP := netip.MustParseAddr("100.64.0.9")

	// TCP plaintext on :443, UDP :443, and arbitrary port :8080 all pass when unlocked.
	for _, pkt := range [][]byte{
		buildTestTCP4Packet(srcIP, 40001, dstIP, 443, 100, 1, packet.TCPAck, []byte("GET / HTTP/1.1\r\n\r\n")),
		buildTestTCP4Packet(srcIP, 40002, dstIP, 8080, 100, 1, packet.TCPSyn, nil),
		packet.Generate(packet.UDP4Header{
			IP4Header: packet.IP4Header{IPProto: ipproto.UDP, Src: srcIP, Dst: dstIP},
			SrcPort:   50000,
			DstPort:   443,
		}, []byte("quic-initial")),
	} {
		if resp := f.HandleOutboundPacket(parseTestPacket(pkt), nil, nil); resp != filter.Accept {
			t.Fatalf("unlocked HandleOutboundPacket = %v, want Accept", resp)
		}
	}
}

func TestOutboundSNIFilterSingleAndMultiSegmentPQFIFOFlush(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)

	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	aliceNode := key.NewNode().Public()
	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)

	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return fx.now }
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
	})
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	// 1. Single-segment ClientHello -> direct filter.Accept (zero injectOutbound).
	var outPkts, inPkts [][]byte
	injectOut := func(b []byte) bool { outPkts = append(outPkts, append([]byte(nil), b...)); return true }
	injectIn := func(b []byte) bool { inPkts = append(inPkts, append([]byte(nil), b...)); return true }

	syn := buildTestTCP4Packet(clientIP, 51001, aliceIP, 443, 1000, 0, packet.TCPSyn, nil)
	if resp := f.HandleOutboundPacket(parseTestPacket(syn), injectOut, injectIn); resp != filter.Accept {
		t.Fatalf("single-seg SYN = %v, want Accept", resp)
	}
	ack := buildTestTCP4Packet(clientIP, 51001, aliceIP, 443, 1001, 5000, packet.TCPAck, nil)
	if resp := f.HandleOutboundPacket(parseTestPacket(ack), injectOut, injectIn); resp != filter.Accept {
		t.Fatalf("single-seg bare ACK = %v, want Accept", resp)
	}
	hello1 := buildSyntheticClientHello("photos."+zone, 0)
	chPkt := buildTestTCP4Packet(clientIP, 51001, aliceIP, 443, 1001, 5000, packet.TCPAck|packet.TCPPsh, hello1)
	if resp := f.HandleOutboundPacket(parseTestPacket(chPkt), injectOut, injectIn); resp != filter.Accept {
		t.Fatalf("single-seg ClientHello = %v, want Accept", resp)
	}
	if len(outPkts) != 0 || len(inPkts) != 0 {
		t.Fatalf("single-seg unexpected injections: out=%d in=%d", len(outPkts), len(inPkts))
	}
	// Follow-up application data passes directly.
	appData := buildTestTCP4Packet(clientIP, 51001, aliceIP, 443, 1001+uint32(len(hello1)), 5000, packet.TCPAck|packet.TCPPsh, []byte("tls-app-data"))
	if resp := f.HandleOutboundPacket(parseTestPacket(appData), injectOut, injectIn); resp != filter.Accept {
		t.Fatalf("post-verify app data = %v, want Accept", resp)
	}

	// 2. 2-segment & 3-segment PQ-sized (~1800-byte) ClientHello -> strict FIFO flush via injectOutbound.
	for _, tc := range []struct {
		name     string
		port     uint16
		segments int
	}{
		{name: "pq_2_segments", port: 51002, segments: 2},
		{name: "pq_3_segments", port: 51003, segments: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outPkts = nil
			inPkts = nil

			pqHello := buildSyntheticClientHello("photos."+zone, 1740)
			if len(pqHello) < 1800 {
				t.Fatalf("pqHello len = %d, want >= 1800", len(pqHello))
			}

			synPkt := buildTestTCP4Packet(clientIP, tc.port, aliceIP, 443, 2000, 0, packet.TCPSyn, nil)
			if resp := f.HandleOutboundPacket(parseTestPacket(synPkt), injectOut, injectIn); resp != filter.Accept {
				t.Fatalf("SYN = %v, want Accept", resp)
			}

			chunkSize := len(pqHello) / tc.segments
			var sentPkts [][]byte
			seq := uint32(2001)
			for i := 0; i < tc.segments; i++ {
				start := i * chunkSize
				end := start + chunkSize
				if i == tc.segments-1 {
					end = len(pqHello)
				}
				seg := buildTestTCP4Packet(clientIP, tc.port, aliceIP, 443, seq, 7000, packet.TCPAck|packet.TCPPsh, pqHello[start:end])
				sentPkts = append(sentPkts, seg)
				resp := f.HandleOutboundPacket(parseTestPacket(seg), injectOut, injectIn)
				if resp != filter.DropSilently {
					t.Fatalf("segment %d/%d returned %v, want DropSilently", i+1, tc.segments, resp)
				}
				if i < tc.segments-1 && len(outPkts) != 0 {
					t.Fatalf("segment %d/%d leaked %d packets before ClientHello completed", i+1, tc.segments, len(outPkts))
				}
				seq += uint32(end - start)
			}

			if len(inPkts) != 0 {
				t.Fatalf("unexpected inbound RSTs on valid PQ handshake: %d", len(inPkts))
			}
			if len(outPkts) != tc.segments {
				t.Fatalf("flushed packet count = %d, want %d", len(outPkts), tc.segments)
			}
			for i := range sentPkts {
				if !bytes.Equal(outPkts[i], sentPkts[i]) {
					t.Fatalf("FIFO flush mismatch at index %d", i)
				}
			}

			// Next verified segment flows normally via Accept.
			nextData := buildTestTCP4Packet(clientIP, tc.port, aliceIP, 443, seq, 7000, packet.TCPAck|packet.TCPPsh, []byte("post-pq-data"))
			if resp := f.HandleOutboundPacket(parseTestPacket(nextData), injectOut, injectIn); resp != filter.Accept {
				t.Fatalf("post-PQ verified data = %v, want Accept", resp)
			}
		})
	}
}

func TestOutboundSNIFilterCoreIsolationMalloryAndRejectionsWithValidRST(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)

	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	malloryIP := netip.MustParseAddr("100.64.0.10")
	tombIP := netip.MustParseAddr("100.64.0.11")
	revokedIP := netip.MustParseAddr("100.64.0.13")

	aliceNode := key.NewNode().Public()
	malloryNode := key.NewNode().Public()
	tombNode := key.NewNode().Public()
	revokedNode := key.NewNode().Public()

	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)
	fx.addDelegatedMemberSite(t, "app.mallory."+zone, testMemberMallory, "mallory", malloryNode, 1)
	fx.addDirectServerSite(t, "gone."+zone, testMemberTomb, "tomb", tombNode, 2, true)
	fx.addDirectServerSite(t, "revoked."+zone, testMemberRevoked, "rev", revokedNode, 1, false)
	fx.addSiteRevocation(t, 1, nil, "revoked."+zone)

	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return fx.now }
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:    fx.coreNode,
		aliceIP:   aliceNode,
		malloryIP: malloryNode,
		tombIP:    tombNode,
		revokedIP: revokedNode,
	})
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	runHandshake := func(port uint16, dstIP netip.Addr, payload []byte) (filter.Response, [][]byte) {
		var inPkts [][]byte
		injectIn := func(b []byte) bool { inPkts = append(inPkts, append([]byte(nil), b...)); return true }
		syn := buildTestTCP4Packet(clientIP, port, dstIP, 443, 500, 0, packet.TCPSyn, nil)
		if resp := f.HandleOutboundPacket(parseTestPacket(syn), nil, injectIn); resp != filter.Accept {
			t.Fatalf("port %d dst %v SYN = %v, want Accept", port, dstIP, resp)
		}
		data := buildTestTCP4Packet(clientIP, port, dstIP, 443, 501, 9001, packet.TCPAck|packet.TCPPsh, payload)
		resp := f.HandleOutboundPacket(parseTestPacket(data), nil, injectIn)
		return resp, inPkts
	}

	// 1. home.<zone> allowed ONLY to 100.64.0.1 + coreNodePub.
	if resp, rsts := runHandshake(52001, coreIP, buildSyntheticClientHello("home."+zone, 0)); resp != filter.Accept || len(rsts) != 0 {
		t.Fatalf("home.<zone> -> core = (%v, rsts=%d), want Accept + 0 RST", resp, len(rsts))
	}

	// 2. Valid delegated member site app.mallory.<zone> allowed to Mallory's attested peer.
	if resp, rsts := runHandshake(52002, malloryIP, buildSyntheticClientHello("app.mallory."+zone, 0)); resp != filter.Accept || len(rsts) != 0 {
		t.Fatalf("app.mallory.<zone> -> mallory = (%v, rsts=%d), want Accept + 0 RST", resp, len(rsts))
	}

	// 3. Every invalid SNI / destination combination must drop AND inject a valid IPv4/TCP RST|ACK.
	rejectCases := []struct {
		name    string
		port    uint16
		dst     netip.Addr
		payload []byte
	}{
		{name: "home_to_non_core", port: 52010, dst: malloryIP, payload: buildSyntheticClientHello("home."+zone, 0)},
		{name: "site_to_core", port: 52011, dst: coreIP, payload: buildSyntheticClientHello("photos."+zone, 0)},
		{name: "alice_site_to_mallory", port: 52012, dst: malloryIP, payload: buildSyntheticClientHello("photos."+zone, 0)},
		{name: "mallory_site_to_alice", port: 52013, dst: aliceIP, payload: buildSyntheticClientHello("app.mallory."+zone, 0)},
		{name: "plaintext_http_on_443", port: 52014, dst: aliceIP, payload: []byte("GET / HTTP/1.1\r\nHost: photos." + zone + "\r\n\r\n")},
		{name: "raw_ip_sni", port: 52015, dst: aliceIP, payload: buildSyntheticClientHello("100.64.0.9", 0)},
		{name: "missing_sni", port: 52016, dst: aliceIP, payload: buildSyntheticClientHello("", 0)},
		{name: "nodes_subdomain", port: 52017, dst: aliceIP, payload: buildSyntheticClientHello("alice.nodes."+zone, 0)},
		{name: "bare_zone", port: 52018, dst: coreIP, payload: buildSyntheticClientHello(zone, 0)},
		{name: "external_sni", port: 52019, dst: aliceIP, payload: buildSyntheticClientHello("example.com", 0)},
		{name: "tombstone_unshared", port: 52020, dst: tombIP, payload: buildSyntheticClientHello("gone."+zone, 0)},
		{name: "revoked_site", port: 52021, dst: revokedIP, payload: buildSyntheticClientHello("revoked."+zone, 0)},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			resp, rsts := runHandshake(tc.port, tc.dst, tc.payload)
			if resp != filter.DropSilently {
				t.Fatalf("%s: resp = %v, want DropSilently", tc.name, resp)
			}
			if len(rsts) != 1 {
				t.Fatalf("%s: inbound RST count = %d, want 1", tc.name, len(rsts))
			}
			assertValidInboundRSTAck(t, rsts[0], clientIP, tc.port, tc.dst, 443, 9001, 501+uint32(len(tc.payload)))
		})
	}

	// 4. Non-contiguous TCP sequence in pending flow triggers drop + RST|ACK.
	t.Run("non_contiguous_seq_rejected", func(t *testing.T) {
		var rsts [][]byte
		injectIn := func(b []byte) bool { rsts = append(rsts, append([]byte(nil), b...)); return true }
		syn := buildTestTCP4Packet(clientIP, 52030, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
		if f.HandleOutboundPacket(parseTestPacket(syn), nil, injectIn) != filter.Accept {
			t.Fatal("SYN failed")
		}
		badSeq := buildTestTCP4Packet(clientIP, 52030, aliceIP, 443, 150, 888, packet.TCPAck, buildSyntheticClientHello("photos."+zone, 0))
		if f.HandleOutboundPacket(parseTestPacket(badSeq), nil, injectIn) != filter.DropSilently || len(rsts) != 1 {
			t.Fatalf("non-contiguous seq should drop + RST (rsts=%d)", len(rsts))
		}
		assertValidInboundRSTAck(t, rsts[0], clientIP, 52030, aliceIP, 443, 888, 150+uint32(len(buildSyntheticClientHello("photos."+zone, 0))))
	})

	// 5. > 16 queued packets in pending flow triggers drop + RST|ACK.
	t.Run("too_many_queued_segments_rejected", func(t *testing.T) {
		var rsts [][]byte
		injectIn := func(b []byte) bool { rsts = append(rsts, append([]byte(nil), b...)); return true }
		syn := buildTestTCP4Packet(clientIP, 52031, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
		if f.HandleOutboundPacket(parseTestPacket(syn), nil, injectIn) != filter.Accept {
			t.Fatal("SYN failed")
		}
		hello := buildSyntheticClientHello("photos."+zone, 0)
		seq := uint32(101)
		for i := 0; i < maxPendingQueuedPackets; i++ {
			seg := buildTestTCP4Packet(clientIP, 52031, aliceIP, 443, seq, 777, packet.TCPAck, hello[i:i+1])
			if f.HandleOutboundPacket(parseTestPacket(seg), nil, injectIn) != filter.DropSilently {
				t.Fatalf("1-byte seg %d should buffer", i)
			}
			seq++
		}
		if len(rsts) != 0 {
			t.Fatalf("unexpected early RST after %d buffered segments", maxPendingQueuedPackets)
		}
		seg17 := buildTestTCP4Packet(clientIP, 52031, aliceIP, 443, seq, 777, packet.TCPAck, hello[maxPendingQueuedPackets:])
		if f.HandleOutboundPacket(parseTestPacket(seg17), nil, injectIn) != filter.DropSilently || len(rsts) != 1 {
			t.Fatalf("17th segment must reject + RST (rsts=%d)", len(rsts))
		}
	})

	// 6. Pending flow idle timeout (> 5s) drops + injects RST|ACK.
	t.Run("pending_idle_timeout_rejected", func(t *testing.T) {
		var rsts [][]byte
		injectIn := func(b []byte) bool { rsts = append(rsts, append([]byte(nil), b...)); return true }
		curTime := fx.now
		f.nowFn = func() time.Time { return curTime }
		defer func() { f.nowFn = func() time.Time { return fx.now } }()

		syn := buildTestTCP4Packet(clientIP, 52035, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
		if f.HandleOutboundPacket(parseTestPacket(syn), nil, injectIn) != filter.Accept {
			t.Fatal("SYN failed")
		}
		curTime = curTime.Add(pendingFlowIdleTimeout + time.Second)
		ch := buildTestTCP4Packet(clientIP, 52035, aliceIP, 443, 101, 777, packet.TCPAck, buildSyntheticClientHello("photos."+zone, 0))
		if f.HandleOutboundPacket(parseTestPacket(ch), nil, injectIn) != filter.DropSilently || len(rsts) != 1 {
			t.Fatalf("expired pending flow must reject + RST (rsts=%d)", len(rsts))
		}
	})

	// 7. Oversized ClientHello (> 16 KiB) drops + injects RST|ACK.
	t.Run("oversized_client_hello_rejected", func(t *testing.T) {
		var rsts [][]byte
		injectIn := func(b []byte) bool { rsts = append(rsts, append([]byte(nil), b...)); return true }
		syn := buildTestTCP4Packet(clientIP, 52036, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
		if f.HandleOutboundPacket(parseTestPacket(syn), nil, injectIn) != filter.Accept {
			t.Fatal("SYN failed")
		}
		// Craft a TLS handshake record header claiming > 16 KiB.
		oversized := make([]byte, 1200)
		oversized[0] = 0x16
		oversized[1] = 0x03
		oversized[2] = 0x01
		binary.BigEndian.PutUint16(oversized[3:5], 16384)
		oversized[5] = 0x01
		oversized[6] = 0x00
		oversized[7] = 0x40 // 16384 handshake body -> 4+16384 > MaxClientHelloBytes-5
		oversized[8] = 0x00
		ch := buildTestTCP4Packet(clientIP, 52036, aliceIP, 443, 101, 777, packet.TCPAck, oversized)
		if f.HandleOutboundPacket(parseTestPacket(ch), nil, injectIn) != filter.DropSilently || len(rsts) != 1 {
			t.Fatalf("oversized ClientHello must reject + RST (rsts=%d)", len(rsts))
		}
	})

	// 8. Bare FIN removes a verified flow so subsequent data segments without a new SYN are rejected + RST.
	t.Run("fin_closes_verified_flow", func(t *testing.T) {
		var rsts [][]byte
		injectIn := func(b []byte) bool { rsts = append(rsts, append([]byte(nil), b...)); return true }
		hello := buildSyntheticClientHello("photos."+zone, 0)
		syn := buildTestTCP4Packet(clientIP, 52037, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
		ch := buildTestTCP4Packet(clientIP, 52037, aliceIP, 443, 101, 500, packet.TCPAck, hello)
		fin := buildTestTCP4Packet(clientIP, 52037, aliceIP, 443, 101+uint32(len(hello)), 500, packet.TCPFin|packet.TCPAck, nil)
		afterFin := buildTestTCP4Packet(clientIP, 52037, aliceIP, 443, 102+uint32(len(hello)), 500, packet.TCPAck, []byte("late-data"))
		if f.HandleOutboundPacket(parseTestPacket(syn), nil, injectIn) != filter.Accept ||
			f.HandleOutboundPacket(parseTestPacket(ch), nil, injectIn) != filter.Accept ||
			f.HandleOutboundPacket(parseTestPacket(fin), nil, injectIn) != filter.Accept {
			t.Fatal("SYN/ClientHello/FIN sequence should be accepted")
		}
		if f.HandleOutboundPacket(parseTestPacket(afterFin), nil, injectIn) != filter.DropSilently || len(rsts) != 1 {
			t.Fatalf("data after FIN must be rejected + RST (rsts=%d)", len(rsts))
		}
	})

	// 9. gatePending allows ONLY home.<zone> to core and rejects all other peers/SNIs.
	t.Run("gate_pending_core_home_only", func(t *testing.T) {
		f.SetLockState(fx.mgr, true, true, fx.corePub)
		defer f.SetLockState(fx.mgr, true, false, fx.corePub)

		// SYN to Alice during gatePending is dropped immediately.
		synAlice := buildTestTCP4Packet(clientIP, 52040, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
		if f.HandleOutboundPacket(parseTestPacket(synAlice), nil, nil) != filter.DropSilently {
			t.Fatal("gatePending must block SYN to non-core peer")
		}
		// home.<zone> to core is allowed during gatePending.
		if resp, rsts := runHandshake(52041, coreIP, buildSyntheticClientHello("home."+zone, 0)); resp != filter.Accept || len(rsts) != 0 {
			t.Fatalf("gatePending home.<zone> -> core = (%v, rsts=%d), want Accept", resp, len(rsts))
		}
		// Non-home SNI to core during gatePending is rejected + RST.
		if resp, rsts := runHandshake(52042, coreIP, buildSyntheticClientHello("photos."+zone, 0)); resp != filter.DropSilently || len(rsts) != 1 {
			t.Fatalf("gatePending non-home -> core = (%v, rsts=%d), want Drop+RST", resp, len(rsts))
		}
	})
}

func TestOutboundSNIFilterMidConnectionIPSwapTOCTOUAndPinViolation(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)

	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	aliceNode := key.NewNode().Public()
	attackerNode := key.NewNode().Public()

	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)

	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return fx.now }
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
	})
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	var rsts [][]byte
	injectIn := func(b []byte) bool { rsts = append(rsts, append([]byte(nil), b...)); return true }

	// Establish verified TLS flow to Alice.
	syn := buildTestTCP4Packet(clientIP, 53001, aliceIP, 443, 1000, 0, packet.TCPSyn, nil)
	hello := buildSyntheticClientHello("photos."+zone, 0)
	ch := buildTestTCP4Packet(clientIP, 53001, aliceIP, 443, 1001, 4000, packet.TCPAck|packet.TCPPsh, hello)
	if f.HandleOutboundPacket(parseTestPacket(syn), nil, injectIn) != filter.Accept {
		t.Fatal("SYN rejected")
	}
	if f.HandleOutboundPacket(parseTestPacket(ch), nil, injectIn) != filter.Accept {
		t.Fatal("ClientHello rejected")
	}

	// Compromised control swaps 100.64.0.9 to attackerNode mid-connection!
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: attackerNode,
	})
	postSwap := buildTestTCP4Packet(clientIP, 53001, aliceIP, 443, 1001+uint32(len(hello)), 4000, packet.TCPAck|packet.TCPPsh, []byte("secret-cookie"))
	if resp := f.HandleOutboundPacket(parseTestPacket(postSwap), nil, injectIn); resp != filter.DropSilently {
		t.Fatalf("post-swap data = %v, want DropSilently", resp)
	}
	if len(rsts) != 1 {
		t.Fatalf("post-swap inbound RST count = %d, want 1", len(rsts))
	}
	assertValidInboundRSTAck(t, rsts[0], clientIP, 53001, aliceIP, 443, 4000, 1001+uint32(len(hello))+uint32(len("secret-cookie")))

	// Restore Alice, establish a second verified flow, then latch LockPinViolation -> must drop + RST.
	rsts = nil
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
	})
	syn2 := buildTestTCP4Packet(clientIP, 53002, aliceIP, 443, 2000, 0, packet.TCPSyn, nil)
	ch2 := buildTestTCP4Packet(clientIP, 53002, aliceIP, 443, 2001, 5000, packet.TCPAck|packet.TCPPsh, hello)
	if f.HandleOutboundPacket(parseTestPacket(syn2), nil, injectIn) != filter.Accept ||
		f.HandleOutboundPacket(parseTestPacket(ch2), nil, injectIn) != filter.Accept {
		t.Fatal("second flow setup failed")
	}
	_ = fx.mgr.CheckLockPin(context.Background(), nil, nil)
	postPin := buildTestTCP4Packet(clientIP, 53002, aliceIP, 443, 2001+uint32(len(hello)), 5000, packet.TCPAck|packet.TCPPsh, []byte("after-pin-violation"))
	if resp := f.HandleOutboundPacket(parseTestPacket(postPin), nil, injectIn); resp != filter.DropSilently || len(rsts) != 1 {
		t.Fatalf("post-pin-violation data = (%v, rsts=%d), want Drop+RST", resp, len(rsts))
	}
}

func TestOutboundSNIFilterProtocolTransportAndGossipPortInvariants(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)

	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	unknownIP := netip.MustParseAddr("100.64.0.99")
	aliceNode := key.NewNode().Public()

	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return fx.now }
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
	})
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	// 1. UDP :443 (QUIC/HTTP3) dropped.
	quic := packet.Generate(packet.UDP4Header{
		IP4Header: packet.IP4Header{IPProto: ipproto.UDP, Src: clientIP, Dst: aliceIP},
		SrcPort:   55000,
		DstPort:   443,
	}, []byte("quic-client-initial"))
	if f.HandleOutboundPacket(parseTestPacket(quic), nil, nil) != filter.DropSilently {
		t.Fatal("UDP :443 (QUIC) must be dropped")
	}

	// 2. Direct UDP :53 to core dropped (apps must use SplitDNSStub).
	rawDNS := packet.Generate(packet.UDP4Header{
		IP4Header: packet.IP4Header{IPProto: ipproto.UDP, Src: clientIP, Dst: coreIP},
		SrcPort:   55001,
		DstPort:   53,
	}, make([]byte, 32))
	if f.HandleOutboundPacket(parseTestPacket(rawDNS), nil, nil) != filter.DropSilently {
		t.Fatal("direct UDP :53 to core must be dropped")
	}

	// 3. ICMPv4 dropped.
	icmp := packet.Generate(packet.ICMP4Header{
		IP4Header: packet.IP4Header{IPProto: ipproto.ICMPv4, Src: clientIP, Dst: aliceIP},
		Type:      packet.ICMP4EchoRequest,
	}, []byte("ping"))
	if f.HandleOutboundPacket(parseTestPacket(icmp), nil, nil) != filter.DropSilently {
		t.Fatal("ICMPv4 must be dropped when locked")
	}

	// 4. IPv6 TCP :443 dropped.
	v6 := make([]byte, 60)
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], 20)
	v6[6] = byte(ipproto.TCP)
	v6[7] = 64
	s6 := netip.MustParseAddr("fd7a:115c:a1e0::12").As16()
	d6 := netip.MustParseAddr("fd7a:115c:a1e0::9").As16()
	copy(v6[8:24], s6[:])
	copy(v6[24:40], d6[:])
	binary.BigEndian.PutUint16(v6[40:42], 55002)
	binary.BigEndian.PutUint16(v6[42:44], 443)
	v6[52] = 0x50
	v6[53] = byte(packet.TCPSyn)
	if f.HandleOutboundPacket(parseTestPacket(v6), nil, nil) != filter.DropSilently {
		t.Fatal("IPv6 packet must be dropped when locked")
	}

	// 5. IPv4 fragments (both MF=1 first fragment and offset>0 subsequent fragment) dropped.
	fragMF := buildTestTCP4Packet(clientIP, 55003, aliceIP, 443, 1, 0, packet.TCPSyn, nil)
	binary.BigEndian.PutUint16(fragMF[6:8], 0x2000) // MF=1
	if f.HandleOutboundPacket(parseTestPacket(fragMF), nil, nil) != filter.DropSilently {
		t.Fatal("IPv4 MF=1 fragment must be dropped")
	}
	fragOff := buildTestTCP4Packet(clientIP, 55004, aliceIP, 443, 1, 0, packet.TCPSyn, nil)
	binary.BigEndian.PutUint16(fragOff[6:8], 0x0010) // offset > 0
	if f.HandleOutboundPacket(parseTestPacket(fragOff), nil, nil) != filter.DropSilently {
		t.Fatal("IPv4 non-zero-offset fragment must be dropped")
	}

	// 6. TFO SYN-with-payload dropped.
	tfoSyn := buildTestTCP4Packet(clientIP, 55005, aliceIP, 443, 10, 0, packet.TCPSyn, []byte("tfo-unverified"))
	if f.HandleOutboundPacket(parseTestPacket(tfoSyn), nil, nil) != filter.DropSilently {
		t.Fatal("TFO SYN-with-payload must be dropped")
	}

	// 7. Non-443/non-41645 TCP port (:80) dropped.
	httpSyn := buildTestTCP4Packet(clientIP, 55006, aliceIP, 80, 10, 0, packet.TCPSyn, nil)
	if f.HandleOutboundPacket(parseTestPacket(httpSyn), nil, nil) != filter.DropSilently {
		t.Fatal("TCP :80 must be dropped when locked")
	}

	// 8. TCP :41645 (RevLogWGPort) is CLOSED when no AllowRevLogTargets lease is
	// active, and open ONLY to leased (dstIP, dstPub) non-core peers while active.
	aliceRaw := penlock.NodePublicBytes(aliceNode)
	gossipAlice := buildTestTCP4Packet(clientIP, 55007, aliceIP, penlockrt.RevLogWGPort, 10, 0, packet.TCPSyn, nil)
	if f.HandleOutboundPacket(parseTestPacket(gossipAlice), nil, nil) != filter.DropSilently {
		t.Fatal("TCP :41645 must be dropped when no AllowRevLogTargets lease is active")
	}

	// Lease with wrong pubkey for aliceIP must NOT admit aliceIP.
	wrongPub := penlock.NodePublicBytes(key.NewNode().Public())
	relWrong := f.AllowRevLogTargets(map[netip.Addr][penlock.PubKeySize]byte{aliceIP: wrongPub})
	if f.HandleOutboundPacket(parseTestPacket(gossipAlice), nil, nil) != filter.DropSilently {
		t.Fatal("TCP :41645 with mismatched lease pubkey must be dropped")
	}
	relWrong()

	// Overlapping leases for Alice compose cleanly; releasing lease 1 keeps lease 2 active.
	relAlice1 := f.AllowRevLogTargets(map[netip.Addr][penlock.PubKeySize]byte{aliceIP: aliceRaw})
	relAlice2 := f.AllowRevLogTargets(map[netip.Addr][penlock.PubKeySize]byte{aliceIP: aliceRaw})
	if f.HandleOutboundPacket(parseTestPacket(gossipAlice), nil, nil) != filter.Accept {
		t.Fatal("TCP :41645 to leased verified non-core peer must be accepted")
	}
	relAlice1()
	if f.HandleOutboundPacket(parseTestPacket(gossipAlice), nil, nil) != filter.Accept {
		t.Fatal("TCP :41645 must remain accepted while overlapping lease 2 is still active")
	}
	gossipCore := buildTestTCP4Packet(clientIP, 55008, coreIP, penlockrt.RevLogWGPort, 10, 0, packet.TCPSyn, nil)
	if f.HandleOutboundPacket(parseTestPacket(gossipCore), nil, nil) != filter.DropSilently {
		t.Fatal("TCP :41645 to core (100.64.0.1) must be dropped")
	}
	gossipUnknown := buildTestTCP4Packet(clientIP, 55009, unknownIP, penlockrt.RevLogWGPort, 10, 0, packet.TCPSyn, nil)
	if f.HandleOutboundPacket(parseTestPacket(gossipUnknown), nil, nil) != filter.DropSilently {
		t.Fatal("TCP :41645 to unknown peer must be dropped")
	}

	// M1: Before coreNodePub is pinned (zero corePub), TCP :41645 MUST be blocked even with lease.
	f.SetLockState(fx.mgr, true, true, [penlock.PubKeySize]byte{})
	if f.HandleOutboundPacket(parseTestPacket(gossipAlice), nil, nil) != filter.DropSilently {
		t.Fatal("TCP :41645 must be blocked before coreNodePub is verified")
	}
	// M1: Once coreNodePub is pinned during gatePending, TCP :41645 to leased
	// verified non-revoked non-core peer IS allowed for bootstrap revlog gossip
	// while user TCP :443 to Alice remains blocked.
	f.SetLockState(fx.mgr, true, true, fx.corePub)
	if f.HandleOutboundPacket(parseTestPacket(gossipAlice), nil, nil) != filter.Accept {
		t.Fatal("TCP :41645 must be accepted during gatePending once coreNodePub is pinned and leased")
	}
	userSynAlice := buildTestTCP4Packet(clientIP, 55010, aliceIP, 443, 10, 0, packet.TCPSyn, nil)
	if f.HandleOutboundPacket(parseTestPacket(userSynAlice), nil, nil) != filter.DropSilently {
		t.Fatal("user TCP :443 to non-core peer must remain blocked during gatePending")
	}
	// M2: TCP :41645 rejects TFO SYN-with-payload, SYN+RST, SYN+FIN, and revoked server peer.
	f.SetLockState(fx.mgr, true, false, fx.corePub)
	gossipTFO := buildTestTCP4Packet(clientIP, 55011, aliceIP, penlockrt.RevLogWGPort, 10, 0, packet.TCPSyn, []byte("tfo"))
	if f.HandleOutboundPacket(parseTestPacket(gossipTFO), nil, nil) != filter.DropSilently {
		t.Fatal("TCP :41645 TFO SYN-with-payload must be dropped")
	}
	gossipSynRst := buildTestTCP4Packet(clientIP, 55012, aliceIP, penlockrt.RevLogWGPort, 10, 0, packet.TCPSyn|packet.TCPRst, nil)
	if f.HandleOutboundPacket(parseTestPacket(gossipSynRst), nil, nil) != filter.DropSilently {
		t.Fatal("TCP :41645 SYN+RST must be dropped")
	}
	gossipSynFin := buildTestTCP4Packet(clientIP, 55013, aliceIP, penlockrt.RevLogWGPort, 10, 0, packet.TCPSyn|packet.TCPFin, nil)
	if f.HandleOutboundPacket(parseTestPacket(gossipSynFin), nil, nil) != filter.DropSilently {
		t.Fatal("TCP :41645 SYN+FIN must be dropped")
	}
	// Releasing final lease closes :41645 immediately; re-acquiring opens it until revoked.
	relAlice2()
	if f.HandleOutboundPacket(parseTestPacket(gossipAlice), nil, nil) != filter.DropSilently {
		t.Fatal("TCP :41645 must close immediately after final lease release")
	}
	relAlice3 := f.AllowRevLogTargets(map[netip.Addr][penlock.PubKeySize]byte{aliceIP: aliceRaw})
	defer relAlice3()
	// Revoke Alice's server node_pubkey and verify :41645 is immediately blocked even while leased.
	revRaw, err := penlock.SignRevocationEntry(fx.ownerPriv, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  fx.stateID[:],
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: fx.genesis[:],
		IssuedAt:    fx.now.Unix(),
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     aliceRaw[:],
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fx.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		t.Fatal(err)
	}
	if f.HandleOutboundPacket(parseTestPacket(gossipAlice), nil, nil) != filter.DropSilently {
		t.Fatal("TCP :41645 to revoked server peer must be dropped")
	}
}

func TestOutboundSNIFilterAttachTunnelChainsAfterDNSStub(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)

	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")

	stub := NewSplitDNSStub(zone, nil)
	defer stub.Close()
	stub.UpdatePen(clientIP, coreIP, map[netip.Addr]key.NodePublic{coreIP: fx.coreNode}, true)

	dnsHandled := make(chan struct{}, 1)
	stub.forwardPen = func(_ context.Context, _ []byte, _ netip.Addr) ([]byte, error) {
		select {
		case dnsHandled <- struct{}{}:
		default:
		}
		return nil, context.DeadlineExceeded
	}

	sniFilter := NewOutboundSNIFilter(zone)
	sniFilter.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{coreIP: fx.coreNode})
	sniFilter.SetLockState(fx.mgr, true, false, fx.corePub)

	bus := eventbus.New()
	defer bus.Close()
	mtun := newMockTUN()
	w := tstun.Wrap(noopLogf, mtun, new(usermetric.Registry), bus)
	defer w.Close()
	stub.AttachTunnel(w)
	sniFilter.AttachTunnel(w)
	defer sniFilter.Close()

	// UDP query to SplitDNSStubIP:53 must still reach SplitDNSStub even while sniFilter is locked!
	dnsPkt := packet.Generate(packet.UDP4Header{
		IP4Header: packet.IP4Header{IPProto: ipproto.UDP, Src: clientIP, Dst: SplitDNSStubIP},
		SrcPort:   54321,
		DstPort:   53,
	}, packQuery(t, "home."+zone, 1))
	res := w.PreFilterPacketOutboundToWireGuardEngineIntercept(parseTestPacket(dnsPkt), w)
	if res != filter.DropSilently {
		t.Fatalf("chained DNS stub returned %v, want DropSilently", res)
	}
	select {
	case <-dnsHandled:
	case <-time.After(2 * time.Second):
		t.Fatal("SplitDNSStub never received 100.100.100.100:53 query after sniFilter.AttachTunnel")
	}
}

func TestOutboundSNIFilterConcurrentRaceSafety(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)
	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	aliceNode := key.NewNode().Public()
	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)

	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return fx.now }
	peers := map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
	}
	f.UpdatePen(zone, coreIP, peers)
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	hello := buildSyntheticClientHello("photos."+zone, 0)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 64; i++ {
				port := uint16(40000 + id*200 + i)
				syn := buildTestTCP4Packet(clientIP, port, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
				ch := buildTestTCP4Packet(clientIP, port, aliceIP, 443, 101, 50, packet.TCPAck, hello)
				_ = f.HandleOutboundPacket(parseTestPacket(syn), func([]byte) bool { return true }, func([]byte) bool { return true })
				_ = f.HandleOutboundPacket(parseTestPacket(ch), func([]byte) bool { return true }, func([]byte) bool { return true })
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 32; i++ {
			f.UpdatePen(zone, coreIP, peers)
			f.SetLockState(fx.mgr, true, false, fx.corePub)
		}
	}()
	wg.Wait()
	f.ResetFlows()
}

func TestOutboundSNIFilterRealTSTUNMultiSegmentPQFlush(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)
	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	aliceNode := key.NewNode().Public()
	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)

	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return fx.now }
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
	})
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	bus := eventbus.New()
	defer bus.Close()
	mtun := newMockTUN()
	w := tstun.Wrap(noopLogf, mtun, new(usermetric.Registry), bus)
	defer w.Close()
	f.AttachTunnel(w)
	defer f.Close()
	w.Start()

	// Build a ~3.6 KiB PQ hybrid TLS 1.3 ClientHello split into 4 segments so
	// flushing exercises tstun's real capacity-1 injectionQueue under backpressure.
	hello := buildSyntheticClientHello("photos."+zone, 3400)
	const numSegs = 4
	segSize := len(hello) / numSegs
	var segPayloads [][]byte
	for i := 0; i < numSegs; i++ {
		start := i * segSize
		end := start + segSize
		if i == numSegs-1 {
			end = len(hello)
		}
		segPayloads = append(segPayloads, hello[start:end])
	}

	received := make(chan []byte, numSegs+2)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		iq := w.InjectionQueue()
		slab := make([]byte, 64*1024)
		pkts := make([]tun.ReadPacket, 1)
		for i := 0; i < numSegs; i++ {
			n, err := iq.Read(slab, pkts)
			if err != nil || n == 0 {
				return
			}
			cp := bytes.Clone(slab[pkts[0].Offset : pkts[0].Offset+pkts[0].Size])
			received <- cp
			// Introduce slight backpressure so a non-blocking TryInjectOutbound
			// into depth-1 injectionQueue would drop segments 2..4.
			time.Sleep(5 * time.Millisecond)
		}
	}()

	const srcPort = uint16(54300)
	syn := buildTestTCP4Packet(clientIP, srcPort, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
	if res := w.PreFilterPacketOutboundToWireGuardEngineIntercept(parseTestPacket(syn), w); res != filter.Accept {
		t.Fatalf("SYN = %v, want Accept", res)
	}
	seq := uint32(101)
	for i, seg := range segPayloads {
		pkt := buildTestTCP4Packet(clientIP, srcPort, aliceIP, 443, seq, 50, packet.TCPAck, seg)
		if res := w.PreFilterPacketOutboundToWireGuardEngineIntercept(parseTestPacket(pkt), w); res != filter.DropSilently {
			t.Fatalf("seg %d = %v, want DropSilently (queued/flushed asynchronously)", i, res)
		}
		seq += uint32(len(seg))
	}

	var reassembled []byte
	wantSeq := uint32(101)
	for i := 0; i < numSegs; i++ {
		select {
		case got := <-received:
			ihl := int(got[0]&0x0f) * 4
			tcpHdr := got[ihl:]
			gotSeq := binary.BigEndian.Uint32(tcpHdr[4:8])
			tcpLen := int(tcpHdr[12]>>4) * 4
			gotPayload := tcpHdr[tcpLen:]
			if gotSeq != wantSeq {
				t.Fatalf("segment %d seq = %d, want %d (FIFO broken)", i, gotSeq, wantSeq)
			}
			wantSeq += uint32(len(gotPayload))
			reassembled = append(reassembled, gotPayload...)
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for flushed PQ ClientHello segment %d/%d", i+1, numSegs)
		}
	}
	if !bytes.Equal(reassembled, hello) {
		t.Fatalf("reassembled PQ ClientHello len=%d mismatch want len=%d", len(reassembled), len(hello))
	}
	<-readDone
}

func TestOutboundSNIFilterDuplicateSegment1Retransmission(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)
	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	aliceNode := key.NewNode().Public()
	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)

	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return fx.now }
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
	})
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	hello := buildSyntheticClientHello("photos."+zone, 1800)
	mid := len(hello) / 2
	seg1, seg2 := hello[:mid], hello[mid:]

	var flushed [][]byte
	var rsts [][]byte
	injectOut := func(pkt []byte) bool { flushed = append(flushed, bytes.Clone(pkt)); return true }
	injectIn := func(pkt []byte) bool { rsts = append(rsts, bytes.Clone(pkt)); return true }

	// 1. Exact retransmission of seg1 is dropped silently and seg2 still completes handshake.
	syn := buildTestTCP4Packet(clientIP, 56001, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
	if f.HandleOutboundPacket(parseTestPacket(syn), injectOut, injectIn) != filter.Accept {
		t.Fatal("SYN must be accepted")
	}
	p1 := buildTestTCP4Packet(clientIP, 56001, aliceIP, 443, 101, 50, packet.TCPAck, seg1)
	if f.HandleOutboundPacket(parseTestPacket(p1), injectOut, injectIn) != filter.DropSilently {
		t.Fatal("seg1 must be buffered")
	}
	// Exact duplicate retransmission of seg1.
	if f.HandleOutboundPacket(parseTestPacket(p1), injectOut, injectIn) != filter.DropSilently {
		t.Fatal("duplicate seg1 must be dropped silently")
	}
	if len(rsts) != 0 {
		t.Fatalf("duplicate seg1 retransmission must NOT emit RST|ACK (got %d)", len(rsts))
	}
	p2 := buildTestTCP4Packet(clientIP, 56001, aliceIP, 443, 101+uint32(len(seg1)), 50, packet.TCPAck, seg2)
	if f.HandleOutboundPacket(parseTestPacket(p2), injectOut, injectIn) != filter.DropSilently {
		t.Fatal("seg2 completion must flush queued segments")
	}
	if len(rsts) != 0 || len(flushed) != 2 {
		t.Fatalf("after duplicate seg1 + seg2: flushed=%d rsts=%d, want (2, 0)", len(flushed), len(rsts))
	}

	// 2. Conflicting bytes retransmitted at seg1 seq (evasion attempt) MUST emit RST|ACK!
	syn2 := buildTestTCP4Packet(clientIP, 56002, aliceIP, 443, 200, 0, packet.TCPSyn, nil)
	_ = f.HandleOutboundPacket(parseTestPacket(syn2), injectOut, injectIn)
	p1b := buildTestTCP4Packet(clientIP, 56002, aliceIP, 443, 201, 50, packet.TCPAck, seg1)
	_ = f.HandleOutboundPacket(parseTestPacket(p1b), injectOut, injectIn)
	tamperedSeg1 := bytes.Clone(seg1)
	tamperedSeg1[0] ^= 0xff
	p1Tampered := buildTestTCP4Packet(clientIP, 56002, aliceIP, 443, 201, 50, packet.TCPAck, tamperedSeg1)
	if f.HandleOutboundPacket(parseTestPacket(p1Tampered), injectOut, injectIn) != filter.DropSilently || len(rsts) != 1 {
		t.Fatalf("conflicting bytes retransmission must be rejected + RST (rsts=%d)", len(rsts))
	}
}

func TestOutboundSNIFilterActiveFlowRevocationAndUnshareEnforcement(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)
	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	bobIP := netip.MustParseAddr("100.64.0.10")
	aliceNode := key.NewNode().Public()
	bobNode := key.NewNode().Public()
	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)
	fx.addDirectServerSite(t, "notes."+zone, testMemberTomb, "bob", bobNode, 1, false)

	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return fx.now }
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
		bobIP:   bobNode,
	})
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	// Subtest A: Established verified flow gets immediate RST|ACK after site unshare tombstone.
	t.Run("unshare_tombstone_resets_active_flow", func(t *testing.T) {
		var rsts [][]byte
		injectIn := func(pkt []byte) bool { rsts = append(rsts, bytes.Clone(pkt)); return true }
		hello := buildSyntheticClientHello("photos."+zone, 0)
		syn := buildTestTCP4Packet(clientIP, 57001, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
		ch := buildTestTCP4Packet(clientIP, 57001, aliceIP, 443, 101, 50, packet.TCPAck, hello)
		if f.HandleOutboundPacket(parseTestPacket(syn), nil, injectIn) != filter.Accept {
			t.Fatal("SYN rejected")
		}
		if f.HandleOutboundPacket(parseTestPacket(ch), nil, injectIn) != filter.Accept {
			t.Fatal("ClientHello rejected")
		}
		// Data segment before unshare passes.
		d1 := buildTestTCP4Packet(clientIP, 57001, aliceIP, 443, 101+uint32(len(hello)), 50, packet.TCPAck, []byte("before-unshare"))
		if f.HandleOutboundPacket(parseTestPacket(d1), nil, injectIn) != filter.Accept || len(rsts) != 0 {
			t.Fatalf("data before unshare failed: rsts=%d", len(rsts))
		}

		// Merge signed unshare tombstone (SiteSeq=2, NodePubKey=nil) -> bumps StateGeneration().
		tombRaw, err := penlock.SignSiteAttestation(fx.ownerPriv, penlock.SiteAttestation{
			Version:       penlock.SchemaVersion,
			PenZone:       zone,
			TKAStateID:    fx.stateID[:],
			FQDN:          "photos." + zone,
			NodePubKey:    nil,
			MemberID:      testMemberAlice,
			SiteSeq:       2,
			OwnerOverride: true,
			TKAHead:       fx.genesis[:],
			IssuedAt:      fx.now.Unix(),
			ExpiresAt:     fx.now.Unix() + 86400,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := fx.mgr.MergeLocalSiteAttestation(tombRaw); err != nil {
			t.Fatalf("MergeLocalSiteAttestation(tombstone): %v", err)
		}

		// Next data segment on the ALREADY-verified flow MUST receive immediate RST|ACK!
		d2 := buildTestTCP4Packet(clientIP, 57001, aliceIP, 443, 101+uint32(len(hello))+14, 50, packet.TCPAck, []byte("after-unshare"))
		if res := f.HandleOutboundPacket(parseTestPacket(d2), nil, injectIn); res != filter.DropSilently || len(rsts) != 1 {
			t.Fatalf("data after unshare = (%v, rsts=%d), want (DropSilently, 1)", res, len(rsts))
		}
		assertValidInboundRSTAck(t, rsts[0], clientIP, 57001, aliceIP, 443, 50, 101+uint32(len(hello))+14+13)
	})

	// Subtest B: Established verified flow gets immediate RST|ACK after server NodePubKey revocation.
	t.Run("node_revocation_resets_active_flow", func(t *testing.T) {
		var rsts [][]byte
		injectIn := func(pkt []byte) bool { rsts = append(rsts, bytes.Clone(pkt)); return true }
		hello := buildSyntheticClientHello("notes."+zone, 0)
		syn := buildTestTCP4Packet(clientIP, 57002, bobIP, 443, 300, 0, packet.TCPSyn, nil)
		ch := buildTestTCP4Packet(clientIP, 57002, bobIP, 443, 301, 80, packet.TCPAck, hello)
		if f.HandleOutboundPacket(parseTestPacket(syn), nil, injectIn) != filter.Accept {
			t.Fatal("SYN rejected")
		}
		if f.HandleOutboundPacket(parseTestPacket(ch), nil, injectIn) != filter.Accept {
			t.Fatal("ClientHello rejected")
		}

		bobRaw := penlock.NodePublicBytes(bobNode)
		revRaw, err := penlock.SignRevocationEntry(fx.ownerPriv, penlock.RevocationEntry{
			Version:     penlock.SchemaVersion,
			PenZone:     zone,
			TKAStateID:  fx.stateID[:],
			Seq:         1,
			PrevHash:    make([]byte, penlock.HashSize),
			KeyAddedAUM: fx.genesis[:],
			IssuedAt:    fx.now.Unix(),
			Revocations: []penlock.RevocationTarget{{
				TargetType: penlock.RevTargetNodePubKey,
				PubKey:     bobRaw[:],
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := fx.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
			t.Fatalf("IngestRevocationEntries: %v", err)
		}

		d2 := buildTestTCP4Packet(clientIP, 57002, bobIP, 443, 301+uint32(len(hello)), 80, packet.TCPAck, []byte("after-revoke"))
		if res := f.HandleOutboundPacket(parseTestPacket(d2), nil, injectIn); res != filter.DropSilently || len(rsts) != 1 {
			t.Fatalf("data after node revocation = (%v, rsts=%d), want (DropSilently, 1)", res, len(rsts))
		}
		assertValidInboundRSTAck(t, rsts[0], clientIP, 57002, bobIP, 443, 80, 301+uint32(len(hello))+12)
	})
}

func TestOutboundSNIFilterRevokeMidDownloadACKOnly(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)
	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	bobIP := netip.MustParseAddr("100.64.0.10")
	aliceNode := key.NewNode().Public()
	bobNode := key.NewNode().Public()
	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)
	fx.addDirectServerSite(t, "notes."+zone, testMemberTomb, "bob", bobNode, 1, false)

	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return fx.now }
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
		bobIP:   bobNode,
	})
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	// Establish two active verified flows (photos and notes).
	var rsts [][]byte
	injectIn := func(pkt []byte) bool { rsts = append(rsts, bytes.Clone(pkt)); return true }

	helloPhotos := buildSyntheticClientHello("photos."+zone, 0)
	if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, 58001, aliceIP, 443, 100, 0, packet.TCPSyn, nil)), nil, injectIn) != filter.Accept {
		t.Fatal("photos SYN rejected")
	}
	if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, 58001, aliceIP, 443, 101, 50, packet.TCPAck, helloPhotos)), nil, injectIn) != filter.Accept {
		t.Fatal("photos ClientHello rejected")
	}
	// Bare ACK while still valid MUST pass.
	ackBefore := buildTestTCP4Packet(clientIP, 58001, aliceIP, 443, 101+uint32(len(helloPhotos)), 1500, packet.TCPAck, nil)
	if f.HandleOutboundPacket(parseTestPacket(ackBefore), nil, injectIn) != filter.Accept || len(rsts) != 0 {
		t.Fatalf("bare ACK before unshare failed (rsts=%d)", len(rsts))
	}

	helloNotes := buildSyntheticClientHello("notes."+zone, 0)
	if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, 58002, bobIP, 443, 200, 0, packet.TCPSyn, nil)), nil, injectIn) != filter.Accept {
		t.Fatal("notes SYN rejected")
	}
	if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, 58002, bobIP, 443, 201, 70, packet.TCPAck, helloNotes)), nil, injectIn) != filter.Accept {
		t.Fatal("notes ClientHello rejected")
	}

	// Unshare photos.<zone> while client is mid-download sending ONLY 0-byte bare ACKs.
	tombRaw, err := penlock.SignSiteAttestation(fx.ownerPriv, penlock.SiteAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       zone,
		TKAStateID:    fx.stateID[:],
		FQDN:          "photos." + zone,
		NodePubKey:    nil,
		MemberID:      testMemberAlice,
		SiteSeq:       2,
		OwnerOverride: true,
		TKAHead:       fx.genesis[:],
		IssuedAt:      fx.now.Unix(),
		ExpiresAt:     fx.now.Unix() + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.mgr.MergeLocalSiteAttestation(tombRaw); err != nil {
		t.Fatal(err)
	}

	// Bare ACK on photos.<zone> MUST be dropped AND trigger an immediate valid RST|ACK!
	ackAfter := buildTestTCP4Packet(clientIP, 58001, aliceIP, 443, 101+uint32(len(helloPhotos)), 2900, packet.TCPAck, nil)
	if res := f.HandleOutboundPacket(parseTestPacket(ackAfter), nil, injectIn); res != filter.DropSilently || len(rsts) != 1 {
		t.Fatalf("bare ACK after unshare = (%v, rsts=%d), want (DropSilently, 1)", res, len(rsts))
	}
	assertValidInboundRSTAck(t, rsts[0], clientIP, 58001, aliceIP, 443, 2900, 101+uint32(len(helloPhotos)))

	// Re-establish a second flow on notes.<zone>, revoke bobNode, and verify
	// PurgeInvalidVerifiedFlows proactively evicts notes while leaving valid core flow intact.
	if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, 58003, coreIP, 443, 300, 0, packet.TCPSyn, nil)), nil, injectIn) != filter.Accept {
		t.Fatal("home SYN rejected")
	}
	helloHome := buildSyntheticClientHello("home."+zone, 0)
	if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, 58003, coreIP, 443, 301, 90, packet.TCPAck, helloHome)), nil, injectIn) != filter.Accept {
		t.Fatal("home ClientHello rejected")
	}
	bobRaw := penlock.NodePublicBytes(bobNode)
	revRaw, err := penlock.SignRevocationEntry(fx.ownerPriv, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     zone,
		TKAStateID:  fx.stateID[:],
		Seq:         1,
		PrevHash:    make([]byte, penlock.HashSize),
		KeyAddedAUM: fx.genesis[:],
		IssuedAt:    fx.now.Unix(),
		Revocations: []penlock.RevocationTarget{{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     bobRaw[:],
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fx.mgr.IngestRevocationEntries([][]byte{revRaw}); err != nil {
		t.Fatal(err)
	}

	f.PurgeInvalidVerifiedFlows()
	// Notes flow was purged -> first bare ACK drops AND injects a one-shot RST|ACK;
	// subsequent bare ACK drops silently without spamming extra RSTs; valid home.<zone> flow stays intact!
	ackNotes := buildTestTCP4Packet(clientIP, 58002, bobIP, 443, 201+uint32(len(helloNotes)), 70, packet.TCPAck, nil)
	if res := f.HandleOutboundPacket(parseTestPacket(ackNotes), nil, injectIn); res != filter.DropSilently || len(rsts) != 2 {
		t.Fatalf("purged notes flow first bare ACK = (%v, rsts=%d), want (DropSilently, 2)", res, len(rsts))
	}
	assertValidInboundRSTAck(t, rsts[1], clientIP, 58002, bobIP, 443, 70, 201+uint32(len(helloNotes)))
	if res := f.HandleOutboundPacket(parseTestPacket(ackNotes), nil, injectIn); res != filter.DropSilently || len(rsts) != 2 {
		t.Fatalf("purged notes flow second bare ACK = (%v, rsts=%d), want (DropSilently, 2)", res, len(rsts))
	}
	ackHome := buildTestTCP4Packet(clientIP, 58003, coreIP, 443, 301+uint32(len(helloHome)), 90, packet.TCPAck, nil)
	if res := f.HandleOutboundPacket(parseTestPacket(ackHome), nil, injectIn); res != filter.Accept {
		t.Fatalf("valid home.<zone> flow bare ACK after purge = %v, want Accept", res)
	}
}

func TestOutboundSNIFilterHalfCloseFinGraceAndRevocation(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)
	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	aliceNode := key.NewNode().Public()
	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)

	curNow := fx.now
	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return curNow }
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
	})
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	hello := buildSyntheticClientHello("photos."+zone, 0)
	openFlow := func(port uint16) uint32 {
		if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, port, aliceIP, 443, 100, 0, packet.TCPSyn, nil)), nil, nil) != filter.Accept {
			t.Fatalf("SYN port %d rejected", port)
		}
		if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, port, aliceIP, 443, 101, 50, packet.TCPAck, hello)), nil, nil) != filter.Accept {
			t.Fatalf("ClientHello port %d rejected", port)
		}
		return 101 + uint32(len(hello))
	}

	// 1. Half-close FIN -> final bare ACK within 5s grace succeeds when still valid.
	seq1 := openFlow(59001)
	if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, 59001, aliceIP, 443, seq1, 50, packet.TCPAck|packet.TCPFin, nil)), nil, nil) != filter.Accept {
		t.Fatal("FIN rejected")
	}
	curNow = curNow.Add(2 * time.Second)
	if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, 59001, aliceIP, 443, seq1+1, 51, packet.TCPAck, nil)), nil, nil) != filter.Accept {
		t.Fatal("final bare ACK within FIN grace window must be accepted")
	}
	// After grace window (> 5s), subsequent bare ACK is dropped cleanly.
	curNow = curNow.Add(4 * time.Second)
	if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, 59001, aliceIP, 443, seq1+1, 52, packet.TCPAck, nil)), nil, nil) != filter.DropSilently {
		t.Fatal("bare ACK past FIN grace window must be dropped")
	}

	// 2. Half-close FIN -> site unshared before final bare ACK -> killed with RST|ACK!
	seq2 := openFlow(59002)
	if f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, 59002, aliceIP, 443, seq2, 50, packet.TCPAck|packet.TCPFin, nil)), nil, nil) != filter.Accept {
		t.Fatal("FIN on flow 2 rejected")
	}
	tombRaw, err := penlock.SignSiteAttestation(fx.ownerPriv, penlock.SiteAttestation{
		Version:       penlock.SchemaVersion,
		PenZone:       zone,
		TKAStateID:    fx.stateID[:],
		FQDN:          "photos." + zone,
		NodePubKey:    nil,
		MemberID:      testMemberAlice,
		SiteSeq:       2,
		OwnerOverride: true,
		TKAHead:       fx.genesis[:],
		IssuedAt:      curNow.Unix(),
		ExpiresAt:     curNow.Unix() + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.mgr.MergeLocalSiteAttestation(tombRaw); err != nil {
		t.Fatal(err)
	}
	var rsts [][]byte
	injectIn := func(pkt []byte) bool { rsts = append(rsts, bytes.Clone(pkt)); return true }
	if res := f.HandleOutboundPacket(parseTestPacket(buildTestTCP4Packet(clientIP, 59002, aliceIP, 443, seq2+1, 51, packet.TCPAck, nil)), nil, injectIn); res != filter.DropSilently || len(rsts) != 1 {
		t.Fatalf("final bare ACK after revocation during FIN grace = (%v, rsts=%d), want (DropSilently, 1)", res, len(rsts))
	}
	assertValidInboundRSTAck(t, rsts[0], clientIP, 59002, aliceIP, 443, 51, seq2+1)
}

func TestOutboundSNIFilterAsyncFlushUpdatePenIPSwapTOCTOU(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)

	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	bobIP := netip.MustParseAddr("100.64.0.10")

	aliceNode := key.NewNode().Public()
	bobNode := key.NewNode().Public()
	attackerNode := key.NewNode().Public()

	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)
	fx.addDirectServerSite(t, "notes."+zone, testMemberTomb, "bob", bobNode, 1, false)

	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return fx.now }
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
		bobIP:   bobNode,
	})
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	bus := eventbus.New()
	defer bus.Close()
	mtun := newMockTUN()
	w := tstun.Wrap(noopLogf, mtun, new(usermetric.Registry), bus)
	defer w.Close()
	f.AttachTunnel(w)
	defer f.Close()
	w.Start()

	f.mu.Lock()
	flushCh := f.flushCh
	f.mu.Unlock()

	// 1. Fill tstun's outbound injectionQueue so the async flush worker parks inside
	// InjectOutboundContext on a benign flow to bobIP, deterministically queuing
	// Alice's multi-segment ClientHello batch on flushCh before UpdatePen swaps aliceIP.
	blockerPkt := buildTestTCP4Packet(clientIP, 60000, coreIP, 443, 1, 0, packet.TCPAck, []byte("blocker"))
	blockerCount := 0
	for w.TryInjectOutbound(bytes.Clone(blockerPkt)) == nil {
		blockerCount++
		if blockerCount > 64 {
			t.Fatalf("unexpectedly large tstun injectionQueue (>64)")
		}
	}

	sendTwoSegClientHello := func(srcPort uint16, dstIP netip.Addr, sni string) {
		hello := buildSyntheticClientHello(sni, 1800)
		mid := len(hello) / 2
		syn := buildTestTCP4Packet(clientIP, srcPort, dstIP, 443, 100, 0, packet.TCPSyn, nil)
		if res := w.PreFilterPacketOutboundToWireGuardEngineIntercept(parseTestPacket(syn), w); res != filter.Accept {
			t.Fatalf("port %d SYN = %v, want Accept", srcPort, res)
		}
		seg1 := buildTestTCP4Packet(clientIP, srcPort, dstIP, 443, 101, 50, packet.TCPAck, hello[:mid])
		seg2 := buildTestTCP4Packet(clientIP, srcPort, dstIP, 443, 101+uint32(mid), 50, packet.TCPAck, hello[mid:])
		if res := w.PreFilterPacketOutboundToWireGuardEngineIntercept(parseTestPacket(seg1), w); res != filter.DropSilently {
			t.Fatalf("port %d seg1 = %v, want DropSilently", srcPort, res)
		}
		if res := w.PreFilterPacketOutboundToWireGuardEngineIntercept(parseTestPacket(seg2), w); res != filter.DropSilently {
			t.Fatalf("port %d seg2 = %v, want DropSilently", srcPort, res)
		}
	}

	// Flow 0 to bobIP: worker dequeues it from flushCh and blocks on InjectOutboundContext.
	sendTwoSegClientHello(60001, bobIP, "notes."+zone)
	deadline := time.Now().Add(2 * time.Second)
	for len(flushCh) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for flush worker to dequeue Flow 0")
		}
		time.Sleep(time.Millisecond)
	}

	// Flow 1 to aliceIP (PubA): verified against PubA and queued on flushCh behind blocked worker.
	sendTwoSegClientHello(60002, aliceIP, "photos."+zone)
	if len(flushCh) != 1 {
		t.Fatalf("expected Flow 1 batch queued on flushCh, got len=%d", len(flushCh))
	}
	genBefore := f.flushGen.Load()

	// Interleaved UpdatePen swaps aliceIP from aliceNode (PubA) to attackerNode (PubB)!
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: attackerNode,
		bobIP:   bobNode,
	})
	if f.flushGen.Load() == genBefore {
		t.Fatal("UpdatePen peer IP swap did not increment flushGen")
	}

	// Zero stale verified flows targeting aliceIP may remain immediately after UpdatePen.
	f.mu.Lock()
	for fk := range f.verified {
		if fk.dstIP == aliceIP {
			f.mu.Unlock()
			t.Fatalf("stale verified flow %+v survived UpdatePen IP swap", fk)
		}
	}
	f.mu.Unlock()

	// Flow 2 to bobIP (still bobNode): acts as a strict FIFO barrier on flushCh after UpdatePen.
	sendTwoSegClientHello(60003, bobIP, "notes."+zone)

	// Drain tstun's InjectionQueue until both segments of barrier Flow 2 arrive.
	// Because flushCh is FIFO, Flow 1 is guaranteed processed before Flow 2.
	iq := w.InjectionQueue()
	readErr := make(chan error, 1)
	aliceInjected := 0
	barrierSeen := 0
	go func() {
		slab := make([]byte, 64*1024)
		pkts := make([]tun.ReadPacket, 1)
		for barrierSeen < 2 {
			n, err := iq.Read(slab, pkts)
			if err != nil {
				readErr <- err
				return
			}
			if n == 0 {
				continue
			}
			raw := slab[pkts[0].Offset : pkts[0].Offset+pkts[0].Size]
			if len(raw) < 40 {
				continue
			}
			var dst4 [4]byte
			copy(dst4[:], raw[16:20])
			dst := netip.AddrFrom4(dst4)
			srcPort := binary.BigEndian.Uint16(raw[20:22])
			if dst == aliceIP {
				aliceInjected++
			}
			if dst == bobIP && srcPort == 60003 {
				barrierSeen++
			}
		}
		readErr <- nil
	}()

	select {
	case err := <-readErr:
		if err != nil {
			t.Fatalf("InjectionQueue read failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for FIFO barrier Flow 2 (barrierSeen=%d)", barrierSeen)
	}
	if aliceInjected != 0 {
		t.Fatalf("TOCTOU leak: %d buffered ClientHello packets flushed to swapped peer %v", aliceInjected, aliceIP)
	}

	// Follow-up data on Flow 1 triggers exactly one RST|ACK, then silent drop on retry.
	var rsts [][]byte
	injectIn := func(pkt []byte) bool { rsts = append(rsts, bytes.Clone(pkt)); return true }
	app1 := buildTestTCP4Packet(clientIP, 60002, aliceIP, 443, 3000, 50, packet.TCPAck, []byte("after-swap-1"))
	app2 := buildTestTCP4Packet(clientIP, 60002, aliceIP, 443, 3012, 50, packet.TCPAck, []byte("after-swap-2"))
	if res := f.HandleOutboundPacket(parseTestPacket(app1), nil, injectIn); res != filter.DropSilently || len(rsts) != 1 {
		t.Fatalf("first data after swap = (%v, rsts=%d), want (DropSilently, 1)", res, len(rsts))
	}
	if res := f.HandleOutboundPacket(parseTestPacket(app2), nil, injectIn); res != filter.DropSilently || len(rsts) != 1 {
		t.Fatalf("second data after swap = (%v, rsts=%d), want (DropSilently, 1)", res, len(rsts))
	}
}

func TestOutboundSNIFilterSetLockStateManagerSwapResetsFlows(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx1 := newTestPenLockFixture(t, zone)
	fx2 := newTestPenLockFixture(t, zone)

	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	aliceNode := key.NewNode().Public()
	// Site is attested ONLY in fx1, NOT in fx2.
	fx1.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)

	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return fx1.now }
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx1.coreNode,
		aliceIP: aliceNode,
	})
	f.SetLockState(fx1.mgr, true, false, fx1.corePub)

	// Verify flow under fx1.mgr.
	hello := buildSyntheticClientHello("photos."+zone, 0)
	syn := buildTestTCP4Packet(clientIP, 61001, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
	ch := buildTestTCP4Packet(clientIP, 61001, aliceIP, 443, 101, 50, packet.TCPAck, hello)
	if f.HandleOutboundPacket(parseTestPacket(syn), nil, nil) != filter.Accept ||
		f.HandleOutboundPacket(parseTestPacket(ch), nil, nil) != filter.Accept {
		t.Fatal("initial handshake under mgr1 failed")
	}

	// Swap manager (keeping locked=true, gatePending=false, same corePub) -> must bump flushGen & reset flows!
	genBefore := f.flushGen.Load()
	f.SetLockState(fx2.mgr, true, false, fx1.corePub)
	if f.flushGen.Load() == genBefore {
		t.Fatal("SetLockState manager swap did not increment flushGen")
	}
	f.mu.Lock()
	vLen := len(f.verified)
	f.mu.Unlock()
	if vLen != 0 {
		t.Fatalf("verified flow survived manager swap (len=%d)", vLen)
	}

	var rsts [][]byte
	injectIn := func(pkt []byte) bool { rsts = append(rsts, bytes.Clone(pkt)); return true }
	data := buildTestTCP4Packet(clientIP, 61001, aliceIP, 443, 101+uint32(len(hello)), 50, packet.TCPAck, []byte("stale-flow"))
	if res := f.HandleOutboundPacket(parseTestPacket(data), nil, injectIn); res != filter.DropSilently || len(rsts) != 1 {
		t.Fatalf("data after manager swap = (%v, rsts=%d), want (DropSilently, 1)", res, len(rsts))
	}
}

func TestOutboundSNIFilterFlushOverflowPartialFinAndQueuedExpiry(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)

	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	bobIP := netip.MustParseAddr("100.64.0.10")
	aliceNode := key.NewNode().Public()
	bobNode := key.NewNode().Public()

	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)
	fx.addDirectServerSite(t, "notes."+zone, testMemberTomb, "bob", bobNode, 1, false)

	curNow := fx.now
	f := NewOutboundSNIFilter(zone)
	f.nowFn = func() time.Time { return curNow }
	f.flushCh = make(chan sniFlushBatch, 1)
	f.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx.coreNode,
		aliceIP: aliceNode,
		bobIP:   bobNode,
	})
	f.SetLockState(fx.mgr, true, false, fx.corePub)

	var rsts [][]byte
	injectIn := func(pkt []byte) bool { rsts = append(rsts, bytes.Clone(pkt)); return true }

	// 1. Partial ClientHello (needMore == true) carrying TCP FIN must reject + RST immediately.
	helloA := buildSyntheticClientHello("photos."+zone, 1800)
	midA := len(helloA) / 2
	synFin := buildTestTCP4Packet(clientIP, 62001, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
	if res := f.handleOutboundPacket(parseTestPacket(synFin), nil, injectIn, true); res != filter.Accept {
		t.Fatalf("partial-FIN SYN = %v, want Accept", res)
	}
	part1Fin := buildTestTCP4Packet(clientIP, 62001, aliceIP, 443, 101, 50, packet.TCPAck|packet.TCPFin, helloA[:midA])
	if res := f.handleOutboundPacket(parseTestPacket(part1Fin), nil, injectIn, true); res != filter.DropSilently || len(rsts) != 1 {
		t.Fatalf("partial ClientHello+FIN = (%v, rsts=%d), want (DropSilently, 1)", res, len(rsts))
	}
	assertValidInboundRSTAck(t, rsts[0], clientIP, 62001, aliceIP, 443, 50, 101+uint32(midA)+1)

	// 2. Async flushCh overflow must fail closed: do NOT promote flow to verified, emit 1 RST|ACK.
	rsts = nil
	syn1 := buildTestTCP4Packet(clientIP, 62002, aliceIP, 443, 100, 0, packet.TCPSyn, nil)
	seg1a := buildTestTCP4Packet(clientIP, 62002, aliceIP, 443, 101, 50, packet.TCPAck, helloA[:midA])
	seg1b := buildTestTCP4Packet(clientIP, 62002, aliceIP, 443, 101+uint32(midA), 50, packet.TCPAck, helloA[midA:])
	if f.handleOutboundPacket(parseTestPacket(syn1), nil, injectIn, true) != filter.Accept ||
		f.handleOutboundPacket(parseTestPacket(seg1a), nil, injectIn, true) != filter.DropSilently ||
		f.handleOutboundPacket(parseTestPacket(seg1b), nil, injectIn, true) != filter.DropSilently {
		t.Fatal("flow 1 queueing failed")
	}
	if len(f.flushCh) != 1 {
		t.Fatalf("flushCh len = %d, want 1", len(f.flushCh))
	}

	helloB := buildSyntheticClientHello("notes."+zone, 1800)
	midB := len(helloB) / 2
	syn2 := buildTestTCP4Packet(clientIP, 62003, bobIP, 443, 200, 0, packet.TCPSyn, nil)
	seg2a := buildTestTCP4Packet(clientIP, 62003, bobIP, 443, 201, 60, packet.TCPAck, helloB[:midB])
	seg2b := buildTestTCP4Packet(clientIP, 62003, bobIP, 443, 201+uint32(midB), 60, packet.TCPAck, helloB[midB:])
	if f.handleOutboundPacket(parseTestPacket(syn2), nil, injectIn, true) != filter.Accept ||
		f.handleOutboundPacket(parseTestPacket(seg2a), nil, injectIn, true) != filter.DropSilently {
		t.Fatal("flow 2 SYN/seg1 failed")
	}
	if res := f.handleOutboundPacket(parseTestPacket(seg2b), nil, injectIn, true); res != filter.DropSilently || len(rsts) != 1 {
		t.Fatalf("overflow flow 2 seg2 = (%v, rsts=%d), want (DropSilently, 1)", res, len(rsts))
	}
	assertValidInboundRSTAck(t, rsts[0], clientIP, 62003, bobIP, 443, 60, 201+uint32(len(helloB)))

	fk2 := flowKey{srcIP: clientIP, srcPort: 62003, dstIP: bobIP, dstPort: 443}
	f.mu.Lock()
	_, verified2 := f.verified[fk2]
	bf2, blocked2 := f.blocked[fk2]
	f.mu.Unlock()
	if verified2 {
		t.Fatal("overflowed flow must NOT be inserted into verified table")
	}
	if !blocked2 || bf2.needRST {
		t.Fatalf("overflowed flow blocked state = (ok=%v, needRST=%v), want (true, false)", blocked2, bf2.needRST)
	}

	// 3. Queued ClientHello batch whose site attestation expires before drainFlushBatch
	//    (with unchanged stateGen and flushGen) must be dropped with 0 packets injected.
	genBefore := f.flushGen.Load()
	stateBefore := fx.mgr.StateGeneration()
	curNow = curNow.Add(3700 * time.Second) // past addDirectServerSite +3600s ExpiresAt
	if f.flushGen.Load() != genBefore || fx.mgr.StateGeneration() != stateBefore {
		t.Fatal("unexpected flushGen/stateGen change during pure clock advance")
	}
	batch := <-f.flushCh
	var outPkts [][]byte
	injected := f.drainFlushBatch(context.Background(), batch, func(pkt []byte) bool {
		outPkts = append(outPkts, bytes.Clone(pkt))
		return true
	})
	if injected != 0 || len(outPkts) != 0 {
		t.Fatalf("expired queued ClientHello batch leaked %d packets", injected)
	}
}
