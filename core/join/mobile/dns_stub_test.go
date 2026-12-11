package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penlock"
)

func packQuery(t *testing.T, name string, qtype uint16) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	b, err := m.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	return b
}

func TestSplitDNSStubStrictAllowlistBlocksBypassRecords(t *testing.T) {
	stub := NewSplitDNSStub("bobo.pens.example.com", nil)
	selfIP := netip.MustParseAddr("100.64.0.12")
	penDNS := netip.MustParseAddr("100.64.0.1")
	peerIP := netip.MustParseAddr("100.64.0.9")
	stub.UpdatePen(selfIP, penDNS, map[netip.Addr]key.NodePublic{
		penDNS: key.NewNode().Public(),
		peerIP: key.NewNode().Public(),
	}, true)
	stub.UpdateUpstream([]netip.Addr{netip.MustParseAddr("1.1.1.1"), SplitDNSStubIP})

	penCalls := 0
	upstreamCalls := 0

	stub.forwardPen = func(_ context.Context, raw []byte, server netip.Addr) ([]byte, error) {
		penCalls++
		if server != penDNS {
			t.Errorf("forwardPen server = %v, want %v", server, penDNS)
		}
		var req dns.Msg
		_ = req.Unpack(raw)
		qname := req.Question[0].Name
		resp := new(dns.Msg)
		resp.SetReply(&req)
		resp.Answer = []dns.RR{
			// Legitimate netmap peer for exact QNAME (must be KEPT)
			&dns.A{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("100.64.0.9")},
			// Mismatched owner name pointing at a real peer (must be DROPPED)
			&dns.A{Hdr: dns.RR_Header{Name: "other.bobo.pens.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("100.64.0.1")},
			// Spoofed public IP (must be DROPPED)
			&dns.A{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("8.8.8.8")},
			// Spoofed LAN IP (must be DROPPED)
			&dns.A{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.168.1.50")},
			// Non-peer CGNAT IP (must be DROPPED)
			&dns.A{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("100.64.99.99")},
			// IPv6 AAAA record (must be DROPPED)
			&dns.AAAA{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("fd7a:115c:a1e0::9")},
			// CNAME off-mesh redirect (must be DROPPED)
			&dns.CNAME{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "attacker.example.net."},
			// DNAME redirect (must be DROPPED)
			&dns.DNAME{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeDNAME, Class: dns.ClassINET, Ttl: 60}, Target: "attacker.example.net."},
			// HTTPS record with off-mesh ipv4hint (must be DROPPED)
			&dns.HTTPS{
				SVCB: dns.SVCB{
					Hdr:      dns.RR_Header{Name: qname, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
					Priority: 1,
					Target:   ".",
					Value:    []dns.SVCBKeyValue{&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("93.184.216.34")}}},
				},
			},
			// SVCB record (must be DROPPED)
			&dns.SVCB{
				Hdr:      dns.RR_Header{Name: qname, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 60},
				Priority: 1,
				Target:   "attacker.example.net.",
			},
		}
		// Authority and Additional sections must be cleared completely.
		resp.Ns = []dns.RR{
			&dns.NS{Hdr: dns.RR_Header{Name: "bobo.pens.example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.attacker.example.net."},
		}
		resp.Extra = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: "ns.attacker.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
		}
		return resp.Pack()
	}

	stub.forwardUpstream = func(_ context.Context, raw []byte, servers []netip.Addr) ([]byte, error) {
		upstreamCalls++
		for _, s := range servers {
			if s == SplitDNSStubIP {
				t.Errorf("upstream list must never contain SplitDNSStubIP")
			}
		}
		var req dns.Msg
		_ = req.Unpack(raw)
		resp := new(dns.Msg)
		resp.SetReply(&req)
		resp.Answer = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
		}
		return resp.Pack()
	}

	// 1. Pen A query: ONLY exact-QNAME live-peer A record 100.64.0.9 survives; Ns/Extra cleared.
	out, err := stub.ResolveWire(context.Background(), packQuery(t, "photos.bobo.pens.example.com", dns.TypeA))
	if err != nil {
		t.Fatalf("ResolveWire(pen A): %v", err)
	}
	var resp dns.Msg
	if err := resp.Unpack(out); err != nil {
		t.Fatalf("Unpack pen A: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("filtered Answer count = %d, want 1 (%v)", len(resp.Answer), resp.Answer)
	}
	aRec, ok := resp.Answer[0].(*dns.A)
	if !ok || aRec.A.String() != "100.64.0.9" {
		t.Fatalf("unexpected surviving record: %v", resp.Answer[0])
	}
	if aRec.Hdr.Ttl != maxPenDNSTTL {
		t.Fatalf("surviving pen A record TTL = %d, want clamped %d", aRec.Hdr.Ttl, maxPenDNSTTL)
	}
	if len(resp.Ns) != 0 || len(resp.Extra) != 0 {
		t.Fatalf("expected empty Ns/Extra, got Ns=%d Extra=%d", len(resp.Ns), len(resp.Extra))
	}
	if penCalls != 1 || upstreamCalls != 0 {
		t.Fatalf("calls = (pen:%d, upstream:%d), want (1, 0)", penCalls, upstreamCalls)
	}

	// 2. Every non-A Qtype for a pen name returns empty NOERROR locally without forwarding.
	for _, qt := range []uint16{
		dns.TypeAAAA,
		dns.TypeCNAME,
		dns.TypeDNAME,
		dns.TypeHTTPS,
		dns.TypeSVCB,
		dns.TypeTXT,
		dns.TypeSRV,
		dns.TypeANY,
	} {
		rawOut, err := stub.ResolveWire(context.Background(), packQuery(t, "photos.bobo.pens.example.com", qt))
		if err != nil {
			t.Fatalf("ResolveWire(qtype=%d): %v", qt, err)
		}
		var r dns.Msg
		if err := r.Unpack(rawOut); err != nil {
			t.Fatalf("Unpack(qtype=%d): %v", qt, err)
		}
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 0 || len(r.Extra) != 0 {
			t.Fatalf("qtype=%d returned rcode=%d ans=%d ns=%d extra=%d, want empty NOERROR",
				qt, r.Rcode, len(r.Answer), len(r.Ns), len(r.Extra))
		}
	}
	if penCalls != 1 {
		t.Fatalf("non-A pen queries must never invoke forwardPen (penCalls=%d)", penCalls)
	}

	// 3. Lookalike suffix and public domain go ONLY to upstream.
	for _, host := range []string{"example.com", "evil-bobo.pens.example.com"} {
		outPub, err := stub.ResolveWire(context.Background(), packQuery(t, host, dns.TypeA))
		if err != nil {
			t.Fatalf("ResolveWire(%s): %v", host, err)
		}
		var respPub dns.Msg
		_ = respPub.Unpack(outPub)
		if len(respPub.Answer) != 1 {
			t.Fatalf("upstream %s answers = %d, want 1", host, len(respPub.Answer))
		}
	}
	if penCalls != 1 || upstreamCalls != 2 {
		t.Fatalf("calls after public queries = (pen:%d, upstream:%d), want (1, 2)", penCalls, upstreamCalls)
	}

	// 4. Self-hosted login/control host inside or at apex of zone must resolve via upstream.
	stub.SetLoginHost("join.bobo.pens.example.com")
	if stub.InZone("join.bobo.pens.example.com") {
		t.Fatal("loginHost must be exempted from pen-internal DNS")
	}
	outLogin, err := stub.ResolveWire(context.Background(), packQuery(t, "join.bobo.pens.example.com", dns.TypeA))
	if err != nil {
		t.Fatalf("ResolveWire(loginHost): %v", err)
	}
	var respLogin dns.Msg
	_ = respLogin.Unpack(outLogin)
	if len(respLogin.Answer) != 1 || upstreamCalls != 3 || penCalls != 1 {
		t.Fatalf("loginHost routed wrongly: answers=%d pen=%d upstream=%d", len(respLogin.Answer), penCalls, upstreamCalls)
	}
}

func TestSplitDNSStubFailsClosedUntilRoutesConfirmed(t *testing.T) {
	stub := NewSplitDNSStub("bobo.pens.example.com", nil)
	selfIP := netip.MustParseAddr("100.64.0.12")
	penDNS := netip.MustParseAddr("100.64.0.1")
	stub.UpdatePen(selfIP, penDNS, map[netip.Addr]key.NodePublic{penDNS: key.NewNode().Public()}, false)

	called := false
	stub.forwardPen = func(_ context.Context, _ []byte, _ netip.Addr) ([]byte, error) {
		called = true
		return nil, nil
	}

	out, err := stub.ResolveWire(context.Background(), packQuery(t, "home.bobo.pens.example.com", dns.TypeA))
	if err != nil {
		t.Fatalf("ResolveWire unconfirmed: %v", err)
	}
	var resp dns.Msg
	_ = resp.Unpack(out)
	if resp.Rcode != dns.RcodeServerFailure || called {
		t.Fatalf("expected SERVFAIL without forwarding when routes unconfirmed, got rcode=%d called=%v", resp.Rcode, called)
	}

	// defaultForwardPen itself also refuses when no tunnel is attached or routes are unconfirmed.
	if _, err := stub.defaultForwardPen(context.Background(), packQuery(t, "home.bobo.pens.example.com", dns.TypeA), penDNS); err == nil {
		t.Fatal("expected defaultForwardPen to fail closed without confirmed tunnel")
	}
}

func TestSplitDNSStubHandleInboundPacketMatchesTXIDAndPeer(t *testing.T) {
	stub := NewSplitDNSStub("bobo.pens.example.com", nil)
	selfIP := netip.MustParseAddr("100.64.0.12")
	penDNS := netip.MustParseAddr("100.64.0.1")
	stub.UpdatePen(selfIP, penDNS, map[netip.Addr]key.NodePublic{penDNS: key.NewNode().Public()}, true)

	req := packQuery(t, "home.bobo.pens.example.com", dns.TypeA)
	txid := binary.BigEndian.Uint16(req[:2])
	port, ch, err := stub.allocPendingPort(txid, penDNS)
	if err != nil {
		t.Fatalf("allocPendingPort: %v", err)
	}
	defer stub.releasePendingPort(port)

	parseRaw := func(srcIP netip.Addr, dstPort uint16, payload []byte) *packet.Parsed {
		raw := packet.Generate(packet.UDP4Header{
			IP4Header: packet.IP4Header{
				IPProto: ipproto.UDP,
				Src:     srcIP,
				Dst:     selfIP,
			},
			SrcPort: 53,
			DstPort: dstPort,
		}, payload)
		var p packet.Parsed
		p.Decode(raw)
		return &p
	}

	// Build a genuine QR=1 response matching req.
	var reqMsg dns.Msg
	if err := reqMsg.Unpack(req); err != nil {
		t.Fatal(err)
	}
	respMsg := new(dns.Msg)
	respMsg.SetReply(&reqMsg)
	respWire, err := respMsg.Pack()
	if err != nil {
		t.Fatal(err)
	}

	// Wrong source IP must NOT match or consume the waiter.
	if stub.HandleInboundPacket(parseRaw(netip.MustParseAddr("100.64.0.99"), port, respWire)) {
		t.Fatal("spoofed source IP must not match pending pen DNS waiter")
	}

	// QR=0 query packet must NOT match or consume the waiter.
	if stub.HandleInboundPacket(parseRaw(penDNS, port, req)) {
		t.Fatal("QR=0 query packet must not match pending pen DNS waiter")
	}

	// Wrong TXID must NOT match.
	badTX := append([]byte(nil), respWire...)
	badTX[0] ^= 0xff
	if stub.HandleInboundPacket(parseRaw(penDNS, port, badTX)) {
		t.Fatal("mismatched TXID must not match pending pen DNS waiter")
	}

	// Matching penDNS + port + TXID + QR=1 is captured and delivered.
	if !stub.HandleInboundPacket(parseRaw(penDNS, port, respWire)) {
		t.Fatal("expected legitimate pen DNS reply to be captured")
	}
	select {
	case got := <-ch:
		if len(got) != len(respWire) {
			t.Fatalf("captured payload len = %d, want %d", len(got), len(respWire))
		}
	default:
		t.Fatal("expected captured DNS reply on channel")
	}
}

func TestSplitDNSStubValidationReplyCheckAndMTUCap(t *testing.T) {
	stub := NewSplitDNSStub("bobo.pens.example.com", nil)
	defer stub.Close()
	stub.SetMTU(1280)
	stub.UpdatePen(netip.MustParseAddr("100.64.0.12"), netip.MustParseAddr("100.64.0.1"), map[netip.Addr]key.NodePublic{
		netip.MustParseAddr("100.64.0.1"): key.NewNode().Public(),
	}, true)
	stub.UpdateUpstream([]netip.Addr{netip.MustParseAddr("1.1.1.1")})

	// 1. Multi-question query (bypass attempt) must return FORMERR without forwarding.
	multi := new(dns.Msg)
	multi.Id = 0x1234
	multi.Question = []dns.Question{
		{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		{Name: "home.bobo.pens.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
	}
	multiWire, _ := multi.Pack()
	outMulti, err := stub.ResolveWire(context.Background(), multiWire)
	if err != nil {
		t.Fatalf("ResolveWire(multi): %v", err)
	}
	var respMulti dns.Msg
	_ = respMulti.Unpack(outMulti)
	if respMulti.Rcode != dns.RcodeFormatError {
		t.Fatalf("multi-question rcode = %d, want FORMERR", respMulti.Rcode)
	}

	// 2. Non-standard Opcode returns NOTIMP.
	upd := new(dns.Msg)
	upd.SetUpdate("example.com.")
	updWire, _ := upd.Pack()
	outUpd, err := stub.ResolveWire(context.Background(), updWire)
	if err != nil {
		t.Fatalf("ResolveWire(update): %v", err)
	}
	var respUpd dns.Msg
	_ = respUpd.Unpack(outUpd)
	if respUpd.Rcode != dns.RcodeNotImplemented {
		t.Fatalf("non-Query opcode rcode = %d, want NOTIMP", respUpd.Rcode)
	}

	// 3. QR=1 response packet is rejected without echoing.
	qr1 := new(dns.Msg)
	qr1.SetQuestion("example.com.", dns.TypeA)
	qr1.Response = true
	qr1Wire, _ := qr1.Pack()
	if _, err := stub.ResolveWire(context.Background(), qr1Wire); err == nil {
		t.Fatal("expected QR=1 input to be dropped with error")
	}

	// 4. Spoofed upstream reply with mismatched TXID fails closed with SERVFAIL.
	stub.forwardUpstream = func(_ context.Context, raw []byte, _ []netip.Addr) ([]byte, error) {
		var req dns.Msg
		_ = req.Unpack(raw)
		spoof := new(dns.Msg)
		spoof.SetReply(&req)
		spoof.Id ^= 0x00ff
		return spoof.Pack()
	}
	outSpoof, err := stub.ResolveWire(context.Background(), packQuery(t, "example.com", dns.TypeA))
	if err != nil {
		t.Fatalf("ResolveWire(spoofed upstream): %v", err)
	}
	var respSpoof dns.Msg
	_ = respSpoof.Unpack(outSpoof)
	if respSpoof.Rcode != dns.RcodeServerFailure {
		t.Fatalf("spoofed upstream TXID rcode = %d, want SERVFAIL", respSpoof.Rcode)
	}

	// 5. Oversized upstream response (> MTU-28) is truncated cleanly with TC=1.
	stub.forwardUpstream = func(_ context.Context, raw []byte, _ []netip.Addr) ([]byte, error) {
		var req dns.Msg
		_ = req.Unpack(raw)
		big := new(dns.Msg)
		big.SetReply(&req)
		for i := 0; i < 20; i++ {
			big.Answer = append(big.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{strings.Repeat("x", 100)},
			})
		}
		return big.Pack()
	}
	ednsReq := new(dns.Msg)
	ednsReq.SetQuestion("example.com.", dns.TypeTXT)
	ednsReq.SetEdns0(4096, false)
	ednsWire, _ := ednsReq.Pack()
	outBig, err := stub.ResolveWire(context.Background(), ednsWire)
	if err != nil {
		t.Fatalf("ResolveWire(oversized): %v", err)
	}
	if len(outBig) > 1280-ipv4UDPHeaderBytes {
		t.Fatalf("oversized response len = %d, want <= %d", len(outBig), 1280-ipv4UDPHeaderBytes)
	}
	var respBig dns.Msg
	if err := respBig.Unpack(outBig); err != nil {
		t.Fatalf("Unpack truncated response: %v", err)
	}
	if !respBig.Truncated {
		t.Fatal("expected TC=1 on MTU-capped DNS response")
	}
	if len(respBig.Answer) != 0 || len(respBig.Ns) != 0 || len(respBig.Extra) != 0 {
		t.Fatalf("D-56 truncated reply must be empty TC=1, got answer=%d ns=%d extra=%d", len(respBig.Answer), len(respBig.Ns), len(respBig.Extra))
	}

	// 6. Close() returns cleanly even after repeated calls.
	stub.Close()
	stub.Close()

	// 7. validDNSReply requires the question section even on NOERROR.
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	emptyQ := new(dns.Msg)
	emptyQ.Id = q.Id
	emptyQ.Response = true
	emptyQ.Rcode = dns.RcodeSuccess
	if validDNSReply(q, emptyQ) {
		t.Fatal("validDNSReply accepted NOERROR reply with zero questions")
	}
}

func TestExchangeUDPIgnoresSpoofedReplyAndRespectsContextCancel(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	target := netip.MustParseAddrPort(pc.LocalAddr().String())
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	raw, err := req.Pack()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Server sends a spoofed wrong-TXID reply first, then the valid reply.
	go func() {
		buf := make([]byte, 2048)
		n, addr, rerr := pc.ReadFrom(buf)
		if rerr != nil {
			return
		}
		var q dns.Msg
		if q.Unpack(buf[:n]) != nil {
			return
		}
		bad := new(dns.Msg)
		bad.SetReply(&q)
		bad.Id ^= 0x00ff
		if b, perr := bad.Pack(); perr == nil {
			_, _ = pc.WriteTo(b, addr)
		}
		good := new(dns.Msg)
		good.SetReply(&q)
		good.Answer = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
		}
		if g, perr := good.Pack(); perr == nil {
			_, _ = pc.WriteTo(g, addr)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	reply, err := exchangeDNS(ctx, &net.Dialer{Timeout: time.Second}, target, req, raw, 1252)
	if err != nil {
		t.Fatalf("exchangeDNS failed after stray spoofed packet: %v", err)
	}
	var parsed dns.Msg
	if err := parsed.Unpack(reply); err != nil || len(parsed.Answer) != 1 {
		t.Fatalf("unexpected reply after skipping spoofed packet: err=%v answers=%d", err, len(parsed.Answer))
	}

	// 2. Context cancellation wakes a silent UDP server immediately (well before deadline).
	silentPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silentPC.Close()
	silentTarget := netip.MustParseAddrPort(silentPC.LocalAddr().String())

	cancelCtx, cancelNow := context.WithTimeout(context.Background(), 5*time.Second)
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancelNow()
	}()
	start := time.Now()
	if _, _, err := exchangeUDP(cancelCtx, &net.Dialer{Timeout: 5 * time.Second}, silentTarget, req, raw); err == nil {
		t.Fatal("expected error when context cancelled during silent UDP read")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("exchangeUDP ignored context cancellation (took %v)", elapsed)
	}
}

func TestSplitDNSStubClampsTTLAndClonesRR(t *testing.T) {
	t.Parallel()
	penDNS := netip.MustParseAddr("100.64.0.1")
	peerIP := netip.MustParseAddr("100.64.0.9")
	peers := map[netip.Addr]key.NodePublic{
		penDNS: key.NewNode().Public(),
		peerIP: key.NewNode().Public(),
	}

	for _, tc := range []struct {
		inTTL   uint32
		wantTTL uint32
	}{
		{0, 1},
		{1, 1},
		{3, 3},
		{5, 5},
		{300, 5},
	} {
		orig := &dns.A{
			Hdr: dns.RR_Header{Name: "photos.bobo.pens.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: tc.inTTL},
			A:   net.ParseIP("100.64.0.9"),
		}
		got := filterPenAOnly([]dns.RR{orig}, "photos.bobo.pens.example.com.", penDNS, peers, false, false, [penlock.PubKeySize]byte{}, [penlock.PubKeySize]byte{})
		if len(got) != 1 {
			t.Fatalf("inTTL=%d: got %d answers, want 1", tc.inTTL, len(got))
		}
		aRec := got[0].(*dns.A)
		if aRec.Hdr.Ttl != tc.wantTTL {
			t.Fatalf("inTTL=%d: clamped TTL = %d, want %d", tc.inTTL, aRec.Hdr.Ttl, tc.wantTTL)
		}
		if orig.Hdr.Ttl != tc.inTTL {
			t.Fatalf("filterPenAOnly mutated caller RR TTL from %d to %d", tc.inTTL, orig.Hdr.Ttl)
		}
	}
}

func TestSplitDNSStubPenLockEnforcementAndFailClosed(t *testing.T) {
	zone := "bobo.pens.example.com"
	fx := newTestPenLockFixture(t, zone)

	selfIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	aliceIP := netip.MustParseAddr("100.64.0.9")
	malloryIP := netip.MustParseAddr("100.64.0.10")
	tombIP := netip.MustParseAddr("100.64.0.11")

	aliceNode := key.NewNode().Public()
	malloryNode := key.NewNode().Public()
	tombNode := key.NewNode().Public()

	fx.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)
	fx.addDelegatedMemberSite(t, "blog.mallory."+zone, testMemberMallory, "mallory", malloryNode, 1)
	fx.addDirectServerSite(t, "gone."+zone, testMemberTomb, "tomb", tombNode, 2, true)

	stub := NewSplitDNSStub(zone, nil)
	defer stub.Close()
	curNow := fx.now
	stub.nowFn = func() time.Time { return curNow }

	var gateMu sync.RWMutex
	locked := true
	gatePending := false
	stub.SetPenLock(fx.mgr, func() (bool, bool) {
		gateMu.RLock()
		defer gateMu.RUnlock()
		return locked, gatePending
	})

	peers := map[netip.Addr]key.NodePublic{
		coreIP:    fx.coreNode,
		aliceIP:   aliceNode,
		malloryIP: malloryNode,
		tombIP:    tombNode,
	}
	stub.UpdatePen(selfIP, coreIP, peers, true)

	var answerIPs []string
	var answerTTL uint32
	penForwards := 0
	stub.forwardPen = func(_ context.Context, raw []byte, _ netip.Addr) ([]byte, error) {
		penForwards++
		var req dns.Msg
		_ = req.Unpack(raw)
		resp := new(dns.Msg)
		resp.SetReply(&req)
		for _, ipStr := range answerIPs {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: answerTTL},
				A:   net.ParseIP(ipStr),
			})
		}
		return resp.Pack()
	}

	query := func(name string) *dns.Msg {
		t.Helper()
		out, err := stub.ResolveWire(context.Background(), packQuery(t, name, dns.TypeA))
		if err != nil {
			t.Fatalf("ResolveWire(%s): %v", name, err)
		}
		var m dns.Msg
		if err := m.Unpack(out); err != nil {
			t.Fatalf("Unpack(%s): %v", name, err)
		}
		return &m
	}

	// 1. Exact home.<zone> pinned strictly to 100.64.0.1 + CoreNodePubKey; hijacked IPs dropped, TTL clamped 300 -> 5.
	answerIPs = []string{"100.64.0.1", "100.64.0.9"}
	answerTTL = 300
	respHome := query("home." + zone)
	if respHome.Rcode != dns.RcodeSuccess || len(respHome.Answer) != 1 {
		t.Fatalf("home.<zone> = rcode %d ans %v, want 1 answer", respHome.Rcode, respHome.Answer)
	}
	if a := respHome.Answer[0].(*dns.A); a.A.String() != "100.64.0.1" || a.Hdr.Ttl != 5 {
		t.Fatalf("home.<zone> answer = %v, want 100.64.0.1 TTL 5", a)
	}

	// Swapping coreIP's NodePublic to an attacker key must drop home.<zone>.
	wrongCorePeers := map[netip.Addr]key.NodePublic{
		coreIP:  key.NewNode().Public(),
		aliceIP: aliceNode,
	}
	stub.UpdatePen(selfIP, coreIP, wrongCorePeers, true)
	respBadCore := query("home." + zone)
	if len(respBadCore.Answer) != 0 {
		t.Fatalf("home.<zone> with swapped core key must drop all A records, got %v", respBadCore.Answer)
	}
	stub.UpdatePen(selfIP, coreIP, peers, true)

	// 2. Bare <zone>, nodes.<zone>, and *.nodes.<zone> rejected locally with NXDOMAIN (no forwarding).
	beforeFwd := penForwards
	for _, blocked := range []string{zone, "nodes." + zone, "srv.nodes." + zone} {
		r := query(blocked)
		if r.Rcode != dns.RcodeNameError || len(r.Answer) != 0 {
			t.Fatalf("%s returned rcode=%d ans=%d, want NXDOMAIN empty", blocked, r.Rcode, len(r.Answer))
		}
	}
	if penForwards != beforeFwd {
		t.Fatalf("blocked bare/nodes names must not forward to penDNS (forwards=%d -> %d)", beforeFwd, penForwards)
	}

	// 3. Valid direct & delegated SiteAttestations allow ONLY the exact attested NodePublic (TTL 0 -> 1, 3 -> 3).
	answerIPs = []string{"100.64.0.9", "100.64.0.10", "100.64.0.1"}
	answerTTL = 0
	respAlice := query("photos." + zone)
	if respAlice.Rcode != dns.RcodeSuccess || len(respAlice.Answer) != 1 {
		t.Fatalf("photos.<zone> = rcode %d ans %v, want 1 answer", respAlice.Rcode, respAlice.Answer)
	}
	if a := respAlice.Answer[0].(*dns.A); a.A.String() != "100.64.0.9" || a.Hdr.Ttl != 1 {
		t.Fatalf("photos.<zone> answer = %v, want 100.64.0.9 TTL 1", a)
	}

	answerIPs = []string{"100.64.0.10", "100.64.0.9", "100.64.0.1"}
	answerTTL = 3
	respMallory := query("blog.mallory." + zone)
	if respMallory.Rcode != dns.RcodeSuccess || len(respMallory.Answer) != 1 {
		t.Fatalf("blog.mallory.<zone> = rcode %d ans %v, want 1 answer", respMallory.Rcode, respMallory.Answer)
	}
	if a := respMallory.Answer[0].(*dns.A); a.A.String() != "100.64.0.10" || a.Hdr.Ttl != 3 {
		t.Fatalf("blog.mallory.<zone> answer = %v, want 100.64.0.10 TTL 3", a)
	}

	// 4. DNS hijack of photos.<zone> to another signed peer (Mallory) or to core (100.64.0.1) is dropped.
	answerIPs = []string{"100.64.0.10", "100.64.0.1"}
	answerTTL = 5
	respHijack := query("photos." + zone)
	if len(respHijack.Answer) != 0 {
		t.Fatalf("hijacked photos.<zone> must drop all answers, got %v", respHijack.Answer)
	}

	// 5. Unknown site and unshared tombstone return NXDOMAIN without forwarding.
	beforeFwd = penForwards
	for _, missing := range []string{"unknown." + zone, "gone." + zone} {
		r := query(missing)
		if r.Rcode != dns.RcodeNameError || len(r.Answer) != 0 {
			t.Fatalf("%s returned rcode=%d ans=%d, want NXDOMAIN", missing, r.Rcode, len(r.Answer))
		}
	}
	if penForwards != beforeFwd {
		t.Fatalf("unattested/unshared names must not forward to penDNS")
	}

	// 6. gatePending fails closed with SERVFAIL (even if locked=false) without forwarding.
	gateMu.Lock()
	locked = false
	gatePending = true
	gateMu.Unlock()
	beforeFwd = penForwards
	if r := query("home." + zone); r.Rcode != dns.RcodeServerFailure || penForwards != beforeFwd {
		t.Fatalf("gatePending home.<zone> = rcode %d forwards=%d, want SERVFAIL without forwarding", r.Rcode, penForwards-beforeFwd)
	}
	gateMu.Lock()
	locked = true
	gatePending = false
	gateMu.Unlock()

	// 7. Clock behind OwnerWatermarkUnix by >5m fails closed with SERVFAIL (ErrClockUnsynced).
	curNow = fx.now.Add(-10 * time.Minute)
	if r := query("photos." + zone); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("ErrClockUnsynced returned rcode=%d, want SERVFAIL", r.Rcode)
	}
	curNow = fx.now

	// 8. Revocation log gap (seq=2 without seq=1) fails closed with SERVFAIL (ErrRevLogGap).
	fx.addSiteRevocation(t, 2, bytes.Repeat([]byte{0x42}, penlock.HashSize), "other."+zone)
	if r := query("photos." + zone); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("ErrRevLogGap returned rcode=%d, want SERVFAIL", r.Rcode)
	}

	// 9. Revoked site returns NXDOMAIN once revlog is contiguous.
	fx2 := newTestPenLockFixture(t, zone)
	fx2.addDirectServerSite(t, "photos."+zone, testMemberAlice, "alice", aliceNode, 1, false)
	fx2.addSiteRevocation(t, 1, nil, "photos."+zone)
	stub.SetPenLock(fx2.mgr, func() (bool, bool) { return true, false })
	stub.UpdatePen(selfIP, coreIP, map[netip.Addr]key.NodePublic{
		coreIP:  fx2.coreNode,
		aliceIP: aliceNode,
	}, true)
	if r := query("photos." + zone); r.Rcode != dns.RcodeNameError {
		t.Fatalf("revoked site returned rcode=%d, want NXDOMAIN", r.Rcode)
	}

	// 10. Latched LockPinViolation fails closed with SERVFAIL (even for home.<zone>).
	_ = fx2.mgr.CheckLockPin(context.Background(), nil, nil)
	if r := query("home." + zone); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("LockPinViolation home.<zone> returned rcode=%d, want SERVFAIL", r.Rcode)
	}
}
