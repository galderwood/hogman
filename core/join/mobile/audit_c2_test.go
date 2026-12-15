package mobile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

func buildRawIPv4Packet(srcIP, dstIP netip.Addr, proto ipproto.Proto, flagsFrag uint16, payload []byte) []byte {
	s4 := srcIP.Unmap().As4()
	d4 := dstIP.Unmap().As4()
	total := 20 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	binary.BigEndian.PutUint16(pkt[6:8], flagsFrag)
	pkt[8] = 64
	pkt[9] = byte(proto)
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
	copy(pkt[20:], payload)
	return pkt
}

// TestSplitDNSStubConsumesAllTrafficToStubIPAndSynthesizesRST verifies HGA-011:
// every outbound IPv4 packet addressed to 100.100.100.100 is unconditionally
// consumed, TCP SYN to :853 or :53 receives an immediate RFC 793 RST|ACK with
// valid checksums and ack=seq+1, and all other non-UDP:53 packets (fragments,
// DoQ UDP:853, other TCP ports/flags, ICMP) are dropped silently.
func TestSplitDNSStubConsumesAllTrafficToStubIPAndSynthesizesRST(t *testing.T) {
	stub := NewSplitDNSStub("bobo.pens.example.com", nil)
	defer stub.Close()

	var mu sync.Mutex
	var injected [][]byte
	stub.injectInbound = func(pkt []byte) bool {
		mu.Lock()
		injected = append(injected, append([]byte(nil), pkt...))
		mu.Unlock()
		return true
	}
	popInjected := func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		out := injected
		injected = nil
		return out
	}

	selfIP := netip.MustParseAddr("100.64.0.12")

	// 1. Bare TCP SYN to 100.100.100.100:853 (DoT) and :53 (DNS-over-TCP) -> consumed + valid RST|ACK.
	for _, dstPort := range []uint16{853, 53} {
		const synSeq uint32 = 0x11223344
		rawSyn := buildTestTCP4Packet(selfIP, 54321, SplitDNSStubIP, dstPort, synSeq, 0, packet.TCPSyn, nil)
		p := parseTestPacket(rawSyn)
		if !stub.HandlePacket(p, nil) {
			t.Fatalf("TCP SYN to %s:%d was NOT consumed", SplitDNSStubIP, dstPort)
		}
		got := popInjected()
		if len(got) != 1 {
			t.Fatalf("TCP SYN to :%d injected %d packets, want 1 RST|ACK", dstPort, len(got))
		}
		rst := got[0]
		if len(rst) != 40 {
			t.Fatalf("RST packet len = %d, want 40", len(rst))
		}
		if ipChecksum(rst[:20]) != 0 {
			t.Fatalf("RST IPv4 header checksum invalid")
		}
		var s4, d4 [4]byte
		copy(s4[:], rst[12:16])
		copy(d4[:], rst[16:20])
		if tcp4Checksum(s4, d4, rst[20:40]) != 0 {
			t.Fatalf("RST TCP checksum invalid")
		}
		var rp packet.Parsed
		rp.Decode(rst)
		if rp.IPVersion != 4 || rp.IPProto != ipproto.TCP {
			t.Fatalf("decoded RST ipver=%d proto=%v, want IPv4 TCP", rp.IPVersion, rp.IPProto)
		}
		if rp.Src.Addr() != SplitDNSStubIP || rp.Src.Port() != dstPort {
			t.Fatalf("RST src = %v, want %s:%d", rp.Src, SplitDNSStubIP, dstPort)
		}
		if rp.Dst.Addr() != selfIP || rp.Dst.Port() != 54321 {
			t.Fatalf("RST dst = %v, want %s:54321", rp.Dst, selfIP)
		}
		gotFlags := packet.TCPFlag(rst[33])
		if gotFlags != (packet.TCPRst | packet.TCPAck) {
			t.Fatalf("RST flags = 0x%x, want RST|ACK (0x%x)", gotFlags, packet.TCPRst|packet.TCPAck)
		}
		gotSeq := binary.BigEndian.Uint32(rst[24:28])
		gotAck := binary.BigEndian.Uint32(rst[28:32])
		if gotSeq != 0 || gotAck != synSeq+1 {
			t.Fatalf("RST seq=%#x ack=%#x, want seq=0 ack=%#x", gotSeq, gotAck, synSeq+1)
		}
	}

	// 2. Non-SYN TCP to :853 and SYN to unrelated port :443 -> consumed, NO RST.
	rawAck := buildTestTCP4Packet(selfIP, 54321, SplitDNSStubIP, 853, 10, 20, packet.TCPAck, nil)
	if !stub.HandlePacket(parseTestPacket(rawAck), nil) {
		t.Fatal("TCP ACK to stub:853 must be consumed")
	}
	rawOtherPort := buildTestTCP4Packet(selfIP, 54321, SplitDNSStubIP, 443, 10, 0, packet.TCPSyn, nil)
	if !stub.HandlePacket(parseTestPacket(rawOtherPort), nil) {
		t.Fatal("TCP SYN to stub:443 must be consumed")
	}
	if got := popInjected(); len(got) != 0 {
		t.Fatalf("unexpected injected packets for non-DoT/non-SYN TCP: %d", len(got))
	}

	// 3. UDP:853 (DoQ) and ICMP to 100.100.100.100 -> consumed silently, NO reply.
	rawDoQ := packet.Generate(packet.UDP4Header{
		IP4Header: packet.IP4Header{IPProto: ipproto.UDP, Src: selfIP, Dst: SplitDNSStubIP},
		SrcPort:   51111,
		DstPort:   853,
	}, []byte("quic-initial"))
	if !stub.HandlePacket(parseTestPacket(rawDoQ), nil) {
		t.Fatal("UDP:853 (DoQ) to stub IP must be consumed")
	}
	rawICMP := buildRawIPv4Packet(selfIP, SplitDNSStubIP, ipproto.ICMPv4, 0, []byte{8, 0, 0, 0, 0, 1, 0, 1})
	if !stub.HandlePacket(parseTestPacket(rawICMP), nil) {
		t.Fatal("ICMP to stub IP must be consumed")
	}

	// 4. IPv4 fragments (MF=1 and non-zero offset) to 100.100.100.100 -> consumed silently, NO RST/reply.
	frag1 := buildRawIPv4Packet(selfIP, SplitDNSStubIP, ipproto.TCP, 0x2000, make([]byte, 20))
	if !stub.HandlePacket(parseTestPacket(frag1), nil) {
		t.Fatal("IPv4 MF=1 fragment to stub IP must be consumed")
	}
	frag2 := buildRawIPv4Packet(selfIP, SplitDNSStubIP, ipproto.UDP, 0x0003, make([]byte, 16))
	if !stub.HandlePacket(parseTestPacket(frag2), nil) {
		t.Fatal("IPv4 non-zero-offset fragment to stub IP must be consumed")
	}
	if got := popInjected(); len(got) != 0 {
		t.Fatalf("unexpected injected packets for DoQ/ICMP/fragments: %d", len(got))
	}

	// 5. Normal mesh traffic to another IP must NOT be consumed by SplitDNSStub.
	peerIP := netip.MustParseAddr("100.64.0.9")
	rawMesh := buildTestTCP4Packet(selfIP, 54321, peerIP, 443, 1, 0, packet.TCPSyn, nil)
	if stub.HandlePacket(parseTestPacket(rawMesh), nil) {
		t.Fatal("traffic to non-stub mesh peer must not be consumed by SplitDNSStub")
	}
}

// TestComputeTunnelPlanExcludesSplitDNSStubIP verifies HGA-011 netmap exclusions:
// 100.100.100.100 is rejected from SelfIPv4, VerifiedPeers, and PenDNS.
func TestComputeTunnelPlanExcludesSplitDNSStubIP(t *testing.T) {
	t.Parallel()

	selfKey := key.NewNode().Public()
	infraKey := key.NewNode().Public()
	stubPeerKey := key.NewNode().Public()

	// Peer claiming 100.100.100.100/32 must be excluded from VerifiedPeers & PenDNS.
	stPeerStub := &ipnstate.Status{
		BackendState: "Running",
		Self: &ipnstate.PeerStatus{
			PublicKey:    selfKey,
			TailscaleIPs: []netip.Addr{SplitDNSStubIP, netip.MustParseAddr("100.64.0.12")},
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			infraKey:    makeVerifiedPeerStatus(infraKey, "100.64.0.1", "", "tag:infra"),
			stubPeerKey: makeVerifiedPeerStatus(stubPeerKey, SplitDNSStubIP.String(), "", "tag:server"),
		},
	}
	plan := ComputeTunnelPlan(stPeerStub, SplitDNSStubIP.String())
	if plan.SelfIPv4 != netip.MustParseAddr("100.64.0.12") {
		t.Fatalf("SelfIPv4 = %v, want 100.64.0.12 (never SplitDNSStubIP)", plan.SelfIPv4)
	}
	if _, ok := plan.VerifiedPeers[SplitDNSStubIP]; ok {
		t.Fatalf("SplitDNSStubIP must be excluded from VerifiedPeers: %v", plan.VerifiedPeers)
	}
	if plan.PenDNS == SplitDNSStubIP {
		t.Fatalf("PenDNS must never equal SplitDNSStubIP")
	}

	// Self assigned ONLY 100.100.100.100 fails closed with an empty plan.
	stSelfOnlyStub := &ipnstate.Status{
		BackendState: "Running",
		Self: &ipnstate.PeerStatus{
			PublicKey:    selfKey,
			TailscaleIPs: []netip.Addr{SplitDNSStubIP},
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			infraKey: makeVerifiedPeerStatus(infraKey, "100.64.0.1", "", "tag:infra"),
		},
	}
	emptyPlan := ComputeTunnelPlan(stSelfOnlyStub, "100.64.0.1")
	if emptyPlan.SelfIPv4.IsValid() || len(emptyPlan.VerifiedPeers) != 0 || len(emptyPlan.PeerRoutes) != 0 {
		t.Fatalf("Self with only SplitDNSStubIP must return empty plan, got %+v", emptyPlan)
	}
}

// TestUnlockedPenStartupGateAndMidSessionTKAActivation verifies HGA-027:
// unlocked pens start with penLockGatePending=true blocking all outbound traffic
// until verifyMobileUnlockedTKAStatus succeeds, and a mid-session TKA activation
// is detected by the periodic guard and fails closed.
func TestUnlockedPenStartupGateAndMidSessionTKAActivation(t *testing.T) {
	zone := "bobo.pens.example.com"
	ownerKey := key.NewTLPrivate()
	fakeTKA := newFakeMobileTKAClient(t, ownerKey)
	fakeTKA.enabled = false // starts unlocked

	coreNode := key.NewNode().Public()
	coreIP := netip.MustParseAddr("100.64.0.1")
	selfIP := netip.MustParseAddr("100.64.0.12")
	now := time.Unix(1_760_000_000, 0)

	dataDir := t.TempDir()
	dir := penDirPath(dataDir, zone)
	encStore, err := NewEncryptedStateStore(dir, zone, testKey(91))
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(encStore, DefaultMobilePinStateMaxBytes), func() time.Time { return now })
	if err != nil {
		encStore.Close()
		t.Fatal(err)
	}

	c := NewController()
	ctx, cancel := context.WithCancel(context.Background())
	plCtx, plCancel := context.WithCancel(context.Background())
	dnsStub := NewSplitDNSStub(zone, nil)
	dnsStub.UpdatePen(selfIP, coreIP, map[netip.Addr]key.NodePublic{coreIP: coreNode}, true)
	dnsStub.forwardPen = func(_ context.Context, raw []byte, _ netip.Addr) ([]byte, error) {
		var req dns.Msg
		_ = req.Unpack(raw)
		resp := new(dns.Msg)
		resp.SetReply(&req)
		return resp.Pack()
	}
	sniFilter := NewOutboundSNIFilter(zone)
	sniFilter.UpdatePen(zone, coreIP, map[netip.Addr]key.NodePublic{coreIP: coreNode})

	at := &activeTunnel{
		zone:                 zone,
		portal:               "https://home." + zone,
		penDir:               dir,
		ctx:                  ctx,
		cancel:               cancel,
		done:                 make(chan struct{}),
		dnsStub:              dnsStub,
		sniFilter:            sniFilter,
		store:                encStore,
		penLockMgr:           mgr,
		penLockCtx:           plCtx,
		penLockCancel:        plCancel,
		penLockDone:          make(chan struct{}),
		readyCh:              make(chan struct{}, 1),
		tkaClient:            fakeTKA,
		lockPinGuardInterval: 20 * time.Millisecond,
	}
	close(at.done)

	// Arm gates unconditionally before readyCh (matching StartTunnel).
	dnsStub.SetPenLock(mgr, func() (bool, bool) {
		return at.penLockLocked.Load(), at.penLockGatePending.Load()
	})
	at.penLockLocked.Store(false)
	at.penLockGatePending.Store(true)
	sniFilter.SetLockState(mgr, false, true, [penlock.PubKeySize]byte{})

	c.mu.Lock()
	c.active = at
	c.lastStat = TunnelStatus{State: "connected", Zone: zone, Portal: at.portal}
	c.mu.Unlock()

	// 1. Before initial TKA verification completes, BOTH SNI filter and DNS fail closed!
	syn := parseTestPacket(buildTestTCP4Packet(selfIP, 45001, coreIP, 443, 1, 0, packet.TCPSyn, nil))
	if res := sniFilter.HandleOutboundPacket(syn, func([]byte) bool { return true }, func([]byte) bool { return true }); !res.IsDrop() {
		t.Fatalf("pre-verification outbound TCP:443 SYN was NOT dropped: %v", res)
	}
	qOut, err := dnsStub.ResolveWire(context.Background(), packQuery(t, "home."+zone, dns.TypeA))
	if err != nil {
		t.Fatalf("ResolveWire pre-gate: %v", err)
	}
	var qResp dns.Msg
	_ = qResp.Unpack(qOut)
	if qResp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("pre-verification pen DNS rcode = %d, want SERVFAIL", qResp.Rcode)
	}

	// 2. Start worker and signal readyCh: initial check passes -> gate clears!
	go c.runPenLockWorker(at, &PenMeta{Zone: zone})
	at.readyCh <- struct{}{}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && at.penLockGatePending.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	if at.penLockGatePending.Load() {
		t.Fatal("penLockGatePending did not clear after unlocked TKA verification succeeded")
	}
	if res := sniFilter.HandleOutboundPacket(syn, func([]byte) bool { return true }, func([]byte) bool { return true }); res.IsDrop() {
		t.Fatalf("post-verification unlocked TCP:443 SYN unexpectedly dropped: %v", res)
	}

	// 3. Mid-session TKA activation on control -> periodic guard detects and fails closed!
	fakeTKA.mu.Lock()
	fakeTKA.enabled = true
	fakeTKA.mu.Unlock()

	select {
	case <-at.penLockDone:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not detect mid-session TKA activation and exit")
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		stopped := c.active == nil
		c.mu.Unlock()
		if stopped {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if res := sniFilter.HandleOutboundPacket(syn, func([]byte) bool { return true }, func([]byte) bool { return true }); !res.IsDrop() {
		t.Fatalf("post-activation TCP:443 SYN was NOT dropped fail-closed: %v", res)
	}
	if st := c.Status(); st.State != "error" || !strings.Contains(st.Error, "Pen Lock enabled") {
		t.Fatalf("expected fail-closed error after mid-session TKA activation, got %+v", st)
	}
}

// TestEnrollWritesPenMetaLastAndLeaveWipesUnderLock verifies HGA-028:
// Join holds .engine.lock continuously and writes pen.json after encrypted
// authkey and Pen Lock blobs, and Leave removes all pen files under .engine.lock.
func TestEnrollWritesPenMetaLastAndLeaveWipesUnderLock(t *testing.T) {
	zone := "bobo.pens.example.com"
	ownerKey := key.NewTLPrivate()
	ownerEd, err := penlock.TLPrivateToEd25519(ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(ownerEd)
	fakeTKA := newFakeMobileTKAClient(t, ownerKey)
	memberSeed := bytes.Repeat([]byte{0x33}, ed25519.SeedSize)
	memberPriv := ed25519.NewKeyFromSeed(memberSeed)
	defer clear(memberPriv)
	memberPub := memberPriv.Public().(ed25519.PublicKey)

	_, sigCredBytes, err := penlock.SignCredentialNKS(ownerKey, memberPub)
	if err != nil {
		t.Fatal(err)
	}
	nowUnix := time.Now().Unix()
	delRaw, err := penlock.SignMemberDelegation(ownerEd, penlock.MemberDelegation{
		Version:      penlock.SchemaVersion,
		PenZone:      zone,
		TKAStateID:   fakeTKA.stateID[:],
		MemberID:     testMemberAlice,
		Handle:       "alice",
		MemberPubKey: memberPub,
		AllowedKinds: []string{penlock.KindPersonal},
		TKAHead:      fakeTKA.genesisHash[:],
		IssuedAt:     nowUnix - 60,
		ExpiresAt:    nowUnix + 86400,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/hogman/v1/network":
			_, _ = w.Write([]byte(`{"zone":"` + zone + `","login_server":"https://bobo.gate.example.com","portal":"https://home.` + zone + `","dns_server":"100.64.0.1"}`))
		case "/hogman/v1/pen-lock/bootstrap":
			_ = json.NewEncoder(w).Encode(penlockrt.PreMeshBundle{
				PenZone:          zone,
				MemberUID:        testMemberAlice,
				Handle:           "alice",
				SigCredential:    base64.StdEncoding.EncodeToString(sigCredBytes),
				MemberDelegation: base64.StdEncoding.EncodeToString(delRaw),
			})
		case "/hogman/v1/redeem":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"handle":"alice","auth_key":"tskey-auth-hga028","kind":"personal"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	origClientFn := newControlHTTPClient
	t.Cleanup(func() { newControlHTTPClient = origClientFn })
	newControlHTTPClient = func(string) (*http.Client, error) {
		return rerouteTLSClient(srv), nil
	}

	inviteTok, err := penlock.FormatJoinToken(penlock.JoinToken{
		Pen:            "bobo.gate.example.com",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: fakeTKA.genesisHash,
		MemberSeed:     memberSeed,
	})
	if err != nil {
		t.Fatal(err)
	}

	c := NewController()
	dataDir := t.TempDir()
	stateKey := testKey(92)
	dir := penDirPath(dataDir, zone)

	// Concurrently poll dir during Join: if pen.json appears, authkey.enc,
	// penlock.pending_join.enc, and penlock.member_priv.enc MUST already exist.
	stopPoll := make(chan struct{})
	var pollErr error
	var pollWG sync.WaitGroup
	pollWG.Add(1)
	go func() {
		defer pollWG.Done()
		for {
			select {
			case <-stopPoll:
				return
			default:
				if _, err := os.Stat(filepath.Join(dir, penMetaFilename)); err == nil {
					for _, reqFile := range []string{
						encryptedAuthKeyFile,
						"penlock." + PenLockBlobPendingJoin + ".enc",
						"penlock." + PenLockBlobMemberPriv + ".enc",
					} {
						if _, ferr := os.Stat(filepath.Join(dir, reqFile)); ferr != nil {
							pollErr = ferr
							return
						}
					}
					return
				}
			}
		}
	}()

	_, err = c.JoinWithOptions(dataDir, stateKey, JoinOptions{
		RawLink:    inviteTok,
		DeviceName: "phone",
	})
	close(stopPoll)
	pollWG.Wait()
	if err != nil {
		t.Fatalf("JoinWithOptions: %v", err)
	}
	if pollErr != nil {
		t.Fatalf("observed pen.json before encrypted enrollment files were written: %v", pollErr)
	}

	// Leave deletes all files under .engine.lock and removes the pen directory cleanly.
	if err := c.Leave(dataDir, stateKey, zone, true); err != nil {
		t.Fatalf("Leave(force=true): %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected pen directory completely removed after Leave, stat err=%v", err)
	}
}

// TestReleaseBuildClearsAndGatesControlCA verifies L-06: in release builds,
// loadPenMeta strips any tampered control_ca field from pen.json and Leave's
// status probe receives an empty controlCA.
func TestReleaseBuildClearsAndGatesControlCA(t *testing.T) {
	if allowCustomControlCA {
		t.Skip("release-build-only check (allowCustomControlCA is true in debug builds)")
	}
	zone := "bobo.pens.example.com"
	dataDir := t.TempDir()
	dir := penDirPath(dataDir, zone)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	rawMeta := `{"zone":"` + zone + `","login_server":"https://bobo.gate.example.com","control_ca":"-----BEGIN CERTIFICATE-----\nTAMPERED\n-----END CERTIFICATE-----"}`
	if err := os.WriteFile(filepath.Join(dir, penMetaFilename), []byte(rawMeta), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := loadPenMeta(dir)
	if err != nil {
		t.Fatalf("loadPenMeta: %v", err)
	}
	if loaded.ControlCA != "" {
		t.Fatalf("loadPenMeta must clear ControlCA in release builds, got %q", loaded.ControlCA)
	}
	if got := effectiveControlCA(&PenMeta{ControlCA: "tampered"}); got != "" {
		t.Fatalf("effectiveControlCA in release build = %q, want empty", got)
	}

	origProbe := probePenStatusFn
	t.Cleanup(func() { probePenStatusFn = origProbe })
	var seenCA string
	probePenStatusFn = func(loginServer, _, controlCA string, _ time.Duration) penapi.PenStatus {
		seenCA = controlCA
		return penapi.PenStatus{Kind: penapi.PenStatusDeleted}
	}

	c := NewController()
	if err := c.Leave(dataDir, testKey(93), zone, false); err != nil {
		t.Fatalf("Leave(deleted pen): %v", err)
	}
	if seenCA != "" {
		t.Fatalf("Leave passed controlCA %q to probePenStatusFn in release build, want empty", seenCA)
	}
}
