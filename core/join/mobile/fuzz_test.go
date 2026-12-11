package mobile

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

func FuzzParseLinkJSON(f *testing.F) {
	f.Add("https://bobo.gate.example.com/join#t=abc123456")
	f.Add("https://bobo.gate.example.com/join#k=xyz123456&for=share")
	f.Add("https://bobo.gate.example.com/\x7fjoin#t=secret99999")
	f.Add("hogman://join#t=abc123456")
	f.Add("https://bobo.gate.example.com/join#m=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add("bobo/k7m4-p9x2-q3w8.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add("bobo/k7m4-p9x2-q3w8.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add("")
	const secretSentinel = "S3CR3T_FRAG_TOKEN_99999"
	c := NewController()
	f.Fuzz(func(t *testing.T, raw string) {
		out := c.ParseLinkJSON(raw)
		var env jsonEnvelope
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("ParseLinkJSON returned invalid JSON %q: %v", out, err)
		}
		if !env.OK && penlock.MsgEchoesSecretInput([]string{raw}, env.Error) {
			t.Fatalf("ParseLinkJSON echoed secret input into error %q for input %q", env.Error, raw)
		}
		// Attach a unique secret sentinel in URL fragments and seed parameters so
		// real secret leaks are always caught without false positives.
		prefix, _, _ := strings.Cut(raw, "#")
		for _, candidate := range []string{
			prefix + "#k=" + secretSentinel,
			prefix + "#t=" + secretSentinel,
			prefix + "#m=" + secretSentinel,
			"hogman://" + prefix + "#m=" + secretSentinel,
			"https://bobo.gate.example.com/join?member_seed=" + secretSentinel,
			"bobo/k7m4-p9x2-q3w8." + secretSentinel + secretSentinel,
		} {
			out2 := c.ParseLinkJSON(candidate)
			var env2 jsonEnvelope
			if err := json.Unmarshal([]byte(out2), &env2); err != nil {
				t.Fatalf("ParseLinkJSON(%q) returned invalid JSON %q: %v", candidate, out2, err)
			}
			if strings.Contains(env2.Error, secretSentinel) {
				t.Fatalf("ParseLinkJSON leaked secret sentinel into error %q for input %q", env2.Error, candidate)
			}
		}
	})
}

func FuzzParseUpstreamDNSJSON(f *testing.F) {
	f.Add(`["1.1.1.1","8.8.8.8"]`)
	f.Add(`[]`)
	f.Add(`not-json`)
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = ParseUpstreamDNSJSON(raw)
	})
}

func FuzzSplitDNSResolveWire(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	stub := NewSplitDNSStub("bobo.pens.example.com", nil)
	stub.forwardPen = func(_ context.Context, raw []byte, _ netip.Addr) ([]byte, error) {
		return nil, nil
	}
	stub.forwardUpstream = func(_ context.Context, raw []byte, _ []netip.Addr) ([]byte, error) {
		return nil, nil
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = stub.ResolveWire(context.Background(), raw)
	})
}

func FuzzOutboundSNIFilter(f *testing.F) {
	clientIP := netip.MustParseAddr("100.64.0.12")
	coreIP := netip.MustParseAddr("100.64.0.1")
	peerIP := netip.MustParseAddr("100.64.0.9")

	// Seed corpus with empty, malformed, IPv4 SYN, ClientHello, QUIC, and IPv6 packets.
	f.Add([]byte{}, false)
	f.Add([]byte{0x45, 0x00, 0x00, 0x14}, false)
	f.Add(buildTestTCP4Packet(clientIP, 40001, coreIP, 443, 1, 0, packet.TCPSyn, nil), false)
	f.Add(buildTestTCP4Packet(clientIP, 40001, coreIP, 443, 2, 10, packet.TCPAck, buildSyntheticClientHello("home.bobo.pens.example.com", 0)), false)
	f.Add(buildTestTCP4Packet(clientIP, 40002, peerIP, 443, 2, 10, packet.TCPAck, []byte("GET / HTTP/1.1\r\n\r\n")), false)
	f.Add(packet.Generate(packet.UDP4Header{
		IP4Header: packet.IP4Header{IPProto: ipproto.UDP, Src: clientIP, Dst: peerIP},
		SrcPort:   50000,
		DstPort:   443,
	}, []byte("quic")), true)

	coreNode := key.NewNode().Public()
	peerNode := key.NewNode().Public()
	corePub := penlock.NodePublicBytes(coreNode)

	ownerPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	gen := sha256.Sum256([]byte("fuzz-genesis"))
	sid := sha256.Sum256([]byte("fuzz-state-id"))
	ownerHex := hex.EncodeToString(ownerPub)
	genHex := hex.EncodeToString(gen[:])
	now := time.Unix(1_750_000_000, 0)

	store, err := NewEncryptedStateStore(f.TempDir(), "bobo.pens.example.com", testKey(73))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(store.Close)
	mgr, err := penlockrt.NewManagerWithStorage(NewEncryptedPinStateStorage(store, DefaultMobilePinStateMaxBytes), func() time.Time { return now })
	if err != nil {
		f.Fatal(err)
	}
	if err := mgr.SetPinState(&penlockrt.PinState{
		Version:            penlockrt.PinStateVersion,
		Enabled:            true,
		PenZone:            "bobo.pens.example.com",
		GenesisAUMHash:     genHex,
		TKAStateID:         hex.EncodeToString(sid[:penlock.StateIDSize]),
		HeadAUMHash:        genHex,
		CoreNodePubKey:     hex.EncodeToString(corePub[:]),
		ActiveKeys:         map[string]string{ownerHex: ownerHex},
		CanonicalChain:     map[string]penlockrt.PersistedChainEntry{genHex: {Height: 1, AddedKeyIDs: []string{ownerHex}}},
		OwnerWatermarkUnix: now.Unix(),
		LastSyncedUnix:     now.Unix(),
	}); err != nil {
		f.Fatal(err)
	}

	flt := NewOutboundSNIFilter("bobo.pens.example.com")
	flt.nowFn = func() time.Time { return now }
	flt.UpdatePen("bobo.pens.example.com", coreIP, map[netip.Addr]key.NodePublic{
		coreIP: coreNode,
		peerIP: peerNode,
	})

	f.Fuzz(func(t *testing.T, raw []byte, gatePending bool) {
		flt.SetLockState(mgr, true, gatePending, corePub)
		var p packet.Parsed
		p.Decode(raw)
		_ = flt.HandleOutboundPacket(&p,
			func([]byte) bool { return true },
			func(rst []byte) bool {
				if len(rst) != 40 {
					t.Fatalf("synthesized RST len = %d, want 40", len(rst))
				}
				if ipChecksum(rst[:20]) != 0 {
					t.Fatal("synthesized RST has invalid IPv4 checksum")
				}
				var s4, d4 [4]byte
				copy(s4[:], rst[12:16])
				copy(d4[:], rst[16:20])
				if tcp4Checksum(s4, d4, rst[20:40]) != 0 {
					t.Fatal("synthesized RST has invalid TCP checksum")
				}
				return true
			},
		)
		flt.mu.Lock()
		pLen, vLen, bLen := len(flt.pending), len(flt.verified), len(flt.blocked)
		flt.mu.Unlock()
		if pLen > maxPendingFlows || vLen > maxVerifiedFlows || bLen > maxBlockedFlows {
			t.Fatalf("unbounded flow table leak: pending=%d verified=%d blocked=%d", pLen, vLen, bLen)
		}
	})
}
