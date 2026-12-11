package mobile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

type testPenLockFixture struct {
	zone       string
	now        time.Time
	ownerPub   ed25519.PublicKey
	ownerPriv  ed25519.PrivateKey
	ownerKeyID [penlock.PubKeySize]byte
	genesis    [penlock.HashSize]byte
	stateID    [penlock.StateIDSize]byte
	coreNode   key.NodePublic
	corePub    [penlock.PubKeySize]byte
	store      *EncryptedStateStore
	mgr        *penlockrt.Manager
}

func newTestPenLockFixture(t *testing.T, zone string) *testPenLockFixture {
	t.Helper()
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(owner): %v", err)
	}
	var ownerKeyID [penlock.PubKeySize]byte
	copy(ownerKeyID[:], ownerPub)

	genesis := sha256.Sum256([]byte("genesis-aum:" + zone))
	sidHash := sha256.Sum256([]byte("state-id:" + zone))
	var stateID [penlock.StateIDSize]byte
	copy(stateID[:], sidHash[:penlock.StateIDSize])

	coreNode := key.NewNode().Public()
	corePub := penlock.NodePublicBytes(coreNode)
	now := time.Unix(1_750_000_000, 0)

	dir := t.TempDir()
	store, err := NewEncryptedStateStore(dir, zone, testKey(41))
	if err != nil {
		t.Fatalf("NewEncryptedStateStore: %v", err)
	}
	t.Cleanup(store.Close)

	storage := NewEncryptedPinStateStorage(store, DefaultMobilePinStateMaxBytes)
	f := &testPenLockFixture{
		zone:       zone,
		now:        now,
		ownerPub:   ownerPub,
		ownerPriv:  ownerPriv,
		ownerKeyID: ownerKeyID,
		genesis:    genesis,
		stateID:    stateID,
		coreNode:   coreNode,
		corePub:    corePub,
		store:      store,
	}

	mgr, err := penlockrt.NewManagerWithStorage(storage, func() time.Time { return f.now })
	if err != nil {
		t.Fatalf("NewManagerWithStorage: %v", err)
	}
	f.mgr = mgr

	ownerHex := hex.EncodeToString(ownerKeyID[:])
	genHex := hex.EncodeToString(genesis[:])
	pin := &penlockrt.PinState{
		Version:        penlockrt.PinStateVersion,
		Enabled:        true,
		PenZone:        zone,
		GenesisAUMHash: genHex,
		TKAStateID:     hex.EncodeToString(stateID[:]),
		HeadAUMHash:    genHex,
		CoreNodePubKey: hex.EncodeToString(corePub[:]),
		ActiveKeys: map[string]string{
			ownerHex: ownerHex,
		},
		CanonicalChain: map[string]penlockrt.PersistedChainEntry{
			genHex: {
				Height:      1,
				AddedKeyIDs: []string{ownerHex},
			},
		},
		OwnerWatermarkUnix: now.Unix(),
		LastSyncedUnix:     now.Unix(),
	}
	if err := mgr.SetPinState(pin); err != nil {
		t.Fatalf("SetPinState: %v", err)
	}
	return f
}

const (
	testMemberAlice   = "01960000-0000-7000-8000-000000000001"
	testMemberMallory = "01960000-0000-7000-8000-000000000002"
	testMemberTomb    = "01960000-0000-7000-8000-000000000003"
	testMemberRevoked = "01960000-0000-7000-8000-000000000004"
)

func (f *testPenLockFixture) addDirectServerSite(t *testing.T, fqdn, memberID, handle string, node key.NodePublic, siteSeq uint64, tombstone bool) {
	t.Helper()
	nodePub := penlock.NodePublicBytes(node)
	devRaw, err := penlock.SignDeviceAttestation(f.ownerPriv, penlock.DeviceAttestation{
		PenZone:    f.zone,
		TKAStateID: f.stateID[:],
		NodePubKey: nodePub[:],
		MemberID:   memberID,
		Handle:     handle,
		Kind:       penlock.KindServer,
		RoleEpoch:  1,
		TKAHead:    f.genesis[:],
		IssuedAt:   f.now.Unix() - 60,
		ExpiresAt:  f.now.Unix() + 3600,
	})
	if err != nil {
		t.Fatalf("SignDeviceAttestation: %v", err)
	}
	if err := f.mgr.MergeLocalDeviceAttestation(devRaw); err != nil {
		t.Fatalf("MergeLocalDeviceAttestation: %v", err)
	}
	var siteNodePub []byte
	if !tombstone {
		siteNodePub = nodePub[:]
	}
	siteRaw, err := penlock.SignSiteAttestation(f.ownerPriv, penlock.SiteAttestation{
		PenZone:    f.zone,
		TKAStateID: f.stateID[:],
		FQDN:       fqdn,
		NodePubKey: siteNodePub,
		MemberID:   memberID,
		SiteSeq:    siteSeq,
		TKAHead:    f.genesis[:],
		IssuedAt:   f.now.Unix() - 60,
		ExpiresAt:  f.now.Unix() + 3600,
	})
	if err != nil {
		t.Fatalf("SignSiteAttestation: %v", err)
	}
	if err := f.mgr.MergeLocalSiteAttestation(siteRaw); err != nil {
		t.Fatalf("MergeLocalSiteAttestation: %v", err)
	}
}

func (f *testPenLockFixture) addDelegatedMemberSite(t *testing.T, fqdn, memberID, handle string, node key.NodePublic, siteSeq uint64) {
	t.Helper()
	memPub, memPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(member): %v", err)
	}
	delRaw, err := penlock.SignMemberDelegation(f.ownerPriv, penlock.MemberDelegation{
		PenZone:      f.zone,
		TKAStateID:   f.stateID[:],
		MemberID:     memberID,
		Handle:       handle,
		MemberPubKey: memPub,
		AllowedKinds: []string{penlock.KindPersonal, penlock.KindServer},
		TKAHead:      f.genesis[:],
		IssuedAt:     f.now.Unix() - 60,
		ExpiresAt:    f.now.Unix() + 3600,
	})
	if err != nil {
		t.Fatalf("SignMemberDelegation: %v", err)
	}

	nodePub := penlock.NodePublicBytes(node)
	devRaw, err := penlock.SignDeviceAttestation(memPriv, penlock.DeviceAttestation{
		PenZone:    f.zone,
		TKAStateID: f.stateID[:],
		NodePubKey: nodePub[:],
		MemberID:   memberID,
		Handle:     handle,
		Kind:       penlock.KindServer,
		RoleEpoch:  1,
		TKAHead:    f.genesis[:],
		IssuedAt:   f.now.Unix() - 60,
		ExpiresAt:  f.now.Unix() + 3600,
		Delegation: delRaw,
	})
	if err != nil {
		t.Fatalf("SignDeviceAttestation(member): %v", err)
	}
	siteRaw, err := penlock.SignSiteAttestation(memPriv, penlock.SiteAttestation{
		PenZone:    f.zone,
		TKAStateID: f.stateID[:],
		FQDN:       fqdn,
		NodePubKey: nodePub[:],
		MemberID:   memberID,
		SiteSeq:    siteSeq,
		TKAHead:    f.genesis[:],
		IssuedAt:   f.now.Unix() - 60,
		ExpiresAt:  f.now.Unix() + 3600,
		Delegation: delRaw,
	})
	if err != nil {
		t.Fatalf("SignSiteAttestation(member): %v", err)
	}

	pin := f.mgr.PinStateSnapshot()
	pin.MemberDelegations[hex.EncodeToString(memPub)] = base64.StdEncoding.EncodeToString(delRaw)
	pin.DeviceAttestations["member:"+hex.EncodeToString(nodePub[:])] = base64.StdEncoding.EncodeToString(devRaw)
	pin.SiteAttestations["member:"+fqdn] = base64.StdEncoding.EncodeToString(siteRaw)
	if err := f.mgr.SetPinState(&pin); err != nil {
		t.Fatalf("SetPinState(delegated): %v", err)
	}
}

func (f *testPenLockFixture) addSiteRevocation(t *testing.T, seq uint64, prevHash []byte, fqdn string) []byte {
	t.Helper()
	if prevHash == nil {
		prevHash = make([]byte, penlock.HashSize)
	}
	raw, err := penlock.SignRevocationEntry(f.ownerPriv, penlock.RevocationEntry{
		PenZone:     f.zone,
		TKAStateID:  f.stateID[:],
		Seq:         seq,
		PrevHash:    prevHash,
		KeyAddedAUM: f.genesis[:],
		IssuedAt:    f.now.Unix(),
		Revocations: []penlock.RevocationTarget{
			{
				TargetType: penlock.RevTargetSite,
				FQDN:       fqdn,
			},
		},
	})
	if err != nil {
		t.Fatalf("SignRevocationEntry: %v", err)
	}
	if _, _, err := f.mgr.IngestRevocationEntries([][]byte{raw}); err != nil {
		t.Fatalf("IngestRevocationEntries(seq=%d): %v", seq, err)
	}
	return raw
}

func makeVerifiedPeerStatus(pub key.NodePublic, ipv4 string, ula string, tags ...string) *ipnstate.PeerStatus {
	ip4 := netip.MustParseAddr(ipv4)
	ips := []netip.Addr{ip4}
	allowed := []netip.Prefix{netip.PrefixFrom(ip4, 32)}
	if ula != "" {
		ip6 := netip.MustParseAddr(ula)
		ips = append(ips, ip6)
		allowed = append(allowed, netip.PrefixFrom(ip6, 128))
	}
	allowedView := views.SliceOf(allowed)
	p := &ipnstate.PeerStatus{
		PublicKey:    pub,
		Online:       true,
		TailscaleIPs: ips,
		AllowedIPs:   &allowedView,
	}
	if len(tags) > 0 {
		tagView := views.SliceOf(tags)
		p.Tags = &tagView
	}
	return p
}

// buildSyntheticClientHello constructs a valid TLS 1.3 ClientHello record with
// the given SNI and optional extra padding extension bytes (e.g. to simulate a
// ~1800-byte PQ hybrid X25519MLKEM768 ClientHello split across 2-3 TCP segments).
func buildSyntheticClientHello(sni string, paddingBytes int) []byte {
	var exts []byte
	if sni != "" {
		var list []byte
		list = append(list, 0x00) // host_name
		list = binary.BigEndian.AppendUint16(list, uint16(len(sni)))
		list = append(list, []byte(sni)...)
		var sniData []byte
		sniData = binary.BigEndian.AppendUint16(sniData, uint16(len(list)))
		sniData = append(sniData, list...)
		exts = binary.BigEndian.AppendUint16(exts, 0x0000) // server_name
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniData)))
		exts = append(exts, sniData...)
	}
	if paddingBytes > 0 {
		exts = binary.BigEndian.AppendUint16(exts, 0x0015) // padding extension
		exts = binary.BigEndian.AppendUint16(exts, uint16(paddingBytes))
		exts = append(exts, bytes.Repeat([]byte{0x00}, paddingBytes)...)
	}

	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version TLS 1.2
	body = append(body, bytes.Repeat([]byte{0xab}, 32)...)
	body = append(body, 0x00)       // session_id len
	body = append(body, 0x00, 0x02) // cipher_suites len
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00) // compression_methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var hs []byte
	hs = append(hs, 0x01) // ClientHello
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01) // Handshake, legacy TLS 1.0 record
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func buildTestTCP4Packet(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, seq, ack uint32, flags packet.TCPFlag, payload []byte) []byte {
	s4 := srcIP.Unmap().As4()
	d4 := dstIP.Unmap().As4()
	totalLen := 40 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF=1, frag=0
	pkt[8] = 64
	pkt[9] = byte(ipproto.TCP)
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	binary.BigEndian.PutUint32(pkt[28:32], ack)
	pkt[32] = 0x50
	pkt[33] = byte(flags)
	binary.BigEndian.PutUint16(pkt[34:36], 65535)
	copy(pkt[40:], payload)
	binary.BigEndian.PutUint16(pkt[36:38], tcp4Checksum(s4, d4, pkt[20:]))
	return pkt
}

func parseTestPacket(raw []byte) *packet.Parsed {
	var p packet.Parsed
	p.Decode(raw)
	return &p
}
