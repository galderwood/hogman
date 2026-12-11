package mobile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/filter"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

// Conformance JSON schema emitted by formal/mobile-sni/gen_conformance.mjs.
type sniConformanceFile struct {
	SchemaVersion int                  `json:"schema_version"`
	QuintVersion  string               `json:"quint_version"`
	ModelFile     string               `json:"model_file"`
	ModelSHA256   string               `json:"model_sha256"`
	Traces        []sniConformanceCase `json:"traces"`
}

type sniConformanceCase struct {
	Name  string               `json:"name"`
	Kind  string               `json:"kind"`
	Seed  string               `json:"seed"`
	Steps []sniConformanceStep `json:"steps"`
}

type sniConformanceStep struct {
	Index    int                  `json:"index"`
	Input    sniConformanceInput  `json:"input"`
	Expected sniConformanceExpect `json:"expected"`
}

type sniConformanceInput struct {
	Op             string `json:"op"`
	Delta          int    `json:"delta"`
	Locked         bool   `json:"locked"`
	GatePending    bool   `json:"gate_pending"`
	PinViolated    bool   `json:"pin_violated"`
	MgrChanged     bool   `json:"mgr_changed"`
	Zone           string `json:"zone"`
	IP1Pub         string `json:"ip1_pub"`
	IP2Pub         string `json:"ip2_pub"`
	TargetKind     string `json:"target_kind"`
	Target         string `json:"target"`
	DstIP          string `json:"dst_ip"`
	TargetPub      string `json:"target_pub"`
	ProtoKind      string `json:"proto_kind"`
	Flow           string `json:"flow"`
	WithTFOPayload bool   `json:"with_tfo_payload"`
	SNI            string `json:"sni"`
	WithFin        bool   `json:"with_fin"`
	BadSeq         bool   `json:"bad_seq"`
	BareAck        bool   `json:"bare_ack"`
}

type sniConformanceExpect struct {
	Action           string                     `json:"action"`
	Result           string                     `json:"result"`
	InjectedOutbound int                        `json:"injected_outbound"`
	InjectedRST      int                        `json:"injected_rst"`
	Now              int                        `json:"now"`
	Zone             string                     `json:"zone"`
	Locked           bool                       `json:"locked"`
	GatePending      bool                       `json:"gate_pending"`
	PinViolated      bool                       `json:"pin_violated"`
	MgrID            int                        `json:"mgr_id"`
	StateGen         int                        `json:"state_gen"`
	FlushGen         int                        `json:"flush_gen"`
	FlushQueueActive bool                       `json:"flush_queue_active"`
	Flows            map[string]sniExpectedFlow `json:"flows"`
}

type sniExpectedFlow struct {
	State       string `json:"state"`
	TargetPub   string `json:"target_pub"`
	HasPart1    bool   `json:"has_part1"`
	PendingSNI  string `json:"pending_sni"`
	VerifiedPub string `json:"verified_pub"`
	SNI         string `json:"sni"`
	VerifiedGen int    `json:"verified_gen"`
	VerifiedAt  int    `json:"verified_at"`
	FinSeen     int    `json:"fin_seen"`
	BlockedAt   int    `json:"blocked_at"`
	NeedRST     bool   `json:"need_rst"`
}

// sniReplayHarness wires a real OutboundSNIFilter, real penlockrt.Manager(s),
// deterministic fake clock, and a 1-slot flushCh matching the Quint model.
type sniReplayHarness struct {
	t            *testing.T
	baseTime     time.Time
	now          time.Time
	clientIP     netip.Addr
	coreIP       netip.Addr
	ip1          netip.Addr
	ip2          netip.Addr
	coreNode     key.NodePublic
	corePub      [penlock.PubKeySize]byte
	pubANode     key.NodePublic
	pubAPub      [penlock.PubKeySize]byte
	pubBNode     key.NodePublic
	pubBPub      [penlock.PubKeySize]byte
	ownerPub     ed25519.PublicKey
	ownerPriv    ed25519.PrivateKey
	ownerKeyID   [penlock.PubKeySize]byte
	genesis      [penlock.HashSize]byte
	stateID      [penlock.StateIDSize]byte
	flt          *OutboundSNIFilter
	baseFlushGen uint64

	curMgr       *penlockrt.Manager
	curMgrID     int
	revSeq       uint64
	revPrevHash  [penlock.HashSize]byte
	revokedSites map[string]bool
	revokedPeers map[string]bool

	leases       map[string][]func()
	pendingHello map[string][]byte // flow -> full 2-seg ClientHello bytes started in Part 1
}

const (
	confZoneA      = "alpha.pens.example.com"
	confClientIP   = "100.64.0.12"
	confCoreIP     = "100.64.0.1"
	confIP1        = "100.64.0.9"
	confIP2        = "100.64.0.10"
	confFlow1Port  = uint16(41001)
	confFlow2Port  = uint16(41002)
	confBaseSeq    = uint32(100)
	confInitAck    = uint32(5000)
	confAppDataSeq = uint32(5000)
)

func newSNIReplayHarness(t *testing.T) *sniReplayHarness {
	t.Helper()
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(owner): %v", err)
	}
	var ownerKeyID [penlock.PubKeySize]byte
	copy(ownerKeyID[:], ownerPub)

	genesis := sha256.Sum256([]byte("conformance-genesis:" + confZoneA))
	sidHash := sha256.Sum256([]byte("conformance-state-id:" + confZoneA))
	var stateID [penlock.StateIDSize]byte
	copy(stateID[:], sidHash[:penlock.StateIDSize])

	coreNode := key.NewNode().Public()
	pubANode := key.NewNode().Public()
	pubBNode := key.NewNode().Public()

	baseTime := time.Unix(1_750_000_000, 0)
	h := &sniReplayHarness{
		t:            t,
		baseTime:     baseTime,
		now:          baseTime.Add(100 * time.Second),
		clientIP:     netip.MustParseAddr(confClientIP),
		coreIP:       netip.MustParseAddr(confCoreIP),
		ip1:          netip.MustParseAddr(confIP1),
		ip2:          netip.MustParseAddr(confIP2),
		coreNode:     coreNode,
		corePub:      penlock.NodePublicBytes(coreNode),
		pubANode:     pubANode,
		pubAPub:      penlock.NodePublicBytes(pubANode),
		pubBNode:     pubBNode,
		pubBPub:      penlock.NodePublicBytes(pubBNode),
		ownerPub:     ownerPub,
		ownerPriv:    ownerPriv,
		ownerKeyID:   ownerKeyID,
		genesis:      genesis,
		stateID:      stateID,
		revokedSites: make(map[string]bool),
		revokedPeers: make(map[string]bool),
		leases:       make(map[string][]func()),
		pendingHello: make(map[string][]byte),
	}

	flt := NewOutboundSNIFilter(confZoneA)
	flt.nowFn = func() time.Time { return h.now }
	// 1-slot flushCh mirrors the Quint model's 1-slot async flushQueue while
	// exercising the real handleOutboundPacket(..., useAsyncFlush=true) + drainFlushBatch path.
	flt.flushCh = make(chan sniFlushBatch, 1)
	flt.UpdatePen(confZoneA, h.coreIP, h.buildPeersMap("pubA", "pubB"))
	h.flt = flt
	h.baseFlushGen = flt.flushGen.Load()
	return h
}

func (h *sniReplayHarness) buildPeersMap(ip1Pub, ip2Pub string) map[netip.Addr]key.NodePublic {
	m := map[netip.Addr]key.NodePublic{
		h.coreIP: h.coreNode,
	}
	if p, ok := h.resolveNodeKey(ip1Pub); ok {
		m[h.ip1] = p
	}
	if p, ok := h.resolveNodeKey(ip2Pub); ok {
		m[h.ip2] = p
	}
	return m
}

func (h *sniReplayHarness) resolveNodeKey(name string) (key.NodePublic, bool) {
	switch name {
	case "pubA":
		return h.pubANode, true
	case "pubB":
		return h.pubBNode, true
	case "corePub":
		return h.coreNode, true
	default:
		return key.NodePublic{}, false
	}
}

func (h *sniReplayHarness) resolvePubBytes(name string) ([penlock.PubKeySize]byte, bool) {
	switch name {
	case "pubA":
		return h.pubAPub, true
	case "pubB":
		return h.pubBPub, true
	case "corePub":
		return h.corePub, true
	default:
		return [penlock.PubKeySize]byte{}, false
	}
}

func (h *sniReplayHarness) pubName(b [penlock.PubKeySize]byte) string {
	switch b {
	case h.pubAPub:
		return "pubA"
	case h.pubBPub:
		return "pubB"
	case h.corePub:
		return "corePub"
	default:
		return ""
	}
}

func (h *sniReplayHarness) flowKeyFor(fid string) flowKey {
	if fid == "f1" {
		return flowKey{srcIP: h.clientIP, srcPort: confFlow1Port, dstIP: h.ip1, dstPort: httpsPort}
	}
	return flowKey{srcIP: h.clientIP, srcPort: confFlow2Port, dstIP: h.ip2, dstPort: httpsPort}
}

func (h *sniReplayHarness) fqdnFor(sni, curZone string) string {
	switch sni {
	case "app1":
		return "app1." + curZone
	case "app2":
		return "app2." + curZone
	default:
		return "evil.example.com"
	}
}

func (h *sniReplayHarness) shortSNI(fqdn string) string {
	if fqdn == "app1."+confZoneA {
		return "app1"
	}
	if fqdn == "app2."+confZoneA {
		return "app2"
	}
	return fqdn
}

func (h *sniReplayHarness) allocateManager(pinViolated bool) *penlockrt.Manager {
	h.t.Helper()
	dir := h.t.TempDir()
	store, err := NewEncryptedStateStore(dir, confZoneA, testKey(53))
	if err != nil {
		h.t.Fatalf("NewEncryptedStateStore: %v", err)
	}
	h.t.Cleanup(store.Close)
	storage := NewEncryptedPinStateStorage(store, DefaultMobilePinStateMaxBytes)

	// Seed attestations at t=100 so even if live clock has passed app2's t=160 expiry,
	// attestations merge cleanly and then expire naturally against h.now.
	seeding := true
	seedTime := h.baseTime.Add(100 * time.Second)
	mgr, err := penlockrt.NewManagerWithStorage(storage, func() time.Time {
		if seeding {
			return seedTime
		}
		return h.now
	})
	if err != nil {
		h.t.Fatalf("NewManagerWithStorage: %v", err)
	}

	ownerHex := hex.EncodeToString(h.ownerKeyID[:])
	genHex := hex.EncodeToString(h.genesis[:])
	pin := &penlockrt.PinState{
		Version:        penlockrt.PinStateVersion,
		Enabled:        true,
		PenZone:        confZoneA,
		GenesisAUMHash: genHex,
		TKAStateID:     hex.EncodeToString(h.stateID[:]),
		HeadAUMHash:    genHex,
		CoreNodePubKey: hex.EncodeToString(h.corePub[:]),
		ActiveKeys: map[string]string{
			ownerHex: ownerHex,
		},
		CanonicalChain: map[string]penlockrt.PersistedChainEntry{
			genHex: {
				Height:      1,
				AddedKeyIDs: []string{ownerHex},
			},
		},
		OwnerWatermarkUnix: seedTime.Unix(),
		LastSyncedUnix:     seedTime.Unix(),
	}
	if err := mgr.SetPinState(pin); err != nil {
		h.t.Fatalf("SetPinState: %v", err)
	}

	addDeviceAndSite := func(memberID, handle string, nodePub [penlock.PubKeySize]byte, fqdn string, siteExpiresAt int64) {
		devRaw, derr := penlock.SignDeviceAttestation(h.ownerPriv, penlock.DeviceAttestation{
			PenZone:    confZoneA,
			TKAStateID: h.stateID[:],
			NodePubKey: nodePub[:],
			MemberID:   memberID,
			Handle:     handle,
			Kind:       penlock.KindServer,
			RoleEpoch:  1,
			TKAHead:    h.genesis[:],
			IssuedAt:   h.baseTime.Unix(),
			ExpiresAt:  h.baseTime.Unix() + 10000,
		})
		if derr != nil {
			h.t.Fatalf("SignDeviceAttestation: %v", derr)
		}
		if err := mgr.MergeLocalDeviceAttestation(devRaw); err != nil {
			h.t.Fatalf("MergeLocalDeviceAttestation: %v", err)
		}
		siteRaw, serr := penlock.SignSiteAttestation(h.ownerPriv, penlock.SiteAttestation{
			PenZone:    confZoneA,
			TKAStateID: h.stateID[:],
			FQDN:       fqdn,
			NodePubKey: nodePub[:],
			MemberID:   memberID,
			SiteSeq:    1,
			TKAHead:    h.genesis[:],
			IssuedAt:   h.baseTime.Unix(),
			ExpiresAt:  siteExpiresAt,
		})
		if serr != nil {
			h.t.Fatalf("SignSiteAttestation: %v", serr)
		}
		if err := mgr.MergeLocalSiteAttestation(siteRaw); err != nil {
			h.t.Fatalf("MergeLocalSiteAttestation: %v", err)
		}
	}

	addDeviceAndSite(testMemberAlice, "alice", h.pubAPub, "app1."+confZoneA, h.baseTime.Unix()+10000)
	addDeviceAndSite(testMemberTomb, "bob", h.pubBPub, "app2."+confZoneA, h.baseTime.Unix()+160)

	h.revSeq = 0
	h.revPrevHash = [penlock.HashSize]byte{}

	// Replay any already-active revocations onto the new manager deterministically.
	var sites []string
	for s := range h.revokedSites {
		sites = append(sites, s)
	}
	sort.Strings(sites)
	for _, s := range sites {
		h.ingestRevocation(mgr, penlock.RevocationTarget{
			TargetType: penlock.RevTargetSite,
			FQDN:       s + "." + confZoneA,
		}, seedTime.Unix())
	}
	var peers []string
	for p := range h.revokedPeers {
		peers = append(peers, p)
	}
	sort.Strings(peers)
	for _, p := range peers {
		pubBytes, ok := h.resolvePubBytes(p)
		if !ok {
			continue
		}
		h.ingestRevocation(mgr, penlock.RevocationTarget{
			TargetType: penlock.RevTargetNodePubKey,
			PubKey:     pubBytes[:],
		}, seedTime.Unix())
	}

	seeding = false
	if pinViolated {
		_ = mgr.CheckLockPin(context.Background(), nil, nil)
	}
	return mgr
}

func (h *sniReplayHarness) ingestRevocation(mgr *penlockrt.Manager, target penlock.RevocationTarget, issuedAt int64) {
	h.t.Helper()
	h.revSeq++
	raw, err := penlock.SignRevocationEntry(h.ownerPriv, penlock.RevocationEntry{
		Version:     penlock.SchemaVersion,
		PenZone:     confZoneA,
		TKAStateID:  h.stateID[:],
		Seq:         h.revSeq,
		PrevHash:    h.revPrevHash[:],
		KeyAddedAUM: h.genesis[:],
		IssuedAt:    issuedAt,
		Revocations: []penlock.RevocationTarget{target},
	})
	if err != nil {
		h.t.Fatalf("SignRevocationEntry(seq=%d): %v", h.revSeq, err)
	}
	if _, _, err := mgr.IngestRevocationEntries([][]byte{raw}); err != nil {
		h.t.Fatalf("IngestRevocationEntries(seq=%d): %v", h.revSeq, err)
	}
	h.revPrevHash = penlock.HashCanonicalEntry(raw)
}

func TestQuintMobileSNIFilterConformanceReplay(t *testing.T) {
	t.Parallel()

	fixturePath := filepath.Join("testdata", "sni_conformance.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read conformance fixture %s: %v", fixturePath, err)
	}
	var cf sniConformanceFile
	if err := json.Unmarshal(raw, &cf); err != nil {
		t.Fatalf("unmarshal %s: %v", fixturePath, err)
	}
	if cf.SchemaVersion != 1 {
		t.Fatalf("unexpected schema_version=%d, want 1", cf.SchemaVersion)
	}
	if cf.ModelFile != "formal/mobile-sni/sni_filter.qnt" {
		t.Fatalf("unexpected model_file=%q", cf.ModelFile)
	}
	if len(cf.ModelSHA256) != 64 {
		t.Fatalf("unexpected model_sha256=%q", cf.ModelSHA256)
	}
	// Verify on-disk sni_filter.qnt SHA-256 whenever the repo's top-level
	// formal/ directory is present (normal git checkouts on Linux/macOS/Windows;
	// omitted only inside isolated `core/` Docker build contexts). Normalize CRLF
	// -> LF so Windows core.autocrlf checkouts hash identically to LF commits.
	if _, dirErr := os.Stat(filepath.Join("..", "..", "..", "formal")); dirErr == nil {
		modelPath := filepath.Join("..", "..", "..", "formal", "mobile-sni", "sni_filter.qnt")
		modelBytes, err := os.ReadFile(modelPath)
		if err != nil {
			t.Fatalf("read Quint model %s: %v", modelPath, err)
		}
		modelBytes = bytes.ReplaceAll(modelBytes, []byte("\r\n"), []byte("\n"))
		modelSum := sha256.Sum256(modelBytes)
		if gotSHA := hex.EncodeToString(modelSum[:]); gotSHA != cf.ModelSHA256 {
			t.Fatalf("sni_conformance.json model_sha256=%s does not match %s (%s); regenerate via formal/mobile-sni/gen_conformance.mjs",
				cf.ModelSHA256, modelPath, gotSHA)
		}
	}
	if len(cf.Traces) < 15 {
		t.Fatalf("expected at least 15 conformance traces, got %d", len(cf.Traces))
	}

	seenOps := make(map[string]int)
	seenActions := make(map[string]int)
	seenKinds := make(map[string]int)
	seenNames := make(map[string]bool)
	totalSteps := 0

	for _, tr := range cf.Traces {
		if seenNames[tr.Name] {
			t.Fatalf("duplicate trace name %q", tr.Name)
		}
		seenNames[tr.Name] = true
		seenKinds[tr.Kind]++
		if len(tr.Steps) < 2 {
			t.Fatalf("trace %q has %d steps, want >= 2", tr.Name, len(tr.Steps))
		}
		switch tr.Kind {
		case "scenario":
		case "random_walk":
			if len(tr.Steps) != 31 {
				t.Fatalf("random_walk trace %q has %d steps, want 31", tr.Name, len(tr.Steps))
			}
		default:
			t.Fatalf("trace %q has unknown kind %q", tr.Name, tr.Kind)
		}

		h := newSNIReplayHarness(t)

		for i, st := range tr.Steps {
			if st.Index != i {
				t.Fatalf("%s step %d: non-contiguous index %d", tr.Name, i, st.Index)
			}
			if (i == 0) != (st.Input.Op == "init") {
				t.Fatalf("%s step %d: op=%q violates init-at-index-0", tr.Name, i, st.Input.Op)
			}
			totalSteps++
			seenOps[st.Input.Op]++
			seenActions[st.Expected.Action]++

			gotOut := 0
			var rsts [][]byte
			injectIn := func(b []byte) bool {
				rsts = append(rsts, bytes.Clone(b))
				return true
			}
			var gotResp filter.Response
			checkedResp := false
			var rstExpect *struct {
				fk         flowKey
				seq, ack   uint32
				flags      packet.TCPFlag
				payloadLen uint32
			}

			switch st.Input.Op {
			case "init":
				// Already initialized by newSNIReplayHarness.

			case "advance_clock":
				h.now = h.now.Add(time.Duration(st.Input.Delta) * time.Second)

			case "set_lock_state":
				if !st.Input.Locked {
					h.curMgr = nil
					h.curMgrID = 0
					h.flt.SetLockState(nil, false, st.Input.GatePending, [penlock.PubKeySize]byte{})
				} else {
					alloc := h.curMgr == nil || st.Input.MgrChanged
					if alloc {
						h.curMgr = h.allocateManager(st.Input.PinViolated)
						h.curMgrID = st.Expected.MgrID
					} else if st.Input.PinViolated && h.curMgr.LockPinViolation() == nil {
						_ = h.curMgr.CheckLockPin(context.Background(), nil, nil)
					}
					h.flt.SetLockState(h.curMgr, true, st.Input.GatePending, h.corePub)
				}

			case "update_pen":
				h.flt.UpdatePen(st.Input.Zone, h.coreIP, h.buildPeersMap(st.Input.IP1Pub, st.Input.IP2Pub))

			case "revoke_site_or_peer":
				if h.curMgr != nil {
					switch st.Input.TargetKind {
					case "site":
						if !h.revokedSites[st.Input.Target] {
							h.revokedSites[st.Input.Target] = true
							h.ingestRevocation(h.curMgr, penlock.RevocationTarget{
								TargetType: penlock.RevTargetSite,
								FQDN:       st.Input.Target + "." + confZoneA,
							}, h.now.Unix())
						}
					case "peer":
						if !h.revokedPeers[st.Input.Target] {
							if pubBytes, ok := h.resolvePubBytes(st.Input.Target); ok {
								h.revokedPeers[st.Input.Target] = true
								h.ingestRevocation(h.curMgr, penlock.RevocationTarget{
									TargetType: penlock.RevTargetNodePubKey,
									PubKey:     pubBytes[:],
								}, h.now.Unix())
							}
						}
					}
				}

			case "purge_invalid_verified_flows":
				h.flt.PurgeInvalidVerifiedFlows()

			case "allow_revlog_target":
				k := st.Input.DstIP + "|" + st.Input.TargetPub
				if len(h.leases[k]) < 2 {
					dst := netip.MustParseAddr(st.Input.DstIP)
					pubBytes, ok := h.resolvePubBytes(st.Input.TargetPub)
					if !ok {
						t.Fatalf("%s step %d: unknown pub %q", tr.Name, i, st.Input.TargetPub)
					}
					rel := h.flt.AllowRevLogTargets(map[netip.Addr][penlock.PubKeySize]byte{dst: pubBytes})
					h.leases[k] = append(h.leases[k], rel)
				}

			case "release_revlog_target":
				k := st.Input.DstIP + "|" + st.Input.TargetPub
				if n := len(h.leases[k]); n > 0 {
					rel := h.leases[k][n-1]
					h.leases[k] = h.leases[k][:n-1]
					rel()
				}

			case "send_non443":
				dst := netip.MustParseAddr(st.Input.DstIP)
				var rawPkt []byte
				switch st.Input.ProtoKind {
				case "tcp80":
					rawPkt = buildTestTCP4Packet(h.clientIP, 45080, dst, 80, 10, 0, packet.TCPSyn, nil)
				case "udp443_quic":
					rawPkt = packet.Generate(packet.UDP4Header{
						IP4Header: packet.IP4Header{IPProto: ipproto.UDP, Src: h.clientIP, Dst: dst},
						SrcPort:   45443,
						DstPort:   443,
					}, []byte("quic-initial"))
				case "icmp":
					rawPkt = packet.Generate(packet.ICMP4Header{
						IP4Header: packet.IP4Header{IPProto: ipproto.ICMPv4, Src: h.clientIP, Dst: dst},
						Type:      packet.ICMP4EchoRequest,
					}, []byte("ping"))
				case "tcp41645":
					rawPkt = buildTestTCP4Packet(h.clientIP, 45645, dst, penlockrt.RevLogWGPort, 10, 0, packet.TCPSyn, nil)
				default:
					t.Fatalf("%s step %d: unknown proto_kind %q", tr.Name, i, st.Input.ProtoKind)
				}
				gotResp = h.flt.handleOutboundPacket(parseTestPacket(rawPkt), nil, injectIn, true)
				checkedResp = true
				if gotResp == filter.Accept {
					gotOut = 1
				}

			case "send_tcp_syn":
				fk := h.flowKeyFor(st.Input.Flow)
				var payload []byte
				if st.Input.WithTFOPayload {
					payload = []byte("tfo-payload")
				}
				rawPkt := buildTestTCP4Packet(fk.srcIP, fk.srcPort, fk.dstIP, fk.dstPort, confBaseSeq, 0, packet.TCPSyn, payload)
				gotResp = h.flt.handleOutboundPacket(parseTestPacket(rawPkt), nil, injectIn, true)
				checkedResp = true
				if gotResp == filter.Accept {
					gotOut = 1
					delete(h.pendingHello, st.Input.Flow)
				}

			case "send_ch_part1":
				fk := h.flowKeyFor(st.Input.Flow)
				h.flt.mu.Lock()
				curZone := h.flt.zone
				pf := h.flt.pending[fk]
				hasPart1 := pf != nil && len(pf.queued) > 0
				nextSeq := confBaseSeq + 1
				if pf != nil {
					nextSeq = pf.nextSeq
				}
				h.flt.mu.Unlock()

				hello := buildSyntheticClientHello(h.fqdnFor(st.Input.SNI, curZone), 1800)
				mid := len(hello) / 2
				seg1 := hello[:mid]
				seq := confBaseSeq + 1
				if st.Input.BadSeq {
					seq = nextSeq + 10
				} else if !hasPart1 {
					h.pendingHello[st.Input.Flow] = hello
				}
				flags := packet.TCPAck | packet.TCPPsh
				rawPkt := buildTestTCP4Packet(fk.srcIP, fk.srcPort, fk.dstIP, fk.dstPort, seq, confInitAck, flags, seg1)
				gotResp = h.flt.handleOutboundPacket(parseTestPacket(rawPkt), nil, injectIn, true)
				checkedResp = true
				if gotResp == filter.Accept {
					gotOut = 1
				}
				rstExpect = &struct {
					fk         flowKey
					seq, ack   uint32
					flags      packet.TCPFlag
					payloadLen uint32
				}{fk: fk, seq: seq, ack: confInitAck, flags: flags, payloadLen: uint32(len(seg1))}

			case "send_ch_part2":
				fk := h.flowKeyFor(st.Input.Flow)
				h.flt.mu.Lock()
				curZone := h.flt.zone
				pf := h.flt.pending[fk]
				hasPart1 := pf != nil && len(pf.queued) > 0
				nextSeq := confBaseSeq + 1
				if pf != nil {
					nextSeq = pf.nextSeq
				}
				h.flt.mu.Unlock()

				var payload []byte
				var seq uint32
				if hasPart1 {
					full := h.pendingHello[st.Input.Flow]
					mid := len(full) / 2
					payload = full[mid:]
					seq = confBaseSeq + 1 + uint32(mid)
				} else {
					payload = buildSyntheticClientHello(h.fqdnFor(st.Input.SNI, curZone), 0)
					seq = confBaseSeq + 1
				}
				if st.Input.BadSeq {
					seq = nextSeq + 10
				}
				flags := packet.TCPAck | packet.TCPPsh
				if st.Input.WithFin {
					flags |= packet.TCPFin
				}
				rawPkt := buildTestTCP4Packet(fk.srcIP, fk.srcPort, fk.dstIP, fk.dstPort, seq, confInitAck, flags, payload)
				gotResp = h.flt.handleOutboundPacket(parseTestPacket(rawPkt), nil, injectIn, true)
				checkedResp = true
				if gotResp == filter.Accept {
					gotOut = 1
				}
				rstExpect = &struct {
					fk         flowKey
					seq, ack   uint32
					flags      packet.TCPFlag
					payloadLen uint32
				}{fk: fk, seq: seq, ack: confInitAck, flags: flags, payloadLen: uint32(len(payload))}

			case "run_async_flush":
				select {
				case batch := <-h.flt.flushCh:
					gotOut = h.flt.drainFlushBatch(context.Background(), batch, func([]byte) bool { return true })
				default:
					gotOut = 0
				}

			case "send_app_data":
				fk := h.flowKeyFor(st.Input.Flow)
				flags := packet.TCPAck
				if st.Input.WithFin {
					flags |= packet.TCPFin
				}
				var payload []byte
				if !st.Input.BareAck {
					flags |= packet.TCPPsh
					payload = []byte("app-data")
				}
				rawPkt := buildTestTCP4Packet(fk.srcIP, fk.srcPort, fk.dstIP, fk.dstPort, confAppDataSeq, confInitAck, flags, payload)
				gotResp = h.flt.handleOutboundPacket(parseTestPacket(rawPkt), nil, injectIn, true)
				checkedResp = true
				if gotResp == filter.Accept {
					gotOut = 1
				}
				rstExpect = &struct {
					fk         flowKey
					seq, ack   uint32
					flags      packet.TCPFlag
					payloadLen uint32
				}{fk: fk, seq: confAppDataSeq, ack: confInitAck, flags: flags, payloadLen: uint32(len(payload))}

			default:
				t.Fatalf("%s step %d: unknown op %q", tr.Name, i, st.Input.Op)
			}

			// 1. Assert exact filter.Response (Accept vs DropSilently) on packet steps.
			if checkedResp {
				wantResp := filter.DropSilently
				if st.Expected.Result == "accept" {
					wantResp = filter.Accept
				}
				if gotResp != wantResp {
					t.Fatalf("%s step %d (%s/%s): resp=%v, want %v (input=%+v)",
						tr.Name, i, st.Input.Op, st.Expected.Action, gotResp, wantResp, st.Input)
				}
			}

			// 2. Assert exact outbound packet injection count.
			if gotOut != st.Expected.InjectedOutbound {
				t.Fatalf("%s step %d (%s/%s): injected_outbound=%d, want %d",
					tr.Name, i, st.Input.Op, st.Expected.Action, gotOut, st.Expected.InjectedOutbound)
			}

			// 3. Assert exact inbound RST|ACK count and validate every synthesized RST packet.
			if len(rsts) != st.Expected.InjectedRST {
				t.Fatalf("%s step %d (%s/%s): injected_rst=%d, want %d",
					tr.Name, i, st.Input.Op, st.Expected.Action, len(rsts), st.Expected.InjectedRST)
			}
			if len(rsts) == 1 && rstExpect != nil {
				wantAck := rstExpect.seq + rstExpect.payloadLen
				if rstExpect.flags&packet.TCPFin != 0 {
					wantAck++
				}
				assertValidInboundRSTAck(t, rsts[0],
					rstExpect.fk.srcIP, rstExpect.fk.srcPort,
					rstExpect.fk.dstIP, rstExpect.fk.dstPort,
					rstExpect.ack, wantAck)
			}

			// 4. Assert exact OutboundSNIFilter internal state parity (flushGen, flushCh, flow tables).
			h.assertFilterStateMatches(tr.Name, st)
		}
	}

	// Non-vacuous coverage assertions across all traces, ops, and security branches.
	if totalSteps < 250 {
		t.Fatalf("unexpectedly low replayed step count: %d (want >= 250)", totalSteps)
	}
	if seenKinds["scenario"] < 11 || seenKinds["random_walk"] < 4 {
		t.Fatalf("expected >=11 scenario traces and >=4 random_walk traces, got %v", seenKinds)
	}

	requiredOps := []string{
		"init",
		"advance_clock",
		"set_lock_state",
		"update_pen",
		"revoke_site_or_peer",
		"purge_invalid_verified_flows",
		"allow_revlog_target",
		"release_revlog_target",
		"send_non443",
		"send_tcp_syn",
		"send_ch_part1",
		"send_ch_part2",
		"run_async_flush",
		"send_app_data",
	}
	for _, op := range requiredOps {
		if seenOps[op] == 0 {
			t.Fatalf("conformance fixture did not exercise required op %q", op)
		}
	}

	requiredActions := []string{
		"flush_dropped_stale",
		"flush_injected",
		"flush_empty",
		"update_pen_peers_changed",
		"update_pen_zone_reset",
		"update_pen_noop",
		"set_lock_mgr_swap_reset",
		"set_lock_pin_violated_latch",
		"syn_tfo_payload_drop",
		"syn_gated_drop",
		"syn_pending_accept",
		"ch1_buffered",
		"ch1_dup_retransmit_drop",
		"ch1_overlap_tamper_rst",
		"ch1_bad_seq_rst",
		"ch1_pending_invalid_rst",
		"ch2_multi_verified_queued",
		"ch2_multi_fin_queued",
		"ch2_multi_flush_overflow_rst",
		"ch2_single_verified_accept",
		"ch2_single_fin_accept",
		"ch2_sni_rejected_rst",
		"non443_unlocked_accept",
		"non443_locked_drop",
		"revlog_41645_accept",
		"revlog_41645_drop",
		"purge_evicted",
		"purge_noop",
		"verified_data_accept",
		"verified_data_rejected_rst",
		"verified_ack_accept",
		"verified_ack_rejected_rst",
		"verified_fin_accept",
		"verified_fin_grace_expired_drop",
		"blocked_data_oneshot_rst",
		"blocked_data_silent_drop",
		"blocked_ack_oneshot_rst",
		"blocked_ack_silent_drop",
		"blocked_expired_ack_drop",
		"no_peer_blocked_oneshot_rst",
		"no_peer_blocked_silent_drop",
		"unknown_data_rejected_rst",
		"unknown_ack_drop",
	}
	for _, act := range requiredActions {
		if seenActions[act] == 0 {
			t.Fatalf("conformance fixture did not exercise required action %q", act)
		}
	}
}

func (h *sniReplayHarness) assertFilterStateMatches(traceName string, st sniConformanceStep) {
	h.t.Helper()
	want := st.Expected

	gotFlushGen := h.flt.flushGen.Load() - h.baseFlushGen
	if gotFlushGen != uint64(want.FlushGen) {
		h.t.Fatalf("%s step %d (%s/%s): flushGen=%d, want %d",
			traceName, st.Index, st.Input.Op, want.Action, gotFlushGen, want.FlushGen)
	}

	gotQueueActive := len(h.flt.flushCh) > 0
	if gotQueueActive != want.FlushQueueActive {
		h.t.Fatalf("%s step %d (%s/%s): flushQueueActive=%v, want %v",
			traceName, st.Index, st.Input.Op, want.Action, gotQueueActive, want.FlushQueueActive)
	}

	h.flt.mu.Lock()
	defer h.flt.mu.Unlock()

	if h.flt.zone != want.Zone {
		h.t.Fatalf("%s step %d (%s/%s): zone=%q, want %q",
			traceName, st.Index, st.Input.Op, want.Action, h.flt.zone, want.Zone)
	}
	if h.flt.locked != want.Locked || h.flt.gatePending != want.GatePending {
		h.t.Fatalf("%s step %d (%s/%s): (locked,gatePending)=(%v,%v), want (%v,%v)",
			traceName, st.Index, st.Input.Op, want.Action,
			h.flt.locked, h.flt.gatePending, want.Locked, want.GatePending)
	}
	gotPinViol := h.curMgr != nil && h.curMgr.LockPinViolation() != nil
	if gotPinViol != want.PinViolated {
		h.t.Fatalf("%s step %d (%s/%s): pinViolated=%v, want %v",
			traceName, st.Index, st.Input.Op, want.Action, gotPinViol, want.PinViolated)
	}

	for _, fid := range []string{"f1", "f2"} {
		wf := want.Flows[fid]
		fk := h.flowKeyFor(fid)
		pf, inPending := h.flt.pending[fk]
		vf, inVerified := h.flt.verified[fk]
		bf, inBlocked := h.flt.blocked[fk]

		// A flow can belong to at most one table at any point in time.
		count := 0
		if inPending {
			count++
		}
		if inVerified {
			count++
		}
		if inBlocked {
			count++
		}
		if count > 1 {
			h.t.Fatalf("%s step %d (%s/%s): flow %s in multiple tables (pending=%v verified=%v blocked=%v)",
				traceName, st.Index, st.Input.Op, want.Action, fid, inPending, inVerified, inBlocked)
		}

		var gotState string
		switch {
		case inPending:
			gotState = "pending"
		case inVerified:
			gotState = "verified"
		case inBlocked:
			gotState = "blocked"
		default:
			gotState = "absent"
		}
		if gotState != wf.State {
			h.t.Fatalf("%s step %d (%s/%s): flow %s state=%q, want %q",
				traceName, st.Index, st.Input.Op, want.Action, fid, gotState, wf.State)
		}

		switch wf.State {
		case "pending":
			if gotPub := h.pubName(pf.targetPub); gotPub != wf.TargetPub {
				h.t.Fatalf("%s step %d (%s/%s): flow %s pending targetPub=%q, want %q",
					traceName, st.Index, st.Input.Op, want.Action, fid, gotPub, wf.TargetPub)
			}
			if gotPart1 := len(pf.queued) > 0; gotPart1 != wf.HasPart1 {
				h.t.Fatalf("%s step %d (%s/%s): flow %s pending hasPart1=%v, want %v",
					traceName, st.Index, st.Input.Op, want.Action, fid, gotPart1, wf.HasPart1)
			}

		case "verified":
			if gotPub := h.pubName(vf.verifiedPub); gotPub != wf.VerifiedPub {
				h.t.Fatalf("%s step %d (%s/%s): flow %s verifiedPub=%q, want %q",
					traceName, st.Index, st.Input.Op, want.Action, fid, gotPub, wf.VerifiedPub)
			}
			if gotSNI := h.shortSNI(vf.sni); gotSNI != wf.SNI {
				h.t.Fatalf("%s step %d (%s/%s): flow %s verified sni=%q (%q), want %q",
					traceName, st.Index, st.Input.Op, want.Action, fid, gotSNI, vf.sni, wf.SNI)
			}
			if gotFinSeen := !vf.finSeen.IsZero(); gotFinSeen != (wf.FinSeen >= 0) {
				h.t.Fatalf("%s step %d (%s/%s): flow %s finSeen=%v, want %v",
					traceName, st.Index, st.Input.Op, want.Action, fid, gotFinSeen, wf.FinSeen >= 0)
			}
			if wantVerifiedAt := h.baseTime.Add(time.Duration(wf.VerifiedAt) * time.Second); !vf.verifiedAt.Equal(wantVerifiedAt) {
				h.t.Fatalf("%s step %d (%s/%s): flow %s verifiedAt=%v, want %v",
					traceName, st.Index, st.Input.Op, want.Action, fid, vf.verifiedAt, wantVerifiedAt)
			}
			if h.curMgr != nil {
				gotFresh := vf.verifiedGen == h.curMgr.StateGeneration()
				wantFresh := wf.VerifiedGen == want.StateGen
				if gotFresh != wantFresh {
					h.t.Fatalf("%s step %d (%s/%s): flow %s verifiedGen fresh=%v, want %v",
						traceName, st.Index, st.Input.Op, want.Action, fid, gotFresh, wantFresh)
				}
			}

		case "blocked":
			if bf.needRST != wf.NeedRST {
				h.t.Fatalf("%s step %d (%s/%s): flow %s blocked needRST=%v, want %v",
					traceName, st.Index, st.Input.Op, want.Action, fid, bf.needRST, wf.NeedRST)
			}
			if wantBlockedAt := h.baseTime.Add(time.Duration(wf.BlockedAt) * time.Second); !bf.at.Equal(wantBlockedAt) {
				h.t.Fatalf("%s step %d (%s/%s): flow %s blockedAt=%v, want %v",
					traceName, st.Index, st.Input.Op, want.Action, fid, bf.at, wantBlockedAt)
			}
		}
	}
}
