package portshare

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestComputeShareIDAndScopeIsolation(t *testing.T) {
	t.Parallel()

	// Exact SHA-256 vector verification.
	h := sha256.Sum256([]byte("hogman-port-share-id/v1\x00alpha.pens.example.test\x00_\x00minecraft"))
	got := ComputeShareID("Alpha.Pens.Example.Test.", "", "Minecraft")
	if !bytes.Equal(got[:], h[:ShareIDSize]) {
		t.Fatalf("ComputeShareID parent mismatch:\n got %x\nwant %x", got, h[:ShareIDSize])
	}

	subH := sha256.Sum256([]byte("hogman-port-share-id/v1\x00alpha.pens.example.test\x00game-night\x00minecraft"))
	gotSub := ComputeShareID("alpha.pens.example.test", "Game-Night", "minecraft")
	if !bytes.Equal(gotSub[:], subH[:ShareIDSize]) {
		t.Fatalf("ComputeShareID subpen mismatch:\n got %x\nwant %x", gotSub, subH[:ShareIDSize])
	}

	// Scope isolation: parent pen vs sub-pen with identical name must never collide.
	if got == gotSub {
		t.Fatal("parent pen and sub-pen ShareID collided for identical share name")
	}
	otherSub := ComputeShareID("alpha.pens.example.test", "guild", "minecraft")
	if gotSub == otherSub {
		t.Fatal("distinct sub-pens collided for identical share name")
	}
	otherPen := ComputeShareID("beta.pens.example.test", "", "minecraft")
	if got == otherPen {
		t.Fatal("distinct pens collided for identical share name")
	}

	if CanonicalScope("") != "_" || CanonicalScope("  Game-Night ") != "game-night" {
		t.Fatalf("unexpected CanonicalScope results: %q, %q", CanonicalScope(""), CanonicalScope("  Game-Night "))
	}
	if CanonicalKey("", "Minecraft") != "_/minecraft" {
		t.Fatalf("CanonicalKey parent = %q, want _/minecraft", CanonicalKey("", "Minecraft"))
	}
	if CanonicalKey("game-night", "valheim") != "game-night/valheim" {
		t.Fatalf("CanonicalKey subpen = %q, want game-night/valheim", CanonicalKey("game-night", "valheim"))
	}

	// GS-LOW-04: ComputeShareIDChecked matches ComputeShareID on valid inputs
	// (including parent-pen <name>.<handle> and single trailing dot on zone)
	// and rejects NULs, double trailing dots, "_" subPenSlug, and invalid names.
	checkedParent, err := ComputeShareIDChecked("Alpha.Pens.Example.Test.", "", "Minecraft")
	if err != nil || checkedParent != got {
		t.Fatalf("ComputeShareIDChecked(parent) = (%x, %v), want (%x, nil)", checkedParent, err, got)
	}
	checkedSub, err := ComputeShareIDChecked("alpha.pens.example.test", "Game-Night", "minecraft")
	if err != nil || checkedSub != gotSub {
		t.Fatalf("ComputeShareIDChecked(subpen) = (%x, %v), want (%x, nil)", checkedSub, err, gotSub)
	}
	checkedDelegated, err := ComputeShareIDChecked("alpha.pens.example.test", "", "valheim.alice")
	if err != nil || checkedDelegated != ComputeShareID("alpha.pens.example.test", "", "valheim.alice") {
		t.Fatalf("ComputeShareIDChecked(delegated) = (%x, %v)", checkedDelegated, err)
	}

	badChecked := []struct {
		label      string
		penZone    string
		subPenSlug string
		name       string
	}{
		{"empty_zone", "", "", "minecraft"},
		{"whitespace_zone", "   ", "", "minecraft"},
		{"dot_only_zone", ".", "", "minecraft"},
		{"double_trailing_dot", "alpha.pens.example.test..", "", "minecraft"},
		{"leading_dot_zone", ".alpha.pens.example.test", "", "minecraft"},
		{"internal_double_dot_zone", "alpha..pens.example.test", "", "minecraft"},
		{"nul_in_zone", "alpha.pens\x00.example.test", "", "minecraft"},
		{"underscore_subpen", "alpha.pens.example.test", "_", "minecraft"},
		{"nul_in_subpen", "alpha.pens.example.test", "game\x00night", "minecraft"},
		{"dotted_subpen", "alpha.pens.example.test", "a.b", "minecraft"},
		{"reserved_subpen", "alpha.pens.example.test", "home", "minecraft"},
		{"nul_in_name", "alpha.pens.example.test", "", "mine\x00craft"},
		{"empty_name", "alpha.pens.example.test", "", ""},
		{"reserved_name", "alpha.pens.example.test", "", "home"},
		{"punycode_name", "alpha.pens.example.test", "", "xn--game"},
		{"dotted_name_in_subpen", "alpha.pens.example.test", "gamenight", "valheim.alice"},
		{"three_labels_in_parent", "alpha.pens.example.test", "", "a.b.c"},
	}
	for _, tc := range badChecked {
		if _, err := ComputeShareIDChecked(tc.penZone, tc.subPenSlug, tc.name); !errors.Is(err, ErrInvalidName) {
			t.Errorf("ComputeShareIDChecked(%s): err = %v, want ErrInvalidName", tc.label, err)
		}
	}
}

func TestTCPPreludeWireFormatAndAdversarialRejections(t *testing.T) {
	t.Parallel()

	sid := ComputeShareID("alpha.pens.example.test", "game-night", "valheim")
	for portIdx := uint8(0); portIdx < MaxPortsPerShare; portIdx++ {
		p := NewTCPPrelude(sid, portIdx)
		raw, err := EncodeTCPPrelude(p)
		if err != nil {
			t.Fatalf("EncodeTCPPrelude(portIdx=%d): %v", portIdx, err)
		}
		if len(raw) != HeaderSize {
			t.Fatalf("encoded length = %d, want %d", len(raw), HeaderSize)
		}
		if raw[0] != 0x48 || raw[1] != 0x54 {
			t.Fatalf("magic = %x %x, want 48 54", raw[0], raw[1])
		}
		if raw[2] != ((WireVersion << 4) | portIdx) {
			t.Fatalf("ver|portIdx byte = 0x%02x, want 0x%02x", raw[2], (WireVersion<<4)|portIdx)
		}
		if raw[3] != 0 {
			t.Fatalf("flags = 0x%02x, want 0", raw[3])
		}
		if !bytes.Equal(raw[4:20], sid[:]) {
			t.Fatalf("shareID bytes mismatch")
		}
		if binary.BigEndian.Uint32(raw[20:24]) != 0 {
			t.Fatalf("reserved bytes non-zero: %x", raw[20:24])
		}

		dec, err := DecodeTCPPrelude(raw[:])
		if err != nil {
			t.Fatalf("DecodeTCPPrelude(portIdx=%d): %v", portIdx, err)
		}
		if dec != p {
			t.Fatalf("round-trip mismatch: got %+v, want %+v", dec, p)
		}
	}

	// Encode rejections.
	badEncodes := []TCPPrelude{
		{Version: 0, PortIdx: 0, ShareID: sid},
		{Version: 2, PortIdx: 0, ShareID: sid},
		{Version: 1, PortIdx: 4, ShareID: sid},
		{Version: 1, PortIdx: 15, ShareID: sid},
		{Version: 1, PortIdx: 0, Flags: 1, ShareID: sid},
		{Version: 1, PortIdx: 0, Reserved: 1, ShareID: sid},
	}
	for i, tc := range badEncodes {
		if _, err := EncodeTCPPrelude(tc); !errors.Is(err, ErrInvalidHeader) {
			t.Errorf("badEncodes[%d] (%+v): err = %v, want ErrInvalidHeader", i, tc, err)
		}
	}

	// Decode rejections.
	validRaw, _ := EncodeTCPPrelude(NewTCPPrelude(sid, 1))
	badDecodes := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"short", func(b []byte) []byte { return b[:23] }},
		{"long", func(b []byte) []byte { return append(bytes.Clone(b), 0) }},
		{"udp_magic", func(b []byte) []byte { c := bytes.Clone(b); c[1] = 'U'; return c }},
		{"version_0", func(b []byte) []byte { c := bytes.Clone(b); c[2] = 0x01; return c }},
		{"version_2", func(b []byte) []byte { c := bytes.Clone(b); c[2] = 0x21; return c }},
		{"portidx_4", func(b []byte) []byte { c := bytes.Clone(b); c[2] = 0x14; return c }},
		{"portidx_15", func(b []byte) []byte { c := bytes.Clone(b); c[2] = 0x1f; return c }},
		{"nonzero_flags", func(b []byte) []byte { c := bytes.Clone(b); c[3] = 0x80; return c }},
		{"nonzero_reserved_lo", func(b []byte) []byte { c := bytes.Clone(b); c[23] = 0x01; return c }},
		{"nonzero_reserved_hi", func(b []byte) []byte { c := bytes.Clone(b); c[20] = 0x01; return c }},
	}
	for _, tc := range badDecodes {
		if _, err := DecodeTCPPrelude(tc.mutate(validRaw[:])); !errors.Is(err, ErrInvalidHeader) {
			t.Errorf("DecodeTCPPrelude(%s): err = %v, want ErrInvalidHeader", tc.name, err)
		}
	}
}

func TestUDPHeaderAndDatagramMTUBudget(t *testing.T) {
	t.Parallel()

	sid := ComputeShareID("alpha.pens.example.test", "", "bedrock")
	const flowID uint32 = 0xdeadbeef
	hdr := NewUDPHeader(sid, 2, flowID)
	rawHdr, err := EncodeUDPHeader(hdr)
	if err != nil {
		t.Fatalf("EncodeUDPHeader: %v", err)
	}
	if rawHdr[0] != 0x48 || rawHdr[1] != 0x55 {
		t.Fatalf("UDP magic = %x %x, want 48 55", rawHdr[0], rawHdr[1])
	}
	if rawHdr[2] != 0x12 || rawHdr[3] != 0x00 {
		t.Fatalf("UDP ver/port/flags = %02x %02x, want 12 00", rawHdr[2], rawHdr[3])
	}
	if !bytes.Equal(rawHdr[20:24], []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("UDP FlowID not big-endian: %x", rawHdr[20:24])
	}
	decHdr, err := DecodeUDPHeader(rawHdr[:])
	if err != nil || decHdr != hdr {
		t.Fatalf("DecodeUDPHeader = (%+v, %v), want %+v", decHdr, err, hdr)
	}

	// Reject malformed headers.
	if _, err := EncodeUDPHeader(UDPHeader{Version: 2, PortIdx: 0, ShareID: sid}); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for version 2, got %v", err)
	}
	if _, err := EncodeUDPHeader(UDPHeader{Version: 1, PortIdx: 4, ShareID: sid}); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for portIdx 4, got %v", err)
	}
	if _, err := EncodeUDPHeader(UDPHeader{Version: 1, PortIdx: 0, Flags: 1, ShareID: sid}); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for non-zero flags, got %v", err)
	}
	badFlags := rawHdr
	badFlags[3] = 0x01
	if _, err := DecodeUDPHeader(badFlags[:]); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("DecodeUDPHeader non-zero flags = %v, want ErrInvalidHeader", err)
	}
	badMagic := rawHdr
	badMagic[1] = 'T'
	if _, err := DecodeUDPHeader(badMagic[:]); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("DecodeUDPHeader TCP magic = %v, want ErrInvalidHeader", err)
	}
	if _, err := DecodeUDPHeader(rawHdr[:23]); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("DecodeUDPHeader short = %v, want ErrInvalidHeader", err)
	}

	// MTU tests: 1228B default, 1472B opt-in.
	if EffectiveMaxUDPPayload(false) != 1228 || EffectiveMaxUDPPayload(true) != 1472 {
		t.Fatalf("unexpected MTU ceilings: %d / %d", EffectiveMaxUDPPayload(false), EffectiveMaxUDPPayload(true))
	}

	exactDefault := bytes.Repeat([]byte{0xab}, MaxUDPPayload)
	var scratch []byte
	pkt, err := EncodeUDPDatagram(scratch, hdr, exactDefault, false)
	if err != nil {
		t.Fatalf("EncodeUDPDatagram(1228B): %v", err)
	}
	if len(pkt) != HeaderSize+MaxUDPPayload {
		t.Fatalf("pkt len = %d, want %d", len(pkt), HeaderSize+MaxUDPPayload)
	}
	gotHdr, gotPayload, err := DecodeUDPDatagram(pkt, false)
	if err != nil || gotHdr != hdr || !bytes.Equal(gotPayload, exactDefault) {
		t.Fatalf("DecodeUDPDatagram(1228B) mismatch: hdr=%+v err=%v payloadLen=%d", gotHdr, err, len(gotPayload))
	}

	// 1229B rejected by default, accepted with allowFragmented.
	overDefault := bytes.Repeat([]byte{0xcd}, MaxUDPPayload+1)
	if _, err := EncodeUDPDatagram(nil, hdr, overDefault, false); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("EncodeUDPDatagram(1229B, false) = %v, want ErrPayloadTooLarge", err)
	}
	fragPkt, err := EncodeUDPDatagram(nil, hdr, overDefault, true)
	if err != nil {
		t.Fatalf("EncodeUDPDatagram(1229B, true): %v", err)
	}
	if _, _, err := DecodeUDPDatagram(fragPkt, false); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("DecodeUDPDatagram(1229B, false) = %v, want ErrPayloadTooLarge", err)
	}
	if _, p, err := DecodeUDPDatagram(fragPkt, true); err != nil || !bytes.Equal(p, overDefault) {
		t.Fatalf("DecodeUDPDatagram(1229B, true) failed: %v", err)
	}

	// 1472B accepted with allowFragmented, 1473B always rejected.
	exactFrag := bytes.Repeat([]byte{0xef}, MaxFragmentedUDPPayload)
	fragMaxPkt, err := EncodeUDPDatagram(nil, hdr, exactFrag, true)
	if err != nil {
		t.Fatalf("EncodeUDPDatagram(1472B, true): %v", err)
	}
	if _, p, err := DecodeUDPDatagram(fragMaxPkt, true); err != nil || len(p) != MaxFragmentedUDPPayload {
		t.Fatalf("DecodeUDPDatagram(1472B, true) failed: %v", err)
	}
	overFrag := bytes.Repeat([]byte{0x11}, MaxFragmentedUDPPayload+1)
	if _, err := EncodeUDPDatagram(nil, hdr, overFrag, true); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("EncodeUDPDatagram(1473B, true) = %v, want ErrPayloadTooLarge", err)
	}
	if _, _, err := DecodeUDPDatagram(append(bytes.Clone(rawHdr[:]), overFrag...), true); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("DecodeUDPDatagram(1473B, true) = %v, want ErrPayloadTooLarge", err)
	}

	// Zero-length UDP payload is valid.
	emptyPkt, err := EncodeUDPDatagram(nil, hdr, nil, false)
	if err != nil {
		t.Fatalf("EncodeUDPDatagram(empty): %v", err)
	}
	if _, p, err := DecodeUDPDatagram(emptyPkt, false); err != nil || len(p) != 0 {
		t.Fatalf("DecodeUDPDatagram(empty) = (%d, %v), want (0, nil)", len(p), err)
	}

	// Random FlowID generation sanity.
	seen := make(map[uint32]bool)
	for range 8 {
		fid, err := NewFlowID()
		if err != nil {
			t.Fatalf("NewFlowID: %v", err)
		}
		seen[fid] = true
	}
	if len(seen) < 2 {
		t.Fatalf("NewFlowID did not vary across calls: %v", seen)
	}
}

func TestParseAndFormatTargetSpec(t *testing.T) {
	t.Parallel()

	valid := []struct {
		in      string
		proto   string
		ports   []uint16
		encoded string
	}{
		{"tcp:25565", ProtoTCP, []uint16{25565}, "tcp:25565"},
		{"  UDP:2456-2457  ", ProtoUDP, []uint16{2456, 2457}, "udp:2456-2457"},
		{"tcp+udp:19132", ProtoTCPUDP, []uint16{19132}, "tcp+udp:19132"},
		{"udp:2456-2459", ProtoUDP, []uint16{2456, 2457, 2458, 2459}, "udp:2456-2459"},
		{"tcp:1024", ProtoTCP, []uint16{1024}, "tcp:1024"},
		{"tcp:65532-65535", ProtoTCP, []uint16{65532, 65533, 65534, 65535}, "tcp:65532-65535"},
		{"udp:7777-7777", ProtoUDP, []uint16{7777}, "udp:7777"},
	}
	for _, tc := range valid {
		spec, err := ParseTargetSpec(tc.in)
		if err != nil {
			t.Fatalf("ParseTargetSpec(%q): %v", tc.in, err)
		}
		if spec.Proto != tc.proto || !slices.Equal(spec.Ports, tc.ports) {
			t.Fatalf("ParseTargetSpec(%q) = %+v, want proto=%q ports=%v", tc.in, spec, tc.proto, tc.ports)
		}
		if got := FormatTargetSpec(spec.Proto, spec.Ports); got != tc.encoded {
			t.Fatalf("FormatTargetSpec = %q, want %q", got, tc.encoded)
		}
		if spec.String() != tc.encoded {
			t.Fatalf("spec.String() = %q, want %q", spec.String(), tc.encoded)
		}
	}

	invalid := []string{
		"",
		"25565",
		"http://127.0.0.1:25565",
		"tcp:127.0.0.1:25565",
		"sctp:25565",
		"udp+tcp:19132",
		"tcp:0",
		"tcp:80",
		"tcp:1023",
		"tcp:65536",
		"tcp:025565",
		"tcp:+25565",
		"udp:2457-2456",
		"udp:2456-2460", // 5 ports (> MaxPortsPerShare)
		"udp:1024-65535",
		"udp:2456-2457-2458",
		"udp:2456,2457",
		"tcp:",
		":25565",
	}
	for _, raw := range invalid {
		if spec, err := ParseTargetSpec(raw); err == nil {
			t.Errorf("ParseTargetSpec(%q) unexpectedly succeeded: %+v", raw, spec)
		}
	}
}

func TestPortPolicyTablesAndValidatePortList(t *testing.T) {
	t.Parallel()

	// All 33 hard-blocked ports from design doc §6.1.
	hardBlocked := []uint16{
		2375, 2376, 2379, 2380,
		3306, 3389, 5005, 5037, 5432,
		5900, 5901, 5902, 5903, 5904, 5905, 5906, 5907, 5908, 5909,
		6060, 6379, 6443, 9200, 9222, 9229, 9300, 10250, 11211, 27017,
		41641, 41642, 41645, 41646,
	}
	for _, p := range hardBlocked {
		if !IsHardBlockedPort(p) {
			t.Errorf("IsHardBlockedPort(%d) = false, want true", p)
		}
		if err := ValidatePortList([]uint16{p}, true, nil); !errors.Is(err, ErrPortBlocked) {
			t.Errorf("ValidatePortList([%d], confirm=true) = %v, want ErrPortBlocked", p, err)
		}
	}
	// Adjacent non-blocked ports sanity check.
	for _, p := range []uint16{5899, 5910, 25565, 19132, 2456, 2457, 41647} {
		if IsHardBlockedPort(p) {
			t.Errorf("IsHardBlockedPort(%d) = true, want false", p)
		}
	}

	// Confirmation-required ports.
	confirmCases := map[uint16]string{
		11434: "Ollama",
		25575: "Minecraft RCON",
		1080:  "SOCKS proxy",
		3128:  "HTTP proxy",
		8118:  "Privoxy",
	}
	for p, wantLabel := range confirmCases {
		gotLabel, ok := RequiresPortConfirmation(p)
		if !ok || gotLabel != wantLabel {
			t.Errorf("RequiresPortConfirmation(%d) = (%q, %v), want (%q, true)", p, gotLabel, ok, wantLabel)
		}
		if err := ValidatePortList([]uint16{p}, false, nil); !errors.Is(err, ErrPortConfirmationRequired) {
			t.Errorf("ValidatePortList([%d], confirm=false) = %v, want ErrPortConfirmationRequired", p, err)
		}
		if err := ValidatePortList([]uint16{p}, true, nil); err != nil {
			t.Errorf("ValidatePortList([%d], confirm=true) = %v, want nil", p, err)
		}
	}

	// Curated game ports.
	curatedCases := map[uint16]string{
		25565: "Minecraft Java",
		19132: "Minecraft Bedrock",
		2456:  "Valheim",
		34197: "Factorio",
		7777:  "Terraria",
		8211:  "Palworld",
		42420: "Vintage Story",
		16261: "Project Zomboid",
	}
	for p, wantLabel := range curatedCases {
		gotLabel, ok := CuratedGamePortLabel(p)
		if !ok || gotLabel != wantLabel {
			t.Errorf("CuratedGamePortLabel(%d) = (%q, %v), want (%q, true)", p, gotLabel, ok, wantLabel)
		}
		if err := ValidatePortList([]uint16{p}, false, nil); err != nil {
			t.Errorf("ValidatePortList([%d]) = %v, want nil", p, err)
		}
	}
	if _, ok := CuratedGamePortLabel(12345); ok {
		t.Error("CuratedGamePortLabel(12345) unexpectedly matched")
	}

	// Dynamic internal Hogman port exclusion.
	internal := map[uint16]bool{18420: true}
	if err := ValidatePortList([]uint16{18420}, true, internal); !errors.Is(err, ErrPortInternal) {
		t.Fatalf("expected ErrPortInternal for dynamic Hogman port, got %v", err)
	}
	if err := ValidatePortList([]uint16{18419, 18420}, true, internal); !errors.Is(err, ErrPortInternal) {
		t.Fatalf("expected ErrPortInternal when range overlaps internal port, got %v", err)
	}

	// Structural list errors.
	badLists := [][]uint16{
		nil,
		{},
		{1023},
		{2456, 2457, 2458, 2459, 2460},
		{2457, 2456},
		{2456, 2456},
		{2456, 2458},
	}
	for i, list := range badLists {
		if err := ValidatePortList(list, true, nil); !errors.Is(err, ErrPortRange) {
			t.Errorf("badLists[%d] (%v): err = %v, want ErrPortRange", i, list, err)
		}
	}
}

func TestValidateNameAndProto(t *testing.T) {
	t.Parallel()

	for _, okName := range []string{"a", "1", "mc", "minecraft", "valheim-1", strings.Repeat("a", 32)} {
		if err := ValidateName(okName); err != nil {
			t.Errorf("ValidateName(%q) = %v, want nil", okName, err)
		}
	}
	for _, badName := range []string{
		"",
		strings.Repeat("a", 33),
		"Minecraft",
		"mc.alice",
		"-mc",
		"mc-",
		"mc_1",
		"_",
		"xn--minecraft",
		"home",
		"ns",
		"ns0",
		"ns12",
		"control",
		"derp",
		"api",
		"gate",
		"www",
		"my",
		"nodes",
		"registrar",
		"search",
		"join",
		"admin",
		"admin-test",
		"_acme-challenge",
	} {
		if err := ValidateName(badName); !errors.Is(err, ErrInvalidName) {
			t.Errorf("ValidateName(%q) = %v, want ErrInvalidName", badName, err)
		}
	}

	for _, p := range []string{"tcp", "udp", "tcp+udp"} {
		if err := ValidateProto(p); err != nil {
			t.Errorf("ValidateProto(%q) = %v, want nil", p, err)
		}
	}
	for _, bad := range []string{"", "TCP", "UDP", "udp+tcp", "quic"} {
		if err := ValidateProto(bad); !errors.Is(err, ErrInvalidProto) {
			t.Errorf("ValidateProto(%q) = %v, want ErrInvalidProto", bad, err)
		}
	}
}
