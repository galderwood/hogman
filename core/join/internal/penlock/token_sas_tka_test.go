package penlock

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"testing"

	"tailscale.com/tka"
	"tailscale.com/types/key"
)

func TestJoinTokenCodec(t *testing.T) {
	var genesis [HashSize]byte
	copy(genesis[:], testBytes(HashSize, 0xa1))
	seed := testBytes(ed25519.SeedSize, 0x55)

	// 1. Seed-bearing token (1-person invite / I-111 re-link).
	seedTokStr, err := FormatJoinToken(JoinToken{
		Pen:            "demo",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: genesis,
		MemberSeed:     seed,
	})
	if err != nil {
		t.Fatalf("FormatJoinToken(seed-bearing): %v", err)
	}
	parsedSeed, err := ParseJoinToken(seedTokStr)
	if err != nil {
		t.Fatalf("ParseJoinToken(seed-bearing): %v", err)
	}
	if !parsedSeed.HasSeed() {
		t.Fatal("expected HasSeed() == true")
	}
	if parsedSeed.Pen != "demo" || parsedSeed.Code != "k7m4-p9x2-q3w8" || parsedSeed.GenesisAUMHash != genesis {
		t.Fatalf("parsed mismatch: %+v", parsedSeed)
	}
	if !bytes.Equal(parsedSeed.MemberSeed, seed) {
		t.Fatal("member_seed mismatch")
	}
	priv, pub, err := parsedSeed.DeriveMemberKey()
	if err != nil {
		t.Fatalf("DeriveMemberKey: %v", err)
	}
	wantPriv := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(priv, wantPriv) || !bytes.Equal(pub, wantPriv.Public().(ed25519.PublicKey)) {
		t.Fatal("derived key mismatch")
	}

	// Verify Zeroize overwrites underlying memory and clears slice.
	backing := parsedSeed.MemberSeed
	parsedSeed.Zeroize()
	if parsedSeed.HasSeed() || parsedSeed.MemberSeed != nil {
		t.Fatal("expected HasSeed() == false after Zeroize")
	}
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("Zeroize did not clear backing byte[%d] = %x", i, b)
		}
	}

	// 2. Seed-less token (group invite) with multi-label pen zone.
	groupTokStr, err := FormatJoinToken(JoinToken{
		Pen:            "demo.example.net",
		Code:           "k7m4-p9x2-q3w8",
		GenesisAUMHash: genesis,
	})
	if err != nil {
		t.Fatalf("FormatJoinToken(seed-less): %v", err)
	}
	parsedGroup, err := ParseJoinToken(groupTokStr)
	if err != nil {
		t.Fatalf("ParseJoinToken(seed-less): %v", err)
	}
	if parsedGroup.HasSeed() {
		t.Fatal("expected HasSeed() == false")
	}
	if parsedGroup.Pen != "demo.example.net" || parsedGroup.GenesisAUMHash != genesis {
		t.Fatalf("group token mismatch: %+v", parsedGroup)
	}
	if _, _, err := parsedGroup.DeriveMemberKey(); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("DeriveMemberKey on seed-less token must fail, got %v", err)
	}

	// 3. Adversarial rejections (URL schemes, fragments, queries, whitespace, bad base64/lengths).
	badLen31 := base64.RawURLEncoding.EncodeToString(make([]byte, 31))
	badLen33 := base64.RawURLEncoding.EncodeToString(make([]byte, 33))
	badLen63 := base64.RawURLEncoding.EncodeToString(make([]byte, 63))
	badLen65 := base64.RawURLEncoding.EncodeToString(make([]byte, 65))
	zero32 := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	padded32 := base64.URLEncoding.EncodeToString(genesis[:])

	secretSentinel := "SECRET_PAYLOAD_SHOULD_NEVER_ECHO"
	badInputs := []string{
		"",
		"https://demo.gate.example.net/join#" + seedTokStr,
		"http://demo.example.net/join#c=" + secretSentinel,
		"hogman://join/" + seedTokStr,
		"HTTPS://demo/code." + base64.RawURLEncoding.EncodeToString(genesis[:]),
		seedTokStr + "#frag",
		seedTokStr + "?q=1",
		" " + seedTokStr,
		seedTokStr + "\n",
		"demo/k7m4-p9x2-q3w8. " + base64.RawURLEncoding.EncodeToString(genesis[:]),
		"demo/k7m4-p9x2-q3w8." + padded32,
		"demo/k7m4-p9x2-q3w8." + badLen31,
		"demo/k7m4-p9x2-q3w8." + badLen33,
		"demo/k7m4-p9x2-q3w8." + badLen63,
		"demo/k7m4-p9x2-q3w8." + badLen65,
		"demo/k7m4-p9x2-q3w8." + zero32,
		"DEMO/k7m4-p9x2-q3w8." + base64.RawURLEncoding.EncodeToString(genesis[:]),
		"demo/a/b." + base64.RawURLEncoding.EncodeToString(genesis[:]),
		"demo/k7m4." + base64.RawURLEncoding.EncodeToString(genesis[:]) + ".extra",
		"demo/code." + secretSentinel,
	}
	for _, bad := range badInputs {
		_, err := ParseJoinToken(bad)
		if !errors.Is(err, ErrInvalidJoinToken) {
			t.Errorf("ParseJoinToken(%q): got %v, want ErrInvalidJoinToken", bad, err)
			continue
		}
		if strings.Contains(err.Error(), secretSentinel) || strings.Contains(err.Error(), seedTokStr) {
			t.Errorf("ParseJoinToken error leaked secret input: %v", err)
		}
	}
}

func TestSASFingerprintAndWordlist(t *testing.T) {
	// Audit the 256-word wordlist.
	seen := make(map[string]bool, len(sasWordlist))
	wordRE := regexp.MustCompile(`^[a-z]{3,8}$`)
	for i, w := range sasWordlist {
		if !wordRE.MatchString(w) {
			t.Fatalf("sasWordlist[%d] = %q does not match ^[a-z]{3,8}$", i, w)
		}
		if seen[w] {
			t.Fatalf("duplicate word %q in sasWordlist", w)
		}
		seen[w] = true
	}

	var stateID [StateIDSize]byte
	var nodePub [PubKeySize]byte
	copy(stateID[:], testBytes(StateIDSize, 1))
	copy(nodePub[:], testBytes(PubKeySize, 2))

	devSAS, err := ComputeDeviceSAS("demo.example.net", stateID, nodePub, KindPersonal)
	if err != nil {
		t.Fatalf("ComputeDeviceSAS: %v", err)
	}
	numericRE := regexp.MustCompile(`^\d{3}-\d{3}$`)
	if !numericRE.MatchString(devSAS.Numeric) {
		t.Fatalf("unexpected numeric SAS format: %q", devSAS.Numeric)
	}
	if len(strings.Split(devSAS.WordsString(), "-")) != 4 {
		t.Fatalf("unexpected words SAS: %q", devSAS.WordsString())
	}

	// Determinism.
	devSAS2, err := ComputeDeviceSAS("demo.example.net", stateID, nodePub, KindPersonal)
	if err != nil || devSAS != devSAS2 {
		t.Fatalf("SAS not deterministic: %+v vs %+v (err=%v)", devSAS, devSAS2, err)
	}

	// Sensitivity to kind, nodePub, stateID, penZone, and fqdn domain disjointness.
	srvSAS, err := ComputeDeviceSAS("demo.example.net", stateID, nodePub, KindServer)
	if err != nil || srvSAS.Digest == devSAS.Digest {
		t.Fatalf("kind change must change SAS digest")
	}
	siteSAS, err := ComputeSiteSAS("demo.example.net", stateID, nodePub, "photos.demo.example.net")
	if err != nil || siteSAS.Digest == srvSAS.Digest {
		t.Fatalf("site SAS must differ from device SAS")
	}
	nodePub2 := nodePub
	nodePub2[0] ^= 1
	flippedSAS, err := ComputeDeviceSAS("demo.example.net", stateID, nodePub2, KindPersonal)
	if err != nil || flippedSAS.Digest == devSAS.Digest {
		t.Fatalf("1-bit nodePub flip must change SAS digest")
	}

	// Invalid inputs rejected.
	if _, err := ComputeDeviceSAS("DEMO.example.net", stateID, nodePub, KindPersonal); err == nil {
		t.Fatal("uppercase penZone must fail")
	}
	if _, err := ComputeDeviceSAS("demo.example.net", stateID, nodePub, "admin"); err == nil {
		t.Fatal("invalid kind must fail")
	}
	if _, err := ComputeSiteSAS("demo.example.net", stateID, nodePub, "home.demo.example.net"); err == nil {
		t.Fatal("reserved fqdn must fail")
	}
}

func TestComputePortShareSAS(t *testing.T) {
	var stateID [StateIDSize]byte
	var nodePub [PubKeySize]byte
	copy(stateID[:], testBytes(StateIDSize, 11))
	copy(nodePub[:], testBytes(PubKeySize, 22))

	base, err := ComputePortShareSAS("demo.example.net", stateID, nodePub, "", "valheim", "udp", []uint16{2456, 2457})
	if err != nil {
		t.Fatalf("ComputePortShareSAS(base): %v", err)
	}
	numericRE := regexp.MustCompile(`^\d{3}-\d{3}$`)
	if !numericRE.MatchString(base.Numeric) {
		t.Fatalf("unexpected numeric SAS format: %q", base.Numeric)
	}
	if len(strings.Split(base.WordsString(), "-")) != 4 {
		t.Fatalf("unexpected words SAS: %q", base.WordsString())
	}

	// Determinism.
	again, err := ComputePortShareSAS("demo.example.net", stateID, nodePub, "", "valheim", "udp", []uint16{2456, 2457})
	if err != nil || again != base {
		t.Fatalf("ComputePortShareSAS not deterministic: %+v vs %+v (err=%v)", again, base, err)
	}

	// Domain separation from ComputeDeviceSAS (tag 0) and ComputeSiteSAS (tag 1).
	devSAS, err := ComputeDeviceSAS("demo.example.net", stateID, nodePub, KindServer)
	if err != nil || devSAS.Digest == base.Digest {
		t.Fatalf("PortShare SAS must differ from ComputeDeviceSAS")
	}
	siteSAS, err := ComputeSiteSAS("demo.example.net", stateID, nodePub, "valheim.demo.example.net")
	if err != nil || siteSAS.Digest == base.Digest {
		t.Fatalf("PortShare SAS must differ from ComputeSiteSAS")
	}

	// Sensitivity to every input field.
	stateID2 := stateID
	stateID2[0] ^= 0x01
	nodePub2 := nodePub
	nodePub2[0] ^= 0x01

	variants := []struct {
		label      string
		penZone    string
		stateID    [StateIDSize]byte
		nodePub    [PubKeySize]byte
		subPenSlug string
		name       string
		proto      string
		ports      []uint16
	}{
		{"penZone", "other.example.net", stateID, nodePub, "", "valheim", "udp", []uint16{2456, 2457}},
		{"tkaStateID", "demo.example.net", stateID2, nodePub, "", "valheim", "udp", []uint16{2456, 2457}},
		{"nodePubKey", "demo.example.net", stateID, nodePub2, "", "valheim", "udp", []uint16{2456, 2457}},
		{"subPenSlug", "demo.example.net", stateID, nodePub, "gamenight", "valheim", "udp", []uint16{2456, 2457}},
		{"name", "demo.example.net", stateID, nodePub, "", "valheim.alice", "udp", []uint16{2456, 2457}},
		{"proto", "demo.example.net", stateID, nodePub, "", "valheim", "tcp+udp", []uint16{2456, 2457}},
		{"ports_single", "demo.example.net", stateID, nodePub, "", "valheim", "udp", []uint16{2456}},
		{"ports_shifted", "demo.example.net", stateID, nodePub, "", "valheim", "udp", []uint16{2457, 2458}},
	}
	for _, tc := range variants {
		got, err := ComputePortShareSAS(tc.penZone, tc.stateID, tc.nodePub, tc.subPenSlug, tc.name, tc.proto, tc.ports)
		if err != nil {
			t.Fatalf("ComputePortShareSAS(%s): %v", tc.label, err)
		}
		if got.Digest == base.Digest {
			t.Fatalf("changing %s did not change PortShare SAS digest", tc.label)
		}
	}

	// Confirmation-required ports (e.g. 25575 Minecraft RCON, 11434 Ollama) are allowed.
	for _, confirmPort := range []uint16{25575, 11434} {
		got, err := ComputePortShareSAS("demo.example.net", stateID, nodePub, "", "rcon", "tcp", []uint16{confirmPort})
		if err != nil {
			t.Fatalf("ComputePortShareSAS(confirm port %d) unexpected error: %v", confirmPort, err)
		}
		if got.Digest == base.Digest {
			t.Fatalf("confirm port %d SAS unexpectedly equal to base", confirmPort)
		}
	}

	// Invalid inputs rejected.
	badCases := []struct {
		label      string
		penZone    string
		subPenSlug string
		name       string
		proto      string
		ports      []uint16
	}{
		{"uppercase_zone", "DEMO.example.net", "", "valheim", "udp", []uint16{2456}},
		{"empty_name", "demo.example.net", "", "", "udp", []uint16{2456}},
		{"reserved_name", "demo.example.net", "", "home", "udp", []uint16{2456}},
		{"punycode_name", "demo.example.net", "", "xn--game", "udp", []uint16{2456}},
		{"dotted_subpen_name", "demo.example.net", "gamenight", "mc.alice", "tcp", []uint16{25565}},
		{"invalid_subpen_slug", "demo.example.net", "_", "mc", "tcp", []uint16{25565}},
		{"invalid_proto", "demo.example.net", "", "valheim", "sctp", []uint16{2456}},
		{"empty_ports", "demo.example.net", "", "valheim", "udp", nil},
		{"too_many_ports", "demo.example.net", "", "valheim", "udp", []uint16{2456, 2457, 2458, 2459, 2460}},
		{"privileged_port", "demo.example.net", "", "valheim", "tcp", []uint16{443}},
		{"non_contiguous_ports", "demo.example.net", "", "valheim", "udp", []uint16{2456, 2458}},
		{"descending_ports", "demo.example.net", "", "valheim", "udp", []uint16{2457, 2456}},
		{"hard_blocked_port_postgres", "demo.example.net", "", "db", "tcp", []uint16{5432}},
		{"hard_blocked_port_mux", "demo.example.net", "", "mux", "tcp", []uint16{41646}},
	}
	for _, tc := range badCases {
		if _, err := ComputePortShareSAS(tc.penZone, stateID, nodePub, tc.subPenSlug, tc.name, tc.proto, tc.ports); err == nil {
			t.Errorf("ComputePortShareSAS(%s): expected error, got nil", tc.label)
		}
	}
}

func TestTKABridgeRoundTripAndRealAuthority(t *testing.T) {
	// 1. Lossless TLPrivate <-> Ed25519 conversion.
	tl1 := key.NewTLPrivate()
	edPriv, err := TLPrivateToEd25519(tl1)
	if err != nil {
		t.Fatalf("TLPrivateToEd25519: %v", err)
	}
	tl2, err := Ed25519ToTLPrivate(edPriv)
	if err != nil {
		t.Fatalf("Ed25519ToTLPrivate: %v", err)
	}
	if !tl1.Equal(tl2) {
		t.Fatal("TLPrivate round-trip did not preserve key equality")
	}

	edPub := edPriv.Public().(ed25519.PublicKey)
	keyIDArr, keyID, err := KeyIDFromEd25519Public(edPub)
	if err != nil {
		t.Fatalf("KeyIDFromEd25519Public: %v", err)
	}
	if !bytes.Equal(keyID, tl1.KeyID()) || !bytes.Equal(keyIDArr[:], tl1.Public().Verifier()) || !bytes.Equal(keyIDArr[:], edPub) {
		t.Fatal("KeyID / TLPublic.Verifier / raw Ed25519 public key must be byte-for-byte identical")
	}

	// Reject zero/corrupt keys.
	if _, err := TLPrivateToEd25519(key.TLPrivate{}); err == nil {
		t.Fatal("zero TLPrivate must fail")
	}
	badEd := bytes.Clone(edPriv)
	badEd[40] ^= 0xff
	if _, err := Ed25519ToTLPrivate(badEd); err == nil {
		t.Fatal("inconsistent ed25519 private key must fail")
	}

	// 2. Real tailscale.com/tka Authority verification (proves tailnetlock build tag is active).
	ownerKey := tka.Key{Kind: tka.Key25519, Public: bytes.Clone(edPub), Votes: 2}
	disablementSecret := make([]byte, 32)
	disablementSecret[0] = 0x42
	auth, _, err := tka.Create(&tka.Mem{}, tka.State{
		Keys:              []tka.Key{ownerKey},
		DisablementValues: [][]byte{tka.DisablementKDF(disablementSecret)},
		StateID1:          1111,
		StateID2:          2222,
		LastAUMHash:       nil,
	}, tl1)
	if err != nil {
		t.Fatalf("tka.Create: %v", err)
	}

	// Direct NKS (SigDirect) verifies under real tka.Authority.
	node1 := key.NewNode().Public()
	_, directBytes, err := SignNodeKeySignature(tl1, node1, nil)
	if err != nil {
		t.Fatalf("SignNodeKeySignature: %v", err)
	}
	if err := auth.NodeKeyAuthorized(node1, directBytes); err != nil {
		t.Fatalf("NodeKeyAuthorized(SigDirect): %v", err)
	}
	otherNode := key.NewNode().Public()
	if err := auth.NodeKeyAuthorized(otherNode, directBytes); err == nil {
		t.Fatal("SigDirect must not authorize a different node key")
	}

	// 2-hop SigCredential + SigRotation verifies under real tka.Authority.
	memberPub, memberPriv := mustEd25519(t)
	credNKS, credBytes, err := SignCredentialNKS(tl1, memberPub)
	if err != nil {
		t.Fatalf("SignCredentialNKS: %v", err)
	}
	if err := auth.NodeKeyAuthorized(otherNode, credBytes); err == nil {
		t.Fatal("bare SigCredential must not directly authorize a node key")
	}
	_, rotBytes, err := SignRotationNKS(memberPriv, otherNode, credNKS, nil)
	if err != nil {
		t.Fatalf("SignRotationNKS: %v", err)
	}
	if err := auth.NodeKeyAuthorized(otherNode, rotBytes); err != nil {
		t.Fatalf("NodeKeyAuthorized(SigRotation{SigCredential}): %v", err)
	}

	// Wrong member private key cannot sign SigRotation for credNKS.
	_, wrongMemberPriv := mustEd25519(t)
	if _, _, err := SignRotationNKS(wrongMemberPriv, otherNode, credNKS, nil); err == nil {
		t.Fatal("SignRotationNKS must reject mismatched memberPriv")
	}
}

func TestJoinTokenOwnerMemberUIDPinning_HGA003(t *testing.T) {
	var genesis [HashSize]byte
	copy(genesis[:], testBytes(HashSize, 0x33))
	ownerUID := mustUUIDv7(t)

	// 1. 48-byte owner-pinned server connect token round-trips cleanly.
	tokStr, err := FormatJoinToken(JoinToken{
		Pen:            "demo.gate.example.com",
		Code:           "a1b2-c3d4-e5f6",
		GenesisAUMHash: genesis,
		OwnerMemberUID: ownerUID,
	})
	if err != nil {
		t.Fatalf("FormatJoinToken(owner-pinned): %v", err)
	}
	parsed, err := ParseJoinToken(tokStr)
	if err != nil {
		t.Fatalf("ParseJoinToken(owner-pinned): %v", err)
	}
	if parsed.HasSeed() || !parsed.HasOwnerMemberUID() {
		t.Fatalf("expected HasSeed=false HasOwnerMemberUID=true, got %+v", parsed)
	}
	if parsed.GenesisAUMHash != genesis || parsed.OwnerMemberUID != ownerUID {
		t.Fatalf("round-trip mismatch: got %+v, want genesis=%x owner=%s", parsed, genesis, ownerUID)
	}
	kind, classified, err := ClassifyJoinInput(tokStr)
	if err != nil || kind != JoinInputPenLockGroup || classified == nil || classified.OwnerMemberUID != ownerUID {
		t.Fatalf("ClassifyJoinInput(owner-pinned) = (%v, %+v, %v)", kind, classified, err)
	}

	// 2. MemberSeed and OwnerMemberUID are strictly mutually exclusive.
	if _, err := FormatJoinToken(JoinToken{
		Pen:            "demo",
		Code:           "a1b2-c3d4-e5f6",
		GenesisAUMHash: genesis,
		MemberSeed:     testBytes(ed25519.SeedSize, 0x11),
		OwnerMemberUID: ownerUID,
	}); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("FormatJoinToken(seed+owner) = %v, want ErrInvalidJoinToken", err)
	}

	// 3. Reject non-UUIDv7 16-byte suffix in 48-byte token (e.g. UUIDv4).
	var raw48 [HashSize + MemberUIDSize]byte
	copy(raw48[:HashSize], genesis[:])
	raw48[HashSize+6] = 0x40 // version 4 instead of 7
	raw48[HashSize+8] = 0x80 // RFC 4122 variant
	badV4Token := "demo/a1b2-c3d4-e5f6." + base64.RawURLEncoding.EncodeToString(raw48[:])
	if _, err := ParseJoinToken(badV4Token); !errors.Is(err, ErrInvalidJoinToken) {
		t.Fatalf("ParseJoinToken(48B UUIDv4 suffix) = %v, want ErrInvalidJoinToken", err)
	}
}
