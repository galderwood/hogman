package penlock

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"golang.org/x/crypto/blake2s"
)

func mustUUIDv7(t *testing.T) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	return u.String()
}

func mustEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func testBytes(n int, fill byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = fill + byte(i)
	}
	return b
}

func sampleDirectDeviceAttestation(t *testing.T, ownerPub ed25519.PublicKey) DeviceAttestation {
	t.Helper()
	return DeviceAttestation{
		Version:     SchemaVersion,
		PenZone:     "demo.example.net",
		TKAStateID:  testBytes(StateIDSize, 0x10),
		NodePubKey:  testBytes(PubKeySize, 0x20),
		MemberID:    mustUUIDv7(t),
		Handle:      "alice",
		Kind:        KindPersonal,
		Role:        RoleOwner,
		RoleEpoch:   1,
		DeviceLabel: "Workstation 1",
		TKAHead:     testBytes(HashSize, 0x30),
		IssuedAt:    1750000000,
		ExpiresAt:   1750000000 + MaxTTLSeconds,
		SignerKeyID: bytes.Clone(ownerPub),
	}
}

func sampleMemberDelegation(t *testing.T, ownerPub, memberPub ed25519.PublicKey) MemberDelegation {
	t.Helper()
	return MemberDelegation{
		Version:      SchemaVersion,
		PenZone:      "demo.example.net",
		TKAStateID:   testBytes(StateIDSize, 0x10),
		MemberID:     mustUUIDv7(t),
		Handle:       "bob",
		MemberPubKey: bytes.Clone(memberPub),
		AllowedKinds: []string{KindPersonal, KindServer},
		TKAHead:      testBytes(HashSize, 0x30),
		IssuedAt:     1750000000,
		ExpiresAt:    1750000000 + MaxTTLSeconds,
		SignerKeyID:  bytes.Clone(ownerPub),
	}
}

func sampleRevocationEntry(t *testing.T, ownerPub ed25519.PublicKey) RevocationEntry {
	t.Helper()
	return RevocationEntry{
		Version:     SchemaVersion,
		PenZone:     "demo.example.net",
		TKAStateID:  testBytes(StateIDSize, 0x10),
		SignerKeyID: bytes.Clone(ownerPub),
		Seq:         1,
		PrevHash:    make([]byte, HashSize),
		KeyAddedAUM: testBytes(HashSize, 0x40),
		IssuedAt:    1750000100,
		Revocations: []RevocationTarget{
			{TargetType: RevTargetMember, MemberID: mustUUIDv7(t)},
			{TargetType: RevTargetMember, MemberID: mustUUIDv7(t), MinRoleEpoch: 3},
			{TargetType: RevTargetMemberPubKey, PubKey: testBytes(PubKeySize, 0x50)},
			{TargetType: RevTargetNodePubKey, PubKey: testBytes(PubKeySize, 0x60)},
			{TargetType: RevTargetSite, FQDN: "photos.demo.example.net"},
			{TargetType: RevTargetSite, FQDN: "blog.bob.demo.example.net", MinSiteSeq: 4},
		},
	}
}

func sampleSiteAttestation(t *testing.T, ownerPub ed25519.PublicKey) SiteAttestation {
	t.Helper()
	return SiteAttestation{
		Version:       SchemaVersion,
		PenZone:       "demo.example.net",
		TKAStateID:    testBytes(StateIDSize, 0x10),
		FQDN:          "photos.demo.example.net",
		NodePubKey:    testBytes(PubKeySize, 0x70),
		MemberID:      mustUUIDv7(t),
		SiteSeq:       1,
		OwnerOverride: true,
		TKAHead:       testBytes(HashSize, 0x30),
		IssuedAt:      1750000000,
		ExpiresAt:     1750000000 + 86400,
		SignerKeyID:   bytes.Clone(ownerPub),
	}
}

func TestSignDecodeVerifyAllSchemas(t *testing.T) {
	ownerPub, ownerPriv := mustEd25519(t)
	memberPub, memberPriv := mustEd25519(t)

	// 1. Direct personal DeviceAttestation (member, admin, owner).
	for _, role := range []string{RoleMember, RoleAdmin, RoleOwner} {
		msg := sampleDirectDeviceAttestation(t, ownerPub)
		msg.Role = role
		raw, err := SignDeviceAttestation(ownerPriv, msg)
		if err != nil {
			t.Fatalf("SignDeviceAttestation(%s): %v", role, err)
		}
		got, err := VerifyDeviceAttestationSignature(raw, ownerPub)
		if err != nil {
			t.Fatalf("VerifyDeviceAttestationSignature(%s): %v", role, err)
		}
		if got.Role != role || got.DeviceLabel != msg.DeviceLabel {
			t.Fatalf("roundtrip mismatch: got %+v", got)
		}
	}

	// 2. Direct server DeviceAttestation (Role omitted).
	srv := sampleDirectDeviceAttestation(t, ownerPub)
	srv.Kind = KindServer
	srv.Role = ""
	srv.DeviceLabel = ""
	rawSrv, err := SignDeviceAttestation(ownerPriv, srv)
	if err != nil {
		t.Fatalf("SignDeviceAttestation(server): %v", err)
	}
	if _, err := VerifyDeviceAttestationSignature(rawSrv, ownerPub); err != nil {
		t.Fatalf("VerifyDeviceAttestationSignature(server): %v", err)
	}

	// 3. MemberDelegation + delegated personal & server DeviceAttestations.
	del := sampleMemberDelegation(t, ownerPub, memberPub)
	rawDel, err := SignMemberDelegation(ownerPriv, del)
	if err != nil {
		t.Fatalf("SignMemberDelegation: %v", err)
	}
	if _, err := VerifyMemberDelegationSignature(rawDel, ownerPub); err != nil {
		t.Fatalf("VerifyMemberDelegationSignature: %v", err)
	}
	for _, kind := range []string{KindPersonal, KindServer} {
		att := DeviceAttestation{
			Version:     SchemaVersion,
			PenZone:     del.PenZone,
			TKAStateID:  del.TKAStateID,
			NodePubKey:  testBytes(PubKeySize, 0x22),
			MemberID:    del.MemberID,
			Handle:      del.Handle,
			Kind:        kind,
			RoleEpoch:   1,
			TKAHead:     del.TKAHead,
			IssuedAt:    del.IssuedAt,
			ExpiresAt:   del.ExpiresAt,
			SignerKeyID: bytes.Clone(memberPub),
			Delegation:  rawDel,
		}
		rawAtt, err := SignDeviceAttestation(memberPriv, att)
		if err != nil {
			t.Fatalf("SignDeviceAttestation(delegated %s): %v", kind, err)
		}
		if _, err := VerifyDeviceAttestationSignature(rawAtt, memberPub); err != nil {
			t.Fatalf("VerifyDeviceAttestationSignature(delegated %s): %v", kind, err)
		}
	}

	// 4. RevocationEntry chain (seq=1 -> seq=2).
	rev1 := sampleRevocationEntry(t, ownerPub)
	rawRev1, err := SignRevocationEntry(ownerPriv, rev1)
	if err != nil {
		t.Fatalf("SignRevocationEntry(1): %v", err)
	}
	if _, err := VerifyRevocationEntrySignature(rawRev1, ownerPub); err != nil {
		t.Fatalf("VerifyRevocationEntrySignature(1): %v", err)
	}
	h1 := HashCanonicalEntry(rawRev1)
	rev2 := sampleRevocationEntry(t, ownerPub)
	rev2.Seq = 2
	rev2.PrevHash = h1[:]
	rawRev2, err := SignRevocationEntry(ownerPriv, rev2)
	if err != nil {
		t.Fatalf("SignRevocationEntry(2): %v", err)
	}
	if _, err := VerifyRevocationEntrySignature(rawRev2, ownerPub); err != nil {
		t.Fatalf("VerifyRevocationEntrySignature(2): %v", err)
	}

	// 5. SiteAttestation: owner top-level, owner I-111 member-scoped, tombstone, delegated.
	sa := sampleSiteAttestation(t, ownerPub)
	rawSA, err := SignSiteAttestation(ownerPriv, sa)
	if err != nil {
		t.Fatalf("SignSiteAttestation(top): %v", err)
	}
	gotSA, err := VerifySiteAttestationSignature(rawSA, ownerPub)
	if err != nil || gotSA.IsTombstone() || !gotSA.OwnerOverride {
		t.Fatalf("VerifySiteAttestationSignature(top): got=%+v err=%v", gotSA, err)
	}

	saI111 := sa
	saI111.FQDN = "notes.bob.demo.example.net"
	saI111.MemberID = del.MemberID
	saI111.OwnerOverride = false
	saI111.SiteSeq = 2
	rawI111, err := SignSiteAttestation(ownerPriv, saI111)
	if err != nil {
		t.Fatalf("SignSiteAttestation(I-111): %v", err)
	}
	if _, err := VerifySiteAttestationSignature(rawI111, ownerPub); err != nil {
		t.Fatalf("VerifySiteAttestationSignature(I-111): %v", err)
	}

	// Tombstone: nil NodePubKey normalized to CBOR empty byte string h'' (0x40).
	tomb := sa
	tomb.NodePubKey = nil
	tomb.SiteSeq = 3
	rawTomb, err := SignSiteAttestation(ownerPriv, tomb)
	if err != nil {
		t.Fatalf("SignSiteAttestation(tombstone): %v", err)
	}
	gotTomb, err := VerifySiteAttestationSignature(rawTomb, ownerPub)
	if err != nil {
		t.Fatalf("VerifySiteAttestationSignature(tombstone): %v", err)
	}
	if !gotTomb.IsTombstone() || gotTomb.NodePubKey == nil || len(gotTomb.NodePubKey) != 0 {
		t.Fatalf("expected non-nil empty tombstone NodePubKey, got %#v", gotTomb.NodePubKey)
	}

	// Delegated SiteAttestation.
	saDel := SiteAttestation{
		Version:       SchemaVersion,
		PenZone:       del.PenZone,
		TKAStateID:    del.TKAStateID,
		FQDN:          "notes.bob.demo.example.net",
		NodePubKey:    testBytes(PubKeySize, 0x77),
		MemberID:      del.MemberID,
		SiteSeq:       3,
		OwnerOverride: false,
		TKAHead:       del.TKAHead,
		IssuedAt:      del.IssuedAt,
		ExpiresAt:     del.ExpiresAt,
		SignerKeyID:   bytes.Clone(memberPub),
		Delegation:    rawDel,
	}
	rawSADel, err := SignSiteAttestation(memberPriv, saDel)
	if err != nil {
		t.Fatalf("SignSiteAttestation(delegated): %v", err)
	}
	if _, err := VerifySiteAttestationSignature(rawSADel, memberPub); err != nil {
		t.Fatalf("VerifySiteAttestationSignature(delegated): %v", err)
	}
}

func TestStrictCanonicalCBORAdversarial(t *testing.T) {
	ownerPub, ownerPriv := mustEd25519(t)
	msg := sampleDirectDeviceAttestation(t, ownerPub)
	validRaw, err := SignDeviceAttestation(ownerPriv, msg)
	if err != nil {
		t.Fatalf("sign valid: %v", err)
	}

	// 1. Trailing byte after valid CBOR map.
	withTrailing := append(bytes.Clone(validRaw), 0x00)
	if _, err := DecodeDeviceAttestation(withTrailing); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("trailing byte: got %v, want ErrNonCanonicalCBOR", err)
	}

	// 2. Key-23 (sig) non-minimal length encoding malleability:
	// Valid 64-byte sig header is 0x17 0x58 0x40; rewrite to non-minimal 0x17 0x59 0x00 0x40.
	sigNeedle := []byte{0x17, 0x58, 0x40}
	idx := bytes.Index(validRaw, sigNeedle)
	if idx < 0 {
		t.Fatalf("expected canonical key-23 64-byte header %x in %x", sigNeedle, validRaw)
	}
	malleatedSig := make([]byte, 0, len(validRaw)+1)
	malleatedSig = append(malleatedSig, validRaw[:idx]...)
	malleatedSig = append(malleatedSig, 0x17, 0x59, 0x00, 0x40)
	malleatedSig = append(malleatedSig, validRaw[idx+3:]...)
	if _, err := DecodeDeviceAttestation(malleatedSig); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("key-23 malleation must fail canonical check, got %v", err)
	}

	// 3. Non-minimal integer encoding: version=1 is encoded at start as {mapHdr} 0x01 0x01;
	// replace value 0x01 with 2-byte non-minimal 0x18 0x01.
	if validRaw[1] != 0x01 || validRaw[2] != 0x01 {
		t.Fatalf("unexpected canonical start bytes: %x", validRaw[:4])
	}
	nonMinInt := make([]byte, 0, len(validRaw)+1)
	nonMinInt = append(nonMinInt, validRaw[:2]...)
	nonMinInt = append(nonMinInt, 0x18, 0x01)
	nonMinInt = append(nonMinInt, validRaw[3:]...)
	if _, err := DecodeDeviceAttestation(nonMinInt); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("non-minimal int must fail, got %v", err)
	}

	// 4. Out-of-order map keys (encode key 2 before key 1 in raw CBOR).
	nonDetEnc, err := cbor.EncOptions{Sort: cbor.SortNone}.EncMode()
	if err != nil {
		t.Fatal(err)
	}
	// Build raw map manually: 2 pairs with key 2 before key 1 (valid CBOR, wrong order).
	reordered := append([]byte{0xaf}, validRaw[1:]...)
	// Swap first pair (1: 1 -> 2 bytes) with last? Better: construct full map with key 23 first.
	decodedMap := map[int]any{}
	if err := cbor.Unmarshal(validRaw, &decodedMap); err != nil {
		t.Fatalf("unmarshal to map: %v", err)
	}
	var swappedBuf bytes.Buffer
	swappedBuf.WriteByte(validRaw[0]) // same map length header
	// Emit key 23 first, then keys 1..14 in order.
	k23, _ := EncMode().Marshal(23)
	v23, _ := EncMode().Marshal(decodedMap[23])
	swappedBuf.Write(k23)
	swappedBuf.Write(v23)
	for k := 1; k <= 14; k++ {
		if v, ok := decodedMap[k]; ok {
			kb, _ := EncMode().Marshal(k)
			vb, _ := EncMode().Marshal(v)
			swappedBuf.Write(kb)
			swappedBuf.Write(vb)
		}
	}
	_ = reordered
	if _, err := DecodeDeviceAttestation(swappedBuf.Bytes()); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("out-of-order map keys must fail, got %v", err)
	}

	// 5. Unknown map key (key 99).
	decodedMap[99] = "unexpected"
	unknownKeyRaw, err := EncMode().Marshal(decodedMap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeDeviceAttestation(unknownKeyRaw); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("unknown key must fail, got %v", err)
	}
	delete(decodedMap, 99)

	// 6. Duplicate map key (append an extra key 1: 1 and bump map length).
	dupMap := make([]byte, 0, len(validRaw)+2)
	dupMap = append(dupMap, validRaw[0]+1) // map len + 1 (validRaw[0] is 0xaf -> 15 pairs? wait 0xae = 14 pairs -> 0xaf = 15)
	if validRaw[0]&0xe0 == 0xa0 && (validRaw[0]&0x1f) < 23 {
		dupMap = append(dupMap, validRaw[1:]...)
		dupMap = append(dupMap, 0x01, 0x01)
		if _, err := DecodeDeviceAttestation(dupMap); !errors.Is(err, ErrNonCanonicalCBOR) {
			t.Fatalf("duplicate map key must fail, got %v", err)
		}
	}

	// 7. Indefinite-length map (0xbf ... 0xff).
	indefMap := make([]byte, 0, len(validRaw)+1)
	indefMap = append(indefMap, 0xbf)
	indefMap = append(indefMap, validRaw[1:]...)
	indefMap = append(indefMap, 0xff)
	if _, err := DecodeDeviceAttestation(indefMap); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("indefinite-length map must fail, got %v", err)
	}

	// 8. CBOR tag wrapping the map (tag 24 / 0xd8 0x18 or tag 0 / 0xc0).
	tagged := append([]byte{0xc0}, validRaw...)
	if _, err := DecodeDeviceAttestation(tagged); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("CBOR tag must fail, got %v", err)
	}

	// 9. Explicit {8: null} and {8: ""} on server DeviceAttestation.
	srv := sampleDirectDeviceAttestation(t, ownerPub)
	srv.Kind = KindServer
	srv.Role = ""
	rawSrv, err := SignDeviceAttestation(ownerPriv, srv)
	if err != nil {
		t.Fatal(err)
	}
	srvMap := map[int]any{}
	if err := cbor.Unmarshal(rawSrv, &srvMap); err != nil {
		t.Fatal(err)
	}
	srvMap[8] = nil
	srvNullRole, _ := nonDetEnc.Marshal(srvMap)
	if _, err := DecodeDeviceAttestation(srvNullRole); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("{8: null} must fail, got %v", err)
	}
	srvMap[8] = ""
	srvEmptyRole, _ := EncMode().Marshal(srvMap)
	if _, err := DecodeDeviceAttestation(srvEmptyRole); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("{8: \"\"} must fail, got %v", err)
	}

	// 10. SiteAttestation {5: null} and missing key 5 must be rejected, while {5: h''} succeeds.
	tomb := sampleSiteAttestation(t, ownerPub)
	tomb.NodePubKey = []byte{}
	rawTomb, err := SignSiteAttestation(ownerPriv, tomb)
	if err != nil {
		t.Fatal(err)
	}
	siteMap := map[int]any{}
	if err := cbor.Unmarshal(rawTomb, &siteMap); err != nil {
		t.Fatal(err)
	}
	siteMap[5] = nil
	siteNullKey5, _ := EncMode().Marshal(siteMap)
	if _, err := DecodeSiteAttestation(siteNullKey5); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("SiteAttestation {5: null} must fail, got %v", err)
	}
	delete(siteMap, 5)
	siteMissingKey5, _ := EncMode().Marshal(siteMap)
	if _, err := DecodeSiteAttestation(siteMissingKey5); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("SiteAttestation missing key 5 must fail, got %v", err)
	}

	// 11. RevocationTarget explicit {5: 0} (min_role_epoch: 0) or {6: 0} (min_site_seq: 0) must fail.
	rev := sampleRevocationEntry(t, ownerPub)
	rev.Revocations = []RevocationTarget{{TargetType: RevTargetMember, MemberID: mustUUIDv7(t)}}
	rawRev, err := SignRevocationEntry(ownerPriv, rev)
	if err != nil {
		t.Fatal(err)
	}
	revMap := map[int]any{}
	if err := cbor.Unmarshal(rawRev, &revMap); err != nil {
		t.Fatal(err)
	}
	revMap[9] = []map[int]any{{1: RevTargetMember, 2: rev.Revocations[0].MemberID, 5: uint64(0)}}
	revZeroEpoch, _ := EncMode().Marshal(revMap)
	if _, err := DecodeRevocationEntry(revZeroEpoch); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("RevocationTarget {5: 0} must fail, got %v", err)
	}

	// 12. Invalid UTF-8 in text string, NaN, Inf, top-level null, empty bytes.
	// Raw CBOR map {1: 1, 2: text(invalid utf8 0xff)}.
	badUTF8 := []byte{0xa2, 0x01, 0x01, 0x02, 0x61, 0xff}
	if _, err := DecodeDeviceAttestation(badUTF8); !errors.Is(err, ErrNonCanonicalCBOR) {
		t.Fatalf("invalid UTF-8 must fail, got %v", err)
	}
	// CBOR float16 NaN (0xf9 0x7e 0x00) and +Inf (0xf9 0x7c 0x00).
	for name, b := range map[string][]byte{
		"NaN":       {0xa1, 0x01, 0xf9, 0x7e, 0x00},
		"Inf":       {0xa1, 0x01, 0xf9, 0x7c, 0x00},
		"top-null":  {0xf6},
		"empty":     {},
		"oversized": make([]byte, MaxArtifactBytes+1),
	} {
		if _, err := DecodeDeviceAttestation(b); !errors.Is(err, ErrNonCanonicalCBOR) {
			t.Fatalf("%s must fail ErrNonCanonicalCBOR, got %v", name, err)
		}
	}
}

func TestCrossProtocolDomainSeparation(t *testing.T) {
	ownerPub, ownerPriv := mustEd25519(t)
	otherPub, _ := mustEd25519(t)

	msg := sampleDirectDeviceAttestation(t, ownerPub)
	unsigned := msg
	unsigned.Sig = nil
	unsignedCBOR, err := EncMode().Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}

	// Sign with wrong domain prefix (Site domain instead of Attest domain).
	wrongDomain := msg
	wrongDomain.Sig = ed25519.Sign(ownerPriv, domainMessage(DomainSiteAttestation, unsignedCBOR))
	rawWrongDomain, err := EncMode().Marshal(wrongDomain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDeviceAttestationSignature(rawWrongDomain, ownerPub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong domain prefix must fail ErrInvalidSignature, got %v", err)
	}

	// Sign with raw 32-byte BLAKE2s hash (simulating a Layer 1 TKA signature replay).
	tkaHash := blake2s.Sum256(unsignedCBOR)
	tkaSigMsg := msg
	tkaSigMsg.Sig = ed25519.Sign(ownerPriv, tkaHash[:])
	rawTKASig, err := EncMode().Marshal(tkaSigMsg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDeviceAttestationSignature(rawTKASig, ownerPub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("TKA 32-byte hash signature replay must fail, got %v", err)
	}

	// Verify with wrong public key fails.
	validRaw, err := SignDeviceAttestation(ownerPriv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDeviceAttestationSignature(validRaw, otherPub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong pubkey must fail, got %v", err)
	}

	// Cross-schema decode: valid MemberDelegation raw bytes rejected by DeviceAttestation decoder.
	memberPub, _ := mustEd25519(t)
	rawDel, err := SignMemberDelegation(ownerPriv, sampleMemberDelegation(t, ownerPub, memberPub))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeDeviceAttestation(rawDel); err == nil {
		t.Fatal("MemberDelegation bytes must not decode as DeviceAttestation")
	}
}

func TestSchemaValidationConstraints(t *testing.T) {
	ownerPub, ownerPriv := mustEd25519(t)
	memberPub, memberPriv := mustEd25519(t)

	// UUIDv7 strict checks.
	v4 := uuid.New().String()
	v7 := mustUUIDv7(t)
	for _, bad := range []string{"", v4, strings.ToUpper(v7), "{" + v7 + "}", "urn:uuid:" + v7, "not-a-uuid"} {
		if err := ValidateUUIDv7(bad); err == nil {
			t.Errorf("ValidateUUIDv7(%q) unexpectedly succeeded", bad)
		}
	}
	if err := ValidateUUIDv7(v7); err != nil {
		t.Fatalf("ValidateUUIDv7(%q) failed: %v", v7, err)
	}

	// TTL ceiling and ordering.
	badTTL := sampleDirectDeviceAttestation(t, ownerPub)
	badTTL.ExpiresAt = badTTL.IssuedAt + MaxTTLSeconds + 1
	if _, err := SignDeviceAttestation(ownerPriv, badTTL); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("TTL > 180d must fail, got %v", err)
	}
	badTTL.ExpiresAt = badTTL.IssuedAt
	if _, err := SignDeviceAttestation(ownerPriv, badTTL); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("TTL == 0 must fail, got %v", err)
	}

	// Role mutual exclusion.
	srvWithRole := sampleDirectDeviceAttestation(t, ownerPub)
	srvWithRole.Kind = KindServer
	srvWithRole.Role = RoleMember
	if _, err := SignDeviceAttestation(ownerPriv, srvWithRole); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("role on server must fail, got %v", err)
	}
	personalNoRole := sampleDirectDeviceAttestation(t, ownerPub)
	personalNoRole.Role = ""
	if _, err := SignDeviceAttestation(ownerPriv, personalNoRole); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("missing role on direct personal must fail, got %v", err)
	}

	del := sampleMemberDelegation(t, ownerPub, memberPub)
	rawDel, err := SignMemberDelegation(ownerPriv, del)
	if err != nil {
		t.Fatal(err)
	}
	delWithRole := sampleDirectDeviceAttestation(t, memberPub)
	delWithRole.MemberID = del.MemberID
	delWithRole.Handle = del.Handle
	delWithRole.Delegation = rawDel
	delWithRole.Role = RoleMember
	if _, err := SignDeviceAttestation(memberPriv, delWithRole); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("role on delegated attestation must fail, got %v", err)
	}

	// DeviceLabel control characters rejected.
	badLabel := sampleDirectDeviceAttestation(t, ownerPub)
	badLabel.DeviceLabel = "bad\nlabel"
	if _, err := SignDeviceAttestation(ownerPriv, badLabel); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("control char in device_label must fail, got %v", err)
	}

	// MemberDelegation AllowedKinds restrictions.
	for _, kinds := range [][]string{nil, {}, {"admin"}, {"owner"}, {KindPersonal, KindPersonal}} {
		badDel := sampleMemberDelegation(t, ownerPub, memberPub)
		badDel.AllowedKinds = kinds
		if _, err := SignMemberDelegation(ownerPriv, badDel); !errors.Is(err, ErrInvalidSchema) {
			t.Errorf("AllowedKinds=%v must fail, got %v", kinds, err)
		}
	}

	// RevocationEntry & RevocationTarget mutual exclusion.
	badRevSeq1 := sampleRevocationEntry(t, ownerPub)
	badRevSeq1.PrevHash = testBytes(HashSize, 1)
	if _, err := SignRevocationEntry(ownerPriv, badRevSeq1); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("seq=1 non-zero prev_hash must fail, got %v", err)
	}
	badRevSeq2 := sampleRevocationEntry(t, ownerPub)
	badRevSeq2.Seq = 2
	badRevSeq2.PrevHash = make([]byte, HashSize)
	if _, err := SignRevocationEntry(ownerPriv, badRevSeq2); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("seq=2 zero prev_hash must fail, got %v", err)
	}
	badTargets := []RevocationTarget{
		{TargetType: RevTargetMember, MemberID: v7, PubKey: testBytes(PubKeySize, 1)},
		{TargetType: RevTargetMember, MemberID: v7, FQDN: "photos.demo.example.net"},
		{TargetType: RevTargetMember, MemberID: v7, MinSiteSeq: 2},
		{TargetType: RevTargetMemberPubKey, PubKey: testBytes(PubKeySize, 1), MemberID: v7},
		{TargetType: RevTargetNodePubKey, PubKey: testBytes(PubKeySize, 1), MinRoleEpoch: 2},
		{TargetType: RevTargetSite, FQDN: "photos.demo.example.net", MemberID: v7},
		{TargetType: RevTargetSite, FQDN: "photos.demo.example.net", MinRoleEpoch: 2},
		{TargetType: RevTargetSite, FQDN: "home.demo.example.net"},
		{TargetType: RevTargetSite, FQDN: "photos.other.example.net"},
		{TargetType: "unknown"},
	}
	for i, tgt := range badTargets {
		r := sampleRevocationEntry(t, ownerPub)
		r.Revocations = []RevocationTarget{tgt}
		if _, err := SignRevocationEntry(ownerPriv, r); !errors.Is(err, ErrInvalidSchema) {
			t.Errorf("bad target[%d] %+v must fail, got %v", i, tgt, err)
		}
	}

	// SiteAttestation FQDN, reserved labels, and delegated owner_override restrictions.
	badFQDNs := []string{
		"demo.example.net",
		"home.demo.example.net",
		"ns.demo.example.net",
		"ns1.demo.example.net",
		"control.demo.example.net",
		"derp.demo.example.net",
		"api.demo.example.net",
		"gate.demo.example.net",
		"www.demo.example.net",
		"nodes.demo.example.net",
		"registrar.demo.example.net",
		"search.demo.example.net",
		"join.demo.example.net",
		"admin.demo.example.net",
		"_acme-challenge.demo.example.net",
		"app.home.demo.example.net",
		"app.ns2.demo.example.net",
		"Photos.demo.example.net",
		"photos.demo.example.net.",
		"*.bob.demo.example.net",
		"a.b.bob.demo.example.net",
		"photos.other.example.net",
	}
	for _, fqdn := range badFQDNs {
		if err := ValidateSiteFQDNForOwner(fqdn, "demo.example.net"); err == nil {
			t.Errorf("ValidateSiteFQDNForOwner(%q) unexpectedly succeeded", fqdn)
		}
	}
	if err := ValidateSiteFQDNForDelegation("photos.demo.example.net", "demo.example.net", "bob"); err == nil {
		t.Fatal("delegated top-level FQDN must be rejected")
	}
	if err := ValidateSiteFQDNForDelegation("photos.alice.demo.example.net", "demo.example.net", "bob"); err == nil {
		t.Fatal("delegated cross-handle FQDN must be rejected")
	}
	if err := ValidateSiteFQDNForDelegation("photos.bob.demo.example.net", "demo.example.net", "bob"); err != nil {
		t.Fatalf("valid delegated FQDN rejected: %v", err)
	}

	// Delegated SiteAttestation cannot set OwnerOverride=true.
	badDelegatedSite := sampleSiteAttestation(t, memberPub)
	badDelegatedSite.FQDN = "photos.bob.demo.example.net"
	badDelegatedSite.MemberID = del.MemberID
	badDelegatedSite.Delegation = rawDel
	badDelegatedSite.OwnerOverride = true
	if _, err := SignSiteAttestation(memberPriv, badDelegatedSite); !errors.Is(err, ErrInvalidSchema) {
		t.Fatalf("delegated SiteAttestation with owner_override=true must fail, got %v", err)
	}
}

func TestDelegatedDeviceAttestationRequiresRoleEpochOne_HGA001(t *testing.T) {
	ownerPub, ownerPriv := mustEd25519(t)
	memberPub, memberPriv := mustEd25519(t)
	del := sampleMemberDelegation(t, ownerPub, memberPub)
	rawDel, err := SignMemberDelegation(ownerPriv, del)
	if err != nil {
		t.Fatalf("SignMemberDelegation: %v", err)
	}

	for _, badEpoch := range []uint64{0, 2, 42, math.MaxUint64} {
		att := sampleDirectDeviceAttestation(t, memberPub)
		att.MemberID = del.MemberID
		att.Handle = del.Handle
		att.Role = ""
		att.RoleEpoch = badEpoch
		att.Delegation = rawDel
		if _, err := SignDeviceAttestation(memberPriv, att); !errors.Is(err, ErrInvalidSchema) {
			t.Fatalf("SignDeviceAttestation(delegated, role_epoch=%d) = %v, want ErrInvalidSchema", badEpoch, err)
		}

		// Craft raw canonical CBOR with non-1 RoleEpoch and valid Ed25519 sig
		// to verify DecodeDeviceAttestation also rejects it fail-closed.
		att.Sig = nil
		sig, err := signUnsigned(memberPriv, DomainDeviceAttestation, att)
		if err != nil {
			t.Fatalf("signUnsigned: %v", err)
		}
		att.Sig = sig
		forged, err := cborEncMode.Marshal(att)
		if err != nil {
			t.Fatalf("cborEncMode.Marshal(signed): %v", err)
		}
		if _, err := DecodeDeviceAttestation(forged); !errors.Is(err, ErrInvalidSchema) {
			t.Fatalf("DecodeDeviceAttestation(delegated, role_epoch=%d) = %v, want ErrInvalidSchema", badEpoch, err)
		}
	}

	// RoleEpoch == 1 succeeds.
	good := sampleDirectDeviceAttestation(t, memberPub)
	good.MemberID = del.MemberID
	good.Handle = del.Handle
	good.Role = ""
	good.RoleEpoch = 1
	good.Delegation = rawDel
	rawGood, err := SignDeviceAttestation(memberPriv, good)
	if err != nil {
		t.Fatalf("SignDeviceAttestation(delegated, role_epoch=1): %v", err)
	}
	if _, err := DecodeDeviceAttestation(rawGood); err != nil {
		t.Fatalf("DecodeDeviceAttestation(delegated, role_epoch=1): %v", err)
	}
}
