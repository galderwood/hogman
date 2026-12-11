package penlock

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/google/uuid"
)

func FuzzDecodeAndVerify(f *testing.F) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 0x11
	ownerPriv := ed25519.NewKeyFromSeed(seed)
	ownerPub := ownerPriv.Public().(ed25519.PublicKey)

	memberSeed := make([]byte, ed25519.SeedSize)
	memberSeed[0] = 0x22
	memberPriv := ed25519.NewKeyFromSeed(memberSeed)
	memberPub := memberPriv.Public().(ed25519.PublicKey)

	u, _ := uuid.NewV7()
	memberID := u.String()
	stateID := make([]byte, StateIDSize)
	stateID[0] = 1
	head := make([]byte, HashSize)
	head[0] = 2
	nodePub := make([]byte, PubKeySize)
	nodePub[0] = 3

	rawDev, _ := SignDeviceAttestation(ownerPriv, DeviceAttestation{
		Version:     SchemaVersion,
		PenZone:     "demo.example.net",
		TKAStateID:  stateID,
		NodePubKey:  nodePub,
		MemberID:    memberID,
		Handle:      "alice",
		Kind:        KindPersonal,
		Role:        RoleOwner,
		RoleEpoch:   1,
		TKAHead:     head,
		IssuedAt:    1750000000,
		ExpiresAt:   1750003600,
		SignerKeyID: ownerPub,
	})
	rawDel, _ := SignMemberDelegation(ownerPriv, MemberDelegation{
		Version:      SchemaVersion,
		PenZone:      "demo.example.net",
		TKAStateID:   stateID,
		MemberID:     memberID,
		Handle:       "alice",
		MemberPubKey: memberPub,
		AllowedKinds: []string{KindPersonal, KindServer},
		TKAHead:      head,
		IssuedAt:     1750000000,
		ExpiresAt:    1750003600,
		SignerKeyID:  ownerPub,
	})
	rawRev, _ := SignRevocationEntry(ownerPriv, RevocationEntry{
		Version:     SchemaVersion,
		PenZone:     "demo.example.net",
		TKAStateID:  stateID,
		SignerKeyID: ownerPub,
		Seq:         1,
		PrevHash:    make([]byte, HashSize),
		KeyAddedAUM: head,
		IssuedAt:    1750000000,
		Revocations: []RevocationTarget{{TargetType: RevTargetMember, MemberID: memberID}},
	})
	rawSite, _ := SignSiteAttestation(ownerPriv, SiteAttestation{
		Version:       SchemaVersion,
		PenZone:       "demo.example.net",
		TKAStateID:    stateID,
		FQDN:          "photos.demo.example.net",
		NodePubKey:    []byte{},
		MemberID:      memberID,
		SiteSeq:       1,
		OwnerOverride: true,
		TKAHead:       head,
		IssuedAt:      1750000000,
		ExpiresAt:     1750003600,
		SignerKeyID:   ownerPub,
	})

	f.Add(rawDev)
	f.Add(rawDel)
	f.Add(rawRev)
	f.Add(rawSite)
	f.Add([]byte{0xf6})
	f.Add([]byte{0xbf, 0xff})
	f.Add([]byte("demo/k7m4-p9x2-q3w8.invalid"))

	otherSeed := make([]byte, ed25519.SeedSize)
	otherSeed[0] = 0x99
	otherPub := ed25519.NewKeyFromSeed(otherSeed).Public().(ed25519.PublicKey)

	f.Fuzz(func(t *testing.T, data []byte) {
		if msg, err := DecodeDeviceAttestation(data); err == nil {
			reenc, err := EncMode().Marshal(msg)
			if err != nil || !bytes.Equal(data, reenc) {
				t.Fatalf("DeviceAttestation canonical round-trip violated")
			}
			_ = msg.VerifySignature(ownerPub)
			if err := msg.VerifySignature(otherPub); err == nil {
				t.Fatalf("random otherPub must not verify fuzzed DeviceAttestation")
			}
		}
		if msg, err := DecodeMemberDelegation(data); err == nil {
			reenc, err := EncMode().Marshal(msg)
			if err != nil || !bytes.Equal(data, reenc) {
				t.Fatalf("MemberDelegation canonical round-trip violated")
			}
			_ = msg.VerifySignature(ownerPub)
		}
		if msg, err := DecodeRevocationEntry(data); err == nil {
			reenc, err := EncMode().Marshal(msg)
			if err != nil || !bytes.Equal(data, reenc) {
				t.Fatalf("RevocationEntry canonical round-trip violated")
			}
			_ = msg.VerifySignature(ownerPub)
		}
		if msg, err := DecodeSiteAttestation(data); err == nil {
			reenc, err := EncMode().Marshal(msg)
			if err != nil || !bytes.Equal(data, reenc) {
				t.Fatalf("SiteAttestation canonical round-trip violated")
			}
			if msg.NodePubKey == nil {
				t.Fatalf("decoded SiteAttestation has nil NodePubKey")
			}
			_ = msg.VerifySignature(ownerPub)
		}
		if tok, err := ParseJoinToken(string(data)); err == nil {
			formatted, ferr := FormatJoinToken(*tok)
			if ferr != nil || formatted != string(data) {
				t.Fatalf("JoinToken round-trip mismatch: %q vs %q (err=%v)", formatted, string(data), ferr)
			}
			tok.Zeroize()
		}
	})
}
