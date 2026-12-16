// Package penlock implements Layer 2 wire schemas, strict RFC 8949 canonical
// CBOR serialization, Ed25519 signing and signature verification, non-URL join
// tokens, out-of-band SAS fingerprints, and the lossless Tailscale key.TLPrivate
// bridge for Hogman Pen Lock.
package penlock

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

const (
	// SchemaVersion is the only accepted Layer 2 CBOR schema version.
	SchemaVersion uint = 1

	// Fixed NUL-terminated ASCII domain separation prefixes. Every signed
	// message is strictly longer than 32 bytes, making Layer 2 signatures
	// cryptographically disjoint from Layer 1 TKA 32-byte BLAKE2s hashes.
	DomainDeviceAttestation    = "hogman-pen-lock/attest/v1\x00"
	DomainMemberDelegation     = "hogman-pen-lock/delegate/v1\x00"
	DomainRevocationEntry      = "hogman-pen-lock/revlog/v1\x00"
	DomainSiteAttestation      = "hogman-pen-lock/site/v1\x00"
	DomainPortShareAttestation = "hogman-pen-lock/portshare/v1\x00"
	DomainSubPenPolicy         = "hogman-pen-lock/subpen/v1\x00"
	DomainSubPenContent        = "hogman-pen-lock/subpen-content/v1\x00"
	DomainSAS                  = "hogman-pen-lock/sas/v1\x00"

	// MaxTTLSeconds is the uniform 180-day hygiene TTL ceiling for all Layer 2
	// attestations and delegations.
	MaxTTLSeconds int64 = 180 * 24 * 60 * 60

	// MaxClockSkewSeconds is the +/- 5 minute clock skew allowance.
	MaxClockSkewSeconds int64 = 5 * 60

	// MaxArtifactBytes bounds raw CBOR artifact decoding to match server RPC caps.
	MaxArtifactBytes = 256 * 1024

	// MaxSubPenMembers bounds SubPenPolicy.MemberIDs.
	MaxSubPenMembers = 256

	// MaxSubPenPolicyBytes bounds raw CBOR SubPenPolicy decoding and encoding.
	MaxSubPenPolicyBytes = 16 * 1024

	// MaxPortShareAttestationBytes bounds raw CBOR PortShareAttestation decoding and encoding.
	MaxPortShareAttestationBytes = 16 * 1024

	// MaxPortSharesPerBatch bounds PortShareAttestations accepted per state upload batch.
	MaxPortSharesPerBatch = 64

	// MaxRevocationTargets matches the strict CBOR MaxArrayElements bound.
	MaxRevocationTargets = 1024
)

var (
	// ErrNonCanonicalCBOR indicates raw CBOR failed strict decoding or did not
	// match its deterministic RFC 8949 re-encoding byte-for-byte.
	ErrNonCanonicalCBOR = errors.New("penlock: non-canonical or invalid CBOR")

	// ErrInvalidSignature indicates an Ed25519 signature or signer key mismatch.
	ErrInvalidSignature = errors.New("penlock: invalid signature")

	// ErrInvalidSchema indicates a statically invalid Layer 2 artifact field.
	ErrInvalidSchema = errors.New("penlock: invalid schema")

	cborEncMode cbor.EncMode
	cborDecMode cbor.DecMode
)

func init() {
	encOpts := cbor.CoreDetEncOptions()
	encOpts.TagsMd = cbor.TagsForbidden
	var err error
	cborEncMode, err = encOpts.EncMode()
	if err != nil {
		panic(fmt.Sprintf("penlock: init CBOR EncMode: %v", err))
	}

	decOpts := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		MaxNestedLevels:   8,
		MaxArrayElements:  MaxRevocationTargets,
		MaxMapPairs:       32,
		UTF8:              cbor.UTF8RejectInvalid,
		NaN:               cbor.NaNDecodeForbidden,
		Inf:               cbor.InfDecodeForbidden,
	}
	cborDecMode, err = decOpts.DecMode()
	if err != nil {
		panic(fmt.Sprintf("penlock: init CBOR DecMode: %v", err))
	}
}

// EncMode returns the strict RFC 8949 deterministic CBOR encoder (tags forbidden).
func EncMode() cbor.EncMode {
	return cborEncMode
}

// DecMode returns the strict CBOR decoder enforcing APF duplicate-key checks,
// forbidden tags/indefinite lengths/NaN/Inf, unknown-field rejection, and depth/size caps.
func DecMode() cbor.DecMode {
	return cborDecMode
}

// HashCanonicalEntry returns the SHA-256 hash over the full canonical CBOR
// bytes of an artifact (including key 23 sig), as required for RevocationEntry.PrevHash.
func HashCanonicalEntry(fullCanonicalBytes []byte) [32]byte {
	return sha256.Sum256(fullCanonicalBytes)
}

func domainMessage(domain string, unsignedCanonical []byte) []byte {
	buf := make([]byte, 0, len(domain)+len(unsignedCanonical))
	buf = append(buf, domain...)
	buf = append(buf, unsignedCanonical...)
	return buf
}

func decodeCanonicalStrict(raw []byte, dst any, normalize func()) error {
	if len(raw) == 0 {
		return fmt.Errorf("%w: empty payload", ErrNonCanonicalCBOR)
	}
	if len(raw) > MaxArtifactBytes {
		return fmt.Errorf("%w: payload exceeds %d bytes", ErrNonCanonicalCBOR, MaxArtifactBytes)
	}
	if err := cborDecMode.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("%w: %v", ErrNonCanonicalCBOR, err)
	}
	if normalize != nil {
		normalize()
	}
	canonical, err := cborEncMode.Marshal(dst)
	if err != nil {
		return fmt.Errorf("%w: re-encode failed: %v", ErrNonCanonicalCBOR, err)
	}
	if !bytes.Equal(raw, canonical) {
		return fmt.Errorf("%w: bytes differ from canonical re-encoding", ErrNonCanonicalCBOR)
	}
	return nil
}

func signUnsigned(priv ed25519.PrivateKey, domain string, unsigned any) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 private key length %d", ErrInvalidSignature, len(priv))
	}
	unsignedCBOR, err := cborEncMode.Marshal(unsigned)
	if err != nil {
		return nil, fmt.Errorf("penlock: encode unsigned CBOR: %w", err)
	}
	return ed25519.Sign(priv, domainMessage(domain, unsignedCBOR)), nil
}

func verifyUnsigned(pub ed25519.PublicKey, domain string, unsigned any, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid ed25519 public key length %d", ErrInvalidSignature, len(pub))
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid ed25519 signature length %d", ErrInvalidSignature, len(sig))
	}
	unsignedCBOR, err := cborEncMode.Marshal(unsigned)
	if err != nil {
		return fmt.Errorf("penlock: encode unsigned CBOR: %w", err)
	}
	if !ed25519.Verify(pub, domainMessage(domain, unsignedCBOR), sig) {
		return fmt.Errorf("%w: ed25519 verification failed", ErrInvalidSignature)
	}
	return nil
}
