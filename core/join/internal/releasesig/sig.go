// Package releasesig implements zero-dependency dual Ed25519 + FIPS 204
// ML-DSA-87 manifest signing and verification using the Go standard library only.
package releasesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

const (
	PEMTypeMLDSA87Seed         = "ML-DSA-87 PRIVATE SEED"
	PEMTypeMLDSA87Pub          = "ML-DSA-87 PUBLIC KEY"
	algTagMLDSA87              = "ml-dsa-87"
	MaxEd25519SigBytes         = ed25519.SignatureSize // 64 bytes exact
	MaxMLDSA87SigEnvelopeBytes = 16 << 10              // 16 KiB cap
	mldsa87PublicKeySize       = 2592
	mldsa87SigSize             = 4627
)

// ValidateSigContext enforces FIPS 204 printable ASCII context constraints (1..255 bytes).
func ValidateSigContext(ctx string) error {
	if ctx == "" || len(ctx) > 255 {
		return errors.New("signature context must be 1..255 ASCII characters")
	}
	for i := 0; i < len(ctx); i++ {
		c := ctx[i]
		if c < 0x21 || c > 0x7e {
			return fmt.Errorf("signature context contains invalid character 0x%02x", c)
		}
	}
	return nil
}

// ParseEd25519PubKeysPEM parses one or more SPKI Ed25519 PUBLIC KEY PEM blocks.
func ParseEd25519PubKeysPEM(data []byte) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("unexpected PEM block %q in Ed25519 keyring", blk.Type)
		}
		parsed, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse Ed25519 public key: %w", err)
		}
		ek, ok := parsed.(ed25519.PublicKey)
		if !ok || len(ek) != ed25519.PublicKeySize {
			return nil, errors.New("non-Ed25519 key in Ed25519 keyring")
		}
		keys = append(keys, ek)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("trailing non-PEM data in Ed25519 keyring")
	}
	if len(keys) == 0 {
		return nil, errors.New("no Ed25519 public keys found")
	}
	return keys, nil
}

// ParseMLDSA87PubKeysPEM parses one or more ML-DSA-87 PUBLIC KEY PEM blocks.
func ParseMLDSA87PubKeysPEM(data []byte) ([]*mldsa.PublicKey, error) {
	var keys []*mldsa.PublicKey
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != PEMTypeMLDSA87Pub {
			return nil, fmt.Errorf("unexpected PEM block %q in ML-DSA-87 keyring", blk.Type)
		}
		if len(blk.Bytes) != mldsa87PublicKeySize {
			return nil, fmt.Errorf("invalid ML-DSA-87 public key length %d (want %d)", len(blk.Bytes), mldsa87PublicKeySize)
		}
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
		}
		keys = append(keys, pk)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("trailing non-PEM data in ML-DSA-87 keyring")
	}
	if len(keys) == 0 {
		return nil, errors.New("no ML-DSA-87 public keys found")
	}
	return keys, nil
}

// ParseEd25519PrivateKeyPEM parses a single PKCS#8 PRIVATE KEY PEM block holding an Ed25519 key.
func ParseEd25519PrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	blk, rest := pem.Decode(data)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("expected PEM block \"PRIVATE KEY\" for Ed25519 signing key")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("unexpected trailing data after Ed25519 private key PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse Ed25519 private key: %w", err)
	}
	sk, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(sk) != ed25519.PrivateKeySize {
		return nil, errors.New("private key PEM does not contain an Ed25519 key")
	}
	return sk, nil
}

// ParseMLDSA87SeedPEM parses a single ML-DSA-87 PRIVATE SEED PEM block.
func ParseMLDSA87SeedPEM(data []byte) (*mldsa.PrivateKey, error) {
	blk, rest := pem.Decode(data)
	if blk == nil || blk.Type != PEMTypeMLDSA87Seed {
		return nil, fmt.Errorf("expected PEM block %q", PEMTypeMLDSA87Seed)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("unexpected trailing data after ML-DSA-87 seed PEM block")
	}
	if len(blk.Bytes) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("invalid ML-DSA-87 seed length %d (want %d)", len(blk.Bytes), mldsa.PrivateKeySize)
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA87(), blk.Bytes)
}

// FormatMLDSA87Envelope formats a context- and algorithm-tagged ML-DSA-87 signature envelope.
func FormatMLDSA87Envelope(ctx string, sig []byte) []byte {
	var b strings.Builder
	b.WriteString("alg=" + algTagMLDSA87 + "\n")
	b.WriteString("context=" + ctx + "\n")
	b.WriteString("sig=" + base64.StdEncoding.EncodeToString(sig) + "\n")
	return []byte(b.String())
}

// ParseMLDSA87Envelope strictly parses an algorithm- and context-tagged ML-DSA-87 envelope.
func ParseMLDSA87Envelope(data []byte, wantCtx string) ([]byte, error) {
	if err := ValidateSigContext(wantCtx); err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > MaxMLDSA87SigEnvelopeBytes {
		return nil, fmt.Errorf("invalid ML-DSA-87 signature envelope size %d", len(data))
	}
	trimmed := strings.TrimSuffix(string(data), "\n")
	trimmed = strings.TrimSuffix(trimmed, "\r")
	lines := strings.Split(trimmed, "\n")
	if len(lines) != 3 {
		return nil, fmt.Errorf("malformed ML-DSA-87 signature envelope (want 3 lines, got %d)", len(lines))
	}
	var alg, ctx, sigB64 string
	for _, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("malformed line in ML-DSA-87 signature envelope")
		}
		switch k {
		case "alg":
			if alg != "" {
				return nil, errors.New("duplicate alg in ML-DSA-87 signature envelope")
			}
			alg = v
		case "context":
			if ctx != "" {
				return nil, errors.New("duplicate context in ML-DSA-87 signature envelope")
			}
			ctx = v
		case "sig":
			if sigB64 != "" {
				return nil, errors.New("duplicate sig in ML-DSA-87 signature envelope")
			}
			sigB64 = v
		default:
			return nil, fmt.Errorf("unexpected field %q in ML-DSA-87 signature envelope", k)
		}
	}
	if alg != algTagMLDSA87 {
		return nil, fmt.Errorf("unexpected signature algorithm %q (want %q)", alg, algTagMLDSA87)
	}
	if ctx != wantCtx {
		return nil, fmt.Errorf("signature context mismatch: got %q, want %q", ctx, wantCtx)
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, fmt.Errorf("decode ML-DSA-87 signature base64: %w", err)
	}
	if len(sig) != mldsa87SigSize {
		return nil, fmt.Errorf("invalid ML-DSA-87 signature length %d (want %d)", len(sig), mldsa87SigSize)
	}
	return sig, nil
}

// SignDualManifest signs manifest bytes with both Ed25519 (raw 64-byte sig)
// and FIPS 204 ML-DSA-87 (domain-separated envelope).
func SignDualManifest(manifest []byte, edPriv ed25519.PrivateKey, pqPriv *mldsa.PrivateKey, ctx string) (edSig, pqEnvelope []byte, err error) {
	if len(manifest) == 0 {
		return nil, nil, errors.New("refusing to sign empty manifest")
	}
	if len(edPriv) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("invalid Ed25519 private key")
	}
	if pqPriv == nil {
		return nil, nil, errors.New("missing ML-DSA-87 private key")
	}
	if err := ValidateSigContext(ctx); err != nil {
		return nil, nil, err
	}
	edSig = ed25519.Sign(edPriv, manifest)
	pqSig, err := pqPriv.Sign(nil, manifest, &mldsa.Options{Context: ctx})
	if err != nil {
		return nil, nil, fmt.Errorf("sign ML-DSA-87: %w", err)
	}
	if len(pqSig) != mldsa87SigSize {
		return nil, nil, fmt.Errorf("unexpected ML-DSA-87 signature size %d", len(pqSig))
	}
	return edSig, FormatMLDSA87Envelope(ctx, pqSig), nil
}

// VerifyDualManifestSignature enforces strict AND verification of BOTH an
// Ed25519 signature and an ML-DSA-87 signature envelope against the supplied
// keyrings and domain-separation context.
func VerifyDualManifestSignature(manifest, edSig, pqEnvelope []byte, edKeys []ed25519.PublicKey, pqKeys []*mldsa.PublicKey, wantCtx string) error {
	if len(manifest) == 0 {
		return errors.New("refusing to verify empty manifest")
	}
	if len(edKeys) == 0 {
		return errors.New("empty Ed25519 verification keyring")
	}
	if len(pqKeys) == 0 {
		return errors.New("empty ML-DSA-87 verification keyring")
	}
	if err := ValidateSigContext(wantCtx); err != nil {
		return err
	}
	if len(edSig) != MaxEd25519SigBytes {
		return fmt.Errorf("invalid Ed25519 signature size %d (want %d)", len(edSig), MaxEd25519SigBytes)
	}
	edOK := false
	for _, k := range edKeys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, manifest, edSig) {
			edOK = true
			break
		}
	}
	if !edOK {
		return errors.New("Ed25519 signature did not match any pinned release key")
	}

	pqSig, err := ParseMLDSA87Envelope(pqEnvelope, wantCtx)
	if err != nil {
		return fmt.Errorf("ML-DSA-87 signature invalid: %w", err)
	}
	pqOK := false
	opts := &mldsa.Options{Context: wantCtx}
	for _, k := range pqKeys {
		if k != nil && mldsa.Verify(k, manifest, pqSig, opts) == nil {
			pqOK = true
			break
		}
	}
	if !pqOK {
		return errors.New("ML-DSA-87 signature did not match any pinned release key")
	}
	return nil
}

// PinnedReleaseKeyrings parses and returns the compiled-in production release keyrings.
func PinnedReleaseKeyrings() ([]ed25519.PublicKey, []*mldsa.PublicKey, error) {
	edKeys, err := ParseEd25519PubKeysPEM([]byte(PinnedReleaseEd25519PubKeysPEM))
	if err != nil {
		return nil, nil, fmt.Errorf("pinned Ed25519 release keyring: %w", err)
	}
	pqKeys, err := ParseMLDSA87PubKeysPEM([]byte(PinnedReleaseMLDSA87PubKeysPEM))
	if err != nil {
		return nil, nil, fmt.Errorf("pinned ML-DSA-87 release keyring: %w", err)
	}
	return edKeys, pqKeys, nil
}

// ActiveReleaseKeyrings returns the compiled-in active release keyrings.
// In all production builds (!hogman_e2e_sigkeys) this is identical to PinnedReleaseKeyrings.
func ActiveReleaseKeyrings() ([]ed25519.PublicKey, []*mldsa.PublicKey, error) {
	edPEM, pqPEM, err := activeReleaseKeyringsPEM()
	if err != nil {
		return nil, nil, err
	}
	edKeys, err := ParseEd25519PubKeysPEM(edPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("active Ed25519 release keyring: %w", err)
	}
	pqKeys, err := ParseMLDSA87PubKeysPEM(pqPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("active ML-DSA-87 release keyring: %w", err)
	}
	return edKeys, pqKeys, nil
}
