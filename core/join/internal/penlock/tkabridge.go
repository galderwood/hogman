package penlock

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"

	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/tkatype"
)

const nlPrivTextPrefix = "nlpriv:"

// NodePublicBytes returns the raw 32-byte Curve25519 public key for k without
// calling the deprecated key.NodePublic.Raw32 method (SA1019).
func NodePublicBytes(k key.NodePublic) (out [PubKeySize]byte) {
	if k.IsZero() {
		return out
	}
	copy(out[:], k.AppendTo(nil))
	return out
}

// TLPrivateToEd25519 losslessly extracts the raw 64-byte ed25519.PrivateKey
// from a Tailscale key.TLPrivate using only its public TextMarshaler ("nlpriv:<hex>").
func TLPrivateToEd25519(k key.TLPrivate) (ed25519.PrivateKey, error) {
	if k.IsZero() {
		return nil, errors.New("penlock: zero TLPrivate")
	}
	text, err := k.MarshalText()
	if err != nil {
		return nil, fmt.Errorf("penlock: marshal TLPrivate: %w", err)
	}
	defer clear(text)

	hexBytes, ok := bytes.CutPrefix(text, []byte(nlPrivTextPrefix))
	if !ok {
		return nil, errors.New("penlock: unexpected TLPrivate text prefix")
	}
	if len(hexBytes) != hex.EncodedLen(ed25519.PrivateKeySize) {
		return nil, fmt.Errorf("penlock: unexpected TLPrivate hex length %d", len(hexBytes))
	}
	raw := make([]byte, ed25519.PrivateKeySize)
	n, err := hex.Decode(raw, hexBytes)
	if err != nil {
		clear(raw)
		return nil, fmt.Errorf("penlock: decode TLPrivate hex: %w", err)
	}
	if n != ed25519.PrivateKeySize {
		clear(raw)
		return nil, fmt.Errorf("penlock: unexpected TLPrivate key length %d", n)
	}
	return ed25519.PrivateKey(raw), nil
}

// Ed25519ToTLPrivate constructs a Tailscale key.TLPrivate from a standard
// 64-byte ed25519.PrivateKey using only its public TextUnmarshaler ("nlpriv:<hex>").
func Ed25519ToTLPrivate(priv ed25519.PrivateKey) (key.TLPrivate, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return key.TLPrivate{}, fmt.Errorf("penlock: invalid ed25519 private key length %d", len(priv))
	}
	// Verify internal seed/public consistency before converting.
	derived := ed25519.NewKeyFromSeed(priv.Seed())
	defer clear(derived)
	if !bytes.Equal(priv[ed25519.SeedSize:], derived[ed25519.SeedSize:]) {
		return key.TLPrivate{}, errors.New("penlock: inconsistent ed25519 private key seed and public half")
	}

	buf := make([]byte, len(nlPrivTextPrefix)+hex.EncodedLen(len(priv)))
	copy(buf, nlPrivTextPrefix)
	hex.Encode(buf[len(nlPrivTextPrefix):], priv)
	defer clear(buf)

	var out key.TLPrivate
	if err := out.UnmarshalText(buf); err != nil {
		return key.TLPrivate{}, fmt.Errorf("penlock: unmarshal TLPrivate: %w", err)
	}
	return out, nil
}

// KeyIDFromEd25519Public derives the 32-byte TKA KeyID corresponding to an
// Ed25519 public key (byte-for-byte identical to the raw 32-byte Key25519 public key).
func KeyIDFromEd25519Public(pub ed25519.PublicKey) ([PubKeySize]byte, tkatype.KeyID, error) {
	if len(pub) != ed25519.PublicKeySize {
		return [PubKeySize]byte{}, nil, fmt.Errorf("penlock: invalid ed25519 public key length %d", len(pub))
	}
	k := tka.Key{
		Kind:   tka.Key25519,
		Public: bytes.Clone(pub),
	}
	id, err := k.ID()
	if err != nil {
		return [PubKeySize]byte{}, nil, fmt.Errorf("penlock: derive TKA key ID: %w", err)
	}
	if len(id) != PubKeySize {
		return [PubKeySize]byte{}, nil, fmt.Errorf("penlock: unexpected TKA key ID length %d", len(id))
	}
	var arr [PubKeySize]byte
	copy(arr[:], id)
	return arr, id, nil
}

// SignNodeKeySignature signs a direct Layer 1 tka.SigDirect NodeKeySignature
// authorizing nodePub under signer. wrappingPub may be nil or a 32-byte Ed25519
// public key permitted to sign future SigRotation updates for this node.
func SignNodeKeySignature(signer key.TLPrivate, nodePub key.NodePublic, wrappingPub ed25519.PublicKey) (tka.NodeKeySignature, tkatype.MarshaledSignature, error) {
	if signer.IsZero() {
		return tka.NodeKeySignature{}, nil, errors.New("penlock: zero TLPrivate signer")
	}
	if nodePub.IsZero() {
		return tka.NodeKeySignature{}, nil, errors.New("penlock: zero NodePublic")
	}
	if len(wrappingPub) != 0 && len(wrappingPub) != ed25519.PublicKeySize {
		return tka.NodeKeySignature{}, nil, fmt.Errorf("penlock: invalid wrapping public key length %d", len(wrappingPub))
	}
	nodeBytes, err := nodePub.MarshalBinary()
	if err != nil {
		return tka.NodeKeySignature{}, nil, fmt.Errorf("penlock: marshal NodePublic: %w", err)
	}
	nks := tka.NodeKeySignature{
		SigKind:        tka.SigDirect,
		Pubkey:         nodeBytes,
		KeyID:          bytes.Clone(signer.KeyID()),
		WrappingPubkey: bytes.Clone(wrappingPub),
	}
	sig, err := signer.SignNKS(nks.SigHash())
	if err != nil {
		return tka.NodeKeySignature{}, nil, fmt.Errorf("penlock: sign SigDirect NKS: %w", err)
	}
	nks.Signature = sig
	return nks, nks.Serialize(), nil
}

// SignCredentialNKS signs a Layer 1 tka.SigCredential NodeKeySignature
// delegating node-signing capability (zero AUM voting power) to wrappingPub
// directly via signer.SignNKS.
func SignCredentialNKS(signer key.TLPrivate, wrappingPub ed25519.PublicKey) (tka.NodeKeySignature, tkatype.MarshaledSignature, error) {
	if signer.IsZero() {
		return tka.NodeKeySignature{}, nil, errors.New("penlock: zero TLPrivate signer")
	}
	if len(wrappingPub) != ed25519.PublicKeySize {
		return tka.NodeKeySignature{}, nil, fmt.Errorf("penlock: invalid wrapping public key length %d", len(wrappingPub))
	}
	nks := tka.NodeKeySignature{
		SigKind:        tka.SigCredential,
		KeyID:          bytes.Clone(signer.KeyID()),
		WrappingPubkey: bytes.Clone(wrappingPub),
	}
	sig, err := signer.SignNKS(nks.SigHash())
	if err != nil {
		return tka.NodeKeySignature{}, nil, fmt.Errorf("penlock: sign SigCredential NKS: %w", err)
	}
	nks.Signature = sig
	return nks, nks.Serialize(), nil
}

// SignRotationNKS signs a Layer 1 tka.SigRotation NodeKeySignature authorizing
// nodePub using memberPriv whose public half matches nested.WrappingPubkey.
func SignRotationNKS(memberPriv ed25519.PrivateKey, nodePub key.NodePublic, nested tka.NodeKeySignature, nextWrappingPub ed25519.PublicKey) (tka.NodeKeySignature, tkatype.MarshaledSignature, error) {
	if len(memberPriv) != ed25519.PrivateKeySize {
		return tka.NodeKeySignature{}, nil, fmt.Errorf("penlock: invalid ed25519 private key length %d", len(memberPriv))
	}
	if nodePub.IsZero() {
		return tka.NodeKeySignature{}, nil, errors.New("penlock: zero NodePublic")
	}
	if len(nextWrappingPub) != 0 && len(nextWrappingPub) != ed25519.PublicKeySize {
		return tka.NodeKeySignature{}, nil, fmt.Errorf("penlock: invalid next wrapping public key length %d", len(nextWrappingPub))
	}
	expectedPub, ok := nested.UnverifiedWrappingPublic()
	if !ok || !bytes.Equal(expectedPub, memberPriv.Public().(ed25519.PublicKey)) {
		return tka.NodeKeySignature{}, nil, errors.New("penlock: memberPriv does not match nested WrappingPubkey")
	}
	nodeBytes, err := nodePub.MarshalBinary()
	if err != nil {
		return tka.NodeKeySignature{}, nil, fmt.Errorf("penlock: marshal NodePublic: %w", err)
	}
	nestedCopy := nested.Clone()
	nks := tka.NodeKeySignature{
		SigKind:        tka.SigRotation,
		Pubkey:         nodeBytes,
		Nested:         nestedCopy,
		WrappingPubkey: bytes.Clone(nextWrappingPub),
	}
	sigHash := nks.SigHash()
	nks.Signature = ed25519.Sign(memberPriv, sigHash[:])
	return nks, nks.Serialize(), nil
}
