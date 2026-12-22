//! Zero-padding hybrid `X25519 + ML-KEM-768` + `XChaCha20-Poly1305` sealed envelope helper.
//!
//! Used by the Unified PO Box (`pobox`) without baking bucket padding into the primitive
//! itself, keeping Layer-0 structs like `WrappedGmk` compact while enforcing mandatory
//! public-key validation on both seal and open and zeroizing decrypted plaintext on drop.

use std::fmt;

use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::hybrid_kem::{HybridKemKeyPair, HybridKemPublicKey};
use super::random_bytes;
use super::types::{GroupId, MlKem768EncapsulationKey, WrapAlg, X25519PublicKey};
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_u16,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys, expect_bytes,
    expect_fixed_bytes, expect_u16,
};
use crate::{
    DagError, GROUP_ID_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN, Result, X25519_KEY_LEN,
    XCHACHA20_NONCE_LEN,
};

/// Domain separator for hashing caller-supplied AAD into the hybrid seal KDF transcript.
pub const HYBRID_SEAL_AAD_HASH_DOMAIN: &[u8] = b"hogman-hybrid-seal-aad-hash-v1";

/// BLAKE3 `derive_key` context string for hybrid `X25519 + ML-KEM-768` sealing.
pub const HYBRID_SEAL_KDF_CONTEXT: &str = "hogman-hybrid-seal-v1";

/// Poly1305 authentication tag length appended by `XChaCha20-Poly1305`.
pub const AEAD_TAG_LEN: usize = 16;

/// Hard upper bound on serialized `HybridSealedBox` canonical CBOR bytes (56 KiB).
pub const MAX_HYBRID_SEALED_BOX_BYTES: usize = 56 * 1024;

/// Hybrid post-quantum sealed box (`X25519 + ML-KEM-768` + `XChaCha20-Poly1305`).
///
/// The caller owns any plaintext padding (for example `POBOX_PAD_BUCKETS` via `padding.rs`)
/// and supplies domain-separated `aad` binding lane, scope, and identities.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridSealedBox {
    pub wrap_alg: WrapAlg,
    pub ct_mlkem: [u8; ML_KEM_768_CT_LEN],
    pub eph_x25519_pk: X25519PublicKey,
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl HybridSealedBox {
    /// Validates `wrap_alg`, `eph_x25519_pk`, and ciphertext length bounds.
    pub fn validate(&self) -> Result<()> {
        if !self.wrap_alg.is_implemented_v2_0() {
            return Err(DagError::AlgFloorViolation(format!(
                "unimplemented HybridSealedBox wrap_alg {:?}",
                self.wrap_alg
            )));
        }
        self.eph_x25519_pk.validate()?;
        if self.ciphertext.len() < AEAD_TAG_LEN {
            return Err(DagError::Crypto(format!(
                "HybridSealedBox ciphertext too short ({} bytes, minimum {AEAD_TAG_LEN})",
                self.ciphertext.len()
            )));
        }
        if self.ciphertext.len() > MAX_HYBRID_SEALED_BOX_BYTES {
            return Err(DagError::Crypto(format!(
                "HybridSealedBox ciphertext too large ({} bytes, maximum {MAX_HYBRID_SEALED_BOX_BYTES})",
                self.ciphertext.len()
            )));
        }
        Ok(())
    }
}

impl fmt::Debug for HybridSealedBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSealedBox")
            .field("wrap_alg", &self.wrap_alg)
            .field("eph_x25519_pk", &self.eph_x25519_pk)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl CanonicalCbor for HybridSealedBox {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate()?;
        let mut map = CborMapBuilder::new();
        map.insert(1, cbor_u16(self.wrap_alg.as_u16()))
            .insert(2, cbor_bytes(self.ct_mlkem.as_slice()))
            .insert(3, cbor_bytes(self.eph_x25519_pk.as_bytes().as_slice()))
            .insert(4, cbor_bytes(self.nonce.as_slice()))
            .insert(5, cbor_bytes(self.ciphertext.as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let wrap_alg = WrapAlg::from_u16(expect_u16(r.take_required(1)?)?)?;
        let ct_mlkem = expect_fixed_bytes::<ML_KEM_768_CT_LEN>(r.take_required(2)?)?;
        let eph_x25519_pk =
            X25519PublicKey(expect_fixed_bytes::<X25519_KEY_LEN>(r.take_required(3)?)?);
        let nonce = expect_fixed_bytes::<XCHACHA20_NONCE_LEN>(r.take_required(4)?)?;
        let ciphertext = expect_bytes(r.take_required(5)?)?.to_vec();
        r.finish()?;
        let sealed = Self {
            wrap_alg,
            ct_mlkem,
            eph_x25519_pk,
            nonce,
            ciphertext,
        };
        sealed.validate()?;
        Ok(sealed)
    }

    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let value = self.to_cbor_value()?;
        let bytes = encode_canonical_value_int_keys(&value)?;
        if bytes.len() > MAX_HYBRID_SEALED_BOX_BYTES {
            return Err(DagError::CanonicalCbor(format!(
                "HybridSealedBox ({} bytes) exceeds maximum {MAX_HYBRID_SEALED_BOX_BYTES}",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_HYBRID_SEALED_BOX_BYTES {
            return Err(DagError::CanonicalCbor(format!(
                "HybridSealedBox ({} bytes) exceeds maximum {MAX_HYBRID_SEALED_BOX_BYTES}",
                bytes.len()
            )));
        }
        let value = decode_canonical_value_int_keys(bytes)?;
        Self::from_cbor_value(&value)
    }
}

fn hash_aad(aad: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(HYBRID_SEAL_AAD_HASH_DOMAIN);
    hasher.update(aad);
    *hasher.finalize().as_bytes()
}

#[allow(clippy::too_many_arguments)]
fn derive_hybrid_seal_key(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_mlkem: &[u8; ML_KEM_768_CT_LEN],
    ek_mlkem: &MlKem768EncapsulationKey,
    eph_x25519_pk: &X25519PublicKey,
    ek_x25519: &X25519PublicKey,
    group_id: &GroupId,
    wrap_alg: WrapAlg,
    aad: &[u8],
) -> Zeroizing<[u8; 32]> {
    let aad_hash = hash_aad(aad);
    let capacity = 32
        + 32
        + ML_KEM_768_CT_LEN
        + ML_KEM_768_EK_LEN
        + X25519_KEY_LEN
        + X25519_KEY_LEN
        + GROUP_ID_LEN
        + 2
        + 32;
    let mut kdf_input = Zeroizing::new(Vec::with_capacity(capacity));
    kdf_input.extend_from_slice(ss_mlkem);
    kdf_input.extend_from_slice(ss_x25519);
    kdf_input.extend_from_slice(ct_mlkem);
    kdf_input.extend_from_slice(ek_mlkem.as_bytes());
    kdf_input.extend_from_slice(eph_x25519_pk.as_bytes());
    kdf_input.extend_from_slice(ek_x25519.as_bytes());
    kdf_input.extend_from_slice(group_id.as_bytes());
    kdf_input.extend_from_slice(&wrap_alg.as_u16().to_be_bytes());
    kdf_input.extend_from_slice(&aad_hash);
    debug_assert_eq!(kdf_input.len(), capacity);

    Zeroizing::new(blake3::derive_key(HYBRID_SEAL_KDF_CONTEXT, &kdf_input))
}

/// Seals `plaintext` for `recipient_ek` using hybrid `X25519 + ML-KEM-768` and
/// `XChaCha20-Poly1305` with a fresh 24-byte CSPRNG nonce.
///
/// Validates `recipient_ek` (implemented `wrap_alg`, X25519 small-order, and FIPS 203
/// ML-KEM modulus) before encapsulation so a malicious key cannot downgrade the hybrid.
pub(crate) fn seal_hybrid_raw(
    recipient_ek: &HybridKemPublicKey,
    group_id: &GroupId,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<HybridSealedBox> {
    if !recipient_ek.wrap_alg.is_implemented_v2_0() {
        return Err(DagError::AlgFloorViolation(format!(
            "unimplemented recipient wrap_alg {:?}",
            recipient_ek.wrap_alg
        )));
    }
    recipient_ek.validate()?;

    // 1. ML-KEM-768 encapsulation
    let mlkem_ek = EncapsulationKey::new(&ML_KEM_768, recipient_ek.ek_mlkem.as_bytes())
        .map_err(|_| DagError::InvalidKey("invalid ML-KEM-768 encapsulation key".to_owned()))?;
    let (ct_raw, ss_mlkem_raw) = mlkem_ek
        .encapsulate()
        .map_err(|_| DagError::Crypto("ML-KEM-768 encapsulation failed".to_owned()))?;
    let ct_mlkem: [u8; ML_KEM_768_CT_LEN] = ct_raw
        .as_ref()
        .try_into()
        .map_err(|_| DagError::Crypto("unexpected ML-KEM-768 ciphertext length".to_owned()))?;
    let mut ss_mlkem = Zeroizing::new([0u8; 32]);
    if ss_mlkem_raw.as_ref().len() != 32 {
        return Err(DagError::Crypto(
            "unexpected ML-KEM-768 shared secret length".to_owned(),
        ));
    }
    ss_mlkem.copy_from_slice(ss_mlkem_raw.as_ref());

    // 2. Ephemeral X25519 agreement
    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| DagError::Crypto("ephemeral X25519 keygen failed".to_owned()))?;
    let eph_pub_raw = eph_priv
        .compute_public_key()
        .map_err(|_| DagError::Crypto("ephemeral X25519 pubkey failed".to_owned()))?;
    let eph_x25519_pk = X25519PublicKey::from_slice(eph_pub_raw.as_ref())?;
    let ss_x25519: Zeroizing<[u8; 32]> = agreement::agree_ephemeral(
        eph_priv,
        UnparsedPublicKey::new(&X25519, recipient_ek.ek_x25519.as_bytes()),
        DagError::Crypto("ephemeral X25519 agreement failed".to_owned()),
        |secret| {
            let mut out = Zeroizing::new([0u8; 32]);
            if secret.len() != 32 {
                return Err(DagError::Crypto(
                    "unexpected X25519 shared secret length".to_owned(),
                ));
            }
            out.copy_from_slice(secret);
            if bool::from(out.ct_eq(&[0u8; 32])) {
                return Err(DagError::InvalidKey(
                    "all-zero X25519 shared secret rejected".to_owned(),
                ));
            }
            Ok(out)
        },
    )?;

    // 3. Domain-separated full-transcript hybrid KDF
    let key = derive_hybrid_seal_key(
        &ss_mlkem,
        &ss_x25519,
        &ct_mlkem,
        &recipient_ek.ek_mlkem,
        &eph_x25519_pk,
        &recipient_ek.ek_x25519,
        group_id,
        recipient_ek.wrap_alg,
        aad,
    );

    // 4. XChaCha20-Poly1305 AEAD encrypt with random 24-byte CSPRNG nonce
    let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes()?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 seal failed".to_owned()))?;

    let sealed = HybridSealedBox {
        wrap_alg: recipient_ek.wrap_alg,
        ct_mlkem,
        eph_x25519_pk,
        nonce,
        ciphertext,
    };
    sealed.validate()?;
    Ok(sealed)
}

/// Opens a [`HybridSealedBox`] using `recipient_kp` and caller-supplied `aad`,
/// returning zeroized plaintext on drop.
///
/// Fails closed on unimplemented `wrap_alg`, `wrap_alg` mismatch, small-order
/// `eph_x25519_pk`, out-of-bounds ciphertext, or AEAD tag mismatch.
pub(crate) fn open_hybrid_raw(
    recipient_kp: &HybridKemKeyPair,
    group_id: &GroupId,
    aad: &[u8],
    sealed: &HybridSealedBox,
) -> Result<Zeroizing<Vec<u8>>> {
    if !recipient_kp.wrap_alg().is_implemented_v2_0() {
        return Err(DagError::AlgFloorViolation(format!(
            "unimplemented recipient keypair wrap_alg {:?}",
            recipient_kp.wrap_alg()
        )));
    }
    sealed.validate()?;
    if sealed.wrap_alg != recipient_kp.wrap_alg() {
        return Err(DagError::Crypto(format!(
            "wrap_alg mismatch: box has {:?}, keypair has {:?}",
            sealed.wrap_alg,
            recipient_kp.wrap_alg()
        )));
    }

    let ek_x25519 = recipient_kp.x25519_secret().public_key()?;
    let ss_mlkem = recipient_kp.mlkem().decapsulate(&sealed.ct_mlkem)?;
    let ss_x25519 = recipient_kp.x25519_secret().agree(&sealed.eph_x25519_pk)?;

    let key = derive_hybrid_seal_key(
        &ss_mlkem,
        &ss_x25519,
        &sealed.ct_mlkem,
        recipient_kp.mlkem().ek(),
        &sealed.eph_x25519_pk,
        &ek_x25519,
        group_id,
        sealed.wrap_alg,
        aad,
    );

    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let pt = cipher
        .decrypt(
            &XNonce::from(sealed.nonce),
            Payload {
                msg: &sealed.ciphertext,
                aad,
            },
        )
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 open failed".to_owned()))?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_seal_roundtrip_and_adversarial_failures() {
        let kp = HybridKemKeyPair::generate().unwrap();
        let ek = kp.public_key().unwrap();
        let other_kp = HybridKemKeyPair::generate().unwrap();
        let group_id = GroupId([0xAA; 32]);
        let other_group = GroupId([0xBB; 32]);
        let aad = b"test-aad-v1";
        let pt = b"hello post-quantum hybrid seal";

        let sealed = seal_hybrid_raw(&ek, &group_id, aad, pt).unwrap();
        let cbor = sealed.to_canonical_cbor().unwrap();
        let decoded = HybridSealedBox::from_canonical_cbor(&cbor).unwrap();
        assert_eq!(
            open_hybrid_raw(&kp, &group_id, aad, &decoded)
                .unwrap()
                .as_slice(),
            pt
        );

        // Wrong keypair, wrong group_id, wrong AAD, tampered ciphertext must all fail closed.
        assert!(open_hybrid_raw(&other_kp, &group_id, aad, &decoded).is_err());
        assert!(open_hybrid_raw(&kp, &other_group, aad, &decoded).is_err());
        assert!(open_hybrid_raw(&kp, &group_id, b"other-aad", &decoded).is_err());

        let mut tampered = decoded.clone();
        tampered.ciphertext[0] ^= 0x01;
        assert!(open_hybrid_raw(&kp, &group_id, aad, &tampered).is_err());

        // Small-order X25519 ephemeral public key must fail closed on open.
        let mut small_order = decoded.clone();
        small_order.eph_x25519_pk = X25519PublicKey([0u8; 32]);
        assert!(open_hybrid_raw(&kp, &group_id, aad, &small_order).is_err());

        // Small-order X25519 recipient public key (order 2 point [1, 0, ...]) must fail closed on seal.
        let mut bad_ek = ek.clone();
        let mut order2 = [0u8; 32];
        order2[0] = 1;
        bad_ek.ek_x25519 = X25519PublicKey(order2);
        assert!(seal_hybrid_raw(&bad_ek, &group_id, aad, pt).is_err());

        // Unimplemented reserved WrapAlg tier must fail closed on seal and decode.
        let mut reserved_ek = ek;
        reserved_ek.wrap_alg = WrapAlg::ReservedHybridTier2;
        assert!(seal_hybrid_raw(&reserved_ek, &group_id, aad, pt).is_err());

        let mut reserved_box = decoded.clone();
        reserved_box.wrap_alg = WrapAlg::ReservedHybridTier2;
        assert!(reserved_box.validate().is_err());

        // Undersized ciphertext (< 16 B Poly1305 tag) must fail closed on encode/decode.
        let mut short_ct = decoded;
        short_ct.ciphertext.truncate(15);
        assert!(short_ct.to_canonical_cbor().is_err());
    }
}
