//! Zero-padding hybrid `X25519 + ML-KEM-768` + `XChaCha20-Poly1305` sealed envelope helper.
//!
//! Used by the Unified PO Box (`pobox`) without baking bucket padding into the primitive
//! itself, keeping Layer-0 structs like `WrappedGmk` compact while enforcing mandatory
//! public-key validation on both seal and open and zeroizing decrypted plaintext on drop.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use super::hybrid_kem::{HybridKemKeyPair, HybridKemPublicKey, hybrid_kem_decap, hybrid_kem_encap};
use super::random_bytes;
use super::types::{GroupId, MlKem768EncapsulationKey, WrapAlg, X25519PublicKey};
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

crate::cbor_map!(
    HybridSealedBox,
    validate = Self::validate,
    max_bytes = MAX_HYBRID_SEALED_BOX_BYTES {
        1 => wrap_alg,
        2 => ct_mlkem,
        3 => eph_x25519_pk,
        4 => nonce,
        5 => ciphertext,
    }
);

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
    let encap = hybrid_kem_encap(recipient_ek)?;

    // Domain-separated full-transcript hybrid KDF
    let key = derive_hybrid_seal_key(
        &encap.ss_mlkem,
        &encap.ss_x25519,
        &encap.ct_mlkem,
        &recipient_ek.ek_mlkem,
        &encap.eph_x25519_pk,
        &recipient_ek.ek_x25519,
        group_id,
        recipient_ek.wrap_alg,
        aad,
    );

    // XChaCha20-Poly1305 AEAD encrypt with random 24-byte CSPRNG nonce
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
        ct_mlkem: encap.ct_mlkem,
        eph_x25519_pk: encap.eph_x25519_pk,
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
    let decap = hybrid_kem_decap(
        recipient_kp,
        sealed.wrap_alg,
        &sealed.ct_mlkem,
        &sealed.eph_x25519_pk,
    )?;

    let key = derive_hybrid_seal_key(
        &decap.ss_mlkem,
        &decap.ss_x25519,
        &sealed.ct_mlkem,
        recipient_kp.mlkem().ek(),
        &sealed.eph_x25519_pk,
        &decap.recipient_ek_x25519,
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
    use crate::cbor::CanonicalCbor;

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
