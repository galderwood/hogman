use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use super::hybrid_kem::{HybridKemKeyPair, HybridKemPublicKey, hybrid_kem_decap, hybrid_kem_encap};
use super::types::{
    Ed25519PublicKey, GroupId, KeyCommit, MlKem768EncapsulationKey, WrapAlg, X25519PublicKey,
    define_secret_bytes,
};
use super::{deserialize_fixed_bytes, random_bytes, serialize_fixed_bytes};
use crate::{
    DagError, ED25519_PK_LEN, GMK_LEN, GROUP_ID_LEN, HYBRID_KEM_DOMAIN, KEY_COMMIT_DOMAIN,
    ML_KEM_768_CT_LEN, Result, WRAPPED_GMK_AAD_DOMAIN, XCHACHA20_NONCE_LEN,
};

/// Length of a `WrappedGmk` AEAD ciphertext (`32 B GMK + 16 B Poly1305 tag`).
pub const WRAPPED_GMK_CT_LEN: usize = GMK_LEN + 16;

define_secret_bytes!(
    /// 32-byte Group Metadata Key (`GMK`), zeroized automatically on drop.
    Gmk,
    GMK_LEN
);

/// Computes `key_commit = BLAKE3("hogman-v2-key-commit" || group_id || owner_epoch_be || gmk_epoch_be || gmk)`.
pub fn compute_key_commit(
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    gmk: &Gmk,
) -> KeyCommit {
    let mut hasher = blake3::Hasher::new();
    hasher.update(KEY_COMMIT_DOMAIN);
    hasher.update(group_id.as_bytes());
    hasher.update(&owner_epoch.to_be_bytes());
    hasher.update(&gmk_epoch.to_be_bytes());
    hasher.update(gmk.as_bytes());
    KeyCommit(*hasher.finalize().as_bytes())
}

/// ~1.16 KB hybrid `X25519 + ML-KEM-768` + `XChaCha20-Poly1305` envelope wrapping a 32-byte `GMK`.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedGmk {
    pub wrap_alg: WrapAlg,
    pub ct_mlkem: [u8; ML_KEM_768_CT_LEN],
    pub eph_x25519_pk: X25519PublicKey,
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    pub ciphertext: [u8; WRAPPED_GMK_CT_LEN],
}

impl fmt::Debug for WrappedGmk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedGmk")
            .field("wrap_alg", &self.wrap_alg)
            .field("eph_x25519_pk", &self.eph_x25519_pk)
            .field("ct_mlkem_len", &self.ct_mlkem.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl Serialize for WrappedGmk {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            wrap_alg: WrapAlg,
            #[serde(serialize_with = "serialize_fixed_bytes")]
            ct_mlkem: &'a [u8; ML_KEM_768_CT_LEN],
            eph_x25519_pk: &'a X25519PublicKey,
            #[serde(serialize_with = "serialize_fixed_bytes")]
            nonce: &'a [u8; XCHACHA20_NONCE_LEN],
            #[serde(serialize_with = "serialize_fixed_bytes")]
            ciphertext: &'a [u8; WRAPPED_GMK_CT_LEN],
        }
        Wire {
            wrap_alg: self.wrap_alg,
            ct_mlkem: &self.ct_mlkem,
            eph_x25519_pk: &self.eph_x25519_pk,
            nonce: &self.nonce,
            ciphertext: &self.ciphertext,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WrappedGmk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            wrap_alg: WrapAlg,
            #[serde(deserialize_with = "deserialize_fixed_bytes")]
            ct_mlkem: [u8; ML_KEM_768_CT_LEN],
            eph_x25519_pk: X25519PublicKey,
            #[serde(deserialize_with = "deserialize_fixed_bytes")]
            nonce: [u8; XCHACHA20_NONCE_LEN],
            #[serde(deserialize_with = "deserialize_fixed_bytes")]
            ciphertext: [u8; WRAPPED_GMK_CT_LEN],
        }
        let w = Wire::deserialize(deserializer)?;
        Ok(Self {
            wrap_alg: w.wrap_alg,
            ct_mlkem: w.ct_mlkem,
            eph_x25519_pk: w.eph_x25519_pk,
            nonce: w.nonce,
            ciphertext: w.ciphertext,
        })
    }
}

crate::cbor_map!(WrappedGmk {
    0 => wrap_alg,
    1 => ct_mlkem,
    2 => eph_x25519_pk,
    3 => nonce,
    4 => ciphertext,
});

/// Full-transcript X-Wing-style hybrid KEM combiner:
/// `BLAKE3("hogman-v2-hybrid-kem" || ss_mlkem || ss_x25519 || ct_mlkem || ek_mlkem || eph_x25519_pk || ek_x25519 || group_id || owner_epoch_be || gmk_epoch_be || wrap_alg_be)`
#[allow(clippy::too_many_arguments)]
fn combine_hybrid_kem(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_mlkem: &[u8; ML_KEM_768_CT_LEN],
    ek_mlkem: &MlKem768EncapsulationKey,
    eph_x25519_pk: &X25519PublicKey,
    ek_x25519: &X25519PublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    wrap_alg: WrapAlg,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(HYBRID_KEM_DOMAIN);
    hasher.update(ss_mlkem);
    hasher.update(ss_x25519);
    hasher.update(ct_mlkem);
    hasher.update(ek_mlkem.as_bytes());
    hasher.update(eph_x25519_pk.as_bytes());
    hasher.update(ek_x25519.as_bytes());
    hasher.update(group_id.as_bytes());
    hasher.update(&owner_epoch.to_be_bytes());
    hasher.update(&gmk_epoch.to_be_bytes());
    hasher.update(&wrap_alg.as_u16().to_be_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(hasher.finalize().as_bytes());
    out
}

fn wrapped_gmk_aad(
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    wrap_alg: WrapAlg,
    target_pubkey: &Ed25519PublicKey,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        WRAPPED_GMK_AAD_DOMAIN.len() + GROUP_ID_LEN + 8 + 8 + 2 + ED25519_PK_LEN,
    );
    aad.extend_from_slice(WRAPPED_GMK_AAD_DOMAIN);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&owner_epoch.to_be_bytes());
    aad.extend_from_slice(&gmk_epoch.to_be_bytes());
    aad.extend_from_slice(&wrap_alg.as_u16().to_be_bytes());
    aad.extend_from_slice(target_pubkey.as_bytes());
    aad
}

/// Wraps a 32-byte `GMK` for `recipient_ek` using hybrid `X25519 + ML-KEM-768`
/// and `XChaCha20-Poly1305` with full-transcript combiner and full AAD.
pub fn wrap_gmk(
    gmk: &Gmk,
    recipient_ek: &HybridKemPublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    target_pubkey: &Ed25519PublicKey,
) -> Result<WrappedGmk> {
    let encap = hybrid_kem_encap(recipient_ek)?;

    // Full-transcript hybrid KEM combiner -> 32-byte KEK
    let kek = combine_hybrid_kem(
        &encap.ss_mlkem,
        &encap.ss_x25519,
        &encap.ct_mlkem,
        &recipient_ek.ek_mlkem,
        &encap.eph_x25519_pk,
        &recipient_ek.ek_x25519,
        group_id,
        owner_epoch,
        gmk_epoch,
        recipient_ek.wrap_alg,
    );

    // XChaCha20-Poly1305 AEAD wrap with random 192-bit nonce and full AAD
    let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes()?;
    let aad = wrapped_gmk_aad(
        group_id,
        owner_epoch,
        gmk_epoch,
        recipient_ek.wrap_alg,
        target_pubkey,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(kek.as_ref())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let ct_vec = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: gmk.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 wrap encryption failed".to_owned()))?;
    let ciphertext: [u8; WRAPPED_GMK_CT_LEN] = ct_vec
        .try_into()
        .map_err(|_| DagError::Crypto("unexpected WrappedGmk ciphertext length".to_owned()))?;

    Ok(WrappedGmk {
        wrap_alg: recipient_ek.wrap_alg,
        ct_mlkem: encap.ct_mlkem,
        eph_x25519_pk: encap.eph_x25519_pk,
        nonce,
        ciphertext,
    })
}

/// Unwraps a [`WrappedGmk`] envelope using `recipient_kp` and fails closed unless
/// AEAD authentication succeeds AND `compute_key_commit(...) == expected_key_commit`.
pub fn unwrap_gmk(
    wrapped: &WrappedGmk,
    recipient_kp: &HybridKemKeyPair,
    group_id: &GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    target_pubkey: &Ed25519PublicKey,
    expected_key_commit: &KeyCommit,
) -> Result<Gmk> {
    let decap = hybrid_kem_decap(
        recipient_kp,
        wrapped.wrap_alg,
        &wrapped.ct_mlkem,
        &wrapped.eph_x25519_pk,
    )?;

    let kek = combine_hybrid_kem(
        &decap.ss_mlkem,
        &decap.ss_x25519,
        &wrapped.ct_mlkem,
        recipient_kp.mlkem().ek(),
        &wrapped.eph_x25519_pk,
        &decap.recipient_ek_x25519,
        group_id,
        owner_epoch,
        gmk_epoch,
        wrapped.wrap_alg,
    );

    let aad = wrapped_gmk_aad(
        group_id,
        owner_epoch,
        gmk_epoch,
        wrapped.wrap_alg,
        target_pubkey,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(kek.as_ref())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(wrapped.nonce),
                Payload {
                    msg: &wrapped.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| DagError::Crypto("WrappedGmk AEAD decryption failed".to_owned()))?,
    );

    let mut gmk_arr = [0u8; GMK_LEN];
    if pt.len() != GMK_LEN {
        return Err(DagError::Crypto(
            "unwrapped GMK has unexpected length".to_owned(),
        ));
    }
    gmk_arr.copy_from_slice(&pt);
    let gmk = Gmk::from_bytes(gmk_arr);
    gmk_arr.zeroize();

    let actual_commit = compute_key_commit(group_id, owner_epoch, gmk_epoch, &gmk);
    if !actual_commit.ct_eq(expected_key_commit) {
        return Err(DagError::Crypto(
            "unwrapped GMK failed key_commit verification (split-key or corrupted wrap)".to_owned(),
        ));
    }

    Ok(gmk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ML_KEM_768_EK_LEN, X25519_KEY_LEN};

    #[test]
    fn combine_hybrid_kem_known_answer_vector() {
        let ss_mlkem = [0x11u8; 32];
        let ss_x25519 = [0x22u8; 32];
        let ct_mlkem = [0x33u8; ML_KEM_768_CT_LEN];
        let ek_mlkem = MlKem768EncapsulationKey([0x44u8; ML_KEM_768_EK_LEN]);
        let eph_x25519_pk = X25519PublicKey([0x55u8; X25519_KEY_LEN]);
        let ek_x25519 = X25519PublicKey([0x66u8; X25519_KEY_LEN]);
        let group_id = GroupId([0x77u8; GROUP_ID_LEN]);
        let owner_epoch = 0x0102_0304_0506_0708u64;
        let gmk_epoch = 0x090A_0B0C_0D0E_0F10u64;
        let wrap_alg = WrapAlg::X25519MlKem768;

        let derived = combine_hybrid_kem(
            &ss_mlkem,
            &ss_x25519,
            &ct_mlkem,
            &ek_mlkem,
            &eph_x25519_pk,
            &ek_x25519,
            &group_id,
            owner_epoch,
            gmk_epoch,
            wrap_alg,
        );

        let expected_hex = "bea274e5f99720abf4ab38d89ff945cca90887b39361cce3ddc2e7be8a5c75c2";
        assert_eq!(hex::encode(derived.as_ref()), expected_hex);
    }
}
