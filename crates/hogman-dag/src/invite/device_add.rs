//! Member-initiated `device add` hybrid KEM envelope (`SealedDeviceAddEnvelope`, `#4664`, `#4665`).
//!
//! Allows an active pen member's existing device to initiate adding a second personal device
//! by sealing ONLY `(bind_key, invite_meta_key)` to the Pen Owner's Layer-0-committed
//! `owner_ek` (`X25519 + ML-KEM-768` + `XChaCha20-Poly1305`), while keeping `InviteSecret`
//! and `submit_token` strictly off the registry so even a full leak of `(bind_key, invite_meta_key)`
//! cannot forge a Step-2 join submission or sign `AddDevice` without `sk_owner`.

use std::fmt;

use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{InviteId, serde_fixed};
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_u16, cbor_u64,
    expect_fixed_bytes, expect_i64, expect_u16, expect_u64,
};
use crate::crypto::{
    Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, GroupId, HybridKemKeyPair,
    HybridKemPublicKey, MlKem768EncapsulationKey, WrapAlg, X25519PublicKey, compute_owner_ek_hash,
    random_bytes,
};
use crate::{
    DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, INVITE_ID_LEN, ML_KEM_768_CT_LEN,
    Result, X25519_KEY_LEN, XCHACHA20_NONCE_LEN,
};

/// Wire version of [`SealedDeviceAddEnvelope`].
pub const DEVICE_ADD_ENVELOPE_VERSION_V1: u8 = 1;

/// Domain separator for the hybrid KEM KDF in [`SealedDeviceAddEnvelope`].
pub const DEVICE_ADD_KEM_DOMAIN: &[u8] = b"hogman-v2-device-add-kem";

/// Domain separator for the `XChaCha20-Poly1305` AEAD AAD in [`SealedDeviceAddEnvelope`].
pub const DEVICE_ADD_AAD_DOMAIN: &[u8] = b"hogman-v2-device-add-aad";

/// Domain separator for the requester's Ed25519 signature over [`SealedDeviceAddEnvelope`].
pub const DEVICE_ADD_ENVELOPE_SIG_DOMAIN: &[u8] = b"hogman-v2-device-add-envelope-sig";

/// Plaintext byte length of [`DeviceAddOwnerSecrets`] (`bind_key` 32 B + `invite_meta_key` 32 B).
pub const DEVICE_ADD_SECRETS_LEN: usize = 64;

/// AEAD ciphertext length of [`SealedDeviceAddEnvelope`] (`64 B secrets + 16 B Poly1305 tag`).
pub const DEVICE_ADD_CT_LEN: usize = DEVICE_ADD_SECRETS_LEN + 16;

/// Owner-scoped secrets sealed inside [`SealedDeviceAddEnvelope`] so the Pen Owner can verify
/// `bind_mac` and decrypt `InviteSubmissionMeta` without ever receiving `InviteSecret` or
/// `submit_token` over the registry.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeviceAddOwnerSecrets {
    pub bind_key: [u8; 32],
    pub invite_meta_key: [u8; 32],
}

impl fmt::Debug for DeviceAddOwnerSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAddOwnerSecrets")
            .finish_non_exhaustive()
    }
}

impl PartialEq for DeviceAddOwnerSecrets {
    fn eq(&self, other: &Self) -> bool {
        bool::from(
            self.bind_key.ct_eq(&other.bind_key)
                & self.invite_meta_key.ct_eq(&other.invite_meta_key),
        )
    }
}

impl Eq for DeviceAddOwnerSecrets {}

/// Hybrid `X25519 + ML-KEM-768` + `XChaCha20-Poly1305` envelope signed by an active member
/// device (`requester_device_pubkey`) sealing [`DeviceAddOwnerSecrets`] to the Pen Owner's
/// Layer-0-committed `owner_ek`.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedDeviceAddEnvelope {
    pub version: u8,
    pub group_id: GroupId,
    pub owner_epoch: u64,
    pub owner_ek_hash: [u8; 32],
    pub invite_id: InviteId,
    pub requester_device_pubkey: Ed25519PublicKey,
    pub expires_at_unix: i64,
    pub wrap_alg: WrapAlg,
    pub ct_mlkem: [u8; ML_KEM_768_CT_LEN],
    pub eph_x25519_pk: X25519PublicKey,
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    pub ciphertext: [u8; DEVICE_ADD_CT_LEN],
    pub requester_sig: Ed25519Signature,
}

impl fmt::Debug for SealedDeviceAddEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedDeviceAddEnvelope")
            .field("version", &self.version)
            .field("group_id", &self.group_id)
            .field("owner_epoch", &self.owner_epoch)
            .field("owner_ek_hash", &hex::encode(self.owner_ek_hash))
            .field("invite_id", &self.invite_id)
            .field("requester_device_pubkey", &self.requester_device_pubkey)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("wrap_alg", &self.wrap_alg)
            .field("eph_x25519_pk", &self.eph_x25519_pk)
            .finish_non_exhaustive()
    }
}

impl Serialize for SealedDeviceAddEnvelope {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            version: u8,
            group_id: &'a GroupId,
            owner_epoch: u64,
            #[serde(serialize_with = "serde_fixed::serialize")]
            owner_ek_hash: &'a [u8; 32],
            invite_id: &'a InviteId,
            requester_device_pubkey: &'a Ed25519PublicKey,
            expires_at_unix: i64,
            wrap_alg: WrapAlg,
            #[serde(serialize_with = "serde_fixed::serialize")]
            ct_mlkem: &'a [u8; ML_KEM_768_CT_LEN],
            eph_x25519_pk: &'a X25519PublicKey,
            #[serde(serialize_with = "serde_fixed::serialize")]
            nonce: &'a [u8; XCHACHA20_NONCE_LEN],
            #[serde(serialize_with = "serde_fixed::serialize")]
            ciphertext: &'a [u8; DEVICE_ADD_CT_LEN],
            requester_sig: &'a Ed25519Signature,
        }
        Wire {
            version: self.version,
            group_id: &self.group_id,
            owner_epoch: self.owner_epoch,
            owner_ek_hash: &self.owner_ek_hash,
            invite_id: &self.invite_id,
            requester_device_pubkey: &self.requester_device_pubkey,
            expires_at_unix: self.expires_at_unix,
            wrap_alg: self.wrap_alg,
            ct_mlkem: &self.ct_mlkem,
            eph_x25519_pk: &self.eph_x25519_pk,
            nonce: &self.nonce,
            ciphertext: &self.ciphertext,
            requester_sig: &self.requester_sig,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SealedDeviceAddEnvelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            version: u8,
            group_id: GroupId,
            owner_epoch: u64,
            #[serde(deserialize_with = "serde_fixed::deserialize")]
            owner_ek_hash: [u8; 32],
            invite_id: InviteId,
            requester_device_pubkey: Ed25519PublicKey,
            expires_at_unix: i64,
            wrap_alg: WrapAlg,
            #[serde(deserialize_with = "serde_fixed::deserialize")]
            ct_mlkem: [u8; ML_KEM_768_CT_LEN],
            eph_x25519_pk: X25519PublicKey,
            #[serde(deserialize_with = "serde_fixed::deserialize")]
            nonce: [u8; XCHACHA20_NONCE_LEN],
            #[serde(deserialize_with = "serde_fixed::deserialize")]
            ciphertext: [u8; DEVICE_ADD_CT_LEN],
            requester_sig: Ed25519Signature,
        }
        let w = Wire::deserialize(deserializer)?;
        let env = Self {
            version: w.version,
            group_id: w.group_id,
            owner_epoch: w.owner_epoch,
            owner_ek_hash: w.owner_ek_hash,
            invite_id: w.invite_id,
            requester_device_pubkey: w.requester_device_pubkey,
            expires_at_unix: w.expires_at_unix,
            wrap_alg: w.wrap_alg,
            ct_mlkem: w.ct_mlkem,
            eph_x25519_pk: w.eph_x25519_pk,
            nonce: w.nonce,
            ciphertext: w.ciphertext,
            requester_sig: w.requester_sig,
        };
        env.validate_envelope_shape()
            .map_err(serde::de::Error::custom)?;
        Ok(env)
    }
}

#[allow(clippy::too_many_arguments)]
fn combine_device_add_kem(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_mlkem: &[u8; ML_KEM_768_CT_LEN],
    ek_mlkem: &MlKem768EncapsulationKey,
    eph_x25519_pk: &X25519PublicKey,
    ek_x25519: &X25519PublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    owner_ek_hash: &[u8; 32],
    invite_id: &InviteId,
    wrap_alg: WrapAlg,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEVICE_ADD_KEM_DOMAIN);
    hasher.update(ss_mlkem);
    hasher.update(ss_x25519);
    hasher.update(ct_mlkem);
    hasher.update(ek_mlkem.as_bytes());
    hasher.update(eph_x25519_pk.as_bytes());
    hasher.update(ek_x25519.as_bytes());
    hasher.update(group_id.as_bytes());
    hasher.update(&owner_epoch.to_be_bytes());
    hasher.update(owner_ek_hash);
    hasher.update(invite_id.as_bytes());
    hasher.update(&wrap_alg.as_u16().to_be_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(hasher.finalize().as_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
fn device_add_aad(
    version: u8,
    group_id: &GroupId,
    owner_epoch: u64,
    owner_ek_hash: &[u8; 32],
    invite_id: &InviteId,
    requester_device_pubkey: &Ed25519PublicKey,
    expires_at_unix: i64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        DEVICE_ADD_AAD_DOMAIN.len()
            + 1
            + GROUP_ID_LEN
            + 8
            + 32
            + INVITE_ID_LEN
            + ED25519_PK_LEN
            + 8,
    );
    aad.extend_from_slice(DEVICE_ADD_AAD_DOMAIN);
    aad.push(version);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&owner_epoch.to_be_bytes());
    aad.extend_from_slice(owner_ek_hash);
    aad.extend_from_slice(invite_id.as_bytes());
    aad.extend_from_slice(requester_device_pubkey.as_bytes());
    aad.extend_from_slice(&expires_at_unix.to_be_bytes());
    aad
}

#[allow(clippy::too_many_arguments)]
fn device_add_envelope_sig_input(
    version: u8,
    group_id: &GroupId,
    owner_epoch: u64,
    owner_ek_hash: &[u8; 32],
    invite_id: &InviteId,
    requester_device_pubkey: &Ed25519PublicKey,
    expires_at_unix: i64,
    wrap_alg: WrapAlg,
    ct_mlkem: &[u8; ML_KEM_768_CT_LEN],
    eph_x25519_pk: &X25519PublicKey,
    nonce: &[u8; XCHACHA20_NONCE_LEN],
    ciphertext: &[u8; DEVICE_ADD_CT_LEN],
) -> Vec<u8> {
    let mut encap_hasher = blake3::Hasher::new();
    encap_hasher.update(&wrap_alg.as_u16().to_be_bytes());
    encap_hasher.update(ct_mlkem);
    encap_hasher.update(eph_x25519_pk.as_bytes());
    encap_hasher.update(nonce);
    encap_hasher.update(ciphertext);
    let encap_hash = encap_hasher.finalize();

    let mut msg = Vec::with_capacity(
        DEVICE_ADD_ENVELOPE_SIG_DOMAIN.len()
            + 1
            + GROUP_ID_LEN
            + 8
            + 32
            + INVITE_ID_LEN
            + ED25519_PK_LEN
            + 8
            + 32,
    );
    msg.extend_from_slice(DEVICE_ADD_ENVELOPE_SIG_DOMAIN);
    msg.push(version);
    msg.extend_from_slice(group_id.as_bytes());
    msg.extend_from_slice(&owner_epoch.to_be_bytes());
    msg.extend_from_slice(owner_ek_hash);
    msg.extend_from_slice(invite_id.as_bytes());
    msg.extend_from_slice(requester_device_pubkey.as_bytes());
    msg.extend_from_slice(&expires_at_unix.to_be_bytes());
    msg.extend_from_slice(encap_hash.as_bytes());
    msg
}

impl SealedDeviceAddEnvelope {
    fn validate_envelope_shape(&self) -> Result<()> {
        if self.version != DEVICE_ADD_ENVELOPE_VERSION_V1 {
            return Err(DagError::InvalidInvite(format!(
                "unsupported SealedDeviceAddEnvelope version {}",
                self.version
            )));
        }
        if self.owner_epoch < 1 {
            return Err(DagError::InvalidInvite(
                "SealedDeviceAddEnvelope owner_epoch must be >= 1".to_owned(),
            ));
        }
        if self.expires_at_unix <= 0 {
            return Err(DagError::InvalidInvite(
                "SealedDeviceAddEnvelope expires_at_unix must be > 0".to_owned(),
            ));
        }
        if !self.wrap_alg.is_implemented_v2_0() {
            return Err(DagError::Crypto(format!(
                "unsupported SealedDeviceAddEnvelope wrap_alg {:?}",
                self.wrap_alg
            )));
        }
        self.requester_device_pubkey.validate()?;
        self.eph_x25519_pk.validate()?;
        Ok(())
    }

    /// Publicly verifies structural validity and the requester's Ed25519 signature without
    /// decrypting the ciphertext (usable directly by `hogman-registry`).
    pub fn verify_device_add_envelope_sig(&self) -> Result<()> {
        self.validate_envelope_shape()?;
        let msg = device_add_envelope_sig_input(
            self.version,
            &self.group_id,
            self.owner_epoch,
            &self.owner_ek_hash,
            &self.invite_id,
            &self.requester_device_pubkey,
            self.expires_at_unix,
            self.wrap_alg,
            &self.ct_mlkem,
            &self.eph_x25519_pk,
            &self.nonce,
            &self.ciphertext,
        );
        self.requester_device_pubkey
            .verify_strict(&msg, &self.requester_sig)
            .map_err(|_| {
                DagError::Unauthorized(
                    "invalid SealedDeviceAddEnvelope requester signature".to_owned(),
                )
            })
    }

    /// Strictly verifies the requester's signature, checks expected `(version, group_id,
    /// owner_epoch, invite_id)` and `owner_ek_hash == compute_owner_ek_hash(&owner_kem.public_key())`,
    /// decapsulates the hybrid KEM, and AEAD-opens the [`DeviceAddOwnerSecrets`].
    pub fn open_device_add_envelope(
        &self,
        owner_kem: &HybridKemKeyPair,
        expected_group_id: &GroupId,
        expected_owner_epoch: u64,
        expected_invite_id: &InviteId,
    ) -> Result<DeviceAddOwnerSecrets> {
        self.verify_device_add_envelope_sig()?;

        if self.group_id != *expected_group_id {
            return Err(DagError::InvalidInvite(
                "SealedDeviceAddEnvelope group_id mismatch".to_owned(),
            ));
        }
        if self.owner_epoch != expected_owner_epoch {
            return Err(DagError::InvalidInvite(format!(
                "SealedDeviceAddEnvelope owner_epoch {} != expected {expected_owner_epoch}",
                self.owner_epoch
            )));
        }
        if self.invite_id != *expected_invite_id {
            return Err(DagError::InvalidInvite(
                "SealedDeviceAddEnvelope invite_id mismatch".to_owned(),
            ));
        }
        if self.wrap_alg != owner_kem.wrap_alg() {
            return Err(DagError::Crypto(format!(
                "SealedDeviceAddEnvelope wrap_alg {:?} != owner_kem {:?}",
                self.wrap_alg,
                owner_kem.wrap_alg()
            )));
        }

        let owner_ek = owner_kem.public_key()?;
        let actual_hash = compute_owner_ek_hash(&owner_ek)?;
        if !bool::from(self.owner_ek_hash.ct_eq(&actual_hash)) {
            return Err(DagError::InvalidInvite(
                "SealedDeviceAddEnvelope owner_ek_hash does not match owner_kem".to_owned(),
            ));
        }

        let ss_mlkem = owner_kem.mlkem().decapsulate(&self.ct_mlkem)?;
        let ss_x25519 = owner_kem.x25519_secret().agree(&self.eph_x25519_pk)?;
        let kek = combine_device_add_kem(
            &ss_mlkem,
            &ss_x25519,
            &self.ct_mlkem,
            &owner_ek.ek_mlkem,
            &self.eph_x25519_pk,
            &owner_ek.ek_x25519,
            &self.group_id,
            self.owner_epoch,
            &self.owner_ek_hash,
            &self.invite_id,
            self.wrap_alg,
        );

        let aad = device_add_aad(
            self.version,
            &self.group_id,
            self.owner_epoch,
            &self.owner_ek_hash,
            &self.invite_id,
            &self.requester_device_pubkey,
            self.expires_at_unix,
        );
        let cipher = XChaCha20Poly1305::new_from_slice(kek.as_ref())
            .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    &XNonce::from(self.nonce),
                    Payload {
                        msg: self.ciphertext.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    DagError::Crypto("SealedDeviceAddEnvelope AEAD decryption failed".to_owned())
                })?,
        );
        if pt.len() != DEVICE_ADD_SECRETS_LEN {
            return Err(DagError::Crypto(
                "SealedDeviceAddEnvelope plaintext has unexpected length".to_owned(),
            ));
        }

        let mut bind_key = [0u8; 32];
        let mut invite_meta_key = [0u8; 32];
        bind_key.copy_from_slice(&pt[0..32]);
        invite_meta_key.copy_from_slice(&pt[32..64]);
        let secrets = DeviceAddOwnerSecrets {
            bind_key,
            invite_meta_key,
        };
        bind_key.zeroize();
        invite_meta_key.zeroize();
        Ok(secrets)
    }
}

impl CanonicalCbor for SealedDeviceAddEnvelope {
    fn to_cbor_value(&self) -> Result<Value> {
        self.validate_envelope_shape()?;
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u64(u64::from(self.version)))
            .insert(1, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(2, cbor_u64(self.owner_epoch))
            .insert(3, cbor_bytes(self.owner_ek_hash.as_slice()))
            .insert(4, cbor_bytes(self.invite_id.as_bytes().as_slice()))
            .insert(
                5,
                cbor_bytes(self.requester_device_pubkey.as_bytes().as_slice()),
            )
            .insert(6, cbor_i64(self.expires_at_unix))
            .insert(7, cbor_u16(self.wrap_alg.as_u16()))
            .insert(8, cbor_bytes(self.ct_mlkem.as_slice()))
            .insert(9, cbor_bytes(self.eph_x25519_pk.as_bytes().as_slice()))
            .insert(10, cbor_bytes(self.nonce.as_slice()))
            .insert(11, cbor_bytes(self.ciphertext.as_slice()))
            .insert(12, cbor_bytes(self.requester_sig.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let version_u64 = expect_u64(r.take_required(0)?)?;
        let version = u8::try_from(version_u64).map_err(|_| {
            DagError::CanonicalCbor(format!(
                "SealedDeviceAddEnvelope version {version_u64} out of u8 range"
            ))
        })?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(1)?)?);
        let owner_epoch = expect_u64(r.take_required(2)?)?;
        let owner_ek_hash = expect_fixed_bytes::<32>(r.take_required(3)?)?;
        let invite_id = InviteId(expect_fixed_bytes::<INVITE_ID_LEN>(r.take_required(4)?)?);
        let requester_device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(5)?)?);
        let expires_at_unix = expect_i64(r.take_required(6)?)?;
        let wrap_alg = WrapAlg::from_u16(expect_u16(r.take_required(7)?)?)?;
        let ct_mlkem = expect_fixed_bytes::<ML_KEM_768_CT_LEN>(r.take_required(8)?)?;
        let eph_x25519_pk =
            X25519PublicKey(expect_fixed_bytes::<X25519_KEY_LEN>(r.take_required(9)?)?);
        let nonce = expect_fixed_bytes::<XCHACHA20_NONCE_LEN>(r.take_required(10)?)?;
        let ciphertext = expect_fixed_bytes::<DEVICE_ADD_CT_LEN>(r.take_required(11)?)?;
        let requester_sig =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(12)?)?);
        r.finish()?;

        let env = Self {
            version,
            group_id,
            owner_epoch,
            owner_ek_hash,
            invite_id,
            requester_device_pubkey,
            expires_at_unix,
            wrap_alg,
            ct_mlkem,
            eph_x25519_pk,
            nonce,
            ciphertext,
            requester_sig,
        };
        env.validate_envelope_shape()?;
        Ok(env)
    }
}

/// Seals `(bind_key, invite_meta_key)` to `owner_ek` using hybrid `X25519 + ML-KEM-768` +
/// `XChaCha20-Poly1305` and signs the envelope with `requester_sk`.
///
/// Enforces constant-time equality between `compute_owner_ek_hash(owner_ek)` and the
/// Layer-0-committed `expected_owner_ek_hash` (`#4680` §2) so no caller can skip the
/// Layer-0 key-commitment check.
#[allow(clippy::too_many_arguments)]
pub fn seal_device_add_envelope(
    secrets: &DeviceAddOwnerSecrets,
    owner_ek: &HybridKemPublicKey,
    expected_owner_ek_hash: &[u8; 32],
    group_id: GroupId,
    owner_epoch: u64,
    invite_id: InviteId,
    requester_sk: &Ed25519SecretKey,
    expires_at_unix: i64,
) -> Result<SealedDeviceAddEnvelope> {
    if owner_epoch < 1 {
        return Err(DagError::InvalidInvite(
            "SealedDeviceAddEnvelope owner_epoch must be >= 1".to_owned(),
        ));
    }
    if expires_at_unix <= 0 {
        return Err(DagError::InvalidInvite(
            "SealedDeviceAddEnvelope expires_at_unix must be > 0".to_owned(),
        ));
    }
    if !owner_ek.wrap_alg.is_implemented_v2_0() {
        return Err(DagError::Crypto(format!(
            "unsupported owner_ek wrap_alg {:?}",
            owner_ek.wrap_alg
        )));
    }

    let owner_ek_hash = compute_owner_ek_hash(owner_ek)?;
    if !bool::from(owner_ek_hash.ct_eq(expected_owner_ek_hash)) {
        return Err(DagError::InvalidInvite(
            "owner_ek hash does not match Layer-0 expected_owner_ek_hash".to_owned(),
        ));
    }
    let requester_device_pubkey = requester_sk.public_key();

    // 1. ML-KEM-768 encapsulation
    let mlkem_ek = EncapsulationKey::new(&ML_KEM_768, owner_ek.ek_mlkem.as_bytes())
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
        UnparsedPublicKey::new(&X25519, owner_ek.ek_x25519.as_bytes()),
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

    // 3. Domain-separated hybrid KEM combiner -> 32-byte KEK
    let kek = combine_device_add_kem(
        &ss_mlkem,
        &ss_x25519,
        &ct_mlkem,
        &owner_ek.ek_mlkem,
        &eph_x25519_pk,
        &owner_ek.ek_x25519,
        &group_id,
        owner_epoch,
        &owner_ek_hash,
        &invite_id,
        owner_ek.wrap_alg,
    );

    // 4. Encrypt bind_key || invite_meta_key (64 B) under XChaCha20-Poly1305 with full AAD
    let mut plaintext = Zeroizing::new([0u8; DEVICE_ADD_SECRETS_LEN]);
    plaintext[0..32].copy_from_slice(&secrets.bind_key);
    plaintext[32..64].copy_from_slice(&secrets.invite_meta_key);

    let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes()?;
    let aad = device_add_aad(
        DEVICE_ADD_ENVELOPE_VERSION_V1,
        &group_id,
        owner_epoch,
        &owner_ek_hash,
        &invite_id,
        &requester_device_pubkey,
        expires_at_unix,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(kek.as_ref())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let ct_vec = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| {
            DagError::Crypto("SealedDeviceAddEnvelope AEAD encryption failed".to_owned())
        })?;
    let ciphertext: [u8; DEVICE_ADD_CT_LEN] = ct_vec.try_into().map_err(|_| {
        DagError::Crypto("unexpected SealedDeviceAddEnvelope ciphertext length".to_owned())
    })?;

    // 5. Sign envelope transcript with requester's Ed25519 secret key
    let sig_input = device_add_envelope_sig_input(
        DEVICE_ADD_ENVELOPE_VERSION_V1,
        &group_id,
        owner_epoch,
        &owner_ek_hash,
        &invite_id,
        &requester_device_pubkey,
        expires_at_unix,
        owner_ek.wrap_alg,
        &ct_mlkem,
        &eph_x25519_pk,
        &nonce,
        &ciphertext,
    );
    let requester_sig = requester_sk.sign(&sig_input);

    Ok(SealedDeviceAddEnvelope {
        version: DEVICE_ADD_ENVELOPE_VERSION_V1,
        group_id,
        owner_epoch,
        owner_ek_hash,
        invite_id,
        requester_device_pubkey,
        expires_at_unix,
        wrap_alg: owner_ek.wrap_alg,
        ct_mlkem,
        eph_x25519_pk,
        nonce,
        ciphertext,
        requester_sig,
    })
}
