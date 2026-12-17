//! Domain-separated 2-step invite protocol preventing registry MITM key substitution.
//!
//! A 32-byte random `invite_secret` is split via BLAKE3 domain separation into:
//! - `submit_token = BLAKE3("hogman-v2-invite-submit" || invite_secret)`:
//!   Owner registers `BLAKE3(submit_token)` + TTL on `hogman-registry` for Step-2 POST auth.
//! - `bind_key = BLAKE3("hogman-v2-invite-bind" || invite_secret)`:
//!   NEVER sent to `hogman-registry`; computes a keyed BLAKE3 MAC over
//!   `(group_id, genesis_hash, pk_owner, invite_id, pk_device, ek_x25519, ek_mlkem, wrap_alg)`
//!   alongside an invitee Ed25519 Proof-of-Possession signature. Deleted immediately upon countersign.

use std::fmt;

use ciborium::Value;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_u16, expect_fixed_bytes,
    expect_u16,
};
use crate::crypto::{
    DeviceKeyPop, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash, GroupId,
    HybridKemPublicKey, SigAlg, random_bytes, sign_device_pop, verify_device_pop,
};
use crate::{
    DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, INVITE_BIND_DOMAIN, INVITE_ID_LEN,
    INVITE_POP_DOMAIN, INVITE_SUBMIT_DOMAIN, Result,
};

/// 16-byte random invite identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InviteId(#[serde(with = "serde_bytes_16")] pub [u8; INVITE_ID_LEN]);

mod serde_bytes_16 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        bytes: &[u8; 16],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            serde_bytes::serialize(bytes.as_slice(), serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 16], D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            let raw = hex::decode(&s).map_err(serde::de::Error::custom)?;
            raw.try_into()
                .map_err(|v: Vec<u8>| serde::de::Error::invalid_length(v.len(), &"16"))
        } else {
            let raw: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
            raw.into_vec()
                .try_into()
                .map_err(|v: Vec<u8>| serde::de::Error::invalid_length(v.len(), &"16"))
        }
    }
}

mod serde_bytes_32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        bytes: &[u8; 32],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            serde_bytes::serialize(bytes.as_slice(), serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 32], D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            let raw = hex::decode(&s).map_err(serde::de::Error::custom)?;
            raw.try_into()
                .map_err(|v: Vec<u8>| serde::de::Error::invalid_length(v.len(), &"32"))
        } else {
            let raw: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
            raw.into_vec()
                .try_into()
                .map_err(|v: Vec<u8>| serde::de::Error::invalid_length(v.len(), &"32"))
        }
    }
}

impl InviteId {
    /// Generates a fresh 16-byte random `InviteId`.
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes()?))
    }

    /// Returns the raw 16 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; INVITE_ID_LEN] {
        &self.0
    }
}

impl fmt::Debug for InviteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InviteId({})", hex::encode(self.0))
    }
}

/// 32-byte random out-of-band invite secret, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct InviteSecret {
    bytes: [u8; 32],
}

impl fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteSecret").finish_non_exhaustive()
    }
}

impl InviteSecret {
    /// Generates a fresh 32-byte random invite secret using OS CSPRNG.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            bytes: random_bytes()?,
        })
    }

    /// Wraps a raw 32-byte invite secret.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Returns the raw 32-byte secret.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Derives the Step-2 submission token (`BLAKE3("hogman-v2-invite-submit" || invite_secret)`).
    pub fn submit_token(&self) -> SubmitToken {
        derive_submit_token(self)
    }

    /// Derives the registry-blind binding MAC key (`BLAKE3("hogman-v2-invite-bind" || invite_secret)`).
    pub fn bind_key(&self) -> BindKey {
        derive_bind_key(self)
    }
}

/// Step-2 bearer submission token presented by the invitee to `hogman-registry`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SubmitToken {
    bytes: [u8; 32],
}

impl fmt::Debug for SubmitToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmitToken").finish_non_exhaustive()
    }
}

impl SubmitToken {
    /// Wraps raw 32-byte submit token.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Returns raw 32 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Computes `BLAKE3(submit_token)` for registry storage / verification.
    pub fn hash(&self) -> SubmitTokenHash {
        compute_submit_token_hash(self)
    }
}

/// `BLAKE3(submit_token)` registered on `hogman-registry` during Step 1.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SubmitTokenHash(#[serde(with = "serde_bytes_32")] pub [u8; 32]);

impl SubmitTokenHash {
    /// Returns raw 32 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time equality comparison.
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl fmt::Debug for SubmitTokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SubmitTokenHash({})", hex::encode(self.0))
    }
}

/// Registry-blind 32-byte MAC key (`BLAKE3("hogman-v2-invite-bind" || invite_secret)`),
/// zeroized on drop and NEVER transmitted to `hogman-registry`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BindKey {
    bytes: [u8; 32],
}

impl fmt::Debug for BindKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindKey").finish_non_exhaustive()
    }
}

impl BindKey {
    /// Wraps a raw 32-byte registry-blind MAC key.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Returns raw 32-byte MAC key.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// 32-byte keyed BLAKE3 MAC authenticating the invitee's key bundle to the Owner.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InviteBindMac(#[serde(with = "serde_bytes_32")] pub [u8; 32]);

impl InviteBindMac {
    /// Returns raw 32 bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time comparison.
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl fmt::Debug for InviteBindMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InviteBindMac({})", hex::encode(self.0))
    }
}

/// Derives `submit_token = BLAKE3("hogman-v2-invite-submit" || invite_secret)`.
pub fn derive_submit_token(invite_secret: &InviteSecret) -> SubmitToken {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INVITE_SUBMIT_DOMAIN);
    hasher.update(invite_secret.as_bytes());
    SubmitToken {
        bytes: *hasher.finalize().as_bytes(),
    }
}

/// Computes `BLAKE3(submit_token)` registered on `hogman-registry`.
pub fn compute_submit_token_hash(submit_token: &SubmitToken) -> SubmitTokenHash {
    SubmitTokenHash(*blake3::hash(submit_token.as_bytes()).as_bytes())
}

/// Constant-time verification of a Step-2 `submit_token` against the registry's
/// stored `SubmitTokenHash`.
pub fn verify_submit_token(
    presented: &SubmitToken,
    registered_hash: &SubmitTokenHash,
) -> Result<()> {
    let computed = compute_submit_token_hash(presented);
    if computed.ct_eq(registered_hash) {
        Ok(())
    } else {
        Err(DagError::InvalidInvite(
            "invite submit_token hash mismatch".to_owned(),
        ))
    }
}

/// Derives `bind_key = BLAKE3("hogman-v2-invite-bind" || invite_secret)`.
pub fn derive_bind_key(invite_secret: &InviteSecret) -> BindKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INVITE_BIND_DOMAIN);
    hasher.update(invite_secret.as_bytes());
    BindKey {
        bytes: *hasher.finalize().as_bytes(),
    }
}

/// Computes the keyed BLAKE3 MAC over
/// `(group_id, genesis_hash, pk_owner, invite_id, pk_device, ek_x25519, ek_mlkem, wrap_alg)`.
pub fn compute_bind_mac(
    bind_key: &BindKey,
    group_id: &GroupId,
    genesis_hash: &EntryHash,
    pk_owner: &Ed25519PublicKey,
    invite_id: &InviteId,
    pk_device: &Ed25519PublicKey,
    device_ek: &HybridKemPublicKey,
) -> InviteBindMac {
    let mut hasher = blake3::Hasher::new_keyed(bind_key.as_bytes());
    hasher.update(group_id.as_bytes());
    hasher.update(genesis_hash.as_bytes());
    hasher.update(pk_owner.as_bytes());
    hasher.update(invite_id.as_bytes());
    hasher.update(pk_device.as_bytes());
    hasher.update(device_ek.ek_x25519.as_bytes());
    hasher.update(device_ek.ek_mlkem.as_bytes());
    hasher.update(&device_ek.wrap_alg.as_u16().to_be_bytes());
    InviteBindMac(*hasher.finalize().as_bytes())
}

fn invite_pop_digest(
    group_id: &GroupId,
    genesis_hash: &EntryHash,
    pk_owner: &Ed25519PublicKey,
    invite_id: &InviteId,
    pk_device: &Ed25519PublicKey,
    device_ek: &HybridKemPublicKey,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INVITE_POP_DOMAIN);
    hasher.update(group_id.as_bytes());
    hasher.update(genesis_hash.as_bytes());
    hasher.update(pk_owner.as_bytes());
    hasher.update(invite_id.as_bytes());
    hasher.update(pk_device.as_bytes());
    hasher.update(device_ek.ek_x25519.as_bytes());
    hasher.update(device_ek.ek_mlkem.as_bytes());
    hasher.update(&device_ek.wrap_alg.as_u16().to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Step-2 invitee submission payload posted to `hogman-registry` and verified by
/// the Owner with the registry-blind `bind_key` before countersigning `AddDevice`.
///
/// Pins `genesis_hash` and `pk_owner` inside both the payload and `bind_mac` / `invitee_pop`
/// so a malicious registry cannot swap the target pen for a fake Genesis log (`#4322 #1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteSubmission {
    pub group_id: GroupId,
    pub genesis_hash: EntryHash,
    pub pk_owner: Ed25519PublicKey,
    pub invite_id: InviteId,
    pub device_pubkey: Ed25519PublicKey,
    pub device_key_alg: SigAlg,
    pub device_ek: HybridKemPublicKey,
    pub bind_mac: InviteBindMac,
    pub invitee_pop: Ed25519Signature,
    pub device_pop: DeviceKeyPop,
}

impl InviteSubmission {
    /// Creates a signed, MAC-bound Step-2 invite submission from the invitee's keys,
    /// pinning `genesis_hash` and `pk_owner` from the out-of-band invite.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        invite_secret: &InviteSecret,
        group_id: GroupId,
        genesis_hash: EntryHash,
        pk_owner: Ed25519PublicKey,
        invite_id: InviteId,
        sk_device: &Ed25519SecretKey,
        device_key_alg: SigAlg,
        device_ek: HybridKemPublicKey,
    ) -> Result<Self> {
        if genesis_hash == EntryHash::ZERO {
            return Err(DagError::InvalidInvite(
                "invite submission genesis_hash must be non-zero".to_owned(),
            ));
        }
        pk_owner.validate()?;
        device_ek.validate()?;
        let device_pubkey = sk_device.public_key();
        let bind_key = invite_secret.bind_key();
        let bind_mac = compute_bind_mac(
            &bind_key,
            &group_id,
            &genesis_hash,
            &pk_owner,
            &invite_id,
            &device_pubkey,
            &device_ek,
        );
        let pop_digest = invite_pop_digest(
            &group_id,
            &genesis_hash,
            &pk_owner,
            &invite_id,
            &device_pubkey,
            &device_ek,
        );
        let invitee_pop = sk_device.sign(&pop_digest);
        let device_pop = sign_device_pop(sk_device, &group_id, &device_ek)?;

        Ok(Self {
            group_id,
            genesis_hash,
            pk_owner,
            invite_id,
            device_pubkey,
            device_key_alg,
            device_ek,
            bind_mac,
            invitee_pop,
            device_pop,
        })
    }

    /// Owner-side verification of an invitee's Step-2 submission using the local
    /// registry-blind `bind_key`, rejecting any MITM key substitution, fake-pen swap,
    /// or PoP forgery.
    pub fn verify(
        &self,
        bind_key: &BindKey,
        expected_group_id: &GroupId,
        expected_genesis_hash: &EntryHash,
        expected_pk_owner: &Ed25519PublicKey,
        expected_invite_id: &InviteId,
    ) -> Result<()> {
        if *expected_genesis_hash == EntryHash::ZERO || self.genesis_hash == EntryHash::ZERO {
            return Err(DagError::InvalidInvite(
                "invite submission genesis_hash must be non-zero".to_owned(),
            ));
        }
        if self.group_id != *expected_group_id {
            return Err(DagError::InvalidInvite(
                "invite submission group_id mismatch".to_owned(),
            ));
        }
        if self.genesis_hash != *expected_genesis_hash {
            return Err(DagError::InvalidInvite(
                "invite submission genesis_hash mismatch (possible fake-pen swap)".to_owned(),
            ));
        }
        if self.pk_owner != *expected_pk_owner {
            return Err(DagError::InvalidInvite(
                "invite submission pk_owner mismatch (possible fake-pen swap)".to_owned(),
            ));
        }
        if self.invite_id != *expected_invite_id {
            return Err(DagError::InvalidInvite(
                "invite submission invite_id mismatch".to_owned(),
            ));
        }

        // Validate public key material (non-weak Ed25519, non-small-order X25519, FIPS 203 ML-KEM).
        self.pk_owner.validate()?;
        self.device_pubkey.validate()?;
        self.device_ek.validate()?;

        // Verify keyed BLAKE3 MAC in constant time (kills registry MITM substitution & fake-pen swap).
        let expected_mac = compute_bind_mac(
            bind_key,
            &self.group_id,
            &self.genesis_hash,
            &self.pk_owner,
            &self.invite_id,
            &self.device_pubkey,
            &self.device_ek,
        );
        if !self.bind_mac.ct_eq(&expected_mac) {
            return Err(DagError::InvalidInvite(
                "invite bind_mac mismatch (possible MITM key substitution)".to_owned(),
            ));
        }

        // Verify strict Ed25519 PoP over invite transcript AND Layer-0 device PoP.
        let pop_digest = invite_pop_digest(
            &self.group_id,
            &self.genesis_hash,
            &self.pk_owner,
            &self.invite_id,
            &self.device_pubkey,
            &self.device_ek,
        );
        self.device_pubkey
            .verify_strict(&pop_digest, &self.invitee_pop)
            .map_err(|_| DagError::InvalidInvite("invitee Ed25519 PoP failed".to_owned()))?;
        verify_device_pop(
            &self.device_pubkey,
            &self.group_id,
            &self.device_ek,
            &self.device_pop,
        )
        .map_err(|_| DagError::InvalidInvite("device key PoP failed".to_owned()))?;

        Ok(())
    }
}

impl CanonicalCbor for InviteSubmission {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_bytes(self.invite_id.as_bytes().as_slice()))
            .insert(2, cbor_bytes(self.device_pubkey.as_bytes().as_slice()))
            .insert(3, cbor_u16(self.device_key_alg.as_u16()))
            .insert(4, self.device_ek.to_cbor_value()?)
            .insert(5, cbor_bytes(self.bind_mac.as_bytes().as_slice()))
            .insert(6, cbor_bytes(self.invitee_pop.as_bytes().as_slice()))
            .insert(7, cbor_bytes(self.device_pop.signature.as_bytes().as_slice()))
            .insert(8, cbor_bytes(self.genesis_hash.as_bytes().as_slice()))
            .insert(9, cbor_bytes(self.pk_owner.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let invite_id = InviteId(expect_fixed_bytes::<INVITE_ID_LEN>(r.take_required(1)?)?);
        let device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(2)?)?);
        let device_key_alg = SigAlg::from_u16(expect_u16(r.take_required(3)?)?)?;
        let device_ek = HybridKemPublicKey::from_cbor_value(r.take_required(4)?)?;
        let bind_mac = InviteBindMac(expect_fixed_bytes::<32>(r.take_required(5)?)?);
        let invitee_pop =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(6)?)?);
        let device_pop = DeviceKeyPop {
            signature: Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(
                r.take_required(7)?,
            )?),
        };
        let genesis_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(8)?)?);
        let pk_owner =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(9)?)?);
        r.finish()?;
        Ok(Self {
            group_id,
            genesis_hash,
            pk_owner,
            invite_id,
            device_pubkey,
            device_key_alg,
            device_ek,
            bind_mac,
            invitee_pop,
            device_pop,
        })
    }
}
