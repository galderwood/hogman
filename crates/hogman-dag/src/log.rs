//! Layer-0 linear hash-chained authority log wire types, canonical CBOR codecs,
//! `CheckpointBlob`, `WrapBlobKey`, `CertGrant`, and out-of-log `RevocationAck`.
//!
//! Layer-0 cleartext spine contains ZERO human names (no member handles, pen names,
//! Sub-Pen names, or share names). All human-readable metadata lives in the `GMK`-encrypted
//! Layer-1 `EncryptedDirectory`.

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use serde::{Deserialize, Serialize};

use crate::acme_proof::KeyRotationProof;
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_u16, cbor_u64,
    entry_hash, expect_array, expect_bool, expect_fixed_bytes, expect_i64, expect_u16, expect_u64,
};
use crate::crypto::{
    DeviceKeyPop, DnsScopeCommit, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature,
    EncryptedDirectory, EntryHash, GrantId, GroupId, HybridKemPublicKey, KeyCommit, SigAlg,
    SubPenId, WrapAlg, WrappedGmk,
};
use crate::recovery::EncryptedRecoveryDk;
use crate::{
    CHECKPOINT_BLOB_DOMAIN, DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GRANT_ID_LEN,
    GROUP_ID_DOMAIN, GROUP_ID_LEN, PROTOCOL_VERSION, REVOCATION_ACK_DOMAIN, Result, SUBPEN_ID_LEN,
};

/// Canonical out-of-line wrap blob storage key on `hogman-registry` (Quint fix #3).
///
/// Includes `owner_epoch` alongside `(group_id, gmk_epoch, device_pubkey)` so
/// post-`RotateOwner` wraps never collide with superseded thief epochs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WrapBlobKey {
    pub group_id: GroupId,
    pub owner_epoch: u64,
    pub gmk_epoch: u64,
    pub device_pubkey: Ed25519PublicKey,
}

impl WrapBlobKey {
    /// Constructs a new [`WrapBlobKey`].
    #[inline]
    pub const fn new(
        group_id: GroupId,
        owner_epoch: u64,
        gmk_epoch: u64,
        device_pubkey: Ed25519PublicKey,
    ) -> Self {
        Self {
            group_id,
            owner_epoch,
            gmk_epoch,
            device_pubkey,
        }
    }

    /// Deterministic 80-byte big-endian binary key:
    /// `group_id(32) || owner_epoch_be(8) || gmk_epoch_be(8) || device_pubkey(32)`.
    pub fn to_storage_bytes(&self) -> [u8; 80] {
        let mut out = [0u8; 80];
        out[0..32].copy_from_slice(self.group_id.as_bytes());
        out[32..40].copy_from_slice(&self.owner_epoch.to_be_bytes());
        out[40..48].copy_from_slice(&self.gmk_epoch.to_be_bytes());
        out[48..80].copy_from_slice(self.device_pubkey.as_bytes());
        out
    }

    /// Lowercase hex encoding of [`Self::to_storage_bytes`].
    pub fn to_storage_hex(&self) -> String {
        hex::encode(self.to_storage_bytes())
    }
}

impl CanonicalCbor for WrapBlobKey {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_u64(self.owner_epoch))
            .insert(2, cbor_u64(self.gmk_epoch))
            .insert(3, cbor_bytes(self.device_pubkey.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let owner_epoch = expect_u64(r.take_required(1)?)?;
        let gmk_epoch = expect_u64(r.take_required(2)?)?;
        let device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(3)?)?);
        r.finish()?;
        Ok(Self {
            group_id,
            owner_epoch,
            gmk_epoch,
            device_pubkey,
        })
    }
}

/// Layer-0 scope of an ACME [`CertGrant`] (zero cleartext human names).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CertGrantScope {
    /// Root-pen certificate scope (Owner-only; authorizes `<share>--<pen>.<apex>`).
    RootPen,
    /// Sub-Pen certificate scope (Owner or delegated `SubPenAdmin`; authorizes
    /// `<share>--<subpen>--<pen>.<apex>` matching `dns_scope_commit`).
    SubPen {
        subpen_id: SubPenId,
        dns_scope_commit: DnsScopeCommit,
    },
}

impl CanonicalCbor for CertGrantScope {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        match self {
            Self::RootPen => {
                map.insert(0, cbor_u64(0));
            }
            Self::SubPen {
                subpen_id,
                dns_scope_commit,
            } => {
                map.insert(0, cbor_u64(1))
                    .insert(1, cbor_bytes(subpen_id.as_bytes().as_slice()))
                    .insert(2, cbor_bytes(dns_scope_commit.as_bytes().as_slice()));
            }
        }
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let kind = expect_u64(r.take_required(0)?)?;
        match kind {
            0 => {
                r.finish()?;
                Ok(Self::RootPen)
            }
            1 => {
                let subpen_id = SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(r.take_required(1)?)?);
                let dns_scope_commit =
                    DnsScopeCommit(expect_fixed_bytes::<32>(r.take_required(2)?)?);
                r.finish()?;
                Ok(Self::SubPen {
                    subpen_id,
                    dns_scope_commit,
                })
            }
            other => Err(DagError::CanonicalCbor(format!(
                "unknown CertGrantScope kind {other}"
            ))),
        }
    }
}

/// Long-lived Layer-0-revocable ACME certificate issuance grant with zero-CBOR `ns1`
/// cryptographic attestation and mandatory positive expiry timestamp (`#4322 #3`, `#4324 #4`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CertGrant {
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub scope: CertGrantScope,
    pub issuer_pubkey: Ed25519PublicKey,
    pub owner_epoch: u64,
    pub ns1_grant_sig: Ed25519Signature,
    pub expires_at_unix: i64,
}

impl CanonicalCbor for CertGrant {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.grant_id.as_bytes().as_slice()))
            .insert(1, cbor_bytes(self.host_pubkey.as_bytes().as_slice()))
            .insert(2, self.scope.to_cbor_value()?)
            .insert(3, cbor_bytes(self.issuer_pubkey.as_bytes().as_slice()))
            .insert(4, cbor_u64(self.owner_epoch))
            .insert(5, cbor_bytes(self.ns1_grant_sig.as_bytes().as_slice()))
            .insert(6, cbor_i64(self.expires_at_unix));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let grant_id = GrantId(expect_fixed_bytes::<GRANT_ID_LEN>(r.take_required(0)?)?);
        let host_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(1)?)?);
        let scope = CertGrantScope::from_cbor_value(r.take_required(2)?)?;
        let issuer_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(3)?)?);
        let owner_epoch = expect_u64(r.take_required(4)?)?;
        let ns1_grant_sig =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(5)?)?);
        let expires_at_unix = expect_i64(r.take_required(6)?)?;
        if expires_at_unix <= 0 {
            return Err(DagError::CanonicalCbor(
                "CertGrant expires_at_unix must be > 0".to_owned(),
            ));
        }
        r.finish()?;
        Ok(Self {
            grant_id,
            host_pubkey,
            scope,
            issuer_pubkey,
            owner_epoch,
            ns1_grant_sig,
            expires_at_unix,
        })
    }
}

/// Persisted Owner -> `SubPenAdmin` zero-CBOR `ns1` delegation attestation record (`#4322 #3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SubPenAdminDelegation {
    pub owner_epoch: u64,
    pub ns1_delegation_sig: Ed25519Signature,
}

impl CanonicalCbor for SubPenAdminDelegation {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u64(self.owner_epoch))
            .insert(1, cbor_bytes(self.ns1_delegation_sig.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let owner_epoch = expect_u64(r.take_required(0)?)?;
        let ns1_delegation_sig =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(1)?)?);
        r.finish()?;
        Ok(Self {
            owner_epoch,
            ns1_delegation_sig,
        })
    }
}

/// Active device record stored in Layer-0 state and `CheckpointBlob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_pubkey: Ed25519PublicKey,
    pub key_alg: SigAlg,
    pub ek: HybridKemPublicKey,
    pub is_host: bool,
}

impl CanonicalCbor for DeviceRecord {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.device_pubkey.as_bytes().as_slice()))
            .insert(1, cbor_u16(self.key_alg.as_u16()))
            .insert(2, self.ek.to_cbor_value()?)
            .insert(3, Value::Bool(self.is_host));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let device_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(0)?)?);
        let key_alg = SigAlg::from_u16(expect_u16(r.take_required(1)?)?)?;
        let ek = HybridKemPublicKey::from_cbor_value(r.take_required(2)?)?;
        let is_host = expect_bool(r.take_required(3)?)?;
        r.finish()?;
        Ok(Self {
            device_pubkey,
            key_alg,
            ek,
            is_host,
        })
    }
}

/// `Genesis` operation payload (seq = 1, spine op, never compacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisOp {
    pub pk_owner: Ed25519PublicKey,
    pub owner_key_alg: SigAlg,
    pub pk_recovery: Ed25519PublicKey,
    pub recovery_key_alg: SigAlg,
    pub ek_recovery: HybridKemPublicKey,
    pub enc_dk_recovery: EncryptedRecoveryDk,
    pub initial_device_pubkey: Ed25519PublicKey,
    pub initial_device_key_alg: SigAlg,
    pub initial_device_ek: HybridKemPublicKey,
    pub initial_device_pop: DeviceKeyPop,
    pub initial_device_is_host: bool,
    pub initial_device_wrap: WrappedGmk,
    pub recovery_wrap: WrappedGmk,
    pub key_commit: KeyCommit,
    pub directory: EncryptedDirectory,
    pub min_sig_alg: SigAlg,
    pub min_wrap_alg: WrapAlg,
}

impl GenesisOp {
    /// Derives a deterministic `GroupId` cryptographically bound to the pen's Genesis
    /// root authority keys (`pk_owner`, `pk_recovery`):
    ///
    /// `group_id = BLAKE3("hogman-v2-group-id" || pk_owner || pk_recovery)`
    ///
    /// Using a deterministic Genesis-bound `GroupId` alongside pinned `(genesis_hash, pk_owner)`
    /// eliminates fake-pen swap attacks where a malicious registry substitutes a forged
    /// Genesis under an unpinned random `GroupId` (`#4322 #1`).
    pub fn deterministic_group_id(
        pk_owner: &Ed25519PublicKey,
        pk_recovery: &Ed25519PublicKey,
    ) -> GroupId {
        let mut hasher = blake3::Hasher::new();
        hasher.update(GROUP_ID_DOMAIN);
        hasher.update(pk_owner.as_bytes());
        hasher.update(pk_recovery.as_bytes());
        GroupId(*hasher.finalize().as_bytes())
    }

    /// Computes [`Self::deterministic_group_id`] for this `GenesisOp`'s `pk_owner` and `pk_recovery`.
    pub fn expected_group_id(&self) -> GroupId {
        Self::deterministic_group_id(&self.pk_owner, &self.pk_recovery)
    }
}

/// `AddDevice` operation payload (Owner-only; wraps current `GMK` for the new device).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddDeviceOp {
    pub device_pubkey: Ed25519PublicKey,
    pub device_key_alg: SigAlg,
    pub device_ek: HybridKemPublicKey,
    pub device_pop: DeviceKeyPop,
    pub is_host: bool,
    pub device_wrap: WrappedGmk,
}

/// `RevokeDevice` operation payload (Owner-only; rotates `GMK`, mandatory `recovery_wrap`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeDeviceOp {
    pub device_pubkey: Ed25519PublicKey,
    pub gmk_epoch: u64,
    pub key_commit: KeyCommit,
    pub recovery_wrap: WrappedGmk,
    pub directory: EncryptedDirectory,
}

/// `Relink` operation payload (Owner-only; atomically revokes `old_device_pubkey`,
/// admits `new_device_pubkey`, rotates `GMK`, mandatory `recovery_wrap`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelinkOp {
    pub old_device_pubkey: Ed25519PublicKey,
    pub new_device_pubkey: Ed25519PublicKey,
    pub new_device_key_alg: SigAlg,
    pub new_device_ek: HybridKemPublicKey,
    pub new_device_pop: DeviceKeyPop,
    pub is_host: bool,
    pub gmk_epoch: u64,
    pub key_commit: KeyCommit,
    pub recovery_wrap: WrappedGmk,
    pub directory: EncryptedDirectory,
}

/// `GrantSubPenAdmin` operation payload (Owner-only; binds opaque `subpen_id` to
/// salted `dns_scope_commit` and carries a mandatory zero-CBOR `ns1` delegation signature).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantSubPenAdminOp {
    pub subpen_id: SubPenId,
    pub device_pubkey: Ed25519PublicKey,
    pub dns_scope_commit: DnsScopeCommit,
    pub ns1_delegation_sig: Ed25519Signature,
}

/// `RevokeSubPenAdmin` operation payload (Owner-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeSubPenAdminOp {
    pub subpen_id: SubPenId,
    pub device_pubkey: Ed25519PublicKey,
}

/// `SubPenAddMember` operation payload (Owner or active `SubPenAdmin` of `subpen_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubPenAddMemberOp {
    pub subpen_id: SubPenId,
    pub device_pubkey: Ed25519PublicKey,
}

/// `SubPenRemoveMember` operation payload (Owner or active `SubPenAdmin` of `subpen_id`;
/// blocked if `device_pubkey` is an active `SubPenAdmin` of `subpen_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubPenRemoveMemberOp {
    pub subpen_id: SubPenId,
    pub device_pubkey: Ed25519PublicKey,
}

/// `IssueCertGrant` operation payload (RootPen = Owner-only; SubPen = Owner or SubPenAdmin;
/// carries mandatory positive `expires_at_unix` and zero-CBOR `ns1` grant attestation signature).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueCertGrantOp {
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub scope: CertGrantScope,
    pub expires_at_unix: i64,
    pub ns1_grant_sig: Ed25519Signature,
}

/// `RevokeGrant` operation payload (Owner or authorized `SubPenAdmin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeGrantOp {
    pub grant_id: GrantId,
}

/// `EmitCheckpoint` operation payload (~200 B log entry referencing out-of-line `CheckpointBlob`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmitCheckpointOp {
    pub checkpoint_blob_hash: EntryHash,
}

/// `RaiseAlgFloor` operation payload (Owner-only; monotonic, verifies active owner +
/// recovery keys satisfy the new floor to prevent recovery lockout).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaiseAlgFloorOp {
    pub new_min_sig_alg: SigAlg,
    pub new_min_wrap_alg: WrapAlg,
}

/// `RotateOwner` operation payload (signed by `pk_recovery`; spine op, never compacted;
/// carries mandatory zero-CBOR `ns1` owner rotation attestation signature).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateOwnerOp {
    pub new_owner_epoch: u64,
    pub pk_owner_new: Ed25519PublicKey,
    pub pk_owner_new_alg: SigAlg,
    pub rollback_to_seq: u64,
    pub revoked_device_pubkeys: BTreeSet<Ed25519PublicKey>,
    pub gmk_epoch: u64,
    pub key_commit: KeyCommit,
    pub recovery_wrap: WrappedGmk,
    pub directory: EncryptedDirectory,
    pub ns1_rotate_sig: Ed25519Signature,
}

/// `RotateRecoveryKey` operation payload (co-signed by BOTH `pk_owner` AND `pk_recovery`;
/// spine op, never compacted; atomically rotates `GMK` wrapped to `ek_recovery_new` and carries
/// mandatory dual zero-CBOR `ns1` recovery-rotation attestation signatures).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateRecoveryKeyOp {
    pub new_recovery_epoch: u64,
    pub pk_recovery_new: Ed25519PublicKey,
    pub pk_recovery_new_alg: SigAlg,
    pub ek_recovery_new: HybridKemPublicKey,
    pub enc_dk_recovery_new: EncryptedRecoveryDk,
    pub gmk_epoch: u64,
    pub key_commit: KeyCommit,
    pub recovery_wrap: WrappedGmk,
    pub directory: EncryptedDirectory,
    pub ns1_recovery_rotate_owner_sig: Ed25519Signature,
    pub ns1_recovery_rotate_old_sig: Ed25519Signature,
}

/// All 14 Layer-0 linear authority log operations matching `formal/hogman_v2.qnt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LogOp {
    Genesis(Box<GenesisOp>),
    AddDevice(Box<AddDeviceOp>),
    RevokeDevice(Box<RevokeDeviceOp>),
    Relink(Box<RelinkOp>),
    GrantSubPenAdmin(GrantSubPenAdminOp),
    RevokeSubPenAdmin(RevokeSubPenAdminOp),
    SubPenAddMember(SubPenAddMemberOp),
    SubPenRemoveMember(SubPenRemoveMemberOp),
    IssueCertGrant(IssueCertGrantOp),
    RevokeGrant(RevokeGrantOp),
    EmitCheckpoint(EmitCheckpointOp),
    RaiseAlgFloor(RaiseAlgFloorOp),
    RotateOwner(Box<RotateOwnerOp>),
    RotateRecoveryKey(Box<RotateRecoveryKeyOp>),
}

impl LogOp {
    /// Returns `true` for spine ops (`Genesis`, `RotateOwner`, `RotateRecoveryKey`)
    /// which compaction MUST NEVER prune.
    pub const fn is_spine_op(&self) -> bool {
        matches!(
            self,
            Self::Genesis(_) | Self::RotateOwner(_) | Self::RotateRecoveryKey(_)
        )
    }

    /// Returns `true` for ops that rotate `GMK` and carry a mandatory `recovery_wrap`.
    pub const fn is_gmk_rotate_op(&self) -> bool {
        matches!(
            self,
            Self::Genesis(_)
                | Self::RevokeDevice(_)
                | Self::Relink(_)
                | Self::RotateOwner(_)
                | Self::RotateRecoveryKey(_)
        )
    }

    /// Returns the canonical Quint operation name.
    pub const fn op_name(&self) -> &'static str {
        match self {
            Self::Genesis(_) => "Genesis",
            Self::AddDevice(_) => "AddDevice",
            Self::RevokeDevice(_) => "RevokeDevice",
            Self::Relink(_) => "Relink",
            Self::GrantSubPenAdmin(_) => "GrantSubPenAdmin",
            Self::RevokeSubPenAdmin(_) => "RevokeSubPenAdmin",
            Self::SubPenAddMember(_) => "SubPenAddMember",
            Self::SubPenRemoveMember(_) => "SubPenRemoveMember",
            Self::IssueCertGrant(_) => "IssueCertGrant",
            Self::RevokeGrant(_) => "RevokeGrant",
            Self::EmitCheckpoint(_) => "EmitCheckpoint",
            Self::RaiseAlgFloor(_) => "RaiseAlgFloor",
            Self::RotateOwner(_) => "RotateOwner",
            Self::RotateRecoveryKey(_) => "RotateRecoveryKey",
        }
    }

    /// Extracts `(gmk_epoch, key_commit, recovery_wrap)` for any GMK-bearing operation.
    pub fn recovery_wrap_info(&self) -> Option<(u64, &KeyCommit, &WrappedGmk)> {
        match self {
            Self::Genesis(g) => Some((1, &g.key_commit, &g.recovery_wrap)),
            Self::RevokeDevice(r) => Some((r.gmk_epoch, &r.key_commit, &r.recovery_wrap)),
            Self::Relink(r) => Some((r.gmk_epoch, &r.key_commit, &r.recovery_wrap)),
            Self::RotateOwner(r) => Some((r.gmk_epoch, &r.key_commit, &r.recovery_wrap)),
            Self::RotateRecoveryKey(r) => Some((r.gmk_epoch, &r.key_commit, &r.recovery_wrap)),
            _ => None,
        }
    }
}

impl CanonicalCbor for LogOp {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        match self {
            Self::Genesis(g) => {
                map.insert(0, cbor_u64(1))
                    .insert(1, cbor_bytes(g.pk_owner.as_bytes().as_slice()))
                    .insert(2, cbor_u16(g.owner_key_alg.as_u16()))
                    .insert(3, cbor_bytes(g.pk_recovery.as_bytes().as_slice()))
                    .insert(4, cbor_u16(g.recovery_key_alg.as_u16()))
                    .insert(5, g.ek_recovery.to_cbor_value()?)
                    .insert(6, g.enc_dk_recovery.to_cbor_value()?)
                    .insert(7, cbor_bytes(g.initial_device_pubkey.as_bytes().as_slice()))
                    .insert(8, cbor_u16(g.initial_device_key_alg.as_u16()))
                    .insert(9, g.initial_device_ek.to_cbor_value()?)
                    .insert(
                        10,
                        cbor_bytes(g.initial_device_pop.signature.as_bytes().as_slice()),
                    )
                    .insert(11, Value::Bool(g.initial_device_is_host))
                    .insert(12, g.initial_device_wrap.to_cbor_value()?)
                    .insert(13, g.recovery_wrap.to_cbor_value()?)
                    .insert(14, cbor_bytes(g.key_commit.as_bytes().as_slice()))
                    .insert(15, g.directory.to_cbor_value()?)
                    .insert(16, cbor_u16(g.min_sig_alg.as_u16()))
                    .insert(17, cbor_u16(g.min_wrap_alg.as_u16()));
            }
            Self::AddDevice(a) => {
                map.insert(0, cbor_u64(2))
                    .insert(1, cbor_bytes(a.device_pubkey.as_bytes().as_slice()))
                    .insert(2, cbor_u16(a.device_key_alg.as_u16()))
                    .insert(3, a.device_ek.to_cbor_value()?)
                    .insert(4, cbor_bytes(a.device_pop.signature.as_bytes().as_slice()))
                    .insert(5, Value::Bool(a.is_host))
                    .insert(6, a.device_wrap.to_cbor_value()?);
            }
            Self::RevokeDevice(r) => {
                map.insert(0, cbor_u64(3))
                    .insert(1, cbor_bytes(r.device_pubkey.as_bytes().as_slice()))
                    .insert(2, cbor_u64(r.gmk_epoch))
                    .insert(3, cbor_bytes(r.key_commit.as_bytes().as_slice()))
                    .insert(4, r.recovery_wrap.to_cbor_value()?)
                    .insert(5, r.directory.to_cbor_value()?);
            }
            Self::Relink(r) => {
                map.insert(0, cbor_u64(4))
                    .insert(1, cbor_bytes(r.old_device_pubkey.as_bytes().as_slice()))
                    .insert(2, cbor_bytes(r.new_device_pubkey.as_bytes().as_slice()))
                    .insert(3, cbor_u16(r.new_device_key_alg.as_u16()))
                    .insert(4, r.new_device_ek.to_cbor_value()?)
                    .insert(
                        5,
                        cbor_bytes(r.new_device_pop.signature.as_bytes().as_slice()),
                    )
                    .insert(6, Value::Bool(r.is_host))
                    .insert(7, cbor_u64(r.gmk_epoch))
                    .insert(8, cbor_bytes(r.key_commit.as_bytes().as_slice()))
                    .insert(9, r.recovery_wrap.to_cbor_value()?)
                    .insert(10, r.directory.to_cbor_value()?);
            }
            Self::GrantSubPenAdmin(g) => {
                map.insert(0, cbor_u64(5))
                    .insert(1, cbor_bytes(g.subpen_id.as_bytes().as_slice()))
                    .insert(2, cbor_bytes(g.device_pubkey.as_bytes().as_slice()))
                    .insert(3, cbor_bytes(g.dns_scope_commit.as_bytes().as_slice()))
                    .insert(4, cbor_bytes(g.ns1_delegation_sig.as_bytes().as_slice()));
            }
            Self::RevokeSubPenAdmin(r) => {
                map.insert(0, cbor_u64(6))
                    .insert(1, cbor_bytes(r.subpen_id.as_bytes().as_slice()))
                    .insert(2, cbor_bytes(r.device_pubkey.as_bytes().as_slice()));
            }
            Self::SubPenAddMember(a) => {
                map.insert(0, cbor_u64(7))
                    .insert(1, cbor_bytes(a.subpen_id.as_bytes().as_slice()))
                    .insert(2, cbor_bytes(a.device_pubkey.as_bytes().as_slice()));
            }
            Self::SubPenRemoveMember(r) => {
                map.insert(0, cbor_u64(8))
                    .insert(1, cbor_bytes(r.subpen_id.as_bytes().as_slice()))
                    .insert(2, cbor_bytes(r.device_pubkey.as_bytes().as_slice()));
            }
            Self::IssueCertGrant(i) => {
                map.insert(0, cbor_u64(9))
                    .insert(1, cbor_bytes(i.grant_id.as_bytes().as_slice()))
                    .insert(2, cbor_bytes(i.host_pubkey.as_bytes().as_slice()))
                    .insert(3, i.scope.to_cbor_value()?)
                    .insert(4, cbor_i64(i.expires_at_unix))
                    .insert(5, cbor_bytes(i.ns1_grant_sig.as_bytes().as_slice()));
            }
            Self::RevokeGrant(r) => {
                map.insert(0, cbor_u64(10))
                    .insert(1, cbor_bytes(r.grant_id.as_bytes().as_slice()));
            }
            Self::EmitCheckpoint(c) => {
                map.insert(0, cbor_u64(11))
                    .insert(1, cbor_bytes(c.checkpoint_blob_hash.as_bytes().as_slice()));
            }
            Self::RaiseAlgFloor(f) => {
                map.insert(0, cbor_u64(12))
                    .insert(1, cbor_u16(f.new_min_sig_alg.as_u16()))
                    .insert(2, cbor_u16(f.new_min_wrap_alg.as_u16()));
            }
            Self::RotateOwner(r) => {
                let revoked_arr: Vec<Value> = r
                    .revoked_device_pubkeys
                    .iter()
                    .map(|pk| cbor_bytes(pk.as_bytes().as_slice()))
                    .collect();
                map.insert(0, cbor_u64(13))
                    .insert(1, cbor_u64(r.new_owner_epoch))
                    .insert(2, cbor_bytes(r.pk_owner_new.as_bytes().as_slice()))
                    .insert(3, cbor_u16(r.pk_owner_new_alg.as_u16()))
                    .insert(4, cbor_u64(r.rollback_to_seq))
                    .insert(5, Value::Array(revoked_arr))
                    .insert(6, cbor_u64(r.gmk_epoch))
                    .insert(7, cbor_bytes(r.key_commit.as_bytes().as_slice()))
                    .insert(8, r.recovery_wrap.to_cbor_value()?)
                    .insert(9, r.directory.to_cbor_value()?)
                    .insert(10, cbor_bytes(r.ns1_rotate_sig.as_bytes().as_slice()));
            }
            Self::RotateRecoveryKey(r) => {
                map.insert(0, cbor_u64(14))
                    .insert(1, cbor_u64(r.new_recovery_epoch))
                    .insert(2, cbor_bytes(r.pk_recovery_new.as_bytes().as_slice()))
                    .insert(3, cbor_u16(r.pk_recovery_new_alg.as_u16()))
                    .insert(4, r.ek_recovery_new.to_cbor_value()?)
                    .insert(5, r.enc_dk_recovery_new.to_cbor_value()?)
                    .insert(6, cbor_u64(r.gmk_epoch))
                    .insert(7, cbor_bytes(r.key_commit.as_bytes().as_slice()))
                    .insert(8, r.recovery_wrap.to_cbor_value()?)
                    .insert(9, r.directory.to_cbor_value()?)
                    .insert(
                        10,
                        cbor_bytes(r.ns1_recovery_rotate_owner_sig.as_bytes().as_slice()),
                    )
                    .insert(
                        11,
                        cbor_bytes(r.ns1_recovery_rotate_old_sig.as_bytes().as_slice()),
                    );
            }
        }
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let tag = expect_u64(r.take_required(0)?)?;
        let op = match tag {
            1 => {
                let g = GenesisOp {
                    pk_owner: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                        r.take_required(1)?,
                    )?),
                    owner_key_alg: SigAlg::from_u16(expect_u16(r.take_required(2)?)?)?,
                    pk_recovery: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                        r.take_required(3)?,
                    )?),
                    recovery_key_alg: SigAlg::from_u16(expect_u16(r.take_required(4)?)?)?,
                    ek_recovery: HybridKemPublicKey::from_cbor_value(r.take_required(5)?)?,
                    enc_dk_recovery: EncryptedRecoveryDk::from_cbor_value(r.take_required(6)?)?,
                    initial_device_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                        r.take_required(7)?,
                    )?),
                    initial_device_key_alg: SigAlg::from_u16(expect_u16(r.take_required(8)?)?)?,
                    initial_device_ek: HybridKemPublicKey::from_cbor_value(r.take_required(9)?)?,
                    initial_device_pop: DeviceKeyPop {
                        signature: Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(
                            r.take_required(10)?,
                        )?),
                    },
                    initial_device_is_host: expect_bool(r.take_required(11)?)?,
                    initial_device_wrap: WrappedGmk::from_cbor_value(r.take_required(12)?)?,
                    recovery_wrap: WrappedGmk::from_cbor_value(r.take_required(13)?)?,
                    key_commit: KeyCommit(expect_fixed_bytes::<32>(r.take_required(14)?)?),
                    directory: EncryptedDirectory::from_cbor_value(r.take_required(15)?)?,
                    min_sig_alg: SigAlg::from_u16(expect_u16(r.take_required(16)?)?)?,
                    min_wrap_alg: WrapAlg::from_u16(expect_u16(r.take_required(17)?)?)?,
                };
                Self::Genesis(Box::new(g))
            }
            2 => {
                let a = AddDeviceOp {
                    device_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                        r.take_required(1)?,
                    )?),
                    device_key_alg: SigAlg::from_u16(expect_u16(r.take_required(2)?)?)?,
                    device_ek: HybridKemPublicKey::from_cbor_value(r.take_required(3)?)?,
                    device_pop: DeviceKeyPop {
                        signature: Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(
                            r.take_required(4)?,
                        )?),
                    },
                    is_host: expect_bool(r.take_required(5)?)?,
                    device_wrap: WrappedGmk::from_cbor_value(r.take_required(6)?)?,
                };
                Self::AddDevice(Box::new(a))
            }
            3 => {
                let op = RevokeDeviceOp {
                    device_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                        r.take_required(1)?,
                    )?),
                    gmk_epoch: expect_u64(r.take_required(2)?)?,
                    key_commit: KeyCommit(expect_fixed_bytes::<32>(r.take_required(3)?)?),
                    recovery_wrap: WrappedGmk::from_cbor_value(r.take_required(4)?)?,
                    directory: EncryptedDirectory::from_cbor_value(r.take_required(5)?)?,
                };
                Self::RevokeDevice(Box::new(op))
            }
            4 => {
                let op = RelinkOp {
                    old_device_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                        r.take_required(1)?,
                    )?),
                    new_device_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                        r.take_required(2)?,
                    )?),
                    new_device_key_alg: SigAlg::from_u16(expect_u16(r.take_required(3)?)?)?,
                    new_device_ek: HybridKemPublicKey::from_cbor_value(r.take_required(4)?)?,
                    new_device_pop: DeviceKeyPop {
                        signature: Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(
                            r.take_required(5)?,
                        )?),
                    },
                    is_host: expect_bool(r.take_required(6)?)?,
                    gmk_epoch: expect_u64(r.take_required(7)?)?,
                    key_commit: KeyCommit(expect_fixed_bytes::<32>(r.take_required(8)?)?),
                    recovery_wrap: WrappedGmk::from_cbor_value(r.take_required(9)?)?,
                    directory: EncryptedDirectory::from_cbor_value(r.take_required(10)?)?,
                };
                Self::Relink(Box::new(op))
            }
            5 => Self::GrantSubPenAdmin(GrantSubPenAdminOp {
                subpen_id: SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(r.take_required(1)?)?),
                device_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                    r.take_required(2)?,
                )?),
                dns_scope_commit: DnsScopeCommit(expect_fixed_bytes::<32>(r.take_required(3)?)?),
                ns1_delegation_sig: Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(
                    r.take_required(4)?,
                )?),
            }),
            6 => Self::RevokeSubPenAdmin(RevokeSubPenAdminOp {
                subpen_id: SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(r.take_required(1)?)?),
                device_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                    r.take_required(2)?,
                )?),
            }),
            7 => Self::SubPenAddMember(SubPenAddMemberOp {
                subpen_id: SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(r.take_required(1)?)?),
                device_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                    r.take_required(2)?,
                )?),
            }),
            8 => Self::SubPenRemoveMember(SubPenRemoveMemberOp {
                subpen_id: SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(r.take_required(1)?)?),
                device_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                    r.take_required(2)?,
                )?),
            }),
            9 => {
                let expires_at_unix = expect_i64(r.take_required(4)?)?;
                if expires_at_unix <= 0 {
                    return Err(DagError::CanonicalCbor(
                        "IssueCertGrant expires_at_unix must be > 0".to_owned(),
                    ));
                }
                Self::IssueCertGrant(IssueCertGrantOp {
                    grant_id: GrantId(expect_fixed_bytes::<GRANT_ID_LEN>(r.take_required(1)?)?),
                    host_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                        r.take_required(2)?,
                    )?),
                    scope: CertGrantScope::from_cbor_value(r.take_required(3)?)?,
                    expires_at_unix,
                    ns1_grant_sig: Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(
                        r.take_required(5)?,
                    )?),
                })
            }
            10 => Self::RevokeGrant(RevokeGrantOp {
                grant_id: GrantId(expect_fixed_bytes::<GRANT_ID_LEN>(r.take_required(1)?)?),
            }),
            11 => Self::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: EntryHash(expect_fixed_bytes::<32>(r.take_required(1)?)?),
            }),
            12 => Self::RaiseAlgFloor(RaiseAlgFloorOp {
                new_min_sig_alg: SigAlg::from_u16(expect_u16(r.take_required(1)?)?)?,
                new_min_wrap_alg: WrapAlg::from_u16(expect_u16(r.take_required(2)?)?)?,
            }),
            13 => {
                let mut revoked = BTreeSet::new();
                let mut prev: Option<Ed25519PublicKey> = None;
                for item in expect_array(r.take_required(5)?)? {
                    let pk = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(item)?);
                    if let Some(p) = prev
                        && pk <= p
                    {
                        return Err(DagError::CanonicalCbor(
                            "revoked_device_pubkeys must be strictly sorted and unique".to_owned(),
                        ));
                    }
                    prev = Some(pk);
                    revoked.insert(pk);
                }
                let op = RotateOwnerOp {
                    new_owner_epoch: expect_u64(r.take_required(1)?)?,
                    pk_owner_new: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                        r.take_required(2)?,
                    )?),
                    pk_owner_new_alg: SigAlg::from_u16(expect_u16(r.take_required(3)?)?)?,
                    rollback_to_seq: expect_u64(r.take_required(4)?)?,
                    revoked_device_pubkeys: revoked,
                    gmk_epoch: expect_u64(r.take_required(6)?)?,
                    key_commit: KeyCommit(expect_fixed_bytes::<32>(r.take_required(7)?)?),
                    recovery_wrap: WrappedGmk::from_cbor_value(r.take_required(8)?)?,
                    directory: EncryptedDirectory::from_cbor_value(r.take_required(9)?)?,
                    ns1_rotate_sig: Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(
                        r.take_required(10)?,
                    )?),
                };
                Self::RotateOwner(Box::new(op))
            }
            14 => {
                let op = RotateRecoveryKeyOp {
                    new_recovery_epoch: expect_u64(r.take_required(1)?)?,
                    pk_recovery_new: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                        r.take_required(2)?,
                    )?),
                    pk_recovery_new_alg: SigAlg::from_u16(expect_u16(r.take_required(3)?)?)?,
                    ek_recovery_new: HybridKemPublicKey::from_cbor_value(r.take_required(4)?)?,
                    enc_dk_recovery_new: EncryptedRecoveryDk::from_cbor_value(
                        r.take_required(5)?,
                    )?,
                    gmk_epoch: expect_u64(r.take_required(6)?)?,
                    key_commit: KeyCommit(expect_fixed_bytes::<32>(r.take_required(7)?)?),
                    recovery_wrap: WrappedGmk::from_cbor_value(r.take_required(8)?)?,
                    directory: EncryptedDirectory::from_cbor_value(r.take_required(9)?)?,
                    ns1_recovery_rotate_owner_sig: Ed25519Signature(
                        expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(10)?)?,
                    ),
                    ns1_recovery_rotate_old_sig: Ed25519Signature(
                        expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(11)?)?,
                    ),
                };
                Self::RotateRecoveryKey(Box::new(op))
            }
            other => {
                return Err(DagError::CanonicalCbor(format!(
                    "unknown LogOp discriminant {other}"
                )));
            }
        };
        r.finish()?;
        Ok(op)
    }
}

/// Unsigned Layer-0 linear authority log entry body.
///
/// Its canonical integer-keyed CBOR bytes are hashed as
/// `entry_hash = BLAKE3("hogman-v2-entry-hash" || canonical_cbor(self))`, which is
/// then signed by `author` (and `co_signer` for `RotateRecoveryKey`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedLogEntry {
    pub protocol_version: u16,
    pub group_id: GroupId,
    pub seq: u64,
    pub prev_hash: EntryHash,
    pub owner_epoch: u64,
    pub recovery_epoch: u64,
    pub author: Ed25519PublicKey,
    pub co_signer: Option<Ed25519PublicKey>,
    pub sig_alg: SigAlg,
    pub wrap_alg: Option<WrapAlg>,
    pub op: LogOp,
}

impl UnsignedLogEntry {
    /// Computes the canonical unsigned body hash `BLAKE3("hogman-v2-entry-hash" || canonical_cbor)`.
    pub fn entry_hash(&self) -> Result<EntryHash> {
        let bytes = self.to_canonical_cbor()?;
        Ok(EntryHash(entry_hash(&bytes)))
    }

    /// Signs a single-signer Layer-0 entry (`co_signer` must be `None`).
    pub fn sign(self, author_sk: &Ed25519SecretKey) -> Result<SignedLogEntry> {
        if self.co_signer.is_some() {
            return Err(DagError::InvalidLog(
                "cannot use single-signer sign() when co_signer is set".to_owned(),
            ));
        }
        if author_sk.public_key() != self.author {
            return Err(DagError::InvalidKey(
                "signing key does not match entry author".to_owned(),
            ));
        }
        let hash = self.entry_hash()?;
        let signature = author_sk.sign(hash.as_bytes());
        Ok(SignedLogEntry {
            body: self,
            signature,
            co_signature: None,
        })
    }

    /// Co-signs a `RotateRecoveryKey` entry with BOTH `pk_owner` (`author_sk`)
    /// and `pk_recovery` (`co_signer_sk`).
    pub fn co_sign(
        self,
        author_sk: &Ed25519SecretKey,
        co_signer_sk: &Ed25519SecretKey,
    ) -> Result<SignedLogEntry> {
        let Some(expected_co) = self.co_signer else {
            return Err(DagError::InvalidLog(
                "co_sign() requires co_signer to be Some".to_owned(),
            ));
        };
        if author_sk.public_key() != self.author {
            return Err(DagError::InvalidKey(
                "author signing key does not match entry author".to_owned(),
            ));
        }
        if co_signer_sk.public_key() != expected_co {
            return Err(DagError::InvalidKey(
                "co_signer signing key does not match entry co_signer".to_owned(),
            ));
        }
        let hash = self.entry_hash()?;
        let signature = author_sk.sign(hash.as_bytes());
        let co_signature = co_signer_sk.sign(hash.as_bytes());
        Ok(SignedLogEntry {
            body: self,
            signature,
            co_signature: Some(co_signature),
        })
    }
}

impl CanonicalCbor for UnsignedLogEntry {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u16(self.protocol_version))
            .insert(1, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(2, cbor_u64(self.seq))
            .insert(3, cbor_bytes(self.prev_hash.as_bytes().as_slice()))
            .insert(4, cbor_u64(self.owner_epoch))
            .insert(5, cbor_u64(self.recovery_epoch))
            .insert(6, cbor_bytes(self.author.as_bytes().as_slice()))
            .insert_opt(
                7,
                self.co_signer
                    .map(|pk| cbor_bytes(pk.as_bytes().as_slice())),
            )
            .insert(8, cbor_u16(self.sig_alg.as_u16()))
            .insert_opt(9, self.wrap_alg.map(|wa| cbor_u16(wa.as_u16())))
            .insert(10, self.op.to_cbor_value()?);
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let protocol_version = expect_u16(r.take_required(0)?)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(1)?)?);
        let seq = expect_u64(r.take_required(2)?)?;
        let prev_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(3)?)?);
        let owner_epoch = expect_u64(r.take_required(4)?)?;
        let recovery_epoch = expect_u64(r.take_required(5)?)?;
        let author = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(6)?)?);
        let co_signer = match r.take_optional(7) {
            Some(v) => Some(Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(v)?)),
            None => None,
        };
        let sig_alg = SigAlg::from_u16(expect_u16(r.take_required(8)?)?)?;
        let wrap_alg = match r.take_optional(9) {
            Some(v) => Some(WrapAlg::from_u16(expect_u16(v)?)?),
            None => None,
        };
        let op = LogOp::from_cbor_value(r.take_required(10)?)?;
        r.finish()?;
        Ok(Self {
            protocol_version,
            group_id,
            seq,
            prev_hash,
            owner_epoch,
            recovery_epoch,
            author,
            co_signer,
            sig_alg,
            wrap_alg,
            op,
        })
    }
}

/// Signed Layer-0 authority log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLogEntry {
    pub body: UnsignedLogEntry,
    pub signature: Ed25519Signature,
    pub co_signature: Option<Ed25519Signature>,
}

impl SignedLogEntry {
    /// Computes the canonical unsigned body hash `entry_hash`.
    pub fn entry_hash(&self) -> Result<EntryHash> {
        self.body.entry_hash()
    }

    /// Performs strict V2.0 signature and co-signature verification (`verify_strict`),
    /// returning the canonical `EntryHash`.
    pub fn verify_signatures_strict(&self) -> Result<EntryHash> {
        if self.body.protocol_version != PROTOCOL_VERSION {
            return Err(DagError::InvalidLog(format!(
                "unsupported protocol_version {}, expected {PROTOCOL_VERSION}",
                self.body.protocol_version
            )));
        }
        if !self.body.sig_alg.is_implemented_v2_0() {
            return Err(DagError::Crypto(format!(
                "unsupported V2.0 signature algorithm {:?}",
                self.body.sig_alg
            )));
        }
        self.verify_ed25519_signatures_inner()
    }

    /// Verifies Ed25519 signature(s) and co-signature rules without checking `is_implemented_v2_0`
    /// (used internally by custom [`crate::state::EntryVerifier`] implementations).
    pub(crate) fn verify_ed25519_signatures_inner(&self) -> Result<EntryHash> {
        if self.body.protocol_version != PROTOCOL_VERSION {
            return Err(DagError::InvalidLog(format!(
                "unsupported protocol_version {}, expected {PROTOCOL_VERSION}",
                self.body.protocol_version
            )));
        }
        let hash = self.body.entry_hash()?;
        self.body
            .author
            .verify_strict(hash.as_bytes(), &self.signature)?;

        let requires_cosig = matches!(self.body.op, LogOp::RotateRecoveryKey(_));
        if requires_cosig {
            let co_pk = self.body.co_signer.ok_or_else(|| {
                DagError::Unauthorized("RotateRecoveryKey requires co_signer pk_recovery".to_owned())
            })?;
            let co_sig = self.co_signature.as_ref().ok_or_else(|| {
                DagError::Unauthorized(
                    "RotateRecoveryKey requires co_signature from pk_recovery".to_owned(),
                )
            })?;
            if co_pk == self.body.author {
                return Err(DagError::Unauthorized(
                    "RotateRecoveryKey author and co_signer must be distinct keys".to_owned(),
                ));
            }
            co_pk.verify_strict(hash.as_bytes(), co_sig)?;
        } else if self.body.co_signer.is_some() || self.co_signature.is_some() {
            return Err(DagError::InvalidLog(format!(
                "operation {} must not carry co_signer or co_signature",
                self.body.op.op_name()
            )));
        }

        Ok(hash)
    }
}

impl CanonicalCbor for SignedLogEntry {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, self.body.to_cbor_value()?)
            .insert(1, cbor_bytes(self.signature.as_bytes().as_slice()))
            .insert_opt(
                2,
                self.co_signature
                    .map(|s| cbor_bytes(s.as_bytes().as_slice())),
            );
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let body = UnsignedLogEntry::from_cbor_value(r.take_required(0)?)?;
        let signature =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(1)?)?);
        let co_signature = match r.take_optional(2) {
            Some(v) => Some(Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(v)?)),
            None => None,
        };
        r.finish()?;
        Ok(Self {
            body,
            signature,
            co_signature,
        })
    }
}

/// Out-of-line Checkpoint blob committed by hash in `EmitCheckpoint`.
///
/// Preserves the complete active roster, monotonic `revoked_pubkeys`, monotonic
/// `revoked_grants`, Sub-Pen delegations, active algorithm floors, and active
/// recovery parameters so clients can compact pre-checkpoint non-spine history
/// without losing revocation or recovery safety.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointBlob {
    pub group_id: GroupId,
    pub seq: u64,
    pub prev_hash: EntryHash,
    pub owner_epoch: u64,
    pub recovery_epoch: u64,
    pub pk_owner: Ed25519PublicKey,
    pub owner_key_alg: SigAlg,
    pub pk_recovery: Ed25519PublicKey,
    pub recovery_key_alg: SigAlg,
    pub ek_recovery: HybridKemPublicKey,
    pub min_sig_alg: SigAlg,
    pub min_wrap_alg: WrapAlg,
    pub gmk_epoch: u64,
    pub max_seen_gmk_epoch: u64,
    pub key_commit: KeyCommit,
    pub active_devices: BTreeMap<Ed25519PublicKey, DeviceRecord>,
    pub revoked_pubkeys: BTreeSet<Ed25519PublicKey>,
    pub subpen_members: BTreeMap<SubPenId, BTreeSet<Ed25519PublicKey>>,
    pub subpen_admins: BTreeMap<SubPenId, BTreeSet<Ed25519PublicKey>>,
    pub subpen_commits: BTreeMap<SubPenId, DnsScopeCommit>,
    #[serde(with = "serde_subpen_delegations")]
    pub subpen_admin_delegations: BTreeMap<(SubPenId, Ed25519PublicKey), SubPenAdminDelegation>,
    pub active_grants: BTreeMap<GrantId, CertGrant>,
    pub revoked_grants: BTreeSet<GrantId>,
    pub genesis_pk_owner: Ed25519PublicKey,
    pub genesis_pk_recovery: Ed25519PublicKey,
    pub key_rotations: Vec<KeyRotationProof>,
}

mod serde_subpen_delegations {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::SubPenAdminDelegation;
    use crate::crypto::{Ed25519PublicKey, SubPenId};

    #[derive(Serialize, Deserialize)]
    struct Entry {
        subpen_id: SubPenId,
        device_pubkey: Ed25519PublicKey,
        delegation: SubPenAdminDelegation,
    }

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<(SubPenId, Ed25519PublicKey), SubPenAdminDelegation>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let entries: Vec<Entry> = map
            .iter()
            .map(|(&(subpen_id, device_pubkey), &delegation)| Entry {
                subpen_id,
                device_pubkey,
                delegation,
            })
            .collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<BTreeMap<(SubPenId, Ed25519PublicKey), SubPenAdminDelegation>, D::Error>
    {
        let entries: Vec<Entry> = Vec::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for e in entries {
            out.insert((e.subpen_id, e.device_pubkey), e.delegation);
        }
        Ok(out)
    }
}

impl CheckpointBlob {
    /// Computes `BLAKE3("hogman-v2-checkpoint-blob" || canonical_cbor(self))`.
    pub fn blob_hash(&self) -> Result<EntryHash> {
        let bytes = self.to_canonical_cbor()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(CHECKPOINT_BLOB_DOMAIN);
        hasher.update(&bytes);
        Ok(EntryHash(*hasher.finalize().as_bytes()))
    }
}

impl CanonicalCbor for CheckpointBlob {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut active_arr = Vec::with_capacity(self.active_devices.len());
        for dev in self.active_devices.values() {
            active_arr.push(dev.to_cbor_value()?);
        }

        let revoked_pks_arr: Vec<Value> = self
            .revoked_pubkeys
            .iter()
            .map(|pk| cbor_bytes(pk.as_bytes().as_slice()))
            .collect();

        let mut sp_members_arr = Vec::with_capacity(self.subpen_members.len());
        for (sp_id, devs) in &self.subpen_members {
            let mut item = CborMapBuilder::new();
            let dev_vals: Vec<Value> = devs
                .iter()
                .map(|pk| cbor_bytes(pk.as_bytes().as_slice()))
                .collect();
            item.insert(0, cbor_bytes(sp_id.as_bytes().as_slice()))
                .insert(1, Value::Array(dev_vals));
            sp_members_arr.push(item.build());
        }

        let mut sp_admins_arr = Vec::with_capacity(self.subpen_admins.len());
        for (sp_id, devs) in &self.subpen_admins {
            let mut item = CborMapBuilder::new();
            let dev_vals: Vec<Value> = devs
                .iter()
                .map(|pk| cbor_bytes(pk.as_bytes().as_slice()))
                .collect();
            item.insert(0, cbor_bytes(sp_id.as_bytes().as_slice()))
                .insert(1, Value::Array(dev_vals));
            sp_admins_arr.push(item.build());
        }

        let mut sp_commits_arr = Vec::with_capacity(self.subpen_commits.len());
        for (sp_id, commit) in &self.subpen_commits {
            let mut item = CborMapBuilder::new();
            item.insert(0, cbor_bytes(sp_id.as_bytes().as_slice()))
                .insert(1, cbor_bytes(commit.as_bytes().as_slice()));
            sp_commits_arr.push(item.build());
        }

        let mut active_grants_arr = Vec::with_capacity(self.active_grants.len());
        for grant in self.active_grants.values() {
            active_grants_arr.push(grant.to_cbor_value()?);
        }

        let revoked_grants_arr: Vec<Value> = self
            .revoked_grants
            .iter()
            .map(|gid| cbor_bytes(gid.as_bytes().as_slice()))
            .collect();

        let mut sp_delegations_arr = Vec::with_capacity(self.subpen_admin_delegations.len());
        for (&(sp_id, dev_pk), delegation) in &self.subpen_admin_delegations {
            let mut item = CborMapBuilder::new();
            item.insert(0, cbor_bytes(sp_id.as_bytes().as_slice()))
                .insert(1, cbor_bytes(dev_pk.as_bytes().as_slice()))
                .insert(2, delegation.to_cbor_value()?);
            sp_delegations_arr.push(item.build());
        }

        let mut key_rotations_arr = Vec::with_capacity(self.key_rotations.len());
        for rot in &self.key_rotations {
            key_rotations_arr.push(rot.to_cbor_value()?);
        }

        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_u64(self.seq))
            .insert(2, cbor_bytes(self.prev_hash.as_bytes().as_slice()))
            .insert(3, cbor_u64(self.owner_epoch))
            .insert(4, cbor_u64(self.recovery_epoch))
            .insert(5, cbor_bytes(self.pk_owner.as_bytes().as_slice()))
            .insert(6, cbor_u16(self.owner_key_alg.as_u16()))
            .insert(7, cbor_bytes(self.pk_recovery.as_bytes().as_slice()))
            .insert(8, cbor_u16(self.recovery_key_alg.as_u16()))
            .insert(9, self.ek_recovery.to_cbor_value()?)
            .insert(10, cbor_u16(self.min_sig_alg.as_u16()))
            .insert(11, cbor_u16(self.min_wrap_alg.as_u16()))
            .insert(12, cbor_u64(self.gmk_epoch))
            .insert(13, cbor_u64(self.max_seen_gmk_epoch))
            .insert(14, cbor_bytes(self.key_commit.as_bytes().as_slice()))
            .insert(15, Value::Array(active_arr))
            .insert(16, Value::Array(revoked_pks_arr))
            .insert(17, Value::Array(sp_members_arr))
            .insert(18, Value::Array(sp_admins_arr))
            .insert(19, Value::Array(sp_commits_arr))
            .insert(20, Value::Array(active_grants_arr))
            .insert(21, Value::Array(revoked_grants_arr))
            .insert(22, Value::Array(sp_delegations_arr))
            .insert(23, cbor_bytes(self.genesis_pk_owner.as_bytes().as_slice()))
            .insert(
                24,
                cbor_bytes(self.genesis_pk_recovery.as_bytes().as_slice()),
            )
            .insert(25, Value::Array(key_rotations_arr));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let seq = expect_u64(r.take_required(1)?)?;
        let prev_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(2)?)?);
        let owner_epoch = expect_u64(r.take_required(3)?)?;
        let recovery_epoch = expect_u64(r.take_required(4)?)?;
        let pk_owner = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(5)?)?);
        let owner_key_alg = SigAlg::from_u16(expect_u16(r.take_required(6)?)?)?;
        let pk_recovery =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(7)?)?);
        let recovery_key_alg = SigAlg::from_u16(expect_u16(r.take_required(8)?)?)?;
        let ek_recovery = HybridKemPublicKey::from_cbor_value(r.take_required(9)?)?;
        let min_sig_alg = SigAlg::from_u16(expect_u16(r.take_required(10)?)?)?;
        let min_wrap_alg = WrapAlg::from_u16(expect_u16(r.take_required(11)?)?)?;
        let gmk_epoch = expect_u64(r.take_required(12)?)?;
        let max_seen_gmk_epoch = expect_u64(r.take_required(13)?)?;
        let key_commit = KeyCommit(expect_fixed_bytes::<32>(r.take_required(14)?)?);

        let mut active_devices = BTreeMap::new();
        let mut prev_dev: Option<Ed25519PublicKey> = None;
        for item in expect_array(r.take_required(15)?)? {
            let rec = DeviceRecord::from_cbor_value(item)?;
            if let Some(prev) = prev_dev
                && rec.device_pubkey <= prev
            {
                return Err(DagError::CanonicalCbor(
                    "CheckpointBlob active_devices must be strictly sorted and unique".to_owned(),
                ));
            }
            prev_dev = Some(rec.device_pubkey);
            active_devices.insert(rec.device_pubkey, rec);
        }

        let mut revoked_pubkeys = BTreeSet::new();
        let mut prev_rev_pk: Option<Ed25519PublicKey> = None;
        for item in expect_array(r.take_required(16)?)? {
            let pk = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(item)?);
            if let Some(prev) = prev_rev_pk
                && pk <= prev
            {
                return Err(DagError::CanonicalCbor(
                    "CheckpointBlob revoked_pubkeys must be strictly sorted and unique".to_owned(),
                ));
            }
            prev_rev_pk = Some(pk);
            revoked_pubkeys.insert(pk);
        }

        let mut subpen_members = BTreeMap::new();
        let mut prev_sp_members: Option<SubPenId> = None;
        for item in expect_array(r.take_required(17)?)? {
            let mut ir = CborMapReader::new(item)?;
            let sp_id = SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(ir.take_required(0)?)?);
            if let Some(prev) = prev_sp_members
                && sp_id <= prev
            {
                return Err(DagError::CanonicalCbor(
                    "CheckpointBlob subpen_members keys must be strictly sorted and unique"
                        .to_owned(),
                ));
            }
            prev_sp_members = Some(sp_id);
            let mut set = BTreeSet::new();
            let mut prev_member: Option<Ed25519PublicKey> = None;
            for d in expect_array(ir.take_required(1)?)? {
                let pk = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(d)?);
                if let Some(prev) = prev_member
                    && pk <= prev
                {
                    return Err(DagError::CanonicalCbor(
                        "CheckpointBlob subpen_members elements must be strictly sorted and unique"
                            .to_owned(),
                    ));
                }
                prev_member = Some(pk);
                set.insert(pk);
            }
            ir.finish()?;
            subpen_members.insert(sp_id, set);
        }

        let mut subpen_admins = BTreeMap::new();
        let mut prev_sp_admins: Option<SubPenId> = None;
        for item in expect_array(r.take_required(18)?)? {
            let mut ir = CborMapReader::new(item)?;
            let sp_id = SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(ir.take_required(0)?)?);
            if let Some(prev) = prev_sp_admins
                && sp_id <= prev
            {
                return Err(DagError::CanonicalCbor(
                    "CheckpointBlob subpen_admins keys must be strictly sorted and unique"
                        .to_owned(),
                ));
            }
            prev_sp_admins = Some(sp_id);
            let mut set = BTreeSet::new();
            let mut prev_admin: Option<Ed25519PublicKey> = None;
            for d in expect_array(ir.take_required(1)?)? {
                let pk = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(d)?);
                if let Some(prev) = prev_admin
                    && pk <= prev
                {
                    return Err(DagError::CanonicalCbor(
                        "CheckpointBlob subpen_admins elements must be strictly sorted and unique"
                            .to_owned(),
                    ));
                }
                prev_admin = Some(pk);
                set.insert(pk);
            }
            ir.finish()?;
            subpen_admins.insert(sp_id, set);
        }

        let mut subpen_commits = BTreeMap::new();
        let mut prev_sp_commits: Option<SubPenId> = None;
        for item in expect_array(r.take_required(19)?)? {
            let mut ir = CborMapReader::new(item)?;
            let sp_id = SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(ir.take_required(0)?)?);
            let commit = DnsScopeCommit(expect_fixed_bytes::<32>(ir.take_required(1)?)?);
            ir.finish()?;
            if let Some(prev) = prev_sp_commits
                && sp_id <= prev
            {
                return Err(DagError::CanonicalCbor(
                    "CheckpointBlob subpen_commits keys must be strictly sorted and unique"
                        .to_owned(),
                ));
            }
            prev_sp_commits = Some(sp_id);
            subpen_commits.insert(sp_id, commit);
        }

        let mut active_grants = BTreeMap::new();
        let mut prev_grant: Option<GrantId> = None;
        for item in expect_array(r.take_required(20)?)? {
            let g = CertGrant::from_cbor_value(item)?;
            if let Some(prev) = prev_grant
                && g.grant_id <= prev
            {
                return Err(DagError::CanonicalCbor(
                    "CheckpointBlob active_grants must be strictly sorted and unique".to_owned(),
                ));
            }
            prev_grant = Some(g.grant_id);
            active_grants.insert(g.grant_id, g);
        }

        let mut revoked_grants = BTreeSet::new();
        let mut prev_rev_grant: Option<GrantId> = None;
        for item in expect_array(r.take_required(21)?)? {
            let gid = GrantId(expect_fixed_bytes::<GRANT_ID_LEN>(item)?);
            if let Some(prev) = prev_rev_grant
                && gid <= prev
            {
                return Err(DagError::CanonicalCbor(
                    "CheckpointBlob revoked_grants must be strictly sorted and unique".to_owned(),
                ));
            }
            prev_rev_grant = Some(gid);
            revoked_grants.insert(gid);
        }

        let mut subpen_admin_delegations = BTreeMap::new();
        let mut prev_del_key: Option<(SubPenId, Ed25519PublicKey)> = None;
        for item in expect_array(r.take_required(22)?)? {
            let mut ir = CborMapReader::new(item)?;
            let sp_id = SubPenId(expect_fixed_bytes::<SUBPEN_ID_LEN>(ir.take_required(0)?)?);
            let dev_pk = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(ir.take_required(1)?)?);
            let delegation = SubPenAdminDelegation::from_cbor_value(ir.take_required(2)?)?;
            ir.finish()?;
            let key = (sp_id, dev_pk);
            if let Some(prev) = prev_del_key
                && key <= prev
            {
                return Err(DagError::CanonicalCbor(
                    "CheckpointBlob subpen_admin_delegations must be strictly sorted and unique"
                        .to_owned(),
                ));
            }
            prev_del_key = Some(key);
            subpen_admin_delegations.insert(key, delegation);
        }

        let genesis_pk_owner =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(23)?)?);
        let genesis_pk_recovery =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(24)?)?);
        let mut key_rotations = Vec::new();
        for item in expect_array(r.take_required(25)?)? {
            key_rotations.push(KeyRotationProof::from_cbor_value(item)?);
        }

        r.finish()?;
        Ok(Self {
            group_id,
            seq,
            prev_hash,
            owner_epoch,
            recovery_epoch,
            pk_owner,
            owner_key_alg,
            pk_recovery,
            recovery_key_alg,
            ek_recovery,
            min_sig_alg,
            min_wrap_alg,
            gmk_epoch,
            max_seen_gmk_epoch,
            key_commit,
            active_devices,
            revoked_pubkeys,
            subpen_members,
            subpen_admins,
            subpen_commits,
            subpen_admin_delegations,
            active_grants,
            revoked_grants,
            genesis_pk_owner,
            genesis_pk_recovery,
            key_rotations,
        })
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        let value = crate::cbor::decode_canonical_value_int_keys(bytes)?;
        let decoded = Self::from_cbor_value(&value)?;
        let reencoded = decoded.to_canonical_cbor()?;
        if reencoded.as_slice() != bytes {
            return Err(DagError::CanonicalCbor(
                "non-canonical CheckpointBlob CBOR encoding rejected by round-trip byte check"
                    .to_owned(),
            ));
        }
        Ok(decoded)
    }
}

/// Unsigned body of an out-of-log [`RevocationAck`] receipt overwritten per
/// `(group_id, host_pubkey)` on `hogman-registry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationAckBody {
    pub group_id: GroupId,
    pub host_pubkey: Ed25519PublicKey,
    pub owner_epoch: u64,
    pub acked_seq: u64,
    pub acked_entry_hash: EntryHash,
    pub timestamp_unix: u64,
}

impl RevocationAckBody {
    /// Computes `BLAKE3("hogman-v2-revocation-ack" || canonical_cbor(self))`.
    pub fn digest(&self) -> Result<[u8; 32]> {
        let bytes = self.to_canonical_cbor()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(REVOCATION_ACK_DOMAIN);
        hasher.update(&bytes);
        Ok(*hasher.finalize().as_bytes())
    }

    /// Signs this receipt with the host's Ed25519 signing key.
    pub fn sign(self, host_sk: &Ed25519SecretKey) -> Result<RevocationAck> {
        if host_sk.public_key() != self.host_pubkey {
            return Err(DagError::InvalidKey(
                "host signing key does not match RevocationAckBody.host_pubkey".to_owned(),
            ));
        }
        let digest = self.digest()?;
        let signature = host_sk.sign(&digest);
        Ok(RevocationAck {
            body: self,
            signature,
        })
    }
}

impl CanonicalCbor for RevocationAckBody {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_bytes(self.host_pubkey.as_bytes().as_slice()))
            .insert(2, cbor_u64(self.owner_epoch))
            .insert(3, cbor_u64(self.acked_seq))
            .insert(4, cbor_bytes(self.acked_entry_hash.as_bytes().as_slice()))
            .insert(5, cbor_u64(self.timestamp_unix));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let host_pubkey =
            Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(1)?)?);
        let owner_epoch = expect_u64(r.take_required(2)?)?;
        let acked_seq = expect_u64(r.take_required(3)?)?;
        let acked_entry_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(4)?)?);
        let timestamp_unix = expect_u64(r.take_required(5)?)?;
        r.finish()?;
        Ok(Self {
            group_id,
            host_pubkey,
            owner_epoch,
            acked_seq,
            acked_entry_hash,
            timestamp_unix,
        })
    }
}

/// Signed receipt emitted by `hostd` confirming local enforcement of Layer-0
/// revocations up to `acked_seq`. Stored outside the Layer-0 hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationAck {
    pub body: RevocationAckBody,
    pub signature: Ed25519Signature,
}

impl RevocationAck {
    /// Verifies the receipt signature using strict Ed25519 verification.
    pub fn verify(&self) -> Result<()> {
        let digest = self.body.digest()?;
        self.body
            .host_pubkey
            .verify_strict(&digest, &self.signature)
    }
}

impl CanonicalCbor for RevocationAck {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, self.body.to_cbor_value()?)
            .insert(1, cbor_bytes(self.signature.as_bytes().as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let body = RevocationAckBody::from_cbor_value(r.take_required(0)?)?;
        let signature =
            Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(1)?)?);
        r.finish()?;
        Ok(Self { body, signature })
    }
}
