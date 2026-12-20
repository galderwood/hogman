use std::collections::BTreeSet;

use ciborium::Value;
use serde::{Deserialize, Serialize};

use super::records::CertGrantScope;
use crate::acme_proof::FreshnessAttestation;
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_u16, cbor_u64,
    expect_array, expect_bool, expect_fixed_bytes, expect_i64, expect_u16, expect_u64,
};
use crate::crypto::{
    DeviceKeyPop, DnsScopeCommit, Ed25519PublicKey, Ed25519Signature, EncryptedDirectory,
    EntryHash, GrantId, GroupId, HybridKemPublicKey, KeyCommit, SigAlg, SubPenId, WrapAlg,
    WrappedGmk,
};
use crate::recovery::EncryptedRecoveryDk;
use crate::{
    DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GRANT_ID_LEN, GROUP_ID_DOMAIN, Result, SUBPEN_ID_LEN,
};

/// Maximum number of extra devices permitted in `RevokeDeviceOp.additional_device_pubkeys` (`#4680`).
pub const MAX_ADDITIONAL_REVOKE_DEVICES: usize = 64;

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
    /// Mandatory recovery-signed freshness attestation for Genesis `(owner_epoch=1,
    /// recovery_epoch=1, head_seq=0, head_hash=0)` (`M1`).
    pub freshness_attestation: FreshnessAttestation,
    /// Optional Layer-0 commitment to the active Owner's hybrid KEM encapsulation key
    /// (`BLAKE3("hogman-v2-owner-ek-hash" || owner_ek.to_canonical_cbor())`, CBOR key 19,
    /// omitted when `None` for byte-exact pre-v0.2.2 compatibility).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::crypto::serialize_opt_fixed_bytes",
        deserialize_with = "crate::crypto::deserialize_opt_fixed_bytes"
    )]
    pub owner_ek_hash: Option<[u8; 32]>,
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
///
/// Supports optional atomic multi-device revocation via `additional_device_pubkeys` (CBOR key 6,
/// omitted when empty so single-device revocations remain byte-for-byte identical to pre-v0.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeDeviceOp {
    pub device_pubkey: Ed25519PublicKey,
    pub gmk_epoch: u64,
    pub key_commit: KeyCommit,
    pub recovery_wrap: WrappedGmk,
    pub directory: EncryptedDirectory,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub additional_device_pubkeys: BTreeSet<Ed25519PublicKey>,
}

impl RevokeDeviceOp {
    /// Returns every device pubkey revoked by this operation (`device_pubkey` plus all keys
    /// in `additional_device_pubkeys`) in deterministic ascending order.
    pub fn all_revoked_devices(&self) -> BTreeSet<Ed25519PublicKey> {
        let mut all = self.additional_device_pubkeys.clone();
        all.insert(self.device_pubkey);
        all
    }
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
    /// Mandatory recovery-signed freshness attestation bound to `(group_id, new_owner_epoch,
    /// active_recovery_epoch, rollback_to_seq, prev_hash)` (`M1`).
    pub freshness_attestation: FreshnessAttestation,
    /// Optional Layer-0 commitment to the new Owner's hybrid KEM encapsulation key
    /// (CBOR key 12, omitted when `None` for byte-exact pre-v0.2.2 compatibility).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::crypto::serialize_opt_fixed_bytes",
        deserialize_with = "crate::crypto::deserialize_opt_fixed_bytes"
    )]
    pub owner_ek_hash: Option<[u8; 32]>,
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
    /// Mandatory freshness attestation signed by `sk_recovery_new` bound to
    /// `(group_id, active_owner_epoch, new_recovery_epoch, prev_seq, prev_hash)` (`M1`).
    pub freshness_attestation: FreshnessAttestation,
}

/// `SetDeviceHost` operation payload (Owner-only, CBOR tag 15; toggles a device's `is_host`
/// role without rotating `GMK`, atomically revoking all active `CertGrant`s for the device
/// when disabling host mode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetDeviceHostOp {
    pub device_pubkey: Ed25519PublicKey,
    pub is_host: bool,
}

/// `CommitOwnerEk` operation payload (Owner-only, one-shot per `owner_epoch`, CBOR tag 16;
/// commits `owner_ek_hash` on legacy pre-v0.2.2 pens or after a `RotateOwner` that omitted it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitOwnerEkOp {
    #[serde(
        serialize_with = "crate::crypto::serialize_fixed_bytes",
        deserialize_with = "crate::crypto::deserialize_fixed_bytes"
    )]
    pub owner_ek_hash: [u8; 32],
}

/// `DeletePen` operation payload (Owner-only, CBOR tag 17; enters the 72-hour pending-deletion
/// grace window during which only `CancelDelete` or `RotateOwner` is accepted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletePenOp {
    pub requested_at_unix: u64,
}

/// `CancelDelete` operation payload (signed by active `pk_owner` or `pk_recovery`, CBOR tag 18;
/// cancels the pending `DeletePen` at `delete_seq`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelDeleteOp {
    pub delete_seq: u64,
}

/// `SelfRevokeDevice` operation payload (self-signed by `device_pubkey`, CBOR tag 19;
/// leaves the pen without requiring another active device and without rotating `GMK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfRevokeDeviceOp {
    pub device_pubkey: Ed25519PublicKey,
}

/// All 19 Layer-0 linear authority log operations matching `formal/hogman_v2.qnt`.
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
    SetDeviceHost(SetDeviceHostOp),
    CommitOwnerEk(CommitOwnerEkOp),
    DeletePen(DeletePenOp),
    CancelDelete(CancelDeleteOp),
    SelfRevokeDevice(SelfRevokeDeviceOp),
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
            Self::SetDeviceHost(_) => "SetDeviceHost",
            Self::CommitOwnerEk(_) => "CommitOwnerEk",
            Self::DeletePen(_) => "DeletePen",
            Self::CancelDelete(_) => "CancelDelete",
            Self::SelfRevokeDevice(_) => "SelfRevokeDevice",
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
                    .insert(17, cbor_u16(g.min_wrap_alg.as_u16()))
                    .insert(18, g.freshness_attestation.to_cbor_value()?)
                    .insert_opt(19, g.owner_ek_hash.map(|h| cbor_bytes(h.as_slice())));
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
                if !r.additional_device_pubkeys.is_empty() {
                    if r.additional_device_pubkeys.len() > MAX_ADDITIONAL_REVOKE_DEVICES {
                        return Err(DagError::CanonicalCbor(format!(
                            "RevokeDevice additional_device_pubkeys exceeds maximum {MAX_ADDITIONAL_REVOKE_DEVICES} (got {})",
                            r.additional_device_pubkeys.len()
                        )));
                    }
                    if r.additional_device_pubkeys.contains(&r.device_pubkey) {
                        return Err(DagError::CanonicalCbor(
                            "RevokeDevice additional_device_pubkeys must not contain device_pubkey"
                                .to_owned(),
                        ));
                    }
                    let extra_arr: Vec<Value> = r
                        .additional_device_pubkeys
                        .iter()
                        .map(|pk| cbor_bytes(pk.as_bytes().as_slice()))
                        .collect();
                    map.insert(6, Value::Array(extra_arr));
                }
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
                    .insert(10, cbor_bytes(r.ns1_rotate_sig.as_bytes().as_slice()))
                    .insert(11, r.freshness_attestation.to_cbor_value()?)
                    .insert_opt(12, r.owner_ek_hash.map(|h| cbor_bytes(h.as_slice())));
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
                    )
                    .insert(12, r.freshness_attestation.to_cbor_value()?);
            }
            Self::SetDeviceHost(s) => {
                map.insert(0, cbor_u64(15))
                    .insert(1, cbor_bytes(s.device_pubkey.as_bytes().as_slice()))
                    .insert(2, Value::Bool(s.is_host));
            }
            Self::CommitOwnerEk(c) => {
                map.insert(0, cbor_u64(16))
                    .insert(1, cbor_bytes(c.owner_ek_hash.as_slice()));
            }
            Self::DeletePen(d) => {
                if d.requested_at_unix == 0
                    || d.requested_at_unix
                        .checked_add(crate::PEN_DELETE_GRACE_SECS)
                        .is_none_or(|t| i64::try_from(t).is_err())
                {
                    return Err(DagError::CanonicalCbor(
                        "DeletePen requested_at_unix must be > 0 and not overflow grace deadline i64"
                            .to_owned(),
                    ));
                }
                map.insert(0, cbor_u64(17))
                    .insert(1, cbor_u64(d.requested_at_unix));
            }
            Self::CancelDelete(c) => {
                map.insert(0, cbor_u64(18))
                    .insert(1, cbor_u64(c.delete_seq));
            }
            Self::SelfRevokeDevice(s) => {
                map.insert(0, cbor_u64(19))
                    .insert(1, cbor_bytes(s.device_pubkey.as_bytes().as_slice()));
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
                    freshness_attestation: FreshnessAttestation::from_cbor_value(
                        r.take_required(18)?,
                    )?,
                    owner_ek_hash: match r.take_optional(19) {
                        Some(v) => Some(expect_fixed_bytes::<32>(v)?),
                        None => None,
                    },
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
                let device_pubkey =
                    Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(1)?)?);
                let gmk_epoch = expect_u64(r.take_required(2)?)?;
                let key_commit = KeyCommit(expect_fixed_bytes::<32>(r.take_required(3)?)?);
                let recovery_wrap = WrappedGmk::from_cbor_value(r.take_required(4)?)?;
                let directory = EncryptedDirectory::from_cbor_value(r.take_required(5)?)?;
                let mut additional_device_pubkeys = BTreeSet::new();
                if let Some(extra_val) = r.take_optional(6) {
                    let items = expect_array(extra_val)?;
                    if items.is_empty() {
                        return Err(DagError::CanonicalCbor(
                            "RevokeDevice additional_device_pubkeys must be omitted when empty"
                                .to_owned(),
                        ));
                    }
                    if items.len() > MAX_ADDITIONAL_REVOKE_DEVICES {
                        return Err(DagError::CanonicalCbor(format!(
                            "RevokeDevice additional_device_pubkeys exceeds maximum {MAX_ADDITIONAL_REVOKE_DEVICES} (got {})",
                            items.len()
                        )));
                    }
                    let mut prev: Option<Ed25519PublicKey> = None;
                    for item in items {
                        let pk = Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(item)?);
                        if pk == device_pubkey {
                            return Err(DagError::CanonicalCbor(
                                "RevokeDevice additional_device_pubkeys must not contain device_pubkey"
                                    .to_owned(),
                            ));
                        }
                        if let Some(p) = prev
                            && pk <= p
                        {
                            return Err(DagError::CanonicalCbor(
                                "RevokeDevice additional_device_pubkeys must be strictly sorted and unique"
                                    .to_owned(),
                            ));
                        }
                        prev = Some(pk);
                        additional_device_pubkeys.insert(pk);
                    }
                }
                let op = RevokeDeviceOp {
                    device_pubkey,
                    gmk_epoch,
                    key_commit,
                    recovery_wrap,
                    directory,
                    additional_device_pubkeys,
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
                    freshness_attestation: FreshnessAttestation::from_cbor_value(
                        r.take_required(11)?,
                    )?,
                    owner_ek_hash: match r.take_optional(12) {
                        Some(v) => Some(expect_fixed_bytes::<32>(v)?),
                        None => None,
                    },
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
                    enc_dk_recovery_new: EncryptedRecoveryDk::from_cbor_value(r.take_required(5)?)?,
                    gmk_epoch: expect_u64(r.take_required(6)?)?,
                    key_commit: KeyCommit(expect_fixed_bytes::<32>(r.take_required(7)?)?),
                    recovery_wrap: WrappedGmk::from_cbor_value(r.take_required(8)?)?,
                    directory: EncryptedDirectory::from_cbor_value(r.take_required(9)?)?,
                    ns1_recovery_rotate_owner_sig: Ed25519Signature(expect_fixed_bytes::<
                        ED25519_SIG_LEN,
                    >(
                        r.take_required(10)?
                    )?),
                    ns1_recovery_rotate_old_sig: Ed25519Signature(expect_fixed_bytes::<
                        ED25519_SIG_LEN,
                    >(
                        r.take_required(11)?
                    )?),
                    freshness_attestation: FreshnessAttestation::from_cbor_value(
                        r.take_required(12)?,
                    )?,
                };
                Self::RotateRecoveryKey(Box::new(op))
            }
            15 => Self::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                    r.take_required(1)?,
                )?),
                is_host: expect_bool(r.take_required(2)?)?,
            }),
            16 => Self::CommitOwnerEk(CommitOwnerEkOp {
                owner_ek_hash: expect_fixed_bytes::<32>(r.take_required(1)?)?,
            }),
            17 => {
                let requested_at_unix = expect_u64(r.take_required(1)?)?;
                if requested_at_unix == 0
                    || requested_at_unix
                        .checked_add(crate::PEN_DELETE_GRACE_SECS)
                        .is_none_or(|t| i64::try_from(t).is_err())
                {
                    return Err(DagError::CanonicalCbor(
                        "DeletePen requested_at_unix must be > 0 and not overflow grace deadline i64"
                            .to_owned(),
                    ));
                }
                Self::DeletePen(DeletePenOp { requested_at_unix })
            }
            18 => {
                let delete_seq = expect_u64(r.take_required(1)?)?;
                if delete_seq < 2 {
                    return Err(DagError::CanonicalCbor(
                        "CancelDelete delete_seq must be >= 2".to_owned(),
                    ));
                }
                Self::CancelDelete(CancelDeleteOp { delete_seq })
            }
            19 => Self::SelfRevokeDevice(SelfRevokeDeviceOp {
                device_pubkey: Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(
                    r.take_required(1)?,
                )?),
            }),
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
