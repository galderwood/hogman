use std::collections::BTreeSet;

use ciborium::Value;
use serde::{Deserialize, Serialize};

use crate::acme_proof::FreshnessAttestation;
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_decode_sorted_set, cbor_encode_array,
    cbor_u64, expect_u64,
};
use crate::crypto::{
    DeviceKeyPop, Ed25519PublicKey, Ed25519Signature, EncryptedDirectory, EntryHash, GrantId,
    GroupId, HybridKemPublicKey, KeyCommit, SigAlg, WrapAlg, WrappedGmk,
};
use crate::recovery::EncryptedRecoveryDk;
use crate::{DagError, GROUP_ID_DOMAIN, Result};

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

/// `IssueCertGrant` operation payload (Owner-only; carries mandatory positive
/// `expires_at_unix` and zero-CBOR `ns1` grant attestation signature).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueCertGrantOp {
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
    pub expires_at_unix: i64,
    pub ns1_grant_sig: Ed25519Signature,
}

/// `RevokeGrant` operation payload (Owner-only).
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
/// forward-only owner key rotation that revokes listed devices and ALL active `CertGrant`s,
/// unfreezes equivocation, clears pending deletion, and carries mandatory zero-CBOR `ns1`
/// owner rotation attestation signature).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateOwnerOp {
    pub new_owner_epoch: u64,
    pub pk_owner_new: Ed25519PublicKey,
    pub pk_owner_new_alg: SigAlg,
    pub revoked_device_pubkeys: BTreeSet<Ed25519PublicKey>,
    pub gmk_epoch: u64,
    pub key_commit: KeyCommit,
    pub recovery_wrap: WrappedGmk,
    pub directory: EncryptedDirectory,
    pub ns1_rotate_sig: Ed25519Signature,
    /// Mandatory recovery-signed freshness attestation bound to `(group_id, new_owner_epoch,
    /// active_recovery_epoch, prev_seq, prev_hash)` (`M1`).
    pub freshness_attestation: FreshnessAttestation,
    /// Optional Layer-0 commitment to the new Owner's hybrid KEM encapsulation key
    /// (CBOR key 11, omitted when `None`).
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

/// All 15 Layer-0 linear authority log operations matching `formal/hogman_v2.qnt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LogOp {
    Genesis(Box<GenesisOp>),
    AddDevice(Box<AddDeviceOp>),
    RevokeDevice(Box<RevokeDeviceOp>),
    Relink(Box<RelinkOp>),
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

fn validate_delete_pen_ts(requested_at_unix: u64) -> Result<()> {
    if requested_at_unix == 0
        || requested_at_unix
            .checked_add(crate::PEN_DELETE_GRACE_SECS)
            .is_none_or(|t| i64::try_from(t).is_err())
    {
        return Err(DagError::CanonicalCbor(
            "DeletePen requested_at_unix must be > 0 and not overflow grace deadline i64".to_owned(),
        ));
    }
    Ok(())
}

impl CanonicalCbor for LogOp {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        match self {
            Self::Genesis(g) => {
                map.insert(0, cbor_u64(1))
                    .insert_field(1, &g.pk_owner)?
                    .insert_field(2, &g.owner_key_alg)?
                    .insert_field(3, &g.pk_recovery)?
                    .insert_field(4, &g.recovery_key_alg)?
                    .insert_field(5, &g.ek_recovery)?
                    .insert_field(6, &g.enc_dk_recovery)?
                    .insert_field(7, &g.initial_device_pubkey)?
                    .insert_field(8, &g.initial_device_key_alg)?
                    .insert_field(9, &g.initial_device_ek)?
                    .insert_field(10, &g.initial_device_pop)?
                    .insert_field(11, &g.initial_device_is_host)?
                    .insert_field(12, &g.initial_device_wrap)?
                    .insert_field(13, &g.recovery_wrap)?
                    .insert_field(14, &g.key_commit)?
                    .insert_field(15, &g.directory)?
                    .insert_field(16, &g.min_sig_alg)?
                    .insert_field(17, &g.min_wrap_alg)?
                    .insert_field(18, &g.freshness_attestation)?
                    .insert_opt_field(19, g.owner_ek_hash.as_ref())?;
            }
            Self::AddDevice(a) => {
                map.insert(0, cbor_u64(2))
                    .insert_field(1, &a.device_pubkey)?
                    .insert_field(2, &a.device_key_alg)?
                    .insert_field(3, &a.device_ek)?
                    .insert_field(4, &a.device_pop)?
                    .insert_field(5, &a.is_host)?
                    .insert_field(6, &a.device_wrap)?;
            }
            Self::RevokeDevice(r) => {
                map.insert(0, cbor_u64(3))
                    .insert_field(1, &r.device_pubkey)?
                    .insert_field(2, &r.gmk_epoch)?
                    .insert_field(3, &r.key_commit)?
                    .insert_field(4, &r.recovery_wrap)?
                    .insert_field(5, &r.directory)?;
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
                    map.insert(6, cbor_encode_array(&r.additional_device_pubkeys)?);
                }
            }
            Self::Relink(r) => {
                map.insert(0, cbor_u64(4))
                    .insert_field(1, &r.old_device_pubkey)?
                    .insert_field(2, &r.new_device_pubkey)?
                    .insert_field(3, &r.new_device_key_alg)?
                    .insert_field(4, &r.new_device_ek)?
                    .insert_field(5, &r.new_device_pop)?
                    .insert_field(6, &r.is_host)?
                    .insert_field(7, &r.gmk_epoch)?
                    .insert_field(8, &r.key_commit)?
                    .insert_field(9, &r.recovery_wrap)?
                    .insert_field(10, &r.directory)?;
            }
            Self::IssueCertGrant(i) => {
                map.insert(0, cbor_u64(9))
                    .insert_field(1, &i.grant_id)?
                    .insert_field(2, &i.host_pubkey)?
                    .insert_field(4, &i.expires_at_unix)?
                    .insert_field(5, &i.ns1_grant_sig)?;
            }
            Self::RevokeGrant(r) => {
                map.insert(0, cbor_u64(10)).insert_field(1, &r.grant_id)?;
            }
            Self::EmitCheckpoint(c) => {
                map.insert(0, cbor_u64(11))
                    .insert_field(1, &c.checkpoint_blob_hash)?;
            }
            Self::RaiseAlgFloor(f) => {
                map.insert(0, cbor_u64(12))
                    .insert_field(1, &f.new_min_sig_alg)?
                    .insert_field(2, &f.new_min_wrap_alg)?;
            }
            Self::RotateOwner(r) => {
                map.insert(0, cbor_u64(13))
                    .insert_field(1, &r.new_owner_epoch)?
                    .insert_field(2, &r.pk_owner_new)?
                    .insert_field(3, &r.pk_owner_new_alg)?
                    .insert(4, cbor_encode_array(&r.revoked_device_pubkeys)?)
                    .insert_field(5, &r.gmk_epoch)?
                    .insert_field(6, &r.key_commit)?
                    .insert_field(7, &r.recovery_wrap)?
                    .insert_field(8, &r.directory)?
                    .insert_field(9, &r.ns1_rotate_sig)?
                    .insert_field(10, &r.freshness_attestation)?
                    .insert_opt_field(11, r.owner_ek_hash.as_ref())?;
            }
            Self::RotateRecoveryKey(r) => {
                map.insert(0, cbor_u64(14))
                    .insert_field(1, &r.new_recovery_epoch)?
                    .insert_field(2, &r.pk_recovery_new)?
                    .insert_field(3, &r.pk_recovery_new_alg)?
                    .insert_field(4, &r.ek_recovery_new)?
                    .insert_field(5, &r.enc_dk_recovery_new)?
                    .insert_field(6, &r.gmk_epoch)?
                    .insert_field(7, &r.key_commit)?
                    .insert_field(8, &r.recovery_wrap)?
                    .insert_field(9, &r.directory)?
                    .insert_field(10, &r.ns1_recovery_rotate_owner_sig)?
                    .insert_field(11, &r.ns1_recovery_rotate_old_sig)?
                    .insert_field(12, &r.freshness_attestation)?;
            }
            Self::SetDeviceHost(s) => {
                map.insert(0, cbor_u64(15))
                    .insert_field(1, &s.device_pubkey)?
                    .insert_field(2, &s.is_host)?;
            }
            Self::CommitOwnerEk(c) => {
                map.insert(0, cbor_u64(16))
                    .insert_field(1, &c.owner_ek_hash)?;
            }
            Self::DeletePen(d) => {
                validate_delete_pen_ts(d.requested_at_unix)?;
                map.insert(0, cbor_u64(17))
                    .insert_field(1, &d.requested_at_unix)?;
            }
            Self::CancelDelete(c) => {
                map.insert(0, cbor_u64(18)).insert_field(1, &c.delete_seq)?;
            }
            Self::SelfRevokeDevice(s) => {
                map.insert(0, cbor_u64(19))
                    .insert_field(1, &s.device_pubkey)?;
            }
        }
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let op = match expect_u64(r.take_required(0)?)? {
            1 => Self::Genesis(Box::new(GenesisOp {
                pk_owner: r.take_field(1)?,
                owner_key_alg: r.take_field(2)?,
                pk_recovery: r.take_field(3)?,
                recovery_key_alg: r.take_field(4)?,
                ek_recovery: r.take_field(5)?,
                enc_dk_recovery: r.take_field(6)?,
                initial_device_pubkey: r.take_field(7)?,
                initial_device_key_alg: r.take_field(8)?,
                initial_device_ek: r.take_field(9)?,
                initial_device_pop: r.take_field(10)?,
                initial_device_is_host: r.take_field(11)?,
                initial_device_wrap: r.take_field(12)?,
                recovery_wrap: r.take_field(13)?,
                key_commit: r.take_field(14)?,
                directory: r.take_field(15)?,
                min_sig_alg: r.take_field(16)?,
                min_wrap_alg: r.take_field(17)?,
                freshness_attestation: r.take_field(18)?,
                owner_ek_hash: r.take_opt_field(19)?,
            })),
            2 => Self::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: r.take_field(1)?,
                device_key_alg: r.take_field(2)?,
                device_ek: r.take_field(3)?,
                device_pop: r.take_field(4)?,
                is_host: r.take_field(5)?,
                device_wrap: r.take_field(6)?,
            })),
            3 => {
                let device_pubkey: Ed25519PublicKey = r.take_field(1)?;
                let gmk_epoch = r.take_field(2)?;
                let key_commit = r.take_field(3)?;
                let recovery_wrap = r.take_field(4)?;
                let directory = r.take_field(5)?;
                let additional_device_pubkeys = match r.take_optional(6) {
                    Some(extra_val) => {
                        let set: BTreeSet<Ed25519PublicKey> = cbor_decode_sorted_set(
                            extra_val,
                            "RevokeDevice additional_device_pubkeys",
                        )?;
                        if set.is_empty() {
                            return Err(DagError::CanonicalCbor(
                                "RevokeDevice additional_device_pubkeys must be omitted when empty"
                                    .to_owned(),
                            ));
                        }
                        if set.len() > MAX_ADDITIONAL_REVOKE_DEVICES {
                            return Err(DagError::CanonicalCbor(format!(
                                "RevokeDevice additional_device_pubkeys exceeds maximum {MAX_ADDITIONAL_REVOKE_DEVICES} (got {})",
                                set.len()
                            )));
                        }
                        if set.contains(&device_pubkey) {
                            return Err(DagError::CanonicalCbor(
                                "RevokeDevice additional_device_pubkeys must not contain device_pubkey"
                                    .to_owned(),
                            ));
                        }
                        set
                    }
                    None => BTreeSet::new(),
                };
                Self::RevokeDevice(Box::new(RevokeDeviceOp {
                    device_pubkey,
                    gmk_epoch,
                    key_commit,
                    recovery_wrap,
                    directory,
                    additional_device_pubkeys,
                }))
            }
            4 => Self::Relink(Box::new(RelinkOp {
                old_device_pubkey: r.take_field(1)?,
                new_device_pubkey: r.take_field(2)?,
                new_device_key_alg: r.take_field(3)?,
                new_device_ek: r.take_field(4)?,
                new_device_pop: r.take_field(5)?,
                is_host: r.take_field(6)?,
                gmk_epoch: r.take_field(7)?,
                key_commit: r.take_field(8)?,
                recovery_wrap: r.take_field(9)?,
                directory: r.take_field(10)?,
            })),
            9 => {
                let expires_at_unix: i64 = r.take_field(4)?;
                if expires_at_unix <= 0 {
                    return Err(DagError::CanonicalCbor(
                        "IssueCertGrant expires_at_unix must be > 0".to_owned(),
                    ));
                }
                Self::IssueCertGrant(IssueCertGrantOp {
                    grant_id: r.take_field(1)?,
                    host_pubkey: r.take_field(2)?,
                    expires_at_unix,
                    ns1_grant_sig: r.take_field(5)?,
                })
            }
            10 => Self::RevokeGrant(RevokeGrantOp {
                grant_id: r.take_field(1)?,
            }),
            11 => Self::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: r.take_field(1)?,
            }),
            12 => Self::RaiseAlgFloor(RaiseAlgFloorOp {
                new_min_sig_alg: r.take_field(1)?,
                new_min_wrap_alg: r.take_field(2)?,
            }),
            13 => Self::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch: r.take_field(1)?,
                pk_owner_new: r.take_field(2)?,
                pk_owner_new_alg: r.take_field(3)?,
                revoked_device_pubkeys: cbor_decode_sorted_set(
                    r.take_required(4)?,
                    "revoked_device_pubkeys",
                )?,
                gmk_epoch: r.take_field(5)?,
                key_commit: r.take_field(6)?,
                recovery_wrap: r.take_field(7)?,
                directory: r.take_field(8)?,
                ns1_rotate_sig: r.take_field(9)?,
                freshness_attestation: r.take_field(10)?,
                owner_ek_hash: r.take_opt_field(11)?,
            })),
            14 => Self::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
                new_recovery_epoch: r.take_field(1)?,
                pk_recovery_new: r.take_field(2)?,
                pk_recovery_new_alg: r.take_field(3)?,
                ek_recovery_new: r.take_field(4)?,
                enc_dk_recovery_new: r.take_field(5)?,
                gmk_epoch: r.take_field(6)?,
                key_commit: r.take_field(7)?,
                recovery_wrap: r.take_field(8)?,
                directory: r.take_field(9)?,
                ns1_recovery_rotate_owner_sig: r.take_field(10)?,
                ns1_recovery_rotate_old_sig: r.take_field(11)?,
                freshness_attestation: r.take_field(12)?,
            })),
            15 => Self::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: r.take_field(1)?,
                is_host: r.take_field(2)?,
            }),
            16 => Self::CommitOwnerEk(CommitOwnerEkOp {
                owner_ek_hash: r.take_field(1)?,
            }),
            17 => {
                let requested_at_unix: u64 = r.take_field(1)?;
                validate_delete_pen_ts(requested_at_unix)?;
                Self::DeletePen(DeletePenOp { requested_at_unix })
            }
            18 => {
                let delete_seq: u64 = r.take_field(1)?;
                if delete_seq < 2 {
                    return Err(DagError::CanonicalCbor(
                        "CancelDelete delete_seq must be >= 2".to_owned(),
                    ));
                }
                Self::CancelDelete(CancelDeleteOp { delete_seq })
            }
            19 => Self::SelfRevokeDevice(SelfRevokeDeviceOp {
                device_pubkey: r.take_field(1)?,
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
