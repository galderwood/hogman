use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use serde::{Deserialize, Serialize};

use super::records::{CertGrant, DeviceRecord};
use crate::acme_proof::{FreshnessAttestation, KeyRotationProof};
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, ZeroizingCborValue, cbor_decode_array,
    cbor_decode_sorted_map_by_key, cbor_decode_sorted_set, cbor_encode_array,
};
use crate::crypto::{
    Ed25519PublicKey, EntryHash, GrantId, GroupId, HybridKemPublicKey, KeyCommit, SigAlg, WrapAlg,
};
use crate::{CHECKPOINT_BLOB_DOMAIN, DagError, PREFIX_CHAIN_DOMAIN, Result};

/// Computes the initial rolling prefix commitment at `Genesis` (`seq = 1`):
/// `BLAKE3("hogman-v2-prefix-chain/v1" || genesis_hash)`.
pub fn genesis_prefix_chain_hash(genesis_hash: &EntryHash) -> EntryHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PREFIX_CHAIN_DOMAIN);
    hasher.update(genesis_hash.as_bytes());
    EntryHash(*hasher.finalize().as_bytes())
}

/// Advances the rolling prefix commitment by one applied Layer-0 entry:
/// `BLAKE3("hogman-v2-prefix-chain/v1" || prev_prefix_chain_hash || entry_hash)`.
pub fn next_prefix_chain_hash(
    prev_prefix_chain_hash: &EntryHash,
    entry_hash: &EntryHash,
) -> EntryHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PREFIX_CHAIN_DOMAIN);
    hasher.update(prev_prefix_chain_hash.as_bytes());
    hasher.update(entry_hash.as_bytes());
    EntryHash(*hasher.finalize().as_bytes())
}

/// Out-of-line Checkpoint blob committed by hash in `EmitCheckpoint`.
///
/// Preserves the complete active roster, monotonic `revoked_pubkeys`, monotonic
/// `revoked_grants`, active algorithm floors, active recovery parameters, and
/// cryptographic prefix bindings (`genesis_hash`, `last_spine_seq`/`last_spine_hash`, `prev_checkpoint_seq`/`prev_checkpoint_hash`,
/// and cumulative `prefix_chain_hash`) so clients can compact pre-checkpoint
/// non-spine history without losing revocation, prefix-continuity, or recovery safety.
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
    pub key_commit: KeyCommit,
    pub active_devices: BTreeMap<Ed25519PublicKey, DeviceRecord>,
    pub revoked_pubkeys: BTreeSet<Ed25519PublicKey>,
    pub active_grants: BTreeMap<GrantId, CertGrant>,
    pub revoked_grants: BTreeSet<GrantId>,
    pub genesis_pk_owner: Ed25519PublicKey,
    pub genesis_pk_recovery: Ed25519PublicKey,
    pub key_rotations: Vec<KeyRotationProof>,
    /// Canonical `EntryHash` of the pen's `Genesis` entry (`seq = 1`), binding this
    /// checkpoint cryptographically to the exact Genesis anchor.
    pub genesis_hash: EntryHash,
    /// Sequence number of the latest spine entry (`Genesis`, `RotateOwner`, or
    /// `RotateRecoveryKey`) strictly preceding this checkpoint (`< self.seq`).
    pub last_spine_seq: u64,
    /// Canonical `EntryHash` of the spine entry at `last_spine_seq`.
    pub last_spine_hash: EntryHash,
    /// Sequence number of the immediately preceding `EmitCheckpoint`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_checkpoint_seq: Option<u64>,
    /// Canonical `EntryHash` of the immediately preceding `EmitCheckpoint`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_checkpoint_hash: Option<EntryHash>,
    /// Cumulative rolling BLAKE3 prefix commitment over `seq = 1..=(self.seq - 1)`:
    /// `BLAKE3("hogman-v2-prefix-chain/v1" || prev_prefix_chain_hash || entry_hash)`.
    pub prefix_chain_hash: EntryHash,
    /// Mandatory recovery-signed freshness attestation (`M1`) carried from the latest spine
    /// op (`Genesis`, `RotateOwner`, or `RotateRecoveryKey`) for `(owner_epoch, recovery_epoch)`.
    pub freshness_attestation: FreshnessAttestation,
    /// Optional Layer-0 commitment to the active Owner's hybrid KEM encapsulation key
    /// (CBOR key 28, omitted when `None`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::crypto::serialize_opt_fixed_bytes",
        deserialize_with = "crate::crypto::deserialize_opt_fixed_bytes"
    )]
    pub owner_ek_hash: Option<[u8; 32]>,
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
        let mut map = CborMapBuilder::new();
        map.insert_field(0, &self.group_id)?
            .insert_field(1, &self.seq)?
            .insert_field(2, &self.prev_hash)?
            .insert_field(3, &self.owner_epoch)?
            .insert_field(4, &self.recovery_epoch)?
            .insert_field(5, &self.pk_owner)?
            .insert_field(6, &self.owner_key_alg)?
            .insert_field(7, &self.pk_recovery)?
            .insert_field(8, &self.recovery_key_alg)?
            .insert_field(9, &self.ek_recovery)?
            .insert_field(10, &self.min_sig_alg)?
            .insert_field(11, &self.min_wrap_alg)?
            .insert_field(12, &self.gmk_epoch)?
            .insert_field(13, &self.key_commit)?
            .insert(14, cbor_encode_array(self.active_devices.values())?)
            .insert(15, cbor_encode_array(&self.revoked_pubkeys)?)
            .insert(16, cbor_encode_array(self.active_grants.values())?)
            .insert(17, cbor_encode_array(&self.revoked_grants)?)
            .insert_field(18, &self.genesis_pk_owner)?
            .insert_field(19, &self.genesis_pk_recovery)?
            .insert(20, cbor_encode_array(&self.key_rotations)?)
            .insert_field(21, &self.genesis_hash)?
            .insert_field(22, &self.last_spine_seq)?
            .insert_field(23, &self.last_spine_hash)?
            .insert_opt_field(24, self.prev_checkpoint_seq.as_ref())?
            .insert_opt_field(25, self.prev_checkpoint_hash.as_ref())?
            .insert_field(26, &self.prefix_chain_hash)?
            .insert_field(27, &self.freshness_attestation)?
            .insert_opt_field(28, self.owner_ek_hash.as_ref())?;
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = r.take_field(0)?;
        let seq = r.take_field(1)?;
        let prev_hash = r.take_field(2)?;
        let owner_epoch = r.take_field(3)?;
        let recovery_epoch = r.take_field(4)?;
        let pk_owner = r.take_field(5)?;
        let owner_key_alg = r.take_field(6)?;
        let pk_recovery = r.take_field(7)?;
        let recovery_key_alg = r.take_field(8)?;
        let ek_recovery = r.take_field(9)?;
        let min_sig_alg = r.take_field(10)?;
        let min_wrap_alg = r.take_field(11)?;
        let gmk_epoch = r.take_field(12)?;
        let key_commit = r.take_field(13)?;
        let active_devices = cbor_decode_sorted_map_by_key(
            r.take_required(14)?,
            "CheckpointBlob active_devices",
            |rec: &DeviceRecord| rec.device_pubkey,
        )?;
        let revoked_pubkeys =
            cbor_decode_sorted_set(r.take_required(15)?, "CheckpointBlob revoked_pubkeys")?;
        let active_grants = cbor_decode_sorted_map_by_key(
            r.take_required(16)?,
            "CheckpointBlob active_grants",
            |g: &CertGrant| g.grant_id,
        )?;
        let revoked_grants =
            cbor_decode_sorted_set(r.take_required(17)?, "CheckpointBlob revoked_grants")?;
        let genesis_pk_owner = r.take_field(18)?;
        let genesis_pk_recovery = r.take_field(19)?;
        let key_rotations =
            cbor_decode_array(r.take_required(20)?, None, "CheckpointBlob", "key_rotations")?;
        let genesis_hash = r.take_field(21)?;
        let last_spine_seq = r.take_field(22)?;
        let last_spine_hash = r.take_field(23)?;
        let prev_checkpoint_seq: Option<u64> = r.take_opt_field(24)?;
        let prev_checkpoint_hash: Option<EntryHash> = r.take_opt_field(25)?;
        if prev_checkpoint_seq.is_some() != prev_checkpoint_hash.is_some() {
            return Err(DagError::CanonicalCbor(
                "CheckpointBlob prev_checkpoint_seq and prev_checkpoint_hash must both be present or both absent"
                    .to_owned(),
            ));
        }
        let prefix_chain_hash = r.take_field(26)?;
        let freshness_attestation = r.take_field(27)?;
        let owner_ek_hash = r.take_opt_field(28)?;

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
            key_commit,
            active_devices,
            revoked_pubkeys,
            active_grants,
            revoked_grants,
            genesis_pk_owner,
            genesis_pk_recovery,
            key_rotations,
            genesis_hash,
            last_spine_seq,
            last_spine_hash,
            prev_checkpoint_seq,
            prev_checkpoint_hash,
            prefix_chain_hash,
            freshness_attestation,
            owner_ek_hash,
        })
    }

    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        let value = ZeroizingCborValue::new(crate::cbor::decode_canonical_value_int_keys(bytes)?);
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
