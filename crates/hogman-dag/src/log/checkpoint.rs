use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use serde::{Deserialize, Serialize};

use super::records::{CertGrant, DeviceRecord, SubPenAdminDelegation};
use crate::acme_proof::{FreshnessAttestation, KeyRotationProof};
use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_u16, cbor_u64, expect_array,
    expect_fixed_bytes, expect_u16, expect_u64,
};
use crate::crypto::{
    DnsScopeCommit, Ed25519PublicKey, EntryHash, GrantId, GroupId, HybridKemPublicKey, KeyCommit,
    SigAlg, SubPenId, WrapAlg,
};
use crate::{
    CHECKPOINT_BLOB_DOMAIN, DagError, ED25519_PK_LEN, GRANT_ID_LEN, GROUP_ID_LEN,
    PREFIX_CHAIN_DOMAIN, Result, SUBPEN_ID_LEN,
};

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
/// `revoked_grants`, Sub-Pen delegations, active algorithm floors, active
/// recovery parameters, and cryptographic prefix bindings (`genesis_hash`,
/// `last_spine_seq`/`last_spine_hash`, `prev_checkpoint_seq`/`prev_checkpoint_hash`,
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
    /// (CBOR key 33, omitted when `None` for byte-exact pre-v0.2.2 compatibility).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::crypto::serialize_opt_fixed_bytes",
        deserialize_with = "crate::crypto::deserialize_opt_fixed_bytes"
    )]
    pub owner_ek_hash: Option<[u8; 32]>,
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
            .insert(25, Value::Array(key_rotations_arr))
            .insert(26, cbor_bytes(self.genesis_hash.as_bytes().as_slice()))
            .insert(27, cbor_u64(self.last_spine_seq))
            .insert(28, cbor_bytes(self.last_spine_hash.as_bytes().as_slice()))
            .insert_opt(29, self.prev_checkpoint_seq.map(cbor_u64))
            .insert_opt(
                30,
                self.prev_checkpoint_hash
                    .map(|h| cbor_bytes(h.as_bytes().as_slice())),
            )
            .insert(31, cbor_bytes(self.prefix_chain_hash.as_bytes().as_slice()))
            .insert(32, self.freshness_attestation.to_cbor_value()?)
            .insert_opt(33, self.owner_ek_hash.map(|h| cbor_bytes(h.as_slice())));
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
            let dev_pk =
                Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(ir.take_required(1)?)?);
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
        let genesis_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(26)?)?);
        let last_spine_seq = expect_u64(r.take_required(27)?)?;
        let last_spine_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(28)?)?);
        let prev_checkpoint_seq = match r.take_optional(29) {
            Some(v) => Some(expect_u64(v)?),
            None => None,
        };
        let prev_checkpoint_hash = match r.take_optional(30) {
            Some(v) => Some(EntryHash(expect_fixed_bytes::<32>(v)?)),
            None => None,
        };
        if prev_checkpoint_seq.is_some() != prev_checkpoint_hash.is_some() {
            return Err(DagError::CanonicalCbor(
                "CheckpointBlob prev_checkpoint_seq and prev_checkpoint_hash must both be present or both absent"
                    .to_owned(),
            ));
        }
        let prefix_chain_hash = EntryHash(expect_fixed_bytes::<32>(r.take_required(31)?)?);
        let freshness_attestation = FreshnessAttestation::from_cbor_value(r.take_required(32)?)?;
        let owner_ek_hash = match r.take_optional(33) {
            Some(v) => Some(expect_fixed_bytes::<32>(v)?),
            None => None,
        };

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
