use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::{AuthorityState, EntryVerifier, StateSnapshot, StrictV2Verifier};
use crate::acme_proof::verify_embedded_freshness_attestation;
use crate::crypto::{EntryHash, verify_device_pop};
use crate::log::{DeviceRecord, LogOp, SignedLogEntry, genesis_prefix_chain_hash};
use crate::recovery::RECOVERY_DK_CIPHERTEXT_LEN;
use crate::{DagError, PROTOCOL_VERSION, Result};

impl AuthorityState {
    /// Initializes a pen's authority state from a signed `Genesis` entry (seq = 1)
    /// using [`StrictV2Verifier`].
    pub fn from_genesis(genesis: SignedLogEntry) -> Result<Self> {
        Self::from_genesis_with_verifier(genesis, &StrictV2Verifier)
    }

    /// Initializes a pen's authority state from a signed `Genesis` entry using a
    /// custom [`EntryVerifier`].
    pub fn from_genesis_with_verifier<V: EntryVerifier + ?Sized>(
        genesis: SignedLogEntry,
        verifier: &V,
    ) -> Result<Self> {
        if genesis.body.protocol_version != PROTOCOL_VERSION {
            return Err(DagError::InvalidLog(format!(
                "unsupported protocol_version {}, expected {PROTOCOL_VERSION}",
                genesis.body.protocol_version
            )));
        }
        let hash = verifier.verify_entry_signatures(&genesis)?;
        verifier.check_sig_alg_supported(genesis.body.sig_alg)?;

        if genesis.body.seq != 1 {
            return Err(DagError::InvalidLog(format!(
                "Genesis must have seq = 1, got {}",
                genesis.body.seq
            )));
        }
        if genesis.body.prev_hash != EntryHash::ZERO {
            return Err(DagError::InvalidLog(
                "Genesis must have all-zero prev_hash".to_owned(),
            ));
        }
        if genesis.body.owner_epoch != 1 || genesis.body.recovery_epoch != 1 {
            return Err(DagError::InvalidLog(
                "Genesis must have owner_epoch = 1 and recovery_epoch = 1".to_owned(),
            ));
        }
        if genesis.body.co_signer.is_some() || genesis.co_signature.is_some() {
            return Err(DagError::InvalidLog(
                "Genesis must not carry co_signer".to_owned(),
            ));
        }

        let LogOp::Genesis(ref g) = genesis.body.op else {
            return Err(DagError::InvalidLog(
                "seq = 1 entry must be Genesis".to_owned(),
            ));
        };

        if genesis.body.group_id != g.expected_group_id() {
            return Err(DagError::InvalidLog(
                "Genesis group_id does not match deterministic BLAKE3(pk_owner, pk_recovery)"
                    .to_owned(),
            ));
        }

        if genesis.body.author != g.pk_owner {
            return Err(DagError::Unauthorized(
                "Genesis must be signed by pk_owner".to_owned(),
            ));
        }

        // Validate keys and algorithm floors.
        g.pk_owner.validate()?;
        g.pk_recovery.validate()?;
        g.initial_device_pubkey.validate()?;
        g.ek_recovery.validate()?;
        g.initial_device_ek.validate()?;

        if g.pk_owner == g.pk_recovery {
            return Err(DagError::InvalidKey(
                "pk_owner and pk_recovery must be distinct keys".to_owned(),
            ));
        }
        if g.initial_device_ek.ek_x25519 == g.ek_recovery.ek_x25519
            || g.initial_device_ek.ek_mlkem == g.ek_recovery.ek_mlkem
        {
            return Err(DagError::InvalidKey(
                "initial device EK must be distinct from ek_recovery".to_owned(),
            ));
        }

        if g.enc_dk_recovery.ciphertext.len() != RECOVERY_DK_CIPHERTEXT_LEN {
            return Err(DagError::InvalidRecovery(
                "Genesis enc_dk_recovery has invalid ciphertext length".to_owned(),
            ));
        }
        if g.directory.ciphertext.len() < 16 {
            return Err(DagError::Crypto(
                "Genesis EncryptedDirectory ciphertext shorter than Poly1305 tag".to_owned(),
            ));
        }
        g.initial_device_wrap.eph_x25519_pk.validate()?;
        g.recovery_wrap.eph_x25519_pk.validate()?;

        verifier.check_sig_alg_supported(g.min_sig_alg)?;
        verifier.check_wrap_alg_supported(g.min_wrap_alg)?;
        verifier.check_sig_alg_supported(g.owner_key_alg)?;
        verifier.check_sig_alg_supported(g.recovery_key_alg)?;
        verifier.check_sig_alg_supported(g.initial_device_key_alg)?;
        verifier.check_wrap_alg_supported(g.ek_recovery.wrap_alg)?;
        verifier.check_wrap_alg_supported(g.initial_device_ek.wrap_alg)?;
        verifier.check_wrap_alg_supported(g.initial_device_wrap.wrap_alg)?;
        verifier.check_wrap_alg_supported(g.recovery_wrap.wrap_alg)?;
        let wrap_alg = genesis.body.wrap_alg.ok_or_else(|| {
            DagError::InvalidLog("Genesis entry must declare wrap_alg".to_owned())
        })?;
        verifier.check_wrap_alg_supported(wrap_alg)?;

        if genesis.body.sig_alg < g.min_sig_alg
            || wrap_alg < g.min_wrap_alg
            || g.owner_key_alg < g.min_sig_alg
            || g.recovery_key_alg < g.min_sig_alg
            || g.initial_device_key_alg < g.min_sig_alg
            || g.ek_recovery.wrap_alg < g.min_wrap_alg
            || g.initial_device_ek.wrap_alg < g.min_wrap_alg
        {
            return Err(DagError::AlgFloorViolation(
                "Genesis keys or algorithms violate initial min_sig_alg/min_wrap_alg".to_owned(),
            ));
        }
        if g.recovery_wrap.wrap_alg != g.ek_recovery.wrap_alg
            || g.initial_device_wrap.wrap_alg != g.initial_device_ek.wrap_alg
        {
            return Err(DagError::AlgFloorViolation(
                "Genesis wrap_alg mismatch between envelope and EK".to_owned(),
            ));
        }

        verify_device_pop(
            &g.initial_device_pubkey,
            &genesis.body.group_id,
            &g.initial_device_ek,
            &g.initial_device_pop,
        )?;
        verify_embedded_freshness_attestation(
            &g.pk_recovery,
            &genesis.body.group_id,
            1,
            1,
            0,
            &[0u8; 32],
            &g.freshness_attestation,
        )?;

        let mut active_devices = BTreeMap::new();
        active_devices.insert(
            g.initial_device_pubkey,
            DeviceRecord {
                device_pubkey: g.initial_device_pubkey,
                key_alg: g.initial_device_key_alg,
                ek: g.initial_device_ek.clone(),
                is_host: g.initial_device_is_host,
            },
        );

        let group_id = genesis.body.group_id;
        let pk_owner = g.pk_owner;
        let owner_key_alg = g.owner_key_alg;
        let pk_recovery = g.pk_recovery;
        let recovery_key_alg = g.recovery_key_alg;
        let ek_recovery = g.ek_recovery.clone();
        let enc_dk_recovery = g.enc_dk_recovery.clone();
        let min_sig_alg = g.min_sig_alg;
        let min_wrap_alg = g.min_wrap_alg;
        let key_commit = g.key_commit;
        let owner_ek_hash = g.owner_ek_hash;
        let latest_freshness_attestation = g.freshness_attestation.clone();

        let mut entries = BTreeMap::new();
        entries.insert(1, genesis);
        let mut entry_hashes = BTreeMap::new();
        entry_hashes.insert(1, hash);
        let mut entry_hash_set = HashSet::new();
        entry_hash_set.insert(hash);
        let mut entry_gmk_epochs = BTreeMap::new();
        entry_gmk_epochs.insert(1, 1);
        let mut entry_floors = BTreeMap::new();
        entry_floors.insert(1, (min_sig_alg, min_wrap_alg));
        let mut active_seqs = BTreeSet::new();
        active_seqs.insert(1);

        let prefix_chain_hash = genesis_prefix_chain_hash(&hash);
        let snap = StateSnapshot {
            active_devices: active_devices.clone(),
            revoked_pubkeys: BTreeSet::new(),
            subpen_members: BTreeMap::new(),
            subpen_admins: BTreeMap::new(),
            subpen_commits: BTreeMap::new(),
            subpen_admin_delegations: BTreeMap::new(),
            grants: BTreeMap::new(),
            revoked_grants: BTreeSet::new(),
            min_sig_alg,
            min_wrap_alg,
            snapshot_seq: 1,
            active_from_seq: 1,
            spine_seqs: Vec::new(),
            checkpoint: None,
            last_spine_seq: 1,
            last_spine_hash: hash,
            prefix_chain_hash,
            owner_ek_hash,
            pending_delete: false,
            pending_delete_seq: None,
            pending_delete_requested_at_unix: None,
        };
        let mut snapshots = BTreeMap::new();
        snapshots.insert(1, snap);

        Ok(Self {
            group_id,
            genesis_hash: hash,
            head_seq: 1,
            last_spine_seq: 1,
            last_spine_hash: hash,
            last_checkpoint_seq: None,
            last_checkpoint_hash: None,
            prefix_chain_hash,
            entries,
            entry_hashes,
            entry_hash_set,
            entry_gmk_epochs,
            entry_floors,
            active_seqs,
            checkpoint: None,
            anchor_checkpoint_seq: None,
            snapshots,
            archived_at_day: BTreeMap::new(),
            superseded_retained: Vec::new(),
            owner_epoch: 1,
            genesis_pk_owner: pk_owner,
            genesis_pk_recovery: pk_recovery,
            pk_owner,
            owner_key_alg,
            owner_ek_hash,
            owner_rotate_sig: None,
            key_rotations: Vec::new(),
            retired_owner_pks: BTreeSet::new(),
            last_owner_rot_seq: 1,
            recovery_epoch: 1,
            pk_recovery,
            recovery_key_alg,
            ek_recovery,
            enc_dk_recovery,
            retired_rec_pks: BTreeSet::new(),
            retired_rec_eks: BTreeSet::new(),
            last_rec_rot_seq: 1,
            latest_freshness_attestation,
            frozen: false,
            equiv_seq: None,
            frozen_at_head_seq: None,
            active_equiv_seen: false,
            retired_equiv_ignored_count: 0,
            pending_delete: false,
            pending_delete_seq: None,
            pending_delete_requested_at_unix: None,
            min_sig_alg,
            min_wrap_alg,
            gmk_epoch: 1,
            max_seen_gmk_epoch: 1,
            key_commit,
            active_devices,
            revoked_pubkeys: BTreeSet::new(),
            quarantined_pins: BTreeMap::new(),
            subpen_members: BTreeMap::new(),
            subpen_admins: BTreeMap::new(),
            subpen_commits: BTreeMap::new(),
            subpen_admin_delegations: BTreeMap::new(),
            grants: BTreeMap::new(),
            revoked_grants: BTreeSet::new(),
            ever_grants: BTreeSet::new(),
            clock_day: 0,
        })
    }
}
