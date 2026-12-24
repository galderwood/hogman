//! Regression tests for D-106 Forward-Only `RotateOwner` and Immediate Checkpoint Compaction:
//! - Immediate checkpoint compaction prunes all non-spine entries `< cp_seq` on `EmitCheckpoint`
//!   while retaining spine ops (`Genesis`, `RotateOwner`, `RotateRecoveryKey`) and matching
//!   `AuthorityState::from_spine_and_checkpoint_with_pin` bit-for-bit.
//! - Compacted-prefix equivocation conflicts never freeze or brick the pen.
//! - Active-tail equivocation freezes cleanly and forward-only `RotateOwner` always unfreezes.
//! - Thief checkpoint spam + equivocation freeze AND thief checkpoint spam + `DeletePen`
//!   pending-delete can NEVER block `RotateOwner`.
//! - `RotateOwner` unconditionally revokes ALL active `CertGrant`s and enforces strictly
//!   monotonic `head_seq`, `owner_epoch`, `gmk_epoch`, `revoked_pubkeys`, and `revoked_grants`.

use std::collections::BTreeSet;

use hogman_dag::acme_proof::{
    sign_acme_owner_rotate, sign_acme_recovery_rotate, sign_acme_root_grant,
    sign_epoch_freshness_attestation,
};
use hogman_dag::crypto::{
    DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash, Gmk, GrantId, GroupId,
    HybridKemKeyPair, SigAlg, WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop,
    wrap_gmk,
};
use hogman_dag::log::{
    AddDeviceOp, DeletePenOp, EmitCheckpointOp, GenesisOp, IssueCertGrantOp, LogOp, RevokeDeviceOp,
    RotateOwnerOp, RotateRecoveryKeyOp, SignedLogEntry, UnsignedLogEntry,
};
use hogman_dag::recovery::GeneratedRecoveryBundle;
use hogman_dag::state::{AuthorityState, EquivocationOutcome};
use hogman_dag::{DagError, PROTOCOL_VERSION};

const TEST_NOW_UNIX: i64 = 1_750_000_000;

struct TestDevice {
    sk: Ed25519SecretKey,
    pk: Ed25519PublicKey,
    kp: HybridKemKeyPair,
}

impl TestDevice {
    fn new() -> Self {
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        let kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        Self { sk, pk, kp }
    }
}

struct PenFixture {
    group_id: GroupId,
    genesis: SignedLogEntry,
    owner_sk: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    d1: TestDevice,
    gmk: Gmk,
    state: AuthorityState,
}

impl PenFixture {
    fn new() -> Self {
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let (group_id, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .unwrap();
        let d1 = TestDevice::new();
        let d1_ek = d1.kp.public_key().unwrap();
        let d1_pop = sign_device_pop(&d1.sk, &group_id, &d1_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let kc = compute_key_commit(&group_id, 1, 1, &gmk);
        let d1_wrap = wrap_gmk(&gmk, &d1_ek, &group_id, 1, 1, &d1.pk).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &gmk,
            &group_id,
            1,
            1,
            1,
            &owner_pk,
            &DirectorySnapshot::default(),
        )
        .unwrap();

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: d1.pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: d1_ek,
                initial_device_pop: d1_pop,
                initial_device_is_host: true,
                initial_device_wrap: d1_wrap,
                recovery_wrap: rec_wrap,
                key_commit: kc,
                directory: dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    TEST_NOW_UNIX,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let state = AuthorityState::from_genesis(genesis.clone()).unwrap();
        Self {
            group_id,
            genesis,
            owner_sk,
            rec_bundle,
            d1,
            gmk,
            state,
        }
    }

    fn sign_next(&self, wrap_alg: Option<WrapAlg>, op: LogOp) -> SignedLogEntry {
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg,
            op,
        }
        .sign(&self.owner_sk)
        .unwrap()
    }

    fn add_device(&mut self, dev: &TestDevice, is_host: bool) -> SignedLogEntry {
        let ek = dev.kp.public_key().unwrap();
        let pop = sign_device_pop(&dev.sk, &self.group_id, &ek).unwrap();
        let wrap = wrap_gmk(
            &self.gmk,
            &ek,
            &self.group_id,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            &dev.pk,
        )
        .unwrap();
        let entry = self.sign_next(
            Some(WrapAlg::X25519MlKem768),
            LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev.pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host,
                device_wrap: wrap,
            })),
        );
        self.state.apply_entry(entry.clone(), None).unwrap();
        entry
    }

    fn revoke_device(&mut self, dev_pk: Ed25519PublicKey) -> SignedLogEntry {
        let next_gmk = Gmk::generate().unwrap();
        let next_gmk_epoch = self.state.gmk_epoch() + 1;
        let kc = compute_key_commit(
            &self.group_id,
            self.state.owner_epoch(),
            next_gmk_epoch,
            &next_gmk,
        );
        let rec_wrap = wrap_gmk(
            &next_gmk,
            self.state.ek_recovery(),
            &self.group_id,
            self.state.owner_epoch(),
            next_gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &next_gmk,
            &self.group_id,
            self.state.owner_epoch(),
            next_gmk_epoch,
            self.state.head_seq() + 1,
            &self.owner_sk.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let entry = self.sign_next(
            Some(WrapAlg::X25519MlKem768),
            LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: dev_pk,
                gmk_epoch: next_gmk_epoch,
                key_commit: kc,
                recovery_wrap: rec_wrap,
                directory: dir,
                additional_device_pubkeys: BTreeSet::new(),
            })),
        );
        self.state.apply_entry(entry.clone(), None).unwrap();
        self.gmk = next_gmk;
        entry
    }

    fn issue_grant(&mut self, host_pk: Ed25519PublicKey, grant_id: GrantId) -> SignedLogEntry {
        let expires = TEST_NOW_UNIX + 90 * 86_400;
        let entry = self.sign_next(
            None,
            LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_pk,
                expires_at_unix: expires,
                ns1_grant_sig: sign_acme_root_grant(
                    &self.owner_sk,
                    &self.group_id,
                    self.state.owner_epoch(),
                    &grant_id,
                    &host_pk,
                    expires,
                ),
            }),
        );
        self.state.apply_entry(entry.clone(), None).unwrap();
        entry
    }

    fn delete_pen(&mut self) -> SignedLogEntry {
        let entry = self.sign_next(
            None,
            LogOp::DeletePen(DeletePenOp {
                requested_at_unix: TEST_NOW_UNIX as u64,
            }),
        );
        self.state.apply_entry(entry.clone(), None).unwrap();
        entry
    }

    fn emit_checkpoint(&mut self) -> (SignedLogEntry, hogman_dag::CheckpointBlob) {
        let blob = self.state.build_checkpoint_blob().unwrap();
        let entry = self.sign_next(
            None,
            LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob.blob_hash().unwrap(),
            }),
        );
        self.state
            .apply_entry(entry.clone(), Some(blob.clone()))
            .unwrap();
        (entry, blob)
    }

    fn make_rotate_owner(
        &self,
        new_owner_sk: &Ed25519SecretKey,
        revoked: BTreeSet<Ed25519PublicKey>,
    ) -> (SignedLogEntry, Gmk) {
        let new_owner_epoch = self.state.owner_epoch() + 1;
        let new_owner_pk = new_owner_sk.public_key();
        let gmk_epoch = self.state.gmk_epoch() + 1;
        let new_gmk = Gmk::generate().unwrap();
        let kc = compute_key_commit(&self.group_id, new_owner_epoch, gmk_epoch, &new_gmk);
        let rec_wrap = wrap_gmk(
            &new_gmk,
            self.state.ek_recovery(),
            &self.group_id,
            new_owner_epoch,
            gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .unwrap();
        let prev_seq = self.state.head_seq();
        let prev_hash = self.state.head_hash();
        let new_seq = prev_seq + 1;
        let dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            new_owner_epoch,
            gmk_epoch,
            new_seq,
            &self.rec_bundle.pk_recovery,
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: new_seq,
            prev_hash,
            owner_epoch: new_owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: self.rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch,
                pk_owner_new: new_owner_pk,
                pk_owner_new_alg: SigAlg::Ed25519,
                revoked_device_pubkeys: revoked,
                gmk_epoch,
                key_commit: kc,
                recovery_wrap: rec_wrap,
                directory: dir,
                ns1_rotate_sig: sign_acme_owner_rotate(
                    &self.rec_bundle.sk_recovery,
                    &self.group_id,
                    new_owner_epoch,
                    &new_owner_pk,
                ),
                freshness_attestation: sign_epoch_freshness_attestation(
                    &self.rec_bundle.sk_recovery,
                    self.group_id,
                    new_owner_epoch,
                    self.state.recovery_epoch(),
                    prev_seq,
                    *prev_hash.as_bytes(),
                    TEST_NOW_UNIX,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&self.rec_bundle.sk_recovery)
        .unwrap();
        (entry, new_gmk)
    }

    fn apply_rotate_owner(
        &mut self,
        revoked: BTreeSet<Ed25519PublicKey>,
    ) -> (Ed25519SecretKey, SignedLogEntry) {
        let new_owner_sk = Ed25519SecretKey::generate().unwrap();
        let (entry, new_gmk) = self.make_rotate_owner(&new_owner_sk, revoked);
        self.state.apply_entry(entry.clone(), None).unwrap();
        self.owner_sk = new_owner_sk.clone();
        self.gmk = new_gmk;
        (new_owner_sk, entry)
    }

    fn apply_rotate_recovery_key(&mut self) -> SignedLogEntry {
        let new_rec_epoch = self.state.recovery_epoch() + 1;
        let rec2 = GeneratedRecoveryBundle::generate(
            &self.group_id,
            new_rec_epoch,
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk2 = Gmk::generate().unwrap();
        let gmk_epoch = self.state.gmk_epoch() + 1;
        let kc2 = compute_key_commit(&self.group_id, self.state.owner_epoch(), gmk_epoch, &gmk2);
        let rec2_wrap = wrap_gmk(
            &gmk2,
            &rec2.ek_recovery,
            &self.group_id,
            self.state.owner_epoch(),
            gmk_epoch,
            &rec2.pk_recovery,
        )
        .unwrap();
        let dir2 = encrypt_directory(
            &gmk2,
            &self.group_id,
            self.state.owner_epoch(),
            gmk_epoch,
            self.state.head_seq() + 1,
            &self.owner_sk.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let (owner_sig, old_rec_sig) = sign_acme_recovery_rotate(
            &self.owner_sk,
            &self.rec_bundle.sk_recovery,
            &self.group_id,
            self.state.owner_epoch(),
            new_rec_epoch,
            &rec2.pk_recovery,
        );
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: new_rec_epoch,
            author: self.owner_sk.public_key(),
            co_signer: Some(self.rec_bundle.pk_recovery),
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
                new_recovery_epoch: new_rec_epoch,
                pk_recovery_new: rec2.pk_recovery,
                pk_recovery_new_alg: SigAlg::Ed25519,
                ek_recovery_new: rec2.ek_recovery.clone(),
                enc_dk_recovery_new: rec2.enc_dk_recovery.clone(),
                gmk_epoch,
                key_commit: kc2,
                recovery_wrap: rec2_wrap,
                directory: dir2,
                ns1_recovery_rotate_owner_sig: owner_sig,
                ns1_recovery_rotate_old_sig: old_rec_sig,
                freshness_attestation: sign_epoch_freshness_attestation(
                    &rec2.sk_recovery,
                    self.group_id,
                    self.state.owner_epoch(),
                    new_rec_epoch,
                    self.state.head_seq(),
                    *self.state.head_hash().as_bytes(),
                    TEST_NOW_UNIX,
                )
                .unwrap(),
            })),
        }
        .co_sign(&self.owner_sk, &self.rec_bundle.sk_recovery)
        .unwrap();
        self.state.apply_entry(entry.clone(), None).unwrap();
        self.rec_bundle = rec2;
        self.gmk = gmk2;
        entry
    }

    fn make_conflicting_owner_entry(&self, seq: u64, prev_hash: EntryHash) -> SignedLogEntry {
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq,
            prev_hash,
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: EntryHash([0xEE; 32]),
            }),
        }
        .sign(&self.owner_sk)
        .unwrap()
    }
}

/// Immediate checkpoint compaction: `EmitCheckpoint` immediately deletes every non-spine entry
/// `< cp_seq` from live state, keeps all spine ops (`Genesis`, `RotateOwner`, `RotateRecoveryKey`),
/// and matches `AuthorityState::from_spine_and_checkpoint_with_pin` bit-for-bit!
#[test]
fn immediate_checkpoint_compaction_matches_cold_start_bit_for_bit() {
    let mut fx = PenFixture::new();
    let d2 = TestDevice::new();
    let d3 = TestDevice::new();
    let d4 = TestDevice::new();

    fx.add_device(&d2, true); // seq 2
    fx.revoke_device(d2.pk); // seq 3 (gmk_epoch=2)
    let (cp1_entry, _cp1_blob) = fx.emit_checkpoint(); // seq 4: compacts seqs 2, 3!
    assert!(fx.state.entry(1).is_some());
    assert!(fx.state.entry(2).is_none());
    assert!(fx.state.entry(3).is_none());
    assert!(fx.state.entry(4).is_some());
    assert_eq!(fx.state.last_checkpoint_seq(), Some(4));
    assert_eq!(
        fx.state.active_seqs(),
        &BTreeSet::from([1u64, cp1_entry.body.seq])
    );
    fx.state.check_invariants().unwrap();

    fx.add_device(&d3, true); // seq 5
    let (_, ro_entry) = fx.apply_rotate_owner(BTreeSet::new()); // seq 6 (spine, gmk_epoch=3)
    let rr_entry = fx.apply_rotate_recovery_key(); // seq 7 (spine, gmk_epoch=4)
    fx.add_device(&d4, false); // seq 8
    let (cp2_entry, cp2_blob) = fx.emit_checkpoint(); // seq 9: compacts seqs 4, 5, 8!
    fx.state.check_invariants().unwrap();

    for compacted in [2u64, 3, 4, 5, 8] {
        assert!(fx.state.entry(compacted).is_none());
        assert!(fx.state.entry_hash(compacted).is_none());
    }
    assert_eq!(fx.state.active_seqs(), &BTreeSet::from([1u64, 6, 7, 9]));

    let cold = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[fx.genesis.clone(), ro_entry, rr_entry],
        Some(&cp2_entry),
        Some(&cp2_blob),
        &fx.state.genesis_hash(),
        &fx.state.genesis_pk_owner(),
        2,
        &[],
    )
    .expect("cold-start from spine + cp2 must succeed");

    assert_eq!(cold.head_seq(), fx.state.head_seq());
    assert_eq!(cold.head_hash(), fx.state.head_hash());
    assert_eq!(cold.prefix_chain_hash(), fx.state.prefix_chain_hash());
    assert_eq!(cold.last_spine_seq(), fx.state.last_spine_seq());
    assert_eq!(cold.last_spine_hash(), fx.state.last_spine_hash());
    assert_eq!(cold.last_checkpoint_seq(), fx.state.last_checkpoint_seq());
    assert_eq!(cold.last_checkpoint_hash(), fx.state.last_checkpoint_hash());
    assert_eq!(cold.owner_epoch(), fx.state.owner_epoch());
    assert_eq!(cold.recovery_epoch(), fx.state.recovery_epoch());
    assert_eq!(cold.gmk_epoch(), fx.state.gmk_epoch());
    assert_eq!(cold.key_commit(), fx.state.key_commit());
    assert_eq!(cold.active_seqs(), fx.state.active_seqs());
    assert_eq!(cold.active_devices(), fx.state.active_devices());
    assert_eq!(cold.revoked_pubkeys(), fx.state.revoked_pubkeys());
    assert_eq!(cold.active_grants(), fx.state.active_grants());
    assert_eq!(cold.revoked_grants(), fx.state.revoked_grants());
    assert_eq!(
        cold.build_checkpoint_blob().unwrap(),
        fx.state.build_checkpoint_blob().unwrap()
    );
}

/// Compacted-prefix equivocation refusal: after `EmitCheckpoint` at seq 4 immediately compacts
/// non-spine seq 2 and finalizes pre-checkpoint spine op `RotateRecoveryKey` at seq 3, conflicting
/// active-owner entries targeting EITHER compacted seq 2 OR pre-checkpoint spine seq 3 MUST be
/// rejected without freezing, while an active-tail equivocation at seq 5 freezes cleanly and
/// forward-only `RotateOwner` unfreezes at seq 6.
#[test]
fn compacted_seq_equivocation_does_not_freeze_while_active_tail_freezes_and_recovers() {
    let mut fx = PenFixture::new();
    let d2 = TestDevice::new();
    let d3 = TestDevice::new();
    let seq1_hash = fx.state.entry_hash(1).unwrap();

    fx.add_device(&d2, false); // seq 2 (non-spine)
    let seq2_hash = fx.state.head_hash();
    fx.apply_rotate_recovery_key(); // seq 3 (spine op authored by pk_owner)
    fx.emit_checkpoint(); // seq 4 (immediately compacts seq 2; finalizes seq 3 behind anchor=4!)
    let seq4_hash = fx.state.head_hash();
    fx.add_device(&d3, false); // seq 5 (active tail!)

    assert!(fx.state.entry(2).is_none());
    assert!(fx.state.entry(3).is_some()); // spine op retained
    assert!(fx.state.entry(5).is_some());

    // Conflicting owner entry targeting compacted non-spine seq 2 -> refused without freezing!
    let conflict_at_2 = fx.make_conflicting_owner_entry(2, seq1_hash);
    assert!(fx.state.observe_conflicting_entry(&conflict_at_2).is_err());
    assert!(!fx.state.is_frozen());
    let apply_res = fx.state.apply_entry(conflict_at_2, None);
    assert!(!matches!(apply_res, Err(DagError::Equivocation { .. })));
    assert!(!fx.state.is_frozen());

    // Conflicting owner entry targeting finalized pre-checkpoint spine seq 3 (< anchor 4) ->
    // ALSO refused without freezing (matching Quint `seq >= anchorCheckpointSeq` guard)!
    let conflict_at_3 = fx.make_conflicting_owner_entry(3, seq2_hash);
    assert!(fx.state.observe_conflicting_entry(&conflict_at_3).is_err());
    assert!(!fx.state.is_frozen());
    let apply_res_3 = fx.state.apply_entry(conflict_at_3, None);
    assert!(!matches!(apply_res_3, Err(DagError::Equivocation { .. })));
    assert!(!fx.state.is_frozen());

    // Conflicting owner entry targeting active tail seq 5 -> freezes pen cleanly!
    let conflict_at_5 = fx.make_conflicting_owner_entry(5, seq4_hash);
    assert_eq!(
        fx.state.observe_conflicting_entry(&conflict_at_5).unwrap(),
        EquivocationOutcome::Frozen {
            owner_epoch: 1,
            seq: 5,
        }
    );
    assert!(fx.state.is_frozen());
    assert_eq!(fx.state.equiv_seq(), Some(5));

    // Forward-only RotateOwner at seq 6 unfreezes and advances cleanly!
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let (ro_entry, _) = fx.make_rotate_owner(&own2_sk, BTreeSet::from([d3.pk]));
    assert_eq!(ro_entry.body.seq, 6);
    fx.state
        .apply_entry(ro_entry, None)
        .expect("forward-only RotateOwner must always unfreeze active-tail equivocation");
    assert!(!fx.state.is_frozen());
    assert_eq!(fx.state.equiv_seq(), None);
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.head_seq(), 6);
    assert!(fx.state.revoked_pubkeys().contains(&d3.pk));
    assert!(!fx.state.active_devices().contains_key(&d3.pk));
    assert_eq!(fx.state.last_checkpoint_seq(), Some(4));
    fx.state.check_invariants().unwrap();
}

/// D-106 adversarial non-blocking recovery test:
/// 1. Thief holding `sk_owner` adds `dev_evil`, issues CertGrants (for both `d1` and `dev_evil`),
///    spams multiple `EmitCheckpoint`s, and equivocates to freeze the pen -> forward-only
///    `RotateOwner` succeeds unconditionally, unfreezes, revokes `dev_evil`, and wipes ALL grants!
/// 2. Thief holding `sk_owner` spams multiple `EmitCheckpoint`s and enters `DeletePen`
///    pending-delete -> forward-only `RotateOwner` cancels `pending_delete` and succeeds
///    unconditionally!
#[test]
fn d106_thief_checkpoint_spam_freeze_and_pending_delete_never_block_rotate_owner() {
    // Case 1: Checkpoint spam + evil device + CertGrants + equivocation freeze -> RotateOwner succeeds!
    {
        let mut fx = PenFixture::new();
        let dev_evil = TestDevice::new();
        fx.add_device(&dev_evil, true);
        let g_d1 = GrantId([0xA1; 16]);
        let g_evil = GrantId([0xE1; 16]);
        fx.issue_grant(fx.d1.pk, g_d1);
        fx.issue_grant(dev_evil.pk, g_evil);
        assert_eq!(fx.state.active_grants().len(), 2);

        // Thief spams 5 consecutive checkpoints.
        for _ in 0..5 {
            fx.emit_checkpoint();
        }
        let cp_head_seq = fx.state.head_seq();
        let cp_prev_hash = fx.state.entry(cp_head_seq).unwrap().body.prev_hash;

        // Thief equivocates on the latest checkpoint entry itself to freeze the pen!
        let conflict = fx.make_conflicting_owner_entry(cp_head_seq, cp_prev_hash);
        assert_eq!(
            fx.state.observe_conflicting_entry(&conflict).unwrap(),
            EquivocationOutcome::Frozen {
                owner_epoch: 1,
                seq: cp_head_seq,
            }
        );
        assert!(fx.state.is_frozen());

        // Forward-only RotateOwner unfreezes, revokes dev_evil, and wipes ALL active CertGrants!
        let (_, ro) = fx.apply_rotate_owner(BTreeSet::from([dev_evil.pk]));
        assert_eq!(ro.body.seq, cp_head_seq + 1);
        assert!(!fx.state.is_frozen());
        assert_eq!(fx.state.owner_epoch(), 2);
        assert!(!fx.state.active_devices().contains_key(&dev_evil.pk));
        assert!(fx.state.revoked_pubkeys().contains(&dev_evil.pk));
        assert!(fx.state.active_devices().contains_key(&fx.d1.pk));
        assert!(
            fx.state.active_grants().is_empty(),
            "RotateOwner must revoke ALL active CertGrants unconditionally"
        );
        assert!(fx.state.revoked_grants().contains(&g_d1));
        assert!(fx.state.revoked_grants().contains(&g_evil));
        fx.state.check_invariants().unwrap();
    }

    // Case 2: Checkpoint spam + DeletePen pending-delete -> RotateOwner cancels pending_delete!
    {
        let mut fx = PenFixture::new();
        let dev_evil = TestDevice::new();
        fx.add_device(&dev_evil, true);
        let g_evil = GrantId([0xE2; 16]);
        fx.issue_grant(dev_evil.pk, g_evil);
        for _ in 0..4 {
            fx.emit_checkpoint();
        }
        fx.delete_pen();
        assert!(fx.state.is_pending_delete());
        let del_seq = fx.state.head_seq();

        let (_, ro) = fx.apply_rotate_owner(BTreeSet::from([dev_evil.pk]));
        assert_eq!(ro.body.seq, del_seq + 1);
        assert!(!fx.state.is_pending_delete());
        assert_eq!(fx.state.pending_delete_seq(), None);
        assert_eq!(fx.state.owner_epoch(), 2);
        assert!(fx.state.active_grants().is_empty());
        assert!(fx.state.revoked_grants().contains(&g_evil));
        assert!(fx.state.revoked_pubkeys().contains(&dev_evil.pk));
        fx.state.check_invariants().unwrap();
    }
}

/// Forward-only `RotateOwner` strictly enforces `seq == head_seq + 1`, `gmk_epoch == current + 1`,
/// and strictly monotonic `revoked_pubkeys` (cannot un-revoke a previously revoked key).
#[test]
fn forward_only_rotate_owner_rejects_bad_seq_or_gmk_epoch_and_keeps_revocations_monotonic() {
    let mut fx = PenFixture::new();
    let d2 = TestDevice::new();
    let d3 = TestDevice::new();
    fx.add_device(&d2, false); // seq 2
    fx.add_device(&d3, false); // seq 3
    fx.revoke_device(d2.pk); // seq 4 (gmk_epoch=2)

    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let (mut bad_seq_ro, _) = fx.make_rotate_owner(&own2_sk, BTreeSet::new());
    bad_seq_ro.body.seq = 3; // attempting historical rollback seq!
    let bad_seq_ro = bad_seq_ro.body.sign(&fx.rec_bundle.sk_recovery).unwrap();
    assert!(matches!(
        fx.state.apply_entry(bad_seq_ro, None),
        Err(DagError::RollbackRejected(_))
    ));

    let (mut bad_gmk_ro, _) = fx.make_rotate_owner(&own2_sk, BTreeSet::new());
    if let LogOp::RotateOwner(ref mut op) = bad_gmk_ro.body.op {
        op.gmk_epoch = fx.state.gmk_epoch() + 2; // skipping an epoch (must be strict + 1)!
    }
    let bad_gmk_ro = bad_gmk_ro.body.sign(&fx.rec_bundle.sk_recovery).unwrap();
    assert!(matches!(
        fx.state.apply_entry(bad_gmk_ro, None),
        Err(DagError::RollbackRejected(_))
    ));

    // Valid forward-only RotateOwner succeeds at seq 5, gmk_epoch 3, keeping d2 permanently revoked!
    fx.apply_rotate_owner(BTreeSet::from([d3.pk]));
    assert_eq!(fx.state.head_seq(), 5);
    assert_eq!(fx.state.gmk_epoch(), 3);
    assert!(fx.state.revoked_pubkeys().contains(&d2.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d3.pk));
    assert!(!fx.state.active_devices().contains_key(&d2.pk));
    assert!(!fx.state.active_devices().contains_key(&d3.pk));
    fx.state.check_invariants().unwrap();
}
