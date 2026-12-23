//! Regression tests for:
//! - `BUG-C` (`I-148`, P0): expired compacted seq equivocation (before and after
//!   `gc_expired_archive()`), plus unrecoverable spine / pre-`RotateRecoveryKey`
//!   equivocation, must never freeze and permanently brick the pen, while still-retained
//!   compacted seq equivocations freeze and recover cleanly via `RotateOwner`.
//! - `BUG-A`: `AuthorityState::restore_archived_at_day` preserves exact 30-day compaction
//!   retention across cold-start reload without allowing mutation of active/unknown seqs.
//! - Multi-GC + `MAX_IN_MEMORY_SNAPSHOTS` eviction reconstructibility.

use std::collections::BTreeSet;

use hogman_dag::acme_proof::{
    sign_acme_owner_rotate, sign_acme_recovery_rotate, sign_epoch_freshness_attestation,
};
use hogman_dag::crypto::{
    DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash, Gmk, GroupId,
    HybridKemKeyPair, SigAlg, WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop,
    wrap_gmk,
};
use hogman_dag::log::{
    AddDeviceOp, EmitCheckpointOp, GenesisOp, LogOp, RevokeDeviceOp, RotateOwnerOp,
    RotateRecoveryKeyOp, SetDeviceHostOp, SignedLogEntry, UnsignedLogEntry,
};
use hogman_dag::recovery::GeneratedRecoveryBundle;
use hogman_dag::state::{AuthorityState, EquivocationOutcome, MAX_IN_MEMORY_SNAPSHOTS};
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
                initial_device_is_host: false,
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

        let state = AuthorityState::from_genesis(genesis).unwrap();
        Self {
            group_id,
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
        let next_gmk_epoch = self.state.max_seen_gmk_epoch() + 1;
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

    fn set_device_host(&mut self, dev_pk: Ed25519PublicKey, is_host: bool) -> SignedLogEntry {
        let entry = self.sign_next(
            None,
            LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: dev_pk,
                is_host,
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

    fn make_rotate_owner_for_state(
        &self,
        state: &AuthorityState,
        new_owner_sk: &Ed25519SecretKey,
        rb_seq: u64,
        revoked: BTreeSet<Ed25519PublicKey>,
    ) -> (SignedLogEntry, Gmk) {
        let new_owner_epoch = state.owner_epoch() + 1;
        let new_owner_pk = new_owner_sk.public_key();
        let gmk_epoch = state.max_seen_gmk_epoch() + 1;
        let new_gmk = Gmk::generate().unwrap();
        let kc = compute_key_commit(&self.group_id, new_owner_epoch, gmk_epoch, &new_gmk);
        let rec_wrap = wrap_gmk(
            &new_gmk,
            state.ek_recovery(),
            &self.group_id,
            new_owner_epoch,
            gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            new_owner_epoch,
            gmk_epoch,
            rb_seq + 1,
            &self.rec_bundle.pk_recovery,
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let prev_hash = state.entry_hash(rb_seq).unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: rb_seq + 1,
            prev_hash,
            owner_epoch: new_owner_epoch,
            recovery_epoch: state.recovery_epoch(),
            author: self.rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch,
                pk_owner_new: new_owner_pk,
                pk_owner_new_alg: SigAlg::Ed25519,
                rollback_to_seq: rb_seq,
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
                    state.recovery_epoch(),
                    rb_seq,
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

    fn make_rotate_owner(
        &self,
        new_owner_sk: &Ed25519SecretKey,
        rb_seq: u64,
        revoked: BTreeSet<Ed25519PublicKey>,
    ) -> (SignedLogEntry, Gmk) {
        self.make_rotate_owner_for_state(&self.state, new_owner_sk, rb_seq, revoked)
    }

    fn apply_rotate_owner(&mut self, rb_seq: u64) -> Ed25519SecretKey {
        let new_owner_sk = Ed25519SecretKey::generate().unwrap();
        let (entry, new_gmk) = self.make_rotate_owner(&new_owner_sk, rb_seq, BTreeSet::new());
        self.state.apply_entry(entry, None).unwrap();
        self.owner_sk = new_owner_sk.clone();
        self.gmk = new_gmk;
        new_owner_sk
    }

    fn apply_rotate_recovery_key(&mut self) {
        let new_rec_epoch = self.state.recovery_epoch() + 1;
        let rec2 = GeneratedRecoveryBundle::generate(
            &self.group_id,
            new_rec_epoch,
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk2 = Gmk::generate().unwrap();
        let gmk_epoch = self.state.max_seen_gmk_epoch() + 1;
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
        self.state.apply_entry(entry, None).unwrap();
        self.rec_bundle = rec2;
        self.gmk = gmk2;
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

fn build_bug_c_base_pen() -> (PenFixture, EntryHash) {
    let mut fx = PenFixture::new();
    let d2 = TestDevice::new();
    let d3 = TestDevice::new();
    // seq 2: AddDevice(d2)
    fx.add_device(&d2, false);
    // seq 3: EmitCheckpoint(cp1)
    fx.emit_checkpoint();
    // seq 4: RotateOwner(ep=2, rb=3, seq=4)
    fx.apply_rotate_owner(3);
    let seq4_hash = fx.state.entry_hash(4).unwrap();
    // seq 5: AddDevice(d3)
    fx.add_device(&d3, false);
    // seq 6: EmitCheckpoint(cp2) — compacts seq 3 (cp1) and seq 5 (AddDevice(d3))
    fx.emit_checkpoint();
    assert_eq!(fx.state.head_seq(), 6);
    assert_eq!(fx.state.owner_epoch(), 2);
    (fx, seq4_hash)
}

/// BUG-C (`I-148`, P0): After >30d + `gc_expired_archive()`, a conflicting active-owner
/// entry for an already-GC'd compacted seq (seq 5) MUST NOT freeze or permanently brick
/// the pen, and a subsequent real `RotateOwner` recovery MUST still succeed cleanly.
#[test]
fn bug_c_expired_compacted_seq_equivocation_after_gc_does_not_freeze_or_brick_pen() {
    let (mut fx, seq4_hash) = build_bug_c_base_pen();

    fx.state.advance_day(31);
    fx.state.gc_expired_archive();

    for expired_seq in [2u64, 3, 5] {
        assert!(
            fx.state.entry(expired_seq).is_none(),
            "BUG-C: gc_expired_archive must prune expired non-spine entry at seq {expired_seq}"
        );
        assert!(fx.state.entry_hash(expired_seq).is_none());
        assert!(!fx.state.has_snapshot(expired_seq));
        assert!(!fx.state.is_seq_retained(expired_seq));
    }
    for kept_seq in [1u64, 4, 6] {
        assert!(fx.state.entry(kept_seq).is_some());
        assert!(fx.state.entry_hash(kept_seq).is_some());
        assert!(fx.state.is_seq_retained(kept_seq));
    }
    fx.state.check_invariants().unwrap();

    // Thief submits conflicting owner-signed entry at already-GC'd seq 5.
    let conflict_at_5 = fx.make_conflicting_owner_entry(5, seq4_hash);
    let res = fx.state.observe_conflicting_entry(&conflict_at_5);
    assert!(
        res.is_err(),
        "BUG-C: conflicting entry at expired/GC'd seq 5 must be rejected without freezing, got {res:?}"
    );
    assert!(!fx.state.is_frozen());
    assert_eq!(fx.state.equiv_seq(), None);

    // Also via apply_entry path!
    let apply_res = fx.state.apply_entry(conflict_at_5, None);
    assert!(
        !matches!(apply_res, Err(DagError::Equivocation { .. })),
        "BUG-C: apply_entry on expired/GC'd seq 5 must not freeze, got {apply_res:?}"
    );
    assert!(!fx.state.is_frozen());
    fx.state.check_invariants().unwrap();

    // Real owner recovery via RotateOwner(ep=3, rb=6, seq=7) MUST still succeed!
    let own3_sk = Ed25519SecretKey::generate().unwrap();
    let (ro_entry, _) = fx.make_rotate_owner(&own3_sk, 6, BTreeSet::new());
    fx.state
        .apply_entry(ro_entry, None)
        .expect("BUG-C (I-148): real RotateOwner recovery must still succeed after refused expired-seq equivocation");
    assert_eq!(fx.state.owner_epoch(), 3);
    assert_eq!(fx.state.head_seq(), 7);
    assert!(!fx.state.is_frozen());
    fx.state.check_invariants().unwrap();
}

/// BUG-C (pre-GC variant): Even if `clock_day` advanced past 30 days and
/// `gc_expired_archive()` has NOT been called yet, a conflicting owner-signed entry
/// targeting an expired compacted seq (seq 5) MUST NOT freeze or permanently brick the pen,
/// and real `RotateOwner` recovery MUST still succeed cleanly.
#[test]
fn bug_c_expired_compacted_seq_equivocation_before_gc_does_not_freeze_or_brick_pen() {
    let (mut fx, seq4_hash) = build_bug_c_base_pen();

    // Advance 31 days WITHOUT calling gc_expired_archive().
    fx.state.advance_day(31);
    assert!(!fx.state.is_seq_retained(5));

    let conflict_at_5 = fx.make_conflicting_owner_entry(5, seq4_hash);
    let res = fx.state.observe_conflicting_entry(&conflict_at_5);
    assert!(
        res.is_err(),
        "BUG-C (pre-GC): conflicting entry at expired seq 5 must not freeze even before gc_expired_archive(), got {res:?}"
    );
    assert!(!fx.state.is_frozen());
    assert_eq!(fx.state.equiv_seq(), None);

    let apply_res = fx.state.apply_entry(conflict_at_5, None);
    assert!(
        !matches!(apply_res, Err(DagError::Equivocation { .. })),
        "BUG-C (pre-GC): apply_entry at expired seq 5 must not freeze, got {apply_res:?}"
    );
    assert!(!fx.state.is_frozen());
    fx.state.check_invariants().unwrap();

    // Real owner recovery via RotateOwner(ep=3, rb=6, seq=7) MUST still succeed!
    let own3_sk = Ed25519SecretKey::generate().unwrap();
    let (ro_entry, _) = fx.make_rotate_owner(&own3_sk, 6, BTreeSet::new());
    fx.state
        .apply_entry(ro_entry, None)
        .expect("BUG-C (pre-GC): real RotateOwner recovery must succeed after refused expired-seq equivocation");
    assert_eq!(fx.state.owner_epoch(), 3);
    assert_eq!(fx.state.head_seq(), 7);
    assert!(!fx.state.is_frozen());
    fx.state.check_invariants().unwrap();
}

/// BUG-C retained-window variants: when a compacted seq IS still retained (`<= 30d`),
/// active-owner equivocation freezes at that seq and `RotateOwner` rolling back to that
/// seq succeeds cleanly — BOTH when `cp1` was compacted together with `seq 5` on Day 29
/// AND when an earlier `cp1` was GC'd on Day 31 while `cp_mid` + `seq 6` were compacted on Day 29.
#[test]
fn bug_c_retained_compacted_seq_equivocation_freezes_and_recovers_via_rotate_owner() {
    // Variant A: seq 5 (and cp1 at seq 3) compacted by cp2 on Day 29; seq 2 GC'd on Day 31;
    // equivocation at seq 5 on Day 32 freezes and recovers via RotateOwner(rb=5).
    {
        let mut fx = PenFixture::new();
        let d2 = TestDevice::new();
        let d3 = TestDevice::new();
        fx.add_device(&d2, false); // seq 2
        fx.emit_checkpoint(); // seq 3 (cp1, archives seq 2 on Day 0)
        fx.apply_rotate_owner(3); // seq 4 (ep=2)
        let seq4_hash = fx.state.entry_hash(4).unwrap();
        fx.add_device(&d3, false); // seq 5

        fx.state.advance_day(29);
        fx.emit_checkpoint(); // seq 6 (cp2, archives seq 3 and seq 5 on Day 29)

        fx.state.advance_day(2); // Day 31
        fx.state.gc_expired_archive();
        assert!(fx.state.entry(2).is_none());
        assert!(fx.state.is_seq_retained(3));
        assert!(fx.state.is_seq_retained(5));
        fx.state.check_invariants().unwrap();

        fx.state.advance_day(1); // Day 32 (32 - 29 = 3 <= 30)
        let conflict_at_5 = fx.make_conflicting_owner_entry(5, seq4_hash);
        assert_eq!(
            fx.state.observe_conflicting_entry(&conflict_at_5).unwrap(),
            EquivocationOutcome::Frozen {
                owner_epoch: 2,
                seq: 5,
            }
        );
        assert!(fx.state.is_frozen());

        let own3_sk = Ed25519SecretKey::generate().unwrap();
        let (ro_entry, _) = fx.make_rotate_owner(&own3_sk, 5, BTreeSet::new());
        fx.state
            .apply_entry(ro_entry, None)
            .expect("RotateOwner(rb=5) must succeed on Day 32 for Day-29 compacted seq 5");
        assert!(!fx.state.is_frozen());
        assert_eq!(fx.state.owner_epoch(), 3);
        assert_eq!(fx.state.head_seq(), 6);
        assert_eq!(fx.state.last_checkpoint_seq(), Some(3));
        assert!(fx.state.active_devices().contains_key(&d3.pk));
        fx.state.check_invariants().unwrap();
    }

    // Variant B: cp1 (seq 3) compacted by cp_mid (seq 5) on Day 0 and GC'd on Day 31, while
    // seq 6 (and cp_mid at seq 5) are compacted by cp2 (seq 7) on Day 29; Day 32 equivocation
    // at seq 6 freezes and recovers cleanly via RotateOwner(rb=6).
    {
        let mut fx = PenFixture::new();
        let d2 = TestDevice::new();
        let d3 = TestDevice::new();
        fx.add_device(&d2, false); // seq 2
        fx.emit_checkpoint(); // seq 3 (cp1)
        fx.apply_rotate_owner(3); // seq 4 (ep=2)
        fx.emit_checkpoint(); // seq 5 (cp_mid — compacts cp1 at seq 3 on Day 0!)
        let seq5_hash = fx.state.entry_hash(5).unwrap();

        fx.state.advance_day(29);
        fx.add_device(&d3, false); // seq 6
        fx.emit_checkpoint(); // seq 7 (cp2 — compacts seq 5 and seq 6 on Day 29!)

        fx.state.advance_day(2); // Day 31
        fx.state.gc_expired_archive();
        assert!(fx.state.entry(2).is_none());
        assert!(fx.state.entry(3).is_none());
        assert!(fx.state.is_seq_retained(5));
        assert!(fx.state.is_seq_retained(6));
        fx.state.check_invariants().unwrap();

        fx.state.advance_day(1); // Day 32
        let conflict_at_6 = fx.make_conflicting_owner_entry(6, seq5_hash);
        assert_eq!(
            fx.state.observe_conflicting_entry(&conflict_at_6).unwrap(),
            EquivocationOutcome::Frozen {
                owner_epoch: 2,
                seq: 6,
            }
        );
        assert!(fx.state.is_frozen());

        let own3_sk = Ed25519SecretKey::generate().unwrap();
        let (ro_entry, _) = fx.make_rotate_owner(&own3_sk, 6, BTreeSet::new());
        fx.state
            .apply_entry(ro_entry, None)
            .expect("RotateOwner(rb=6) must succeed on Day 32 even after cp1(seq 3) was GC'd");
        assert!(!fx.state.is_frozen());
        assert_eq!(fx.state.owner_epoch(), 3);
        assert_eq!(fx.state.head_seq(), 7);
        assert_eq!(fx.state.last_checkpoint_seq(), Some(5));
        assert!(fx.state.active_devices().contains_key(&d3.pk));
        fx.state.check_invariants().unwrap();
    }
}

/// Subtle BUG-C edge cases: conflicting active-owner entries targeting either
/// (a) a spine `RotateRecoveryKey` whose prior `EmitCheckpoint` has been GC'd, or
/// (b) an entry strictly below `last_rec_rot_seq`, have NO valid `RotateOwner` rollback
/// target `<= target_seq` and therefore MUST NOT freeze and brick the pen.
#[test]
fn bug_c_equivocation_on_unrecoverable_spine_or_pre_rec_rot_seq_does_not_brick_pen() {
    // Case (a): Genesis(1) -> cp1(2) -> RotateRecoveryKey(3) -> cp2(4), advance 42d + GC.
    // Spine op seq 3 remains in active_seqs, but its snapshot depends on expired cp1(2).
    {
        let mut fx = PenFixture::new();
        fx.emit_checkpoint(); // seq 2 (cp1)
        let seq2_hash = fx.state.entry_hash(2).unwrap();
        fx.apply_rotate_recovery_key(); // seq 3 (spine, last_rec_rot_seq = 3)
        fx.emit_checkpoint(); // seq 4 (cp2, compacts seq 2)

        fx.state.advance_day(42);
        fx.state.gc_expired_archive();
        assert!(fx.state.entry(2).is_none());
        assert!(fx.state.entry(3).is_some());
        fx.state.check_invariants().unwrap();

        let conflict_at_3 = fx.make_conflicting_owner_entry(3, seq2_hash);
        assert!(
            fx.state.observe_conflicting_entry(&conflict_at_3).is_err(),
            "conflicting entry at spine seq 3 whose cp1(2) was GC'd must not freeze/brick pen"
        );
        assert!(!fx.state.is_frozen());

        let own2_sk = Ed25519SecretKey::generate().unwrap();
        let (ro_entry, _) = fx.make_rotate_owner(&own2_sk, 4, BTreeSet::new());
        fx.state
            .apply_entry(ro_entry, None)
            .expect("RotateOwner(rb=4) must still succeed");
        fx.state.check_invariants().unwrap();
    }

    // Case (b): Genesis(1) -> AddDevice(2) -> RotateRecoveryKey(3) -> AddDevice(4).
    // seq 2 < last_rec_rot_seq (3), so freezing at equiv_seq=2 would leave no valid rb_seq.
    {
        let mut fx = PenFixture::new();
        let d2 = TestDevice::new();
        let d3 = TestDevice::new();
        let seq1_hash = fx.state.entry_hash(1).unwrap();
        fx.add_device(&d2, false); // seq 2
        fx.apply_rotate_recovery_key(); // seq 3 (last_rec_rot_seq = 3)
        fx.add_device(&d3, false); // seq 4

        let conflict_at_2 = fx.make_conflicting_owner_entry(2, seq1_hash);
        assert!(
            fx.state.observe_conflicting_entry(&conflict_at_2).is_err(),
            "conflicting entry at seq 2 < last_rec_rot_seq (3) must not freeze/brick pen"
        );
        assert!(!fx.state.is_frozen());

        let own2_sk = Ed25519SecretKey::generate().unwrap();
        let (ro_entry, _) = fx.make_rotate_owner(&own2_sk, 4, BTreeSet::new());
        fx.state
            .apply_entry(ro_entry, None)
            .expect("RotateOwner(rb=4) must still succeed");
        fx.state.check_invariants().unwrap();
    }
}

/// Multi-GC + `MAX_IN_MEMORY_SNAPSHOTS` eviction: advancing `anchor_checkpoint_seq` across
/// multiple staggered >30d GC passes reconstructs and pins each new anchor checkpoint BEFORE
/// pruning earlier entries, even when a prior GMK rotation was compacted and >64 entries
/// evicted the intermediate checkpoints from the hot snapshot cache.
#[test]
fn gc_expired_archive_multi_checkpoint_snapshot_eviction_reconstructs_retained_seqs() {
    let mut fx = PenFixture::new();
    let d2 = TestDevice::new();
    fx.add_device(&d2, false); // seq 2
    fx.revoke_device(d2.pk); // seq 3 (rotates GMK -> epoch 2, KC_2)
    fx.emit_checkpoint(); // seq 4 (cp1, commits KC_2, archives seq 2..=3 on Day 0)

    // Day 20: 68 non-GMK toggles (seq 5..=72) + cp2 (seq 73) -> evicts cp1(4) from hot cache!
    fx.state.advance_day(20);
    let mut is_host = true;
    for _ in 0..(MAX_IN_MEMORY_SNAPSHOTS + 4) {
        fx.set_device_host(fx.d1.pk, is_host);
        is_host = !is_host;
    }
    fx.emit_checkpoint(); // seq 73 (cp2, archives seq 4..=72 on Day 20)
    assert_eq!(fx.state.head_seq(), 73);
    assert!(!fx.state.has_snapshot(4));
    assert!(!fx.state.has_snapshot(6));

    // Day 31: GC expires seq 2..=3, reconstructs & pins cp1(4) as anchor, and retains 4..=72.
    fx.state.advance_day(11); // Day 31
    fx.state.gc_expired_archive();
    assert!(fx.state.entry(2).is_none());
    assert!(fx.state.entry(3).is_none());
    assert!(fx.state.has_snapshot(4));
    assert!(fx.state.is_seq_retained(6));
    fx.state.check_invariants().unwrap();

    // Rolling back to evicted seq 6 on Day 31 must succeed via pinned cp1(4)!
    {
        let mut cloned = fx.state.clone();
        let own2_sk = Ed25519SecretKey::generate().unwrap();
        let (ro, _) = fx.make_rotate_owner_for_state(&cloned, &own2_sk, 6, BTreeSet::new());
        cloned
            .apply_entry(ro, None)
            .expect("RotateOwner(rb=6) must reconstruct from GC-pinned anchor cp1(4)");
        cloned.check_invariants().unwrap();
    }

    // Day 35: 68 more toggles (seq 74..=141) + cp3 (seq 142) -> evicts cp2(73) while cp1(4) stays pinned.
    fx.state.advance_day(4); // Day 35
    for _ in 0..(MAX_IN_MEMORY_SNAPSHOTS + 4) {
        fx.set_device_host(fx.d1.pk, is_host);
        is_host = !is_host;
    }
    fx.emit_checkpoint(); // seq 142 (cp3, archives seq 73..=141 on Day 35)
    assert!(!fx.state.has_snapshot(73));
    assert!(!fx.state.has_snapshot(75));
    assert!(fx.state.has_snapshot(4));

    // Day 51: append one op BEFORE calling gc_expired_archive (must NOT evict cp1(4) before GC),
    // then run GC -> reconstructs & pins cp2(73) with KC_2 and prunes 4..=72.
    fx.state.advance_day(16); // Day 51 (51 - 20 = 31 > 30; 51 - 35 = 16 <= 30)
    fx.set_device_host(fx.d1.pk, is_host); // seq 143
    assert!(fx.state.has_snapshot(4));

    fx.state.gc_expired_archive();
    assert!(fx.state.entry(4).is_none());
    assert!(fx.state.entry(72).is_none());
    assert!(fx.state.has_snapshot(73));
    assert!(fx.state.is_seq_retained(75));
    fx.state.check_invariants().unwrap();

    // Rolling back to evicted seq 75 on Day 51 must succeed via newly pinned cp2(73)!
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let (ro, _) = fx.make_rotate_owner(&own2_sk, 75, BTreeSet::new());
    fx.state
        .apply_entry(ro, None)
        .expect("RotateOwner(rb=75) must reconstruct from GC-pinned anchor cp2(73)");
    assert_eq!(fx.state.head_seq(), 76);
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.last_checkpoint_seq(), Some(73));
    fx.state.check_invariants().unwrap();
}

/// BUG-A: `AuthorityState::restore_archived_at_day` restores exact compaction days for
/// already-archived non-active seqs so `advance_day(35)` preserves 30-day rollback
/// retention after cold-start replay, while returning `false` without mutating for active
/// or unknown seqs.
#[test]
fn bug_a_restore_archived_at_day_preserves_rollback_window_and_guards_active_or_unknown_seqs() {
    let mut fx = PenFixture::new();
    let d2 = TestDevice::new();
    let d3 = TestDevice::new();

    // Replay at clock_day == 0 (matching hogman-registry reload_one_pen on a 35-day-old pen
    // whose EmitCheckpoint occurred 60 seconds before restart).
    fx.add_device(&d2, false); // seq 2
    fx.add_device(&d3, false); // seq 3
    fx.emit_checkpoint(); // seq 4 — archives seq 2 and seq 3 at clock_day == 0
    assert_eq!(fx.state.clock_day(), 0);
    assert!(fx.state.is_seq_retained(2));
    assert!(fx.state.is_seq_retained(3));

    // Without restore_archived_at_day, advancing clock_day to 35 expires seq 2 & 3 immediately
    // and rejects RotateOwner(rb=2).
    {
        let mut unpatched_reload = fx.state.clone();
        unpatched_reload.advance_day(35);
        assert!(!unpatched_reload.is_seq_retained(2));
        assert!(!unpatched_reload.is_seq_retained(3));
        let own2_sk = Ed25519SecretKey::generate().unwrap();
        let (ro, _) =
            fx.make_rotate_owner_for_state(&unpatched_reload, &own2_sk, 2, BTreeSet::new());
        let err = unpatched_reload
            .apply_entry(ro, None)
            .expect_err("without restore_archived_at_day, day-0 archived seq 2 must fail at day 35");
        assert!(matches!(err, DagError::RollbackRejected(_)));
    }

    // Active seqs (1 = Genesis, 4 = active checkpoint) and unknown seqs (0, 99) MUST return false
    // without mutating state.
    assert!(!fx.state.restore_archived_at_day(0, 35));
    assert!(!fx.state.restore_archived_at_day(1, 35));
    assert!(!fx.state.restore_archived_at_day(4, 35));
    assert!(!fx.state.restore_archived_at_day(99, 35));
    assert!(!fx.state.is_seq_retained(0));
    assert!(fx.state.is_seq_retained(1));
    assert!(fx.state.is_seq_retained(4));
    assert!(!fx.state.is_seq_retained(99));

    // Archived non-active seqs (2, 3) return true and retain rollback eligibility at day 35.
    assert!(fx.state.restore_archived_at_day(2, 35));
    assert!(fx.state.restore_archived_at_day(3, 35));
    fx.state.advance_day(35);
    assert!(fx.state.is_seq_retained(2));
    assert!(fx.state.is_seq_retained(3));

    // GC at day 35 must NOT prune seq 2 or seq 3!
    fx.state.gc_expired_archive();
    assert!(fx.state.entry(2).is_some());
    assert!(fx.state.entry(3).is_some());
    fx.state.check_invariants().unwrap();

    // Advancing another 31 days (day 66) expires restored seq 2 & 3 cleanly on GC.
    {
        let mut expired_clone = fx.state.clone();
        expired_clone.advance_day(31); // day 66 (66 - 35 = 31 > 30)
        assert!(!expired_clone.is_seq_retained(2));
        assert!(!expired_clone.is_seq_retained(3));
        expired_clone.gc_expired_archive();
        assert!(expired_clone.entry(2).is_none());
        assert!(expired_clone.entry(3).is_none());
        assert!(expired_clone.entry(1).is_some());
        assert!(expired_clone.entry(4).is_some());
        expired_clone.check_invariants().unwrap();
    }

    // At day 35, RotateOwner(ep=2, rb=2, seq=3) succeeds cleanly!
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let (ro, _) = fx.make_rotate_owner(&own2_sk, 2, BTreeSet::new());
    fx.state
        .apply_entry(ro, None)
        .expect("BUG-A: RotateOwner(rb=2) must succeed at day 35 after restore_archived_at_day(2, 35)");
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.head_seq(), 3);
    assert!(fx.state.active_devices().contains_key(&fx.d1.pk));
    assert!(fx.state.active_devices().contains_key(&d2.pk));
    assert!(!fx.state.active_devices().contains_key(&d3.pk));
    fx.state.check_invariants().unwrap();
}
