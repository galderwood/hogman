//! Exhaustive state-machine tests mirroring ALL 12 formal Quint scenarios in
//! `formal/hogman_v2.qnt` (7 positive protocol/adversarial scenarios + 5 negative
//! invariant/defense scenarios) with real Ed25519 + hybrid `X25519 + ML-KEM-768`
//! cryptography and canonical RFC 8949 CBOR verification.

use std::collections::{BTreeMap, BTreeSet};

use hogman_dag::acme_proof::{
    sign_acme_owner_rotate, sign_epoch_freshness_attestation, sign_genesis_freshness_attestation,
};
use hogman_dag::cbor::CanonicalCbor;
use hogman_dag::crypto::{
    DirectorySnapshot, Ed25519SecretKey, EntryHash, Gmk, GrantId, HostShareEntry, HostShareKind,
    HostSharesPayload, HybridKemKeyPair, SigAlg, WrapAlg, compute_key_commit,
    compute_owner_ek_hash, encrypt_and_sign_host_shares, encrypt_directory, sign_device_pop,
    unwrap_gmk, wrap_gmk,
};
use hogman_dag::log::{
    AddDeviceOp, CancelDeleteOp, CommitOwnerEkOp, DeletePenOp, EmitCheckpointOp, GenesisOp, LogOp,
    RaiseAlgFloorOp, RevokeGrantOp, SelfRevokeDeviceOp, SetDeviceHostOp, SignedLogEntry,
    UnsignedLogEntry, WrapBlobKey,
};
use hogman_dag::recovery::{GeneratedRecoveryBundle, RecoveryPhrase, recover_gmk_from_entries};
use hogman_dag::state::{AcmeGrantCheck, AuthorityState, EntryVerifier, EquivocationOutcome};
use hogman_dag::test_support::DagFixture;
use hogman_dag::{DagError, PEN_DELETE_GRACE_SECS, PROTOCOL_VERSION, Result};

const TEST_GRANT_EXPIRY_UNIX: i64 = 1_800_000_000;

fn test_now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 60
}

fn cbor_round_trip_entry(entry: &SignedLogEntry) -> SignedLogEntry {
    let bytes = entry.to_canonical_cbor().unwrap();
    SignedLogEntry::from_canonical_cbor(&bytes).unwrap()
}

/// Test verifier supporting future algorithm floor tiers (1, 2, 3) while STILL
/// strictly enforcing Ed25519 `verify_strict` and co-signature rules. Used to test
/// `RaiseAlgFloor` upgrades through the exact production `AuthorityState` reducer.
struct TestAgilityVerifier;

impl EntryVerifier for TestAgilityVerifier {
    fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> Result<EntryHash> {
        let hash = entry.body.entry_hash()?;
        entry
            .body
            .author
            .verify_strict(hash.as_bytes(), &entry.signature)?;
        if matches!(entry.body.op, LogOp::RotateRecoveryKey(_)) {
            let co_pk = entry
                .body
                .co_signer
                .ok_or_else(|| DagError::Unauthorized("missing co_signer".to_owned()))?;
            let co_sig = entry
                .co_signature
                .as_ref()
                .ok_or_else(|| DagError::Unauthorized("missing co_signature".to_owned()))?;
            if co_pk == entry.body.author {
                return Err(DagError::Unauthorized(
                    "author and co_signer must differ".to_owned(),
                ));
            }
            co_pk.verify_strict(hash.as_bytes(), co_sig)?;
        } else if entry.body.co_signer.is_some() || entry.co_signature.is_some() {
            return Err(DagError::InvalidLog("unexpected co_signer".to_owned()));
        }
        Ok(hash)
    }

    fn check_sig_alg_supported(&self, _sig_alg: SigAlg) -> Result<()> {
        Ok(())
    }

    fn check_wrap_alg_supported(&self, _wrap_alg: WrapAlg) -> Result<()> {
        Ok(())
    }
}

/// Builds a [`DagFixture`] initialized with higher-tier key algorithms under a custom verifier
/// (used exclusively for `RaiseAlgFloor` agility upgrades in Quint Scenario 6).
fn new_agility_fixture<V: EntryVerifier>(
    owner_key_alg: SigAlg,
    rec_key_alg: SigAlg,
    rec_wrap_alg: WrapAlg,
    d1_key_alg: SigAlg,
    d1_wrap_alg: WrapAlg,
    verifier: &V,
) -> DagFixture {
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let owner_pk = owner_sk.public_key();
    let (group_id, rec_bundle) =
        GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, rec_wrap_alg).unwrap();
    let d1_sk = Ed25519SecretKey::generate().unwrap();
    let d1_pk = d1_sk.public_key();
    let d1_kem = HybridKemKeyPair::generate_with_alg(d1_wrap_alg).unwrap();
    let d1_ek = d1_kem.public_key().unwrap();
    let d1_pop = sign_device_pop(&d1_sk, &group_id, &d1_ek).unwrap();

    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let d1_wrap = wrap_gmk(&gmk, &d1_ek, &group_id, 1, 1, &d1_pk).unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let directory = DirectorySnapshot::default();
    let enc_dir = encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &directory).unwrap();

    let genesis = cbor_round_trip_entry(
        &UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(rec_wrap_alg),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: rec_key_alg,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: d1_pk,
                initial_device_key_alg: d1_key_alg,
                initial_device_ek: d1_ek,
                initial_device_pop: d1_pop,
                initial_device_is_host: false,
                initial_device_wrap: d1_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    test_now_unix(),
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap(),
    );

    let state = AuthorityState::from_genesis_with_verifier(genesis.clone(), verifier).unwrap();
    state.check_invariants().unwrap();
    DagFixture {
        group_id,
        pen_slug: "pen1".to_owned(),
        owner_sk,
        owner_pk,
        owner_kem: None,
        rec_bundle,
        initial_device_sk: d1_sk,
        initial_device_pk: d1_pk,
        initial_device_kem: d1_kem,
        gmk,
        state,
        directory,
        directory_seq: 0,
        entries: vec![genesis],
        last_wraps: BTreeMap::new(),
    }
}

/// Quint Scenario 1 (`testHappyPathAndRecoveryRotationTest`):
/// Happy path + pen-wide ACME grant + Owner-only `RotateRecoveryKey` rejected +
/// Co-signed `RotateRecoveryKey` accepted + Checkpoint preserves spine ops (`Genesis` & `RotateRecoveryKey`).
#[test]
fn quint_01_happy_path_and_recovery_rotation() {
    let mut fx = DagFixture::new_pen("pen1");
    assert_eq!(&cbor_round_trip_entry(fx.genesis_entry()), fx.genesis_entry());

    let _d2 = fx.add_device(false);
    let h1 = fx.add_device(true);

    // Owner issues a pen-wide CertGrant for host h1.
    let g1 = GrantId::generate().unwrap();
    let e_grant = fx.issue_grant_with_id(h1.pk, g1, TEST_GRANT_EXPIRY_UNIX);
    assert_eq!(&cbor_round_trip_entry(&e_grant), &e_grant);
    assert!(fx.state.active_grants().contains_key(&g1));

    // Live ns1/registry ACME verification succeeds.
    fx.state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app1--pen1",
                grant_id: g1,
                host_pubkey: h1.pk,
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .expect("valid pen-wide ACME grant");

    // Prepare recovery key #2 and verify owner-only / self-co-signed rejections.
    let (_, rot_op, _) = fx.build_rotate_recovery_op();

    let owner_only = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(rot_op.clone())),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    assert!(fx.state.apply_entry(owner_only, None).is_err());
    assert_eq!(fx.state.recovery_epoch(), 1);

    let self_cosigned = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_pk,
        co_signer: Some(fx.owner_pk),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(rot_op)),
    }
    .co_sign(&fx.owner_sk, &fx.owner_sk)
    .unwrap();
    assert!(fx.state.apply_entry(self_cosigned, None).is_err());
    assert_eq!(fx.state.recovery_epoch(), 1);

    // Properly co-signed by BOTH pk_owner AND pk_recovery -> SUCCEEDS!
    let (old_rec, cosigned) = fx.rotate_recovery();
    assert_eq!(&cbor_round_trip_entry(&cosigned), &cosigned);
    let rot_seq = cosigned.body.seq;
    assert_eq!(fx.state.recovery_epoch(), 2);
    assert_eq!(fx.state.pk_recovery(), fx.rec_bundle.pk_recovery);

    // Verify new 24-word phrase recovers GMK2, while old phrase CANNOT!
    let phrase2 = RecoveryPhrase::parse(&fx.rec_bundle.phrase.to_phrase_string()).unwrap();
    let (_, rec_gmk2) = recover_gmk_from_entries(&phrase2, &cosigned, &cosigned).unwrap();
    assert_eq!(rec_gmk2, fx.gmk);
    let old_phrase = RecoveryPhrase::parse(&old_rec.phrase.to_phrase_string()).unwrap();
    assert!(recover_gmk_from_entries(&old_phrase, &cosigned, &cosigned).is_err());

    // EmitCheckpoint compacts non-spine ops but NEVER prunes Genesis (1) or RotateRecoveryKey!
    let (_cp_entry, cp_blob) = fx.emit_checkpoint();
    let blob_cbor = cp_blob.to_canonical_cbor().unwrap();
    assert_eq!(
        hogman_dag::CheckpointBlob::from_canonical_cbor(&blob_cbor).unwrap(),
        cp_blob
    );
    assert!(fx.state.checkpoint().is_some());
    assert!(fx.state.active_seqs().contains(&1));
    assert!(fx.state.active_seqs().contains(&rot_seq));
    assert!(!fx.state.active_seqs().contains(&2));
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 2 (D-106 `testStolenLaptopForwardRotateOwnerAfterThiefCheckpointTest`):
/// 24-word mnemonic -> stolen laptop revokes `d2`, adds `d_evil`, & emits thief Checkpoint ->
/// forward-only `RotateOwner` appends strictly at `head_seq + 1`, revokes stolen laptop `d1`
/// and `d_evil`, keeps `d2` permanently revoked, preserves `h1` and the checkpoint, advances
/// strict `gmk_epoch + 1`, and avoids `WrapBlobKey` collision.
#[test]
fn quint_02_stolen_laptop_forward_rotate_owner_after_thief_checkpoint() {
    let mut fx = DagFixture::new_pen("pen1");
    let d1_pk = fx.initial_device_pk;

    // seq 2: AddDevice(d2), seq 3: AddDevice(h1, is_host=true)
    let d2 = fx.add_device(false);
    let h1 = fx.add_device(true);

    // Thief steals laptop (holding owner_sk & d1), kicks d2 (seq 4, gmk=2), and adds d_evil (seq 5).
    fx.revoke_device(d2.pk);
    let thief_wrap_key_gmk2 = WrapBlobKey::new(fx.group_id, 1, 2, h1.pk);
    let d_evil = fx.add_device(true);

    // Quarantined device retains its pk_recovery pin.
    assert_eq!(
        fx.state.quarantined_pins().get(&d2.pk),
        Some(&fx.rec_bundle.pk_recovery)
    );

    // Thief emits a Checkpoint at seq 6 immediately compacting seqs 2..=5.
    fx.emit_checkpoint();
    assert!(fx.state.checkpoint().is_some());
    assert_eq!(fx.state.last_checkpoint_seq(), Some(6));
    assert!(!fx.state.active_seqs().contains(&3));
    assert_eq!(fx.state.active_seqs(), &BTreeSet::from([1, 6]));

    // Victim enters ONLY the 24-word offline phrase on a new device, recovers sk_recovery + dk_recovery + GMK!
    let genesis_entry = fx.genesis_entry().clone();
    let phrase = RecoveryPhrase::parse(&fx.rec_bundle.phrase.to_phrase_string()).unwrap();
    let (recovered, _recovered_gmk1) =
        recover_gmk_from_entries(&phrase, &genesis_entry, &genesis_entry).unwrap();
    assert_eq!(recovered.sk_recovery.public_key(), fx.rec_bundle.pk_recovery);
    assert_eq!(
        recovered.dk_recovery.public_key().unwrap(),
        fx.rec_bundle.ek_recovery
    );

    // Victim rotates owner forward to own2 at seq 7, revoking stolen laptop d1 and d_evil!
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let own2_pk = own2_sk.public_key();
    let rotate_owner =
        fx.rotate_owner_with_options(own2_sk, BTreeSet::from([d1_pk, d_evil.pk]), None);

    // Verify forward-only recovery safety & monotonic revocation!
    assert_eq!(fx.state.head_seq(), 7);
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.pk_owner(), own2_pk);
    assert!(fx.state.is_host_active(&h1.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d2.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d1_pk));
    assert!(fx.state.revoked_pubkeys().contains(&d_evil.pk));
    assert!(!fx.state.active_devices().contains_key(&d1_pk));
    assert!(!fx.state.active_devices().contains_key(&d_evil.pk));
    assert_eq!(fx.state.last_checkpoint_seq(), Some(6)); // Checkpoint preserved intact!
    assert_eq!(fx.state.gmk_epoch(), 3);

    // Post-rotation WrapBlobKey non-collision check!
    let post_rotate_key = fx.state.wrap_blob_key_for(h1.pk);
    assert_eq!(
        post_rotate_key,
        WrapBlobKey::new(fx.group_id, 2, 3, h1.pk)
    );
    assert_ne!(post_rotate_key, thief_wrap_key_gmk2);
    assert!(
        !fx.state
            .expected_wrap_blob_keys()
            .contains(&fx.state.wrap_blob_key_for(d1_pk))
    );

    // Verify surviving h1 unwraps new GMK3 and 24-word phrase unwraps GMK3 from RotateOwner!
    let h1_wrap3 = &fx.last_wraps[&h1.pk];
    let h1_unwrapped = unwrap_gmk(
        h1_wrap3,
        &h1.kem,
        &fx.group_id,
        2,
        3,
        &h1.pk,
        &fx.state.key_commit(),
    )
    .unwrap();
    assert_eq!(h1_unwrapped, fx.gmk);
    let (_, rec_gmk3) = recover_gmk_from_entries(&phrase, &genesis_entry, &rotate_owner).unwrap();
    assert_eq!(rec_gmk3, fx.gmk);

    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 3 (`testEquivocationFreezeAndRetiredEpochIgnoredTest`):
/// Active-epoch `pk_owner` equivocation freezes pen -> blocks normal writes & ACME ->
/// `RotateOwner` unfreezes -> retired-epoch fork from `own1` is ignored without freezing.
#[test]
fn quint_03_equivocation_freeze_unfreeze_and_retired_epoch_ignored() {
    let mut fx = DagFixture::new_pen("pen1");
    let old_owner_sk = fx.owner_sk.clone();
    let d1_pk = fx.initial_device_pk;

    // seq 2: AddDevice(d2)
    let _d2 = fx.add_device(false);

    // Build two conflicting valid entries by active pk_owner at seq 3!
    let d3_sk = Ed25519SecretKey::generate().unwrap();
    let d3_kem = HybridKemKeyPair::generate().unwrap();
    let d4_sk = Ed25519SecretKey::generate().unwrap();
    let d4_kem = HybridKemKeyPair::generate().unwrap();
    let e3_a = fx.build_add_device_entry(&fx.owner_sk, &d3_sk, &d3_kem, false);
    let e3_b = fx.build_add_device_entry(&fx.owner_sk, &d4_sk, &d4_kem, false);
    fx.state.apply_entry(e3_a, None).unwrap();

    // Observing conflicting e3_b FREEZES the pen!
    let outcome = fx.state.observe_conflicting_entry(&e3_b).unwrap();
    assert_eq!(
        outcome,
        EquivocationOutcome::Frozen {
            owner_epoch: 1,
            seq: 3
        }
    );
    assert!(fx.state.is_frozen());
    assert_eq!(fx.state.equiv_seq(), Some(3));

    // Normal writes while frozen MUST fail closed!
    let h1_sk = Ed25519SecretKey::generate().unwrap();
    let h1_kem = HybridKemKeyPair::generate().unwrap();
    let blocked = fx.build_add_device_entry(&fx.owner_sk, &h1_sk, &h1_kem, true);
    assert!(matches!(
        fx.state.apply_entry(blocked, None),
        Err(DagError::Equivocation {
            owner_epoch: 1,
            seq: 3
        })
    ));
    assert!(fx.state.is_frozen());

    // Forward-only RotateOwner unfreezes the pen and moves to owner_epoch = 2 at seq 4!
    fx.rotate_owner_with_options(
        Ed25519SecretKey::generate().unwrap(),
        BTreeSet::from([d1_pk]),
        None,
    );
    assert!(!fx.state.is_frozen());
    assert_eq!(fx.state.owner_epoch(), 2);

    // Retired owner (own1) emits an epoch-1 conflicting entry at seq 2 -> IGNORED without freezing!
    let retired_fork = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 2,
        prev_hash: fx.state.entry_hash(1).unwrap(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: old_owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: EntryHash([0x55; 32]),
        }),
    }
    .sign(&old_owner_sk)
    .unwrap();
    let retired_outcome = fx.state.observe_conflicting_entry(&retired_fork).unwrap();
    assert_eq!(
        retired_outcome,
        EquivocationOutcome::IgnoredRetiredEpoch {
            retired_owner_epoch: 1,
            seq: 2
        }
    );
    assert!(!fx.state.is_frozen());
    assert_eq!(fx.state.retired_equiv_ignored_count(), 1);
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 4 (`testEquivocationOnRotateRecoveryKeyStillRecoverableTest`):
/// Equivocation at seq 3 (`RotateRecoveryKey`) rejects non-forward `RotateOwner` at `seq = 3`,
/// and ALWAYS unfreezes via forward-only `RotateOwner` at `seq = 4` (`prev_hash = hash(3)`).
#[test]
fn quint_04_equivocation_on_rotate_recovery_key_recoverable_via_pinning() {
    let mut fx = DagFixture::new_pen("pen1");
    let d1_pk = fx.initial_device_pk;
    let _d2 = fx.add_device(false);

    // seq 3: co-signed RotateRecoveryKey -> rec2
    let _ = fx.rotate_recovery();

    // Active owner equivocates at seq 3!
    let equiv_at_3 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.entry_hash(2).unwrap(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: EntryHash([0x33; 32]),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    assert_eq!(
        fx.state.observe_conflicting_entry(&equiv_at_3).unwrap(),
        EquivocationOutcome::Frozen {
            owner_epoch: 1,
            seq: 3
        }
    );

    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let rev = BTreeSet::from([d1_pk]);

    // Attempt non-forward RotateOwner at seq 3 (prev_hash = hash(2)) -> REJECTED!
    let (bad_rb2, _) = fx.build_rotate_owner_at(
        2,
        fx.state.entry_hash(2).unwrap(),
        own2_sk.public_key(),
        rev.clone(),
        None,
    );
    assert!(matches!(
        fx.state.apply_entry(bad_rb2, None),
        Err(DagError::RollbackRejected(_))
    ));
    assert!(fx.state.is_frozen());

    // Forward-only RotateOwner at seq 4 (prev_hash = hash(3)) -> SUCCEEDS!
    fx.rotate_owner_with_options(own2_sk, rev, None);
    assert!(!fx.state.is_frozen());
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.recovery_epoch(), 2);
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 5 (`testUnauthorizedGrantAndDnsScopeHijackRejectedTest`):
/// Non-owner `IssueCertGrant` / `RevokeGrant` rejections and
/// cross-pen / malformed-URL / 3-label / reserved / revoked-grant ACME hijack rejection.
#[test]
fn quint_05_unauthorized_grant_and_dns_scope_hijack_rejected() {
    let mut fx = DagFixture::new_pen("pen1");
    let d2 = fx.add_device(false);
    let h1 = fx.add_device(true);

    // Malicious non-owner d2 tries to issue a CertGrant -> REJECTED!
    let g1 = GrantId::generate().unwrap();
    let bad_grant = fx.build_issue_grant_entry(&d2.sk, h1.pk, g1, TEST_GRANT_EXPIRY_UNIX);
    assert!(matches!(
        fx.state.apply_entry(bad_grant, None),
        Err(DagError::Unauthorized(_))
    ));

    // Valid pen-wide CertGrant g1 issued by owner succeeds!
    fx.issue_grant_with_id(h1.pk, g1, TEST_GRANT_EXPIRY_UNIX);

    // Non-owner cannot revoke the owner's grant.
    let bad_rev = fx.sign_as(&d2.sk, None, LogOp::RevokeGrant(RevokeGrantOp { grant_id: g1 }));
    assert!(matches!(
        fx.state.apply_entry(bad_rev, None),
        Err(DagError::Unauthorized(_))
    ));

    // ACME hijack rejections: cross-pen, short share, 3-label, `--`, dot, reserved!
    for label in [
        "app1--pen2",       // cross-pen
        "ab--pen1",         // len(share) < 3
        "app1--sub1--pen1", // removed 3-label grammar
        "x--y--pen1",       // extra delimiter
        "a.b--pen1",        // dot
        "home--pen1",       // reserved
    ] {
        assert!(
            fx.state
                .verify_acme_grant_at(
                    &AcmeGrantCheck {
                        group_id: fx.group_id,
                        bound_pen_slug: "pen1",
                        share_label: label,
                        grant_id: g1,
                        host_pubkey: h1.pk,
                    },
                    TEST_GRANT_EXPIRY_UNIX - 1,
                )
                .is_err(),
            "expected ACME check to reject {label:?}"
        );
    }

    // RevokeGrant by owner immediately kills ACME validation!
    fx.revoke_grant(g1);
    assert!(fx.state.revoked_grants().contains(&g1));
    assert!(
        fx.state
            .verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: fx.group_id,
                    bound_pen_slug: "pen1",
                    share_label: "app1--pen1",
                    grant_id: g1,
                    host_pubkey: h1.pk,
                },
                TEST_GRANT_EXPIRY_UNIX - 1,
            )
            .is_err()
    );
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 6 (D-106 `testAlgFloorDowngradeRelinkAndCompactionTest`):
/// `RaiseAlgFloor` recovery-lockout guard + weak-key/sig rejection + Owner-only `Relink` +
/// immediate compaction + monotonic algorithm floor carry-forward across forward-only `RotateOwner`.
#[test]
fn quint_06_alg_floor_downgrade_relink_and_compaction() {
    let verifier = TestAgilityVerifier;
    // Active owner & recovery keys support tier 2; initial floor is tier 1.
    let mut fx = new_agility_fixture(
        SigAlg::HybridEd25519MlDsa65,
        SigAlg::HybridEd25519MlDsa65,
        WrapAlg::ReservedHybridTier2,
        SigAlg::ReservedTier3,
        WrapAlg::ReservedHybridTier3,
        &verifier,
    );

    let make_add = |fx: &DagFixture,
                    dev_sk: &Ed25519SecretKey,
                    dev_kem: &HybridKemKeyPair,
                    key_alg: SigAlg,
                    is_host: bool,
                    sig_alg: SigAlg| {
        let mut body = fx
            .build_add_device_entry(&fx.owner_sk, dev_sk, dev_kem, is_host)
            .body;
        body.sig_alg = sig_alg;
        if let LogOp::AddDevice(ref mut add) = body.op {
            add.device_key_alg = key_alg;
        }
        cbor_round_trip_entry(&body.sign(&fx.owner_sk).unwrap())
    };

    let h1_sk = Ed25519SecretKey::generate().unwrap();
    let h1_pk = h1_sk.public_key();
    let h1_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::ReservedHybridTier3).unwrap();
    let h2_sk = Ed25519SecretKey::generate().unwrap();
    let h2_pk = h2_sk.public_key();
    let h2_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::ReservedHybridTier3).unwrap();
    let d2_sk = Ed25519SecretKey::generate().unwrap();
    let d2_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::ReservedHybridTier3).unwrap();
    let d_weak_sk = Ed25519SecretKey::generate().unwrap();
    let d_weak_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();

    // seq 2: AddDevice(h1, is_host=true)
    let e2 = make_add(
        &fx,
        &h1_sk,
        &h1_kem,
        SigAlg::ReservedTier3,
        true,
        SigAlg::Ed25519,
    );
    fx.state
        .apply_entry_with_verifier(e2, None, &verifier)
        .unwrap();

    // RaiseAlgFloor(3, 3) REJECTED because active pk_owner/pk_recovery only support tier 2!
    let bad_raise3 = fx.sign_owner_op(
        None,
        LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::ReservedTier3,
            new_min_wrap_alg: WrapAlg::ReservedHybridTier3,
        }),
    );
    assert!(matches!(
        fx.state
            .apply_entry_with_verifier(bad_raise3, None, &verifier),
        Err(DagError::AlgFloorViolation(_))
    ));
    assert_eq!(fx.state.min_sig_alg(), SigAlg::Ed25519);

    // seq 3: RaiseAlgFloor(2, 2) SUCCEEDS!
    let good_raise2 = fx.sign_owner_op(
        None,
        LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
            new_min_wrap_alg: WrapAlg::ReservedHybridTier2,
        }),
    );
    fx.state
        .apply_entry_with_verifier(good_raise2, None, &verifier)
        .unwrap();
    assert_eq!(fx.state.min_sig_alg(), SigAlg::HybridEd25519MlDsa65);
    assert_eq!(fx.state.min_wrap_alg(), WrapAlg::ReservedHybridTier2);

    // Writing with sig_alg = 1 below floor 2 -> REJECTED!
    let low_sig = make_add(
        &fx,
        &d2_sk,
        &d2_kem,
        SigAlg::ReservedTier3,
        false,
        SigAlg::Ed25519,
    );
    assert!(matches!(
        fx.state.apply_entry_with_verifier(low_sig, None, &verifier),
        Err(DagError::AlgFloorViolation(_))
    ));

    // Admitting d_weak (key_alg = 1) even with sig_alg = 2 -> REJECTED!
    let weak_dev = make_add(
        &fx,
        &d_weak_sk,
        &d_weak_kem,
        SigAlg::Ed25519,
        false,
        SigAlg::HybridEd25519MlDsa65,
    );
    assert!(matches!(
        fx.state
            .apply_entry_with_verifier(weak_dev, None, &verifier),
        Err(DagError::AlgFloorViolation(_))
    ));

    // Non-owner Relink MUST be rejected (strictly Owner-only!).
    let (mut relink_op, gmk2) = fx.build_relink_op(h1_pk, &h2_sk, &h2_kem, true);
    relink_op.new_device_key_alg = SigAlg::ReservedTier3;
    let non_owner_relink = fx.sign_next_with_algs(
        &h1_sk,
        SigAlg::HybridEd25519MlDsa65,
        Some(WrapAlg::ReservedHybridTier2),
        LogOp::Relink(Box::new(relink_op.clone())),
    );
    assert!(matches!(
        fx.state
            .apply_entry_with_verifier(non_owner_relink, None, &verifier),
        Err(DagError::Unauthorized(_))
    ));

    // seq 4: Owner Relink(h1 -> h2, is_host=true) SUCCEEDS!
    let owner_relink = fx.sign_next_with_algs(
        &fx.owner_sk,
        SigAlg::HybridEd25519MlDsa65,
        Some(WrapAlg::ReservedHybridTier2),
        LogOp::Relink(Box::new(relink_op)),
    );
    fx.state
        .apply_entry_with_verifier(owner_relink, None, &verifier)
        .unwrap();
    fx.gmk = gmk2;
    assert!(fx.state.revoked_pubkeys().contains(&h1_pk));
    assert!(fx.state.is_host_active(&h2_pk));

    // seq 5: EmitCheckpoint immediately compacts seqs 2..=4 while preserving floor=2!
    let seq2_hash = fx.state.entry_hash(2).unwrap();
    let cp_blob = fx.state.build_checkpoint_blob().unwrap();
    let cp_entry = fx.sign_next_with_algs(
        &fx.owner_sk,
        SigAlg::HybridEd25519MlDsa65,
        None,
        LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp_blob.blob_hash().unwrap(),
        }),
    );
    fx.state
        .apply_entry_with_verifier(cp_entry, Some(cp_blob), &verifier)
        .unwrap();
    assert_eq!(fx.state.active_seqs(), &BTreeSet::from([1, 5]));

    let own2_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let make_tier2_rotate = |fx: &DagFixture, parent_seq: u64, prev_hash: EntryHash| {
        let (template, _) = fx.build_rotate_owner_at(
            parent_seq,
            prev_hash,
            own2_pk,
            BTreeSet::from([fx.initial_device_pk]),
            None,
        );
        let mut body = template.body;
        body.sig_alg = SigAlg::HybridEd25519MlDsa65;
        if let LogOp::RotateOwner(ref mut ro) = body.op {
            ro.pk_owner_new_alg = SigAlg::HybridEd25519MlDsa65;
        }
        body.sign(&fx.rec_bundle.sk_recovery).unwrap()
    };

    // Non-forward RotateOwner attempting to branch from compacted seq 2 -> REJECTED!
    let bad_non_forward = make_tier2_rotate(&fx, 2, seq2_hash);
    assert!(matches!(
        fx.state
            .apply_entry_with_verifier(bad_non_forward, None, &verifier),
        Err(DagError::RollbackRejected(_))
    ));

    // Forward-only RotateOwner at seq 6 -> SUCCEEDS and carries forward floor=2!
    let forward_ro = make_tier2_rotate(&fx, 5, fx.state.head_hash());
    fx.state
        .apply_entry_with_verifier(forward_ro, None, &verifier)
        .unwrap();
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.min_sig_alg(), SigAlg::HybridEd25519MlDsa65);
    assert_eq!(fx.state.min_wrap_alg(), WrapAlg::ReservedHybridTier2);
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 7 (D-106 `testImmediateCompactionAndForwardRotateOwnerAfterFreezeTest`):
/// Checkpoint #2 immediately compacts Checkpoint #1 at seq 2 (while preserving spine seqs `{1, 3}`),
/// active-owner equivocation at seq 4 freezes the pen, non-forward `RotateOwner` at seq 4 is
/// rejected, and forward-only `RotateOwner` at seq 5 unfreezes while preserving Checkpoint #2!
#[test]
fn quint_07_immediate_compaction_and_forward_rotate_owner_after_freeze() {
    let mut fx = DagFixture::new_pen("pen1");
    let d1_pk = fx.initial_device_pk;

    // seq 2: EmitCheckpoint #1
    fx.emit_checkpoint();
    // seq 3: RotateRecoveryKey -> rec2 (spine op)
    fx.rotate_recovery();
    // seq 4: EmitCheckpoint #2 (immediately compacts seq 2!)
    fx.emit_checkpoint();
    assert!(!fx.state.active_seqs().contains(&2));
    assert_eq!(fx.state.active_seqs(), &BTreeSet::from([1, 3, 4]));

    // Active owner equivocates at seq 4 -> pen frozen with equiv_seq = 4.
    let equiv_at_4 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4,
        prev_hash: fx.state.entry_hash(3).unwrap(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: EntryHash([0x44; 32]),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    assert_eq!(
        fx.state.observe_conflicting_entry(&equiv_at_4).unwrap(),
        EquivocationOutcome::Frozen {
            owner_epoch: 1,
            seq: 4
        }
    );

    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let rev_d1 = BTreeSet::from([d1_pk]);

    // Non-forward RotateOwner attempting to branch at seq 3 -> REJECTED!
    let (bad_rb3, _) = fx.build_rotate_owner_at(
        3,
        fx.state.entry_hash(3).unwrap(),
        own2_sk.public_key(),
        rev_d1.clone(),
        None,
    );
    assert!(matches!(
        fx.state.apply_entry(bad_rb3, None),
        Err(DagError::RollbackRejected(_))
    ));
    assert!(fx.state.is_frozen());

    // Forward-only RotateOwner at seq 5 (prev_hash = hash(4)) -> SUCCEEDS and preserves cp2!
    fx.rotate_owner_with_options(own2_sk, rev_d1, None);
    assert!(!fx.state.is_frozen());
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.last_checkpoint_seq(), Some(4));

    // EmitCheckpoint #3 by own2 succeeds and all invariants hold!
    fx.emit_checkpoint();
    fx.state.check_invariants().unwrap();
}

/// Quint Negative Test 8: Forged equivocation ignored; genuine active-epoch equivocation
/// blocks both subsequent writes AND live ACME grant verification.
#[test]
fn quint_08_neg_forged_equivocation_and_frozen_acme_blocked() {
    let mut fx = DagFixture::new_pen("pen1");
    let d2 = fx.add_device(false);
    let h1 = fx.add_device(true);

    let root_g = GrantId::generate().unwrap();
    fx.issue_grant_with_id(h1.pk, root_g, TEST_GRANT_EXPIRY_UNIX);

    // Forged equivocation signed by non-owner (d2) MUST NOT freeze pen!
    let forged_equiv = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4,
        prev_hash: fx.state.entry_hash(3).unwrap(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: d2.pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: EntryHash([0x99; 32]),
        }),
    }
    .sign(&d2.sk)
    .unwrap();
    assert!(fx.state.observe_conflicting_entry(&forged_equiv).is_err());
    assert!(!fx.state.is_frozen());

    // Real active-owner equivocation freezes pen and immediately blocks live ACME!
    let real_equiv = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4,
        prev_hash: fx.state.entry_hash(3).unwrap(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: EntryHash([0xaa; 32]),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    assert_eq!(
        fx.state.observe_conflicting_entry(&real_equiv).unwrap(),
        EquivocationOutcome::Frozen {
            owner_epoch: 1,
            seq: 4
        }
    );
    assert!(matches!(
        fx.state.verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app1--pen1",
                grant_id: root_g,
                host_pubkey: h1.pk,
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        ),
        Err(DagError::Equivocation {
            owner_epoch: 1,
            seq: 4
        })
    ));
    fx.state.check_invariants().unwrap();
}

/// Quint Negative Test 9: Production `StrictV2Verifier` enforces V2.0 recovery-lockout
/// guard and duplicate EK rejection.
#[test]
fn quint_09_neg_strict_v2_alg_floor_and_duplicate_ek() {
    let mut fx = DagFixture::new_pen("pen1");
    let d2 = fx.add_device(false);

    // Production StrictV2Verifier rejects RaiseAlgFloor(2, 1) on V2.0 Ed25519 keys.
    let v2_raise = fx.sign_owner_op(
        None,
        LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
            new_min_wrap_alg: WrapAlg::X25519MlKem768,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(v2_raise, None),
        Err(DagError::AlgFloorViolation(_))
    ));

    // Duplicate device hybrid EK (reusing d2's EK on a new device d3) MUST be rejected!
    let d3_sk = Ed25519SecretKey::generate().unwrap();
    let d3_pk = d3_sk.public_key();
    let reused_ek = d2.kem.public_key().unwrap();
    let reused_pop = sign_device_pop(&d3_sk, &fx.group_id, &reused_ek).unwrap();
    let reused_wrap = wrap_gmk(&fx.gmk, &reused_ek, &fx.group_id, 1, 1, &d3_pk).unwrap();
    let dup_ek_entry = fx.sign_owner_op(
        Some(WrapAlg::X25519MlKem768),
        LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: d3_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: reused_ek,
            device_pop: reused_pop,
            is_host: false,
            device_wrap: reused_wrap,
        })),
    );
    assert!(matches!(
        fx.state.apply_entry(dup_ek_entry, None),
        Err(DagError::InvalidKey(_))
    ));
    fx.state.check_invariants().unwrap();
}

/// Quint Negative Test 10: Malformed `RotateOwner` (non-`pk_recovery` signer,
/// non-monotonic `gmk_epoch`, wrong `prev_hash`, wrong `seq`) rejected fail-closed.
#[test]
fn quint_10_neg_malformed_rotate_owner_rejected() {
    let mut fx = DagFixture::new_pen("pen1");
    let _d2 = fx.add_device(false);

    let own2_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let (template, _) = fx.build_rotate_owner_at(
        fx.state.head_seq(),
        fx.state.head_hash(),
        own2_pk,
        BTreeSet::new(),
        None,
    );

    // Non-monotonic gmk_epoch = 1 (must be gmk_epoch + 1 = 2)!
    let mut non_mono_body = template.body.clone();
    if let LogOp::RotateOwner(ref mut ro) = non_mono_body.op {
        ro.gmk_epoch = 1;
    }
    let non_mono_ro = non_mono_body.sign(&fx.rec_bundle.sk_recovery).unwrap();
    assert!(matches!(
        fx.state.apply_entry(non_mono_ro, None),
        Err(DagError::RollbackRejected(_))
    ));

    // Owner trying to sign RotateOwner -> REJECTED!
    let mut owner_body = template.body.clone();
    owner_body.author = fx.owner_pk;
    if let LogOp::RotateOwner(ref mut ro) = owner_body.op {
        ro.ns1_rotate_sig = sign_acme_owner_rotate(&fx.owner_sk, &fx.group_id, 2, &own2_pk);
        ro.freshness_attestation = sign_epoch_freshness_attestation(
            &fx.owner_sk,
            fx.group_id,
            2,
            1,
            2,
            *fx.state.head_hash().as_bytes(),
            test_now_unix(),
        )
        .unwrap();
    }
    let owner_ro = owner_body.sign(&fx.owner_sk).unwrap();
    assert!(matches!(
        fx.state.apply_entry(owner_ro, None),
        Err(DagError::Unauthorized(_))
    ));

    // Wrong prev_hash on RotateOwner -> REJECTED!
    let mut wrong_prev_body = template.body;
    wrong_prev_body.prev_hash = EntryHash([0xfe; 32]);
    let wrong_prev = wrong_prev_body.sign(&fx.rec_bundle.sk_recovery).unwrap();
    assert!(matches!(
        fx.state.apply_entry(wrong_prev, None),
        Err(DagError::RollbackRejected(_))
    ));
    fx.state.check_invariants().unwrap();
}

/// Quint Negative Test 11: Tampered `CheckpointBlob` dropping a revoked key AND
/// post-compaction key resurrection via `AddDevice` are both rejected fail-closed.
#[test]
fn quint_11_neg_tampered_checkpoint_and_key_resurrection_rejected() {
    let mut fx = DagFixture::new_pen("pen1");
    let d2 = fx.add_device(false);
    fx.revoke_device(d2.pk);

    let mut tampered_blob = fx.state.build_checkpoint_blob().unwrap();
    tampered_blob.revoked_pubkeys.remove(&d2.pk);
    let tampered_cp = fx.sign_owner_op(
        None,
        LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: tampered_blob.blob_hash().unwrap(),
        }),
    );
    assert!(
        fx.state
            .apply_entry(tampered_cp, Some(tampered_blob))
            .is_err()
    );

    fx.emit_checkpoint();
    let resurrect_d2 = fx.build_add_device_entry(&fx.owner_sk, &d2.sk, &d2.kem, false);
    assert!(fx.state.apply_entry(resurrect_d2, None).is_err());
    fx.state.check_invariants().unwrap();
}

/// Quint Negative Test 12: Revoking a host immediately invalidates its active `CertGrant`,
/// and `ever_grants` prevents replaying a rolled-back `grant_id` after `RotateOwner`.
#[test]
fn quint_12_neg_revoked_host_and_rolled_back_grant_replay_rejected() {
    let mut fx = DagFixture::new_pen("pen1");
    let h1 = fx.add_device(true);

    let root_g = GrantId::generate().unwrap();
    fx.issue_grant_with_id(h1.pk, root_g, TEST_GRANT_EXPIRY_UNIX);
    fx.state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app1--pen1",
                grant_id: root_g,
                host_pubkey: h1.pk,
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .expect("active root grant succeeds");

    // Forward-only RotateOwner at seq 4 wipes `root_g` (moves to revoked_grants & retains in ever_grants).
    fx.rotate_owner(Ed25519SecretKey::generate().unwrap());
    assert!(fx.state.active_grants().is_empty());
    assert!(fx.state.revoked_grants().contains(&root_g));

    // Replaying wiped `root_g` MUST be rejected (`ever_grants` + `revoked_grants` monotonic)!
    let replay_grant = fx.build_issue_grant_entry(&fx.owner_sk, h1.pk, root_g, TEST_GRANT_EXPIRY_UNIX);
    assert!(fx.state.apply_entry(replay_grant, None).is_err());

    // Issue fresh grant, then revoke host h1 -> ACME immediately rejected!
    let fresh_g = GrantId::generate().unwrap();
    fx.issue_grant_with_id(h1.pk, fresh_g, TEST_GRANT_EXPIRY_UNIX);
    fx.revoke_device(h1.pk);
    assert!(!fx.state.is_grant_valid(&fx.state.active_grants()[&fresh_g]));
    assert!(fx.state.acme_grant_proof_bundle(&fresh_g).is_err());
    assert!(
        fx.state
            .verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: fx.group_id,
                    bound_pen_slug: "pen1",
                    share_label: "app1--pen1",
                    grant_id: fresh_g,
                    host_pubkey: h1.pk,
                },
                TEST_GRANT_EXPIRY_UNIX - 1,
            )
            .is_err()
    );
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 13 (`testSetDeviceHostAndBatchRevokeAndCommitOwnerEkTest`):
/// End-to-end mirror of v0.2.2 Quint spec covering one-shot `CommitOwnerEk`, `SetDeviceHost`
/// enable/disable with atomic grant revocation & `SignedHostShares` gating,
/// atomic batch `RevokeDevice`, and last-device guard.
#[test]
fn quint_13_set_device_host_batch_revoke_and_commit_owner_ek() {
    let mut fx = DagFixture::new_pen("pen1");
    let d1_pk = fx.initial_device_pk;
    assert!(fx.state.owner_ek_hash().is_none());

    // 1. Legacy pen commits owner_ek_hash once; second CommitOwnerEk in same epoch rejected.
    let owner_kem1 = HybridKemKeyPair::generate().unwrap();
    let owner_ek_hash1 = compute_owner_ek_hash(&owner_kem1.public_key().unwrap()).unwrap();
    let owner_kem2 = HybridKemKeyPair::generate().unwrap();
    let owner_ek_hash2 = compute_owner_ek_hash(&owner_kem2.public_key().unwrap()).unwrap();

    let e_commit1 = fx.sign_owner_op(
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: owner_ek_hash1,
        }),
    );
    fx.state.apply_entry(e_commit1, None).unwrap();
    assert_eq!(fx.state.owner_ek_hash(), Some(&owner_ek_hash1));

    let e_commit2 = fx.sign_owner_op(
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: owner_ek_hash2,
        }),
    );
    assert!(fx.state.apply_entry(e_commit2, None).is_err());
    assert_eq!(fx.state.owner_ek_hash(), Some(&owner_ek_hash1));

    // 2. Add client devices d2 and d3 and test SetDeviceHost guards.
    let d2 = fx.add_device(false);
    let d3 = fx.add_device(false);

    // Non-owner and no-op SetDeviceHost rejected.
    let e_non_owner = fx.sign_as(
        &d2.sk,
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: true,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(e_non_owner, None),
        Err(DagError::Unauthorized(_))
    ));
    let e_noop = fx.sign_owner_op(
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: false,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(e_noop, None),
        Err(DagError::InvalidLog(_))
    ));

    // Owner enables d2 as host.
    fx.set_device_host(d2.pk, true);
    assert!(fx.state.is_host_active(&d2.pk));

    // Issue pen-wide grant for d2 and verify SignedHostShares accepted.
    let g_root = GrantId::generate().unwrap();
    fx.issue_grant_with_id(d2.pk, g_root, TEST_GRANT_EXPIRY_UNIX);

    let shares_payload = HostSharesPayload {
        group_id: fx.group_id,
        host_pubkey: d2.pk,
        gmk_epoch: fx.state.gmk_epoch(),
        shares_seq: 1,
        shares: vec![HostShareEntry {
            slug: "app1".to_owned(),
            kind: HostShareKind::Web,
            display_name: Some("App 1".to_owned()),
            stream_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        }],
    };
    let signed_shares = encrypt_and_sign_host_shares(&fx.gmk, &d2.sk, &shares_payload).unwrap();
    assert_eq!(
        fx.state
            .verify_host_shares(&fx.gmk, &signed_shares)
            .unwrap(),
        shares_payload
    );

    // Disable host role on d2 -> atomically revokes grant and rejects SignedHostShares!
    fx.set_device_host(d2.pk, false);
    assert!(!fx.state.is_host_active(&d2.pk));
    assert!(!fx.state.active_grants().contains_key(&g_root));
    assert!(fx.state.revoked_grants().contains(&g_root));
    assert!(matches!(
        fx.state.verify_host_shares(&fx.gmk, &signed_shares),
        Err(DagError::Unauthorized(_))
    ));

    // Atomic batch RevokeDevice(d2 + d3) in one GMK rotation, then reject revoking last device d1.
    fx.revoke_devices(d2.pk, BTreeSet::from([d3.pk]));
    assert!(!fx.state.active_devices().contains_key(&d2.pk));
    assert!(!fx.state.active_devices().contains_key(&d3.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d2.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d3.pk));

    // Revoking the last remaining device d1 MUST be rejected!
    let (rev_last_op, _) = fx.build_revoke_device_op(d1_pk, BTreeSet::new());
    let e_rev_last = fx.sign_owner_op(
        Some(WrapAlg::X25519MlKem768),
        LogOp::RevokeDevice(Box::new(rev_last_op)),
    );
    assert!(matches!(
        fx.state.apply_entry(e_rev_last, None),
        Err(DagError::InvalidLog(_))
    ));
    assert!(fx.state.active_devices().contains_key(&d1_pk));
    fx.state.check_invariants().unwrap();
}

/// Quint D-100 (`testDeletePenCancelByOwnerTest`):
/// Full `DeletePen` -> blocks normal ops / `EmitCheckpoint` / ACME / `SignedHostShares` /
/// `is_grant_valid` while keeping `is_host_active` true -> `CancelDelete` by owner restores
/// normal operation.
#[test]
fn quint_d100_delete_pen_cancel_by_owner_and_blocks() {
    assert_eq!(PEN_DELETE_GRACE_SECS, 72 * 3_600);

    let mut fx = DagFixture::new_pen("pen1");
    let h1 = fx.add_device(true);

    // seq 3: RootPen IssueCertGrant for h1
    let g_root = GrantId([0xD1; 16]);
    fx.issue_grant_with_id(h1.pk, g_root, TEST_GRANT_EXPIRY_UNIX);
    let grant = fx.state.active_grants().get(&g_root).unwrap().clone();
    assert!(fx.state.is_grant_valid(&grant));

    let signed_shares = fx.host_shares(
        &h1.sk,
        1,
        vec![HostShareEntry {
            slug: "app1".to_owned(),
            kind: HostShareKind::Web,
            display_name: Some("App 1".to_owned()),
            stream_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        }],
    );
    assert!(fx.state.verify_host_shares(&fx.gmk, &signed_shares).is_ok());

    // Reject DeletePen with requested_at_unix == 0 or grace-deadline i64 overflow in
    // canonical CBOR encode, canonical CBOR decode, and apply_entry.
    let overflow_cases = [
        0u64,
        (i64::MAX as u64) - PEN_DELETE_GRACE_SECS + 1,
        i64::MAX as u64,
        u64::MAX,
    ];
    for bad_ts in overflow_cases {
        let bad_op = LogOp::DeletePen(DeletePenOp {
            requested_at_unix: bad_ts,
        });
        assert!(
            matches!(bad_op.to_canonical_cbor(), Err(DagError::CanonicalCbor(_))),
            "DeletePen with requested_at_unix={bad_ts} must be rejected at canonical CBOR encode"
        );
        let bad_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: fx.state.owner_epoch(),
            recovery_epoch: fx.state.recovery_epoch(),
            author: fx.owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: bad_op,
        };
        assert!(
            matches!(
                bad_entry.clone().sign(&fx.owner_sk),
                Err(DagError::CanonicalCbor(_))
            ),
            "DeletePen with requested_at_unix={bad_ts} must be rejected when signing"
        );
        let forged_signed = SignedLogEntry {
            body: bad_entry,
            signature: hogman_dag::Ed25519Signature([0u8; 64]),
            co_signature: None,
        };
        assert!(
            fx.state.apply_entry(forged_signed, None).is_err(),
            "DeletePen with requested_at_unix={bad_ts} must be rejected by apply_entry"
        );
        let raw_cbor_val = ciborium::Value::Map(vec![
            (
                ciborium::Value::Integer(0u64.into()),
                ciborium::Value::Integer(17u64.into()),
            ),
            (
                ciborium::Value::Integer(1u64.into()),
                ciborium::Value::Integer(bad_ts.into()),
            ),
        ]);
        let mut raw_cbor = Vec::new();
        ciborium::into_writer(&raw_cbor_val, &mut raw_cbor).unwrap();
        assert!(
            matches!(
                LogOp::from_canonical_cbor(&raw_cbor),
                Err(DagError::CanonicalCbor(_))
            ),
            "DeletePen with requested_at_unix={bad_ts} must be rejected at canonical CBOR decode"
        );
    }

    // Reject CancelDelete with delete_seq < 2 at canonical CBOR decode time.
    for bad_seq in [0u64, 1u64] {
        let bad_cancel = fx.sign_owner_op(
            None,
            LogOp::CancelDelete(CancelDeleteOp {
                delete_seq: bad_seq,
            }),
        );
        let bad_cbor = bad_cancel.to_canonical_cbor().unwrap();
        assert!(
            matches!(
                SignedLogEntry::from_canonical_cbor(&bad_cbor),
                Err(DagError::CanonicalCbor(_))
            ),
            "CancelDelete with delete_seq={bad_seq} must be rejected at canonical CBOR decode"
        );
    }

    // Reject DeletePen signed by non-owner or with wrap_alg set.
    let bad_author = fx.sign_as(
        &h1.sk,
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_000,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_author, None),
        Err(DagError::Unauthorized(_))
    ));
    let bad_wrap = fx.sign_owner_op(
        Some(WrapAlg::X25519MlKem768),
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_000,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_wrap, None),
        Err(DagError::InvalidLog(_))
    ));

    // CancelDelete when not pending deletion must fail.
    let cancel_not_pending = fx.sign_owner_op(None, LogOp::CancelDelete(CancelDeleteOp { delete_seq: 3 }));
    assert!(matches!(
        fx.state.apply_entry(cancel_not_pending, None),
        Err(DagError::InvalidLog(_))
    ));

    // seq 4: valid DeletePen (CBOR round-tripped).
    let delete_seq = fx.state.head_seq() + 1;
    let e_del = cbor_round_trip_entry(&fx.sign_owner_op(
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_123,
        }),
    ));
    fx.state.apply_entry(e_del, None).unwrap();
    assert!(fx.state.is_pending_delete());
    assert_eq!(fx.state.pending_delete_seq(), Some(delete_seq));
    assert_eq!(
        fx.state.pending_delete_requested_at_unix(),
        Some(1_700_000_123)
    );
    // Grants are invalidated, but is_host_active remains true (SSE stays alive).
    assert!(!fx.state.is_grant_valid(&grant));
    assert!(fx.state.effective_active_grants().next().is_none());
    assert!(fx.state.is_host_active(&h1.pk));

    let acme_req = AcmeGrantCheck {
        group_id: fx.group_id,
        bound_pen_slug: "pen1",
        share_label: "app1-pen1",
        grant_id: g_root,
        host_pubkey: h1.pk,
    };
    assert!(matches!(
        fx.state.verify_acme_grant_at(&acme_req, test_now_unix()),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));
    assert!(matches!(
        fx.state.acme_grant_proof_bundle(&g_root),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));
    assert!(matches!(
        fx.state.verify_host_shares(&fx.gmk, &signed_shares),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));

    // Normal ops, EmitCheckpoint, second DeletePen, and SelfRevokeDevice are ALL blocked.
    let d2_sk = Ed25519SecretKey::generate().unwrap();
    let d2_kem = HybridKemKeyPair::generate().unwrap();
    let blocked_add = fx.build_add_device_entry(&fx.owner_sk, &d2_sk, &d2_kem, false);
    assert!(matches!(
        fx.state.apply_entry(blocked_add, None),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));
    let cp_blob = fx.state.build_checkpoint_blob().unwrap();
    let blocked_cp = fx.sign_owner_op(
        None,
        LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp_blob.blob_hash().unwrap(),
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(blocked_cp, Some(cp_blob)),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));
    let blocked_del2 = fx.sign_owner_op(
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_200,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(blocked_del2, None),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));
    let blocked_self = fx.sign_as(
        &h1.sk,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: h1.pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(blocked_self, None),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));

    // CancelDelete rejects wrong delete_seq, unauthorized signer, and wrap_alg.
    let bad_seq = fx.sign_owner_op(
        None,
        LogOp::CancelDelete(CancelDeleteOp {
            delete_seq: delete_seq - 1,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_seq, None),
        Err(DagError::InvalidLog(_))
    ));
    let bad_cancel_signer = fx.sign_as(
        &h1.sk,
        None,
        LogOp::CancelDelete(CancelDeleteOp { delete_seq }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_cancel_signer, None),
        Err(DagError::Unauthorized(_))
    ));
    let bad_cancel_wrap = fx.sign_owner_op(
        Some(WrapAlg::X25519MlKem768),
        LogOp::CancelDelete(CancelDeleteOp { delete_seq }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_cancel_wrap, None),
        Err(DagError::InvalidLog(_))
    ));

    fx.state.check_invariants().unwrap();

    // seq 5: CancelDelete by active pk_owner clears pending delete and restores everything.
    let e_cancel = cbor_round_trip_entry(&fx.sign_owner_op(
        None,
        LogOp::CancelDelete(CancelDeleteOp { delete_seq }),
    ));
    fx.state.apply_entry(e_cancel, None).unwrap();
    assert!(!fx.state.is_pending_delete());
    assert_eq!(fx.state.pending_delete_seq(), None);
    assert_eq!(fx.state.pending_delete_requested_at_unix(), None);
    assert!(fx.state.is_grant_valid(&grant));
    assert!(fx.state.verify_host_shares(&fx.gmk, &signed_shares).is_ok());

    // EmitCheckpoint works again after CancelDelete.
    fx.emit_checkpoint();
    fx.state.check_invariants().unwrap();
}

/// Quint D-100 (`testDeletePenCancelByRecoveryTest`):
/// `pk_recovery` can cancel a pending `DeletePen`.
#[test]
fn quint_d100_delete_pen_cancel_by_recovery() {
    let mut fx = DagFixture::new_pen("pen1");
    let delete_seq = fx.state.head_seq() + 1;
    let e_del = fx.sign_owner_op(
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_500,
        }),
    );
    fx.state.apply_entry(e_del, None).unwrap();
    assert!(fx.state.is_pending_delete());

    let e_cancel = fx.sign_as(
        &fx.rec_bundle.sk_recovery,
        None,
        LogOp::CancelDelete(CancelDeleteOp { delete_seq }),
    );
    fx.state.apply_entry(e_cancel, None).unwrap();
    assert!(!fx.state.is_pending_delete());
    assert_eq!(fx.state.pending_delete_seq(), None);
    assert_eq!(fx.state.pending_delete_requested_at_unix(), None);
    fx.state.check_invariants().unwrap();
}

/// Quint D-100 (D-106 `testDeletePenCancelledByForwardRotateOwnerTest`):
/// Forward-only `RotateOwner` appends strictly at `head_seq + 1` even while `pending_delete` is
/// active, unconditionally clearing `pending_delete` and rejecting non-forward `seq`.
#[test]
fn quint_d100_delete_pen_cancelled_by_forward_rotate_owner() {
    let mut fx = DagFixture::new_pen("pen1");
    let d1_pk = fx.initial_device_pk;
    let d2 = fx.add_device(false);

    // seq 3: DeletePen
    let e3 = fx.sign_owner_op(
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_001_000,
        }),
    );
    fx.state.apply_entry(e3, None).unwrap();
    assert!(fx.state.is_pending_delete());

    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let rev = BTreeSet::from([d1_pk]);

    // Non-forward RotateOwner attempting seq = 3 (parent_seq = 2) MUST be rejected.
    let (bad_non_forward, _) = fx.build_rotate_owner_at(
        2,
        fx.state.entry_hash(2).unwrap(),
        own2_sk.public_key(),
        rev.clone(),
        None,
    );
    assert!(matches!(
        fx.state.apply_entry(bad_non_forward, None),
        Err(DagError::RollbackRejected(_))
    ));
    assert!(fx.state.is_pending_delete());

    // Forward-only RotateOwner at seq = 4 (parent_seq = 3) succeeds and clears pending_delete!
    fx.rotate_owner_with_options(own2_sk, rev, None);
    assert!(!fx.state.is_pending_delete());
    assert_eq!(fx.state.pending_delete_seq(), None);
    assert_eq!(fx.state.pending_delete_requested_at_unix(), None);
    assert_eq!(fx.state.head_seq(), 4);
    assert_eq!(fx.state.owner_epoch(), 2);
    assert!(fx.state.active_devices().contains_key(&d2.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d1_pk));
    fx.state.check_invariants().unwrap();
}

/// Quint D-100 (`testSelfRevokeDeviceLastDeviceTest`):
/// `SelfRevokeDevice` rejects owner/recovery/other-device/wrap_alg,
/// bypasses the last-device guard leaving `active_devices` empty, does not rotate `GMK`,
/// and satisfies `check_invariants()`.
#[test]
fn quint_d100_self_revoke_device_last_device_and_auth() {
    let mut fx = DagFixture::new_pen("pen1");
    let d1_pk = fx.initial_device_pk;
    let other_sk = Ed25519SecretKey::generate().unwrap();
    let gmk_before = fx.state.gmk_epoch();

    // Reject owner, recovery, other device, and wrap_alg.
    let by_owner = fx.sign_owner_op(
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: d1_pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(by_owner, None),
        Err(DagError::Unauthorized(_))
    ));
    let by_owner_self = fx.sign_owner_op(
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: fx.owner_pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(by_owner_self, None),
        Err(DagError::Unauthorized(_))
    ));
    let by_rec = fx.sign_as(
        &fx.rec_bundle.sk_recovery,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: fx.rec_bundle.pk_recovery,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(by_rec, None),
        Err(DagError::Unauthorized(_))
    ));
    let by_other = fx.sign_as(
        &other_sk,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: d1_pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(by_other, None),
        Err(DagError::Unauthorized(_))
    ));
    let with_wrap = fx.sign_as(
        &fx.initial_device_sk,
        Some(WrapAlg::X25519MlKem768),
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: d1_pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(with_wrap, None),
        Err(DagError::InvalidLog(_))
    ));

    // SelfRevokeDevice on the LAST active device succeeds!
    let e_self = cbor_round_trip_entry(&fx.sign_as(
        &fx.initial_device_sk,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: d1_pk,
        }),
    ));
    fx.state.apply_entry(e_self, None).unwrap();
    assert!(fx.state.active_devices().is_empty());
    assert!(fx.state.revoked_pubkeys().contains(&d1_pk));
    assert_eq!(
        fx.state.quarantined_pins().get(&d1_pk),
        Some(&fx.rec_bundle.pk_recovery)
    );
    assert_eq!(fx.state.gmk_epoch(), gmk_before);
    fx.state.check_invariants().unwrap();

    // Second self-revoke by the already-revoked device must fail.
    let e_self2 = fx.sign_as(
        &fx.initial_device_sk,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: d1_pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(e_self2, None),
        Err(DagError::InvalidLog(_))
    ));
}

/// Verifies immediate checkpoint compaction across `DeletePen`, `CancelDelete`, and
/// `SelfRevokeDevice`, followed by forward-only `RotateOwner` and cold-start equivalence.
#[test]
fn quint_d100_compaction_and_forward_rotate_owner_across_delete_and_self_revoke() {
    let mut fx = DagFixture::new_pen("pen1");
    let genesis = fx.genesis_entry().clone();
    let d2 = fx.add_device(false);

    // seq 3: DeletePen
    let del_seq = fx.state.head_seq() + 1;
    let e3 = fx.sign_owner_op(
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_002_000,
        }),
    );
    fx.state.apply_entry(e3, None).unwrap();

    // seq 4: CancelDelete
    let e4 = fx.sign_owner_op(
        None,
        LogOp::CancelDelete(CancelDeleteOp {
            delete_seq: del_seq,
        }),
    );
    fx.state.apply_entry(e4, None).unwrap();

    // seq 5: SelfRevokeDevice(d2)
    let e5 = fx.sign_as(
        &d2.sk,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: d2.pk,
        }),
    );
    fx.state.apply_entry(e5, None).unwrap();

    // Push 70 EmitCheckpoints; every EmitCheckpoint immediately compacts older non-spine entries.
    let mut last_cp = None;
    for _ in 0..70 {
        let (entry, blob) = fx.emit_checkpoint();
        assert_eq!(fx.state.active_seqs().len(), 2);
        last_cp = Some((entry, blob));
    }
    let (last_cp_entry, last_cp_blob) = last_cp.unwrap();
    assert!(!fx.state.active_seqs().contains(&3));
    assert!(!fx.state.active_seqs().contains(&4));
    assert!(!fx.state.active_seqs().contains(&5));

    let ro = fx.rotate_owner(Ed25519SecretKey::generate().unwrap());
    assert!(!fx.state.is_pending_delete());
    assert!(!fx.state.active_devices().contains_key(&d2.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d2.pk));
    fx.state.check_invariants().unwrap();

    // Cold-start from [genesis] + latest checkpoint + [ro] matches live state!
    let cold = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis],
        Some(&last_cp_entry),
        Some(&last_cp_blob),
        &fx.genesis_hash(),
        &fx.state.genesis_pk_owner(),
        2,
        &[(ro, None)],
    )
    .unwrap();
    assert_eq!(cold.head_hash(), fx.state.head_hash());
    assert_eq!(cold.revoked_pubkeys(), fx.state.revoked_pubkeys());
    assert_eq!(cold.active_seqs(), fx.state.active_seqs());
    cold.check_invariants().unwrap();
}
