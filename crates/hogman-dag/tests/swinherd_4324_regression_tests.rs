//! Regression tests for Swinherd `#4324` Round-2 fixes in `hogman-dag`:
//! - `#4324 #2a`: Deterministic `GroupId` enforced fail-closed inside `AuthorityState::from_genesis`
//!   and `from_genesis_with_verifier`.
//! - `#4324 #3`: Hardened `from_spine_and_checkpoint_with_pin` + `verify_genesis_and_epoch_pin`
//!   blocking retired-owner forks, epoch downgrades below `min_owner_epoch`, broken spine links,
//!   and tampered `CheckpointBlob` authority chains.
//! - `#4324 #4`: Genesis-anchored zero-CBOR `ns1` proof bundles with full interleaved
//!   `RotateOwner` + dual-signed `RotateRecoveryKey` rotation chain, mandatory positive
//!   `expires_at_unix`, post-checkpoint cold-start persistence, and Go<->Rust golden vectors.
//! - `#4324 Low`: O(1) `entry_hash_set` consistency across appends, checkpoints, and rollbacks.

use std::collections::BTreeSet;

use hogman_dag::{
    AcmeGrantCheck, AddDeviceOp, AuthorityState, CanonicalCbor, CertGrantScope, CheckpointBlob,
    DagError, DirectorySnapshot, Ed25519SecretKey, EmitCheckpointOp, EntryHash, GROUP_ID_DOMAIN,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, GrantSubPenAdminOp, GroupId,
    HybridKemKeyPair, IssueCertGrantOp, KeyRotationProof, LogOp, PROTOCOL_VERSION, RotateOwnerOp,
    RotateRecoveryKeyOp, ScopeSalt, SigAlg, SignedLogEntry, StrictV2Verifier, SubPenAddMemberOp,
    SubPenId, UnsignedLogEntry, WrapAlg, acme_recovery_rotate_payload, acme_root_grant_payload,
    acme_subpen_grant_payload, compute_dns_scope_commit, compute_key_commit, encrypt_directory,
    sign_acme_owner_rotate, sign_acme_recovery_rotate, sign_acme_root_grant,
    sign_acme_subpen_delegation, sign_acme_subpen_grant, sign_device_pop,
    verify_acme_recovery_rotate, verify_acme_root_grant, verify_acme_subpen_grant, wrap_gmk,
};

const TEST_EXPIRY_UNIX: i64 = 1_800_000_000;

struct TestPen {
    group_id: GroupId,
    genesis: SignedLogEntry,
    genesis_hash: EntryHash,
    sk_owner: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    gmk: Gmk,
    state: AuthorityState,
}

fn new_pen() -> TestPen {
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let pk_owner = sk_owner.public_key();
    let (group_id, rec_bundle) =
        GeneratedRecoveryBundle::generate_for_genesis(&pk_owner, WrapAlg::X25519MlKem768).unwrap();

    let init_sk = Ed25519SecretKey::generate().unwrap();
    let init_pk = init_sk.public_key();
    let init_kem = HybridKemKeyPair::generate().unwrap();
    let init_ek = init_kem.public_key().unwrap();
    let init_pop = sign_device_pop(&init_sk, &group_id, &init_ek).unwrap();

    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let init_wrap = wrap_gmk(&gmk, &init_ek, &group_id, 1, 1, &init_pk).unwrap();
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
        &pk_owner,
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
        author: pk_owner,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner,
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: init_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: init_ek,
            initial_device_pop: init_pop,
            initial_device_is_host: false,
            initial_device_wrap: init_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    let genesis_hash = genesis.entry_hash().unwrap();
    let state = AuthorityState::from_genesis(genesis.clone()).unwrap();

    TestPen {
        group_id,
        genesis,
        genesis_hash,
        sk_owner,
        rec_bundle,
        gmk,
        state,
    }
}

fn add_device(
    pen: &mut TestPen,
    signer_sk: &Ed25519SecretKey,
    is_host: bool,
) -> (Ed25519SecretKey, SignedLogEntry) {
    let sk_dev = Ed25519SecretKey::generate().unwrap();
    let pk_dev = sk_dev.public_key();
    let kem_dev = HybridKemKeyPair::generate().unwrap();
    let device_ek = kem_dev.public_key().unwrap();
    let device_pop = sign_device_pop(&sk_dev, &pen.group_id, &device_ek).unwrap();
    let device_wrap = wrap_gmk(
        &pen.gmk,
        &device_ek,
        &pen.group_id,
        pen.state.owner_epoch(),
        pen.state.gmk_epoch(),
        &pk_dev,
    )
    .unwrap();
    let entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: pen.state.owner_epoch(),
        recovery_epoch: pen.state.recovery_epoch(),
        author: signer_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: pk_dev,
            device_key_alg: SigAlg::Ed25519,
            device_ek,
            device_pop,
            is_host,
            device_wrap,
        })),
    }
    .sign(signer_sk)
    .unwrap();
    pen.state.apply_entry(entry.clone(), None).unwrap();
    (sk_dev, entry)
}

fn rotate_owner(
    pen: &mut TestPen,
    rec_sk: &Ed25519SecretKey,
    new_owner_sk: &Ed25519SecretKey,
    rollback_to_seq: u64,
) -> SignedLogEntry {
    let new_owner_epoch = pen.state.owner_epoch() + 1;
    let new_gmk = Gmk::generate().unwrap();
    let new_gmk_epoch = pen.state.max_seen_gmk_epoch() + 1;
    let kc = compute_key_commit(&pen.group_id, new_owner_epoch, new_gmk_epoch, &new_gmk);
    let rec_pk = rec_sk.public_key();
    let rec_wrap = wrap_gmk(
        &new_gmk,
        pen.state.ek_recovery(),
        &pen.group_id,
        new_owner_epoch,
        new_gmk_epoch,
        &rec_pk,
    )
    .unwrap();
    let dir = encrypt_directory(
        &new_gmk,
        &pen.group_id,
        new_owner_epoch,
        new_gmk_epoch,
        rollback_to_seq + 1,
        &rec_pk,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: rollback_to_seq + 1,
        prev_hash: pen.state.entry_hash(rollback_to_seq).unwrap(),
        owner_epoch: new_owner_epoch,
        recovery_epoch: pen.state.recovery_epoch(),
        author: rec_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch,
            pk_owner_new: new_owner_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: new_gmk_epoch,
            key_commit: kc,
            recovery_wrap: rec_wrap,
            directory: dir,
            ns1_rotate_sig: sign_acme_owner_rotate(
                rec_sk,
                &pen.group_id,
                new_owner_epoch,
                &new_owner_sk.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                rec_sk,
                pen.group_id,
                new_owner_epoch,
                pen.state.recovery_epoch(),
                rollback_to_seq,
                *pen.state.entry_hash(rollback_to_seq).unwrap().as_bytes(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(rec_sk)
    .unwrap();
    pen.state.apply_entry(entry.clone(), None).unwrap();
    pen.gmk = new_gmk;
    entry
}

fn rotate_recovery(
    pen: &mut TestPen,
    owner_sk: &Ed25519SecretKey,
    old_rec_sk: &Ed25519SecretKey,
) -> (GeneratedRecoveryBundle, SignedLogEntry) {
    let new_rec_epoch = pen.state.recovery_epoch() + 1;
    let new_rec =
        GeneratedRecoveryBundle::generate(&pen.group_id, new_rec_epoch, WrapAlg::X25519MlKem768)
            .unwrap();
    let new_gmk = Gmk::generate().unwrap();
    let new_gmk_epoch = pen.state.max_seen_gmk_epoch() + 1;
    let kc = compute_key_commit(
        &pen.group_id,
        pen.state.owner_epoch(),
        new_gmk_epoch,
        &new_gmk,
    );
    let rec_wrap = wrap_gmk(
        &new_gmk,
        &new_rec.ek_recovery,
        &pen.group_id,
        pen.state.owner_epoch(),
        new_gmk_epoch,
        &new_rec.pk_recovery,
    )
    .unwrap();
    let dir = encrypt_directory(
        &new_gmk,
        &pen.group_id,
        pen.state.owner_epoch(),
        new_gmk_epoch,
        pen.state.head_seq() + 1,
        &owner_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let (owner_sig, old_rec_sig) = sign_acme_recovery_rotate(
        owner_sk,
        old_rec_sk,
        &pen.group_id,
        pen.state.owner_epoch(),
        new_rec_epoch,
        &new_rec.pk_recovery,
    );
    let entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: pen.state.owner_epoch(),
        recovery_epoch: new_rec_epoch,
        author: owner_sk.public_key(),
        co_signer: Some(old_rec_sk.public_key()),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
            new_recovery_epoch: new_rec_epoch,
            pk_recovery_new: new_rec.pk_recovery,
            pk_recovery_new_alg: SigAlg::Ed25519,
            ek_recovery_new: new_rec.ek_recovery.clone(),
            enc_dk_recovery_new: new_rec.enc_dk_recovery.clone(),
            gmk_epoch: new_gmk_epoch,
            key_commit: kc,
            recovery_wrap: rec_wrap,
            directory: dir,
            ns1_recovery_rotate_owner_sig: owner_sig,
            ns1_recovery_rotate_old_sig: old_rec_sig,
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &new_rec.sk_recovery,
                pen.group_id,
                pen.state.owner_epoch(),
                new_rec_epoch,
                pen.state.head_seq(),
                *pen.state.head_hash().as_bytes(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    - 60,
            )
            .unwrap(),
        })),
    }
    .co_sign(owner_sk, old_rec_sk)
    .unwrap();
    pen.state.apply_entry(entry.clone(), None).unwrap();
    pen.gmk = new_gmk;
    (new_rec, entry)
}

fn emit_checkpoint(
    pen: &mut TestPen,
    owner_sk: &Ed25519SecretKey,
) -> (SignedLogEntry, CheckpointBlob) {
    let blob = pen.state.build_checkpoint_blob().unwrap();
    let blob_cbor = blob.to_canonical_cbor().unwrap();
    let blob = CheckpointBlob::from_canonical_cbor(&blob_cbor).unwrap();
    let entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: pen.state.owner_epoch(),
        recovery_epoch: pen.state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: blob.blob_hash().unwrap(),
        }),
    }
    .sign(owner_sk)
    .unwrap();
    pen.state
        .apply_entry(entry.clone(), Some(blob.clone()))
        .unwrap();
    (entry, blob)
}

#[test]
fn swinherd_4324_2a_deterministic_group_id_enforced_in_from_genesis() {
    let pen = new_pen();
    let pk_owner = pen.sk_owner.public_key();
    let pk_recovery = pen.rec_bundle.pk_recovery;

    // Directly check BLAKE3("hogman-v2-group-id" || genesis_pk_owner || genesis_pk_recovery).
    let mut h = blake3::Hasher::new();
    h.update(GROUP_ID_DOMAIN);
    h.update(pk_owner.as_bytes());
    h.update(pk_recovery.as_bytes());
    let expected = GroupId(*h.finalize().as_bytes());
    assert_eq!(pen.group_id, expected);
    assert_eq!(pen.state.group_id(), expected);
    assert_eq!(pen.state.genesis_pk_owner(), pk_owner);
    assert_eq!(pen.state.genesis_pk_recovery(), pk_recovery);

    // Tamper group_id to a random value and re-sign Genesis -> MUST fail closed!
    let mut bad_body = pen.genesis.body.clone();
    bad_body.group_id = GroupId([0x42; 32]);
    let bad_genesis = bad_body.sign(&pen.sk_owner).unwrap();
    assert!(matches!(
        AuthorityState::from_genesis(bad_genesis.clone()),
        Err(DagError::InvalidLog(_))
    ));
    assert!(matches!(
        AuthorityState::from_genesis_with_verifier(bad_genesis, &StrictV2Verifier),
        Err(DagError::InvalidLog(_))
    ));
}

#[test]
fn swinherd_4324_3_from_spine_and_checkpoint_with_pin_blocks_retired_owner_fork_and_downgrade() {
    let mut pen = new_pen();
    let o1_sk = pen.sk_owner.clone();
    let o1_pk = o1_sk.public_key();
    let r1_sk = pen.rec_bundle.sk_recovery.clone();

    // Build a retired-owner fork state branching right after Genesis (epoch 1, signed by stolen O1).
    let mut fork_state = AuthorityState::from_genesis(pen.genesis.clone()).unwrap();
    let fork_blob = fork_state.build_checkpoint_blob().unwrap();
    let fork_cp_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: 2,
        prev_hash: pen.genesis_hash,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: o1_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: fork_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&o1_sk)
    .unwrap();
    fork_state
        .apply_entry(fork_cp_entry.clone(), Some(fork_blob.clone()))
        .unwrap();

    // Legitimate chain advances to owner_epoch = 2 via RotateOwner, emits checkpoint, adds tail.
    let (_d2_sk, e2_add) = add_device(&mut pen, &o1_sk, false);
    let o2_sk = Ed25519SecretKey::generate().unwrap();
    let e3_rot = rotate_owner(&mut pen, &r1_sk, &o2_sk, 2);
    let (_d3_sk, _e4_add) = add_device(&mut pen, &o2_sk, true);
    let (e5_cp, cp5_blob) = emit_checkpoint(&mut pen, &o2_sk);
    let (_d4_sk, e6_tail) = add_device(&mut pen, &o2_sk, false);

    // 1. Valid cold-start with pin + min_owner_epoch = 2 SUCCEEDS!
    let restored = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[pen.genesis.clone(), e3_rot.clone()],
        Some(&e5_cp),
        Some(&cp5_blob),
        &pen.genesis_hash,
        &o1_pk,
        2,
        &[(e6_tail.clone(), None)],
    )
    .expect("valid pinned spine + checkpoint + tail must succeed");
    assert_eq!(restored.head_seq(), pen.state.head_seq());
    assert_eq!(restored.head_hash(), pen.state.head_hash());
    assert_eq!(restored.owner_epoch(), 2);
    restored
        .verify_genesis_and_epoch_pin(&pen.genesis_hash, &o1_pk, 2)
        .unwrap();

    // 2. Compromised registry omits RotateOwner and serves retired-owner epoch-1 fork checkpoint
    //    while client holds min_owner_epoch = 2 -> REJECTED fail-closed!
    assert!(matches!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            std::slice::from_ref(&pen.genesis),
            Some(&fork_cp_entry),
            Some(&fork_blob),
            &pen.genesis_hash,
            &o1_pk,
            2,
            &[],
        ),
        Err(DagError::RollbackRejected(_))
    ));

    // 3. No-checkpoint path with min_owner_epoch = 2 on epoch-1 chain -> REJECTED!
    assert!(matches!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            std::slice::from_ref(&pen.genesis),
            None,
            None,
            &pen.genesis_hash,
            &o1_pk,
            2,
            &[(e2_add.clone(), None)],
        ),
        Err(DagError::RollbackRejected(_))
    ));

    // 4. No-checkpoint path with min_owner_epoch = 1 on epoch-1 chain -> SUCCEEDS!
    let no_cp = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&pen.genesis),
        None,
        None,
        &pen.genesis_hash,
        &o1_pk,
        1,
        &[(e2_add.clone(), None)],
    )
    .expect("no-checkpoint pinned replay at epoch 1 succeeds");
    assert_eq!(no_cp.head_seq(), 2);

    // 5. Empty spine, mismatched (Some, None), wrong genesis_hash, wrong genesis_pk_owner (O2 instead of O1),
    //    non-rotation entry in spine[1..], retired-owner checkpoint after RotateOwner -> ALL REJECTED!
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[],
            None,
            None,
            &pen.genesis_hash,
            &o1_pk,
            1,
            &[],
        )
        .is_err()
    );
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[pen.genesis.clone(), e3_rot.clone()],
            Some(&e5_cp),
            None,
            &pen.genesis_hash,
            &o1_pk,
            2,
            &[],
        )
        .is_err()
    );
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[pen.genesis.clone(), e3_rot.clone()],
            None,
            Some(&cp5_blob),
            &pen.genesis_hash,
            &o1_pk,
            2,
            &[],
        )
        .is_err()
    );
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[pen.genesis.clone(), e3_rot.clone()],
            Some(&e5_cp),
            Some(&cp5_blob),
            &EntryHash([0xee; 32]),
            &o1_pk,
            2,
            &[],
        )
        .is_err()
    );
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[pen.genesis.clone(), e3_rot.clone()],
            Some(&e5_cp),
            Some(&cp5_blob),
            &pen.genesis_hash,
            &o2_sk.public_key(), // must pin genesis_pk_owner (O1), not O2!
            2,
            &[],
        )
        .is_err()
    );
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[pen.genesis.clone(), e2_add, e3_rot.clone()],
            Some(&e5_cp),
            Some(&cp5_blob),
            &pen.genesis_hash,
            &o1_pk,
            2,
            &[],
        )
        .is_err()
    );

    // 6. Tampered CheckpointBlob key_rotations / genesis_pk_owner / genesis_pk_recovery rejected even if re-signed by O2!
    let mut tampered_blob = cp5_blob.clone();
    tampered_blob.key_rotations.clear();
    let tampered_cp = UnsignedLogEntry {
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: tampered_blob.blob_hash().unwrap(),
        }),
        ..e5_cp.body.clone()
    }
    .sign(&o2_sk)
    .unwrap();
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[pen.genesis.clone(), e3_rot],
            Some(&tampered_cp),
            Some(&tampered_blob),
            &pen.genesis_hash,
            &o1_pk,
            2,
            &[],
        )
        .is_err()
    );

    // 7. verify_genesis_and_epoch_pin rejects min_owner_epoch > state.owner_epoch().
    assert!(matches!(
        restored.verify_genesis_and_epoch_pin(&pen.genesis_hash, &o1_pk, 3),
        Err(DagError::RollbackRejected(_))
    ));
}

#[test]
fn swinherd_4324_4_interleaved_rotation_chain_genesis_anchored_proof_and_expiry() {
    let mut pen = new_pen();
    let o1_sk = pen.sk_owner.clone();
    let o1_pk = o1_sk.public_key();
    let r1_sk = pen.rec_bundle.sk_recovery.clone();
    let r1_pk = r1_sk.public_key();

    // Verify deterministic group_id binding directly.
    assert_eq!(
        pen.group_id,
        GenesisOp::deterministic_group_id(&o1_pk, &r1_pk)
    );

    let (host_sk, _) = add_device(&mut pen, &o1_sk, true);
    let (admin_sk, _) = add_device(&mut pen, &o1_sk, false);
    let host_pk = host_sk.public_key();
    let admin_pk = admin_sk.public_key();

    // Rotation 1: RotateOwner(O1 -> O2, owner_epoch = 2, recovery_epoch = 1)
    let o2_sk = Ed25519SecretKey::generate().unwrap();
    let head = pen.state.head_seq();
    let rot_o2 = rotate_owner(&mut pen, &r1_sk, &o2_sk, head);

    // Negative check: RotateRecoveryKey with forged ns1_recovery_rotate_owner_sig OR forged old_sig MUST fail!
    {
        let tmp_rec =
            GeneratedRecoveryBundle::generate(&pen.group_id, 2, WrapAlg::X25519MlKem768).unwrap();
        let tmp_gmk = Gmk::generate().unwrap();
        let tmp_gmk_ep = pen.state.max_seen_gmk_epoch() + 1;
        let tmp_kc = compute_key_commit(&pen.group_id, 2, tmp_gmk_ep, &tmp_gmk);
        let tmp_wrap = wrap_gmk(
            &tmp_gmk,
            &tmp_rec.ek_recovery,
            &pen.group_id,
            2,
            tmp_gmk_ep,
            &tmp_rec.pk_recovery,
        )
        .unwrap();
        let tmp_dir = encrypt_directory(
            &tmp_gmk,
            &pen.group_id,
            2,
            tmp_gmk_ep,
            pen.state.head_seq() + 1,
            &o2_sk.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let (good_owner_sig, good_old_sig) =
            sign_acme_recovery_rotate(&o2_sk, &r1_sk, &pen.group_id, 2, 2, &tmp_rec.pk_recovery);
        let bad_payload =
            acme_recovery_rotate_payload(&pen.group_id, 2, 2, &r1_pk, &tmp_rec.pk_recovery);
        let forged_sig = admin_sk.sign(&bad_payload);

        for (o_sig, r_sig) in [(forged_sig, good_old_sig), (good_owner_sig, forged_sig)] {
            let bad_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: pen.group_id,
                seq: pen.state.head_seq() + 1,
                prev_hash: pen.state.head_hash(),
                owner_epoch: 2,
                recovery_epoch: 2,
                author: o2_sk.public_key(),
                co_signer: Some(r1_pk),
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
                    new_recovery_epoch: 2,
                    pk_recovery_new: tmp_rec.pk_recovery,
                    pk_recovery_new_alg: SigAlg::Ed25519,
                    ek_recovery_new: tmp_rec.ek_recovery.clone(),
                    enc_dk_recovery_new: tmp_rec.enc_dk_recovery.clone(),
                    gmk_epoch: tmp_gmk_ep,
                    key_commit: tmp_kc,
                    recovery_wrap: tmp_wrap.clone(),
                    directory: tmp_dir.clone(),
                    ns1_recovery_rotate_owner_sig: o_sig,
                    ns1_recovery_rotate_old_sig: r_sig,
                    freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                        &tmp_rec.sk_recovery,
                        pen.group_id,
                        2,
                        2,
                        pen.state.head_seq(),
                        *pen.state.head_hash().as_bytes(),
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs() as i64
                            - 60,
                    )
                    .unwrap(),
                })),
            }
            .co_sign(&o2_sk, &r1_sk)
            .unwrap();
            assert!(matches!(
                pen.state.apply_entry(bad_entry, None),
                Err(DagError::Unauthorized(_))
            ));
        }
    }

    // Rotation 2: RotateRecoveryKey(R1 -> R2, owner_epoch = 2, recovery_epoch = 2)
    let (r2_bundle, rot_r2) = rotate_recovery(&mut pen, &o2_sk, &r1_sk);

    // Rotation 3: RotateOwner(O2 -> O3, owner_epoch = 3, recovery_epoch = 2, signed by R2)
    let o3_sk = Ed25519SecretKey::generate().unwrap();
    let head = pen.state.head_seq();
    let rot_o3 = rotate_owner(&mut pen, &r2_bundle.sk_recovery, &o3_sk, head);

    // Grant SubPenAdmin to admin under O3 (owner_epoch = 3)
    let subpen_id = SubPenId([0x7a; 16]);
    let salt = ScopeSalt([0x5c; 32]);
    let commit = compute_dns_scope_commit(&pen.group_id, "eng", &salt).unwrap();
    let del_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 3,
        recovery_epoch: 2,
        author: o3_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin_pk,
            dns_scope_commit: commit,
            ns1_delegation_sig: sign_acme_subpen_delegation(
                &o3_sk,
                &pen.group_id,
                3,
                &subpen_id,
                &admin_pk,
                &commit,
            ),
        }),
    }
    .sign(&o3_sk)
    .unwrap();
    pen.state.apply_entry(del_entry, None).unwrap();

    // Non-positive expires_at_unix (0 or -1) MUST be rejected fail-closed!
    for bad_exp in [0i64, -1i64] {
        let gid = GrantId([0xf1; 16]);
        let bad_grant = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: pen.group_id,
            seq: pen.state.head_seq() + 1,
            prev_hash: pen.state.head_hash(),
            owner_epoch: 3,
            recovery_epoch: 2,
            author: o3_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: gid,
                host_pubkey: host_pk,
                scope: CertGrantScope::RootPen,
                expires_at_unix: bad_exp,
                ns1_grant_sig: sign_acme_root_grant(
                    &o3_sk,
                    &pen.group_id,
                    3,
                    &gid,
                    &host_pk,
                    bad_exp,
                ),
            }),
        }
        .sign(&o3_sk)
        .unwrap();
        assert!(pen.state.apply_entry(bad_grant, None).is_err());
    }

    // Issue valid RootPen grant (by O3) and SubPen grant (by delegated admin) in owner_epoch = 3!
    let root_gid = GrantId([0x10; 16]);
    let root_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 3,
        recovery_epoch: 2,
        author: o3_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_gid,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: TEST_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &o3_sk,
                &pen.group_id,
                3,
                &root_gid,
                &host_pk,
                TEST_EXPIRY_UNIX,
            ),
        }),
    }
    .sign(&o3_sk)
    .unwrap();
    pen.state.apply_entry(root_entry, None).unwrap();

    // Add host_pk to subpen_id before issuing Sub-Pen CertGrant (S3).
    let add_host_sp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 3,
        recovery_epoch: 2,
        author: admin_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id,
            device_pubkey: host_pk,
        }),
    }
    .sign(&admin_sk)
    .unwrap();
    pen.state.apply_entry(add_host_sp, None).unwrap();

    let sub_gid = GrantId([0x20; 16]);
    let sub_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 3,
        recovery_epoch: 2,
        author: admin_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: sub_gid,
            host_pubkey: host_pk,
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit: commit,
            },
            expires_at_unix: TEST_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &admin_sk,
                &pen.group_id,
                3,
                &sub_gid,
                &host_pk,
                &commit,
                TEST_EXPIRY_UNIX,
            ),
        }),
    }
    .sign(&admin_sk)
    .unwrap();
    pen.state.apply_entry(sub_entry, None).unwrap();

    // Verify proof bundles end-to-end anchored strictly to group_id!
    let root_bundle = pen.state.acme_grant_proof_bundle(&root_gid).unwrap();
    assert_eq!(root_bundle.owner_epoch, 3);
    assert_eq!(root_bundle.recovery_epoch, 2);
    assert_eq!(root_bundle.genesis_pk_owner, o1_pk);
    assert_eq!(root_bundle.genesis_pk_recovery, r1_pk);
    assert_eq!(root_bundle.pk_owner, o3_sk.public_key());
    assert_eq!(root_bundle.pk_recovery, r2_bundle.pk_recovery);
    assert_eq!(root_bundle.expires_at_unix, TEST_EXPIRY_UNIX);
    assert_eq!(root_bundle.key_rotations.len(), 3);
    assert!(matches!(
        root_bundle.key_rotations[0],
        KeyRotationProof::Owner { owner_epoch: 2, .. }
    ));
    assert!(matches!(
        root_bundle.key_rotations[1],
        KeyRotationProof::Recovery {
            owner_epoch: 2,
            recovery_epoch: 2,
            ..
        }
    ));
    assert!(matches!(
        root_bundle.key_rotations[2],
        KeyRotationProof::Owner { owner_epoch: 3, .. }
    ));

    root_bundle
        .verify_unpinned_no_rollback_protection(
            &pen.group_id,
            &root_gid,
            &host_pk,
            None,
            Some(TEST_EXPIRY_UNIX - 1),
        )
        .expect("interleaved 3-rotation RootPen proof bundle must verify");

    let sub_bundle = pen.state.acme_grant_proof_bundle(&sub_gid).unwrap();
    sub_bundle
        .verify_unpinned_no_rollback_protection(
            &pen.group_id,
            &sub_gid,
            &host_pk,
            Some(&commit),
            Some(TEST_EXPIRY_UNIX - 1),
        )
        .expect("interleaved 3-rotation SubPen proof bundle must verify");

    // Expiry enforcement at both AuthorityState and AcmeGrantProofBundle layers!
    assert!(
        root_bundle
            .verify_unpinned_no_rollback_protection(
                &pen.group_id,
                &root_gid,
                &host_pk,
                None,
                Some(TEST_EXPIRY_UNIX),
            )
            .is_err()
    );
    let check = AcmeGrantCheck {
        group_id: pen.group_id,
        bound_pen_slug: "acme",
        share_label: "web--eng--acme",
        grant_id: sub_gid,
        host_pubkey: host_pk,
        scope_salt: Some(salt),
    };
    pen.state
        .verify_acme_grant_at(&check, TEST_EXPIRY_UNIX - 1)
        .unwrap();
    assert!(
        pen.state
            .verify_acme_grant_at(&check, TEST_EXPIRY_UNIX)
            .is_err()
    );

    // Forged proof bundle with attacker's own Genesis keys cannot verify against real group_id!
    let mut attacker_pen = new_pen();
    let att_owner_sk = attacker_pen.sk_owner.clone();
    let (att_host, _) = add_device(&mut attacker_pen, &att_owner_sk, true);
    let att_gid = GrantId([0x99; 16]);
    let att_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: attacker_pen.group_id,
        seq: attacker_pen.state.head_seq() + 1,
        prev_hash: attacker_pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: attacker_pen.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: att_gid,
            host_pubkey: att_host.public_key(),
            scope: CertGrantScope::RootPen,
            expires_at_unix: TEST_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &attacker_pen.sk_owner,
                &attacker_pen.group_id,
                1,
                &att_gid,
                &att_host.public_key(),
                TEST_EXPIRY_UNIX,
            ),
        }),
    }
    .sign(&attacker_pen.sk_owner)
    .unwrap();
    attacker_pen.state.apply_entry(att_entry, None).unwrap();
    let att_bundle = attacker_pen
        .state
        .acme_grant_proof_bundle(&att_gid)
        .unwrap();
    assert!(
        att_bundle
            .verify_unpinned_no_rollback_protection(
                &pen.group_id,
                &att_gid,
                &att_host.public_key(),
                None,
                None
            )
            .is_err(),
        "forged bundle with different Genesis keys must fail deterministic group_id check"
    );

    // EmitCheckpoint + cold-start after >30d GC retains the complete Genesis anchor & rotation chain!
    let (cp_entry, cp_blob) = emit_checkpoint(&mut pen, &o3_sk);
    let cold = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[pen.genesis.clone(), rot_o2, rot_r2, rot_o3],
        Some(&cp_entry),
        Some(&cp_blob),
        &pen.genesis_hash,
        &o1_pk,
        3,
        &[],
    )
    .expect("cold-start with interleaved spine must succeed");
    assert_eq!(
        cold.acme_grant_proof_bundle(&root_gid).unwrap(),
        root_bundle
    );
    assert_eq!(cold.acme_grant_proof_bundle(&sub_gid).unwrap(), sub_bundle);
    cold.check_invariants().unwrap();
}

#[test]
fn swinherd_4324_4_golden_ed25519_vectors_for_go_challenge_dns() {
    // Exact deterministic seeds shared with Go `challenge-dns` and `hogman-registry`:
    let primary_seed: [u8; 32] = std::array::from_fn(|i| 0x01 + (i as u8));
    let primary_sk = Ed25519SecretKey::from_bytes(primary_seed);
    let primary_pk = primary_sk.public_key();
    assert_eq!(
        primary_pk.to_hex(),
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
    );

    let host_seed: [u8; 32] = std::array::from_fn(|i| 0x21 + (i as u8));
    let host_pk = Ed25519SecretKey::from_bytes(host_seed).public_key();
    assert_eq!(
        host_pk.to_hex(),
        "e7f162a10bec559afea195e4dce84b69568d5d2cb0963eb446c0685e2b17f2f0"
    );

    let issuer_seed: [u8; 32] = std::array::from_fn(|i| 0x41 + (i as u8));
    let issuer_sk = Ed25519SecretKey::from_bytes(issuer_seed);
    let issuer_pk = issuer_sk.public_key();
    assert_eq!(
        issuer_pk.to_hex(),
        "adc14011f82d1c56d956aa4f9d73d8858361a606048525e0d08c638dc75dd8c7"
    );

    let new_rec_seed: [u8; 32] = std::array::from_fn(|i| 0x61 + (i as u8));
    let new_pk_rec = Ed25519SecretKey::from_bytes(new_rec_seed).public_key();
    assert_eq!(
        new_pk_rec.to_hex(),
        "882d0ea3b2864e7a587f3e698cea4459998312e655e05fa5e8b5119d8baac8cd"
    );

    let golden_group_id = GroupId([0x11; 32]);
    let golden_grant_id = GrantId([0xAA; 16]);
    let golden_scope_salt = ScopeSalt([0x33; 32]);
    let golden_commit =
        compute_dns_scope_commit(&golden_group_id, "kids", &golden_scope_salt).unwrap();
    assert_eq!(
        golden_commit.to_hex(),
        "e66654063d2097c88798d9a69e3e17faf9814724625244c4f49653f62d53b23c"
    );

    // 7-line root grant (owner_epoch = 1 and owner_epoch = 0, expires_at_unix = 1800000000)
    let root_p1 = acme_root_grant_payload(
        &golden_group_id,
        1,
        &golden_grant_id,
        &host_pk,
        TEST_EXPIRY_UNIX,
    );
    assert_eq!(root_p1.iter().filter(|&&b| b == b'\n').count(), 7);
    let sig_root_ep1 = sign_acme_root_grant(
        &primary_sk,
        &golden_group_id,
        1,
        &golden_grant_id,
        &host_pk,
        TEST_EXPIRY_UNIX,
    );
    verify_acme_root_grant(
        &primary_pk,
        &golden_group_id,
        1,
        &golden_grant_id,
        &host_pk,
        TEST_EXPIRY_UNIX,
        &sig_root_ep1,
    )
    .unwrap();

    let sig_root_ep0 = sign_acme_root_grant(
        &primary_sk,
        &golden_group_id,
        0,
        &golden_grant_id,
        &host_pk,
        TEST_EXPIRY_UNIX,
    );

    // 8-line subpen grant (owner_epoch = 1 and owner_epoch = 0, expires_at_unix = 1800000000)
    let sub_p1 = acme_subpen_grant_payload(
        &golden_group_id,
        1,
        &golden_grant_id,
        &host_pk,
        &golden_commit,
        TEST_EXPIRY_UNIX,
    );
    assert_eq!(sub_p1.iter().filter(|&&b| b == b'\n').count(), 8);
    let sig_sub_ep1 = sign_acme_subpen_grant(
        &primary_sk,
        &golden_group_id,
        1,
        &golden_grant_id,
        &host_pk,
        &golden_commit,
        TEST_EXPIRY_UNIX,
    );
    verify_acme_subpen_grant(
        &primary_pk,
        &golden_group_id,
        1,
        &golden_grant_id,
        &host_pk,
        &golden_commit,
        TEST_EXPIRY_UNIX,
        &sig_sub_ep1,
    )
    .unwrap();

    let sig_sub_ep0 = sign_acme_subpen_grant(
        &primary_sk,
        &golden_group_id,
        0,
        &golden_grant_id,
        &host_pk,
        &golden_commit,
        TEST_EXPIRY_UNIX,
    );

    // 6-line recovery rotation (owner_epoch = 1, recovery_epoch = 1) AND (owner_epoch = 1, recovery_epoch = 2)
    let rec_p_1_1 = acme_recovery_rotate_payload(&golden_group_id, 1, 1, &issuer_pk, &new_pk_rec);
    assert_eq!(rec_p_1_1.iter().filter(|&&b| b == b'\n').count(), 6);
    let (sig_rec_owner_1_1, sig_rec_old_1_1) =
        sign_acme_recovery_rotate(&primary_sk, &issuer_sk, &golden_group_id, 1, 1, &new_pk_rec);
    verify_acme_recovery_rotate(
        &primary_pk,
        &issuer_pk,
        &golden_group_id,
        1,
        1,
        &new_pk_rec,
        &sig_rec_owner_1_1,
        &sig_rec_old_1_1,
    )
    .unwrap();

    let (sig_rec_owner_1_2, sig_rec_old_1_2) =
        sign_acme_recovery_rotate(&primary_sk, &issuer_sk, &golden_group_id, 1, 2, &new_pk_rec);
    verify_acme_recovery_rotate(
        &primary_pk,
        &issuer_pk,
        &golden_group_id,
        1,
        2,
        &new_pk_rec,
        &sig_rec_owner_1_2,
        &sig_rec_old_1_2,
    )
    .unwrap();

    // Deterministic GroupId for (primary_pk, issuer_pk):
    let det_gid = GenesisOp::deterministic_group_id(&primary_pk, &issuer_pk);
    assert_eq!(
        det_gid.to_hex(),
        "6e8540849d2d878c71d8085f315de5b50970b34fd53412b48b6b5ed24abba164"
    );

    // Pin exact deterministic Ed25519 golden signatures matching Go `challenge-dns`:
    assert_eq!(
        hex::encode(sig_root_ep0.as_bytes()),
        "42e0f35b3f3aa990a12a39cc48bf0f89ab07cedfe72031b81d26daf708908dd247c347dabb1113cffabdcf8e5eda64dbd214840e857a89f8448e14f0c3ae140d"
    );
    assert_eq!(
        hex::encode(sig_root_ep1.as_bytes()),
        "2bde5110f78aa418f344754a8c1db18f58154b6d43f6fdbe0a539b36fcb135452629dff5d7b3f7359316c714f410a7648978ca700ac4094c969e83ecaf2ece08"
    );
    assert_eq!(
        hex::encode(sig_sub_ep0.as_bytes()),
        "dfb9550970be8ac9ffa414d47460197bda5ae603d36d4dccb1c6706cdeae8ea6c12a01900f3c097caa096155abca7480217241c1d5f2c2af082afa5a70526909"
    );
    assert_eq!(
        hex::encode(sig_sub_ep1.as_bytes()),
        "3e81eceabad4e8c70ac584864c522a0fd5bd5f604e67e27e5dba5fa00e261191ffea216e591d0e32d6bddaea07909492b2d2c43020be6cd431eb2f5e353d5801"
    );
    assert_eq!(
        hex::encode(sig_rec_owner_1_1.as_bytes()),
        "33cb331379b896da447764ea6549d2806b4d9e54de3f8a6c895a2ab05351946a192d4904f340025a332f83136bf84b9a7fedb39f144963e422723d16305bc109"
    );
    assert_eq!(
        hex::encode(sig_rec_old_1_1.as_bytes()),
        "f4f3c1e4767a3b9eb77d432fe1b8f8a44cf55abaafa7160bc168d8e229a49d74caebe057c45b5768c0737468157598d983b985569a2e58d5a0765758bf5d2904"
    );
    assert_eq!(
        hex::encode(sig_rec_owner_1_2.as_bytes()),
        "1effe6d8018f591d2e5cf8ea57843e2ff472730d8d2a0a28cb1880b9171ffcda9d2eb57b732401f87eeb4a63f861c62e5275b00bc78f57bc1defa2db651a4b00"
    );
    assert_eq!(
        hex::encode(sig_rec_old_1_2.as_bytes()),
        "0454a513a5ef1baf6647fe446c7c46b7bfe5a9eb6c507d9094ffd85ab9846e14400471ebe4e6aa67a2605bed82515ee6d3a9b49bfb5117472ee6844faec0160c"
    );
}

#[test]
fn swinherd_4324_low_entry_hash_set_stays_consistent_across_rollback() {
    let mut pen = new_pen();
    let o1_sk = pen.sk_owner.clone();
    let r1_sk = pen.rec_bundle.sk_recovery.clone();

    for _ in 0..10 {
        let _ = add_device(&mut pen, &o1_sk, false);
        pen.state.check_invariants().unwrap();
    }
    let o2_sk = Ed25519SecretKey::generate().unwrap();
    let _ = rotate_owner(&mut pen, &r1_sk, &o2_sk, 4);
    pen.state.check_invariants().unwrap();
    for _ in 0..5 {
        let _ = add_device(&mut pen, &o2_sk, true);
        pen.state.check_invariants().unwrap();
    }
}
