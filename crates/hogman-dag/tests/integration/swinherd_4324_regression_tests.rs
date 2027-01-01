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

use hogman_dag::test_support::DagFixture;
use hogman_dag::{
    AcmeGrantCheck, AuthorityState, CERT_GRANT_NO_EXPIRY_UNIX, CanonicalCbor, CertGrant,
    CheckpointBlob, DagError, Ed25519SecretKey, EmitCheckpointOp, EntryHash, GROUP_ID_DOMAIN,
    GenesisOp, GrantId, GroupId, KeyRotationProof, LogOp, PROTOCOL_VERSION, SigAlg,
    StrictV2Verifier, UnsignedLogEntry, WrapAlg, acme_recovery_rotate_payload,
    acme_root_grant_payload, sign_acme_recovery_rotate, sign_acme_root_grant,
    verify_acme_recovery_rotate, verify_acme_root_grant,
};

const TEST_EXPIRY_UNIX: i64 = 1_800_000_000;

#[test]
fn swinherd_4324_2a_deterministic_group_id_enforced_in_from_genesis() {
    let pen = DagFixture::new_pen("testpen");
    let pk_owner = pen.owner_pk;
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
    let mut bad_body = pen.genesis_entry().body.clone();
    bad_body.group_id = GroupId([0x42; 32]);
    let bad_genesis = bad_body.sign(&pen.owner_sk).unwrap();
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
    let mut pen = DagFixture::new_pen("testpen");
    let genesis = pen.genesis_entry().clone();
    let genesis_hash = pen.genesis_hash();
    let o1_sk = pen.owner_sk.clone();
    let o1_pk = pen.owner_pk;

    // Build a retired-owner fork state branching right after Genesis (epoch 1, signed by stolen O1).
    let mut fork_state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let fork_blob = fork_state.build_checkpoint_blob().unwrap();
    let fork_cp_entry = pen.sign_owner_op(
        None,
        LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: fork_blob.blob_hash().unwrap(),
        }),
    );
    fork_state
        .apply_entry(fork_cp_entry.clone(), Some(fork_blob.clone()))
        .unwrap();

    // Legitimate chain advances to owner_epoch = 2 via RotateOwner, emits checkpoint, adds tail.
    let e2_add = pen.add_device(false).entry;
    let o2_sk = Ed25519SecretKey::generate().unwrap();
    let o2_pk = o2_sk.public_key();
    let e3_rot = pen.rotate_owner(o2_sk.clone());
    let _ = pen.add_device(true);
    let (e5_cp, cp5_blob) = pen.emit_checkpoint();
    let e6_tail = pen.add_device(false).entry;

    // 1. Valid cold-start with pin + min_owner_epoch = 2 SUCCEEDS!
    let restored = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis.clone(), e3_rot.clone()],
        Some(&e5_cp),
        Some(&cp5_blob),
        &genesis_hash,
        &o1_pk,
        2,
        &[(e6_tail.clone(), None)],
    )
    .expect("valid pinned spine + checkpoint + tail must succeed");
    assert_eq!(restored.head_seq(), pen.state.head_seq());
    assert_eq!(restored.head_hash(), pen.state.head_hash());
    assert_eq!(restored.owner_epoch(), 2);
    restored
        .verify_genesis_and_epoch_pin(&genesis_hash, &o1_pk, 2)
        .unwrap();

    // 2. Compromised registry omits RotateOwner and serves retired-owner epoch-1 fork checkpoint
    //    while client holds min_owner_epoch = 2 -> REJECTED fail-closed!
    assert!(matches!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            std::slice::from_ref(&genesis),
            Some(&fork_cp_entry),
            Some(&fork_blob),
            &genesis_hash,
            &o1_pk,
            2,
            &[],
        ),
        Err(DagError::RollbackRejected(_))
    ));

    // 3. No-checkpoint path with min_owner_epoch = 2 on epoch-1 chain -> REJECTED!
    assert!(matches!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            std::slice::from_ref(&genesis),
            None,
            None,
            &genesis_hash,
            &o1_pk,
            2,
            &[(e2_add.clone(), None)],
        ),
        Err(DagError::RollbackRejected(_))
    ));

    // 4. No-checkpoint path with min_owner_epoch = 1 on epoch-1 chain -> SUCCEEDS!
    let no_cp = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        None,
        None,
        &genesis_hash,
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
            &genesis_hash,
            &o1_pk,
            1,
            &[],
        )
        .is_err()
    );
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[genesis.clone(), e3_rot.clone()],
            Some(&e5_cp),
            None,
            &genesis_hash,
            &o1_pk,
            2,
            &[],
        )
        .is_err()
    );
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[genesis.clone(), e3_rot.clone()],
            None,
            Some(&cp5_blob),
            &genesis_hash,
            &o1_pk,
            2,
            &[],
        )
        .is_err()
    );
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[genesis.clone(), e3_rot.clone()],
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
            &[genesis.clone(), e3_rot.clone()],
            Some(&e5_cp),
            Some(&cp5_blob),
            &genesis_hash,
            &o2_pk, // must pin genesis_pk_owner (O1), not O2!
            2,
            &[],
        )
        .is_err()
    );
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[genesis.clone(), e2_add, e3_rot.clone()],
            Some(&e5_cp),
            Some(&cp5_blob),
            &genesis_hash,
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
            &[genesis, e3_rot],
            Some(&tampered_cp),
            Some(&tampered_blob),
            &genesis_hash,
            &o1_pk,
            2,
            &[],
        )
        .is_err()
    );

    // 7. verify_genesis_and_epoch_pin rejects min_owner_epoch > state.owner_epoch().
    assert!(matches!(
        restored.verify_genesis_and_epoch_pin(&genesis_hash, &o1_pk, 3),
        Err(DagError::RollbackRejected(_))
    ));
    let _ = o1_sk;
}

#[test]
fn swinherd_4324_4_interleaved_rotation_chain_genesis_anchored_proof_and_expiry() {
    let mut pen = DagFixture::new_pen("testpen");
    let genesis = pen.genesis_entry().clone();
    let genesis_hash = pen.genesis_hash();
    let o1_pk = pen.owner_pk;
    let r1_pk = pen.rec_bundle.pk_recovery;

    // Verify deterministic group_id binding directly.
    assert_eq!(
        pen.group_id,
        GenesisOp::deterministic_group_id(&o1_pk, &r1_pk)
    );

    let host = pen.add_device(true);
    let admin = pen.add_device(false);

    // Rotation 1: RotateOwner(O1 -> O2, owner_epoch = 2, recovery_epoch = 1)
    let o2_sk = Ed25519SecretKey::generate().unwrap();
    let rot_o2 = pen.rotate_owner(o2_sk);

    // Negative check: RotateRecoveryKey with forged ns1_recovery_rotate_owner_sig OR forged old_sig MUST fail!
    {
        let (tmp_rec, base_op, _) = pen.build_rotate_recovery_op();
        let bad_payload =
            acme_recovery_rotate_payload(&pen.group_id, 2, 2, &r1_pk, &tmp_rec.pk_recovery);
        let forged_sig = admin.sk.sign(&bad_payload);

        for (o_sig, r_sig) in [
            (forged_sig, base_op.ns1_recovery_rotate_old_sig),
            (base_op.ns1_recovery_rotate_owner_sig, forged_sig),
        ] {
            let mut op = base_op.clone();
            op.ns1_recovery_rotate_owner_sig = o_sig;
            op.ns1_recovery_rotate_old_sig = r_sig;
            let bad_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: pen.group_id,
                seq: pen.state.head_seq() + 1,
                prev_hash: pen.state.head_hash(),
                owner_epoch: 2,
                recovery_epoch: 2,
                author: pen.owner_pk,
                co_signer: Some(r1_pk),
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::RotateRecoveryKey(Box::new(op)),
            }
            .co_sign(&pen.owner_sk, &pen.rec_bundle.sk_recovery)
            .unwrap();
            assert!(matches!(
                pen.state.apply_entry(bad_entry, None),
                Err(DagError::Unauthorized(_))
            ));
        }
    }

    // Rotation 2: RotateRecoveryKey(R1 -> R2, owner_epoch = 2, recovery_epoch = 2)
    let (_r1_old, rot_r2) = pen.rotate_recovery();
    let r2_pk = pen.rec_bundle.pk_recovery;

    // Rotation 3: RotateOwner(O2 -> O3, owner_epoch = 3, recovery_epoch = 2, signed by R2)
    let o3_sk = Ed25519SecretKey::generate().unwrap();
    let o3_pk = o3_sk.public_key();
    let rot_o3 = pen.rotate_owner(o3_sk);

    // Non-positive expires_at_unix (0 or -1) MUST be rejected fail-closed!
    for bad_exp in [0i64, -1i64] {
        let bad_grant =
            pen.build_issue_grant_entry(&pen.owner_sk, host.pk, GrantId([0xf1; 16]), bad_exp);
        assert!(pen.state.apply_entry(bad_grant, None).is_err());
    }

    // Issue valid pen-wide grant (by O3) in owner_epoch = 3!
    let root_gid = GrantId([0x10; 16]);
    pen.issue_grant_with_id(host.pk, root_gid, TEST_EXPIRY_UNIX);

    // Non-owner (admin) cannot issue CertGrant in owner_epoch = 3.
    let bad_admin_entry = pen.build_issue_grant_entry(
        &admin.sk,
        host.pk,
        GrantId([0x20; 16]),
        TEST_EXPIRY_UNIX,
    );
    assert!(matches!(
        pen.state.apply_entry(bad_admin_entry, None),
        Err(DagError::Unauthorized(_))
    ));

    // Verify proof bundle end-to-end anchored strictly to group_id!
    let root_bundle = pen.state.acme_grant_proof_bundle(&root_gid).unwrap();
    assert_eq!(root_bundle.owner_epoch, 3);
    assert_eq!(root_bundle.recovery_epoch, 2);
    assert_eq!(root_bundle.genesis_pk_owner, o1_pk);
    assert_eq!(root_bundle.genesis_pk_recovery, r1_pk);
    assert_eq!(root_bundle.pk_owner, o3_pk);
    assert_eq!(root_bundle.pk_recovery, r2_pk);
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
            &host.pk,
            Some(TEST_EXPIRY_UNIX - 1),
        )
        .expect("interleaved 3-rotation proof bundle must verify");

    // D-135 Design A: wall-clock grant expiry is NOT enforced at AuthorityState or
    // AcmeGrantProofBundle layers (grants last until revoked), while non-positive timestamps and
    // tampered expires_at_unix MUST still fail closed!
    root_bundle
        .verify_unpinned_no_rollback_protection(
            &pen.group_id,
            &root_gid,
            &host.pk,
            Some(TEST_EXPIRY_UNIX),
        )
        .expect("D-135: active non-revoked grant must remain valid at/past nominal expires_at_unix");
    let mut tampered_bundle = root_bundle.clone();
    tampered_bundle.expires_at_unix = CERT_GRANT_NO_EXPIRY_UNIX;
    assert!(
        tampered_bundle
            .verify_unpinned_no_rollback_protection(
                &pen.group_id,
                &root_gid,
                &host.pk,
                Some(TEST_EXPIRY_UNIX),
            )
            .is_err(),
        "D-135: swapping expires_at_unix without re-signing ns1_grant_sig MUST fail closed"
    );
    let check = AcmeGrantCheck {
        group_id: pen.group_id,
        bound_pen_slug: "acme",
        share_label: "web--acme",
        grant_id: root_gid,
        host_pubkey: host.pk,
    };
    pen.state
        .verify_acme_grant_at(&check, TEST_EXPIRY_UNIX - 1)
        .unwrap();
    pen.state
        .verify_acme_grant_at(&check, TEST_EXPIRY_UNIX)
        .expect("D-135: verify_acme_grant_at must accept active non-revoked legacy grant past nominal expiry");

    // Forged proof bundle with attacker's own Genesis keys cannot verify against real group_id!
    let mut attacker_pen = DagFixture::new_pen("attackerpen");
    let att_host = attacker_pen.add_device(true);
    let att_gid = GrantId([0x99; 16]);
    attacker_pen.issue_grant_with_id(att_host.pk, att_gid, TEST_EXPIRY_UNIX);
    let att_bundle = attacker_pen
        .state
        .acme_grant_proof_bundle(&att_gid)
        .unwrap();
    assert!(
        att_bundle
            .verify_unpinned_no_rollback_protection(&pen.group_id, &att_gid, &att_host.pk, None)
            .is_err(),
        "forged bundle with different Genesis keys must fail deterministic group_id check"
    );

    // EmitCheckpoint + cold-start after compaction retains the complete Genesis anchor & rotation chain!
    let (cp_entry, cp_blob) = pen.emit_checkpoint();
    let cold = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis, rot_o2, rot_r2, rot_o3],
        Some(&cp_entry),
        Some(&cp_blob),
        &genesis_hash,
        &o1_pk,
        3,
        &[],
    )
    .expect("cold-start with interleaved spine must succeed");
    assert_eq!(
        cold.acme_grant_proof_bundle(&root_gid).unwrap(),
        root_bundle
    );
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
fn swinherd_4324_low_entry_hash_set_stays_consistent_across_compaction_and_rotate_owner() {
    let mut pen = DagFixture::new_pen("testpen");

    for _ in 0..10 {
        let _ = pen.add_device(false);
        pen.state.check_invariants().unwrap();
    }
    let _ = pen.emit_checkpoint();
    pen.state.check_invariants().unwrap();
    let o2_sk = Ed25519SecretKey::generate().unwrap();
    let _ = pen.rotate_owner(o2_sk);
    pen.state.check_invariants().unwrap();
    for _ in 0..5 {
        let _ = pen.add_device(true);
        pen.state.check_invariants().unwrap();
    }
}

#[test]
fn d135_cert_grant_no_expiry_sentinel_legacy_past_expiry_revocations_and_tamper_guards() {
    assert_eq!(CERT_GRANT_NO_EXPIRY_UNIX, 253_402_300_799);

    let mut pen = DagFixture::new_pen("acme");
    let genesis = pen.genesis_entry().clone();
    let genesis_hash = pen.genesis_hash();
    let o1_pk = pen.owner_pk;
    let now_unix: i64 = 1_900_000_000;
    let legacy_past_exp: i64 = 1_700_000_000; // Strictly > 0 and strictly < now_unix.

    // 1. CERT_GRANT_NO_EXPIRY_UNIX passes IssueCertGrantOp CBOR round-trip, apply_entry,
    //    CheckpointBlob cold-start hydration, verify_acme_grant_at, and verify_pinned.
    let h_sentinel = pen.add_device(true);
    let gid_sentinel = GrantId([0xA1; 16]);
    let sentinel_entry =
        pen.build_issue_grant_entry(&pen.owner_sk, h_sentinel.pk, gid_sentinel, CERT_GRANT_NO_EXPIRY_UNIX);
    let sentinel_cbor = sentinel_entry.to_canonical_cbor().unwrap();
    let decoded_sentinel = hogman_dag::SignedLogEntry::from_canonical_cbor(&sentinel_cbor).unwrap();
    assert_eq!(decoded_sentinel, sentinel_entry);
    pen.state.apply_entry(decoded_sentinel, None).unwrap();

    let check_sentinel = AcmeGrantCheck {
        group_id: pen.group_id,
        bound_pen_slug: "acme",
        share_label: "web--acme",
        grant_id: gid_sentinel,
        host_pubkey: h_sentinel.pk,
    };
    let g_ref = pen.state.verify_acme_grant_at(&check_sentinel, now_unix).unwrap();
    assert_eq!(g_ref.expires_at_unix, CERT_GRANT_NO_EXPIRY_UNIX);

    let sentinel_bundle = pen.state.acme_grant_proof_bundle(&gid_sentinel).unwrap();
    assert_eq!(sentinel_bundle.expires_at_unix, CERT_GRANT_NO_EXPIRY_UNIX);
    sentinel_bundle
        .verify_pinned(&pen.group_id, &gid_sentinel, &h_sentinel.pk, now_unix, 1, 1)
        .expect("CERT_GRANT_NO_EXPIRY_UNIX bundle must verify via verify_pinned");

    let (cp_entry, cp_blob) = pen.emit_checkpoint();
    let cp_bytes = cp_blob.to_canonical_cbor().unwrap();
    let decoded_cp = CheckpointBlob::from_canonical_cbor(&cp_bytes).unwrap();
    let cold = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp_entry),
        Some(&decoded_cp),
        &genesis_hash,
        &o1_pk,
        1,
        &[],
    )
    .expect("cold-start checkpoint with CERT_GRANT_NO_EXPIRY_UNIX must succeed");
    cold.verify_acme_grant_at(&check_sentinel, now_unix)
        .expect("cold-start hydrated CERT_GRANT_NO_EXPIRY_UNIX grant must verify");

    // 2. Legacy past-expiry grant (expires_at_unix > 0 and < now_unix) STILL passes when active
    //    and non-revoked, AND tampering expires_at_unix in AcmeGrantProofBundle fails closed!
    let h_revoke_grant = pen.add_device(true);
    let h_demote = pen.add_device(true);
    let h_kick = pen.add_device(true);
    let h_rotate = pen.add_device(true);

    let gid_revoke = GrantId([0xB1; 16]);
    let gid_demote = GrantId([0xB2; 16]);
    let gid_kick = GrantId([0xB3; 16]);
    let gid_rotate = GrantId([0xB4; 16]);

    for (pk, gid) in [
        (h_revoke_grant.pk, gid_revoke),
        (h_demote.pk, gid_demote),
        (h_kick.pk, gid_kick),
        (h_rotate.pk, gid_rotate),
    ] {
        pen.issue_grant_with_id(pk, gid, legacy_past_exp);
    }

    let group_id = pen.group_id;
    let check_for = |gid: GrantId, pk: hogman_dag::Ed25519PublicKey| AcmeGrantCheck {
        group_id,
        bound_pen_slug: "acme",
        share_label: "app--acme",
        grant_id: gid,
        host_pubkey: pk,
    };

    pen.state
        .verify_acme_grant_at(&check_for(gid_revoke, h_revoke_grant.pk), now_unix)
        .expect("active non-revoked legacy past-expiry grant must pass verify_acme_grant_at");
    let legacy_bundle = pen.state.acme_grant_proof_bundle(&gid_revoke).unwrap();
    assert_eq!(legacy_bundle.expires_at_unix, legacy_past_exp);
    legacy_bundle
        .verify_pinned(&pen.group_id, &gid_revoke, &h_revoke_grant.pk, now_unix, 1, 1)
        .expect("active non-revoked legacy past-expiry bundle must pass verify_pinned");

    // Tampering expires_at_unix (swapping legacy finite timestamp to CERT_GRANT_NO_EXPIRY_UNIX
    // without re-signing ns1_grant_sig) MUST fail closed!
    let mut tampered_bundle = legacy_bundle.clone();
    tampered_bundle.expires_at_unix = CERT_GRANT_NO_EXPIRY_UNIX;
    assert!(
        tampered_bundle
            .verify_pinned(&pen.group_id, &gid_revoke, &h_revoke_grant.pk, now_unix, 1, 1)
            .is_err(),
        "tampering expires_at_unix to CERT_GRANT_NO_EXPIRY_UNIX without re-signing MUST fail closed"
    );

    // 3. Every explicit revocation / lifecycle path IMMEDIATELY invalidates the legacy grant:
    // (a) RevokeGrant
    pen.revoke_grant(gid_revoke);
    assert!(
        pen.state
            .verify_acme_grant_at(&check_for(gid_revoke, h_revoke_grant.pk), now_unix)
            .is_err(),
        "RevokeGrant must immediately invalidate legacy grant"
    );
    assert!(pen.state.acme_grant_proof_bundle(&gid_revoke).is_err());

    // (b) SetDeviceHost(false)
    pen.set_device_host(h_demote.pk, false);
    assert!(
        pen.state
            .verify_acme_grant_at(&check_for(gid_demote, h_demote.pk), now_unix)
            .is_err(),
        "SetDeviceHost(false) must immediately invalidate legacy grant"
    );
    assert!(pen.state.acme_grant_proof_bundle(&gid_demote).is_err());

    // (c) RevokeDevice
    pen.revoke_device(h_kick.pk);
    assert!(
        pen.state
            .verify_acme_grant_at(&check_for(gid_kick, h_kick.pk), now_unix)
            .is_err(),
        "RevokeDevice must immediately invalidate legacy grant"
    );
    assert!(pen.state.acme_grant_proof_bundle(&gid_kick).is_err());

    // (d) DeletePen blocks immediately, CancelDelete restores until revoked
    let del_entry = pen.sign_owner_op(
        None,
        LogOp::DeletePen(hogman_dag::DeletePenOp {
            requested_at_unix: now_unix as u64,
        }),
    );
    let del_seq = del_entry.body.seq;
    pen.state.apply_entry(del_entry, None).unwrap();
    assert!(matches!(
        pen.state
            .verify_acme_grant_at(&check_for(gid_rotate, h_rotate.pk), now_unix),
        Err(DagError::PenPendingDelete { .. })
    ));
    assert!(matches!(
        pen.state.acme_grant_proof_bundle(&gid_rotate),
        Err(DagError::PenPendingDelete { .. })
    ));
    let cancel_entry = pen.sign_owner_op(
        None,
        LogOp::CancelDelete(hogman_dag::CancelDeleteOp {
            delete_seq: del_seq,
        }),
    );
    pen.state.apply_entry(cancel_entry, None).unwrap();
    pen.state
        .verify_acme_grant_at(&check_for(gid_rotate, h_rotate.pk), now_unix)
        .expect("CancelDelete restores unrevoked grant");

    // (e) RotateOwner permanently invalidates all old-epoch grants and pins out old bundles
    let pre_rot_bundle = pen.state.acme_grant_proof_bundle(&gid_rotate).unwrap();
    let o2_sk = Ed25519SecretKey::generate().unwrap();
    pen.rotate_owner(o2_sk);
    assert!(
        pen.state
            .verify_acme_grant_at(&check_for(gid_rotate, h_rotate.pk), now_unix)
            .is_err(),
        "RotateOwner must immediately invalidate all prior-epoch grants"
    );
    assert!(pen.state.acme_grant_proof_bundle(&gid_rotate).is_err());
    assert!(matches!(
        pre_rot_bundle.verify_pinned(&pen.group_id, &gid_rotate, &h_rotate.pk, now_unix, 2, 1),
        Err(DagError::RollbackRejected(_))
    ));

    // 4. expires_at_unix <= 0 MUST still fail closed across decode, apply, verify_acme_root_grant,
    //    and AcmeGrantProofBundle::verify_pinned!
    for bad_exp in [0i64, -1i64, i64::MIN] {
        let bad_entry =
            pen.build_issue_grant_entry(&pen.owner_sk, h_rotate.pk, GrantId([0xEE; 16]), bad_exp);
        let bad_cbor = bad_entry.to_canonical_cbor().unwrap();
        assert!(
            hogman_dag::SignedLogEntry::from_canonical_cbor(&bad_cbor).is_err(),
            "IssueCertGrant CBOR decode must reject expires_at_unix={bad_exp}"
        );
        assert!(
            pen.state.apply_entry(bad_entry, None).is_err(),
            "apply_issue_cert_grant must reject expires_at_unix={bad_exp}"
        );

        let bad_grant = CertGrant {
            grant_id: GrantId([0xEF; 16]),
            host_pubkey: h_rotate.pk,
            issuer_pubkey: pen.owner_pk,
            owner_epoch: pen.state.owner_epoch(),
            ns1_grant_sig: sign_acme_root_grant(
                &pen.owner_sk,
                &pen.group_id,
                pen.state.owner_epoch(),
                &GrantId([0xEF; 16]),
                &h_rotate.pk,
                bad_exp,
            ),
            expires_at_unix: bad_exp,
        };
        let bad_grant_cbor = bad_grant.to_canonical_cbor().unwrap();
        assert!(
            CertGrant::from_canonical_cbor(&bad_grant_cbor).is_err(),
            "CertGrant CBOR decode must reject expires_at_unix={bad_exp}"
        );
        assert!(
            verify_acme_root_grant(
                &pen.owner_pk,
                &pen.group_id,
                pen.state.owner_epoch(),
                &bad_grant.grant_id,
                &bad_grant.host_pubkey,
                bad_exp,
                &bad_grant.ns1_grant_sig,
            )
            .is_err(),
            "verify_acme_root_grant must reject expires_at_unix={bad_exp}"
        );

        let mut bad_bundle = sentinel_bundle.clone();
        bad_bundle.expires_at_unix = bad_exp;
        bad_bundle.grant_sig = sign_acme_root_grant(
            &pen.owner_sk,
            &pen.group_id,
            pen.state.owner_epoch(),
            &gid_sentinel,
            &h_sentinel.pk,
            bad_exp,
        );
        let bundle_err = bad_bundle
            .verify_pinned(&pen.group_id, &gid_sentinel, &h_sentinel.pk, now_unix, 1, 1)
            .expect_err("AcmeGrantProofBundle::verify_pinned must reject non-positive expires_at_unix");
        assert!(
            matches!(bundle_err, DagError::Unauthorized(ref msg) if msg.contains("ACME grant expires_at_unix must be positive")),
            "AcmeGrantProofBundle::verify_pinned must fail at <= 0 guard for expires_at_unix={bad_exp}, got: {bundle_err:?}"
        );
    }
}
