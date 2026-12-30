//! Regression tests for Swinherd #4322 fixes in `hogman-dag`:
//! - `#4322 #1`: Fake-pen swap defense (`InviteSubmission` genesis_hash + pk_owner pin,
//!   `AuthorityState::verify_genesis_pin`, `GenesisOp::deterministic_group_id`).
//! - `#4322 #3`: Zero-CBOR canonical UTF-8 `\n`-terminated `ns1` ACME attestations +
//!   `AuthorityState::acme_grant_proof_bundle`.
//! - `#4322 #8`: Equivocation freeze ONLY when BOTH conflicting entries are `pk_owner`-signed
//!   (non-owner seq collision returns `DagError::Unauthorized` without freezing).
//! - `#4322 #9`: Bounded live entry state via immediate `EmitCheckpoint` compaction over 2,000+
//!   entries with forward-only `RotateOwner` and unconditional grant wipe.

use hogman_dag::test_support::DagFixture;
use hogman_dag::{
    AcmeGrantCheck, AuthorityState, DagError, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, GroupId, HybridKemKeyPair, IssueCertGrantOp,
    KeyRotationProof, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg,
    acme_owner_rotate_payload, acme_root_grant_payload, compute_key_commit, encrypt_directory,
    sign_acme_owner_rotate, sign_acme_root_grant, sign_device_pop, verify_acme_owner_rotate,
    verify_acme_root_grant, wrap_gmk,
};

const TEST_GRANT_EXPIRY_UNIX: i64 = 1_800_000_000;

#[test]
fn swinherd_4322_1_deterministic_group_id_and_invite_genesis_pinning() {
    let pen = DagFixture::new_pen("testpen");
    let pk_owner = pen.owner_pk;
    let pk_recovery = pen.rec_bundle.pk_recovery;
    let genesis_hash = pen.genesis_hash();

    // Deterministic GroupId matches GenesisOp::expected_group_id and changes if either key changes.
    assert_eq!(
        pen.group_id,
        GenesisOp::deterministic_group_id(&pk_owner, &pk_recovery)
    );
    let other_owner = Ed25519SecretKey::generate().unwrap().public_key();
    assert_ne!(
        pen.group_id,
        GenesisOp::deterministic_group_id(&other_owner, &pk_recovery)
    );
    let other_rec = Ed25519SecretKey::generate().unwrap().public_key();
    assert_ne!(
        pen.group_id,
        GenesisOp::deterministic_group_id(&pk_owner, &other_rec)
    );
    if let LogOp::Genesis(ref g) = pen.state.entry(1).unwrap().body.op {
        assert_eq!(g.expected_group_id(), pen.group_id);
    } else {
        panic!("seq 1 must be Genesis");
    }

    // AuthorityState::verify_genesis_and_epoch_pin verifies real pen and rejects fake pen with same group_id.
    let fake_genesis = EntryHash([0xee; 32]);
    pen.state
        .verify_genesis_and_epoch_pin(&genesis_hash, &pk_owner, 1)
        .unwrap();
    assert!(
        pen.state
            .verify_genesis_and_epoch_pin(&EntryHash::ZERO, &pk_owner, 1)
            .is_err()
    );
    assert!(
        pen.state
            .verify_genesis_and_epoch_pin(&fake_genesis, &pk_owner, 1)
            .is_err()
    );
    assert!(
        pen.state
            .verify_genesis_and_epoch_pin(&genesis_hash, &other_owner, 1)
            .is_err()
    );

    // #4324 #2a: Genesis with a non-deterministic / mismatched GroupId is rejected fail-closed by AuthorityState::from_genesis!
    let mismatched_gid = GroupId([0x99; 32]);
    let bad_owner_sk = Ed25519SecretKey::generate().unwrap();
    let bad_owner_pk = bad_owner_sk.public_key();
    let bad_rec =
        GeneratedRecoveryBundle::generate(&mismatched_gid, 1, WrapAlg::X25519MlKem768).unwrap();
    let bad_init_sk = Ed25519SecretKey::generate().unwrap();
    let bad_init_pk = bad_init_sk.public_key();
    let bad_init_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let bad_init_pop = sign_device_pop(&bad_init_sk, &mismatched_gid, &bad_init_ek).unwrap();
    let bad_gmk = Gmk::generate().unwrap();
    let bad_genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: mismatched_gid,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: bad_owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: bad_owner_pk,
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: bad_rec.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: bad_rec.ek_recovery.clone(),
            enc_dk_recovery: bad_rec.enc_dk_recovery.clone(),
            initial_device_pubkey: bad_init_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: bad_init_ek.clone(),
            initial_device_pop: bad_init_pop,
            initial_device_is_host: false,
            initial_device_wrap: wrap_gmk(
                &bad_gmk,
                &bad_init_ek,
                &mismatched_gid,
                1,
                1,
                &bad_init_pk,
            )
            .unwrap(),
            recovery_wrap: wrap_gmk(
                &bad_gmk,
                &bad_rec.ek_recovery,
                &mismatched_gid,
                1,
                1,
                &bad_rec.pk_recovery,
            )
            .unwrap(),
            key_commit: compute_key_commit(&mismatched_gid, 1, 1, &bad_gmk),
            directory: encrypt_directory(
                &bad_gmk,
                &mismatched_gid,
                1,
                1,
                1,
                &bad_owner_pk,
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &bad_rec.sk_recovery,
                mismatched_gid,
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
    .sign(&bad_owner_sk)
    .unwrap();
    assert!(
        matches!(
            AuthorityState::from_genesis(bad_genesis),
            Err(DagError::InvalidLog(_))
        ),
        "Genesis with mismatched non-deterministic group_id must fail closed"
    );
}

#[test]
fn swinherd_4322_3_zero_cbor_ns1_attestation_payloads_and_proof_bundles() {
    let mut pen = DagFixture::new_pen("testpen");
    let host = pen.add_device(true);
    let admin = pen.add_device(false);

    let host_pk = host.pk;
    let owner_pk = pen.owner_pk;
    let rec_pk = pen.rec_bundle.pk_recovery;
    let genesis_hash = pen.genesis_hash();
    let root_grant_id = GrantId([0x01; 16]);

    // 1. Verify exact canonical UTF-8 `\n`-terminated byte payloads (matching Go challenge-dns).
    let root_payload = acme_root_grant_payload(
        &pen.group_id,
        1,
        &root_grant_id,
        &host_pk,
        TEST_GRANT_EXPIRY_UNIX,
    );
    let expected_root = format!(
        "hogman-v2-acme-grant\n{}\n1\n{}\n{}\nroot\n{}\n",
        pen.group_id.to_hex(),
        root_grant_id.to_hex(),
        host_pk.to_hex(),
        TEST_GRANT_EXPIRY_UNIX,
    );
    assert_eq!(root_payload, expected_root.as_bytes());
    assert_eq!(root_payload.iter().filter(|&&b| b == b'\n').count(), 7);

    let sk_owner2 = Ed25519SecretKey::generate().unwrap();
    let owner2_pk = sk_owner2.public_key();
    let rot_payload = acme_owner_rotate_payload(&pen.group_id, 2, &owner2_pk);
    let expected_rot = format!(
        "hogman-v2-acme-owner-rotate\n{}\n2\n{}\n",
        pen.group_id.to_hex(),
        owner2_pk.to_hex(),
    );
    assert_eq!(rot_payload, expected_rot.as_bytes());
    assert_eq!(rot_payload.iter().filter(|&&b| b == b'\n').count(), 4);

    // 2. Forged ns1_grant_sig on IssueCertGrant is rejected; valid owner-signed grant succeeds.
    let bad_root_entry = pen.sign_owner_op(
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: host_pk,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &admin.sk,
                &pen.group_id,
                1,
                &root_grant_id,
                &host_pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(bad_root_entry, None),
        Err(DagError::Unauthorized(_))
    ));

    pen.issue_grant_with_id(host_pk, root_grant_id, TEST_GRANT_EXPIRY_UNIX);

    // Verify owner-signed proof bundle.
    let root_bundle = pen.state.acme_grant_proof_bundle(&root_grant_id).unwrap();
    assert_eq!(root_bundle.owner_epoch, 1);
    assert_eq!(root_bundle.recovery_epoch, 1);
    assert_eq!(root_bundle.genesis_pk_owner, owner_pk);
    assert_eq!(root_bundle.genesis_pk_recovery, rec_pk);
    assert_eq!(root_bundle.pk_owner, owner_pk);
    assert_eq!(root_bundle.pk_recovery, rec_pk);
    assert_eq!(root_bundle.issuer_pubkey, owner_pk);
    assert_eq!(root_bundle.expires_at_unix, TEST_GRANT_EXPIRY_UNIX);
    assert!(root_bundle.key_rotations.is_empty());
    verify_acme_root_grant(
        &root_bundle.pk_owner,
        &pen.group_id,
        root_bundle.owner_epoch,
        &root_grant_id,
        &host_pk,
        root_bundle.expires_at_unix,
        &root_bundle.grant_sig,
    )
    .unwrap();

    // 3. RotateOwner with forged ns1_rotate_sig is rejected; valid RotateOwner succeeds
    //    and yields a full 2-link chain (pk_recovery -> owner2 -> grant)!
    let (rot_template, _) = pen.build_rotate_owner_at(
        pen.state.head_seq(),
        pen.state.head_hash(),
        owner2_pk,
        Default::default(),
        None,
    );
    let mut bad_rot_body = rot_template.body;
    if let LogOp::RotateOwner(ref mut ro) = bad_rot_body.op {
        ro.ns1_rotate_sig = sign_acme_owner_rotate(&sk_owner2, &pen.group_id, 2, &owner2_pk);
    }
    let bad_rot = bad_rot_body.sign(&pen.rec_bundle.sk_recovery).unwrap();
    assert!(matches!(
        pen.state.apply_entry(bad_rot, None),
        Err(DagError::Unauthorized(_))
    ));

    pen.rotate_owner(sk_owner2);

    // Genesis pin verifies original genesis_pk_owner at rotated epoch 2 and rejects epoch downgrade or swapped genesis owner.
    pen.state
        .verify_genesis_and_epoch_pin(&genesis_hash, &owner_pk, 2)
        .unwrap();
    assert!(
        pen.state
            .verify_genesis_and_epoch_pin(&genesis_hash, &owner2_pk, 2)
            .is_err()
    );

    // Superseded epoch-1 grant is rejected by acme_grant_proof_bundle.
    assert!(pen.state.acme_grant_proof_bundle(&root_grant_id).is_err());

    // Owner2 issues an epoch-2 pen-wide grant.
    let grant2_id = GrantId([0x22; 16]);
    pen.issue_grant_with_id(host_pk, grant2_id, TEST_GRANT_EXPIRY_UNIX);

    let bundle2 = pen.state.acme_grant_proof_bundle(&grant2_id).unwrap();
    assert_eq!(bundle2.owner_epoch, 2);
    assert_eq!(bundle2.recovery_epoch, 1);
    assert_eq!(bundle2.genesis_pk_owner, owner_pk);
    assert_eq!(bundle2.genesis_pk_recovery, rec_pk);
    assert_eq!(bundle2.pk_owner, owner2_pk);
    assert_eq!(bundle2.pk_recovery, rec_pk);
    assert_eq!(bundle2.issuer_pubkey, owner2_pk);
    assert_eq!(bundle2.expires_at_unix, TEST_GRANT_EXPIRY_UNIX);
    assert_eq!(bundle2.key_rotations.len(), 1);

    // Verify all 2 links end-to-end with zero CBOR parsing!
    let KeyRotationProof::Owner { recovery_sig, .. } = &bundle2.key_rotations[0] else {
        panic!("expected Owner key rotation proof");
    };
    verify_acme_owner_rotate(
        &bundle2.pk_recovery,
        &pen.group_id,
        bundle2.owner_epoch,
        &bundle2.pk_owner,
        recovery_sig,
    )
    .unwrap();
    verify_acme_root_grant(
        &bundle2.issuer_pubkey,
        &pen.group_id,
        bundle2.owner_epoch,
        &grant2_id,
        &host_pk,
        bundle2.expires_at_unix,
        &bundle2.grant_sig,
    )
    .unwrap();

    // Also verify verify_acme_grant_at succeeds for the epoch-2 grant.
    pen.state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: pen.group_id,
                grant_id: grant2_id,
                host_pubkey: host_pk,
                share_label: "web--acme",
                bound_pen_slug: "acme",
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .unwrap();
    pen.state.check_invariants().unwrap();
}

#[test]
fn swinherd_4322_8_equivocation_freezes_only_when_both_entries_are_owner_signed() {
    let mut pen = DagFixture::new_pen("testpen");
    let host = pen.add_device(true);
    let admin = pen.add_device(false);

    // Craft three entries all competing for the same retry_seq before applying the owner winner.
    let retry_seq = pen.state.head_seq() + 1;
    let owner_entry = pen.build_issue_grant_entry(
        &pen.owner_sk,
        host.pk,
        GrantId([0x20; 16]),
        TEST_GRANT_EXPIRY_UNIX,
    );
    let colliding_admin_entry = pen.build_issue_grant_entry(
        &admin.sk,
        host.pk,
        GrantId([0x21; 16]),
        TEST_GRANT_EXPIRY_UNIX,
    );
    let owner_equiv_entry = pen.build_issue_grant_entry(
        &pen.owner_sk,
        host.pk,
        GrantId([0x99; 16]),
        TEST_GRANT_EXPIRY_UNIX,
    );
    pen.state.apply_entry(owner_entry, None).unwrap();

    // Non-owner colliding with an Owner winner at retry_seq MUST return Unauthorized and NOT freeze.
    assert!(matches!(
        pen.state.apply_entry(colliding_admin_entry, None),
        Err(DagError::Unauthorized(_))
    ));
    assert!(!pen.state.is_frozen());

    // True pk_owner vs pk_owner equivocation at retry_seq DOES freeze the pen!
    let equiv_err = pen
        .state
        .apply_entry(owner_equiv_entry, None)
        .expect_err("true pk_owner vs pk_owner equivocation must freeze");
    assert!(matches!(
        equiv_err,
        DagError::Equivocation {
            owner_epoch: 1,
            seq,
        } if seq == retry_seq
    ));
    assert!(pen.state.is_frozen());
    assert_eq!(pen.state.equiv_seq(), Some(retry_seq));
    pen.state.check_invariants().unwrap();
}

#[test]
fn swinherd_4322_9_bounded_compacted_entries_over_2000_entries_and_forward_rotate_owner() {
    let mut pen = DagFixture::new_pen("testpen");
    let host = pen.add_device(true);

    // Apply 2,000 sequential entries (interleaved IssueCertGrant, RevokeGrant, and periodic
    // EmitCheckpoint every 100 steps) and verify immediate compaction keeps live entries bounded.
    let mut last_active_grant = None;
    let mut grant_counter: u64 = 0;

    for step in 0..1000u64 {
        grant_counter += 1;
        let mut gid_bytes = [0u8; 16];
        gid_bytes[..8].copy_from_slice(&grant_counter.to_be_bytes());
        let grant_id = GrantId(gid_bytes);

        pen.issue_grant_with_id(host.pk, grant_id, TEST_GRANT_EXPIRY_UNIX);

        if step > 0 && step % 100 == 0 {
            pen.emit_checkpoint();
            // Immediately after EmitCheckpoint, only spine ops + the checkpoint itself remain!
            assert_eq!(pen.state.active_seqs().len(), 2);
            last_active_grant = Some(grant_id);
        } else if step == 999 {
            // Leave the final grant active to prove RotateOwner wipes ALL active grants.
            last_active_grant = Some(grant_id);
        } else {
            pen.revoke_grant(grant_id);
        }

        assert!(
            pen.state.active_seqs().len() <= 210,
            "live compacted entry count {} exceeded bound at seq {}",
            pen.state.active_seqs().len(),
            pen.state.head_seq()
        );
    }

    let expected_wiped_grant = last_active_grant.unwrap();
    assert!(pen.state.head_seq() >= 2000);
    assert!(pen.state.active_grants().contains_key(&expected_wiped_grant));
    pen.state.check_invariants().unwrap();

    // Forward-only RotateOwner appends strictly at head_seq + 1 and wipes ALL active grants.
    let head_seq = pen.state.head_seq();
    let sk_owner2 = Ed25519SecretKey::generate().unwrap();
    let owner2_pk = sk_owner2.public_key();
    pen.rotate_owner(sk_owner2);

    assert_eq!(pen.state.head_seq(), head_seq + 1);
    assert_eq!(pen.state.owner_epoch(), 2);
    assert_eq!(pen.state.pk_owner(), owner2_pk);
    assert!(pen.state.active_grants().is_empty());
    assert!(pen.state.revoked_grants().contains(&expected_wiped_grant));
    pen.state.check_invariants().unwrap();
}
