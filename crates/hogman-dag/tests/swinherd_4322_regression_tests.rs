//! Regression tests for Swinherd #4322 fixes in `hogman-dag`:
//! - `#4322 #1`: Fake-pen swap defense (`InviteSubmission` genesis_hash + pk_owner pin,
//!   `AuthorityState::verify_genesis_pin`, `GenesisOp::deterministic_group_id`).
//! - `#4322 #3`: Zero-CBOR canonical UTF-8 `\n`-terminated `ns1` ACME attestations +
//!   `AuthorityState::acme_grant_proof_bundle`.
//! - `#4322 #8`: Equivocation freeze ONLY when BOTH conflicting entries are `pk_owner`-signed
//!   (SubPenAdmin vs Owner seq collision returns `DagError::SequenceConflict` without freezing).
//! - `#4322 #9`: Bounded in-memory `snapshots` (`MAX_IN_MEMORY_SNAPSHOTS = 64`) over 2,000+
//!   entries with lossless `RotateOwner` rollback reconstruction across evicted snapshots.

use std::collections::BTreeSet;

use hogman_dag::{
    AcmeGrantCheck, AddDeviceOp, AuthorityState, CanonicalCbor, CertGrantScope, DagError,
    DirectorySnapshot, Ed25519SecretKey, EmitCheckpointOp, EntryHash, GeneratedRecoveryBundle,
    GenesisOp, Gmk, GrantId, GrantSubPenAdminOp, GroupId, HybridKemKeyPair, InviteId, InviteSecret,
    InviteSubmission, InviteSubmissionMeta, IssueCertGrantOp, KeyRotationProof, LogOp,
    MAX_IN_MEMORY_SNAPSHOTS, PROTOCOL_VERSION, RevokeGrantOp, RotateOwnerOp, ScopeSalt, SigAlg,
    StrictV2Verifier, SubPenAddMemberOp, SubPenId, UnsignedLogEntry, WrapAlg,
    acme_owner_rotate_payload, acme_root_grant_payload, acme_subpen_delegation_payload,
    acme_subpen_grant_payload, compute_bind_mac, compute_dns_scope_commit, compute_key_commit,
    encrypt_directory, sign_acme_owner_rotate, sign_acme_root_grant, sign_acme_subpen_delegation,
    sign_acme_subpen_grant, sign_device_pop, verify_acme_owner_rotate, verify_acme_root_grant,
    verify_acme_subpen_delegation, verify_acme_subpen_grant, wrap_gmk,
};

const TEST_GRANT_EXPIRY_UNIX: i64 = 1_800_000_000;

struct TestPen {
    group_id: GroupId,
    genesis_hash: EntryHash,
    sk_owner: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    gmk: Gmk,
    state: AuthorityState,
}

fn new_test_pen(fixed_group_id: Option<GroupId>) -> TestPen {
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let pk_owner = sk_owner.public_key();
    let (group_id, rec_bundle) = match fixed_group_id {
        Some(gid) => (
            gid,
            GeneratedRecoveryBundle::generate(&gid, 1, WrapAlg::X25519MlKem768).unwrap(),
        ),
        None => GeneratedRecoveryBundle::generate_for_genesis(&pk_owner, WrapAlg::X25519MlKem768)
            .unwrap(),
    };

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
    let state = AuthorityState::from_genesis(genesis).unwrap();

    TestPen {
        group_id,
        genesis_hash,
        sk_owner,
        rec_bundle,
        gmk,
        state,
    }
}

fn add_device(pen: &mut TestPen, is_host: bool) -> (Ed25519SecretKey, HybridKemKeyPair) {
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
        author: pen.sk_owner.public_key(),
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
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(entry, None).unwrap();
    (sk_dev, kem_dev)
}

#[test]
fn swinherd_4322_1_deterministic_group_id_and_invite_genesis_pinning() {
    let pen = new_test_pen(None);
    let pk_owner = pen.sk_owner.public_key();
    let pk_recovery = pen.rec_bundle.pk_recovery;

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

    // InviteSubmission pins genesis_hash & pk_owner inside CBOR, bind_mac, and invitee_pop.
    let invite_secret = InviteSecret::generate().unwrap();
    let bind_key = invite_secret.bind_key();
    let invite_id = InviteId::generate().unwrap();
    let sk_dev = Ed25519SecretKey::generate().unwrap();
    let kem_dev = HybridKemKeyPair::generate().unwrap();
    let dev_ek = kem_dev.public_key().unwrap();

    let meta = InviteSubmissionMeta::new("bob", "Workstation", false).unwrap();

    // Zero genesis_hash rejected at creation.
    assert!(
        InviteSubmission::create(
            &invite_secret,
            pen.group_id,
            EntryHash::ZERO,
            pk_owner,
            invite_id,
            &sk_dev,
            SigAlg::Ed25519,
            dev_ek.clone(),
            &meta,
        )
        .is_err()
    );

    let sub = InviteSubmission::create(
        &invite_secret,
        pen.group_id,
        pen.genesis_hash,
        pk_owner,
        invite_id,
        &sk_dev,
        SigAlg::Ed25519,
        dev_ek.clone(),
        &meta,
    )
    .unwrap();

    // Canonical CBOR round-trip preserves genesis_hash and pk_owner.
    let encoded = sub.to_canonical_cbor().unwrap();
    let decoded = InviteSubmission::from_canonical_cbor(&encoded).unwrap();
    assert_eq!(decoded, sub);
    decoded
        .verify(
            &bind_key,
            &pen.group_id,
            &pen.genesis_hash,
            &pk_owner,
            &invite_id,
        )
        .unwrap();

    // Swapping genesis_hash or pk_owner in expected values fails verification.
    let fake_genesis = EntryHash([0xee; 32]);
    assert!(
        decoded
            .verify(
                &bind_key,
                &pen.group_id,
                &fake_genesis,
                &pk_owner,
                &invite_id
            )
            .is_err()
    );
    assert!(
        decoded
            .verify(
                &bind_key,
                &pen.group_id,
                &pen.genesis_hash,
                &other_owner,
                &invite_id
            )
            .is_err()
    );

    // compute_bind_mac commits directly to genesis_hash, pk_owner, and enc_meta.
    let mac_real = compute_bind_mac(
        &bind_key,
        &pen.group_id,
        &pen.genesis_hash,
        &pk_owner,
        &invite_id,
        &sk_dev.public_key(),
        &dev_ek,
        &sub.enc_meta,
    )
    .unwrap();
    let mac_fake_gen = compute_bind_mac(
        &bind_key,
        &pen.group_id,
        &fake_genesis,
        &pk_owner,
        &invite_id,
        &sk_dev.public_key(),
        &dev_ek,
        &sub.enc_meta,
    )
    .unwrap();
    let mac_fake_owner = compute_bind_mac(
        &bind_key,
        &pen.group_id,
        &pen.genesis_hash,
        &other_owner,
        &invite_id,
        &sk_dev.public_key(),
        &dev_ek,
        &sub.enc_meta,
    )
    .unwrap();
    assert_ne!(mac_real, mac_fake_gen);
    assert_ne!(mac_real, mac_fake_owner);

    // AuthorityState::verify_genesis_pin verifies real pen and rejects fake pen with same group_id.
    pen.state
        .verify_genesis_pin(&pen.genesis_hash, &pk_owner)
        .unwrap();
    assert!(
        pen.state
            .verify_genesis_pin(&EntryHash::ZERO, &pk_owner)
            .is_err()
    );
    assert!(
        pen.state
            .verify_genesis_pin(&fake_genesis, &pk_owner)
            .is_err()
    );
    assert!(
        pen.state
            .verify_genesis_pin(&pen.genesis_hash, &other_owner)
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
    let mut pen = new_test_pen(None);
    let (sk_host, _) = add_device(&mut pen, true);
    let (sk_admin, _) = add_device(&mut pen, false);

    let host_pk = sk_host.public_key();
    let admin_pk = sk_admin.public_key();
    let owner_pk = pen.sk_owner.public_key();
    let rec_pk = pen.rec_bundle.pk_recovery;

    let subpen_id = SubPenId([0xab; 16]);
    let salt = ScopeSalt([0x33; 32]);
    let commit = compute_dns_scope_commit(&pen.group_id, "ops", &salt).unwrap();
    let root_grant_id = GrantId([0x01; 16]);
    let subpen_grant_id = GrantId([0x02; 16]);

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

    let subpen_payload = acme_subpen_grant_payload(
        &pen.group_id,
        1,
        &subpen_grant_id,
        &host_pk,
        &commit,
        TEST_GRANT_EXPIRY_UNIX,
    );
    let expected_subpen = format!(
        "hogman-v2-acme-grant\n{}\n1\n{}\n{}\nsubpen\n{}\n{}\n",
        pen.group_id.to_hex(),
        subpen_grant_id.to_hex(),
        host_pk.to_hex(),
        commit.to_hex(),
        TEST_GRANT_EXPIRY_UNIX,
    );
    assert_eq!(subpen_payload, expected_subpen.as_bytes());
    assert_eq!(subpen_payload.iter().filter(|&&b| b == b'\n').count(), 8);

    let del_payload =
        acme_subpen_delegation_payload(&pen.group_id, 1, &subpen_id, &admin_pk, &commit);
    let expected_del = format!(
        "hogman-v2-acme-subpen-delegate\n{}\n1\n{}\n{}\n{}\n",
        pen.group_id.to_hex(),
        subpen_id.to_hex(),
        admin_pk.to_hex(),
        commit.to_hex(),
    );
    assert_eq!(del_payload, expected_del.as_bytes());
    assert_eq!(del_payload.iter().filter(|&&b| b == b'\n').count(), 6);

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

    // 2. Forged ns1_delegation_sig is rejected by AuthorityState.
    let bad_del_sig =
        sign_acme_subpen_delegation(&sk_admin, &pen.group_id, 1, &subpen_id, &admin_pk, &commit);
    let bad_del_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin_pk,
            dns_scope_commit: commit,
            ns1_delegation_sig: bad_del_sig,
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    assert!(matches!(
        pen.state.apply_entry(bad_del_entry, None),
        Err(DagError::Unauthorized(_))
    ));

    // Valid GrantSubPenAdmin succeeds.
    let good_del_sig = sign_acme_subpen_delegation(
        &pen.sk_owner,
        &pen.group_id,
        1,
        &subpen_id,
        &admin_pk,
        &commit,
    );
    let del_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin_pk,
            dns_scope_commit: commit,
            ns1_delegation_sig: good_del_sig,
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(del_entry, None).unwrap();

    // 3. Forged ns1_grant_sig on IssueCertGrant is rejected; valid Root + SubPen grants succeed.
    let bad_root_sig = sign_acme_root_grant(
        &sk_admin,
        &pen.group_id,
        1,
        &root_grant_id,
        &host_pk,
        TEST_GRANT_EXPIRY_UNIX,
    );
    let bad_root_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: bad_root_sig,
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    assert!(matches!(
        pen.state.apply_entry(bad_root_entry, None),
        Err(DagError::Unauthorized(_))
    ));

    let good_root_sig = sign_acme_root_grant(
        &pen.sk_owner,
        &pen.group_id,
        1,
        &root_grant_id,
        &host_pk,
        TEST_GRANT_EXPIRY_UNIX,
    );
    let root_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: good_root_sig,
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(root_entry, None).unwrap();

    // Add host_pk to subpen_id before issuing Sub-Pen CertGrant (S3).
    let add_host_sp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: admin_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id,
            device_pubkey: host_pk,
        }),
    }
    .sign(&sk_admin)
    .unwrap();
    pen.state.apply_entry(add_host_sp, None).unwrap();

    let good_subpen_sig = sign_acme_subpen_grant(
        &sk_admin,
        &pen.group_id,
        1,
        &subpen_grant_id,
        &host_pk,
        &commit,
        TEST_GRANT_EXPIRY_UNIX,
    );
    let subpen_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: admin_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: subpen_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit: commit,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: good_subpen_sig,
        }),
    }
    .sign(&sk_admin)
    .unwrap();
    pen.state.apply_entry(subpen_entry, None).unwrap();

    // Verify Root proof bundle.
    let root_bundle = pen.state.acme_grant_proof_bundle(&root_grant_id).unwrap();
    assert_eq!(root_bundle.owner_epoch, 1);
    assert_eq!(root_bundle.recovery_epoch, 1);
    assert_eq!(root_bundle.genesis_pk_owner, owner_pk);
    assert_eq!(root_bundle.genesis_pk_recovery, rec_pk);
    assert_eq!(root_bundle.pk_owner, owner_pk);
    assert_eq!(root_bundle.pk_recovery, rec_pk);
    assert_eq!(root_bundle.issuer_pubkey, owner_pk);
    assert_eq!(root_bundle.expires_at_unix, TEST_GRANT_EXPIRY_UNIX);
    assert_eq!(root_bundle.subpen_id, None);
    assert_eq!(root_bundle.delegation_sig, None);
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

    // Verify SubPenAdmin proof bundle (2-link chain: pk_owner -> admin_pk -> grant).
    let sub_bundle = pen.state.acme_grant_proof_bundle(&subpen_grant_id).unwrap();
    assert_eq!(sub_bundle.owner_epoch, 1);
    assert_eq!(sub_bundle.recovery_epoch, 1);
    assert_eq!(sub_bundle.issuer_pubkey, admin_pk);
    assert_eq!(sub_bundle.expires_at_unix, TEST_GRANT_EXPIRY_UNIX);
    assert_eq!(sub_bundle.subpen_id, Some(subpen_id));
    assert!(sub_bundle.delegation_sig.is_some());
    assert!(sub_bundle.key_rotations.is_empty());
    verify_acme_subpen_delegation(
        &sub_bundle.pk_owner,
        &pen.group_id,
        sub_bundle.owner_epoch,
        &subpen_id,
        &sub_bundle.issuer_pubkey,
        &commit,
        sub_bundle.delegation_sig.as_ref().unwrap(),
    )
    .unwrap();
    verify_acme_subpen_grant(
        &sub_bundle.issuer_pubkey,
        &pen.group_id,
        sub_bundle.owner_epoch,
        &subpen_grant_id,
        &host_pk,
        &commit,
        sub_bundle.expires_at_unix,
        &sub_bundle.grant_sig,
    )
    .unwrap();

    // 4. RotateOwner with forged ns1_rotate_sig is rejected; valid RotateOwner succeeds
    //    and yields a full 3-link chain (pk_recovery -> owner2 -> admin -> grant)!
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&pen.group_id, 2, 2, &gmk2);
    let rec_wrap2 = wrap_gmk(
        &gmk2,
        &pen.rec_bundle.ek_recovery,
        &pen.group_id,
        2,
        2,
        &rec_pk,
    )
    .unwrap();
    let rollback_seq = pen.state.head_seq();
    let dir2 = encrypt_directory(
        &gmk2,
        &pen.group_id,
        2,
        2,
        rollback_seq + 1,
        &rec_pk,
        &DirectorySnapshot::default(),
    )
    .unwrap();

    let forged_rot_sig = sign_acme_owner_rotate(&sk_owner2, &pen.group_id, 2, &owner2_pk);
    let bad_rot = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: rollback_seq + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2_pk,
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: rollback_seq,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rec_wrap2.clone(),
            directory: dir2.clone(),
            ns1_rotate_sig: forged_rot_sig,
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &pen.rec_bundle.sk_recovery,
                pen.group_id,
                2,
                1,
                rollback_seq,
                *pen.state.head_hash().as_bytes(),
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
    .sign(&pen.rec_bundle.sk_recovery)
    .unwrap();
    assert!(matches!(
        pen.state.apply_entry(bad_rot, None),
        Err(DagError::Unauthorized(_))
    ));

    let good_rot_sig =
        sign_acme_owner_rotate(&pen.rec_bundle.sk_recovery, &pen.group_id, 2, &owner2_pk);
    let good_rot = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: rollback_seq + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2_pk,
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: rollback_seq,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rec_wrap2,
            directory: dir2,
            ns1_rotate_sig: good_rot_sig,
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &pen.rec_bundle.sk_recovery,
                pen.group_id,
                2,
                1,
                rollback_seq,
                *pen.state.head_hash().as_bytes(),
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
    .sign(&pen.rec_bundle.sk_recovery)
    .unwrap();
    pen.state.apply_entry(good_rot, None).unwrap();

    // Genesis pin still accepts BOTH original genesis_pk_owner AND new active owner2_pk!
    pen.state
        .verify_genesis_pin(&pen.genesis_hash, &owner_pk)
        .unwrap();
    pen.state
        .verify_genesis_pin(&pen.genesis_hash, &owner2_pk)
        .unwrap();

    // Superseded epoch-1 grants are rejected by acme_grant_proof_bundle.
    assert!(pen.state.acme_grant_proof_bundle(&root_grant_id).is_err());
    assert!(pen.state.acme_grant_proof_bundle(&subpen_grant_id).is_err());

    // Owner2 re-delegates admin in epoch 2 and admin issues epoch-2 SubPen grant.
    let del2_sig =
        sign_acme_subpen_delegation(&sk_owner2, &pen.group_id, 2, &subpen_id, &admin_pk, &commit);
    let del2_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: owner2_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin_pk,
            dns_scope_commit: commit,
            ns1_delegation_sig: del2_sig,
        }),
    }
    .sign(&sk_owner2)
    .unwrap();
    pen.state.apply_entry(del2_entry, None).unwrap();

    let grant2_id = GrantId([0x22; 16]);
    let grant2_sig = sign_acme_subpen_grant(
        &sk_admin,
        &pen.group_id,
        2,
        &grant2_id,
        &host_pk,
        &commit,
        TEST_GRANT_EXPIRY_UNIX,
    );
    let grant2_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: admin_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: grant2_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit: commit,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: grant2_sig,
        }),
    }
    .sign(&sk_admin)
    .unwrap();
    pen.state.apply_entry(grant2_entry, None).unwrap();

    let bundle2 = pen.state.acme_grant_proof_bundle(&grant2_id).unwrap();
    assert_eq!(bundle2.owner_epoch, 2);
    assert_eq!(bundle2.recovery_epoch, 1);
    assert_eq!(bundle2.genesis_pk_owner, owner_pk);
    assert_eq!(bundle2.genesis_pk_recovery, rec_pk);
    assert_eq!(bundle2.pk_owner, owner2_pk);
    assert_eq!(bundle2.pk_recovery, rec_pk);
    assert_eq!(bundle2.issuer_pubkey, admin_pk);
    assert_eq!(bundle2.expires_at_unix, TEST_GRANT_EXPIRY_UNIX);
    assert_eq!(bundle2.key_rotations.len(), 1);
    assert!(bundle2.delegation_sig.is_some());

    // Verify all 3 links end-to-end with zero CBOR parsing!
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
    verify_acme_subpen_delegation(
        &bundle2.pk_owner,
        &pen.group_id,
        bundle2.owner_epoch,
        &subpen_id,
        &bundle2.issuer_pubkey,
        &commit,
        bundle2.delegation_sig.as_ref().unwrap(),
    )
    .unwrap();
    verify_acme_subpen_grant(
        &bundle2.issuer_pubkey,
        &pen.group_id,
        bundle2.owner_epoch,
        &grant2_id,
        &host_pk,
        &commit,
        bundle2.expires_at_unix,
        &bundle2.grant_sig,
    )
    .unwrap();

    // Also verify verify_acme_grant_at succeeds for the epoch-2 SubPen grant.
    pen.state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: pen.group_id,
                grant_id: grant2_id,
                host_pubkey: host_pk,
                share_label: "web--ops--acme",
                bound_pen_slug: "acme",
                scope_salt: Some(salt),
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .unwrap();
    pen.state.check_invariants().unwrap();
}

#[test]
fn swinherd_4322_8_equivocation_freezes_only_when_both_entries_are_owner_signed() {
    let mut pen = new_test_pen(None);
    let (sk_host, _) = add_device(&mut pen, true);
    let (sk_admin, _) = add_device(&mut pen, false);
    let host_pk = sk_host.public_key();
    let admin_pk = sk_admin.public_key();
    let owner_pk = pen.sk_owner.public_key();

    let subpen_id = SubPenId([0x77; 16]);
    let commit = compute_dns_scope_commit(&pen.group_id, "ops", &ScopeSalt([0x55; 32])).unwrap();
    let del_sig = sign_acme_subpen_delegation(
        &pen.sk_owner,
        &pen.group_id,
        1,
        &subpen_id,
        &admin_pk,
        &commit,
    );
    let del_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id,
            device_pubkey: admin_pk,
            dns_scope_commit: commit,
            ns1_delegation_sig: del_sig,
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(del_entry, None).unwrap();

    // Add host_pk to subpen_id before SubPenAdmin issues Sub-Pen grant (S3).
    let add_host_sp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: admin_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id,
            device_pubkey: host_pk,
        }),
    }
    .sign(&sk_admin)
    .unwrap();
    pen.state.apply_entry(add_host_sp, None).unwrap();

    // Race at seq = N: SubPenAdmin wins seq N, stale Owner entry arrives at the same seq N!
    let race_seq = pen.state.head_seq() + 1;
    let race_prev = pen.state.head_hash();

    let g_admin = GrantId([0x10; 16]);
    let admin_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: race_seq,
        prev_hash: race_prev,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: admin_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_admin,
            host_pubkey: host_pk,
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit: commit,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &sk_admin,
                &pen.group_id,
                1,
                &g_admin,
                &host_pk,
                &commit,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    }
    .sign(&sk_admin)
    .unwrap();
    pen.state.apply_entry(admin_entry, None).unwrap();

    let g_owner = GrantId([0x20; 16]);
    let stale_owner_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: race_seq,
        prev_hash: race_prev,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_owner,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &pen.sk_owner,
                &pen.group_id,
                1,
                &g_owner,
                &host_pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();

    // Must return SequenceConflict and MUST NOT freeze the pen!
    let err = pen
        .state
        .apply_entry(stale_owner_entry, None)
        .expect_err("stale owner entry colliding with SubPenAdmin winner must fail");
    assert!(matches!(
        err,
        DagError::SequenceConflict {
            owner_epoch: 1,
            seq,
        } if seq == race_seq
    ));
    assert!(
        !pen.state.is_frozen(),
        "pen must NOT freeze on SubPenAdmin vs Owner seq race"
    );
    pen.state.check_invariants().unwrap();

    // Owner retries cleanly at seq = race_seq + 1 and succeeds!
    let retry_seq = pen.state.head_seq() + 1;
    let retry_prev = pen.state.head_hash();
    let owner_retry_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: retry_seq,
        prev_hash: retry_prev,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_owner,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &pen.sk_owner,
                &pen.group_id,
                1,
                &g_owner,
                &host_pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(owner_retry_entry, None).unwrap();

    // Reverse race: SubPenAdmin colliding with an Owner winner at retry_seq also does NOT freeze.
    let g_admin2 = GrantId([0x21; 16]);
    let colliding_admin_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: retry_seq,
        prev_hash: retry_prev,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: admin_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_admin2,
            host_pubkey: host_pk,
            scope: CertGrantScope::SubPen {
                subpen_id,
                dns_scope_commit: commit,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &sk_admin,
                &pen.group_id,
                1,
                &g_admin2,
                &host_pk,
                &commit,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    }
    .sign(&sk_admin)
    .unwrap();
    assert!(matches!(
        pen.state.apply_entry(colliding_admin_entry, None),
        Err(DagError::SequenceConflict {
            owner_epoch: 1,
            seq,
        }) if seq == retry_seq
    ));
    assert!(!pen.state.is_frozen());

    // True pk_owner vs pk_owner equivocation at retry_seq DOES freeze the pen!
    let g_equiv = GrantId([0x99; 16]);
    let owner_equiv_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: retry_seq,
        prev_hash: retry_prev,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_equiv,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &pen.sk_owner,
                &pen.group_id,
                1,
                &g_equiv,
                &host_pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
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
fn swinherd_4322_9_bounded_snapshots_over_2000_entries_and_deep_rollback_reconstruction() {
    let mut pen = new_test_pen(None);
    let (sk_host, _) = add_device(&mut pen, true);
    let host_pk = sk_host.public_key();
    let owner_pk = pen.sk_owner.public_key();

    // Apply 2,000 sequential entries (interleaved IssueCertGrant, RevokeGrant, and EmitCheckpoint).
    let mut active_grant_at_500 = None;
    let mut active_grant_at_1500 = None;
    let mut grant_counter: u64 = 0;

    for step in 0..1000u64 {
        grant_counter += 1;
        let mut gid_bytes = [0u8; 16];
        gid_bytes[..8].copy_from_slice(&grant_counter.to_be_bytes());
        let grant_id = GrantId(gid_bytes);

        let issue_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: pen.group_id,
            seq: pen.state.head_seq() + 1,
            prev_hash: pen.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_pk,
                scope: CertGrantScope::RootPen,
                expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
                ns1_grant_sig: sign_acme_root_grant(
                    &pen.sk_owner,
                    &pen.group_id,
                    1,
                    &grant_id,
                    &host_pk,
                    TEST_GRANT_EXPIRY_UNIX,
                ),
            }),
        }
        .sign(&pen.sk_owner)
        .unwrap();
        pen.state
            .apply_entry_with_verifier(issue_entry, None, &StrictV2Verifier)
            .unwrap();

        if pen.state.head_seq() == 501 {
            active_grant_at_500 = Some((pen.state.head_seq(), grant_id));
        }
        if pen.state.head_seq() == 1501 {
            active_grant_at_1500 = Some((pen.state.head_seq(), grant_id));
        }

        // Periodically emit checkpoints to verify checkpoint pruning & replay across checkpoints.
        if step == 200 || step == 600 {
            let blob = pen.state.build_checkpoint_blob().unwrap();
            let blob_hash = blob.blob_hash().unwrap();
            let cp_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: pen.group_id,
                seq: pen.state.head_seq() + 1,
                prev_hash: pen.state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_pk,
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                    checkpoint_blob_hash: blob_hash,
                }),
            }
            .sign(&pen.sk_owner)
            .unwrap();
            pen.state.apply_entry(cp_entry, Some(blob)).unwrap();
        } else {
            let revoke_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: pen.group_id,
                seq: pen.state.head_seq() + 1,
                prev_hash: pen.state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_pk,
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::RevokeGrant(RevokeGrantOp { grant_id }),
            }
            .sign(&pen.sk_owner)
            .unwrap();
            pen.state
                .apply_entry_with_verifier(revoke_entry, None, &StrictV2Verifier)
                .unwrap();
        }

        assert!(
            pen.state.snapshot_count() <= MAX_IN_MEMORY_SNAPSHOTS + 3,
            "snapshot_count {} exceeded bound at seq {}",
            pen.state.snapshot_count(),
            pen.state.head_seq()
        );
    }

    assert!(pen.state.head_seq() >= 2000);
    assert!(pen.state.snapshot_count() <= MAX_IN_MEMORY_SNAPSHOTS + 3);
    pen.state.check_invariants().unwrap();

    // Verify snapshot at seq 1501 (or 501) was evicted from the hot cache, yet RotateOwner
    // rolling back >500 entries STILL succeeds via deterministic on-demand reconstruction!
    let (rollback_seq, expected_grant) = active_grant_at_1500.or(active_grant_at_500).unwrap();
    assert!(
        !pen.state.has_snapshot(rollback_seq),
        "deep historical seq {rollback_seq} should be evicted from hot snapshot cache"
    );

    let sk_owner2 = Ed25519SecretKey::generate().unwrap();
    let owner2_pk = sk_owner2.public_key();
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&pen.group_id, 2, 2, &gmk2);
    let rec_wrap2 = wrap_gmk(
        &gmk2,
        &pen.rec_bundle.ek_recovery,
        &pen.group_id,
        2,
        2,
        &pen.rec_bundle.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &pen.group_id,
        2,
        2,
        rollback_seq + 1,
        &pen.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let rot_sig = sign_acme_owner_rotate(&pen.rec_bundle.sk_recovery, &pen.group_id, 2, &owner2_pk);

    let rot_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: rollback_seq + 1,
        prev_hash: pen.state.entry_hash(rollback_seq).unwrap(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: pen.rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2_pk,
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: rollback_seq,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rec_wrap2,
            directory: dir2,
            ns1_rotate_sig: rot_sig,
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &pen.rec_bundle.sk_recovery,
                pen.group_id,
                2,
                1,
                rollback_seq,
                *pen.state.entry_hash(rollback_seq).unwrap().as_bytes(),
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
    .sign(&pen.rec_bundle.sk_recovery)
    .unwrap();
    pen.state.apply_entry(rot_entry, None).unwrap();

    assert_eq!(pen.state.head_seq(), rollback_seq + 1);
    assert_eq!(pen.state.owner_epoch(), 2);
    assert_eq!(pen.state.pk_owner(), owner2_pk);
    assert!(
        pen.state.active_grants().contains_key(&expected_grant),
        "reconstructed rollback state must preserve exact active grant at rollback_seq"
    );
    assert!(pen.state.snapshot_count() <= MAX_IN_MEMORY_SNAPSHOTS + 3);
    pen.state.check_invariants().unwrap();
}
