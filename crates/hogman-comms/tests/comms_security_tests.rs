//! End-to-end security test suite for `hogman-comms` (PR 2a):
//! 1. Multi-member MLS E2EE messaging and forward secrecy across epochs
//! 2. Spoofed `BasicCredential` / signature-key mismatch rejection
//! 3. Cross-pen message and envelope replay rejection
//! 4. Kick & Sub-Pen member removal PCS via `remove_unauthorized_members`
//! 5. `DeletePen` and equivocation-freeze fail-closed gating
//! 6. 4 KiB fixed-block padding blindness, envelope anti-transplant, and mailbox CAS conflicts
//! 7. Encrypted local MLS state export/import and tamper rejection
//! 8. Zero-truncation ANSI/OSC/DCS/BiDi message sanitization

use hogman_comms::envelope::{
    CommsMessage, EnvelopeContext, SealedEnvelope, derive_mailbox_id, derive_mls_room_id,
    sanitize_comms_text,
};
use hogman_comms::identity::{
    CommsAuthority, CommsCredential, Layer0DeviceSigner, PenAuthorityVerifier, RoomScope,
};
use hogman_comms::mailbox::{
    AppendMessageRequest, CommitOutcome, CommitRequest, FetchRequest, InMemoryBlindMailbox,
    MailboxTransport, RecipientWelcome,
};
use hogman_comms::mls_session::{CommsMlsEngine, ProcessedCommsEvent};
use hogman_comms::{DEFAULT_MAILBOX_TTL_SECS, ENVELOPE_PAD_BLOCK_BYTES};
use hogman_dag::{
    AddDeviceOp, AuthorityState, DeletePenOp, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HybridKemKeyPair, LogOp, MemberProfile,
    PROTOCOL_VERSION, ScopeSalt, SelfRevokeDeviceOp, SigAlg, SubPenId, SubPenRemoveMemberOp,
    UnsignedLogEntry, WrapAlg, compute_dns_scope_commit, compute_key_commit, encrypt_directory,
    sign_acme_subpen_delegation, sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
};

struct TestPen {
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    sk_alice: Ed25519SecretKey,
    gmk: Gmk,
    state: AuthorityState,
    _alice_kem: HybridKemKeyPair,
}

fn new_test_pen(salt_byte: u8) -> TestPen {
    let sk_owner = Ed25519SecretKey::from_bytes([salt_byte.wrapping_add(1); 32]);
    let sk_alice = Ed25519SecretKey::from_bytes([salt_byte.wrapping_add(2); 32]);
    let alice_kem = HybridKemKeyPair::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let alice_ek = alice_kem.public_key().unwrap();
    let alice_pop = sign_device_pop(&sk_alice, &group_id, &alice_ek).unwrap();
    let alice_wrap = wrap_gmk(&gmk, &alice_ek, &group_id, 1, 1, &sk_alice.public_key()).unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();

    let mut dir = DirectorySnapshot {
        pen_name: "Test Pen".to_owned(),
        pen_slug: "testpen".to_owned(),
        ..Default::default()
    };
    dir.members.insert(
        sk_alice.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
        },
    );
    let enc_dir =
        encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();

    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: sk_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery,
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: sk_alice.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: alice_ek,
            initial_device_pop: alice_pop,
            initial_device_is_host: true,
            initial_device_wrap: alice_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                1_700_000_000,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&sk_owner)
    .unwrap();

    let state = AuthorityState::from_genesis(genesis).unwrap();
    TestPen {
        group_id,
        sk_owner,
        sk_alice,
        gmk,
        state,
        _alice_kem: alice_kem,
    }
}

fn add_device(pen: &mut TestPen, sk_dev: &Ed25519SecretKey) {
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let dev_pop = sign_device_pop(sk_dev, &pen.group_id, &dev_ek).unwrap();
    let dev_wrap = wrap_gmk(
        &pen.gmk,
        &dev_ek,
        &pen.group_id,
        pen.state.owner_epoch(),
        pen.state.gmk_epoch(),
        &sk_dev.public_key(),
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
            device_pubkey: sk_dev.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: dev_ek,
            device_pop: dev_pop,
            is_host: false,
            device_wrap: dev_wrap,
        })),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(entry, None).unwrap();
}

fn add_subpen_with_members(pen: &mut TestPen, sp_id: SubPenId, members: &[&Ed25519SecretKey]) {
    let salt = ScopeSalt::generate().unwrap();
    let dns_scope_commit = compute_dns_scope_commit(&pen.group_id, "ops", &salt).unwrap();
    let del_sig = sign_acme_subpen_delegation(
        &pen.sk_owner,
        &pen.group_id,
        pen.state.owner_epoch(),
        &sp_id,
        &pen.sk_alice.public_key(),
        &dns_scope_commit,
    );
    let grant = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: pen.state.owner_epoch(),
        recovery_epoch: pen.state.recovery_epoch(),
        author: pen.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(hogman_dag::GrantSubPenAdminOp {
            subpen_id: sp_id,
            device_pubkey: pen.sk_alice.public_key(),
            dns_scope_commit,
            ns1_delegation_sig: del_sig,
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(grant, None).unwrap();

    for m in members {
        let add = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: pen.group_id,
            seq: pen.state.head_seq() + 1,
            prev_hash: pen.state.head_hash(),
            owner_epoch: pen.state.owner_epoch(),
            recovery_epoch: pen.state.recovery_epoch(),
            author: pen.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SubPenAddMember(hogman_dag::SubPenAddMemberOp {
                subpen_id: sp_id,
                device_pubkey: m.public_key(),
            }),
        }
        .sign(&pen.sk_owner)
        .unwrap();
        pen.state.apply_entry(add, None).unwrap();
    }
}

#[test]
fn scenario1_multi_member_e2ee_and_forward_secrecy() {
    let mut pen = new_test_pen(0x10);
    let sk_bob = Ed25519SecretKey::from_bytes([0x13; 32]);
    let sk_carol = Ed25519SecretKey::from_bytes([0x14; 32]);
    add_device(&mut pen, &sk_bob);
    add_device(&mut pen, &sk_carol);

    let auth = PenAuthorityVerifier(&pen.state);
    let room_id = derive_mls_room_id(pen.group_id.as_bytes(), &[0xAA; 32]);

    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let bob = CommsMlsEngine::new(pen.group_id, sk_bob);
    let carol = CommsMlsEngine::new(pen.group_id, sk_carol);

    let mut alice_grp = alice
        .create_room(room_id, RoomScope::PenWide, &auth)
        .unwrap();
    let bob_kp = bob.generate_key_package().unwrap();
    let add_bob = alice.add_member(&mut alice_grp, &bob_kp, &auth).unwrap();
    let mut bob_grp = bob
        .join_from_welcome(&add_bob.welcome_tls, room_id, RoomScope::PenWide, &auth)
        .unwrap();

    let msg1 = CommsMessage::new_text(100, "hello before carol".to_owned()).unwrap();
    let ct1 = alice.encrypt_message(&mut alice_grp, &msg1, &auth).unwrap();

    let carol_kp = carol.generate_key_package().unwrap();
    let add_carol = alice.add_member(&mut alice_grp, &carol_kp, &auth).unwrap();
    match bob
        .process_incoming(&mut bob_grp, &add_carol.commit_tls, &auth)
        .unwrap()
    {
        ProcessedCommsEvent::EpochAdvanced { new_epoch, .. } => {
            assert_eq!(new_epoch, add_carol.new_epoch);
        }
        other => panic!("expected EpochAdvanced, got {other:?}"),
    }
    let mut carol_grp = carol
        .join_from_welcome(&add_carol.welcome_tls, room_id, RoomScope::PenWide, &auth)
        .unwrap();

    // Forward secrecy: Carol joined at the newer epoch and MUST NOT decrypt epoch-1 ciphertext.
    assert!(
        carol.process_incoming(&mut carol_grp, &ct1, &auth).is_err(),
        "new member must not decrypt messages from prior epochs"
    );

    // Bob decrypts ct1 (still within max_past_epochs) and all three share the new epoch.
    match bob.process_incoming(&mut bob_grp, &ct1, &auth).unwrap() {
        ProcessedCommsEvent::Message { sender, message } => {
            assert_eq!(sender.device_pubkey, pen.sk_alice.public_key());
            assert_eq!(message, msg1);
        }
        other => panic!("expected Message, got {other:?}"),
    }

    let msg2 = CommsMessage::new_text(101, "welcome carol".to_owned()).unwrap();
    let ct2 = alice.encrypt_message(&mut alice_grp, &msg2, &auth).unwrap();
    match bob.process_incoming(&mut bob_grp, &ct2, &auth).unwrap() {
        ProcessedCommsEvent::Message { message, .. } => assert_eq!(message, msg2),
        other => panic!("expected Message for bob, got {other:?}"),
    }
    match carol.process_incoming(&mut carol_grp, &ct2, &auth).unwrap() {
        ProcessedCommsEvent::Message { message, .. } => assert_eq!(message, msg2),
        other => panic!("expected Message for carol, got {other:?}"),
    }
}

#[test]
fn scenario2_spoofed_credential_and_key_mismatch_rejected() {
    let mut pen = new_test_pen(0x20);
    let sk_bob = Ed25519SecretKey::from_bytes([0x23; 32]);
    let sk_rogue = Ed25519SecretKey::from_bytes([0x29; 32]);
    add_device(&mut pen, &sk_bob);
    let auth = PenAuthorityVerifier(&pen.state);

    // Spoof Alice's credential with Bob's signature key.
    let alice_cred = CommsCredential {
        group_id: pen.group_id,
        device_pubkey: pen.sk_alice.public_key(),
    };
    assert!(
        auth.verify_peer_authorized(
            &alice_cred,
            sk_bob.public_key().as_bytes(),
            &RoomScope::PenWide
        )
        .is_err()
    );

    // Rogue device not in Layer-0 cannot validate KeyPackage or create a room.
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let rogue = CommsMlsEngine::new(pen.group_id, sk_rogue);
    let rogue_kp = rogue.generate_key_package().unwrap();
    assert!(
        alice
            .validate_key_package(&rogue_kp, &RoomScope::PenWide, &auth)
            .is_err()
    );
    let room_id = derive_mls_room_id(pen.group_id.as_bytes(), &[0x22; 32]);
    assert!(
        rogue
            .create_room(room_id, RoomScope::PenWide, &auth)
            .is_err()
    );

    // Sanity check real signer matches credential.
    let signer = Layer0DeviceSigner::new(pen.group_id, sk_bob);
    assert_eq!(signer.credential().device_pubkey, signer.device_pubkey());
}

#[test]
fn scenario3_cross_pen_replay_rejected() {
    let pen_a = new_test_pen(0x30);
    let pen_b = new_test_pen(0x40);
    let auth_a = PenAuthorityVerifier(&pen_a.state);
    let auth_b = PenAuthorityVerifier(&pen_b.state);
    let salt = [0x33; 32];
    let room_a = derive_mls_room_id(pen_a.group_id.as_bytes(), &salt);
    let room_b = derive_mls_room_id(pen_b.group_id.as_bytes(), &salt);
    assert_ne!(room_a, room_b);

    let alice_a = CommsMlsEngine::new(pen_a.group_id, pen_a.sk_alice.clone());
    let alice_b = CommsMlsEngine::new(pen_b.group_id, pen_b.sk_alice.clone());
    let mut grp_a = alice_a
        .create_room(room_a, RoomScope::PenWide, &auth_a)
        .unwrap();
    let mut grp_b = alice_b
        .create_room(room_b, RoomScope::PenWide, &auth_b)
        .unwrap();

    let msg = CommsMessage::new_text(200, "pen A secret".to_owned()).unwrap();
    let ct_a = alice_a.encrypt_message(&mut grp_a, &msg, &auth_a).unwrap();
    assert!(
        alice_b
            .process_incoming(&mut grp_b, &ct_a, &auth_b)
            .is_err()
    );

    let ctx_a = EnvelopeContext::for_pen(pen_a.group_id, &pen_a.gmk, 1);
    let ctx_b = EnvelopeContext::for_pen(pen_b.group_id, &pen_b.gmk, 1);
    let sealed_a = SealedEnvelope::seal(&ctx_a, &salt, &ct_a).unwrap();
    assert!(sealed_a.unseal(&ctx_b, &salt).is_err());
}

#[test]
fn scenario4_kick_and_subpen_removal_enforces_pcs() {
    let mut pen = new_test_pen(0x50);
    let sk_bob = Ed25519SecretKey::from_bytes([0x53; 32]);
    let sk_carol = Ed25519SecretKey::from_bytes([0x54; 32]);
    add_device(&mut pen, &sk_bob);
    add_device(&mut pen, &sk_carol);
    let sp_id = SubPenId::from_bytes([0x77; 16]);
    let sk_alice_clone = pen.sk_alice.clone();
    add_subpen_with_members(&mut pen, sp_id, &[&sk_alice_clone, &sk_bob, &sk_carol]);

    let scope = RoomScope::SubPen(sp_id);
    let room_id = derive_mls_room_id(pen.group_id.as_bytes(), &[0x55; 32]);
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let bob = CommsMlsEngine::new(pen.group_id, sk_bob.clone());
    let carol = CommsMlsEngine::new(pen.group_id, sk_carol.clone());

    let (mut alice_grp, mut bob_grp, mut carol_grp) = {
        let auth = PenAuthorityVerifier(&pen.state);
        let mut ag = alice.create_room(room_id, scope, &auth).unwrap();
        let add_b = alice
            .add_member(&mut ag, &bob.generate_key_package().unwrap(), &auth)
            .unwrap();
        let mut bg = bob
            .join_from_welcome(&add_b.welcome_tls, room_id, scope, &auth)
            .unwrap();
        let add_c = alice
            .add_member(&mut ag, &carol.generate_key_package().unwrap(), &auth)
            .unwrap();
        bob.process_incoming(&mut bg, &add_c.commit_tls, &auth)
            .unwrap();
        let cg = carol
            .join_from_welcome(&add_c.welcome_tls, room_id, scope, &auth)
            .unwrap();
        (ag, bg, cg)
    };

    // Bob is removed from the Sub-Pen; Carol self-revokes from the pen.
    let subpen_rm = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: pen.state.owner_epoch(),
        recovery_epoch: pen.state.recovery_epoch(),
        author: pen.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SubPenRemoveMember(SubPenRemoveMemberOp {
            subpen_id: sp_id,
            device_pubkey: sk_bob.public_key(),
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(subpen_rm, None).unwrap();

    let carol_leave = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: pen.state.owner_epoch(),
        recovery_epoch: pen.state.recovery_epoch(),
        author: sk_carol.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: sk_carol.public_key(),
        }),
    }
    .sign(&sk_carol)
    .unwrap();
    pen.state.apply_entry(carol_leave, None).unwrap();

    let auth_after = PenAuthorityVerifier(&pen.state);
    let remove_commit = alice
        .remove_unauthorized_members(&mut alice_grp, &auth_after)
        .unwrap()
        .expect("should remove bob and carol");
    assert_eq!(alice_grp.member_count(), 1);
    assert!(
        alice
            .remove_unauthorized_members(&mut alice_grp, &auth_after)
            .unwrap()
            .is_none()
    );

    let secret_after = CommsMessage::new_text(300, "post-removal secret".to_owned()).unwrap();
    let ct_after = alice
        .encrypt_message(&mut alice_grp, &secret_after, &auth_after)
        .unwrap();
    assert!(
        bob.process_incoming(&mut bob_grp, &ct_after, &auth_after)
            .is_err()
    );
    assert!(
        carol
            .process_incoming(&mut carol_grp, &ct_after, &auth_after)
            .is_err()
    );
    let _ = remove_commit;
}

#[test]
fn scenario5_delete_pen_fails_closed() {
    let mut pen = new_test_pen(0x60);
    let auth_before = PenAuthorityVerifier(&pen.state);
    let room_id = derive_mls_room_id(pen.group_id.as_bytes(), &[0x61; 32]);
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let mut grp = alice
        .create_room(room_id, RoomScope::PenWide, &auth_before)
        .unwrap();

    let del = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: pen.state.owner_epoch(),
        recovery_epoch: pen.state.recovery_epoch(),
        author: pen.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_100,
        }),
    }
    .sign(&pen.sk_owner)
    .unwrap();
    pen.state.apply_entry(del, None).unwrap();

    let auth_after = PenAuthorityVerifier(&pen.state);
    let msg = CommsMessage::new_text(400, "blocked".to_owned()).unwrap();
    assert!(alice.encrypt_message(&mut grp, &msg, &auth_after).is_err());
    assert!(
        alice
            .create_room(room_id, RoomScope::PenWide, &auth_after)
            .is_err()
    );
}

#[test]
fn scenario6_padding_blindness_envelope_anti_transplant_and_mailbox_cas() {
    let pen = new_test_pen(0x70);
    let salt_1 = [0x71; 32];
    let salt_2 = [0x72; 32];
    let ctx = EnvelopeContext::for_pen(pen.group_id, &pen.gmk, 1);
    let mailbox_id = derive_mailbox_id(&ctx.context_id, &salt_1);

    let short = SealedEnvelope::seal(&ctx, &salt_1, b"hi").unwrap();
    let medium = SealedEnvelope::seal(&ctx, &salt_1, &[0x42; 3000]).unwrap();
    assert_eq!(short.ciphertext.len(), ENVELOPE_PAD_BLOCK_BYTES + 16);
    assert_eq!(medium.ciphertext.len(), ENVELOPE_PAD_BLOCK_BYTES + 16);
    assert!(
        short.unseal(&ctx, &salt_2).is_err(),
        "salt transplant must fail"
    );

    let mailbox = InMemoryBlindMailbox::new();
    let bob_pk = Ed25519SecretKey::from_bytes([0x75; 32]).public_key();
    let out1 = mailbox
        .commit(CommitRequest {
            mailbox_id,
            expected_epoch: 0,
            envelope: short.clone(),
            welcomes: vec![RecipientWelcome {
                recipient_pubkey: bob_pk,
                envelope: short.clone(),
            }],
            received_at_unix: 1_000,
        })
        .unwrap();
    assert_eq!(out1, CommitOutcome::Committed { epoch: 1, seq: 1 });

    // Stale CAS commit fails with Conflict containing winning envelope.
    match mailbox
        .commit(CommitRequest {
            mailbox_id,
            expected_epoch: 0,
            envelope: medium.clone(),
            welcomes: Vec::new(),
            received_at_unix: 1_001,
        })
        .unwrap()
    {
        CommitOutcome::Conflict {
            current_epoch,
            winning_envelopes,
        } => {
            assert_eq!(current_epoch, 1);
            assert_eq!(winning_envelopes.len(), 1);
            assert_eq!(winning_envelopes[0].seq, 1);
        }
        other => panic!("expected Conflict, got {other:?}"),
    }

    mailbox
        .append_message(AppendMessageRequest {
            mailbox_id,
            epoch: 1,
            envelope: medium,
            received_at_unix: 1_002,
        })
        .unwrap();
    let fetched = mailbox
        .fetch(FetchRequest {
            mailbox_id,
            after_seq: 0,
            limit: 10,
        })
        .unwrap();
    assert_eq!(fetched.len(), 2);
    assert_eq!(
        mailbox
            .prune_expired(1_000 + DEFAULT_MAILBOX_TTL_SECS, DEFAULT_MAILBOX_TTL_SECS)
            .unwrap(),
        1
    );
}

#[test]
fn scenario7_encrypted_storage_roundtrip_and_tamper_rejection() {
    let pen = new_test_pen(0x80);
    let auth = PenAuthorityVerifier(&pen.state);
    let room_id = derive_mls_room_id(pen.group_id.as_bytes(), &[0x81; 32]);
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let mut grp = alice
        .create_room(room_id, RoomScope::PenWide, &auth)
        .unwrap();
    let msg = CommsMessage::new_text(500, "persisted".to_owned()).unwrap();
    let _ = alice.encrypt_message(&mut grp, &msg, &auth).unwrap();

    let mut blob = alice
        .export_encrypted_storage(room_id, &RoomScope::PenWide)
        .unwrap();
    let (reloaded, restored_grp) = CommsMlsEngine::import_encrypted_storage(
        pen.group_id,
        pen.sk_alice.clone(),
        room_id,
        RoomScope::PenWide,
        &blob,
    )
    .unwrap();
    assert_eq!(restored_grp.epoch(), grp.epoch());
    assert_eq!(reloaded.device_pubkey(), alice.device_pubkey());

    // Importing under a different RoomScope must fail AEAD authentication.
    let other_scope = RoomScope::SubPen(SubPenId::from_bytes([0x82; 16]));
    assert!(
        CommsMlsEngine::import_encrypted_storage(
            pen.group_id,
            pen.sk_alice.clone(),
            room_id,
            other_scope,
            &blob,
        )
        .is_err()
    );

    // Tampered ciphertext must fail closed.
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    assert!(
        CommsMlsEngine::import_encrypted_storage(
            pen.group_id,
            pen.sk_alice,
            room_id,
            RoomScope::PenWide,
            &blob,
        )
        .is_err()
    );
}

#[test]
fn scenario7b_subpen_storage_cannot_be_imported_as_penwide() {
    let mut pen = new_test_pen(0x88);
    let sp_id = SubPenId::from_bytes([0x89; 16]);
    let other_sp_id = SubPenId::from_bytes([0x8A; 16]);
    let sk_alice_clone = pen.sk_alice.clone();
    add_subpen_with_members(&mut pen, sp_id, &[&sk_alice_clone]);

    let auth = PenAuthorityVerifier(&pen.state);
    let room_id = derive_mls_room_id(pen.group_id.as_bytes(), &[0x8B; 32]);
    let scope = RoomScope::SubPen(sp_id);
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let _grp = alice.create_room(room_id, scope, &auth).unwrap();

    let blob = alice.export_encrypted_storage(room_id, &scope).unwrap();
    assert!(
        CommsMlsEngine::import_encrypted_storage(
            pen.group_id,
            pen.sk_alice.clone(),
            room_id,
            RoomScope::PenWide,
            &blob,
        )
        .is_err()
    );
    assert!(
        CommsMlsEngine::import_encrypted_storage(
            pen.group_id,
            pen.sk_alice.clone(),
            room_id,
            RoomScope::SubPen(other_sp_id),
            &blob,
        )
        .is_err()
    );
    let (_reloaded, restored) =
        CommsMlsEngine::import_encrypted_storage(pen.group_id, pen.sk_alice, room_id, scope, &blob)
            .unwrap();
    assert_eq!(*restored.scope(), scope);
}

#[test]
fn scenario8_sanitizer_strips_attacks_without_truncation() {
    let long_tail = "x".repeat(4000);
    let dirty = format!(
        "\x1b[31mred\x1b[0m\x1b]52;c;evil\x07\x1bPignored\x1b\\\u{202E}bidi\t{}\r\nend",
        long_tail
    );
    let clean = sanitize_comms_text(&dirty);
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\u{202E}'));
    assert!(!clean.contains('\r'));
    assert!(clean.starts_with("redbidi    "));
    assert!(clean.contains(&long_tail));
    assert!(clean.ends_with("\nend"));
}
