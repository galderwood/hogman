//! End-to-end security test suite for `hogman-comms` (PR 2a Round-2):
//! 1. Multi-member MLS E2EE messaging and forward secrecy across epochs
//! 2. Spoofed `BasicCredential` / signature-key mismatch rejection
//! 3. Cross-pen message and envelope replay rejection
//! 4. Kick & Sub-Pen member removal PCS via `remove_unauthorized_members` (verified against pre-removal state)
//! 5. `DeletePen` and equivocation-freeze fail-closed gating
//! 6. 4 KiB fixed-block padding blindness, envelope anti-transplant, blinded welcome tags, and mailbox CAS conflicts
//! 7. Encrypted local MLS state export/import, scope binding, rollback rejection, and tamper rejection
//! 8. Zero-truncation visible-escape ANSI/OSC/DCS/BiDi sanitization & message control rejection
//! 9. Round-2 negative tests: remote unauthorized Add commit, Welcome with PSK / GroupContext extension,
//!    Remove/SelfRemove authorization, ApplicationMessage replay, malformed/oversized wire frames,
//!    DM participant binding, one-room-per-engine isolation, and S-1 full-member check on encrypt/add.

use hogman_comms::crypto_provider::AwsLcOpenMlsProvider;
use hogman_comms::envelope::{
    CommsMessage, CommsMessageBody, CommsWireFrame, EnvelopeContext, SealedEnvelope,
    decode_wire_frame, derive_mailbox_id, derive_mls_room_id, derive_welcome_tag,
    encode_wire_frame, sanitize_comms_text,
};
use hogman_comms::identity::{
    CommsAuthority, CommsCredential, Layer0DeviceSigner, PenAuthorityVerifier, RoomScope,
    VerifiedDirectory,
};
use hogman_comms::mailbox::{
    AppendMessageRequest, CommitOutcome, CommitRequest, FetchRequest, InMemoryBlindMailbox,
    MailboxTransport, RecipientWelcome,
};
use hogman_comms::mls_session::{CommsMlsEngine, ProcessedCommsEvent};
use hogman_comms::storage::ZeroizingStorage;
use hogman_comms::{
    COMMS_CIPHERSUITE, COMMS_PROTOCOL_VERSION, CommsError, DEFAULT_MAILBOX_TTL_SECS,
    ENVELOPE_PAD_BLOCK_BYTES, MAX_WIRE_FRAME_BYTES,
};
use hogman_dag::{
    AddDeviceOp, AuthorityState, DeletePenOp, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HybridKemKeyPair, LogOp, MemberProfile,
    PROTOCOL_VERSION, ScopeSalt, SelfRevokeDeviceOp, SigAlg, SignedDirectorySnapshot, SubPenId,
    SubPenRemoveMemberOp, UnsignedLogEntry, WrapAlg, compute_dns_scope_commit, compute_key_commit,
    encrypt_directory, sign_acme_subpen_delegation, sign_device_pop,
    sign_genesis_freshness_attestation, wrap_gmk,
};
use openmls::prelude::{
    Extension, Extensions, ExternalSender, GroupContext, KeyPackage, MlsGroup,
    MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider,
    PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedWelcome, tls_codec::Deserialize as _,
    tls_codec::Serialize as _,
};
use openmls::schedule::psk::PreSharedKeyId;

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

fn self_revoke(pen: &mut TestPen, sk_dev: &Ed25519SecretKey) {
    let leave = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: pen.state.owner_epoch(),
        recovery_epoch: pen.state.recovery_epoch(),
        author: sk_dev.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: sk_dev.public_key(),
        }),
    }
    .sign(sk_dev)
    .unwrap();
    pen.state.apply_entry(leave, None).unwrap();
}

fn raw_provider() -> AwsLcOpenMlsProvider {
    AwsLcOpenMlsProvider::with_storage(ZeroizingStorage::default())
}

fn raw_key_package(provider: &AwsLcOpenMlsProvider, signer: &Layer0DeviceSigner) -> KeyPackage {
    KeyPackage::builder()
        .build(
            COMMS_CIPHERSUITE,
            provider,
            signer,
            signer.credential_with_key(),
        )
        .unwrap()
        .key_package()
        .clone()
}

fn join_raw_group(provider: &AwsLcOpenMlsProvider, welcome_tls: &[u8]) -> MlsGroup {
    let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_tls).unwrap();
    let welcome = match msg_in.extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => panic!("expected Welcome"),
    };
    let join_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    ProcessedWelcome::new_from_welcome(provider, &join_cfg, welcome)
        .unwrap()
        .into_staged_welcome(provider, None)
        .unwrap()
        .into_group(provider)
        .unwrap()
}

#[test]
fn scenario1_multi_member_e2ee_and_forward_secrecy() {
    let mut pen = new_test_pen(0x10);
    let sk_bob = Ed25519SecretKey::from_bytes([0x13; 32]);
    let sk_carol = Ed25519SecretKey::from_bytes([0x14; 32]);
    add_device(&mut pen, &sk_bob);
    add_device(&mut pen, &sk_carol);

    let auth = PenAuthorityVerifier::new(&pen.state);
    let salt = [0xAA; 32];

    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let bob = CommsMlsEngine::new(pen.group_id, sk_bob);
    let carol = CommsMlsEngine::new(pen.group_id, sk_carol);

    let mut alice_grp = alice
        .create_room(pen.group_id.as_bytes(), &salt, RoomScope::PenWide, &auth)
        .unwrap();
    let bob_kp = bob.generate_key_package().unwrap();
    let add_bob = alice.add_member(&mut alice_grp, &bob_kp, &auth).unwrap();
    let mut bob_grp = bob
        .join_from_welcome(
            &add_bob.welcome_tls,
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            &auth,
        )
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
        .join_from_welcome(
            &add_carol.welcome_tls,
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            &auth,
        )
        .unwrap();

    // Forward secrecy: Carol joined at the newer epoch and MUST NOT decrypt epoch-1 ciphertext.
    assert!(
        matches!(
            carol.process_incoming(&mut carol_grp, &ct1, &auth),
            Err(CommsError::Mls(_))
        ),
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

    // Replaying the exact same ApplicationMessage ciphertext must fail closed.
    assert!(
        matches!(
            bob.process_incoming(&mut bob_grp, &ct1, &auth),
            Err(CommsError::Mls(_))
        ),
        "replayed ApplicationMessage ciphertext must be rejected"
    );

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
    let auth = PenAuthorityVerifier::new(&pen.state);

    // Spoof Alice's credential with Bob's signature key.
    let alice_cred = CommsCredential {
        group_id: pen.group_id,
        device_pubkey: pen.sk_alice.public_key(),
    };
    assert!(matches!(
        auth.verify_peer_authorized(
            &alice_cred,
            sk_bob.public_key().as_bytes(),
            &RoomScope::PenWide
        ),
        Err(CommsError::Unauthorized(_))
    ));

    // Rogue device not in Layer-0 cannot validate KeyPackage or create a room.
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let rogue = CommsMlsEngine::new(pen.group_id, sk_rogue);
    let rogue_kp = rogue.generate_key_package().unwrap();
    assert!(matches!(
        alice.validate_key_package(&rogue_kp, &RoomScope::PenWide, &auth),
        Err(CommsError::Unauthorized(_))
    ));
    let salt = [0x22; 32];
    assert!(matches!(
        rogue.create_room(pen.group_id.as_bytes(), &salt, RoomScope::PenWide, &auth),
        Err(CommsError::Unauthorized(_))
    ));

    // Sanity check real signer matches credential.
    let signer = Layer0DeviceSigner::new(pen.group_id, sk_bob);
    assert_eq!(signer.credential().device_pubkey, signer.device_pubkey());
}

#[test]
fn scenario3_cross_pen_replay_rejected() {
    let pen_a = new_test_pen(0x30);
    let pen_b = new_test_pen(0x40);
    let auth_a = PenAuthorityVerifier::new(&pen_a.state);
    let auth_b = PenAuthorityVerifier::new(&pen_b.state);
    let salt = [0x33; 32];
    let room_a = derive_mls_room_id(pen_a.group_id.as_bytes(), &salt, &RoomScope::PenWide).unwrap();
    let room_b = derive_mls_room_id(pen_b.group_id.as_bytes(), &salt, &RoomScope::PenWide).unwrap();
    assert_ne!(room_a, room_b);

    let alice_a = CommsMlsEngine::new(pen_a.group_id, pen_a.sk_alice.clone());
    let alice_b = CommsMlsEngine::new(pen_b.group_id, pen_b.sk_alice.clone());
    let mut grp_a = alice_a
        .create_room(
            pen_a.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            &auth_a,
        )
        .unwrap();
    let mut grp_b = alice_b
        .create_room(
            pen_b.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            &auth_b,
        )
        .unwrap();

    let msg = CommsMessage::new_text(200, "pen A secret".to_owned()).unwrap();
    let ct_a = alice_a.encrypt_message(&mut grp_a, &msg, &auth_a).unwrap();
    assert!(matches!(
        alice_b.process_incoming(&mut grp_b, &ct_a, &auth_b),
        Err(CommsError::Mls(_))
    ));

    let ctx_a = EnvelopeContext::for_pen(pen_a.group_id, &pen_a.gmk, 1);
    let ctx_b = EnvelopeContext::for_pen(pen_b.group_id, &pen_b.gmk, 1);
    let sealed_a = SealedEnvelope::seal(&ctx_a, &salt, &ct_a).unwrap();
    assert!(sealed_a.unseal(&ctx_b, &salt).is_err());
}

#[test]
fn scenario4_kick_and_subpen_removal_enforces_pcs() {
    // Part A: Pen-wide room (Alice, Bob, control member Dave).
    {
        let mut pen = new_test_pen(0x50);
        let sk_bob = Ed25519SecretKey::from_bytes([0x53; 32]);
        let sk_dave = Ed25519SecretKey::from_bytes([0x54; 32]);
        add_device(&mut pen, &sk_bob);
        add_device(&mut pen, &sk_dave);

        let salt = [0x55; 32];
        let scope = RoomScope::PenWide;
        let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
        let bob = CommsMlsEngine::new(pen.group_id, sk_bob.clone());
        let dave = CommsMlsEngine::new(pen.group_id, sk_dave);

        let (mut alice_grp, mut bob_grp, mut dave_grp) = {
            let auth = PenAuthorityVerifier::new(&pen.state);
            let mut ag = alice
                .create_room(pen.group_id.as_bytes(), &salt, scope.clone(), &auth)
                .unwrap();
            let add_b = alice
                .add_member(&mut ag, &bob.generate_key_package().unwrap(), &auth)
                .unwrap();
            let mut bg = bob
                .join_from_welcome(
                    &add_b.welcome_tls,
                    pen.group_id.as_bytes(),
                    &salt,
                    scope.clone(),
                    &auth,
                )
                .unwrap();
            let add_d = alice
                .add_member(&mut ag, &dave.generate_key_package().unwrap(), &auth)
                .unwrap();
            bob.process_incoming(&mut bg, &add_d.commit_tls, &auth)
                .unwrap();
            let dg = dave
                .join_from_welcome(
                    &add_d.welcome_tls,
                    pen.group_id.as_bytes(),
                    &salt,
                    scope,
                    &auth,
                )
                .unwrap();
            (ag, bg, dg)
        };

        let pre_removal_state = pen.state.clone();
        self_revoke(&mut pen, &sk_bob);

        let auth_after = PenAuthorityVerifier::new(&pen.state);
        let remove_commit = alice
            .remove_unauthorized_members(&mut alice_grp, &auth_after)
            .unwrap()
            .expect("should remove bob");
        assert_eq!(alice_grp.member_count(), 2);
        assert!(
            alice
                .remove_unauthorized_members(&mut alice_grp, &auth_after)
                .unwrap()
                .is_none()
        );

        // Authorized control member Dave processes the remove commit.
        match dave
            .process_incoming(&mut dave_grp, &remove_commit, &auth_after)
            .unwrap()
        {
            ProcessedCommsEvent::EpochAdvanced { removed, .. } => {
                assert_eq!(removed, vec![bob.credential()]);
            }
            other => panic!("expected Dave EpochAdvanced, got {other:?}"),
        }
        assert_eq!(dave_grp.member_count(), 2);

        // Bob processes his own remove commit under pre-removal authority.
        // Because Alice is not the pen owner (`is_scope_admin == false` for PenWide)
        // and Bob is still authorized in `pre_removal_state`, our policy gate
        // rejects the removal commit with Unauthorized before merging.
        let auth_pre = PenAuthorityVerifier::new(&pre_removal_state);
        assert!(
            matches!(
                bob.process_incoming(&mut bob_grp, &remove_commit, &auth_pre),
                Err(CommsError::Unauthorized(ref msg)) if msg.contains("non-admin")
            ),
            "pre-removal PenWide view must reject non-admin remove commit"
        );

        let secret_after =
            CommsMessage::new_text(300, "post-removal pen-wide secret".to_owned()).unwrap();
        let ct_after = alice
            .encrypt_message(&mut alice_grp, &secret_after, &auth_after)
            .unwrap();

        // Dave decrypts successfully (exact plaintext match).
        match dave
            .process_incoming(&mut dave_grp, &ct_after, &auth_after)
            .unwrap()
        {
            ProcessedCommsEvent::Message { sender, message } => {
                assert_eq!(sender, alice.credential());
                assert_eq!(message, secret_after);
            }
            other => panic!("expected Dave Message, got {other:?}"),
        }

        // Bob MUST fail MLS decryption cryptographically even with pre-removal authority.
        assert!(
            matches!(
                bob.process_incoming(&mut bob_grp, &ct_after, &auth_pre),
                Err(CommsError::Mls(_))
            ),
            "removed pen-wide member must fail MLS decryption cryptographically"
        );
    }

    // Part B: Sub-Pen room (Alice, Carol, control member Dave).
    {
        let mut pen = new_test_pen(0x58);
        let sk_carol = Ed25519SecretKey::from_bytes([0x5B; 32]);
        let sk_dave = Ed25519SecretKey::from_bytes([0x5C; 32]);
        add_device(&mut pen, &sk_carol);
        add_device(&mut pen, &sk_dave);
        let sp_id = SubPenId::from_bytes([0x77; 16]);
        let sk_alice_clone = pen.sk_alice.clone();
        add_subpen_with_members(&mut pen, sp_id, &[&sk_alice_clone, &sk_carol, &sk_dave]);

        let scope = RoomScope::SubPen(sp_id);
        let salt = [0x5D; 32];
        let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
        let carol = CommsMlsEngine::new(pen.group_id, sk_carol);
        let dave = CommsMlsEngine::new(pen.group_id, sk_dave);

        let (mut alice_grp, mut carol_grp, mut dave_grp) = {
            let auth = PenAuthorityVerifier::new(&pen.state);
            let mut ag = alice
                .create_room(pen.group_id.as_bytes(), &salt, scope.clone(), &auth)
                .unwrap();
            let add_c = alice
                .add_member(&mut ag, &carol.generate_key_package().unwrap(), &auth)
                .unwrap();
            let mut cg = carol
                .join_from_welcome(
                    &add_c.welcome_tls,
                    pen.group_id.as_bytes(),
                    &salt,
                    scope.clone(),
                    &auth,
                )
                .unwrap();
            let add_d = alice
                .add_member(&mut ag, &dave.generate_key_package().unwrap(), &auth)
                .unwrap();
            carol
                .process_incoming(&mut cg, &add_d.commit_tls, &auth)
                .unwrap();
            let dg = dave
                .join_from_welcome(
                    &add_d.welcome_tls,
                    pen.group_id.as_bytes(),
                    &salt,
                    scope,
                    &auth,
                )
                .unwrap();
            (ag, cg, dg)
        };

        let pre_removal_state = pen.state.clone();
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
                device_pubkey: carol.device_pubkey(),
            }),
        }
        .sign(&pen.sk_owner)
        .unwrap();
        pen.state.apply_entry(subpen_rm, None).unwrap();

        let auth_after = PenAuthorityVerifier::new(&pen.state);
        let remove_commit = alice
            .remove_unauthorized_members(&mut alice_grp, &auth_after)
            .unwrap()
            .expect("should remove carol");
        assert_eq!(alice_grp.member_count(), 2);
        assert!(
            alice
                .remove_unauthorized_members(&mut alice_grp, &auth_after)
                .unwrap()
                .is_none()
        );

        // Authorized control member Dave processes the remove commit.
        match dave
            .process_incoming(&mut dave_grp, &remove_commit, &auth_after)
            .unwrap()
        {
            ProcessedCommsEvent::EpochAdvanced { removed, .. } => {
                assert_eq!(removed, vec![carol.credential()]);
            }
            other => panic!("expected Dave EpochAdvanced, got {other:?}"),
        }
        assert_eq!(dave_grp.member_count(), 2);

        // Carol processes her own remove commit under pre-removal authority.
        let auth_pre = PenAuthorityVerifier::new(&pre_removal_state);
        match carol.process_incoming(&mut carol_grp, &remove_commit, &auth_pre) {
            Ok(ProcessedCommsEvent::EpochAdvanced { removed, .. }) => {
                assert_eq!(removed, vec![carol.credential()]);
            }
            Err(CommsError::Mls(_)) => {}
            other => panic!("unexpected result when removed Carol processed commit: {other:?}"),
        }

        let secret_after =
            CommsMessage::new_text(301, "post-removal subpen secret".to_owned()).unwrap();
        let ct_after = alice
            .encrypt_message(&mut alice_grp, &secret_after, &auth_after)
            .unwrap();

        // Dave decrypts successfully (exact plaintext match).
        match dave
            .process_incoming(&mut dave_grp, &ct_after, &auth_after)
            .unwrap()
        {
            ProcessedCommsEvent::Message { sender, message } => {
                assert_eq!(sender, alice.credential());
                assert_eq!(message, secret_after);
            }
            other => panic!("expected Dave Message, got {other:?}"),
        }

        // Carol MUST fail MLS decryption cryptographically even with pre-removal authority.
        assert!(
            matches!(
                carol.process_incoming(&mut carol_grp, &ct_after, &auth_pre),
                Err(CommsError::Mls(_))
            ),
            "removed Sub-Pen member must fail MLS decryption cryptographically"
        );
    }
}

#[test]
fn scenario5_delete_pen_fails_closed() {
    let mut pen = new_test_pen(0x60);
    let auth_before = PenAuthorityVerifier::new(&pen.state);
    let salt = [0x61; 32];
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let mut grp = alice
        .create_room(
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            &auth_before,
        )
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

    let auth_after = PenAuthorityVerifier::new(&pen.state);
    let msg = CommsMessage::new_text(400, "blocked".to_owned()).unwrap();
    assert!(matches!(
        alice.encrypt_message(&mut grp, &msg, &auth_after),
        Err(CommsError::PenNotActive)
    ));
    let other_engine = CommsMlsEngine::new(pen.group_id, pen.sk_alice);
    assert!(matches!(
        other_engine.create_room(
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            &auth_after
        ),
        Err(CommsError::PenNotActive)
    ));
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
    let bob_tag = derive_welcome_tag(&ctx, mailbox_id, &bob_pk);
    assert_ne!(bob_tag.as_bytes(), bob_pk.as_bytes());
    let out1 = mailbox
        .commit(CommitRequest {
            mailbox_id,
            expected_epoch: 0,
            envelope: short.clone(),
            welcomes: vec![RecipientWelcome {
                recipient_tag: bob_tag,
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
fn scenario7_encrypted_storage_roundtrip_rollback_and_tamper_rejection() {
    let pen = new_test_pen(0x80);
    let auth = PenAuthorityVerifier::new(&pen.state);
    let salt = [0x81; 32];
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let mut grp = alice
        .create_room(pen.group_id.as_bytes(), &salt, RoomScope::PenWide, &auth)
        .unwrap();
    assert_eq!(grp.last_generation(), 0);

    let (blob1, gen1) = alice.export_encrypted_storage(&mut grp).unwrap();
    assert_eq!(gen1, 1);
    assert_eq!(grp.last_generation(), 1);

    let msg = CommsMessage::new_text(500, "persisted".to_owned()).unwrap();
    let _ = alice.encrypt_message(&mut grp, &msg, &auth).unwrap();

    let (mut blob2, gen2) = alice.export_encrypted_storage(&mut grp).unwrap();
    assert_eq!(gen2, gen1 + 1);
    assert_eq!(grp.last_generation(), 2);

    // SF-1: import_encrypted_storage requires strictly newer generation (generation > min_generation).
    assert!(matches!(
        CommsMlsEngine::import_encrypted_storage(
            &pen.sk_alice,
            pen.group_id,
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            1,
            &auth,
            &blob1,
        ),
        Err(CommsError::Storage(ref m)) if m.contains("rollback")
    ));
    assert!(matches!(
        CommsMlsEngine::import_encrypted_storage(
            &pen.sk_alice,
            pen.group_id,
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            2,
            &auth,
            &blob2,
        ),
        Err(CommsError::Storage(ref m)) if m.contains("rollback")
    ));

    // Importing gen2 with min_generation = 1 succeeds.
    let (_imp, imp_grp, imp_gen) = CommsMlsEngine::import_encrypted_storage(
        &pen.sk_alice,
        pen.group_id,
        pen.group_id.as_bytes(),
        &salt,
        RoomScope::PenWide,
        1,
        &auth,
        &blob2,
    )
    .unwrap();
    assert_eq!(imp_gen, 2);
    assert_eq!(imp_grp.last_generation(), 2);

    // Explicit crash-restart reload requires expected_generation == 2.
    let (reloaded, restored_grp) = CommsMlsEngine::reload_current_encrypted_storage(
        &pen.sk_alice,
        pen.group_id,
        pen.group_id.as_bytes(),
        &salt,
        RoomScope::PenWide,
        2,
        &auth,
        &blob2,
    )
    .unwrap();
    assert_eq!(restored_grp.epoch(), grp.epoch());
    assert_eq!(restored_grp.last_generation(), 2);
    assert_eq!(reloaded.device_pubkey(), alice.device_pubkey());

    // Tampered header generation must fail AEAD authentication.
    let mut tampered_gen = blob2.clone();
    tampered_gen[2..10].copy_from_slice(&99u64.to_be_bytes());
    assert!(matches!(
        CommsMlsEngine::import_encrypted_storage(
            &pen.sk_alice,
            pen.group_id,
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            0,
            &auth,
            &tampered_gen,
        ),
        Err(CommsError::Storage(_))
    ));

    // Importing under a different RoomScope must fail closed.
    let other_scope = RoomScope::SubPen(SubPenId::from_bytes([0x82; 16]));
    assert!(matches!(
        CommsMlsEngine::import_encrypted_storage(
            &pen.sk_alice,
            pen.group_id,
            pen.group_id.as_bytes(),
            &salt,
            other_scope,
            0,
            &auth,
            &blob2,
        ),
        Err(CommsError::Storage(_))
    ));

    // Tampered ciphertext must fail closed.
    let last = blob2.len() - 1;
    blob2[last] ^= 0x01;
    assert!(matches!(
        CommsMlsEngine::import_encrypted_storage(
            &pen.sk_alice,
            pen.group_id,
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            0,
            &auth,
            &blob2,
        ),
        Err(CommsError::Storage(_))
    ));
}

#[test]
fn scenario7b_subpen_storage_cannot_be_imported_as_penwide() {
    let mut pen = new_test_pen(0x88);
    let sk_bob = Ed25519SecretKey::from_bytes([0x8C; 32]);
    add_device(&mut pen, &sk_bob);
    let sp_id = SubPenId::from_bytes([0x89; 16]);
    let other_sp_id = SubPenId::from_bytes([0x8A; 16]);
    let sk_alice_clone = pen.sk_alice.clone();
    add_subpen_with_members(&mut pen, sp_id, &[&sk_alice_clone]);

    let auth = PenAuthorityVerifier::new(&pen.state);
    let salt = [0x8B; 32];
    let scope = RoomScope::SubPen(sp_id);
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let mut grp = alice
        .create_room(pen.group_id.as_bytes(), &salt, scope.clone(), &auth)
        .unwrap();

    let (blob, gen1) = alice.export_encrypted_storage(&mut grp).unwrap();
    assert_eq!(gen1, 1);
    assert!(matches!(
        CommsMlsEngine::import_encrypted_storage(
            &pen.sk_alice,
            pen.group_id,
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            0,
            &auth,
            &blob,
        ),
        Err(CommsError::Storage(_))
    ));
    assert!(matches!(
        CommsMlsEngine::reload_current_encrypted_storage(
            &pen.sk_alice,
            pen.group_id,
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            1,
            &auth,
            &blob,
        ),
        Err(CommsError::Storage(_))
    ));
    assert!(matches!(
        CommsMlsEngine::import_encrypted_storage(
            &pen.sk_alice,
            pen.group_id,
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::SubPen(other_sp_id),
            0,
            &auth,
            &blob,
        ),
        Err(CommsError::Storage(_))
    ));
    let (_reloaded, restored) = CommsMlsEngine::reload_current_encrypted_storage(
        &pen.sk_alice,
        pen.group_id,
        pen.group_id.as_bytes(),
        &salt,
        scope.clone(),
        1,
        &auth,
        &blob,
    )
    .unwrap();
    assert_eq!(*restored.scope(), scope);
    assert_eq!(restored.last_generation(), 1);

    // SF-2: A PenWide Welcome cannot be joined as a SubPen room.
    let penwide_salt = [0x8D; 32];
    let alice_pw = CommsMlsEngine::new(pen.group_id, pen.sk_alice);
    let bob_pw = CommsMlsEngine::new(pen.group_id, sk_bob);
    let mut pw_grp = alice_pw
        .create_room(
            pen.group_id.as_bytes(),
            &penwide_salt,
            RoomScope::PenWide,
            &auth,
        )
        .unwrap();
    let add_bob = alice_pw
        .add_member(&mut pw_grp, &bob_pw.generate_key_package().unwrap(), &auth)
        .unwrap();
    assert!(matches!(
        bob_pw.join_from_welcome(
            &add_bob.welcome_tls,
            pen.group_id.as_bytes(),
            &penwide_salt,
            RoomScope::SubPen(sp_id),
            &auth,
        ),
        Err(CommsError::Mls(_) | CommsError::Unauthorized(_))
    ));
}

#[test]
fn scenario8_sanitizer_escapes_visibly_and_message_rejects_controls() {
    let long_tail = "x".repeat(4000);
    let dirty = format!(
        "\x1b[31mred\x1b[0m\x1b]52;c;evil\x07\x1bPignored\x1b\\\u{202E}bidi\t{}\r\nend",
        long_tail
    );
    let clean = sanitize_comms_text(&dirty);
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\x07'));
    assert!(!clean.contains('\u{202E}'));
    assert!(!clean.contains('\r'));
    assert!(clean.starts_with(
        "\\u{1b}[31mred\\u{1b}[0m\\u{1b}]52;c;evil\\u{7}\\u{1b}Pignored\\u{1b}\\\\\\u{202e}bidi    "
    ));
    assert!(clean.contains(&long_tail));
    assert!(clean.ends_with("\nend"));

    // Control characters (except \n and \t) must be rejected by validate_message_text.
    for bad in [
        "\x1b[31mhi",
        "bell\x07",
        "cr\ronly",
        "c1\u{9b}ctrl",
        "nul\0byte",
    ] {
        assert!(matches!(
            CommsMessage::new_text(1, bad.to_owned()),
            Err(CommsError::InvalidMessage(_))
        ));
    }
    assert!(CommsMessage::new_text(1, "line1\n\tline2".to_owned()).is_ok());
}

#[test]
fn s1_encrypt_and_add_fail_closed_with_revoked_member_until_removed() {
    let mut pen = new_test_pen(0x90);
    let sk_bob = Ed25519SecretKey::from_bytes([0x93; 32]);
    let sk_carol = Ed25519SecretKey::from_bytes([0x94; 32]);
    add_device(&mut pen, &sk_bob);
    add_device(&mut pen, &sk_carol);

    let salt = [0x95; 32];
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let bob = CommsMlsEngine::new(pen.group_id, sk_bob.clone());
    let carol = CommsMlsEngine::new(pen.group_id, sk_carol);

    let mut alice_grp = {
        let auth = PenAuthorityVerifier::new(&pen.state);
        let mut ag = alice
            .create_room(pen.group_id.as_bytes(), &salt, RoomScope::PenWide, &auth)
            .unwrap();
        let _ = alice
            .add_member(&mut ag, &bob.generate_key_package().unwrap(), &auth)
            .unwrap();
        ag
    };

    self_revoke(&mut pen, &sk_bob);
    let auth_after = PenAuthorityVerifier::new(&pen.state);
    let msg = CommsMessage::new_text(900, "must not encrypt to revoked bob".to_owned()).unwrap();
    assert!(matches!(
        alice.encrypt_message(&mut alice_grp, &msg, &auth_after),
        Err(CommsError::Unauthorized(_))
    ));
    let carol_kp = carol.generate_key_package().unwrap();
    assert!(matches!(
        alice.add_member(&mut alice_grp, &carol_kp, &auth_after),
        Err(CommsError::Unauthorized(_))
    ));

    // After removing revoked Bob, both encrypt_message and add_member succeed.
    assert!(
        alice
            .remove_unauthorized_members(&mut alice_grp, &auth_after)
            .unwrap()
            .is_some()
    );
    assert!(
        alice
            .encrypt_message(&mut alice_grp, &msg, &auth_after)
            .is_ok()
    );
    assert!(
        alice
            .add_member(&mut alice_grp, &carol_kp, &auth_after)
            .is_ok()
    );
}

#[test]
fn s2_remove_authorization_enforced_for_non_admin_and_admin() {
    let mut pen = new_test_pen(0xA0);
    let sk_bob = Ed25519SecretKey::from_bytes([0xA3; 32]);
    let sk_carol = Ed25519SecretKey::from_bytes([0xA4; 32]);
    add_device(&mut pen, &sk_bob);
    add_device(&mut pen, &sk_carol);
    let sp_id = SubPenId::from_bytes([0xA5; 16]);
    let sk_alice_clone = pen.sk_alice.clone();
    // Alice is Sub-Pen admin; Bob and Carol are ordinary Sub-Pen members.
    add_subpen_with_members(&mut pen, sp_id, &[&sk_alice_clone, &sk_bob, &sk_carol]);

    let scope = RoomScope::SubPen(sp_id);
    let salt = [0xA6; 32];
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let bob_provider = raw_provider();
    let bob_signer = Layer0DeviceSigner::new(pen.group_id, sk_bob);
    let carol_provider = raw_provider();
    let carol_signer = Layer0DeviceSigner::new(pen.group_id, sk_carol.clone());

    let auth = PenAuthorityVerifier::new(&pen.state);
    let mut alice_grp = alice
        .create_room(pen.group_id.as_bytes(), &salt, scope.clone(), &auth)
        .unwrap();
    let bob_kp = raw_key_package(&bob_provider, &bob_signer);
    let add_bob = alice
        .add_member(
            &mut alice_grp,
            &bob_kp.tls_serialize_detached().unwrap(),
            &auth,
        )
        .unwrap();
    let mut bob_raw = join_raw_group(&bob_provider, &add_bob.welcome_tls);

    let carol_kp = raw_key_package(&carol_provider, &carol_signer);
    let add_carol = alice
        .add_member(
            &mut alice_grp,
            &carol_kp.tls_serialize_detached().unwrap(),
            &auth,
        )
        .unwrap();
    let bob_commit_in = MlsMessageIn::tls_deserialize_exact(&add_carol.commit_tls).unwrap();
    let bob_proc = bob_raw
        .process_message(
            &bob_provider,
            bob_commit_in.try_into_protocol_message().unwrap(),
        )
        .unwrap();
    if let openmls::prelude::ProcessedMessageContent::StagedCommitMessage(sc) =
        bob_proc.into_content()
    {
        bob_raw.merge_staged_commit(&bob_provider, *sc).unwrap();
    }
    let _carol_raw = join_raw_group(&carol_provider, &add_carol.welcome_tls);

    let carol_leaf = alice_grp
        .members()
        .unwrap()
        .into_iter()
        .find(|(_, c)| c.device_pubkey == carol_signer.device_pubkey())
        .map(|(idx, _)| idx)
        .unwrap();

    // Non-admin Bob proposing Remove of authorized Carol is rejected.
    let (rm_prop, _) = bob_raw
        .propose_remove_member(&bob_provider, &bob_signer, carol_leaf)
        .unwrap();
    assert!(matches!(
        alice.process_incoming(
            &mut alice_grp,
            &rm_prop.tls_serialize_detached().unwrap(),
            &auth
        ),
        Err(CommsError::Unauthorized(_))
    ));
    bob_raw
        .clear_pending_proposals(bob_provider.storage())
        .unwrap();

    // Non-admin Bob committing Remove of authorized Carol is rejected.
    let rm_commit_bundle = bob_raw
        .commit_builder()
        .consume_proposal_store(false)
        .propose_removals([carol_leaf])
        .load_psks(bob_provider.storage())
        .unwrap()
        .build(
            bob_provider.rand(),
            bob_provider.crypto(),
            &bob_signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&bob_provider)
        .unwrap();
    let rm_commit_bytes = rm_commit_bundle
        .into_commit()
        .tls_serialize_detached()
        .unwrap();
    assert!(matches!(
        alice.process_incoming(&mut alice_grp, &rm_commit_bytes, &auth),
        Err(CommsError::Unauthorized(_))
    ));
    bob_raw
        .clear_pending_commit(bob_provider.storage())
        .unwrap();

    // Build a second room where Bob (CommsMlsEngine) receives a Remove commit from
    // Sub-Pen admin Alice (raw MlsGroup) for authorized Carol -> accepted!
    let salt_2 = [0xA7; 32];
    let room_id_2 = derive_mls_room_id(pen.group_id.as_bytes(), &salt_2, &scope).unwrap();
    let admin_provider = raw_provider();
    let admin_signer = Layer0DeviceSigner::new(pen.group_id, pen.sk_alice.clone());
    let bob_eng = CommsMlsEngine::new(pen.group_id, Ed25519SecretKey::from_bytes([0xA3; 32]));
    let carol_eng = CommsMlsEngine::new(pen.group_id, sk_carol.clone());

    let create_cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(COMMS_CIPHERSUITE)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let mut admin_raw = MlsGroup::new_with_group_id(
        &admin_provider,
        &admin_signer,
        &create_cfg,
        openmls::group::GroupId::from_slice(room_id_2.as_bytes()),
        admin_signer.credential_with_key(),
    )
    .unwrap();
    let bob_kp_tls = bob_eng.generate_key_package().unwrap();
    let (bob_kp_valid, _) = bob_eng
        .validate_key_package(&bob_kp_tls, &scope, &auth)
        .unwrap();
    let (_, bob_welcome, _) = admin_raw
        .add_members(&admin_provider, &admin_signer, &[bob_kp_valid])
        .unwrap();
    admin_raw.merge_pending_commit(&admin_provider).unwrap();
    let mut bob_grp2 = bob_eng
        .join_from_welcome(
            &bob_welcome.tls_serialize_detached().unwrap(),
            pen.group_id.as_bytes(),
            &salt_2,
            scope.clone(),
            &auth,
        )
        .unwrap();

    let carol_kp_tls = carol_eng.generate_key_package().unwrap();
    let (carol_kp_valid, _) = bob_eng
        .validate_key_package(&carol_kp_tls, &scope, &auth)
        .unwrap();
    let (add_c_commit, _, _) = admin_raw
        .add_members(&admin_provider, &admin_signer, &[carol_kp_valid])
        .unwrap();
    admin_raw.merge_pending_commit(&admin_provider).unwrap();
    bob_eng
        .process_incoming(
            &mut bob_grp2,
            &add_c_commit.tls_serialize_detached().unwrap(),
            &auth,
        )
        .unwrap();

    let carol_leaf2 = bob_grp2
        .members()
        .unwrap()
        .into_iter()
        .find(|(_, c)| c.device_pubkey == carol_eng.device_pubkey())
        .map(|(idx, _)| idx)
        .unwrap();

    // Admin Alice removes authorized Carol -> accepted by Bob!
    let admin_rm = admin_raw
        .commit_builder()
        .consume_proposal_store(false)
        .propose_removals([carol_leaf2])
        .load_psks(admin_provider.storage())
        .unwrap()
        .build(
            admin_provider.rand(),
            admin_provider.crypto(),
            &admin_signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&admin_provider)
        .unwrap();
    let admin_rm_bytes = admin_rm.into_commit().tls_serialize_detached().unwrap();
    match bob_eng
        .process_incoming(&mut bob_grp2, &admin_rm_bytes, &auth)
        .unwrap()
    {
        ProcessedCommsEvent::EpochAdvanced { removed, .. } => {
            assert_eq!(removed, vec![carol_eng.credential()]);
        }
        other => panic!("expected EpochAdvanced, got {other:?}"),
    }

    // Ordinary member Bob CAN remove a revoked peer (Carol revoked in Layer-0).
    self_revoke(&mut pen, &sk_carol);
    let auth_revoked = PenAuthorityVerifier::new(&pen.state);
    let bob_rm_revoked = bob_raw
        .commit_builder()
        .consume_proposal_store(false)
        .propose_removals([carol_leaf])
        .load_psks(bob_provider.storage())
        .unwrap()
        .build(
            bob_provider.rand(),
            bob_provider.crypto(),
            &bob_signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&bob_provider)
        .unwrap();
    let bob_rm_revoked_bytes = bob_rm_revoked
        .into_commit()
        .tls_serialize_detached()
        .unwrap();
    match alice
        .process_incoming(&mut alice_grp, &bob_rm_revoked_bytes, &auth_revoked)
        .unwrap()
    {
        ProcessedCommsEvent::EpochAdvanced { removed, .. } => {
            assert_eq!(removed, vec![carol_signer.credential()]);
        }
        other => panic!("expected EpochAdvanced, got {other:?}"),
    }
}

#[test]
fn s3_dm_participant_binding_and_storage_isolation() {
    let mut pen = new_test_pen(0xB0);
    let sk_alice2 = Ed25519SecretKey::from_bytes([0xB3; 32]);
    let sk_bob = Ed25519SecretKey::from_bytes([0xB4; 32]);
    let sk_carol = Ed25519SecretKey::from_bytes([0xB5; 32]);
    add_device(&mut pen, &sk_alice2);
    add_device(&mut pen, &sk_bob);
    add_device(&mut pen, &sk_carol);

    let mut dir = DirectorySnapshot {
        pen_name: "DM Pen".to_owned(),
        pen_slug: "dmpen".to_owned(),
        ..Default::default()
    };
    dir.members.insert(
        pen.sk_alice.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-1".to_owned(),
        },
    );
    dir.members.insert(
        sk_alice2.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-2".to_owned(),
        },
    );
    dir.members.insert(
        sk_bob.public_key(),
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "bob-1".to_owned(),
        },
    );
    dir.members.insert(
        sk_carol.public_key(),
        MemberProfile {
            handle: "carol".to_owned(),
            device_name: "carol-1".to_owned(),
        },
    );

    let signed_dir = SignedDirectorySnapshot::sign(
        &pen.sk_owner,
        pen.group_id,
        pen.state.owner_epoch(),
        pen.state.gmk_epoch(),
        1,
        &pen.gmk,
        &dir,
    )
    .unwrap();
    let verified_dir =
        VerifiedDirectory::verify_and_decrypt(&signed_dir, &pen.state, &pen.gmk, 1).unwrap();

    // SF-3: self-DM must fail with InvalidTarget.
    assert!(matches!(
        RoomScope::direct_message("alice", "alice"),
        Err(CommsError::InvalidTarget(_))
    ));

    let dm_ab = RoomScope::direct_message("bob", "alice").unwrap();
    let dm_ac = RoomScope::direct_message("alice", "carol").unwrap();
    let salt = [0xB6; 32];

    let alice1 = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let alice2 = CommsMlsEngine::new(pen.group_id, sk_alice2);
    let bob = CommsMlsEngine::new(pen.group_id, sk_bob);
    let carol = CommsMlsEngine::new(pen.group_id, sk_carol);

    // Missing directory fails closed with Unauthorized.
    let no_dir_auth = PenAuthorityVerifier::new(&pen.state);
    assert!(matches!(
        alice1.create_room(pen.group_id.as_bytes(), &salt, dm_ab.clone(), &no_dir_auth),
        Err(CommsError::Unauthorized(_))
    ));

    // With directory: 2 devices of alice + 1 device of bob allowed; carol rejected.
    let auth = PenAuthorityVerifier::with_directory(&pen.state, &verified_dir);
    let mut grp = alice1
        .create_room(pen.group_id.as_bytes(), &salt, dm_ab, &auth)
        .unwrap();
    alice1
        .add_member(&mut grp, &alice2.generate_key_package().unwrap(), &auth)
        .unwrap();
    alice1
        .add_member(&mut grp, &bob.generate_key_package().unwrap(), &auth)
        .unwrap();
    assert_eq!(grp.member_count(), 3);

    assert!(matches!(
        alice1.add_member(&mut grp, &carol.generate_key_package().unwrap(), &auth),
        Err(CommsError::Unauthorized(_))
    ));

    // DM scope encoding binds handles into encrypted storage AAD and room_id derivation.
    let (blob, _gen) = alice1.export_encrypted_storage(&mut grp).unwrap();
    assert!(matches!(
        CommsMlsEngine::import_encrypted_storage(
            &pen.sk_alice,
            pen.group_id,
            pen.group_id.as_bytes(),
            &salt,
            dm_ac,
            0,
            &auth,
            &blob,
        ),
        Err(CommsError::Storage(_))
    ));
}

#[test]
fn s4_one_room_per_engine_enforced() {
    let mut pen = new_test_pen(0xC0);
    let sk_bob = Ed25519SecretKey::from_bytes([0xC3; 32]);
    add_device(&mut pen, &sk_bob);
    let auth = PenAuthorityVerifier::new(&pen.state);

    let salt_a = [0xC4; 32];
    let salt_b = [0xC5; 32];

    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let bob = CommsMlsEngine::new(pen.group_id, sk_bob);
    let mut grp_a = alice
        .create_room(pen.group_id.as_bytes(), &salt_a, RoomScope::PenWide, &auth)
        .unwrap();

    // Second create_room on same engine fails closed.
    assert!(matches!(
        alice.create_room(pen.group_id.as_bytes(), &salt_b, RoomScope::PenWide, &auth),
        Err(CommsError::Storage(_))
    ));

    // Pre-generate a second KeyPackage before Bob joins room_a so we can test
    // that joining room_b fails closed even with a pre-existing Welcome.
    let bob_kp_a = bob.generate_key_package().unwrap();
    let bob_kp_b = bob.generate_key_package().unwrap();

    let add_bob = alice.add_member(&mut grp_a, &bob_kp_a, &auth).unwrap();
    let _bob_grp = bob
        .join_from_welcome(
            &add_bob.welcome_tls,
            pen.group_id.as_bytes(),
            &salt_a,
            RoomScope::PenWide,
            &auth,
        )
        .unwrap();

    // Second create_room, generate_key_package, or join_from_welcome on joined engine fails closed.
    assert!(matches!(
        bob.create_room(pen.group_id.as_bytes(), &salt_b, RoomScope::PenWide, &auth),
        Err(CommsError::Storage(_))
    ));
    assert!(matches!(
        bob.generate_key_package(),
        Err(CommsError::Storage(_))
    ));
    let other_alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice);
    let mut other_grp = other_alice
        .create_room(pen.group_id.as_bytes(), &salt_b, RoomScope::PenWide, &auth)
        .unwrap();
    let add_bob_b = other_alice
        .add_member(&mut other_grp, &bob_kp_b, &auth)
        .unwrap();
    assert!(matches!(
        bob.join_from_welcome(
            &add_bob_b.welcome_tls,
            pen.group_id.as_bytes(),
            &salt_b,
            RoomScope::PenWide,
            &auth,
        ),
        Err(CommsError::Storage(_))
    ));
}

#[test]
fn s9_remote_commit_adding_non_member_or_revoked_device_rejected() {
    let mut pen = new_test_pen(0xD0);
    let sk_bob = Ed25519SecretKey::from_bytes([0xD3; 32]);
    let sk_revoked = Ed25519SecretKey::from_bytes([0xD4; 32]);
    let sk_rogue = Ed25519SecretKey::from_bytes([0xD5; 32]);
    add_device(&mut pen, &sk_bob);
    add_device(&mut pen, &sk_revoked);

    let salt = [0xD6; 32];
    let alice = CommsMlsEngine::new(pen.group_id, pen.sk_alice.clone());
    let bob_provider = raw_provider();
    let bob_signer = Layer0DeviceSigner::new(pen.group_id, sk_bob);
    let rogue_provider = raw_provider();
    let rogue_signer = Layer0DeviceSigner::new(pen.group_id, sk_rogue);
    let revoked_provider = raw_provider();
    let revoked_signer = Layer0DeviceSigner::new(pen.group_id, sk_revoked.clone());

    let auth_before = PenAuthorityVerifier::new(&pen.state);
    let mut alice_grp = alice
        .create_room(
            pen.group_id.as_bytes(),
            &salt,
            RoomScope::PenWide,
            &auth_before,
        )
        .unwrap();
    let bob_kp = raw_key_package(&bob_provider, &bob_signer);
    let add_bob = alice
        .add_member(
            &mut alice_grp,
            &bob_kp.tls_serialize_detached().unwrap(),
            &auth_before,
        )
        .unwrap();
    let mut bob_raw = join_raw_group(&bob_provider, &add_bob.welcome_tls);

    // 1. Remote commit adding non-member rogue device is rejected with Unauthorized.
    let rogue_kp = raw_key_package(&rogue_provider, &rogue_signer);
    let rogue_commit = bob_raw
        .commit_builder()
        .consume_proposal_store(false)
        .propose_adds([rogue_kp])
        .load_psks(bob_provider.storage())
        .unwrap()
        .build(
            bob_provider.rand(),
            bob_provider.crypto(),
            &bob_signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&bob_provider)
        .unwrap();
    let rogue_commit_bytes = rogue_commit.into_commit().tls_serialize_detached().unwrap();
    assert!(matches!(
        alice.process_incoming(&mut alice_grp, &rogue_commit_bytes, &auth_before),
        Err(CommsError::Unauthorized(_))
    ));
    bob_raw
        .clear_pending_commit(bob_provider.storage())
        .unwrap();

    // 2. Remote commit adding a previously-authorized device that is now revoked is rejected.
    let revoked_kp = raw_key_package(&revoked_provider, &revoked_signer);
    self_revoke(&mut pen, &sk_revoked);
    let auth_after = PenAuthorityVerifier::new(&pen.state);
    let revoked_commit = bob_raw
        .commit_builder()
        .consume_proposal_store(false)
        .propose_adds([revoked_kp])
        .load_psks(bob_provider.storage())
        .unwrap()
        .build(
            bob_provider.rand(),
            bob_provider.crypto(),
            &bob_signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&bob_provider)
        .unwrap();
    let revoked_commit_bytes = revoked_commit
        .into_commit()
        .tls_serialize_detached()
        .unwrap();
    assert!(matches!(
        alice.process_incoming(&mut alice_grp, &revoked_commit_bytes, &auth_after),
        Err(CommsError::Unauthorized(_))
    ));
}

#[test]
fn s9_welcome_with_group_context_extension_or_psk_rejected() {
    let mut pen = new_test_pen(0xE0);
    let sk_bob = Ed25519SecretKey::from_bytes([0xE3; 32]);
    add_device(&mut pen, &sk_bob);
    let auth = PenAuthorityVerifier::new(&pen.state);

    let salt_ext = [0xE4; 32];
    let salt_psk = [0xE5; 32];
    let room_ext =
        derive_mls_room_id(pen.group_id.as_bytes(), &salt_ext, &RoomScope::PenWide).unwrap();
    let room_psk =
        derive_mls_room_id(pen.group_id.as_bytes(), &salt_psk, &RoomScope::PenWide).unwrap();

    let alice_provider = raw_provider();
    let alice_signer = Layer0DeviceSigner::new(pen.group_id, pen.sk_alice.clone());
    let bob = CommsMlsEngine::new(pen.group_id, sk_bob.clone());

    // 1. Welcome carrying an unexpected GroupContext extension (ExternalSenders) is rejected.
    let ext = Extension::ExternalSenders(vec![ExternalSender::new(
        alice_signer.credential_with_key().signature_key.clone(),
        alice_signer.credential_with_key().credential.clone(),
    )]);
    let exts = Extensions::<GroupContext>::single(ext).unwrap();
    let ext_cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(COMMS_CIPHERSUITE)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .with_group_context_extensions(exts)
        .build();
    let mut ext_group = MlsGroup::new_with_group_id(
        &alice_provider,
        &alice_signer,
        &ext_cfg,
        openmls::group::GroupId::from_slice(room_ext.as_bytes()),
        alice_signer.credential_with_key(),
    )
    .unwrap();
    let bob_kp_ext_tls = bob.generate_key_package().unwrap();
    let (bob_kp_ext, _) = bob
        .validate_key_package(&bob_kp_ext_tls, &RoomScope::PenWide, &auth)
        .unwrap();
    let (_, welcome_ext, _) = ext_group
        .add_members(&alice_provider, &alice_signer, &[bob_kp_ext])
        .unwrap();
    assert!(matches!(
        bob.join_from_welcome(
            &welcome_ext.tls_serialize_detached().unwrap(),
            pen.group_id.as_bytes(),
            &salt_ext,
            RoomScope::PenWide,
            &auth,
        ),
        Err(CommsError::Mls(ref msg)) if msg == "MLS GroupContext extensions are forbidden"
    ));

    // 2. Welcome carrying an unseeded pre-shared key (PSK) is rejected.
    let bob_psk_eng = CommsMlsEngine::new(pen.group_id, sk_bob);
    let psk_provider = raw_provider();
    let psk_cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(COMMS_CIPHERSUITE)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let mut psk_group = MlsGroup::new_with_group_id(
        &psk_provider,
        &alice_signer,
        &psk_cfg,
        openmls::group::GroupId::from_slice(room_psk.as_bytes()),
        alice_signer.credential_with_key(),
    )
    .unwrap();
    let psk_id = PreSharedKeyId::external(b"hogman-forbidden-psk".to_vec(), vec![0x11; 32]);
    psk_id.store(&psk_provider, &[0xAA; 32]).unwrap();
    psk_group
        .propose_pre_shared_key(&psk_provider, &alice_signer, psk_id)
        .unwrap();
    let bob_kp_psk_tls = bob_psk_eng.generate_key_package().unwrap();
    let (bob_kp_psk, _) = bob_psk_eng
        .validate_key_package(&bob_kp_psk_tls, &RoomScope::PenWide, &auth)
        .unwrap();
    let bundle_psk = psk_group
        .commit_builder()
        .consume_proposal_store(true)
        .propose_adds([bob_kp_psk])
        .load_psks(psk_provider.storage())
        .unwrap()
        .build(
            psk_provider.rand(),
            psk_provider.crypto(),
            &alice_signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&psk_provider)
        .unwrap();
    let (_, welcome_psk_opt, _) = bundle_psk.into_messages();
    let welcome_psk = welcome_psk_opt.expect("add+psk commit emits Welcome");
    assert!(matches!(
        bob_psk_eng.join_from_welcome(
            &welcome_psk.tls_serialize_detached().unwrap(),
            pen.group_id.as_bytes(),
            &salt_psk,
            RoomScope::PenWide,
            &auth,
        ),
        Err(CommsError::Mls(ref msg)) if msg == "process MLS Welcome failed"
    ));
}

#[test]
fn s9_malformed_and_oversized_wire_frames_rejected() {
    // Valid round-trip sanity check.
    let frame = CommsWireFrame::Ack { msg_id: [0x42; 16] };
    let encoded = encode_wire_frame(&frame).unwrap();
    assert_eq!(decode_wire_frame(&encoded).unwrap(), frame);

    // Truncated length prefix and truncated body.
    assert!(matches!(
        decode_wire_frame(&[0, 1]),
        Err(CommsError::InvalidMessage(_))
    ));
    assert!(matches!(
        decode_wire_frame(&encoded[..encoded.len() - 1]),
        Err(CommsError::InvalidMessage(_))
    ));

    // Trailing byte.
    let mut trailing = encoded.clone();
    trailing.push(0x00);
    assert!(matches!(
        decode_wire_frame(&trailing),
        Err(CommsError::InvalidMessage(_))
    ));

    // Oversized frame (>128 KiB).
    let oversized = vec![0u8; MAX_WIRE_FRAME_BYTES + 1];
    assert!(matches!(
        decode_wire_frame(&oversized),
        Err(CommsError::InvalidMessage(_))
    ));

    // Malformed CBOR body (fails canonical CBOR decoding).
    let mut bad_cbor = Vec::new();
    bad_cbor.extend_from_slice(&3u32.to_be_bytes());
    bad_cbor.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
    assert!(matches!(
        decode_wire_frame(&bad_cbor),
        Err(CommsError::Dag(_))
    ));

    // Bad protocol version inside CommsMessage.
    let bad_msg = CommsMessage {
        version: COMMS_PROTOCOL_VERSION + 1,
        msg_id: [0x01; 16],
        sent_at_unix: 100,
        body: CommsMessageBody::Text("hi".to_owned()),
    };
    let bad_msg_bytes = hogman_dag::cbor::encode_canonical(&bad_msg).unwrap();
    assert!(matches!(
        CommsMessage::decode_canonical(&bad_msg_bytes),
        Err(CommsError::InvalidMessage(_))
    ));
}
