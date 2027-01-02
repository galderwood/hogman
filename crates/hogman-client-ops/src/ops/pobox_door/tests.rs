use std::sync::{Arc, Mutex};
use std::time::Duration;

use hogman_dag::pobox::{
    DeviceAddBody, KnockPayload, MailBody, MailScope, SignedMailPayload, compute_door_drop_id,
    compute_door_sas, open_door_drop, parse_door_key, seal_door_drop, seal_owner_mail,
    verify_door_payload_bytes,
};
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, EntryHash, GeneratedRecoveryBundle, Gmk, LogOp,
    MemberProfile, PROTOCOL_VERSION, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg,
    compute_owner_ek_hash, encrypt_directory, sign_device_pop, sign_genesis_freshness_attestation,
    sign_pen_slug_binding, wrap_gmk,
};
use tempfile_like::TestDir;
use url::Url;

pub(crate) use hogman_test_support::pobox_door_mock::{MockState, spawn_mock_registry};

use crate::ops::membership::format_device_fingerprint;
use crate::ops::store_device_hybrid_kem;
use crate::state::load_door_secret;

use super::*;
use crate::ops::{store_owner_kem_keypair, store_owner_secret_key, store_pen_gmk};
use hogman_test_support::{InMemoryHotKeychain, InMemoryOwnerVault};

mod tempfile_like {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    pub struct TestDir(PathBuf);

    impl TestDir {
        pub fn new(prefix: &str) -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hogman-pobox-door-{prefix}-{}-{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        pub fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

struct PenFixture {
    _owner_dir: TestDir,
    owner_store: ClientStore,
    owner_hot: InMemoryHotKeychain,
    owner_vault: InMemoryOwnerVault,
    sk_owner: Ed25519SecretKey,
    owner_kp: HybridKemKeyPair,
    sk_member: Ed25519SecretKey,
    sk_recovery: Ed25519SecretKey,
    pk_recovery: hogman_dag::Ed25519PublicKey,
    ek_recovery: HybridKemPublicKey,
    group_id: GroupId,
    gmk: Gmk,
    registry_url: Url,
    mock: Arc<Mutex<MockState>>,
    _server: tokio::task::JoinHandle<()>,
}

async fn setup_pen_fixture() -> PenFixture {
    let owner_dir = TestDir::new("owner");
    let mut owner_store = ClientStore::open(owner_dir.path().to_path_buf()).unwrap();
    let owner_hot = InMemoryHotKeychain::new();
    let owner_vault = InMemoryOwnerVault::new();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let owner_kp = HybridKemKeyPair::generate().unwrap();
    let owner_ek = owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let gmk = Gmk::generate().unwrap();

    let owner_master_seed = load_or_init_master_seed(&owner_hot).unwrap();
    let sk_owner_dev = derive_pen_transport_key(&owner_master_seed, &group_id);
    let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
    let owner_dev_ek = owner_dev_kem.public_key().unwrap();
    let owner_dev_pop = sign_device_pop(&sk_owner_dev, &group_id, &owner_dev_ek).unwrap();
    let owner_wrap = wrap_gmk(
        &gmk,
        &owner_dev_ek,
        &group_id,
        1,
        1,
        &sk_owner_dev.public_key(),
    )
    .unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();

    let mut dir_snap = DirectorySnapshot {
        pen_name: "farm".to_owned(),
        pen_slug: "farm".to_owned(),
        owner_ek: Some(owner_ek),
        allowed_relay_urls: vec!["https://relay.example".to_owned()],
        pen_slug_binding: Some(sign_pen_slug_binding(&sk_owner, group_id, 1, "farm").unwrap()),
        ..Default::default()
    };
    dir_snap.members.insert(
        sk_owner_dev.public_key(),
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "owner-box".to_owned(),
            member_id: None,
        },
    );
    let enc_dir =
        encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir_snap).unwrap();

    let genesis_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(owner_wrap.wrap_alg),
        op: LogOp::Genesis(Box::new(hogman_dag::GenesisOp {
            pk_owner: sk_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: sk_owner_dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: owner_dev_ek,
            initial_device_pop: owner_dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: owner_wrap,
            recovery_wrap: rec_wrap,
            key_commit: hogman_dag::compute_key_commit(&group_id, 1, 1, &gmk),
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: Some(owner_ek_hash),
        })),
    }
    .sign(&sk_owner)
    .unwrap();

    let mut state = AuthorityState::from_genesis(genesis_entry.clone()).unwrap();

    // Add an active member device (`alice` / `alice-laptop`).
    let sk_member = Ed25519SecretKey::generate().unwrap();
    let member_kem = HybridKemKeyPair::generate().unwrap();
    let member_ek = member_kem.public_key().unwrap();
    let member_pop = sign_device_pop(&sk_member, &group_id, &member_ek).unwrap();
    let member_wrap = wrap_gmk(&gmk, &member_ek, &group_id, 1, 1, &sk_member.public_key()).unwrap();
    let add_member = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(member_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: sk_member.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: member_ek,
            device_pop: member_pop,
            is_host: false,
            device_wrap: member_wrap,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(add_member.clone(), None).unwrap();
    dir_snap.members.insert(
        sk_member.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
            member_id: None,
        },
    );

    let signed_dir =
        SignedDirectorySnapshot::sign(&sk_owner, group_id, 1, 1, 1, &gmk, &dir_snap).unwrap();
    let mock = Arc::new(Mutex::new(MockState {
        entries: vec![(1, genesis_entry), (2, add_member)],
        directory_cbor: Some(signed_dir.to_canonical_cbor().unwrap()),
        ..Default::default()
    }));
    let (registry_url, server) = spawn_mock_registry(Arc::clone(&mock)).await;

    let mut rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "farm".to_owned(),
        crate::dev_guard::DEFAULT_PEN_APEX.to_owned(),
        sk_owner_dev.public_key(),
        sk_owner.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        1,
        state.head_seq(),
        state.head_hash(),
        registry_url.clone(),
        vec![Url::parse("https://relay.example").unwrap()],
        Some(dir_snap),
    );
    rec.owner_signed_relay_urls = vec![Url::parse("https://relay.example").unwrap()];
    rec.directory_seq = 1;
    rec.record_verified_authority_head(&state);
    owner_store.upsert_pen(rec).unwrap();
    owner_store.save_pen_authority_log(&state).unwrap();
    store_owner_secret_key(&owner_vault, group_id, &sk_owner).unwrap();
    store_owner_kem_keypair(&owner_vault, group_id, &owner_kp).unwrap();
    store_pen_gmk(&owner_hot, group_id, &gmk).unwrap();
    store_device_hybrid_kem(&owner_hot, group_id, &owner_dev_kem).unwrap();

    PenFixture {
        _owner_dir: owner_dir,
        owner_store,
        owner_hot,
        owner_vault,
        sk_owner,
        owner_kp,
        sk_member,
        sk_recovery: rec_bundle.sk_recovery,
        pk_recovery: rec_bundle.pk_recovery,
        ek_recovery: rec_bundle.ek_recovery,
        group_id,
        gmk,
        registry_url,
        mock,
        _server: server,
    }
}

#[test]
fn verify_typed_sas_accepts_canonical_and_rejects_malformed() {
    assert!(verify_typed_sas("123-456", "123-456"));
    assert!(verify_typed_sas("123-456", "123456"));
    assert!(verify_typed_sas("123-456", "  123-456\n"));
    assert!(!verify_typed_sas("123-456", "123-457"));
    assert!(!verify_typed_sas("123-456", ""));
    assert!(!verify_typed_sas("123-456", "12345"));
    assert!(!verify_typed_sas("123-456", "1234567"));
    assert!(!verify_typed_sas("123-456", "123 456"));
    assert!(!verify_typed_sas("123-456", "12-3456"));
    assert!(!verify_typed_sas("123-456", "123-456x"));
    assert!(!verify_typed_sas("invalid", "123456"));
}

#[test]
fn open_parse_seal_open_round_trip_binds_door_secret() {
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let sk_dev = Ed25519SecretKey::generate().unwrap();
    let group_id = GroupId::generate().unwrap();
    let door_kp = HybridKemKeyPair::generate().unwrap();
    let dev_kp = HybridKemKeyPair::generate().unwrap();
    let door_secret = DoorSecret::generate().unwrap();
    let wrong_secret = DoorSecret::from_bytes([0xfe; POBOX_ID_LEN]);
    let now = unix_now_secs();

    let mut door = DoorOpenPayload {
        version: POBOX_VERSION,
        door_id: random_bytes().unwrap(),
        group_id,
        genesis_hash: EntryHash([0x42; 32]),
        owner_epoch: 1,
        pk_owner: sk_owner.public_key(),
        genesis_pk_owner: None,
        owner_ek_hash: None,
        pen_slug: "myfarm".to_owned(),
        pen_apex: crate::dev_guard::DEFAULT_PEN_APEX.to_owned(),
        relay_urls: vec!["https://relay.example".to_owned()],
        door_kind: DoorKind::JoinPen,
        opener_pubkey: sk_owner.public_key(),
        door_ek: door_kp.public_key().unwrap(),
        opened_at_unix: now,
        expires_at_unix: now + 600,
        max_drops: 10,
        sig: Ed25519Signature([0u8; 64]),
    };
    door.sign(&sk_owner).unwrap();
    let door_cbor = door.to_canonical_cbor().unwrap();
    let key_str = door.format_door_key(&door_secret).unwrap();

    let (parsed_id, parsed_pin, parsed_secret) = parse_door_key(&key_str).unwrap();
    assert_eq!(parsed_id, door.door_id);
    assert_eq!(parsed_secret, door_secret);
    let verified_door = verify_door_payload_bytes(&door_cbor, &parsed_id, &parsed_pin).unwrap();

    let dev_ek = dev_kp.public_key().unwrap();
    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: parsed_id,
        group_id,
        opener_pubkey: verified_door.opener_pubkey,
        pk_device: sk_dev.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev_ek.clone(),
        device_pop: sign_device_pop(&sk_dev, &group_id, &dev_ek).unwrap(),
        handle: "bob".to_owned(),
        device_name: "bob-phone".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock.sign(&sk_dev).unwrap();

    let sealed = seal_door_drop(&verified_door, &parsed_secret, &knock).unwrap();
    let opened = open_door_drop(&verified_door, &door_secret, &door_kp, &sealed).unwrap();
    assert_eq!(opened.pk_device, sk_dev.public_key());
    assert_eq!(opened.handle, "bob");
    assert!(open_door_drop(&verified_door, &wrong_secret, &door_kp, &sealed).is_err());
}

#[tokio::test]
async fn approve_pobox_join_drop_enforces_sas_and_server_confirmation() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let opened = open_pobox_door(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        "farm",
        600,
        Some(10),
        false,
        true,
    )
    .await
    .unwrap();

    let joiner_dir = TestDir::new("joiner-server");
    let mut joiner_store = ClientStore::open(joiner_dir.path().to_path_buf()).unwrap();
    let joiner_kc = InMemoryHotKeychain::new();
    let knocked = submit_pobox_knock(
        &mut joiner_store,
        &joiner_kc,
        &client,
        &opened.door_key,
        "bob",
        "bob-srv",
        true,
        true,
    )
    .await
    .unwrap();
    assert!(knocked.wants_host);

    let batch = fetch_and_verify_door_drops(&fx.owner_hot, &client, &fx.sk_owner, &opened.door_id)
        .await
        .unwrap();
    assert_eq!(batch.drops.len(), 1);
    let drop = &batch.drops[0];

    // Unconfirmed SAS rejected
    assert!(
        approve_pobox_join_drop(
            &mut fx.owner_store,
            &fx.owner_hot,
            &fx.owner_vault,
            &client,
            &fx.sk_owner,
            drop,
            false,
            false,
            None,
            false,
            None,
            false,
        )
        .await
        .is_err()
    );

    // Confirmed SAS with default-on hosting (client_only=false) succeeds without SERVER ceremony
    // and issues an auto CertGrant stamped with CERT_GRANT_NO_EXPIRY_UNIX!
    let approved = approve_pobox_join_drop(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        drop,
        true,
        false,
        None,
        false,
        None,
        true,
    )
    .await
    .unwrap();
    assert!(approved.is_host);
    let grant_id = approved
        .auto_cert_grant_id
        .expect("host join approval must issue auto CertGrant");
    assert_eq!(
        approved.auto_cert_expires_at_unix,
        Some(hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX),
        "M7: host join approval must stamp CERT_GRANT_NO_EXPIRY_UNIX"
    );
    let persisted_state = fx
        .owner_store
        .load_pen_authority_log_readonly(&fx.group_id)
        .unwrap()
        .expect("persisted authority log must exist");
    let persisted_grant = persisted_state
        .active_grants()
        .get(&grant_id)
        .expect("issued CertGrant must be persisted in Layer-0 AuthorityState");
    assert_eq!(
        persisted_grant.expires_at_unix,
        hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX,
        "M7: persisted Layer-0 CertGrant must carry CERT_GRANT_NO_EXPIRY_UNIX"
    );
}

#[tokio::test]
async fn forward_device_add_rejects_wants_host_and_keeps_door_open_on_send_failure() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

    let door_kp = HybridKemKeyPair::generate().unwrap();
    let door_id: [u8; POBOX_ID_LEN] = random_bytes().unwrap();
    let door_secret = DoorSecret::generate().unwrap();
    let now = unix_now_secs();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();

    let mut door = DoorOpenPayload {
        version: POBOX_VERSION,
        door_id,
        group_id: fx.group_id,
        genesis_hash: fx.owner_store.get_pen(&fx.group_id).unwrap().genesis_hash,
        owner_epoch: 1,
        pk_owner: fx.sk_owner.public_key(),
        genesis_pk_owner: None,
        owner_ek_hash: Some(owner_ek_hash),
        pen_slug: "farm".to_owned(),
        pen_apex: crate::dev_guard::DEFAULT_PEN_APEX.to_owned(),
        relay_urls: vec!["https://relay.example".to_owned()],
        door_kind: DoorKind::AddOwnDevice,
        opener_pubkey: fx.sk_member.public_key(),
        door_ek: door_kp.public_key().unwrap(),
        opened_at_unix: now,
        expires_at_unix: now + 600,
        max_drops: 10,
        sig: Ed25519Signature([0u8; 64]),
    };
    door.sign(&fx.sk_member).unwrap();
    let door_cbor = door.to_canonical_cbor().unwrap();

    let member_dir = TestDir::new("member");
    let mut member_store = ClientStore::open(member_dir.path().to_path_buf()).unwrap();
    let member_kc = InMemoryHotKeychain::new();
    let mut member_rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();
    member_rec.device_pubkey = fx.sk_member.public_key();
    member_store.upsert_pen(member_rec).unwrap();
    member_store
        .save_pen_authority_log(
            &fx.owner_store
                .load_pen_authority_log(&fx.group_id)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
    store_pen_gmk(&member_kc, fx.group_id, &fx.gmk).unwrap();
    save_door_secret(
        &member_store,
        &member_kc,
        &StoredDoorSecret {
            door_id,
            group_id: fx.group_id,
            door_dk: encode_hybrid_kem_keypair(&door_kp).unwrap().to_vec(),
            door_secret,
            expires_at_unix: now + 600,
            door_open_payload_cbor: door_cbor.clone(),
        },
    )
    .unwrap();

    let new_dev_sk = Ed25519SecretKey::generate().unwrap();
    let new_dev_kp = HybridKemKeyPair::generate().unwrap();
    let new_dev_ek = new_dev_kp.public_key().unwrap();
    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id,
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: new_dev_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: new_dev_ek.clone(),
        device_pop: sign_device_pop(&new_dev_sk, &fx.group_id, &new_dev_ek).unwrap(),
        handle: "alice".to_owned(),
        device_name: "alice-tablet".to_owned(),
        wants_host: true,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock.sign(&new_dev_sk).unwrap();
    let sas = compute_door_sas(&door, &door_cbor, &knock).unwrap();

    let bad_drop = VerifiedPoboxDrop {
        drop_id: [0u8; 32],
        door_id,
        door_kind: DoorKind::AddOwnDevice,
        group_id: fx.group_id,
        pen_slug: "farm".to_owned(),
        pen_apex: crate::dev_guard::DEFAULT_PEN_APEX.to_owned(),
        door_open_payload_cbor: door_cbor.clone(),
        door: door.clone(),
        knock: knock.clone(),
        sas: sas.clone(),
        fingerprint: format_device_fingerprint(&knock.pk_device),
    };
    assert!(
        forward_device_add_to_owner(
            &mut member_store,
            &member_kc,
            &client,
            &fx.sk_member,
            &bad_drop,
            true,
        )
        .await
        .is_err()
    );

    // Valid AddOwnDevice knock, but pobox_send_owner fails -> door MUST NOT close.
    knock.wants_host = false;
    knock.sign(&new_dev_sk).unwrap();
    let good_sas = compute_door_sas(&door, &door_cbor, &knock).unwrap();
    let good_drop = VerifiedPoboxDrop {
        knock,
        sas: good_sas,
        ..bad_drop
    };
    fx.mock.lock().unwrap().fail_send_owner = true;
    assert!(
        forward_device_add_to_owner(
            &mut member_store,
            &member_kc,
            &client,
            &fx.sk_member,
            &good_drop,
            true,
        )
        .await
        .is_err()
    );
    assert!(fx.mock.lock().unwrap().close_calls.is_empty());
    assert!(load_door_secret(&member_kc, &door_id).unwrap().is_some());
}

#[tokio::test]
async fn approve_pobox_owner_requests_uses_directory_handle_and_backfills_before_ack() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let now = unix_now_secs();

    // Case 1: New device with spoofed knock.handle = "eviladmin" -> must become "alice"!
    let dev1_sk = Ed25519SecretKey::generate().unwrap();
    let dev1_kp = HybridKemKeyPair::generate().unwrap();
    let dev1_ek = dev1_kp.public_key().unwrap();
    let mut knock1 = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x11; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: dev1_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev1_ek.clone(),
        device_pop: sign_device_pop(&dev1_sk, &fx.group_id, &dev1_ek).unwrap(),
        handle: "eviladmin".to_owned(),
        device_name: "alice-phone".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock1.sign(&dev1_sk).unwrap();
    let mut mail1 = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: [0xa1; POBOX_ID_LEN],
        sent_at_unix: now,
        sender_pubkey: fx.sk_member.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: knock1,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    mail1.sign(&fx.sk_member).unwrap();
    let env1 = seal_owner_mail(&owner_ek, &owner_ek_hash, &mail1).unwrap();
    fx.mock.lock().unwrap().owner_envelopes.push(env1);

    let (actions, invalid) = approve_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &fx.group_id,
        true,
    )
    .await
    .unwrap();
    assert_eq!(invalid, 0);
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        OwnerRequestAction::ApprovedAndAcked(approved) => {
            assert_eq!(approved.handle, "alice");
            assert!(
                approved.is_host,
                "default-on desktop hosting enables is_host=true when pen members_can_host=true"
            );
            assert_eq!(approved.device_name, "alice-phone");
        }
        other => panic!("expected ApprovedAndAcked, got {other:?}"),
    }

    // Case 2: Crash-recovery backfill — already in Layer-0, missing from directory.
    let dev2_sk = Ed25519SecretKey::generate().unwrap();
    let dev2_kp = HybridKemKeyPair::generate().unwrap();
    let dev2_ek = dev2_kp.public_key().unwrap();
    let dev2_pop = sign_device_pop(&dev2_sk, &fx.group_id, &dev2_ek).unwrap();
    let dev2_wrap = wrap_gmk(&fx.gmk, &dev2_ek, &fx.group_id, 1, 1, &dev2_sk.public_key()).unwrap();
    let mut st_now = fx
        .owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    let add2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st_now.head_seq() + 1,
        prev_hash: st_now.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(dev2_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: dev2_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: dev2_ek.clone(),
            device_pop: dev2_pop,
            is_host: false,
            device_wrap: dev2_wrap,
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    st_now.apply_entry(add2.clone(), None).unwrap();
    fx.mock.lock().unwrap().entries.push((add2.body.seq, add2));
    fx.mock.lock().unwrap().event_log.clear();
    fx.mock.lock().unwrap().put_dir_before_ack = false;

    let mut knock2 = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x22; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: dev2_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev2_ek,
        device_pop: dev2_pop,
        handle: "spoofed".to_owned(),
        device_name: "alice-mini".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock2.sign(&dev2_sk).unwrap();
    let mut mail2 = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: [0xb2; POBOX_ID_LEN],
        sent_at_unix: now,
        sender_pubkey: fx.sk_member.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: knock2,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    mail2.sign(&fx.sk_member).unwrap();
    let env2 = seal_owner_mail(&owner_ek, &owner_ek_hash, &mail2).unwrap();
    fx.mock.lock().unwrap().owner_envelopes.push(env2);

    let (actions2, _) = approve_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &fx.group_id,
        false,
    )
    .await
    .unwrap();
    assert_eq!(actions2.len(), 1);
    assert!(matches!(
        &actions2[0],
        OwnerRequestAction::BackfilledDirectoryAndAcked { handle, device_name, .. }
            if handle == "alice" && device_name == "alice-mini"
    ));
    assert!(fx.mock.lock().unwrap().put_dir_before_ack);
}

#[tokio::test]
async fn poll_knock_pickup_throttles_door_get_and_returns_approved() {
    let fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let sk_dev = Ed25519SecretKey::generate().unwrap();
    let door_id = [0x55; POBOX_ID_LEN];
    {
        let mut st = fx.mock.lock().unwrap();
        st.doors
            .insert(hex::encode(door_id), (vec![0u8; 4], Vec::new()));
        st.probe_calls = 0;
        st.door_get_calls = 0;
        st.approve_after_probes = Some(20);
    }

    let clock = Arc::new(Mutex::new(tokio::time::Instant::now()));
    let clock_now = Arc::clone(&clock);
    let clock_sleep = Arc::clone(&clock);
    let outcome = super::knock::poll_knock_pickup_with_clock(
        &client,
        &sk_dev,
        &fx.group_id,
        &door_id,
        Duration::from_millis(800),
        Duration::from_millis(10),
        Duration::from_millis(150),
        move || *clock_now.lock().unwrap(),
        move |d| {
            *clock_sleep.lock().unwrap() += d;
            std::future::ready(())
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome, KnockWaitOutcome::Approved);

    let st = fx.mock.lock().unwrap();
    assert_eq!(st.probe_calls, 20);
    assert!(
        st.door_get_calls <= 2,
        "expected <= 2 door GET requests during 20-tick wait, got {}",
        st.door_get_calls
    );
}

#[tokio::test]
async fn poll_knock_pickup_close_race_returns_approved_on_periodic_and_deadline_rechecks() {
    // (a) Periodic recheck close-race: probe_pen_exists returns None, then owner commits
    //     AddDevice + closes door right before pobox_get_door_payload returns None ->
    //     poll_knock_pickup_with_clock runs final probe_pen_exists and returns Approved.
    {
        let fx = setup_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let door_id = [0x61; POBOX_ID_LEN];
        {
            let mut st = fx.mock.lock().unwrap();
            st.doors
                .insert(hex::encode(door_id), (vec![0u8; 4], Vec::new()));
            st.probe_calls = 0;
            st.door_get_calls = 0;
            st.approve_after_probes = Some(usize::MAX);
            st.approve_and_close_on_door_get = true;
        }

        let clock = Arc::new(Mutex::new(tokio::time::Instant::now()));
        let clock_now = Arc::clone(&clock);
        let clock_sleep = Arc::clone(&clock);
        let outcome = super::knock::poll_knock_pickup_with_clock(
            &client,
            &sk_dev,
            &fx.group_id,
            &door_id,
            Duration::from_millis(500),
            Duration::from_millis(20),
            Duration::from_millis(60),
            move || *clock_now.lock().unwrap(),
            move |d| {
                *clock_sleep.lock().unwrap() += d;
                std::future::ready(())
            },
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            KnockWaitOutcome::Approved,
            "periodic door-close race must re-probe and return Approved, not DoorClosedOrExpired"
        );
        let st = fx.mock.lock().unwrap();
        assert_eq!(st.door_get_calls, 1);
        assert!(
            st.probe_calls >= 2,
            "expected initial probe(s) plus final recheck probe, got {}",
            st.probe_calls
        );
    }

    // (b1) Deadline timeout race: probe_pen_exists returns None on final tick at now >= deadline,
    //      door is still open, and approval lands right before timeout exit -> final probe returns Approved.
    {
        let fx = setup_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let door_id = [0x62; POBOX_ID_LEN];
        {
            let mut st = fx.mock.lock().unwrap();
            st.doors
                .insert(hex::encode(door_id), (vec![0u8; 4], Vec::new()));
            st.probe_calls = 0;
            st.door_get_calls = 0;
            // Ticks at t=0, 10, 20, 30 -> 4 loop-top probes return None; then final deadline recheck is probe #5 -> Approved!
            st.approve_after_probes = Some(5);
            st.approve_and_close_on_door_get = false;
        }

        let clock = Arc::new(Mutex::new(tokio::time::Instant::now()));
        let clock_now = Arc::clone(&clock);
        let clock_sleep = Arc::clone(&clock);
        let outcome = super::knock::poll_knock_pickup_with_clock(
            &client,
            &sk_dev,
            &fx.group_id,
            &door_id,
            Duration::from_millis(30),
            Duration::from_millis(10),
            Duration::from_millis(500),
            move || *clock_now.lock().unwrap(),
            move |d| {
                *clock_sleep.lock().unwrap() += d;
                std::future::ready(())
            },
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            KnockWaitOutcome::Approved,
            "deadline timeout race must re-probe and return Approved, not TimedOut"
        );
        let st = fx.mock.lock().unwrap();
        assert_eq!(st.probe_calls, 5);
        assert_eq!(st.door_get_calls, 1);
    }

    // (b2) Deadline door-close race: at now >= deadline, pobox_get_door_payload returns None
    //      right after owner approved & closed -> final probe returns Approved.
    {
        let fx = setup_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let door_id = [0x63; POBOX_ID_LEN];
        {
            let mut st = fx.mock.lock().unwrap();
            st.doors
                .insert(hex::encode(door_id), (vec![0u8; 4], Vec::new()));
            st.probe_calls = 0;
            st.door_get_calls = 0;
            st.approve_after_probes = Some(usize::MAX);
            st.approve_and_close_on_door_get = true;
        }

        let clock = Arc::new(Mutex::new(tokio::time::Instant::now()));
        let clock_now = Arc::clone(&clock);
        let clock_sleep = Arc::clone(&clock);
        let outcome = super::knock::poll_knock_pickup_with_clock(
            &client,
            &sk_dev,
            &fx.group_id,
            &door_id,
            Duration::from_millis(30),
            Duration::from_millis(10),
            Duration::from_millis(500),
            move || *clock_now.lock().unwrap(),
            move |d| {
                *clock_sleep.lock().unwrap() += d;
                std::future::ready(())
            },
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            KnockWaitOutcome::Approved,
            "deadline door-close race must re-probe and return Approved, not DoorClosedOrExpired"
        );
        let st = fx.mock.lock().unwrap();
        assert_eq!(st.door_get_calls, 1);
        assert_eq!(st.probe_calls, 5);
    }

    // (c) Door genuinely closed with no approval -> returns DoorClosedOrExpired after final recheck.
    {
        let fx = setup_pen_fixture().await;
        let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let door_id = [0x64; POBOX_ID_LEN];
        {
            let mut st = fx.mock.lock().unwrap();
            st.doors.clear();
            st.probe_calls = 0;
            st.door_get_calls = 0;
            st.approve_after_probes = Some(usize::MAX);
            st.approve_and_close_on_door_get = false;
        }

        let clock = Arc::new(Mutex::new(tokio::time::Instant::now()));
        let clock_now = Arc::clone(&clock);
        let clock_sleep = Arc::clone(&clock);
        let outcome = super::knock::poll_knock_pickup_with_clock(
            &client,
            &sk_dev,
            &fx.group_id,
            &door_id,
            Duration::from_millis(500),
            Duration::from_millis(20),
            Duration::from_millis(60),
            move || *clock_now.lock().unwrap(),
            move |d| {
                *clock_sleep.lock().unwrap() += d;
                std::future::ready(())
            },
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            KnockWaitOutcome::DoorClosedOrExpired,
            "genuinely closed door without approval must return DoorClosedOrExpired"
        );
        let st = fx.mock.lock().unwrap();
        assert_eq!(st.door_get_calls, 1);
        // 4 ticks (t=0,20,40,60) + 1 final recheck probe = 5 probes.
        assert_eq!(st.probe_calls, 5);
    }
}

#[tokio::test]
async fn knock_against_closed_or_consumed_door_returns_loud_error() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();
    let opened = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        600,
        Some(1),
        false,
    )
    .await
    .unwrap();
    // Close the door before knocking.
    let closed = close_pobox_door(
        &mut fx.owner_store,
        &fx.owner_hot,
        &client,
        &fx.sk_owner,
        &fx.group_id,
        &opened.door_id,
    )
    .await
    .unwrap();
    assert!(closed);

    let err = fetch_and_verify_door_for_knock(&client, &opened.door_key)
        .await
        .expect_err("knock against closed door must fail loudly");
    let msg = err.to_string();
    assert!(
        msg.contains("closed") && msg.contains("already used") && msg.contains("single-use"),
        "expected loud closed/used-key error, got: {msg}"
    );
}

#[tokio::test]
async fn list_pobox_owner_requests_acks_invalid_envelope() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let now = unix_now_secs();

    // Construct an owner-lane DeviceAddRequest from an unknown/non-member sender.
    let rogue_sk = Ed25519SecretKey::generate().unwrap();
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let dev_kp = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kp.public_key().unwrap();
    let mut bad_knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x33; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: rogue_sk.public_key(),
        pk_device: dev_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev_ek.clone(),
        device_pop: sign_device_pop(&dev_sk, &fx.group_id, &dev_ek).unwrap(),
        handle: "alice".to_owned(),
        device_name: "alice-bad-srv".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    bad_knock.sign(&dev_sk).unwrap();
    let bad_msg_id = [0xc9; POBOX_ID_LEN];
    let mut bad_mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: bad_msg_id,
        sent_at_unix: now,
        sender_pubkey: rogue_sk.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: bad_knock,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    bad_mail.sign(&rogue_sk).unwrap();
    let env = seal_owner_mail(&owner_ek, &owner_ek_hash, &bad_mail).unwrap();
    fx.mock.lock().unwrap().owner_envelopes.push(env);

    let batch = list_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &fx.group_id,
    )
    .await
    .unwrap();
    assert_eq!(batch.invalid_count, 1);
    assert!(batch.requests.is_empty());

    let st = fx.mock.lock().unwrap();
    assert!(st.acked_owner_ids.contains(&bad_msg_id));
    assert!(st.owner_envelopes.is_empty());
}

#[tokio::test]
async fn list_pobox_owner_requests_skips_ack_on_freshness_error_but_acks_rogue() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let now = unix_now_secs();

    // Envelope 1: valid member sender, but sent_at_unix = now + 300 (fails freshness).
    let dev1_sk = Ed25519SecretKey::generate().unwrap();
    let dev1_kp = HybridKemKeyPair::generate().unwrap();
    let dev1_ek = dev1_kp.public_key().unwrap();
    let mut future_knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x44; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: dev1_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev1_ek.clone(),
        device_pop: sign_device_pop(&dev1_sk, &fx.group_id, &dev1_ek).unwrap(),
        handle: "alice".to_owned(),
        device_name: "alice-future".to_owned(),
        wants_host: false,
        sent_at_unix: now + 300,
        sig: Ed25519Signature([0u8; 64]),
    };
    future_knock.sign(&dev1_sk).unwrap();
    let future_msg_id = [0xd1; POBOX_ID_LEN];
    let mut future_mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: future_msg_id,
        sent_at_unix: now + 300,
        sender_pubkey: fx.sk_member.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: future_knock,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    future_mail.sign(&fx.sk_member).unwrap();
    let future_env = seal_owner_mail(&owner_ek, &owner_ek_hash, &future_mail).unwrap();

    // Envelope 2: unauthorized/rogue sender (must still be acked).
    let rogue_sk = Ed25519SecretKey::generate().unwrap();
    let dev2_sk = Ed25519SecretKey::generate().unwrap();
    let dev2_kp = HybridKemKeyPair::generate().unwrap();
    let dev2_ek = dev2_kp.public_key().unwrap();
    let mut rogue_knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x45; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: rogue_sk.public_key(),
        pk_device: dev2_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev2_ek.clone(),
        device_pop: sign_device_pop(&dev2_sk, &fx.group_id, &dev2_ek).unwrap(),
        handle: "alice".to_owned(),
        device_name: "alice-rogue".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    rogue_knock.sign(&dev2_sk).unwrap();
    let rogue_msg_id = [0xd2; POBOX_ID_LEN];
    let mut rogue_mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: rogue_msg_id,
        sent_at_unix: now,
        sender_pubkey: rogue_sk.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: rogue_knock,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    rogue_mail.sign(&rogue_sk).unwrap();
    let rogue_env = seal_owner_mail(&owner_ek, &owner_ek_hash, &rogue_mail).unwrap();

    {
        let mut st = fx.mock.lock().unwrap();
        st.owner_envelopes.push(future_env);
        st.owner_envelopes.push(rogue_env);
    }

    let batch = list_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &fx.group_id,
    )
    .await
    .unwrap();
    assert_eq!(batch.invalid_count, 2);
    assert!(batch.requests.is_empty());

    let st = fx.mock.lock().unwrap();
    assert!(!st.acked_owner_ids.contains(&future_msg_id));
    assert!(st.acked_owner_ids.contains(&rogue_msg_id));
    assert_eq!(st.owner_envelopes.len(), 1);
    assert_eq!(st.owner_envelopes[0].msg_id, future_msg_id);
}

#[tokio::test]
async fn backfill_join_drop_directory_refuses_collisions_and_allows_distinct_handle() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_device_pubkey = fx.owner_store.get_pen(&fx.group_id).unwrap().device_pubkey;

    // Add a new device to Layer-0 without adding it to the directory snapshot.
    let missing_sk = Ed25519SecretKey::generate().unwrap();
    let missing_kp = HybridKemKeyPair::generate().unwrap();
    let missing_ek = missing_kp.public_key().unwrap();
    let missing_pop = sign_device_pop(&missing_sk, &fx.group_id, &missing_ek).unwrap();
    let missing_wrap = wrap_gmk(
        &fx.gmk,
        &missing_ek,
        &fx.group_id,
        1,
        1,
        &missing_sk.public_key(),
    )
    .unwrap();
    let mut state = fx
        .owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    let add_missing = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(missing_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: missing_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: missing_ek,
            device_pop: missing_pop,
            is_host: false,
            device_wrap: missing_wrap,
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    state.apply_entry(add_missing.clone(), None).unwrap();
    fx.owner_store.save_pen_authority_log(&state).unwrap();
    fx.mock
        .lock()
        .unwrap()
        .entries
        .push((add_missing.body.seq, add_missing));

    let mut hydrated = load_or_hydrate_directory(
        &fx.owner_store,
        &fx.owner_hot,
        &state,
        Some(&client),
        &fx.sk_owner,
    )
    .await
    .unwrap();

    // Owner handle collision refused.
    let owner_err = backfill_join_drop_directory_if_missing(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &state,
        &mut hydrated,
        &owner_device_pubkey,
        &missing_sk.public_key(),
        "owner".to_owned(),
        "spoof-owner".to_owned(),
        false,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        owner_err.to_string().contains("collides with the owner"),
        "unexpected error: {owner_err}"
    );

    // Active member handle collision refused.
    let member_err = backfill_join_drop_directory_if_missing(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &state,
        &mut hydrated,
        &owner_device_pubkey,
        &missing_sk.public_key(),
        "alice".to_owned(),
        "spoof-alice".to_owned(),
        false,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        member_err.to_string().contains("already taken"),
        "unexpected error: {member_err}"
    );
    assert!(
        !hydrated
            .snapshot
            .members
            .contains_key(&missing_sk.public_key())
    );

    // Distinct non-colliding handle succeeds.
    let dir_seq = backfill_join_drop_directory_if_missing(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &state,
        &mut hydrated,
        &owner_device_pubkey,
        &missing_sk.public_key(),
        "charlie".to_owned(),
        "charlie-phone".to_owned(),
        false,
        None,
    )
    .await
    .unwrap();
    assert!(dir_seq.is_some());
    let inserted = hydrated
        .snapshot
        .members
        .get(&missing_sk.public_key())
        .unwrap();
    assert_eq!(inserted.handle, "charlie");
    assert_eq!(inserted.device_name, "charlie-phone");
}

#[tokio::test]
async fn streaming_door_enrolls_more_than_max_drops_and_acks_invalid_drops() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

    // Open a JoinPen door with pending buffer cap = 2.
    let opened = open_pobox_door(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        "farm",
        600,
        Some(2),
        false,
        true,
    )
    .await
    .unwrap();
    let door_hex = hex::encode(opened.door_id);

    // Empty ack slice is a clean no-op.
    assert_eq!(
        ack_pobox_door_drops(&client, &fx.sk_owner, &fx.group_id, &opened.door_id, &[])
            .await
            .unwrap(),
        0
    );

    // 1. Fill buffer with 2 knocks (`bob`, `carol`).
    let j1_dir = TestDir::new("stream-j1");
    let mut j1_store = ClientStore::open(j1_dir.path().to_path_buf()).unwrap();
    let j1_kc = InMemoryHotKeychain::new();
    let k1 = submit_pobox_knock(
        &mut j1_store,
        &j1_kc,
        &client,
        &opened.door_key,
        "bob",
        "bob-box",
        false,
        true,
    )
    .await
    .unwrap();

    let j2_dir = TestDir::new("stream-j2");
    let mut j2_store = ClientStore::open(j2_dir.path().to_path_buf()).unwrap();
    let j2_kc = InMemoryHotKeychain::new();
    let k2 = submit_pobox_knock(
        &mut j2_store,
        &j2_kc,
        &client,
        &opened.door_key,
        "carol",
        "carol-box",
        false,
        true,
    )
    .await
    .unwrap();

    // 2. While pending buffer is full (2/2), a 3rd knock (`dave`) MUST fail with uniform 404.
    let j3_dir = TestDir::new("stream-j3");
    let mut j3_store = ClientStore::open(j3_dir.path().to_path_buf()).unwrap();
    let j3_kc = InMemoryHotKeychain::new();
    assert!(
        submit_pobox_knock(
            &mut j3_store,
            &j3_kc,
            &client,
            &opened.door_key,
            "dave",
            "dave-box",
            false,
            true,
        )
        .await
        .is_err(),
        "3rd knock while 2/2 pending buffer is full must be rejected"
    );

    // 3. Approve `bob` (`close_door_after = false`) -> commits Layer-0 + directory, then acks
    //    `bob`'s drop_id to free 1 buffer slot!
    fx.mock.lock().unwrap().event_log.clear();
    let batch1 = fetch_and_verify_door_drops(&fx.owner_hot, &client, &fx.sk_owner, &opened.door_id)
        .await
        .unwrap();
    assert_eq!(batch1.door_kind, DoorKind::JoinPen);
    assert_eq!(batch1.drops.len(), 2);
    assert!(batch1.invalid_drop_ids.is_empty());
    let bob_drop = batch1
        .drops
        .iter()
        .find(|d| d.knock.pk_device == k1.device_pubkey)
        .unwrap()
        .clone();
    approve_pobox_join_drop(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &bob_drop,
        true,
        false,
        None,
        false,
        None,
        false,
    )
    .await
    .unwrap();
    {
        let st = fx.mock.lock().unwrap();
        let append_idx = st
            .event_log
            .iter()
            .position(|e| *e == "append_entry")
            .unwrap();
        let dir_idx = st
            .event_log
            .iter()
            .position(|e| *e == "put_directory")
            .unwrap();
        let ack_idx = st
            .event_log
            .iter()
            .position(|e| *e == "ack_door_drops")
            .unwrap();
        assert!(
            append_idx < dir_idx && dir_idx < ack_idx,
            "door drop ack must run strictly AFTER AddDevice + PUT /directory: {:?}",
            st.event_log
        );
        assert_eq!(st.doors.get(&door_hex).unwrap().1.len(), 1);
    }

    // 4. Now `dave` can knock through the SAME open door (streaming past max_drops = 2)!
    let k3 = submit_pobox_knock(
        &mut j3_store,
        &j3_kc,
        &client,
        &opened.door_key,
        "dave",
        "dave-box",
        false,
        true,
    )
    .await
    .unwrap();

    // Approve `carol` and `dave`, and verify corrupt raw drops are captured in `invalid_drop_ids`
    // and deleted via `ack_pobox_door_drops`.
    let batch2 = fetch_and_verify_door_drops(&fx.owner_hot, &client, &fx.sk_owner, &opened.door_id)
        .await
        .unwrap();
    assert_eq!(batch2.drops.len(), 2);
    for pk in [k2.device_pubkey, k3.device_pubkey] {
        let drop = batch2
            .drops
            .iter()
            .find(|d| d.knock.pk_device == pk)
            .unwrap();
        approve_pobox_join_drop(
            &mut fx.owner_store,
            &fx.owner_hot,
            &fx.owner_vault,
            &client,
            &fx.sk_owner,
            drop,
            true,
            false,
            None,
            false,
            None,
            false,
        )
        .await
        .unwrap();
    }
    // All 3 devices enrolled through a `max_drops = 2` door, and door is still open & empty!
    assert_eq!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .len(),
        0
    );
    assert_eq!(fx.mock.lock().unwrap().entries.len(), 5);

    // Inject corrupt bytes -> captured in `invalid_drop_ids` -> acked cleanly.
    let junk = b"not-valid-cbor-sealed-box".to_vec();
    let junk_id = compute_door_drop_id(&junk);
    fx.mock
        .lock()
        .unwrap()
        .doors
        .get_mut(&door_hex)
        .unwrap()
        .1
        .push(junk);
    let batch3 = fetch_and_verify_door_drops(&fx.owner_hot, &client, &fx.sk_owner, &opened.door_id)
        .await
        .unwrap();
    assert_eq!(batch3.invalid_drop_count, 1);
    assert_eq!(batch3.invalid_drop_ids, vec![junk_id]);
    let deleted = ack_pobox_door_drops(
        &client,
        &fx.sk_owner,
        &fx.group_id,
        &opened.door_id,
        &batch3.invalid_drop_ids,
    )
    .await
    .unwrap();
    assert_eq!(deleted, 1);
    assert!(
        fx.mock
            .lock()
            .unwrap()
            .doors
            .get(&door_hex)
            .unwrap()
            .1
            .is_empty()
    );

    // Closing the door and acking afterwards returns Ok(0) cleanly on 404.
    close_pobox_door(
        &mut fx.owner_store,
        &fx.owner_hot,
        &client,
        &fx.sk_owner,
        &fx.group_id,
        &opened.door_id,
    )
    .await
    .unwrap();
    assert_eq!(
        ack_pobox_door_drops(
            &client,
            &fx.sk_owner,
            &fx.group_id,
            &opened.door_id,
            &[junk_id],
        )
        .await
        .unwrap(),
        0
    );
}

#[tokio::test]
async fn open_pobox_door_enforces_add_own_single_use_and_fails_closed_after_rotate_owner() {
    use hogman_dag::{
        RotateOwnerOp, compute_key_commit, sign_acme_owner_rotate, sign_epoch_freshness_attestation,
    };
    use std::collections::BTreeSet;

    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

    // Enroll a separate non-owner member directory/store with its own derived transport key.
    let member_dir = TestDir::new("member-p1-3");
    let mut member_store = ClientStore::open(member_dir.path().to_path_buf()).unwrap();
    let member_kc = InMemoryHotKeychain::new();
    let member_vault = InMemoryOwnerVault::new();
    let member_seed = load_or_init_master_seed(&member_kc).unwrap();
    let sk_bob = derive_pen_transport_key(&member_seed, &fx.group_id);
    let bob_kem = HybridKemKeyPair::generate().unwrap();
    let bob_ek = bob_kem.public_key().unwrap();
    let bob_pop = sign_device_pop(&sk_bob, &fx.group_id, &bob_ek).unwrap();
    let bob_wrap = wrap_gmk(&fx.gmk, &bob_ek, &fx.group_id, 1, 1, &sk_bob.public_key()).unwrap();

    let mut state = fx
        .owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    let add_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(bob_wrap.wrap_alg),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: sk_bob.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: bob_ek,
            device_pop: bob_pop,
            is_host: false,
            device_wrap: bob_wrap,
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    state.apply_entry(add_bob.clone(), None).unwrap();
    fx.mock
        .lock()
        .unwrap()
        .entries
        .push((add_bob.body.seq, add_bob));

    let owner_rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();
    let mut member_rec = owner_rec.clone();
    member_rec.device_pubkey = sk_bob.public_key();
    member_rec.record_verified_authority_head(&state);
    member_store.upsert_pen(member_rec.clone()).unwrap();
    member_store.save_pen_authority_log(&state).unwrap();
    store_pen_gmk(&member_kc, fx.group_id, &fx.gmk).unwrap();
    store_device_hybrid_kem(&member_kc, fx.group_id, &bob_kem).unwrap();

    // 1. Non-owner calling bare `open` (`own_device = false`) MUST fail closed BEFORE any network
    //    call (proved with a dead unreachable registry client `http://127.0.0.1:1`)!
    let dead_client =
        RegistryClient::new(Url::parse("http://127.0.0.1:1").unwrap(), true).unwrap();
    let bare_err = open_pobox_door_with_client(
        &mut member_store,
        &member_kc,
        &member_vault,
        &dead_client,
        &member_rec,
        600,
        None,
        false,
    )
    .await
    .expect_err("non-owner bare open must fail closed before any network call");
    assert_eq!(
        bare_err.to_string(),
        "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
    );

    // 2. Non-owner passing explicit max_drops > 1 with `own_device = true` MUST fail closed (never silently clamped!).
    for bad in [2u8, 10, 100] {
        let err = open_pobox_door_with_client(
            &mut member_store,
            &member_kc,
            &member_vault,
            &client,
            &member_rec,
            600,
            Some(bad),
            true,
        )
        .await
        .expect_err("non-owner max_drops > 1 on own_device must fail closed");
        assert!(
            err.to_string()
                .contains("AddOwnDevice doors only support max_drops = 1"),
            "unexpected error for {bad}: {err}"
        );
    }
    assert!(fx.mock.lock().unwrap().doors.is_empty());

    // 3. Non-owner passing `own_device = true` and `None` resolves `AddOwnDevice` with `max_drops == 1` after sync.
    let opened = open_pobox_door_with_client(
        &mut member_store,
        &member_kc,
        &member_vault,
        &client,
        &member_rec,
        600,
        None,
        true,
    )
    .await
    .unwrap();
    assert_eq!(opened.door_kind, DoorKind::AddOwnDevice);
    assert_eq!(opened.max_drops, 1);
    close_pobox_door(
        &mut member_store,
        &member_kc,
        &client,
        &sk_bob,
        &fx.group_id,
        &opened.door_id,
    )
    .await
    .unwrap();

    // 4. Remote `RotateOwner` rotates ownership away from `fx.sk_owner` while keeping the old
    //    owner's device active as a regular member. The stale local owner calling bare
    //    `open_pobox_door(..., Some(100), false)` MUST fail closed instead of opening `AddOwnDevice`!
    let sk_owner_new = Ed25519SecretKey::generate().unwrap();
    let owner_kp_new = HybridKemKeyPair::generate().unwrap();
    let owner_ek_new = owner_kp_new.public_key().unwrap();
    let owner_ek_hash_new = compute_owner_ek_hash(&owner_ek_new).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let mut dir2 = owner_rec.directory.clone().unwrap();
    dir2.owner_ek = Some(owner_ek_new);
    dir2.pen_slug_binding =
        Some(sign_pen_slug_binding(&sk_owner_new, fx.group_id, 2, "farm").unwrap());
    let enc_dir2 = encrypt_directory(&gmk2, &fx.group_id, 2, 2, 2, &fx.pk_recovery, &dir2).unwrap();
    let rec_wrap2 = wrap_gmk(&gmk2, &fx.ek_recovery, &fx.group_id, 2, 2, &fx.pk_recovery).unwrap();
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(rec_wrap2.wrap_alg),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: sk_owner_new.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&fx.group_id, 2, 2, &gmk2),
            recovery_wrap: rec_wrap2,
            directory: enc_dir2,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.sk_recovery,
                &fx.group_id,
                2,
                &sk_owner_new.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &fx.sk_recovery,
                fx.group_id,
                2,
                1,
                state.head_seq(),
                state.head_hash().0,
                unix_now_secs() - 10,
            )
            .unwrap(),
            owner_ek_hash: Some(owner_ek_hash_new),
        })),
    }
    .sign(&fx.sk_recovery)
    .unwrap();
    state.apply_entry(rotate_entry.clone(), None).unwrap();
    fx.mock
        .lock()
        .unwrap()
        .entries
        .push((rotate_entry.body.seq, rotate_entry));

    let err = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &owner_rec,
        600,
        Some(100),
        false,
    )
    .await
    .expect_err("stale local owner after RotateOwner must fail closed on bare open");
    assert_eq!(
        err.to_string(),
        "Only the pen owner can invite new members. To add another device of your own, run: hogman open --own-device --pen farm"
    );
    assert!(fx.mock.lock().unwrap().doors.is_empty());
}

#[tokio::test]
async fn reconstruct_persisted_door_reproduces_exact_key_and_fails_closed() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();

    let opened = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &owner_rec,
        600,
        Some(10),
        false,
    )
    .await
    .unwrap();

    // `pobox_doors.json` must remain strictly secret-free.
    let index_raw =
        std::fs::read_to_string(fx.owner_store.root_dir().join("pobox_doors.json")).unwrap();
    assert!(!index_raw.contains("hgd1."));
    assert!(!index_raw.contains(opened.door_key.as_str()));

    // On-demand reconstruction reproduces the exact `hgd1.` key and metadata.
    let reconstructed =
        reconstruct_persisted_door(&fx.owner_store, &fx.owner_hot, fx.group_id, &opened.door_id)
            .unwrap()
            .expect("expected reconstructed door");
    assert_eq!(reconstructed.door_id, opened.door_id);
    assert_eq!(reconstructed.group_id, opened.group_id);
    assert_eq!(reconstructed.pen_slug, opened.pen_slug);
    assert_eq!(reconstructed.pen_apex, opened.pen_apex);
    assert_eq!(reconstructed.door_kind, opened.door_kind);
    assert_eq!(*reconstructed.door_key, *opened.door_key);
    assert_eq!(*reconstructed.qr_text, *opened.qr_text);
    assert_eq!(reconstructed.expires_at_unix, opened.expires_at_unix);
    assert_eq!(reconstructed.max_drops, opened.max_drops);

    // Absent door returns `Ok(None)`.
    assert!(
        reconstruct_persisted_door(&fx.owner_store, &fx.owner_hot, fx.group_id, &[0xEE; 16])
            .unwrap()
            .is_none()
    );

    // Group ID mismatch fails closed.
    let wrong_gid = GroupId([0x99; 32]);
    assert!(
        reconstruct_persisted_door(&fx.owner_store, &fx.owner_hot, wrong_gid, &opened.door_id)
            .is_err()
    );

    // Tampered payload CBOR fails closed.
    let mut tampered = load_door_secret(&fx.owner_hot, &opened.door_id)
        .unwrap()
        .unwrap();
    tampered.door_open_payload_cbor.push(0xFF);
    save_door_secret(&fx.owner_store, &fx.owner_hot, &tampered).unwrap();
    assert!(
        reconstruct_persisted_door(&fx.owner_store, &fx.owner_hot, fx.group_id, &opened.door_id)
            .is_err()
    );

    // After deletion, reconstruction returns `Ok(None)`.
    delete_door_secret(&fx.owner_store, &fx.owner_hot, &opened.door_id).unwrap();
    assert!(
        reconstruct_persisted_door(&fx.owner_store, &fx.owner_hot, fx.group_id, &opened.door_id)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn cc09b_close_door_error_preserves_local_secret_and_owner_ack_chunks_by_256() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();

    // 1. Open single-use JoinPen door, submit knock, and inject HTTP 500 on close_door.
    let opened = open_pobox_door(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        "farm",
        600,
        Some(1),
        false,
        true,
    )
    .await
    .unwrap();
    let bob_dir = TestDir::new("cc09b-bob");
    let mut bob_store = ClientStore::open(bob_dir.path().to_path_buf()).unwrap();
    let bob_kc = InMemoryHotKeychain::new();
    submit_pobox_knock(
        &mut bob_store,
        &bob_kc,
        &client,
        &opened.door_key,
        "bob",
        "bob-mac",
        false,
        true,
    )
    .await
    .unwrap();

    let batch = fetch_and_verify_door_drops(&fx.owner_hot, &client, &fx.sk_owner, &opened.door_id)
        .await
        .unwrap();
    assert_eq!(batch.drops.len(), 1);

    fx.mock.lock().unwrap().fail_close_door = true;
    let approved = approve_pobox_join_drop(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &batch.drops[0],
        true,
        false,
        None,
        false,
        None,
        true,
    )
    .await
    .unwrap();
    assert!(
        !approved.door_closed,
        "HTTP 500 on pobox_close_door must report door_closed=false"
    );
    assert!(
        load_door_secret(&fx.owner_hot, &opened.door_id)
            .unwrap()
            .is_some(),
        "local door secret MUST be preserved when remote close failed with non-404 error"
    );

    // 2. Push 300 invalid owner-lane envelopes (> POBOX_MAX_ACK_BATCH = 256) and verify
    //    list_pobox_owner_requests chunks pobox_ack_owner calls into [256, 44].
    let wrong_kp = HybridKemKeyPair::generate().unwrap();
    let wrong_ek = wrong_kp.public_key().unwrap();
    let wrong_ek_hash = compute_owner_ek_hash(&wrong_ek).unwrap();
    let now = unix_now_secs();
    {
        let mut guard = fx.mock.lock().unwrap();
        for i in 0u16..300 {
            let mut msg_id = [0u8; POBOX_ID_LEN];
            msg_id[..2].copy_from_slice(&i.to_be_bytes());
            let mut knock = KnockPayload {
                version: POBOX_VERSION,
                door_id: [0x22; POBOX_ID_LEN],
                group_id: fx.group_id,
                opener_pubkey: fx.sk_member.public_key(),
                pk_device: fx.sk_member.public_key(),
                device_key_alg: SigAlg::Ed25519,
                ek_device: wrong_ek.clone(),
                device_pop: sign_device_pop(&fx.sk_member, &fx.group_id, &wrong_ek).unwrap(),
                handle: "alice".to_owned(),
                device_name: "invalid-dev".to_owned(),
                wants_host: false,
                sent_at_unix: now,
                sig: Ed25519Signature([0u8; 64]),
            };
            knock.sign(&fx.sk_member).unwrap();
            let mut mail = SignedMailPayload {
                version: POBOX_VERSION,
                group_id: fx.group_id,
                msg_id,
                sent_at_unix: now,
                sender_pubkey: fx.sk_member.public_key(),
                scope: MailScope::Owner { owner_epoch: 1 },
                body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
                    knock_payload: knock,
                })),
                sig: Ed25519Signature([0u8; 64]),
            };
            mail.sign(&fx.sk_member).unwrap();
            // Sealed to wrong KEM so decryption fails and all 300 are classified invalid!
            let env = seal_owner_mail(&wrong_ek, &wrong_ek_hash, &mail).unwrap();
            guard.owner_envelopes.push(env);
        }
    }

    let owner_batch = list_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &fx.group_id,
    )
    .await
    .unwrap();
    assert_eq!(owner_batch.invalid_count, 300);
    let batches = fx.mock.lock().unwrap().acked_owner_batches.clone();
    assert_eq!(
        batches,
        vec![POBOX_MAX_ACK_BATCH, 300 - POBOX_MAX_ACK_BATCH],
        "pobox_ack_owner must be chunked by POBOX_MAX_ACK_BATCH (256)"
    );
}

#[tokio::test]
async fn process_pobox_owner_request_rejects_revoked_requester_and_changed_owner_epoch() {
    use hogman_dag::{RevokeDeviceOp, compute_key_commit, encrypt_directory, wrap_gmk};

    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let now = unix_now_secs();

    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let dev_kp = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kp.public_key().unwrap();
    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x44; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: dev_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev_ek.clone(),
        device_pop: sign_device_pop(&dev_sk, &fx.group_id, &dev_ek).unwrap(),
        handle: "spoofed".to_owned(),
        device_name: "alice-tablet".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock.sign(&dev_sk).unwrap();
    let mut mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: [0xbb; POBOX_ID_LEN],
        sent_at_unix: now,
        sender_pubkey: fx.sk_member.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: knock,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    mail.sign(&fx.sk_member).unwrap();
    let env = seal_owner_mail(&owner_ek, &owner_ek_hash, &mail).unwrap();
    fx.mock.lock().unwrap().owner_envelopes.push(env);

    // List the pending request at owner_epoch == 1.
    let batch = list_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &fx.group_id,
    )
    .await
    .unwrap();
    assert_eq!(batch.requests.len(), 1);
    let listed = batch.requests[0].clone();
    assert_eq!(listed.owner_epoch, 1);

    // 1. Stale/mismatched `owner_epoch` MUST fail closed!
    let mut stale_epoch_req = listed.clone();
    stale_epoch_req.owner_epoch = 99;
    let epoch_err = process_pobox_owner_request(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &stale_epoch_req,
        false,
    )
    .await
    .expect_err("changed owner_epoch must fail closed");
    assert!(
        epoch_err.to_string().contains("owner_epoch changed"),
        "unexpected owner_epoch error: {epoch_err}"
    );

    // 2. Revoking the requesting device between list and process MUST fail closed!
    let state = fx
        .owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let mut dir2 = fx
        .owner_store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    dir2.members.remove(&fx.sk_member.public_key());
    let enc_dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        1,
        2,
        2,
        &fx.sk_owner.public_key(),
        &dir2,
    )
    .unwrap();
    let rec_wrap2 = wrap_gmk(
        &gmk2,
        &fx.ek_recovery,
        &fx.group_id,
        1,
        2,
        &fx.sk_owner.public_key(),
    )
    .unwrap();
    let revoke = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(rec_wrap2.wrap_alg),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: fx.sk_member.public_key(),
            additional_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&fx.group_id, 1, 2, &gmk2),
            recovery_wrap: rec_wrap2,
            directory: enc_dir2,
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    fx.mock
        .lock()
        .unwrap()
        .entries
        .push((revoke.body.seq, revoke));

    let rev_err = process_pobox_owner_request(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &listed,
        false,
    )
    .await
    .expect_err("revoked requesting device must fail closed");
    assert!(
        rev_err.to_string().contains("has been revoked"),
        "unexpected revoked requester error: {rev_err}"
    );
}

#[tokio::test]
async fn v0215_process_pobox_owner_request_respects_members_can_host_off_and_client_only() {
    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let owner_ek = fx.owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let now = unix_now_secs();

    // Flip `members_can_host = false` on pen directory (published out-of-log).
    let mut dir_off = fx
        .owner_store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    dir_off.members_can_host = false;
    let signed_off = SignedDirectorySnapshot::sign(
        &fx.sk_owner,
        fx.group_id,
        1,
        1,
        2,
        &fx.gmk,
        &dir_off,
    )
    .unwrap();
    client
        .put_directory(
            &fx.group_id,
            &fx.sk_owner,
            &signed_off.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();
    fx.owner_store
        .mutate_pen_atomic(&fx.group_id, |r| {
            r.directory = Some(dir_off);
            r.directory_seq = 2;
            Ok(())
        })
        .unwrap();

    // Member `alice` forwards a second desktop device (`wants_host=false` on AddOwnDevice wire).
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let dev_kp = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kp.public_key().unwrap();
    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x55; POBOX_ID_LEN],
        group_id: fx.group_id,
        opener_pubkey: fx.sk_member.public_key(),
        pk_device: dev_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: dev_ek.clone(),
        device_pop: sign_device_pop(&dev_sk, &fx.group_id, &dev_ek).unwrap(),
        handle: hogman_dag::RESERVED_OWN_DEVICE_HANDLE.to_owned(),
        device_name: "alice-desktop".to_owned(),
        wants_host: false,
        sent_at_unix: now,
        sig: Ed25519Signature([0u8; 64]),
    };
    knock.sign(&dev_sk).unwrap();
    let mut mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: fx.group_id,
        msg_id: [0xcc; POBOX_ID_LEN],
        sent_at_unix: now,
        sender_pubkey: fx.sk_member.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: knock,
        })),
        sig: Ed25519Signature([0u8; 64]),
    };
    mail.sign(&fx.sk_member).unwrap();
    let env = seal_owner_mail(&owner_ek, &owner_ek_hash, &mail).unwrap();
    fx.mock.lock().unwrap().owner_envelopes.push(env);

    let batch = list_pobox_owner_requests(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &fx.group_id,
    )
    .await
    .unwrap();
    assert_eq!(batch.requests.len(), 1);

    // Because `members_can_host == false`, approving even with `client_only = false` yields `is_host = false`!
    let action = process_pobox_owner_request(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &batch.requests[0],
        false,
    )
    .await
    .unwrap();
    match action {
        OwnerRequestAction::ApprovedAndAcked(appr) => {
            assert_eq!(appr.handle, "alice");
            assert!(
                !appr.is_host,
                "members_can_host=false must force forwarded non-owner DeviceAddRequest to client-only"
            );
            assert!(appr.auto_cert_grant_id.is_none());
        }
        other => panic!("expected ApprovedAndAcked, got {other:?}"),
    }
}

#[test]
fn phase2a_validate_approve_code_format_and_open_door_policy() {
    assert_eq!(validate_approve_code_format("123456").unwrap(), "123456");
    assert_eq!(validate_approve_code_format(" 123-456 ").unwrap(), "123-456");
    assert!(validate_approve_code_format("12345").is_err());
    assert!(validate_approve_code_format("1234567").is_err());
    assert!(validate_approve_code_format("12-3456").is_err());
    assert!(validate_approve_code_format("abc123").is_err());

    // Mutual exclusion: --verify + --own-device
    let err = resolve_open_door_policy(true, true, true, None, None).unwrap_err();
    assert!(err.to_string().contains("--verify and --own-device cannot be combined"));

    // Auto-approve defaults (15m TTL, 10 max_drops) and 15m TTL cap
    let auto = resolve_open_door_policy(false, false, true, None, None).unwrap();
    assert_eq!(auto.mode, OpenDoorMode::ForegroundAutoApprove);
    assert_eq!(auto.ttl_secs, DEFAULT_AUTO_APPROVE_DOOR_TTL_SECS);
    assert_eq!(auto.effective_max_drops, Some(DEFAULT_AUTO_APPROVE_MAX_DROPS));

    let over_cap = resolve_open_door_policy(false, false, true, Some("1h"), None).unwrap_err();
    assert!(over_cap.to_string().contains("auto-approve doors are capped at 15m"));

    // Foreground --verify allows longer TTL and keeps max_drops = None
    let verify = resolve_open_door_policy(true, false, true, Some("24h"), None).unwrap();
    assert_eq!(verify.mode, OpenDoorMode::ForegroundVerify);
    assert_eq!(verify.ttl_secs, 86_400);
    assert_eq!(verify.effective_max_drops, None);

    // Non-TTY / piped stdout falls back to NonBlocking
    let non_blocking = resolve_open_door_policy(false, false, false, Some("1h"), None).unwrap();
    assert_eq!(non_blocking.mode, OpenDoorMode::NonBlocking);
    assert_eq!(non_blocking.ttl_secs, 3_600);
}

#[test]
fn phase2a_resolve_auto_approve_handle_collisions_truncation_and_exhausted() {
    let mut dir = DirectorySnapshot {
        pen_name: "farm".to_owned(),
        pen_slug: "farm".to_owned(),
        ..Default::default()
    };
    let pk1 = Ed25519SecretKey::generate().unwrap().public_key();
    dir.members.insert(
        pk1,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
            member_id: None,
        },
    );
    dir.retired_handles.insert("carol".to_owned(), [0x11; 16]);

    assert_eq!(resolve_auto_approve_handle("Bob", &dir, "boss").unwrap(), "bob");
    assert_eq!(
        resolve_auto_approve_handle("alice", &dir, "boss").unwrap(),
        "alice-2"
    );
    assert_eq!(
        resolve_auto_approve_handle("boss", &dir, "boss").unwrap(),
        "boss-2"
    );
    assert_eq!(
        resolve_auto_approve_handle("carol", &dir, "boss").unwrap(),
        "carol-2"
    );
    assert_eq!(
        resolve_auto_approve_handle("own-device", &dir, "boss").unwrap(),
        "member"
    );
    assert_eq!(
        resolve_auto_approve_handle("owner", &dir, "boss").unwrap(),
        "member"
    );
    assert_eq!(
        resolve_auto_approve_handle("!!!invalid!!!", &dir, "boss").unwrap(),
        "member"
    );

    // Truncation keeps <= MAX_MEMBER_HANDLE_LEN even when colliding at max length.
    let long_taken = "a".repeat(MAX_MEMBER_HANDLE_LEN);
    let pk2 = Ed25519SecretKey::generate().unwrap().public_key();
    dir.members.insert(
        pk2,
        MemberProfile {
            handle: long_taken.clone(),
            device_name: "long-box".to_owned(),
            member_id: None,
        },
    );
    let suffixed = resolve_auto_approve_handle(&long_taken, &dir, "boss").unwrap();
    assert!(suffixed.len() <= MAX_MEMBER_HANDLE_LEN);
    assert!(suffixed.ends_with("-2"));

    // handles_exhausted fails closed.
    dir.handles_exhausted_at_unix = Some(1234);
    let err = resolve_auto_approve_handle("dave", &dir, "boss").unwrap_err();
    assert!(err.to_string().contains("handles_exhausted"));
}

#[tokio::test]
async fn phase2a_poll_single_door_tick_classifies_drops_and_detects_closed_door() {
    use super::door_session::{DoorPollTick, DoorScanMode, poll_single_door_tick};
    use super::workflow::DropClassification;

    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();

    let opened = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        3600,
        Some(10),
        false,
    )
    .await
    .unwrap();

    // Submit one valid knock + inject one corrupt drop into mock registry.
    let joiner_dir = TestDir::new("joiner-tick");
    let mut joiner_store = ClientStore::open(joiner_dir.path().to_path_buf()).unwrap();
    let joiner_hot = InMemoryHotKeychain::new();
    let submitted = submit_pobox_knock(
        &mut joiner_store,
        &joiner_hot,
        &client,
        &opened.door_key,
        "bob",
        "bob-phone",
        false,
        true,
    )
    .await
    .unwrap();
    let door_hex = hex::encode(opened.door_id);
    fx.mock
        .lock()
        .unwrap()
        .doors
        .get_mut(&door_hex)
        .unwrap()
        .1
        .push(b"corrupt-drop-bytes".to_vec());

    let tick = poll_single_door_tick(
        &mut fx.owner_store,
        &fx.owner_hot,
        &client,
        &rec,
        &fx.sk_owner,
        &opened.door_id,
        DoorScanMode::VerifyJoin,
        None,
        unix_now_secs(),
    )
    .await
    .unwrap();
    match tick {
        DoorPollTick::Scanned(scanned) => {
            assert_eq!(scanned.items.len(), 1);
            assert_eq!(scanned.auto_ack_ids.len(), 1);
            assert_eq!(scanned.invalid_count, 1);
            assert_eq!(scanned.items[0].drop.sas, submitted.sas);
            assert!(matches!(
                scanned.items[0].classification,
                DropClassification::JoinPending { ref normalized_handle, .. } if normalized_handle == "bob"
            ));
        }
        other => panic!("expected DoorPollTick::Scanned, got {other:?}"),
    }

    // Pointing at a registry returning HTTP 404 for GET /drops must yield DoorPollTick::DoorClosed.
    let app_404 = axum::Router::new().fallback(|| async { axum::http::StatusCode::NOT_FOUND });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_404 = tokio::spawn(async move {
        let _ = axum::serve(listener, app_404).await;
    });
    let client_404 =
        RegistryClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true).unwrap();
    let tick_closed = poll_single_door_tick(
        &mut fx.owner_store,
        &fx.owner_hot,
        &client_404,
        &rec,
        &fx.sk_owner,
        &opened.door_id,
        DoorScanMode::VerifyJoin,
        None,
        unix_now_secs(),
    )
    .await
    .unwrap();
    srv_404.abort();
    assert!(
        matches!(tick_closed, DoorPollTick::DoorClosed),
        "expected DoorPollTick::DoorClosed, got {tick_closed:?}"
    );
}

#[tokio::test]
async fn phase2a_scan_doors_for_code_match_handles_match_miss_and_ambiguity() {
    use super::door_session::{CodeScanRole, scan_doors_for_code_match};

    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();

    let opened = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        3600,
        Some(10),
        false,
    )
    .await
    .unwrap();

    let joiner_dir = TestDir::new("joiner-code");
    let mut joiner_store = ClientStore::open(joiner_dir.path().to_path_buf()).unwrap();
    let joiner_hot = InMemoryHotKeychain::new();
    let submitted = submit_pobox_knock(
        &mut joiner_store,
        &joiner_hot,
        &client,
        &opened.door_key,
        "charlie",
        "charlie-laptop",
        true,
        true,
    )
    .await
    .unwrap();

    // Exact match succeeds (accepting dashless 6-digit form too).
    let dashless = submitted.sas.replace('-', "");
    let matched = scan_doors_for_code_match(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        CodeScanRole::Owner,
        &[opened.door_id],
        false,
        &dashless,
        |_, _| Ok(()),
    )
    .await
    .unwrap();
    assert_eq!(matched.drop.knock.handle, "charlie");

    // Wrong code fails closed with exact message.
    let wrong_code = if dashless == "000000" {
        "111111"
    } else {
        "000000"
    };
    let miss_err = scan_doors_for_code_match(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        CodeScanRole::Owner,
        &[opened.door_id],
        false,
        wrong_code,
        |_, _| Ok(()),
    )
    .await
    .unwrap_err();
    assert_eq!(
        miss_err.to_string(),
        "no pending request matched the provided verification code"
    );

    // Duplicate identical drop in same door fails closed with ambiguity message.
    let door_hex = hex::encode(opened.door_id);
    let first_drop_bytes = fx
        .mock
        .lock()
        .unwrap()
        .doors
        .get(&door_hex)
        .unwrap()
        .1[0]
        .clone();
    fx.mock
        .lock()
        .unwrap()
        .doors
        .get_mut(&door_hex)
        .unwrap()
        .1
        .push(first_drop_bytes);

    let ambig_no_id = scan_doors_for_code_match(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        CodeScanRole::Owner,
        &[opened.door_id],
        false,
        &dashless,
        |_, _| Ok(()),
    )
    .await
    .unwrap_err();
    assert!(
        ambig_no_id
            .to_string()
            .contains("pass --door-id <32-hex> to disambiguate")
    );

    let ambig_with_id = scan_doors_for_code_match(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        CodeScanRole::Owner,
        &[opened.door_id],
        true,
        &dashless,
        |_, _| Ok(()),
    )
    .await
    .unwrap_err();
    assert!(
        ambig_with_id
            .to_string()
            .contains("on the specified door")
    );
}

#[tokio::test]
async fn phase2a_door_session_enforces_sas_in_core_before_unlock_owner() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::door_session::{
        CodeScanRole, CommitDropOptions, CommitSasProof, DoorDropDecision, DoorPollLoopConfig,
        DoorScanMode, DoorSessionEvent, DoorSessionHandler, MatchedCodeDrop, ScannedDoorItem,
        commit_scanned_drop, run_foreground_door_session, scan_single_door_batch,
    };

    struct WrongSasHandler {
        typed_sas: Option<String>,
        decided: usize,
    }

    impl DoorSessionHandler for WrongSasHandler {
        fn on_event(&mut self, _event: DoorSessionEvent) -> anyhow::Result<()> {
            Ok(())
        }
        fn decide(
            &mut self,
            _item: &ScannedDoorItem,
            _is_owner_device: bool,
        ) -> anyhow::Result<DoorDropDecision> {
            self.decided += 1;
            Ok(DoorDropDecision::Approve {
                typed_sas: self.typed_sas.clone(),
                opts: CommitDropOptions::default(),
            })
        }
    }

    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();

    // 1. VerifyJoin: buggy handler returns Approve with wrong SAS, then Approve with None ->
    //    core MUST refuse both, commit nothing, and NEVER call unlock_owner.
    let join_door = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        3600,
        Some(10),
        false,
    )
    .await
    .unwrap();
    let joiner_dir = TestDir::new("joiner-wrong-sas");
    let mut joiner_store = ClientStore::open(joiner_dir.path().to_path_buf()).unwrap();
    let joiner_hot = InMemoryHotKeychain::new();
    let submitted = submit_pobox_knock(
        &mut joiner_store,
        &joiner_hot,
        &client,
        &join_door.door_key,
        "mallory",
        "mallory-phone",
        false,
        true,
    )
    .await
    .unwrap();
    let wrong_sas = if submitted.sas == "000-000" {
        "111-111".to_owned()
    } else {
        "000-000".to_owned()
    };

    for bad_sas in [Some(wrong_sas.clone()), None] {
        let unlock_calls = Arc::new(AtomicUsize::new(0));
        let unlock_calls_c = Arc::clone(&unlock_calls);
        let sk_owner_c = fx.sk_owner.clone();
        let mut handler = WrongSasHandler {
            typed_sas: bad_sas,
            decided: 0,
        };
        let out = run_foreground_door_session(
            &mut fx.owner_store,
            &fx.owner_hot,
            &fx.owner_vault,
            &client,
            &fx.sk_owner,
            &join_door,
            DoorScanMode::VerifyJoin,
            DoorPollLoopConfig {
                max_approvals: 1,
                invalid_drop_ceiling: 10,
                poll_interval: Duration::from_millis(10),
                ttl: Duration::from_millis(40),
            },
            std::future::pending::<()>(),
            &mut handler,
            move |_, _| {
                unlock_calls_c.fetch_add(1, Ordering::SeqCst);
                Ok(sk_owner_c.clone())
            },
        )
        .await
        .unwrap();
        assert_eq!(handler.decided, 1, "handler must be invoked once");
        assert_eq!(out.completed_count, 0, "wrong/missing SAS must commit nothing");
        assert_eq!(
            unlock_calls.load(Ordering::SeqCst),
            0,
            "wrong/missing SAS must NEVER call unlock_owner"
        );
    }

    // Direct `commit_scanned_drop` with wrong SAS must also fail closed BEFORE unlock_owner.
    let scanned = scan_single_door_batch(
        &mut fx.owner_store,
        &fx.owner_hot,
        &client,
        &rec,
        &fx.sk_owner,
        &join_door.door_id,
        DoorScanMode::VerifyJoin,
        None,
        unix_now_secs(),
    )
    .await
    .unwrap();
    assert_eq!(scanned.items.len(), 1);
    let item = scanned.items[0].clone();
    let matched = MatchedCodeDrop {
        door_id: join_door.door_id,
        close_door_after: false,
        sk_opener: fx.sk_owner.clone(),
        drop: item.drop,
        classification: item.classification,
    };
    let unlock_calls = Arc::new(AtomicUsize::new(0));
    let unlock_calls_c = Arc::clone(&unlock_calls);
    let sk_owner_c = fx.sk_owner.clone();
    let direct_err = commit_scanned_drop(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        CodeScanRole::Owner,
        &matched,
        CommitSasProof::TypedCode(wrong_sas.clone()),
        CommitDropOptions::default(),
        move |_, _| {
            unlock_calls_c.fetch_add(1, Ordering::SeqCst);
            Ok(sk_owner_c.clone())
        },
    )
    .await
    .unwrap_err();
    assert!(
        direct_err.to_string().contains("verification code mismatch"),
        "expected mismatch error, got: {direct_err}"
    );
    assert_eq!(unlock_calls.load(Ordering::SeqCst), 0);

    // 2. OwnDevice: buggy handler returning Approve with wrong SAS stops cleanly, commits
    //    nothing, and NEVER calls unlock_owner.
    close_pobox_door(
        &mut fx.owner_store,
        &fx.owner_hot,
        &client,
        &fx.sk_owner,
        &fx.group_id,
        &join_door.door_id,
    )
    .await
    .unwrap();
    let member_sk = fx.sk_member.clone();
    let own_door = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        3600,
        Some(1),
        true,
    )
    .await
    .unwrap();
    let own_dir = TestDir::new("own-wrong-sas");
    let mut own_store = ClientStore::open(own_dir.path().to_path_buf()).unwrap();
    let own_hot = InMemoryHotKeychain::new();
    let own_sub = submit_pobox_knock(
        &mut own_store,
        &own_hot,
        &client,
        &own_door.door_key,
        RESERVED_OWN_DEVICE_HANDLE,
        "owner-tablet",
        false,
        true,
    )
    .await
    .unwrap();
    let wrong_own_sas = if own_sub.sas == "000-000" {
        "222-222".to_owned()
    } else {
        "000-000".to_owned()
    };
    let unlock_calls_own = Arc::new(AtomicUsize::new(0));
    let unlock_calls_own_c = Arc::clone(&unlock_calls_own);
    let sk_owner_c = fx.sk_owner.clone();
    let mut own_handler = WrongSasHandler {
        typed_sas: Some(wrong_own_sas),
        decided: 0,
    };
    let own_out = run_foreground_door_session(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &member_sk,
        &own_door,
        DoorScanMode::OwnDevice {
            is_owner_device: true,
            member_pk: member_sk.public_key(),
        },
        DoorPollLoopConfig {
            max_approvals: 1,
            invalid_drop_ceiling: 10,
            poll_interval: Duration::from_millis(10),
            ttl: Duration::from_secs(5),
        },
        std::future::pending::<()>(),
        &mut own_handler,
        move |_, _| {
            unlock_calls_own_c.fetch_add(1, Ordering::SeqCst);
            Ok(sk_owner_c.clone())
        },
    )
    .await
    .unwrap();
    assert_eq!(own_handler.decided, 1);
    assert_eq!(own_out.completed_count, 0);
    assert_eq!(
        own_out.exit,
        super::door_session::DoorLoopExit::StoppedByCallback
    );
    assert_eq!(
        unlock_calls_own.load(Ordering::SeqCst),
        0,
        "OwnDevice wrong SAS must NEVER call unlock_owner"
    );
    let latest_state = fx
        .owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        latest_state.active_devices().len(),
        2,
        "neither wrong-SAS drop may add a device beyond initial owner + member"
    );
}

#[tokio::test]
async fn phase2a_auto_approve_rejects_add_own_drop_non_join_door_and_revoked_device() {
    use std::time::Duration;

    use super::door_session::{
        DoorDropDecision, DoorDropNotice, DoorPollLoopConfig, DoorScanMode, DoorSessionEvent,
        DoorSessionHandler, ScannedDoorItem, classify_fetched_door_batch,
        run_foreground_door_session,
    };

    struct NoopHandler;
    impl DoorSessionHandler for NoopHandler {
        fn on_event(&mut self, _event: DoorSessionEvent) -> anyhow::Result<()> {
            Ok(())
        }
        fn decide(
            &mut self,
            _item: &ScannedDoorItem,
            _is_owner_device: bool,
        ) -> anyhow::Result<DoorDropDecision> {
            Ok(DoorDropDecision::Stop)
        }
    }

    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();

    // D4: AutoApprove on an AddOwnDevice door MUST fail closed immediately.
    let own_door = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        3600,
        Some(1),
        true,
    )
    .await
    .unwrap();
    let mut noop = NoopHandler;
    let d4_err = run_foreground_door_session(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &own_door,
        DoorScanMode::AutoApprove,
        DoorPollLoopConfig {
            max_approvals: 1,
            invalid_drop_ceiling: 10,
            poll_interval: Duration::from_millis(10),
            ttl: Duration::from_secs(5),
        },
        std::future::pending::<()>(),
        &mut noop,
        |_, _| Ok(fx.sk_owner.clone()),
    )
    .await
    .unwrap_err();
    assert!(
        d4_err
            .to_string()
            .contains("refusing auto-approve loop for non-JoinPen door"),
        "D4: expected non-JoinPen refusal, got: {d4_err}"
    );

    // Build a real verified JoinPen drop, then construct a synthetic AddOwnDevice drop for D3.
    close_pobox_door(
        &mut fx.owner_store,
        &fx.owner_hot,
        &client,
        &fx.sk_member,
        &fx.group_id,
        &own_door.door_id,
    )
    .await
    .unwrap();
    let join_door = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        3600,
        Some(10),
        false,
    )
    .await
    .unwrap();
    let joiner_dir = TestDir::new("joiner-d3");
    let mut joiner_store = ClientStore::open(joiner_dir.path().to_path_buf()).unwrap();
    let joiner_hot = InMemoryHotKeychain::new();
    let _ = submit_pobox_knock(
        &mut joiner_store,
        &joiner_hot,
        &client,
        &join_door.door_key,
        "dave",
        "dave-box",
        false,
        true,
    )
    .await
    .unwrap();
    let fetched = fetch_and_verify_door_drops(
        &fx.owner_hot,
        &client,
        &fx.sk_owner,
        &join_door.door_id,
    )
    .await
    .unwrap();
    assert_eq!(fetched.drops.len(), 1);
    let mut add_own_drop = fetched.drops[0].clone();
    add_own_drop.door_kind = DoorKind::AddOwnDevice;
    let add_own_drop_id = add_own_drop.drop_id;

    // D3: AutoApprove MUST NEVER approve AddOwnDevice drops; ack as invalid with 0 items.
    let d3_batch = DoorDropsBatch {
        door_kind: DoorKind::JoinPen,
        drops: vec![add_own_drop],
        invalid_drop_count: 0,
        invalid_drop_ids: Vec::new(),
        total_raw_drops: 1,
        max_drops: 10,
    };
    let d3_scanned = classify_fetched_door_batch(
        &mut fx.owner_store,
        &fx.owner_hot,
        &client,
        &rec,
        &fx.sk_owner,
        &join_door.door_id,
        d3_batch,
        DoorScanMode::AutoApprove,
        None,
        unix_now_secs(),
    )
    .await
    .unwrap();
    assert!(
        d3_scanned.items.is_empty(),
        "D3: AutoApprove must never produce an actionable item for AddOwnDevice drop"
    );
    assert_eq!(d3_scanned.auto_ack_ids, vec![add_own_drop_id]);
    assert_eq!(d3_scanned.invalid_count, 1);

    // D5: AutoApprove MUST reject a revoked device knock as invalid + AlreadyRevoked notice.
    let valid_drop = fetched.drops[0].clone();
    let revoked_pk = valid_drop.knock.pk_device;
    let approved = approve_pobox_join_drop(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &fx.sk_owner,
        &valid_drop,
        true,
        false,
        None,
        false,
        None,
        false,
    )
    .await
    .unwrap();
    assert_eq!(approved.approved_device_pubkey, revoked_pk);
    let _ = crate::ops::kick_device(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &rec.pen_slug,
        &revoked_pk.to_hex(),
        true,
    )
    .await
    .unwrap();
    // Clear the pre-kick epoch-1 directory blob on the minimal mock so hydration uses the
    // epoch-2 inline directory from the RevokeDevice entry.
    fx.mock.lock().unwrap().directory_cbor = None;

    let mut revoked_drop = valid_drop;
    revoked_drop.drop_id = [0x99; 32];
    let d5_batch = DoorDropsBatch {
        door_kind: DoorKind::JoinPen,
        drops: vec![revoked_drop],
        invalid_drop_count: 0,
        invalid_drop_ids: Vec::new(),
        total_raw_drops: 1,
        max_drops: 10,
    };
    let d5_scanned = classify_fetched_door_batch(
        &mut fx.owner_store,
        &fx.owner_hot,
        &client,
        &rec,
        &fx.sk_owner,
        &join_door.door_id,
        d5_batch,
        DoorScanMode::AutoApprove,
        None,
        unix_now_secs(),
    )
    .await
    .unwrap();
    assert!(
        d5_scanned.items.is_empty(),
        "D5: AutoApprove must never approve a revoked device"
    );
    assert_eq!(d5_scanned.auto_ack_ids, vec![[0x99; 32]]);
    assert_eq!(d5_scanned.invalid_count, 1);
    assert!(
        d5_scanned
            .notices
            .iter()
            .any(|n| matches!(n, DoorDropNotice::AlreadyRevoked { .. })),
        "D5: expected AlreadyRevoked notice, got: {:?}",
        d5_scanned.notices
    );
}

#[tokio::test]
async fn phase2a_own_device_filters_join_pen_and_member_commit_guard_refuses_join() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::door_session::{
        CodeScanRole, CommitDropOptions, CommitSasProof, DoorScanMode, MatchedCodeDrop,
        classify_fetched_door_batch, commit_scanned_drop, scan_single_door_batch,
    };

    let mut fx = setup_pen_fixture().await;
    let client = RegistryClient::new(fx.registry_url.clone(), true).unwrap();
    let rec = fx.owner_store.get_pen(&fx.group_id).unwrap().clone();
    let member_sk = fx.sk_member.clone();

    let join_door = open_pobox_door_with_client(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        3600,
        Some(10),
        false,
    )
    .await
    .unwrap();
    let joiner_dir = TestDir::new("joiner-d6-d11");
    let mut joiner_store = ClientStore::open(joiner_dir.path().to_path_buf()).unwrap();
    let joiner_hot = InMemoryHotKeychain::new();
    let submitted = submit_pobox_knock(
        &mut joiner_store,
        &joiner_hot,
        &client,
        &join_door.door_key,
        "eve",
        "eve-laptop",
        false,
        true,
    )
    .await
    .unwrap();

    // D6: OwnDevice mode MUST filter out JoinPen drops even if present in a fetched batch.
    let fetched = fetch_and_verify_door_drops(
        &fx.owner_hot,
        &client,
        &fx.sk_owner,
        &join_door.door_id,
    )
    .await
    .unwrap();
    assert_eq!(fetched.drops.len(), 1);
    assert_eq!(fetched.drops[0].door_kind, DoorKind::JoinPen);
    let d6_scanned = classify_fetched_door_batch(
        &mut fx.owner_store,
        &fx.owner_hot,
        &client,
        &rec,
        &member_sk,
        &join_door.door_id,
        fetched,
        DoorScanMode::OwnDevice {
            is_owner_device: true,
            member_pk: member_sk.public_key(),
        },
        None,
        unix_now_secs(),
    )
    .await
    .unwrap();
    assert!(
        d6_scanned.items.is_empty(),
        "D6: OwnDevice mode must filter out JoinPen drops"
    );

    // D11: `commit_scanned_drop` with CodeScanRole::Member and JoinPending MUST bail BEFORE
    // calling `unlock_owner`, even with a valid matching SAS code.
    let owner_scanned = scan_single_door_batch(
        &mut fx.owner_store,
        &fx.owner_hot,
        &client,
        &rec,
        &fx.sk_owner,
        &join_door.door_id,
        DoorScanMode::VerifyJoin,
        None,
        unix_now_secs(),
    )
    .await
    .unwrap();
    assert_eq!(owner_scanned.items.len(), 1);
    let item = owner_scanned.items[0].clone();
    let matched = MatchedCodeDrop {
        door_id: join_door.door_id,
        close_door_after: false,
        sk_opener: member_sk.clone(),
        drop: item.drop,
        classification: item.classification,
    };
    let unlock_calls = Arc::new(AtomicUsize::new(0));
    let unlock_calls_c = Arc::clone(&unlock_calls);
    let sk_owner_c = fx.sk_owner.clone();
    let d11_err = commit_scanned_drop(
        &mut fx.owner_store,
        &fx.owner_hot,
        &fx.owner_vault,
        &client,
        &rec,
        CodeScanRole::Member,
        &matched,
        CommitSasProof::TypedCode(submitted.sas),
        CommitDropOptions::default(),
        move |_, _| {
            unlock_calls_c.fetch_add(1, Ordering::SeqCst);
            Ok(sk_owner_c.clone())
        },
    )
    .await
    .unwrap_err();
    assert!(
        d11_err
            .to_string()
            .contains("unsupported drop classification for commit"),
        "D11: expected Member role refusal, got: {d11_err}"
    );
    assert_eq!(
        unlock_calls.load(Ordering::SeqCst),
        0,
        "D11: Member commit guard must fail BEFORE calling unlock_owner"
    );
}
