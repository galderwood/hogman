use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use url::Url;

use hogman_dag::{
    AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EmitCheckpointOp, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HybridKemKeyPair, LogOp, PROTOCOL_VERSION,
    RecoveryPhrase, RevokeDeviceOp, SigAlg, SignedLogEntry, UnsignedLogEntry, WrapAlg,
    compute_key_commit, derive_pen_transport_key, encrypt_directory, encrypt_recovery_dk,
    sign_device_pop, wrap_gmk,
};

#[cfg(unix)]
use super::fs_security::atomic_write_private;
use super::*;

fn temp_dir(tag: &str) -> PathBuf {
    let mut r = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut r)
        .expect("rng");
    std::env::temp_dir().join(format!("hogman-cli-{tag}-{}", hex::encode(r)))
}

#[test]
fn quarantine_zeroes_gmk_and_preserves_identity_and_recovery_pin() {
    let dir = temp_dir("quarantine");
    let mut store = ClientStore::open(dir.clone()).expect("open store");
    let group_id = GroupId::generate().expect("gid");
    let sk_owner = Ed25519SecretKey::generate().expect("owner");
    let device_seed = [0x55u8; 32];
    let sk_transport = derive_pen_transport_key(&device_seed, &group_id);
    assert_owner_transport_key_separation(&sk_owner, &sk_transport).expect("separate keys");

    let phrase = RecoveryPhrase::generate().expect("phrase");
    let pk_recovery = phrase.derive_secrets().pk_recovery();
    let gmk = Gmk::generate().expect("gmk");

    let mut rec = PenClientRecord {
        group_id,
        genesis_hash: EntryHash([0x11; 32]),
        genesis_pk_owner: sk_owner.public_key(),
        pen_slug: "myfarm".to_string(),
        pen_apex: "pens.example".to_string(),
        device_pubkey: sk_transport.public_key(),
        pk_owner: sk_owner.public_key(),
        pk_recovery,
        owner_epoch: 1,
        min_owner_epoch: 1,
        recovery_epoch: 1,
        gmk_epoch: 1,
        head_seq: 1,
        head_hash: EntryHash::ZERO,
        head_is_checkpoint: false,
        prefix_chain_hash: None,
        max_attestation_owner_epoch: 1,
        max_attestation_recovery_epoch: 1,
        min_sig_alg: None,
        min_wrap_alg: None,
        revoked_pubkeys: std::collections::BTreeSet::new(),
        revoked_grants: std::collections::BTreeSet::new(),
        registry_url: Url::parse("https://registry.example").unwrap(),
        allowed_relay_urls: vec![Url::parse("https://relay.example").unwrap()],
        owner_signed_relay_urls: Vec::new(),
        pen_slug_binding: None,
        admission_voucher: None,
        freshness_attestation: None,
        status: PenLifecycleStatus::Active,
        directory: Some(DirectorySnapshot {
            pen_name: "My Farm".to_string(),
            pen_slug: "myfarm".to_string(),
            ..Default::default()
        }),
        directory_seq: 0,
        is_host: false,
        pending_invite_expires_at_unix: None,
        host_shares_pins: std::collections::BTreeMap::new(),
        cached_host_shares: std::collections::BTreeMap::new(),
        local_host_shares_seq: 0,
        pinned_share_hosts: std::collections::BTreeMap::new(),
        orphaned_share_slugs: std::collections::BTreeSet::new(),
        pinned_stream_hosts: std::collections::BTreeMap::new(),
        orphaned_stream_slugs: std::collections::BTreeSet::new(),
        auto_renew_grants: Vec::new(),
        auto_renew_audit: Vec::new(),
        pending_notices: Vec::new(),
        notified_member_devices: std::collections::BTreeSet::new(),
        notified_member_devices_seeded: false,
        owner_vault_sealed: false,
        ct_log_notice_shown: false,
        pending_restored_member_ids: std::collections::BTreeMap::new(),
        gmk: None,
    };
    rec.set_gmk(gmk).expect("set gmk");
    store.upsert_pen(rec).expect("upsert");

    // Trigger RevokeDevice(self) -> Quarantine!
    store
        .quarantine_pen(&group_id, "revoked by thief", Some(5))
        .expect("quarantine");

    let quarantined = store.get_pen(&group_id).expect("still present");
    assert!(quarantined.is_quarantined());
    assert!(
        quarantined.gmk().is_none(),
        "GMK must be cleared and zeroed"
    );
    assert!(
        quarantined.directory.is_none(),
        "cached directory must be purged"
    );
    assert_eq!(
        quarantined.device_pubkey,
        sk_transport.public_key(),
        "pen identity must be preserved"
    );
    assert_eq!(
        quarantined.pk_recovery, pk_recovery,
        "pk_recovery pin must be preserved"
    );

    // Wrong recovery key cannot lift quarantine.
    let wrong_rec = Ed25519SecretKey::generate().expect("wrong").public_key();
    let new_owner = Ed25519SecretKey::generate()
        .expect("new owner")
        .public_key();
    assert!(
        store
            .recover_from_quarantine(
                &group_id,
                &wrong_rec,
                2,
                new_owner,
                2,
                6,
                EntryHash([0xAB; 32]),
                Gmk::generate().unwrap(),
                DirectorySnapshot::default(),
            )
            .is_err()
    );

    // Genuine pinned pk_recovery lifts quarantine cleanly.
    let new_gmk = Gmk::generate().expect("new gmk");
    store
        .recover_from_quarantine(
            &group_id,
            &pk_recovery,
            2,
            new_owner,
            2,
            6,
            EntryHash([0xCD; 32]),
            new_gmk.clone(),
            DirectorySnapshot::default(),
        )
        .expect("recover");

    let active = store.get_pen(&group_id).expect("recovered");
    assert_eq!(active.status, PenLifecycleStatus::Active);
    assert_eq!(active.gmk(), Some(&new_gmk));
    assert_eq!(active.min_owner_epoch, 2);
    assert_eq!(
        active.genesis_pk_owner,
        sk_owner.public_key(),
        "immutable genesis_pk_owner pin must stay anchored to Genesis epoch 1"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pending_signed_op_persists_exact_canonical_cbor_bytes() {
    let dir = temp_dir("pending-op");
    let store = ClientStore::open(dir.clone()).expect("open store");

    let group_id = GroupId::generate().expect("gid");
    let sk_owner = Ed25519SecretKey::generate().expect("owner");
    let sk_dev = derive_pen_transport_key(&[0x11; 32], &group_id);
    let dev_kem = HybridKemKeyPair::generate().expect("dev kem");
    let rec_phrase = RecoveryPhrase::generate().expect("phrase");
    let rec_secrets = rec_phrase.derive_secrets();
    let rec_kem = HybridKemKeyPair::generate().expect("rec kem");
    let enc_dk = encrypt_recovery_dk(
        rec_secrets.kek_recovery(),
        &group_id,
        1,
        &rec_secrets.pk_recovery(),
        &rec_kem,
    )
    .expect("enc dk");

    let gmk = Gmk::generate().expect("gmk");
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let dev_ek = dev_kem.public_key().expect("dev ek");
    let rec_ek = rec_kem.public_key().expect("rec ek");
    let dev_pop = sign_device_pop(&sk_dev, &group_id, &dev_ek).expect("pop");
    let dev_wrap = wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &sk_dev.public_key()).expect("w1");
    let rec_wrap =
        wrap_gmk(&gmk, &rec_ek, &group_id, 1, 1, &rec_secrets.pk_recovery()).expect("w2");
    let dir_enc = encrypt_directory(
        &gmk,
        &group_id,
        1,
        1,
        1,
        &sk_owner.public_key(),
        &DirectorySnapshot::default(),
    )
    .expect("enc dir");

    let entry = UnsignedLogEntry {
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
            pk_recovery: rec_secrets.pk_recovery(),
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_ek,
            enc_dk_recovery: enc_dk,
            initial_device_pubkey: sk_dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek,
            initial_device_pop: dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: dir_enc,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                rec_secrets.sk_recovery(),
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
    .expect("sign genesis");

    let saved = store.persist_pending_op(&entry).expect("persist");
    let loaded = store
        .load_pending_op(&group_id, 1)
        .expect("load")
        .expect("present");
    assert_eq!(saved.canonical_cbor, loaded.canonical_cbor);
    assert_eq!(saved.entry_hash, loaded.entry_hash);

    store.clear_pending_op(&group_id, 1).expect("clear");
    assert!(
        store
            .load_pending_op(&group_id, 1)
            .expect("empty")
            .is_none()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn make_genesis_for_test(
    group_id: GroupId,
    sk_owner: &Ed25519SecretKey,
    rec_bundle: &GeneratedRecoveryBundle,
    sk_dev: &Ed25519SecretKey,
    dev_kem: &HybridKemKeyPair,
    gmk: &Gmk,
) -> SignedLogEntry {
    let dev_ek = dev_kem.public_key().unwrap();
    let dev_pop = sign_device_pop(sk_dev, &group_id, &dev_ek).unwrap();
    let dev_wrap = wrap_gmk(gmk, &dev_ek, &group_id, 1, 1, &sk_dev.public_key()).unwrap();
    let rec_wrap = wrap_gmk(
        gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let kc = compute_key_commit(&group_id, 1, 1, gmk);
    let dir = encrypt_directory(
        gmk,
        &group_id,
        1,
        1,
        1,
        &sk_owner.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    UnsignedLogEntry {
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
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: sk_dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek,
            initial_device_pop: dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit: kc,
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
    .sign(sk_owner)
    .unwrap()
}

#[test]
fn fake_pen_swap_forged_genesis_and_swapped_spine_rejected_fail_closed() {
    let dir = temp_dir("fake-pen-swap");
    let mut store = ClientStore::open(dir.clone()).expect("open store");

    let real_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, real_rec) = GeneratedRecoveryBundle::generate_for_genesis(
        &real_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let real_dev = derive_pen_transport_key(&[0x11; 32], &group_id);
    let real_kem = HybridKemKeyPair::generate().unwrap();
    let real_gmk = Gmk::generate().unwrap();
    let real_genesis = make_genesis_for_test(
        group_id,
        &real_owner,
        &real_rec,
        &real_dev,
        &real_kem,
        &real_gmk,
    );
    let mut real_state = AuthorityState::from_genesis(real_genesis.clone()).unwrap();
    let real_cp_blob = real_state.build_checkpoint_blob().unwrap();
    let real_cp_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: real_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: real_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: real_cp_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&real_owner)
    .unwrap();
    real_state
        .apply_entry(real_cp_entry.clone(), Some(real_cp_blob.clone()))
        .unwrap();

    let rec = PenClientRecord::new_active(
        group_id,
        real_state.genesis_hash(),
        "realpen".to_string(),
        "pens.example".to_string(),
        real_dev.public_key(),
        real_owner.public_key(),
        real_rec.pk_recovery,
        1,
        1,
        1,
        real_state.head_seq(),
        real_state.head_hash(),
        Url::parse("https://registry.example").unwrap(),
        vec![Url::parse("https://relay.example").unwrap()],
        None,
    );
    store.upsert_pen(rec).unwrap();

    // Legitimate full sync and cold-start spine pass pin verification.
    store
        .verify_and_sync_entries(
            &group_id,
            vec![
                (real_genesis.clone(), None),
                (real_cp_entry.clone(), Some(real_cp_blob.clone())),
            ],
        )
        .expect("genuine full sync passes");
    // Truncating below pinned head_seq=2 within owner_epoch=1 MUST fail closed!
    let trunc_err = store
        .verify_and_sync_entries(&group_id, vec![(real_genesis.clone(), None)])
        .expect_err("truncated intra-epoch log below pinned head_seq MUST fail closed");
    assert!(
        trunc_err.to_string().contains("rollback"),
        "expected rollback error, got: {trunc_err}"
    );
    store
        .verify_and_load_cold_start_spine(
            &group_id,
            &real_genesis,
            &[],
            &real_cp_entry,
            &real_cp_blob,
            &[],
        )
        .expect("genuine cold-start spine passes");

    // 1. Wave-1 deterministic group_id check rejects forging a Genesis with different root keys under group_id!
    let fake_owner = Ed25519SecretKey::generate().unwrap();
    let fake_rec =
        GeneratedRecoveryBundle::generate(&group_id, 1, WrapAlg::X25519MlKem768).unwrap();
    let fake_dev = Ed25519SecretKey::generate().unwrap();
    let fake_kem = HybridKemKeyPair::generate().unwrap();
    let fake_gmk = Gmk::generate().unwrap();
    let fake_genesis = make_genesis_for_test(
        group_id,
        &fake_owner,
        &fake_rec,
        &fake_dev,
        &fake_kem,
        &fake_gmk,
    );
    assert!(
        AuthorityState::from_genesis(fake_genesis.clone()).is_err(),
        "forged Genesis with mismatched root keys MUST be rejected by deterministic group_id check"
    );
    assert!(
        store
            .verify_and_sync_entries(&group_id, vec![(fake_genesis, None)])
            .is_err(),
        "forged Genesis under same group_id MUST be rejected fail-closed"
    );

    // 2. Alternate valid Genesis under the SAME (real_owner, real_rec) -> SAME group_id
    //    but DIFFERENT genesis_hash MUST still be rejected by Genesis hash pin!
    let alt_gmk = Gmk::generate().unwrap();
    let alt_genesis = make_genesis_for_test(
        group_id,
        &real_owner,
        &real_rec,
        &real_dev,
        &real_kem,
        &alt_gmk,
    );
    let alt_state = AuthorityState::from_genesis(alt_genesis.clone()).unwrap();
    assert_ne!(alt_state.genesis_hash(), real_state.genesis_hash());
    let alt_cp_blob = alt_state.build_checkpoint_blob().unwrap();
    let alt_cp_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: alt_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: real_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: alt_cp_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&real_owner)
    .unwrap();

    assert!(
        store
            .verify_and_sync_entries(&group_id, vec![(alt_genesis.clone(), None)])
            .is_err(),
        "swapped Genesis with different genesis_hash MUST be rejected fail-closed"
    );
    assert!(
        store
            .verify_and_load_cold_start_spine(
                &group_id,
                &alt_genesis,
                &[],
                &alt_cp_entry,
                &alt_cp_blob,
                &[],
            )
            .is_err(),
        "swapped cold-start spine under same group_id MUST be rejected fail-closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unpinned_authority_log_and_retired_owner_cold_start_fork_fail_closed() {
    use hogman_dag::{RotateOwnerOp, sign_acme_owner_rotate};

    let dir = temp_dir("unpinned-and-epoch-pin");
    let mut store = ClientStore::open(dir.clone()).expect("open store");

    let owner1 = Ed25519SecretKey::generate().unwrap();
    let owner2 = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner1.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let dev = derive_pen_transport_key(&[0x33; 32], &group_id);
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let gmk1 = Gmk::generate().unwrap();
    let genesis = make_genesis_for_test(group_id, &owner1, &rec_bundle, &dev, &dev_kem, &gmk1);
    let mut state_epoch1 = AuthorityState::from_genesis(genesis.clone()).unwrap();

    // 1. Calling save_pen_authority_log / load_pen_authority_log for an UNPINNED group_id MUST fail closed!
    assert!(
        store.save_pen_authority_log(&state_epoch1).is_err(),
        "save_pen_authority_log MUST fail closed when no PenClientRecord pin exists"
    );
    assert!(
        store.load_pen_authority_log(&group_id).is_err(),
        "load_pen_authority_log MUST fail closed when no PenClientRecord pin exists"
    );

    // Build an epoch-1 checkpoint (which a malicious registry might try to serve after RotateOwner!).
    let epoch1_cp_blob = state_epoch1.build_checkpoint_blob().unwrap();
    let epoch1_cp_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state_epoch1.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: epoch1_cp_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&owner1)
    .unwrap();
    state_epoch1
        .apply_entry(epoch1_cp_entry.clone(), Some(epoch1_cp_blob.clone()))
        .unwrap();

    // Pin the pen at epoch 1.
    let rec = PenClientRecord::new_active(
        group_id,
        state_epoch1.genesis_hash(),
        "epochpen".to_string(),
        "pens.example".to_string(),
        dev.public_key(),
        owner1.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        1,
        state_epoch1.head_seq(),
        state_epoch1.head_hash(),
        Url::parse("https://registry.example").unwrap(),
        vec![Url::parse("https://relay.example").unwrap()],
        None,
    );
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state_epoch1).unwrap();
    assert_eq!(store.get_pen(&group_id).unwrap().min_owner_epoch, 1);

    // Advance to owner_epoch = 2 via RotateOwner (seq 3) and checkpoint (seq 4).
    let mut state_epoch2 = state_epoch1.clone();
    let rec_secrets = rec_bundle.phrase.derive_secrets();
    let rec_sk = rec_secrets.sk_recovery();
    let gmk2 = Gmk::generate().unwrap();
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: state_epoch2.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &rec_bundle.ek_recovery,
                &group_id,
                2,
                2,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                3,
                2,
                2,
                &owner2.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(rec_sk, &group_id, 2, &owner2.public_key()),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                rec_sk,
                group_id,
                2,
                1,
                2,
                *state_epoch2.head_hash().as_bytes(),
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
    state_epoch2
        .apply_entry(rotate_entry.clone(), None)
        .unwrap();

    let epoch2_cp_blob = state_epoch2.build_checkpoint_blob().unwrap();
    let epoch2_cp_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 4,
        prev_hash: state_epoch2.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: owner2.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: epoch2_cp_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&owner2)
    .unwrap();
    state_epoch2
        .apply_entry(epoch2_cp_entry.clone(), Some(epoch2_cp_blob.clone()))
        .unwrap();

    // Saving epoch-2 state monotonically bumps min_owner_epoch from 1 -> 2 and persists it!
    store.save_pen_authority_log(&state_epoch2).unwrap();
    assert_eq!(store.get_pen(&group_id).unwrap().min_owner_epoch, 2);

    // Reload store from disk to prove min_owner_epoch=2 persisted!
    let mut reopened = ClientStore::open(dir.clone()).unwrap();
    assert_eq!(reopened.get_pen(&group_id).unwrap().min_owner_epoch, 2);

    // Legitimate epoch-2 cold-start spine succeeds!
    let loaded_epoch2 = reopened
        .verify_and_load_cold_start_spine(
            &group_id,
            &genesis,
            std::slice::from_ref(&rotate_entry),
            &epoch2_cp_entry,
            &epoch2_cp_blob,
            &[],
        )
        .expect("valid epoch-2 cold-start spine must pass");
    assert_eq!(loaded_epoch2.owner_epoch(), 2);

    // Retired-owner cold-start fork (owner_epoch=1 < min_owner_epoch=2) MUST FAIL CLOSED!
    assert!(
        reopened
            .verify_and_load_cold_start_spine(
                &group_id,
                &genesis,
                &[],
                &epoch1_cp_entry,
                &epoch1_cp_blob,
                &[],
            )
            .is_err(),
        "retired-owner cold-start fork with owner_epoch=1 < min_owner_epoch=2 MUST fail closed"
    );

    // Attempting to save older epoch-1 state back to disk MUST ALSO fail closed!
    assert!(
        reopened.save_pen_authority_log(&state_epoch1).is_err(),
        "saving downgraded owner_epoch=1 state after min_owner_epoch=2 MUST fail closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn control_plane_url_refuses_plaintext_http_by_default_and_restricts_opt_in_to_loopback() {
    let https_url = Url::parse("https://registry.example").unwrap();
    let loopback_v4 = Url::parse("http://127.0.0.1:8080").unwrap();
    let loopback_v6 = Url::parse("http://[::1]:8080").unwrap();
    let loopback_host = Url::parse("http://localhost:8080").unwrap();

    assert!(validate_control_plane_url("registry", &https_url, false).is_ok());
    assert!(validate_control_plane_url("registry", &loopback_v4, false).is_err());
    assert!(validate_control_plane_url("registry", &loopback_v4, true).is_ok());
    assert!(validate_control_plane_url("registry", &loopback_v6, true).is_ok());
    assert!(validate_control_plane_url("registry", &loopback_host, true).is_ok());

    for non_loopback in [
        "http://registry.example.com",
        "http://192.168.1.50:8080",
        "http://10.0.0.1:8080",
        "http://0.0.0.0:8080",
        "http://localhost.example.com:8080",
    ] {
        let url = Url::parse(non_loopback).unwrap();
        assert!(
            validate_control_plane_url("registry", &url, true).is_err(),
            "non-loopback {non_loopback} MUST be rejected even with allow_insecure_http=true"
        );
    }
}

#[test]
fn monotonic_intra_epoch_prefix_pin_blocks_rollback_and_fork_and_allows_rotate_owner() {
    use hogman_dag::{RotateOwnerOp, sign_acme_owner_rotate};

    let dir = temp_dir("prefix-pin");
    let mut store = ClientStore::open(dir.clone()).expect("open store");

    let owner1 = Ed25519SecretKey::generate().unwrap();
    let owner2 = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner1.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let owner_dev = derive_pen_transport_key(&[0x41; 32], &group_id);
    let owner_kem = HybridKemKeyPair::generate().unwrap();
    let gmk1 = Gmk::generate().unwrap();
    let genesis = make_genesis_for_test(
        group_id,
        &owner1,
        &rec_bundle,
        &owner_dev,
        &owner_kem,
        &gmk1,
    );
    let state_seq1 = AuthorityState::from_genesis(genesis.clone()).unwrap();

    // seq 2: AddDevice(bob)
    let bob_sk = Ed25519SecretKey::generate().unwrap();
    let bob_kem = HybridKemKeyPair::generate().unwrap();
    let bob_ek = bob_kem.public_key().unwrap();
    let add_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state_seq1.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: bob_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: bob_ek.clone(),
            device_pop: sign_device_pop(&bob_sk, &group_id, &bob_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk1, &bob_ek, &group_id, 1, 1, &bob_sk.public_key()).unwrap(),
        })),
    }
    .sign(&owner1)
    .unwrap();
    let mut state_seq2 = state_seq1.clone();
    state_seq2.apply_entry(add_bob.clone(), None).unwrap();

    // seq 3: RevokeDevice(bob)
    let gmk2 = Gmk::generate().unwrap();
    let revoke_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: state_seq2.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: bob_sk.public_key(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                2,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                1,
                2,
                3,
                &owner1.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            additional_device_pubkeys: std::collections::BTreeSet::new(),
        })),
    }
    .sign(&owner1)
    .unwrap();
    let mut state_seq3 = state_seq2.clone();
    state_seq3.apply_entry(revoke_bob.clone(), None).unwrap();
    let seq3_hash = state_seq3.head_hash();

    // Pin pen initially at seq 1, then advance monotonically to seq 3.
    let rec = PenClientRecord::new_active(
        group_id,
        state_seq1.genesis_hash(),
        "pinpen".to_string(),
        "pens.example".to_string(),
        owner_dev.public_key(),
        owner1.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        1,
        state_seq1.head_seq(),
        state_seq1.head_hash(),
        Url::parse("https://registry.example").unwrap(),
        vec![Url::parse("https://relay.example").unwrap()],
        None,
    );
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state_seq3).unwrap();
    let pinned = store.get_pen(&group_id).unwrap();
    assert_eq!(pinned.head_seq, 3);
    assert_eq!(pinned.head_hash, seq3_hash);
    assert_eq!(pinned.min_owner_epoch, 1);

    // 1. Intra-epoch truncation rollback (dropping RevokeDevice at seq 3) MUST fail closed
    //    on BOTH verify_and_sync_entries AND save_pen_authority_log without touching local log!
    let err_sync = store
        .verify_and_sync_entries(
            &group_id,
            vec![(genesis.clone(), None), (add_bob.clone(), None)],
        )
        .expect_err("truncated intra-epoch log MUST fail closed");
    assert!(err_sync.to_string().contains("rollback"), "got: {err_sync}");
    let err_save = store
        .save_pen_authority_log(&state_seq2)
        .expect_err("save_pen_authority_log MUST refuse intra-epoch rollback");
    assert!(err_save.to_string().contains("rollback"), "got: {err_save}");

    // Verify local record and persisted log remain intact at seq 3 with Bob revoked.
    let after_trunc = store.get_pen(&group_id).unwrap();
    assert_eq!(after_trunc.head_seq, 3);
    assert_eq!(after_trunc.head_hash, seq3_hash);
    let reloaded = store.load_pen_authority_log(&group_id).unwrap().unwrap();
    assert_eq!(reloaded.head_seq(), 3);
    assert!(reloaded.revoked_pubkeys().contains(&bob_sk.public_key()));

    // 2. Intra-epoch fork/equivocation (same head_seq=3 AND longer head_seq=4 on forked seq 3)
    //    MUST fail closed without overwriting local log!
    let charlie_sk = Ed25519SecretKey::generate().unwrap();
    let charlie_kem = HybridKemKeyPair::generate().unwrap();
    let charlie_ek = charlie_kem.public_key().unwrap();
    let fork_seq3 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: state_seq2.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: charlie_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: charlie_ek.clone(),
            device_pop: sign_device_pop(&charlie_sk, &group_id, &charlie_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(
                &gmk1,
                &charlie_ek,
                &group_id,
                1,
                1,
                &charlie_sk.public_key(),
            )
            .unwrap(),
        })),
    }
    .sign(&owner1)
    .unwrap();
    let mut forked_state = state_seq2.clone();
    forked_state.apply_entry(fork_seq3.clone(), None).unwrap();
    let err_fork_same_seq = store
        .verify_and_sync_entries(
            &group_id,
            vec![
                (genesis.clone(), None),
                (add_bob.clone(), None),
                (fork_seq3.clone(), None),
            ],
        )
        .expect_err("intra-epoch fork at pinned head_seq MUST fail closed");
    assert!(
        err_fork_same_seq.to_string().contains("fork/equivocation"),
        "got: {err_fork_same_seq}"
    );
    assert!(
        store.save_pen_authority_log(&forked_state).is_err(),
        "save_pen_authority_log MUST reject intra-epoch fork"
    );

    // Extend the fork to seq 4 (longer chain, still diverging at seq 3) -> MUST ALSO fail closed!
    let fork_cp_blob = forked_state.build_checkpoint_blob().unwrap();
    let fork_seq4_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 4,
        prev_hash: forked_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: fork_cp_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&owner1)
    .unwrap();
    let err_fork_longer = store
        .verify_and_sync_entries(
            &group_id,
            vec![
                (genesis.clone(), None),
                (add_bob.clone(), None),
                (fork_seq3.clone(), None),
                (fork_seq4_cp.clone(), Some(fork_cp_blob.clone())),
            ],
        )
        .expect_err("longer intra-epoch fork diverging at seq 3 MUST fail closed");
    assert!(
        err_fork_longer.to_string().contains("fork/equivocation"),
        "got: {err_fork_longer}"
    );
    // Even compacted at seq 4 right after the forked seq 3, prev_hash != seq3_hash fails closed!
    let err_fork_compacted = store
        .verify_and_load_cold_start_spine(
            &group_id,
            &genesis,
            &[],
            &fork_seq4_cp,
            &fork_cp_blob,
            &[],
        )
        .expect_err("compacted checkpoint immediately after forked seq 3 MUST fail closed");
    assert!(
        err_fork_compacted.to_string().contains("fork/equivocation"),
        "got: {err_fork_compacted}"
    );

    // 3. Honest compacted checkpoint at seq 4 chained onto seq 3 passes cleanly!
    let honest_cp_blob = state_seq3.build_checkpoint_blob().unwrap();
    let honest_cp_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 4,
        prev_hash: state_seq3.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: honest_cp_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&owner1)
    .unwrap();
    let compacted_ok = store
        .verify_and_load_cold_start_spine(
            &group_id,
            &genesis,
            &[],
            &honest_cp_entry,
            &honest_cp_blob,
            &[],
        )
        .expect("honest compacted checkpoint past pinned head_seq must succeed");
    assert_eq!(compacted_ok.head_seq(), 4);
    assert_eq!(store.get_pen(&group_id).unwrap().head_seq, 4);

    // 4. D-106 unconditional head_seq monotonicity: even if an alternate branch advances
    //    owner_epoch 1 -> 2, incoming.head_seq (2) < pinned.head_seq (4) MUST FAIL CLOSED!
    let rec_secrets = rec_bundle.phrase.derive_secrets();
    let rec_sk = rec_secrets.sk_recovery();
    let gmk_rot_bad = Gmk::generate().unwrap();
    let short_branch_rotate = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state_seq1.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 2, 2, &gmk_rot_bad),
            recovery_wrap: wrap_gmk(
                &gmk_rot_bad,
                &rec_bundle.ek_recovery,
                &group_id,
                2,
                2,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk_rot_bad,
                &group_id,
                2,
                2,
                2,
                &owner2.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(rec_sk, &group_id, 2, &owner2.public_key()),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                rec_sk,
                group_id,
                2,
                1,
                1,
                *state_seq1.head_hash().as_bytes(),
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
    assert!(
        store
            .verify_and_sync_entries(
                &group_id,
                vec![(genesis.clone(), None), (short_branch_rotate, None)],
            )
            .is_err(),
        "D-106: incoming.head_seq (2) < pinned.head_seq (4) MUST fail closed even across owner_epoch increment"
    );

    // 5. Genuine forward-only RotateOwner advancing owner_epoch 1 -> 2 at seq 5
    //    (chained onto compacted_ok at seq 4) MUST be accepted cleanly!
    let gmk_rot = Gmk::generate().unwrap();
    let next_gmk_epoch = compacted_ok.gmk_epoch() + 1;
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 5,
        prev_hash: compacted_ok.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: next_gmk_epoch,
            key_commit: compute_key_commit(&group_id, 2, next_gmk_epoch, &gmk_rot),
            recovery_wrap: wrap_gmk(
                &gmk_rot,
                &rec_bundle.ek_recovery,
                &group_id,
                2,
                next_gmk_epoch,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk_rot,
                &group_id,
                2,
                next_gmk_epoch,
                5,
                &owner2.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(rec_sk, &group_id, 2, &owner2.public_key()),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                rec_sk,
                group_id,
                2,
                1,
                4,
                *compacted_ok.head_hash().as_bytes(),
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

    let rotated = store
        .verify_and_load_cold_start_spine(
            &group_id,
            &genesis,
            &[],
            &honest_cp_entry,
            &honest_cp_blob,
            &[(rotate_entry, None)],
        )
        .expect("genuine forward-only RotateOwner at seq 5 must succeed");
    assert_eq!(rotated.owner_epoch(), 2);
    assert_eq!(rotated.head_seq(), 5);
    store.save_pen_authority_log(&rotated).unwrap();

    let after_rotate = store.get_pen(&group_id).unwrap();
    assert_eq!(after_rotate.min_owner_epoch, 2);
    assert_eq!(after_rotate.owner_epoch, 2);
    assert_eq!(after_rotate.head_seq, 5);
    assert_eq!(after_rotate.head_hash, rotated.head_hash());

    // Subsequent downgrade back to epoch 1 (even with higher seq=3) MUST fail closed!
    assert!(
        store
            .verify_and_sync_entries(
                &group_id,
                vec![(genesis, None), (add_bob, None), (revoke_bob, None)],
            )
            .is_err(),
        "replaying retired epoch-1 chain after RotateOwner MUST fail closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn m3_client_store_reload_merge_preserves_disjoint_updates_and_blocks_pin_regressions() {
    let dir = temp_dir("m3-dual-handle");
    let make_pen = |slug: &str, head_seq: u64, head_hash_byte: u8| {
        let gid = GroupId::generate().unwrap();
        let owner = Ed25519SecretKey::generate().unwrap().public_key();
        let dev = Ed25519SecretKey::generate().unwrap().public_key();
        let rec_pk = Ed25519SecretKey::generate().unwrap().public_key();
        PenClientRecord::new_active(
            gid,
            EntryHash([head_hash_byte.wrapping_add(1).max(1); 32]),
            slug.to_owned(),
            "pens.example".to_owned(),
            dev,
            owner,
            rec_pk,
            1,
            1,
            1,
            head_seq,
            EntryHash([head_hash_byte; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![Url::parse("https://relay.example").unwrap()],
            None,
        )
    };

    let pen1 = make_pen("penone", 1, 0x11);
    let pen2 = make_pen("pentwo", 1, 0x22);
    let gid1 = pen1.group_id;
    let gid2 = pen2.group_id;

    // Seed both pens on disk.
    {
        let mut init_store = ClientStore::open(dir.clone()).unwrap();
        init_store.upsert_pen(pen1.clone()).unwrap();
        init_store.upsert_pen(pen2.clone()).unwrap();
    }

    // 1. Disjoint concurrent writers:
    //    Store A opens with Pen 1 (head_seq=1) & Pen 2 (head_seq=1).
    //    Store B opens, advances Pen 2 to head_seq=5, directory_seq=3, and saves.
    //    Store A updates Pen 1 to head_seq=2 and saves.
    //    Reloading from disk MUST preserve Pen 1 (head_seq=2) AND Pen 2 (head_seq=5, dir_seq=3)!
    let mut store_a = ClientStore::open(dir.clone()).unwrap();
    let mut store_b = ClientStore::open(dir.clone()).unwrap();

    let mut pen2_b = store_b.get_pen(&gid2).unwrap().clone();
    pen2_b.head_seq = 5;
    pen2_b.head_hash = EntryHash([0x55; 32]);
    pen2_b.directory_seq = 3;
    store_b.upsert_pen(pen2_b).unwrap();

    let mut pen1_a = store_a.get_pen(&gid1).unwrap().clone();
    pen1_a.head_seq = 2;
    pen1_a.head_hash = EntryHash([0x21; 32]);
    store_a.upsert_pen(pen1_a).unwrap();

    let reloaded = ClientStore::open(dir.clone()).unwrap();
    assert_eq!(reloaded.get_pen(&gid1).unwrap().head_seq, 2);
    assert_eq!(
        reloaded.get_pen(&gid1).unwrap().head_hash,
        EntryHash([0x21; 32])
    );
    assert_eq!(reloaded.get_pen(&gid2).unwrap().head_seq, 5);
    assert_eq!(
        reloaded.get_pen(&gid2).unwrap().head_hash,
        EntryHash([0x55; 32])
    );
    assert_eq!(reloaded.get_pen(&gid2).unwrap().directory_seq, 3);

    // 2. Conflicting same-pen rollback:
    //    Store A (stale view: Pen 1 head_seq=2) vs Store B (advances Pen 1 to head_seq=5, dir_seq=4).
    //    Store A trying to upsert Pen 1 at head_seq=3 MUST FAIL CLOSED without clobbering disk!
    let mut stale_a = ClientStore::open(dir.clone()).unwrap();
    let mut writer_b = ClientStore::open(dir.clone()).unwrap();

    let mut pen1_b = writer_b.get_pen(&gid1).unwrap().clone();
    pen1_b.head_seq = 5;
    pen1_b.head_hash = EntryHash([0x51; 32]);
    pen1_b.directory_seq = 4;
    writer_b.upsert_pen(pen1_b).unwrap();

    let mut pen1_stale = stale_a.get_pen(&gid1).unwrap().clone();
    pen1_stale.head_seq = 3;
    pen1_stale.head_hash = EntryHash([0x31; 32]);
    let rollback_err = stale_a
        .upsert_pen(pen1_stale)
        .expect_err("M3: stale writer attempting head_seq rollback MUST fail closed");
    assert!(
        rollback_err.to_string().contains("rollback"),
        "expected rollback diagnostic, got: {rollback_err}"
    );
    assert_eq!(
        ClientStore::open(dir.clone())
            .unwrap()
            .get_pen(&gid1)
            .unwrap()
            .head_seq,
        5,
        "on-disk head_seq must remain 5 after rejected rollback"
    );

    // Also refuse directory_seq regression at matching head_seq=5!
    let mut pen1_dir_stale = stale_a.get_pen(&gid1).unwrap().clone();
    pen1_dir_stale.head_seq = 5;
    pen1_dir_stale.head_hash = EntryHash([0x51; 32]);
    pen1_dir_stale.directory_seq = 2;
    let dir_err = stale_a
        .upsert_pen(pen1_dir_stale)
        .expect_err("M3: stale writer attempting directory_seq rollback MUST fail closed");
    assert!(
        dir_err.to_string().contains("directory rollback"),
        "expected directory rollback diagnostic, got: {dir_err}"
    );
    assert_eq!(
        ClientStore::open(dir.clone())
            .unwrap()
            .get_pen(&gid1)
            .unwrap()
            .directory_seq,
        4
    );

    // Also refuse stale Active overwrite after another process Quarantined the pen!
    writer_b
        .quarantine_pen(&gid1, "revoked", Some(6))
        .expect("quarantine pen1");
    let mut pen1_active_stale = stale_a.get_pen(&gid1).unwrap().clone();
    pen1_active_stale.head_seq = 6;
    pen1_active_stale.head_hash = EntryHash([0x61; 32]);
    pen1_active_stale.status = PenLifecycleStatus::Active;
    let q_err = stale_a
        .upsert_pen(pen1_active_stale)
        .expect_err("M3: stale Active upsert MUST NOT clear concurrent Quarantine");
    assert!(
        q_err.to_string().contains("Quarantined/Frozen"),
        "got: {q_err}"
    );
    assert!(
        ClientStore::open(dir.clone())
            .unwrap()
            .get_pen(&gid1)
            .unwrap()
            .is_quarantined()
    );

    // 3. Pending-pen TTL cleanup race:
    //    If another process activates a pending pen (head_seq 0 -> 2),
    //    remove_pending_pen_if_still_pending MUST NOT delete it!
    let mut pending_pen = make_pen("pendpen", 0, 0x00);
    pending_pen.head_hash = EntryHash::ZERO;
    pending_pen.pending_invite_expires_at_unix = Some(100);
    let gid_pend = pending_pen.group_id;
    let mut cleaner = ClientStore::open(dir.clone()).unwrap();
    cleaner.upsert_pen(pending_pen).unwrap();

    let mut activator = ClientStore::open(dir.clone()).unwrap();
    let mut activated = activator.get_pen(&gid_pend).unwrap().clone();
    activated.head_seq = 2;
    activated.head_hash = EntryHash([0x77; 32]);
    activated.pending_invite_expires_at_unix = None;
    activator.upsert_pen(activated).unwrap();

    let removed = cleaner
        .remove_pending_pen_if_still_pending(&gid_pend, 200)
        .expect("conditional cleanup should succeed without error");
    assert!(
        !removed,
        "M3: remove_pending_pen_if_still_pending MUST NOT delete a pen activated concurrently"
    );
    assert_eq!(
        ClientStore::open(dir.clone())
            .unwrap()
            .get_pen(&gid_pend)
            .expect("activated pen must survive")
            .head_seq,
        2
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn m3_concurrent_threads_hammering_client_store_preserve_monotonicity_and_zero_corruption() {
    use std::sync::Arc;

    let dir = temp_dir("m3-thread-hammer");
    let worker_count = 6usize;
    let steps_per_worker = 15u64;

    let mut pen_ids = Vec::with_capacity(worker_count);
    {
        let mut init = ClientStore::open(dir.clone()).unwrap();
        for idx in 0..worker_count {
            let gid = GroupId::generate().unwrap();
            let owner = Ed25519SecretKey::generate().unwrap().public_key();
            let dev = Ed25519SecretKey::generate().unwrap().public_key();
            let rec_pk = Ed25519SecretKey::generate().unwrap().public_key();
            let rec = PenClientRecord::new_active(
                gid,
                EntryHash([(idx as u8) + 1; 32]),
                format!("tpen{idx}"),
                "pens.example".to_owned(),
                dev,
                owner,
                rec_pk,
                1,
                1,
                1,
                1,
                EntryHash([0x10; 32]),
                Url::parse("https://registry.example").unwrap(),
                vec![Url::parse("https://relay.example").unwrap()],
                None,
            );
            init.upsert_pen(rec).unwrap();
            pen_ids.push(gid);
        }
    }

    let shared_dir = Arc::new(dir.clone());
    let mut threads = Vec::with_capacity(worker_count);
    for (idx, gid) in pen_ids.iter().copied().enumerate() {
        let d = Arc::clone(&shared_dir);
        threads.push(std::thread::spawn(move || {
            let mut store = ClientStore::open((*d).clone()).expect("thread open");
            for step in 2..=steps_per_worker {
                let mut rec = store.get_pen(&gid).expect("pen present").clone();
                rec.head_seq = step;
                rec.head_hash =
                    EntryHash([(idx as u8).wrapping_mul(17).wrapping_add(step as u8); 32]);
                rec.directory_seq = step - 1;
                store.upsert_pen(rec).expect("monotonic upsert");
            }
        }));
    }

    for t in threads {
        t.join().expect("worker thread panicked");
    }

    let final_store = ClientStore::open(dir.clone()).expect("final open");
    assert_eq!(final_store.list_pens().len(), worker_count);
    for gid in pen_ids {
        let rec = final_store.get_pen(&gid).expect("pen survived");
        assert_eq!(rec.head_seq, steps_per_worker);
        assert_eq!(rec.directory_seq, steps_per_worker - 1);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn host_shares_pins_and_local_seq_enforce_monotonicity_and_reset_on_gmk_rotation() {
    let dir = temp_dir("host-shares-pins");
    let mut store = ClientStore::open(dir.clone()).expect("open store");
    let gid = GroupId::generate().unwrap();
    let owner = Ed25519SecretKey::generate().unwrap().public_key();
    let host_a = Ed25519SecretKey::generate().unwrap().public_key();
    let rec_pk = Ed25519SecretKey::generate().unwrap().public_key();

    let mut rec = PenClientRecord::new_active(
        gid,
        EntryHash([0x22; 32]),
        "myfarm".to_owned(),
        "pens.example".to_owned(),
        host_a,
        owner,
        rec_pk,
        1,
        1,
        1,
        1,
        EntryHash([0x33; 32]),
        Url::parse("https://registry.example").unwrap(),
        Vec::new(),
        None,
    );
    rec.host_shares_pins.insert(host_a, (1, 3));
    rec.local_host_shares_seq = 3;
    store.upsert_pen(rec.clone()).expect("initial upsert");

    // Same gmk_epoch with lower host_shares_pins MUST fail closed!
    let mut regressed_pin = store.get_pen(&gid).unwrap().clone();
    regressed_pin.host_shares_pins.insert(host_a, (1, 2));
    assert!(
        store.upsert_pen(regressed_pin).is_err(),
        "host_shares_pins regression within same gmk_epoch must fail closed"
    );

    // Same gmk_epoch with lower local_host_shares_seq MUST fail closed!
    let mut regressed_local = store.get_pen(&gid).unwrap().clone();
    regressed_local.local_host_shares_seq = 2;
    assert!(
        store.upsert_pen(regressed_local).is_err(),
        "local_host_shares_seq regression within same gmk_epoch must fail closed"
    );

    // Advancing gmk_epoch resets cleanly to seq=1 for new epoch.
    let mut next_epoch = store.get_pen(&gid).unwrap().clone();
    next_epoch.gmk_epoch = 2;
    next_epoch.head_seq = 2;
    next_epoch.head_hash = EntryHash([0x44; 32]);
    next_epoch.reset_host_shares_for_new_epoch();
    next_epoch.host_shares_pins.insert(host_a, (2, 1));
    next_epoch.local_host_shares_seq = 1;
    store
        .upsert_pen(next_epoch)
        .expect("advancing gmk_epoch allows clean reset");

    let saved = store.get_pen(&gid).unwrap();
    assert_eq!(saved.host_shares_pins.get(&host_a), Some(&(2, 1)));
    assert_eq!(saved.local_host_shares_seq, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cross_process_mutate_pen_atomic_and_upsert_preserve_host_shares_pins_and_reject_rollback() {
    use hogman_dag::{GrantId, HostShareEntry, HostShareKind};

    let dir = temp_dir("cross-process-mutate-atomic");
    let gid = GroupId::generate().unwrap();
    let owner = Ed25519SecretKey::generate().unwrap().public_key();
    let host_a = Ed25519SecretKey::generate().unwrap().public_key();
    let host_b = Ed25519SecretKey::generate().unwrap().public_key();
    let host_c = Ed25519SecretKey::generate().unwrap().public_key();
    let rec_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let grant_b = GrantId::generate().unwrap();

    let init_rec = PenClientRecord::new_active(
        gid,
        EntryHash([0x22; 32]),
        "myfarm".to_owned(),
        "pens.example".to_owned(),
        host_a,
        owner,
        rec_pk,
        1,
        1,
        1,
        1,
        EntryHash([0x33; 32]),
        Url::parse("https://registry.example").unwrap(),
        Vec::new(),
        None,
    );
    {
        let mut init_store = ClientStore::open(dir.clone()).expect("open init store");
        init_store.upsert_pen(init_rec).expect("seed pen");
    }

    // Process A and Process B open the same state directory concurrently.
    let mut store_a = ClientStore::open(dir.clone()).expect("open store A");
    let mut store_b = ClientStore::open(dir.clone()).expect("open store B");

    // Process B adds HostB pins, cached shares, anti-hijack pin, auto_renew_grants,
    // and increments local_host_shares_seq.
    let app_entry = HostShareEntry {
        slug: "app".to_owned(),
        kind: HostShareKind::Web,
        display_name: Some("App".to_owned()),
        stream_proto: None,
        default_port: None,
        stream_http_identity: false,
        stream_allow_relay: false,
    };
    store_b
        .mutate_pen_atomic(&gid, |rec| {
            rec.host_shares_pins.insert(host_b, (1, 5));
            rec.cached_host_shares
                .insert(host_b, vec![app_entry.clone()]);
            rec.pinned_share_hosts.insert("app".to_owned(), host_b);
            rec.record_auto_renew_grant(AutoRenewGrantRecord {
                grant_id: grant_b,
                host_pubkey: host_b,
                scope: AutoRenewScope::RootPen,
                ttl_days: 90,
                last_renewed_at_unix: 1_750_000_000,
                expires_at_unix: 1_757_776_000,
            });
            rec.local_host_shares_seq = 3;
            Ok(())
        })
        .expect("process B atomic mutation");

    // Process A (still holding stale pre-B in-memory snapshot!) runs an unrelated mutation
    // via mutate_pen_atomic -> MUST NOT lose ANY of Process B's pins, anti-hijack pins,
    // auto_renew_grants, or local_host_shares_seq, and MUST NOT falsely reject!
    let after_a = store_a
        .mutate_pen_atomic(&gid, |rec| {
            rec.directory_seq = 2;
            Ok(())
        })
        .expect("process A unrelated atomic mutation must succeed without clobbering B");
    assert_eq!(after_a.directory_seq, 2);
    assert_eq!(after_a.host_shares_pins.get(&host_b), Some(&(1, 5)));
    assert_eq!(
        after_a.cached_host_shares.get(&host_b),
        Some(&vec![app_entry.clone()])
    );
    assert_eq!(after_a.pinned_share_hosts.get("app"), Some(&host_b));
    assert_eq!(after_a.auto_renew_grants.len(), 1);
    assert_eq!(after_a.auto_renew_grants[0].grant_id, grant_b);
    assert_eq!(after_a.local_host_shares_seq, 3);

    // Also verify upsert_pen at equal head_seq preserves absent existing host_shares_pins,
    // cached_host_shares, and pinned_share_hosts entries rather than silently dropping them.
    let mut cand = store_a.get_pen(&gid).unwrap().clone();
    cand.host_shares_pins.remove(&host_b);
    cand.cached_host_shares.remove(&host_b);
    cand.pinned_share_hosts.remove("app");
    cand.host_shares_pins.insert(host_c, (1, 1));
    cand.pinned_share_hosts.insert("blog".to_owned(), host_c);
    store_a
        .upsert_pen(cand)
        .expect("upsert_pen at equal head_seq must merge absent pins");

    let persisted = ClientStore::open(dir.clone()).unwrap();
    let rec = persisted.get_pen(&gid).unwrap();
    assert_eq!(rec.host_shares_pins.get(&host_b), Some(&(1, 5)));
    assert_eq!(rec.host_shares_pins.get(&host_c), Some(&(1, 1)));
    assert_eq!(rec.cached_host_shares.get(&host_b), Some(&vec![app_entry]));
    assert_eq!(rec.pinned_share_hosts.get("app"), Some(&host_b));
    assert_eq!(rec.pinned_share_hosts.get("blog"), Some(&host_c));
    assert_eq!(rec.local_host_shares_seq, 3);

    // Explicit rollback of host_shares_pins[HostB] from seq 5 -> 4 MUST STILL fail closed!
    let mut rollback_cand = store_a.get_pen(&gid).unwrap().clone();
    rollback_cand.host_shares_pins.insert(host_b, (1, 4));
    let err_upsert = store_a
        .upsert_pen(rollback_cand)
        .expect_err("explicit host_shares_pins rollback via upsert_pen must fail closed");
    assert!(
        err_upsert.to_string().contains("host shares rollback"),
        "unexpected error: {err_upsert}"
    );
    let err_mutate = store_a
        .mutate_pen_atomic(&gid, |r| {
            r.host_shares_pins.insert(host_b, (1, 4));
            Ok(())
        })
        .expect_err("explicit host_shares_pins rollback via mutate_pen_atomic must fail closed");
    assert!(
        err_mutate.to_string().contains("host shares rollback"),
        "unexpected error: {err_mutate}"
    );

    // Explicit rollback of local_host_shares_seq 3 -> 2 MUST STILL fail closed!
    let err_local = store_a
        .mutate_pen_atomic(&gid, |r| {
            r.local_host_shares_seq = 2;
            Ok(())
        })
        .expect_err("explicit local_host_shares_seq rollback must fail closed");
    assert!(
        err_local.to_string().contains("local host shares rollback"),
        "unexpected error: {err_local}"
    );

    let final_disk = ClientStore::open(dir.clone()).unwrap();
    let final_rec = final_disk.get_pen(&gid).unwrap();
    assert_eq!(final_rec.host_shares_pins.get(&host_b), Some(&(1, 5)));
    assert_eq!(final_rec.local_host_shares_seq, 3);

    // Verify AutoRenewGrantRecord deserializes legacy JSON without `ttl_days` using default 90.
    let legacy_ar_json = serde_json::json!({
        "grant_id": grant_b,
        "host_pubkey": host_b,
        "scope": { "kind": "root_pen" },
        "last_renewed_at_unix": 1_750_000_000i64,
        "expires_at_unix": 1_757_776_000i64,
    });
    let parsed_ar: AutoRenewGrantRecord = serde_json::from_value(legacy_ar_json).unwrap();
    assert_eq!(parsed_ar.ttl_days, 90);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn checkpoint_prefix_pin_blocks_unlinked_same_epoch_compaction_and_accepts_chained_or_freshness_attested()
 {
    use hogman_dag::{FRESHNESS_MAX_TTL_SECS, sign_freshness_attestation};

    let dir = temp_dir("checkpoint-prefix-pin");
    let mut store = ClientStore::open(dir.clone()).expect("open store");

    let owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) =
        GeneratedRecoveryBundle::generate_for_genesis(&owner.public_key(), WrapAlg::X25519MlKem768)
            .unwrap();
    let dev1 = Ed25519SecretKey::generate().unwrap();
    let kem1 = HybridKemKeyPair::generate().unwrap();
    let gmk1 = Gmk::generate().unwrap();

    // Seq 1: Genesis
    let genesis = make_genesis_for_test(group_id, &owner, &rec_bundle, &dev1, &kem1, &gmk1);
    let mut full_state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let genesis_hash = full_state.genesis_hash();

    // Helper to add a device at next seq.
    let add_dev = |st: &mut AuthorityState| -> SignedLogEntry {
        let d = Ed25519SecretKey::generate().unwrap();
        let k = HybridKemKeyPair::generate().unwrap();
        let ek = k.public_key().unwrap();
        let pop = sign_device_pop(&d, &group_id, &ek).unwrap();
        let w = wrap_gmk(
            &gmk1,
            &ek,
            &group_id,
            st.owner_epoch(),
            st.gmk_epoch(),
            &d.public_key(),
        )
        .unwrap();
        let e = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: st.head_seq() + 1,
            prev_hash: st.head_hash(),
            owner_epoch: st.owner_epoch(),
            recovery_epoch: st.recovery_epoch(),
            author: owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: d.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host: false,
                device_wrap: w,
            })),
        }
        .sign(&owner)
        .unwrap();
        st.apply_entry(e.clone(), None).unwrap();
        e
    };

    // Seq 2: AddDevice
    let _e2 = add_dev(&mut full_state);
    let state_at_2 = full_state.clone();

    // Pin client record at seq 2 with verified head & prefix_chain_hash.
    let mut rec = PenClientRecord::new_active(
        group_id,
        genesis_hash,
        "cpfarm".to_owned(),
        "pens.example".to_owned(),
        dev1.public_key(),
        owner.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        1,
        state_at_2.head_seq(),
        state_at_2.head_hash(),
        Url::parse("https://registry.example").unwrap(),
        Vec::new(),
        None,
    );
    rec.record_verified_authority_head(&state_at_2);
    assert!(!rec.head_is_checkpoint);
    assert_eq!(
        rec.prefix_chain_hash,
        Some(state_at_2.prefix_chain_hash().0)
    );
    store.upsert_pen(rec.clone()).unwrap();

    // Seq 3: EmitCheckpoint #1 (direct +1 from seq 2).
    let cp1_blob = full_state.build_checkpoint_blob().unwrap();
    let cp1_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: full_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp1_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&owner)
    .unwrap();
    full_state
        .apply_entry(cp1_entry.clone(), Some(cp1_blob.clone()))
        .unwrap();

    // 1. Direct +1 compacted checkpoint (seq 2 -> cp1 at seq 3) MUST SUCCEED and pin head_is_checkpoint!
    let compacted_cp1 = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp1_entry),
        Some(&cp1_blob),
        &genesis_hash,
        &owner.public_key(),
        1,
        &[],
    )
    .unwrap();
    rec.verify_authority_state(&compacted_cp1)
        .expect("direct +1 checkpoint chaining must succeed");

    // Wrong pinned prefix_chain_hash at seq 2 MUST FAIL even when prev_hash matches!
    let mut wrong_pch_rec = rec.clone();
    wrong_pch_rec.prefix_chain_hash = Some([0xEE; 32]);
    let err_pch = wrong_pch_rec
        .verify_authority_state(&compacted_cp1)
        .expect_err("mismatched prefix_chain_hash before +1 checkpoint must fail closed");
    assert!(
        err_pch.to_string().contains("prefix_chain_hash"),
        "unexpected error: {err_pch}"
    );

    // Advance record to checkpoint #1 (seq 3).
    let mut rec_at_cp1 = rec.clone();
    rec_at_cp1.record_verified_authority_head(&compacted_cp1);
    assert!(rec_at_cp1.head_is_checkpoint);
    assert_eq!(rec_at_cp1.head_seq, 3);

    // Seq 4: AddDevice, Seq 5: AddDevice, Seq 6: EmitCheckpoint #2 (chained to cp1 at seq 3!).
    let _e4 = add_dev(&mut full_state);
    let _e5 = add_dev(&mut full_state);
    let cp2_blob = full_state.build_checkpoint_blob().unwrap();
    assert_eq!(cp2_blob.prev_checkpoint_seq, Some(3));
    assert_eq!(
        cp2_blob.prev_checkpoint_hash,
        Some(cp1_entry.entry_hash().unwrap())
    );
    let cp2_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 6,
        prev_hash: full_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp2_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&owner)
    .unwrap();
    full_state
        .apply_entry(cp2_entry.clone(), Some(cp2_blob.clone()))
        .unwrap();

    let compacted_cp2 = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp2_entry),
        Some(&cp2_blob),
        &genesis_hash,
        &owner.public_key(),
        1,
        &[],
    )
    .unwrap();

    // 2. Checkpoint-to-checkpoint chaining (cp1 at seq 3 -> cp2 at seq 6) MUST SUCCEED!
    rec_at_cp1
        .verify_authority_state(&compacted_cp2)
        .expect("checkpoint-to-checkpoint chaining must succeed");

    // Wrong prev_checkpoint_hash (client pinned a different hash at seq 3) MUST FAIL!
    let mut forked_cp1_rec = rec_at_cp1.clone();
    forked_cp1_rec.head_hash = EntryHash([0xAA; 32]);
    let err_prev_cp = forked_cp1_rec
        .verify_authority_state(&compacted_cp2)
        .expect_err("wrong prev_checkpoint_hash must fail closed");
    assert!(
        err_prev_cp.to_string().contains("prev_checkpoint_hash"),
        "unexpected error: {err_prev_cp}"
    );

    // 3. Same-epoch unlinked compaction (client pinned at non-checkpoint seq 2, incoming cp2 at
    //    seq 6 has prev_checkpoint_seq=Some(3) != Some(2) and seq != 3) MUST BE REJECTED!
    let err_unlinked = rec
        .verify_authority_state(&compacted_cp2)
        .expect_err("same-epoch unlinked compacted jump (seq 2 -> cp seq 6) must fail closed");
    assert!(
        err_unlinked.to_string().contains("unlinked compaction")
            || err_unlinked.to_string().contains("fork/equivocation"),
        "unexpected error: {err_unlinked}"
    );

    // 4. Same-epoch unlinked compaction WITH valid recovery-signed FreshnessAttestation covering
    //    head_seq >= cp2.seq (seq 6) MUST SUCCEED!
    let now_unix = 1_780_000_000i64;
    let valid_att = sign_freshness_attestation(
        &rec_bundle.sk_recovery,
        group_id,
        1,
        1,
        compacted_cp2.head_seq(),
        compacted_cp2.head_hash().0,
        now_unix,
        now_unix + FRESHNESS_MAX_TTL_SECS,
    )
    .unwrap();
    rec.verify_authority_state_with_freshness(&compacted_cp2, Some((&valid_att, now_unix + 60)))
        .expect("same-epoch unlinked compaction authorized by recovery FreshnessAttestation must succeed");

    // Stale FreshnessAttestation whose head_seq < cp2.blob.seq MUST STILL FAIL!
    let stale_att = sign_freshness_attestation(
        &rec_bundle.sk_recovery,
        group_id,
        1,
        1,
        cp1_entry.body.seq,
        cp1_entry.entry_hash().unwrap().0,
        now_unix,
        now_unix + FRESHNESS_MAX_TTL_SECS,
    )
    .unwrap();
    let err_stale_att = rec
        .verify_authority_state_with_freshness(&compacted_cp2, Some((&stale_att, now_unix + 60)))
        .expect_err("FreshnessAttestation below checkpoint seq must be rejected");
    assert!(
        err_stale_att
            .to_string()
            .contains("does not cover compacted checkpoint"),
        "unexpected error: {err_stale_att}"
    );

    // 5. Forged genesis_hash on record vs checkpoint MUST FAIL!
    let mut wrong_genesis_rec = rec_at_cp1.clone();
    wrong_genesis_rec.genesis_hash = EntryHash([0x99; 32]);
    assert!(
        wrong_genesis_rec
            .verify_authority_state(&compacted_cp2)
            .is_err(),
        "forged/mismatched genesis_hash must be rejected"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn security_preaudit_h1_h2_m7_checkpoint_freshness_epoch_prev_cp_gate_and_quarantine_recovery() {
    use hogman_dag::{
        AddDeviceOp, CheckpointBlob, EmitCheckpointOp, FRESHNESS_MAX_TTL_SECS,
        GeneratedRecoveryBundle, GenesisOp, HybridKemKeyPair, LogOp, PROTOCOL_VERSION,
        RotateOwnerOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_acme_owner_rotate, sign_device_pop, sign_freshness_attestation, sign_pen_slug_binding,
        wrap_gmk,
    };

    let dir = temp_dir("preaudit-h1-h2-m7");
    let mut store = ClientStore::open(dir.clone()).unwrap();

    let owner1 = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner1.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let dev1 = Ed25519SecretKey::generate().unwrap();
    let dev1_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let gmk1 = Gmk::generate().unwrap();

    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner1.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: dev1.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev1_ek.clone(),
            initial_device_pop: sign_device_pop(&dev1, &group_id, &dev1_ek).unwrap(),
            initial_device_is_host: false,
            initial_device_wrap: wrap_gmk(&gmk1, &dev1_ek, &group_id, 1, 1, &dev1.public_key())
                .unwrap(),
            recovery_wrap: wrap_gmk(
                &gmk1,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                1,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
            directory: encrypt_directory(
                &gmk1,
                &group_id,
                1,
                1,
                1,
                &owner1.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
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
    .sign(&owner1)
    .unwrap();
    let genesis_hash = genesis.entry_hash().unwrap();

    let add_dev = |st: &mut AuthorityState, signer: &Ed25519SecretKey, gmk: &Gmk| {
        let d = Ed25519SecretKey::generate().unwrap();
        let ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let pop = sign_device_pop(&d, &group_id, &ek).unwrap();
        let w = wrap_gmk(
            gmk,
            &ek,
            &group_id,
            st.owner_epoch(),
            st.gmk_epoch(),
            &d.public_key(),
        )
        .unwrap();
        let e = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: st.head_seq() + 1,
            prev_hash: st.head_hash(),
            owner_epoch: st.owner_epoch(),
            recovery_epoch: st.recovery_epoch(),
            author: signer.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: d.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host: false,
                device_wrap: w,
            })),
        }
        .sign(signer)
        .unwrap();
        st.apply_entry(e, None).unwrap();
    };

    let emit_cp =
        |st: &AuthorityState, signer: &Ed25519SecretKey, blob: &CheckpointBlob| -> SignedLogEntry {
            UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: blob.seq,
                prev_hash: blob.prev_hash,
                owner_epoch: st.owner_epoch(),
                recovery_epoch: st.recovery_epoch(),
                author: signer.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                    checkpoint_blob_hash: blob.blob_hash().unwrap(),
                }),
            }
            .sign(signer)
            .unwrap()
        };

    // Advance epoch 1 all the way to seq 10 and mint a valid owner_epoch=1 attestation at head_seq=10.
    let mut ep1_state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    add_dev(&mut ep1_state, &owner1, &gmk1); // seq 2 (non-checkpoint)
    let ep1_at_2 = ep1_state.clone();
    for _ in 0..8 {
        add_dev(&mut ep1_state, &owner1, &gmk1);
    }
    assert_eq!(ep1_state.head_seq(), 10);

    let now_unix = 1_780_000_000i64;
    let att_ep1_seq10 = sign_freshness_attestation(
        &rec_bundle.sk_recovery,
        group_id,
        1,
        1,
        ep1_state.head_seq(),
        ep1_state.head_hash().0,
        now_unix,
        now_unix + FRESHNESS_MAX_TTL_SECS,
    )
    .unwrap();

    // --- HIGH #2: Forged CheckpointBlob claiming prev_checkpoint_seq == Some(pin.head_seq)
    //     against a NON-checkpoint pin (head_is_checkpoint == false) MUST BE REJECTED! ---
    let mut rec_ep1_seq2 = PenClientRecord::new_active(
        group_id,
        genesis_hash,
        "auditfarm".to_owned(),
        "pens.example".to_owned(),
        dev1.public_key(),
        owner1.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        1,
        ep1_at_2.head_seq(),
        ep1_at_2.head_hash(),
        Url::parse("https://registry.example").unwrap(),
        Vec::new(),
        None,
    );
    rec_ep1_seq2.record_verified_authority_head(&ep1_at_2);
    assert!(!rec_ep1_seq2.head_is_checkpoint);

    let mut ep1_at_4 = ep1_at_2.clone();
    add_dev(&mut ep1_at_4, &owner1, &gmk1); // seq 3
    add_dev(&mut ep1_at_4, &owner1, &gmk1); // seq 4
    let mut forged_prev_cp_blob = ep1_at_4.build_checkpoint_blob().unwrap();
    assert_eq!(forged_prev_cp_blob.seq, 5);
    // Forge prev_checkpoint_seq/hash pointing at non-checkpoint seq 2!
    forged_prev_cp_blob.prev_checkpoint_seq = Some(ep1_at_2.head_seq());
    forged_prev_cp_blob.prev_checkpoint_hash = Some(ep1_at_2.head_hash());
    let forged_prev_cp_entry = emit_cp(&ep1_at_4, &owner1, &forged_prev_cp_blob);
    let cold_forged_prev_cp = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&forged_prev_cp_entry),
        Some(&forged_prev_cp_blob),
        &genesis_hash,
        &owner1.public_key(),
        1,
        &[],
    )
    .unwrap();
    let err_h2 = rec_ep1_seq2
        .verify_authority_state(&cold_forged_prev_cp)
        .expect_err("forged prev_checkpoint_seq targeting non-checkpoint pin MUST be rejected");
    assert!(
        err_h2.to_string().contains("unlinked compaction")
            || err_h2.to_string().contains("fork/equivocation"),
        "unexpected error: {err_h2}"
    );

    // --- HIGH #1: Valid owner_epoch=1 attestation with head_seq=10 CANNOT bypass
    //     a forged owner_epoch=2 compacted checkpoint at seq=15! ---
    let owner2 = Ed25519SecretKey::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let next_gmk_epoch = ep1_state.gmk_epoch() + 1;
    let rot_op = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: ep1_state.head_seq() + 1,
        prev_hash: ep1_state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: next_gmk_epoch,
            key_commit: compute_key_commit(&group_id, 2, next_gmk_epoch, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &rec_bundle.ek_recovery,
                &group_id,
                2,
                next_gmk_epoch,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                2,
                next_gmk_epoch,
                ep1_state.head_seq() + 1,
                &owner2.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec_bundle.sk_recovery,
                &group_id,
                2,
                &owner2.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                2,
                1,
                ep1_state.head_seq(),
                *ep1_state.head_hash().as_bytes(),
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
    .sign(&rec_bundle.sk_recovery)
    .unwrap();

    let mut ep2_base = ep1_state.clone();
    ep2_base.apply_entry(rot_op.clone(), None).unwrap();
    assert_eq!(ep2_base.owner_epoch(), 2);
    assert_eq!(ep2_base.head_seq(), 11);

    // Honest client pinned on owner_epoch=2 at seq 12.
    let mut ep2_honest = ep2_base.clone();
    add_dev(&mut ep2_honest, &owner2, &gmk2); // seq 12
    let mut rec_ep2_seq12 = rec_ep1_seq2.clone();
    rec_ep2_seq12.owner_epoch = 2;
    rec_ep2_seq12.min_owner_epoch = 2;
    rec_ep2_seq12.pk_owner = owner2.public_key();
    rec_ep2_seq12.gmk_epoch = next_gmk_epoch;
    rec_ep2_seq12.record_verified_authority_head(&ep2_honest);
    assert_eq!(rec_ep2_seq12.head_seq, 12);
    assert!(!rec_ep2_seq12.head_is_checkpoint);

    // Forged owner_epoch=2 branch diverging from seq 11 and compacting at seq 15.
    let mut ep2_forged = ep2_base.clone();
    add_dev(&mut ep2_forged, &owner2, &gmk2); // seq 12 (divergent)
    add_dev(&mut ep2_forged, &owner2, &gmk2); // seq 13
    add_dev(&mut ep2_forged, &owner2, &gmk2); // seq 14
    let forged_cp_blob = ep2_forged.build_checkpoint_blob().unwrap();
    assert_eq!(forged_cp_blob.seq, 15);
    let forged_cp_entry = emit_cp(&ep2_forged, &owner2, &forged_cp_blob);
    let cold_forged_cp = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis.clone(), rot_op.clone()],
        Some(&forged_cp_entry),
        Some(&forged_cp_blob),
        &genesis_hash,
        &owner1.public_key(),
        2,
        &[],
    )
    .unwrap();
    assert_eq!(cold_forged_cp.owner_epoch(), 2);
    assert_eq!(cold_forged_cp.head_seq(), 15);

    let err_h1 = rec_ep2_seq12
        .verify_authority_state_with_freshness(
            &cold_forged_cp,
            Some((&att_ep1_seq10, now_unix + 60)),
        )
        .expect_err("owner_epoch=1 attestation (head_seq=10) MUST NOT bypass owner_epoch=2 checkpoint at seq=15");
    assert!(
        err_h1.to_string().contains("owner_epoch"),
        "expected owner_epoch mismatch error, got: {err_h1}"
    );

    // --- MEDIUM #7: ClientStore::recover_from_quarantine resets stale prior-epoch fields
    //     (head_is_checkpoint, prefix_chain_hash, pen_slug_binding, freshness_attestation)
    //     and passes subsequent verify_authority_state at the new epoch! ---
    let mut pre_quarantine_rec = rec_ep1_seq2.clone();
    pre_quarantine_rec.head_is_checkpoint = true;
    pre_quarantine_rec.prefix_chain_hash = Some([0xAB; 32]);
    pre_quarantine_rec.pen_slug_binding =
        Some(sign_pen_slug_binding(&owner1, group_id, 1, "auditfarm").unwrap());
    pre_quarantine_rec.freshness_attestation = Some(att_ep1_seq10.clone());
    pre_quarantine_rec.set_gmk(gmk1).unwrap();
    store.upsert_pen(pre_quarantine_rec).unwrap();
    store
        .quarantine_pen(&group_id, "simulated owner compromise", Some(2))
        .unwrap();

    store
        .recover_from_quarantine(
            &group_id,
            &rec_bundle.pk_recovery,
            2,
            owner2.public_key(),
            next_gmk_epoch,
            ep2_honest.head_seq(),
            ep2_honest.head_hash(),
            gmk2,
            DirectorySnapshot::default(),
        )
        .expect("recover_from_quarantine must succeed");

    let recovered = store.get_pen(&group_id).expect("recovered pen record");
    assert!(
        !recovered.head_is_checkpoint,
        "head_is_checkpoint must reset to false"
    );
    assert!(
        recovered.prefix_chain_hash.is_none(),
        "prefix_chain_hash must reset to None"
    );
    assert!(
        recovered.pen_slug_binding.is_none(),
        "stale retired-owner pen_slug_binding must reset to None"
    );
    assert!(
        recovered.freshness_attestation.is_none(),
        "stale prior-epoch freshness_attestation must reset to None"
    );
    recovered
        .verify_authority_state(&ep2_honest)
        .expect("post-recovery record must verify cleanly against new-epoch AuthorityState");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn b1_b2_cli_record_verifies_embedded_freshness_advances_high_water_mark_and_rejects_replay() {
    use hogman_dag::{
        RotateOwnerOp, RotateRecoveryKeyOp, sign_acme_owner_rotate, sign_acme_recovery_rotate,
        sign_epoch_freshness_attestation,
    };

    let dir = temp_dir("b1-b2-cli-freshness");
    let mut store = ClientStore::open(dir.clone()).expect("open store");
    let owner1 = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec1) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner1.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let dev1 = derive_pen_transport_key(&[0x33; 32], &group_id);
    let dev1_kem = HybridKemKeyPair::generate().unwrap();
    let gmk1 = Gmk::generate().unwrap();
    let genesis = make_genesis_for_test(group_id, &owner1, &rec1, &dev1, &dev1_kem, &gmk1);
    let genesis_hash = genesis.entry_hash().unwrap();
    let ep1_state = AuthorityState::from_genesis(genesis).unwrap();

    let mut rec = PenClientRecord::new_active(
        group_id,
        genesis_hash,
        "freshpen".to_owned(),
        "pens.example".to_owned(),
        dev1.public_key(),
        owner1.public_key(),
        rec1.pk_recovery,
        1,
        1,
        1,
        1,
        genesis_hash,
        Url::parse("https://registry.example").unwrap(),
        vec![],
        None,
    );
    rec.record_verified_authority_head(&ep1_state);
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&ep1_state).unwrap();

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 60;

    // RotateOwner (1 -> 2)
    let mut state = ep1_state.clone();
    let owner2 = Ed25519SecretKey::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let rot_own = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: genesis_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec1.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rec1.ek_recovery, &group_id, 2, 2, &rec1.pk_recovery)
                .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                2,
                2,
                2,
                &owner2.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec1.sk_recovery,
                &group_id,
                2,
                &owner2.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec1.sk_recovery,
                group_id,
                2,
                1,
                1,
                *genesis_hash.as_bytes(),
                now_unix,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rec1.sk_recovery)
    .unwrap();
    let rot_own_hash = rot_own.entry_hash().unwrap();
    state.apply_entry(rot_own, None).unwrap();

    // RotateRecoveryKey (1 -> 2)
    let rec2 = GeneratedRecoveryBundle::generate(&group_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk3 = Gmk::generate().unwrap();
    let (owner_sig, old_rec_sig) = sign_acme_recovery_rotate(
        &owner2,
        &rec1.sk_recovery,
        &group_id,
        2,
        2,
        &rec2.pk_recovery,
    );
    let rot_rec = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: rot_own_hash,
        owner_epoch: 2,
        recovery_epoch: 2,
        author: owner2.public_key(),
        co_signer: Some(rec1.pk_recovery),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
            new_recovery_epoch: 2,
            pk_recovery_new: rec2.pk_recovery,
            pk_recovery_new_alg: SigAlg::Ed25519,
            ek_recovery_new: rec2.ek_recovery.clone(),
            enc_dk_recovery_new: rec2.enc_dk_recovery.clone(),
            gmk_epoch: 3,
            key_commit: compute_key_commit(&group_id, 2, 3, &gmk3),
            recovery_wrap: wrap_gmk(&gmk3, &rec2.ek_recovery, &group_id, 2, 3, &rec2.pk_recovery)
                .unwrap(),
            directory: encrypt_directory(
                &gmk3,
                &group_id,
                2,
                3,
                3,
                &owner2.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_recovery_rotate_owner_sig: owner_sig,
            ns1_recovery_rotate_old_sig: old_rec_sig,
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                group_id,
                2,
                2,
                2,
                *rot_own_hash.as_bytes(),
                now_unix,
            )
            .unwrap(),
        })),
    }
    .co_sign(&owner2, &rec1.sk_recovery)
    .unwrap();
    state.apply_entry(rot_rec, None).unwrap();

    store.save_pen_authority_log(&state).unwrap();
    let updated = store.get_pen(&group_id).unwrap();
    assert_eq!(updated.max_attestation_owner_epoch, 2);
    assert_eq!(updated.max_attestation_recovery_epoch, 2);

    // Replaying epoch-1 state against updated persisted record MUST fail closed!
    assert!(
        updated.verify_authority_state(&ep1_state).is_err(),
        "replaying epoch-1 state against epoch-2 CLI record MUST fail closed"
    );
    let mut hwm_only = PenClientRecord::new_active(
        group_id,
        genesis_hash,
        "freshpen".to_owned(),
        "pens.example".to_owned(),
        dev1.public_key(),
        owner1.public_key(),
        rec1.pk_recovery,
        1,
        1,
        1,
        1,
        genesis_hash,
        Url::parse("https://registry.example").unwrap(),
        vec![],
        None,
    );
    hwm_only.max_attestation_owner_epoch = 2;
    assert!(
        hwm_only.verify_authority_state(&ep1_state).is_err(),
        "max_attestation_owner_epoch=2 MUST reject epoch-1 attestation unconditionally"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lower_cli_plus_one_checkpoint_rejects_dropped_revocations_and_lowered_alg_floors() {
    use hogman_dag::{
        AddDeviceOp, CheckpointBlob, EntryVerifier, GrantId, IssueCertGrantOp, RaiseAlgFloorOp,
        RevokeDeviceOp, RevokeGrantOp, sign_acme_root_grant,
    };

    struct PermissiveVerifier;
    impl EntryVerifier for PermissiveVerifier {
        fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> hogman_dag::Result<EntryHash> {
            let hash = entry.body.entry_hash()?;
            entry
                .body
                .author
                .verify_strict(hash.as_bytes(), &entry.signature)?;
            Ok(hash)
        }
        fn check_sig_alg_supported(&self, _sig_alg: SigAlg) -> hogman_dag::Result<()> {
            Ok(())
        }
        fn check_wrap_alg_supported(&self, _wrap_alg: WrapAlg) -> hogman_dag::Result<()> {
            Ok(())
        }
    }

    let owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) =
        GeneratedRecoveryBundle::generate_for_genesis(&owner.public_key(), WrapAlg::X25519MlKem768)
            .unwrap();
    let host = Ed25519SecretKey::generate().unwrap();
    let host_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let gmk1 = Gmk::generate().unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: host.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek.clone(),
            initial_device_pop: sign_device_pop(&host, &group_id, &host_ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk1, &host_ek, &group_id, 1, 1, &host.public_key())
                .unwrap(),
            recovery_wrap: wrap_gmk(
                &gmk1,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                1,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
            directory: encrypt_directory(
                &gmk1,
                &group_id,
                1,
                1,
                1,
                &owner.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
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
    .sign(&owner)
    .unwrap();
    let genesis_hash = genesis.entry_hash().unwrap();
    let mut state = AuthorityState::from_genesis(genesis.clone()).unwrap();

    // Add peer, revoke peer, issue grant, revoke grant.
    let peer = Ed25519SecretKey::generate().unwrap();
    let peer_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let add_peer = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: peer.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: peer_ek.clone(),
            device_pop: sign_device_pop(&peer, &group_id, &peer_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk1, &peer_ek, &group_id, 1, 1, &peer.public_key()).unwrap(),
        })),
    }
    .sign(&owner)
    .unwrap();
    state.apply_entry(add_peer, None).unwrap();

    let gmk2 = Gmk::generate().unwrap();
    let rev_peer = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: peer.public_key(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                2,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                1,
                2,
                3,
                &owner.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            additional_device_pubkeys: std::collections::BTreeSet::new(),
        })),
    }
    .sign(&owner)
    .unwrap();
    state.apply_entry(rev_peer, None).unwrap();

    let grant_id = GrantId([0x88; 16]);
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 86_400;
    let issue_grant = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 4,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id,
            host_pubkey: host.public_key(),
            expires_at_unix: exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner,
                &group_id,
                1,
                &grant_id,
                &host.public_key(),
                exp,
            ),
        }),
    }
    .sign(&owner)
    .unwrap();
    state.apply_entry(issue_grant, None).unwrap();

    let rev_grant = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 5,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::RevokeGrant(RevokeGrantOp { grant_id }),
    }
    .sign(&owner)
    .unwrap();
    state.apply_entry(rev_grant, None).unwrap();

    let mut pin_rec = PenClientRecord::new_active(
        group_id,
        genesis_hash,
        "cpcheck".to_owned(),
        "pens.example".to_owned(),
        host.public_key(),
        owner.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        2,
        state.head_seq(),
        state.head_hash(),
        Url::parse("https://registry.example").unwrap(),
        vec![],
        None,
    );
    pin_rec.record_verified_authority_head(&state);

    let emit_cp = |blob: &CheckpointBlob| -> SignedLogEntry {
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: blob.seq,
            prev_hash: blob.prev_hash,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob.blob_hash().unwrap(),
            }),
        }
        .sign(&owner)
        .unwrap()
    };

    // 1. Forged +1 checkpoint dropping revoked_pubkeys MUST be rejected!
    let mut drop_pk_blob = state.build_checkpoint_blob().unwrap();
    drop_pk_blob.revoked_pubkeys.remove(&peer.public_key());
    let drop_pk_cp = emit_cp(&drop_pk_blob);
    let cold_drop_pk = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&drop_pk_cp),
        Some(&drop_pk_blob),
        &genesis_hash,
        &owner.public_key(),
        1,
        &[],
    )
    .unwrap();
    assert!(
        pin_rec.verify_authority_state(&cold_drop_pk).is_err(),
        "+1 checkpoint dropping revoked_pubkeys MUST be rejected by CLI"
    );

    // 2. Forged +1 checkpoint dropping revoked_grants MUST be rejected!
    let mut drop_gr_blob = state.build_checkpoint_blob().unwrap();
    drop_gr_blob.revoked_grants.remove(&grant_id);
    let drop_gr_cp = emit_cp(&drop_gr_blob);
    let cold_drop_gr = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&drop_gr_cp),
        Some(&drop_gr_blob),
        &genesis_hash,
        &owner.public_key(),
        1,
        &[],
    )
    .unwrap();
    assert!(
        pin_rec.verify_authority_state(&cold_drop_gr).is_err(),
        "+1 checkpoint dropping revoked_grants MUST be rejected by CLI"
    );

    // 3. Forged +1 checkpoint lowering min_sig_alg or min_wrap_alg MUST be rejected!
    let (alg_gid, alg_rec) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner.public_key(),
        WrapAlg::ReservedHybridTier2,
    )
    .unwrap();
    let mut alg_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    alg_ek.wrap_alg = WrapAlg::ReservedHybridTier2;
    let alg_pop = sign_device_pop(&host, &alg_gid, &alg_ek).unwrap();
    let alg_gmk = Gmk::generate().unwrap();
    let mut alg_host_wrap =
        wrap_gmk(&alg_gmk, &alg_ek, &alg_gid, 1, 1, &host.public_key()).unwrap();
    alg_host_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let mut alg_rec_wrap = wrap_gmk(
        &alg_gmk,
        &alg_rec.ek_recovery,
        &alg_gid,
        1,
        1,
        &alg_rec.pk_recovery,
    )
    .unwrap();
    alg_rec_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let alg_genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_gid,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: Some(WrapAlg::ReservedHybridTier2),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner.public_key(),
            owner_key_alg: SigAlg::HybridEd25519MlDsa65,
            pk_recovery: alg_rec.pk_recovery,
            recovery_key_alg: SigAlg::HybridEd25519MlDsa65,
            ek_recovery: alg_rec.ek_recovery.clone(),
            enc_dk_recovery: alg_rec.enc_dk_recovery.clone(),
            initial_device_pubkey: host.public_key(),
            initial_device_key_alg: SigAlg::HybridEd25519MlDsa65,
            initial_device_ek: alg_ek,
            initial_device_pop: alg_pop,
            initial_device_is_host: true,
            initial_device_wrap: alg_host_wrap,
            recovery_wrap: alg_rec_wrap,
            key_commit: compute_key_commit(&alg_gid, 1, 1, &alg_gmk),
            directory: encrypt_directory(
                &alg_gmk,
                &alg_gid,
                1,
                1,
                1,
                &owner.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &alg_rec.sk_recovery,
                alg_gid,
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
    .sign(&owner)
    .unwrap();
    let mut alg_state =
        AuthorityState::from_genesis_with_verifier(alg_genesis.clone(), &PermissiveVerifier)
            .unwrap();
    let raise = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_gid,
        seq: 2,
        prev_hash: alg_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: None,
        op: LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
            new_min_wrap_alg: WrapAlg::ReservedHybridTier2,
        }),
    }
    .sign(&owner)
    .unwrap();
    alg_state
        .apply_entry_with_verifier(raise, None, &PermissiveVerifier)
        .unwrap();
    let mut alg_pin_rec = PenClientRecord::new_active(
        alg_gid,
        alg_state.genesis_hash(),
        "algcheck".to_owned(),
        "pens.example".to_owned(),
        host.public_key(),
        owner.public_key(),
        alg_rec.pk_recovery,
        1,
        1,
        1,
        alg_state.head_seq(),
        alg_state.head_hash(),
        Url::parse("https://registry.example").unwrap(),
        vec![],
        None,
    );
    alg_pin_rec.record_verified_authority_head(&alg_state);

    let mut lower_sig_blob = alg_state.build_checkpoint_blob().unwrap();
    lower_sig_blob.min_sig_alg = SigAlg::Ed25519;
    let lower_sig_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_gid,
        seq: lower_sig_blob.seq,
        prev_hash: lower_sig_blob.prev_hash,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: lower_sig_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&owner)
    .unwrap();
    let cold_lower_sig = AuthorityState::from_spine_and_checkpoint_with_pin_and_verifier(
        std::slice::from_ref(&alg_genesis),
        Some(&lower_sig_cp),
        Some(&lower_sig_blob),
        &alg_state.genesis_hash(),
        &alg_state.genesis_pk_owner(),
        1,
        &[],
        &PermissiveVerifier,
    )
    .unwrap();
    assert!(
        alg_pin_rec.verify_authority_state(&cold_lower_sig).is_err(),
        "+1 checkpoint lowering min_sig_alg MUST be rejected by CLI"
    );

    let mut lower_wrap_blob = alg_state.build_checkpoint_blob().unwrap();
    lower_wrap_blob.min_wrap_alg = WrapAlg::X25519MlKem768;
    let lower_wrap_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_gid,
        seq: lower_wrap_blob.seq,
        prev_hash: lower_wrap_blob.prev_hash,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: lower_wrap_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&owner)
    .unwrap();
    let cold_lower_wrap = AuthorityState::from_spine_and_checkpoint_with_pin_and_verifier(
        std::slice::from_ref(&alg_genesis),
        Some(&lower_wrap_cp),
        Some(&lower_wrap_blob),
        &alg_state.genesis_hash(),
        &alg_state.genesis_pk_owner(),
        1,
        &[],
        &PermissiveVerifier,
    )
    .unwrap();
    assert!(
        alg_pin_rec
            .verify_authority_state(&cold_lower_wrap)
            .is_err(),
        "+1 checkpoint lowering min_wrap_alg MUST be rejected by CLI"
    );
}

#[test]
fn n4_pending_notices_cap_256_overflow_preserved_notified_set_and_bounded_client_state() {
    use crate::state::{MAX_PENDING_NOTICES, PendingNotice};

    let group_id = GroupId::generate().unwrap();
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let mut rec = PenClientRecord::new_active(
        group_id,
        EntryHash([0x42; 32]),
        "cappen".to_owned(),
        "pens.example".to_owned(),
        dev_sk.public_key(),
        sk_owner.public_key(),
        Ed25519SecretKey::generate().unwrap().public_key(),
        1,
        1,
        1,
        1,
        EntryHash([0x43; 32]),
        Url::parse("https://registry.example").unwrap(),
        Vec::new(),
        None,
    );

    // 1. Enqueue 260 distinct NewMemberDevice notices -> strictly capped at MAX_PENDING_NOTICES (256),
    //    folding excess into NewMemberDeviceOverflow without dropping a single notice!
    for i in 0..260u32 {
        let mut pk_bytes = [0u8; 32];
        pk_bytes[..4].copy_from_slice(&i.to_be_bytes());
        let pk_hex = hex::encode(pk_bytes);
        assert!(rec.enqueue_pending_notice(PendingNotice::NewMemberDevice {
            handle: "alice".to_owned(),
            device_name: format!("dev-{i}"),
            device_pubkey_hex: pk_hex,
            fingerprint: format!("0000-{i:04}"),
        }));
    }
    assert_eq!(rec.pending_notices.len(), MAX_PENDING_NOTICES);
    let individual_count = rec
        .pending_notices
        .iter()
        .filter(|n| matches!(n, PendingNotice::NewMemberDevice { .. }))
        .count();
    let overflow_count: u64 = rec
        .pending_notices
        .iter()
        .filter_map(|n| match n {
            PendingNotice::NewMemberDeviceOverflow { count } => Some(*count),
            _ => None,
        })
        .sum();
    assert_eq!(individual_count, MAX_PENDING_NOTICES - 1);
    assert_eq!(
        individual_count as u64 + overflow_count,
        260,
        "N4: all 260 notices must be accounted for across individual + overflow entries"
    );

    // Enqueue HostingEnabled on a full 256-entry queue -> still <= 256 and nothing dropped!
    assert!(rec.enqueue_pending_notice(PendingNotice::HostingEnabled));
    assert_eq!(rec.pending_notices.len(), MAX_PENDING_NOTICES);
    assert!(
        rec.pending_notices
            .iter()
            .any(|n| matches!(n, PendingNotice::HostingEnabled))
    );
    let individual_after_host = rec
        .pending_notices
        .iter()
        .filter(|n| matches!(n, PendingNotice::NewMemberDevice { .. }))
        .count();
    let overflow_after_host: u64 = rec
        .pending_notices
        .iter()
        .filter_map(|n| match n {
            PendingNotice::NewMemberDeviceOverflow { count } => Some(*count),
            _ => None,
        })
        .sum();
    assert_eq!(individual_after_host as u64 + overflow_after_host, 260);

    // 2. zeroize_gmk_and_caches MUST preserve notified_member_devices + seeded flag!
    rec.notified_member_devices.insert(dev_sk.public_key());
    rec.notified_member_devices_seeded = true;
    rec.zeroize_gmk_and_caches();
    assert!(
        rec.notified_member_devices_seeded
            && rec.notified_member_devices.contains(&dev_sk.public_key()),
        "N4: zeroize_gmk_and_caches must preserve notified_member_devices across Frozen/Quarantine"
    );

    // 3. client_state.json read is strictly bounded to 32 MiB!
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("hm-state-cap-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    let state_file = dir.join("client_state.json");
    let f = std::fs::File::create(&state_file).unwrap();
    f.set_len((32 * 1024 * 1024 + 1) as u64).unwrap();
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mode_err = ClientStore::open(dir.clone())
            .expect_err("CC-10: client_state.json with unsafe mode 0644 must fail closed");
        assert!(
            mode_err.to_string().contains("unsafe mode"),
            "expected unsafe mode error for 0644 client_state.json, got: {mode_err}"
        );
        std::fs::set_permissions(&state_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let err = ClientStore::open(dir.clone())
        .expect_err("N4: client_state.json exceeding 32 MiB must fail closed");
    assert!(
        err.to_string().contains("exceeds maximum") && err.to_string().contains("33554432"),
        "expected 32 MiB cap error for oversized client_state.json, got: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn equivocation_freeze_proof_cannot_be_overwritten_within_same_owner_epoch() {
    use hogman_dag::{SetDeviceHostOp, sign_genesis_freshness_attestation};
    use std::time::{SystemTime, UNIX_EPOCH};

    let dir = temp_dir("equiv-freeze-monotone");
    let mut store = ClientStore::open(dir.clone()).expect("open store");
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (gid, bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let gmk = Gmk::generate().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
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
            pk_recovery: bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: bundle.ek_recovery.clone(),
            enc_dk_recovery: bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: dev_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek.clone(),
            initial_device_pop: sign_device_pop(&dev_sk, &gid, &dev_ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk, &dev_ek, &gid, 1, 1, &dev_sk.public_key()).unwrap(),
            recovery_wrap: wrap_gmk(&gmk, &bundle.ek_recovery, &gid, 1, 1, &bundle.pk_recovery)
                .unwrap(),
            key_commit: compute_key_commit(&gid, 1, 1, &gmk),
            directory: encrypt_directory(
                &gmk,
                &gid,
                1,
                1,
                1,
                &sk_owner.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &bundle.sk_recovery,
                gid,
                now - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&sk_owner)
    .unwrap();

    let mut clean_state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let bob_sk = Ed25519SecretKey::generate().unwrap();
    let bob_kem = HybridKemKeyPair::generate().unwrap();
    let bob_ek = bob_kem.public_key().unwrap();
    let seq2_add = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 2,
        prev_hash: clean_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: bob_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: bob_ek.clone(),
            device_pop: sign_device_pop(&bob_sk, &gid, &bob_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk, &bob_ek, &gid, 1, 1, &bob_sk.public_key()).unwrap(),
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    let seq2_conflict = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 2,
        prev_hash: clean_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: dev_sk.public_key(),
            is_host: false,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    clean_state.apply_entry(seq2_add.clone(), None).unwrap();

    store
        .upsert_pen(PenClientRecord::new_active(
            gid,
            clean_state.genesis_hash(),
            "freezepen".to_owned(),
            "pens.example".to_owned(),
            dev_sk.public_key(),
            sk_owner.public_key(),
            bundle.pk_recovery,
            1,
            1,
            1,
            clean_state.head_seq(),
            clean_state.head_hash(),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        ))
        .unwrap();
    store.save_pen_authority_log(&clean_state).unwrap();

    // Ingesting active-epoch conflicting seq 2 freezes and persists the cryptographic proof.
    let frozen_state = store
        .verify_and_ingest_entries(&gid, vec![(seq2_conflict, None)])
        .expect("conflicting seq 2 freezes local log");
    assert!(frozen_state.is_frozen());
    assert_eq!(frozen_state.equiv_seq(), Some(2));

    // A concurrent writer syncing clean entries [1, 2] within the same owner_epoch MUST fail
    // closed and NEVER erase the persisted equivocation freeze proof.
    assert!(
        store
            .verify_and_sync_entries(&gid, vec![(genesis, None), (seq2_add, None)])
            .is_err(),
        "verify_and_sync_entries must refuse overwriting frozen log within same owner_epoch"
    );
    assert!(
        store.save_pen_authority_log(&clean_state).is_err(),
        "save_pen_authority_log must refuse overwriting frozen log within same owner_epoch"
    );

    let mut reopened = ClientStore::open(dir.clone()).unwrap();
    let reloaded = reopened
        .load_pen_authority_log(&gid)
        .unwrap()
        .expect("persisted log");
    assert!(reloaded.is_frozen());
    assert_eq!(reloaded.equiv_seq(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn perf003_validated_authority_cache_hit_invalidation_security_and_freshness_recheck() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    use hogman_dag::{FRESHNESS_MAX_TTL_SECS, SetDeviceHostOp, sign_freshness_attestation};

    let dir = temp_dir("perf003-cache");
    let mut store = ClientStore::open(dir.clone()).expect("open store");
    let sk_owner = Ed25519SecretKey::generate().expect("owner");
    let (gid, bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .expect("bundle");
    let dev_sk = derive_pen_transport_key(&[0x31; 32], &gid);
    let dev_kem = HybridKemKeyPair::generate().expect("dev kem");
    let gmk = Gmk::generate().expect("gmk");

    let genesis = make_genesis_for_test(gid, &sk_owner, &bundle, &dev_sk, &dev_kem, &gmk);
    let mut state = AuthorityState::from_genesis(genesis).expect("genesis state");

    let rec = PenClientRecord::new_active(
        gid,
        state.genesis_hash(),
        "cachepen".to_owned(),
        "pens.example".to_owned(),
        dev_sk.public_key(),
        sk_owner.public_key(),
        bundle.pk_recovery,
        1,
        1,
        1,
        state.head_seq(),
        state.head_hash(),
        Url::parse("https://registry.example").unwrap(),
        vec![],
        None,
    );
    store.upsert_pen(rec).expect("upsert");
    store.save_pen_authority_log(&state).expect("save log");

    let rec1 = store.get_pen(&gid).unwrap().clone();
    let cache = ValidatedAuthorityCache::new();

    // 1. Cache hit returns the exact same Arc<AuthorityState> (`Arc::ptr_eq`).
    let first = cache
        .get_or_load_readonly(&store, &rec1)
        .expect("initial load")
        .expect("present");
    let second = cache
        .get_or_load_readonly(&store, &rec1)
        .expect("cached load")
        .expect("present");
    assert!(
        Arc::ptr_eq(&first, &second),
        "second lookup with unchanged file_stamp and pins MUST hit ValidatedAuthorityCache"
    );
    assert_eq!(second.head_seq(), 1);

    // 2. Atomic file rewrite invalidates cache (even with new seq AND with identical content).
    let set_host = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: dev_sk.public_key(),
            is_host: true,
        }),
    }
    .sign(&sk_owner)
    .expect("sign seq 2");
    state.apply_entry(set_host, None).expect("apply seq 2");
    store.save_pen_authority_log(&state).expect("save seq 2");
    let rec2 = store.get_pen(&gid).unwrap().clone();

    let after_append = cache
        .get_or_load_readonly(&store, &rec2)
        .expect("load after atomic rewrite")
        .expect("present");
    assert!(!Arc::ptr_eq(&first, &after_append));
    assert_eq!(after_append.head_seq(), 2);

    // Rewriting identical bytes via atomic_write_private replaces the inode -> must invalidate!
    let log_path = store.authority_log_path(&gid);
    let raw_log_bytes = std::fs::read(&log_path).expect("read log bytes");
    atomic_write_private(&log_path, &raw_log_bytes).expect("atomic rewrite same bytes");
    let after_same_bytes_rewrite = cache
        .get_or_load_readonly(&store, &rec2)
        .expect("reload after same-bytes atomic rewrite")
        .expect("present");
    assert!(
        !Arc::ptr_eq(&after_append, &after_same_bytes_rewrite),
        "atomic file replacement with a new inode MUST invalidate cached Arc"
    );

    // 3. `chmod 0644` invalidates cache and fails closed with unsafe mode error.
    std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
    let chmod_err = cache
        .get_or_load_readonly(&store, &rec2)
        .expect_err("chmod 0644 MUST fail closed");
    assert!(
        chmod_err.to_string().contains("unsafe mode"),
        "expected unsafe mode error on chmod 0644, got: {chmod_err}"
    );
    // Restoring 0600 reloads fresh Arc (confirming entry was evicted on chmod 0644).
    std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
    let after_chmod_restore = cache
        .get_or_load_readonly(&store, &rec2)
        .expect("reload after restoring 0600")
        .expect("present");
    assert!(
        !Arc::ptr_eq(&after_same_bytes_rewrite, &after_chmod_restore),
        "chmod 0644 MUST evict the previous cache entry"
    );

    // 4. Symlink swap invalidates cache and fails closed (`O_NOFOLLOW`, never follows symlinks).
    let decoy_path = dir.join("decoy-log.json");
    atomic_write_private(&decoy_path, &raw_log_bytes).expect("write 0600 decoy");
    std::fs::remove_file(&log_path).expect("unlink real log");
    std::os::unix::fs::symlink(&decoy_path, &log_path).expect("symlink swap");
    let symlink_err = cache
        .get_or_load_readonly(&store, &rec2)
        .expect_err("symlink swap MUST fail closed");
    assert!(
        symlink_err.to_string().contains("symlink")
            || symlink_err.to_string().contains("non-regular"),
        "expected symlink/non-regular error on symlink swap, got: {symlink_err}"
    );
    std::fs::remove_file(&log_path).expect("unlink symlink");
    atomic_write_private(&log_path, &raw_log_bytes).expect("restore real log");
    let after_symlink_restore = cache
        .get_or_load_readonly(&store, &rec2)
        .expect("reload after restoring real file")
        .expect("present");
    assert!(!Arc::ptr_eq(&after_chmod_restore, &after_symlink_restore));

    // 5. Pen status change invalidates cache (even with unchanged file_stamp and head pins).
    let mut rec_quarantined = rec2.clone();
    rec_quarantined.status = PenLifecycleStatus::Quarantined {
        reason: "revoked".to_owned(),
        revoked_at_seq: Some(2),
        webview_cache_purged: true,
    };
    let after_status_change = cache
        .get_or_load_readonly(&store, &rec_quarantined)
        .expect("reload after status change")
        .expect("present");
    assert!(
        !Arc::ptr_eq(&after_symlink_restore, &after_status_change),
        "pen status change MUST invalidate cached Arc"
    );

    // 6. Freshness attestation & revocation re-check ALWAYS runs on cache hit (same file_stamp,
    //    same head_seq/head_hash/owner_epoch/status).
    let warm_hit_base = cache
        .get_or_load_readonly(&store, &rec2)
        .expect("warm cache with rec2")
        .expect("present");
    let warm_hit_check = cache
        .get_or_load_readonly(&store, &rec2)
        .expect("verify warm cache hit")
        .expect("present");
    assert!(Arc::ptr_eq(&warm_hit_base, &warm_hit_check));

    // 6a. Raising max_attestation_owner_epoch without changing file/head/status MUST fail
    //     `verify_authority_state` on cache hit (never bypass freshness check!).
    let mut rec_raised_att_hwm = rec2.clone();
    rec_raised_att_hwm.max_attestation_owner_epoch = 2;
    assert!(
        cache.get_or_load_readonly(&store, &rec_raised_att_hwm).is_err(),
        "cache hit MUST re-verify freshness attestation high-water mark via verify_authority_state"
    );

    // Re-warm cache and verify newly pinned revocation MUST fail on cache hit.
    let warm2 = cache
        .get_or_load_readonly(&store, &rec2)
        .expect("re-warm cache")
        .expect("present");
    assert!(!Arc::ptr_eq(&warm_hit_base, &warm2));
    let mut rec_new_revocation = rec2.clone();
    let other_dev = Ed25519SecretKey::generate().unwrap().public_key();
    rec_new_revocation.revoked_pubkeys.insert(other_dev);
    assert!(
        cache.get_or_load_readonly(&store, &rec_new_revocation).is_err(),
        "cache hit MUST re-verify pinned revoked_pubkeys via verify_authority_state"
    );

    // 6b. Explicitly verify FreshnessAttestation TTL expiry against a cached AuthorityState.
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let cached_state = cache
        .get_or_load_readonly(&store, &rec2)
        .expect("warm cache for TTL check")
        .expect("present");
    let att = sign_freshness_attestation(
        &bundle.sk_recovery,
        gid,
        1,
        1,
        cached_state.head_seq(),
        *cached_state.head_hash().as_bytes(),
        now_unix - 10,
        now_unix + 60,
    )
    .expect("sign freshness attestation");
    assert!(
        cached_state.verify_freshness_attestation(&att, now_unix).is_ok(),
        "valid freshness attestation must pass before expiry"
    );
    assert!(
        cached_state
            .verify_freshness_attestation(&att, now_unix + FRESHNESS_MAX_TTL_SECS)
            .is_err(),
        "expired freshness attestation must fail closed against cached AuthorityState"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phase2a_hot_key_backend_name_matches_platform_and_magic_header() {
    use super::{HGDP1_HOT_KEY_MAGIC, hot_key_backend_name, open_hot_keychain_readonly};

    assert_eq!(HGDP1_HOT_KEY_MAGIC, b"HGDP1");
    #[cfg(windows)]
    assert_eq!(hot_key_backend_name(), "windows-dpapi");
    #[cfg(not(windows))]
    assert_eq!(hot_key_backend_name(), "local-file");

    let dir = temp_dir("hot-backend-label");
    let ro = open_hot_keychain_readonly(&dir);
    assert_eq!(ro.backend_name(), hot_key_backend_name());
    assert!(!dir.exists());
}

#[cfg(windows)]
#[test]
fn live_windows_dpapi_hot_keychain_roundtrip_rename_cross_slot_and_tamper() {
    use super::{
        HGDP1_HOT_KEY_MAGIC, HotKeySlot, HotKeychainStore, KeySyncPolicy,
        encode_hybrid_kem_keypair, open_hot_keychain, open_hot_keychain_readonly,
    };

    let dir = temp_dir("win-dpapi-hot");
    let hot = open_hot_keychain(&dir).expect("open hot keychain");
    assert_eq!(hot.backend_name(), "windows-dpapi");

    let gid1 = GroupId::generate().unwrap();
    let gid2 = GroupId::generate().unwrap();
    let door_id = [0xABu8; 16];

    let seed = [0x33u8; 32];
    let gmk = [0x44u8; 32];
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_kem_bytes = encode_hybrid_kem_keypair(&dev_kem).unwrap();
    let mut door_bytes = Vec::with_capacity(dev_kem_bytes.len() + 32);
    door_bytes.extend_from_slice(&dev_kem_bytes);
    door_bytes.extend_from_slice(&[0x55u8; 32]);

    let entries: Vec<(HotKeySlot, Vec<u8>)> = vec![
        (HotKeySlot::DeviceTransportMasterSeed, seed.to_vec()),
        (HotKeySlot::DeviceHybridKem(gid1), dev_kem_bytes.to_vec()),
        (HotKeySlot::PenGmk(gid1), gmk.to_vec()),
        (HotKeySlot::DoorHybridKem(door_id), door_bytes),
    ];

    // 1. Store all 4 hot key classes, verify raw files carry HGDP1 magic and hide plaintext,
    //    and round-trip cleanly.
    for (slot, plain) in &entries {
        hot.store_hot_secret(slot, KeySyncPolicy::ThisDeviceOnlyNonSynchronizable, plain)
            .expect("store hot secret via Windows DPAPI");
        let file_path = dir.join("keys").join(format!("{}.key", slot.slot_id()));
        let raw = std::fs::read(&file_path).expect("read raw DPAPI file");
        assert!(
            raw.starts_with(HGDP1_HOT_KEY_MAGIC),
            "hot slot '{}' must start with HGDP1 magic",
            slot.slot_id()
        );
        assert!(raw.len() > HGDP1_HOT_KEY_MAGIC.len());
        assert!(
            !raw.windows(plain.len().min(32))
                .any(|w| w == &plain[..plain.len().min(32)]),
            "raw DPAPI file for '{}' must not expose plaintext secret bytes",
            slot.slot_id()
        );

        let loaded = hot
            .load_hot_secret(slot)
            .expect("load hot secret")
            .expect("hot secret present");
        assert_eq!(loaded.as_slice(), plain.as_slice());
    }

    // 2. Relocating state_dir (rename) MUST still decrypt all 4 hot slots cleanly because
    //    state_dir is deliberately excluded from DPAPI entropy!
    let moved_dir = temp_dir("win-dpapi-hot-moved");
    let _ = std::fs::remove_dir_all(&moved_dir);
    std::fs::rename(&dir, &moved_dir).expect("rename state_dir");
    let moved_hot = open_hot_keychain_readonly(&moved_dir);
    for (slot, plain) in &entries {
        let loaded = moved_hot
            .load_hot_secret(slot)
            .expect("load hot secret after state_dir rename")
            .expect("hot secret present after rename");
        assert_eq!(loaded.as_slice(), plain.as_slice());
    }

    // 3. Cross-slot transplant (copying gid1's GMK DPAPI blob into gid2's GMK slot) MUST fail closed!
    let gmk1_path = moved_dir
        .join("keys")
        .join(format!("{}.key", HotKeySlot::PenGmk(gid1).slot_id()));
    let gmk2_path = moved_dir
        .join("keys")
        .join(format!("{}.key", HotKeySlot::PenGmk(gid2).slot_id()));
    let gmk1_raw = std::fs::read(&gmk1_path).unwrap();
    super::fs_security::atomic_write_private(&gmk2_path, &gmk1_raw).unwrap();
    assert!(
        moved_hot.load_hot_secret(&HotKeySlot::PenGmk(gid2)).is_err(),
        "cross-slot DPAPI ciphertext transplant must fail closed"
    );

    // 4. Bit-flip tamper inside DPAPI ciphertext MUST fail closed!
    let mut tampered = gmk1_raw.clone();
    let flip_idx = HGDP1_HOT_KEY_MAGIC.len() + (tampered.len() - HGDP1_HOT_KEY_MAGIC.len()) / 2;
    tampered[flip_idx] ^= 0x01;
    super::fs_security::atomic_write_private(&gmk2_path, &tampered).unwrap();
    assert!(
        moved_hot.load_hot_secret(&HotKeySlot::PenGmk(gid2)).is_err(),
        "tampered DPAPI ciphertext must fail closed"
    );

    // 5. Invalid non-HGDP1 payloads (wrong length, all-zero 32B, corrupt KEM, corrupt door CBOR)
    //    MUST fail closed on both readonly and writable HotKeychain!
    let writable_moved = open_hot_keychain(&moved_dir).expect("open writable moved");
    super::fs_security::atomic_write_private(&gmk2_path, &[0x11u8; 31]).unwrap();
    assert!(moved_hot.load_hot_secret(&HotKeySlot::PenGmk(gid2)).is_err());
    assert!(writable_moved.load_hot_secret(&HotKeySlot::PenGmk(gid2)).is_err());

    super::fs_security::atomic_write_private(&gmk2_path, &[0u8; 32]).unwrap();
    assert!(moved_hot.load_hot_secret(&HotKeySlot::PenGmk(gid2)).is_err());
    assert!(writable_moved.load_hot_secret(&HotKeySlot::PenGmk(gid2)).is_err());

    // 6. Empty or corrupt HGDP1 envelope MUST ALWAYS fail closed (never fall through to legacy)!
    super::fs_security::atomic_write_private(&gmk2_path, HGDP1_HOT_KEY_MAGIC).unwrap();
    assert!(moved_hot.load_hot_secret(&HotKeySlot::PenGmk(gid2)).is_err());
    assert!(writable_moved.load_hot_secret(&HotKeySlot::PenGmk(gid2)).is_err());

    let mut bad_hgdp1 = HGDP1_HOT_KEY_MAGIC.to_vec();
    bad_hgdp1.extend_from_slice(&[0xAAu8; 27]); // 32 bytes total starting with HGDP1!
    super::fs_security::atomic_write_private(&gmk2_path, &bad_hgdp1).unwrap();
    assert!(moved_hot.load_hot_secret(&HotKeySlot::PenGmk(gid2)).is_err());
    assert!(writable_moved.load_hot_secret(&HotKeySlot::PenGmk(gid2)).is_err());

    // 7. Delete wipes and removes the slot cleanly.
    moved_hot
        .delete_hot_secret(&HotKeySlot::PenGmk(gid1))
        .expect("delete hot secret");
    assert!(
        moved_hot
            .load_hot_secret(&HotKeySlot::PenGmk(gid1))
            .unwrap()
            .is_none()
    );

    let _ = std::fs::remove_dir_all(&moved_dir);
}

fn make_valid_legacy_door_secret_cbor(door_id: [u8; 16], group_id: GroupId) -> Vec<u8> {
    use hogman_dag::pobox::{DoorKind, DoorOpenPayload, DoorSecret, POBOX_VERSION};
    use hogman_dag::{CanonicalCbor, Ed25519Signature};

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let door_kp = HybridKemKeyPair::generate().unwrap();
    let mut payload = DoorOpenPayload {
        version: POBOX_VERSION,
        door_id,
        group_id,
        genesis_hash: hogman_dag::EntryHash::from_bytes([0x22; 32]),
        owner_epoch: 1,
        pk_owner: sk_owner.public_key(),
        genesis_pk_owner: None,
        owner_ek_hash: None,
        pen_slug: "legacypen".to_owned(),
        pen_apex: hogman_dag::DEFAULT_PEN_APEX.to_owned(),
        relay_urls: vec!["https://relay.example.net".to_owned()],
        door_kind: DoorKind::JoinPen,
        opener_pubkey: sk_owner.public_key(),
        door_ek: door_kp.public_key().unwrap(),
        opened_at_unix: 1_750_000_000,
        expires_at_unix: 1_750_003_600,
        max_drops: 100,
        sig: Ed25519Signature([0u8; 64]),
    };
    payload.sign(&sk_owner).unwrap();
    let stored = super::StoredDoorSecret {
        door_id,
        group_id,
        door_dk: encode_hybrid_kem_keypair(&door_kp).unwrap().to_vec(),
        door_secret: DoorSecret::from_bytes([0x99u8; 16]),
        expires_at_unix: 1_750_003_600,
        door_open_payload_cbor: payload.to_canonical_cbor().unwrap(),
    };
    stored.to_canonical_cbor().unwrap().to_vec()
}

#[test]
fn validate_legacy_hot_key_format_enforces_exact_per_slot_formats() {
    use super::{
        HGDP1_HOT_KEY_MAGIC, HotKeySlot, parse_hot_key_slot_filename,
        validate_legacy_hot_key_format,
    };

    let gid = GroupId::generate().unwrap();
    let door_id = [0x42u8; 16];
    let other_door_id = [0x43u8; 16];

    // Filename parser covers all 4 hot slots and rejects non-hot / malformed names.
    assert_eq!(
        parse_hot_key_slot_filename("transport-master-seed.key"),
        Some(HotKeySlot::DeviceTransportMasterSeed)
    );
    assert_eq!(
        parse_hot_key_slot_filename(&format!("device-hybrid-kem-{}.key", gid.to_hex())),
        Some(HotKeySlot::DeviceHybridKem(gid))
    );
    assert_eq!(
        parse_hot_key_slot_filename(&format!("pen-gmk-{}.key", gid.to_hex())),
        Some(HotKeySlot::PenGmk(gid))
    );
    assert_eq!(
        parse_hot_key_slot_filename(&format!("door-hybrid-kem-{}.key", hex::encode(door_id))),
        Some(HotKeySlot::DoorHybridKem(door_id))
    );
    assert_eq!(
        parse_hot_key_slot_filename(&format!("owner-sk-{}.key", gid.to_hex())),
        None
    );
    assert_eq!(
        parse_hot_key_slot_filename("pen-gmk-nothex.key"),
        None
    );

    // 1. DeviceTransportMasterSeed & PenGmk: exact 32 non-zero bytes, never HGDP1-prefixed.
    let valid_seed = [0x11u8; 32];
    validate_legacy_hot_key_format(&HotKeySlot::DeviceTransportMasterSeed, &valid_seed)
        .expect("32 non-zero bytes valid for seed");
    validate_legacy_hot_key_format(&HotKeySlot::PenGmk(gid), &valid_seed)
        .expect("32 non-zero bytes valid for GMK");

    let mut hgdp1_32 = HGDP1_HOT_KEY_MAGIC.to_vec();
    hgdp1_32.extend_from_slice(&[0xAAu8; 27]);
    for slot in [HotKeySlot::DeviceTransportMasterSeed, HotKeySlot::PenGmk(gid)] {
        assert!(validate_legacy_hot_key_format(&slot, &[]).is_err());
        assert!(validate_legacy_hot_key_format(&slot, &[0x11u8; 31]).is_err());
        assert!(validate_legacy_hot_key_format(&slot, &[0x11u8; 33]).is_err());
        assert!(validate_legacy_hot_key_format(&slot, &[0u8; 32]).is_err());
        assert!(
            validate_legacy_hot_key_format(&slot, &hgdp1_32).is_err(),
            "32-byte payload starting with HGDP1 MUST never pass legacy validator"
        );
    }

    // 2. DeviceHybridKem: exact 3650-byte validated X25519 + ML-KEM-768 keypair.
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_kem_bytes = encode_hybrid_kem_keypair(&dev_kem).unwrap();
    validate_legacy_hot_key_format(&HotKeySlot::DeviceHybridKem(gid), &dev_kem_bytes)
        .expect("valid hybrid KEM passes");
    let mut bad_kem = dev_kem_bytes.to_vec();
    bad_kem[100] ^= 0x01; // corrupt ML-KEM dk -> consistency check fails
    assert!(validate_legacy_hot_key_format(&HotKeySlot::DeviceHybridKem(gid), &bad_kem).is_err());
    assert!(
        validate_legacy_hot_key_format(&HotKeySlot::DeviceHybridKem(gid), &dev_kem_bytes[..100])
            .is_err()
    );

    // 3. DoorHybridKem: canonical StoredDoorSecret CBOR + matching door_id + valid KEM + DoorOpenPayload.
    let valid_door = make_valid_legacy_door_secret_cbor(door_id, gid);
    validate_legacy_hot_key_format(&HotKeySlot::DoorHybridKem(door_id), &valid_door)
        .expect("valid canonical StoredDoorSecret passes");
    assert!(
        validate_legacy_hot_key_format(&HotKeySlot::DoorHybridKem(other_door_id), &valid_door)
            .is_err(),
        "door_id mismatch must fail"
    );
    assert!(
        validate_legacy_hot_key_format(&HotKeySlot::DoorHybridKem(door_id), b"not-cbor").is_err()
    );
    let mut corrupt_door = valid_door.clone();
    corrupt_door.push(0x00); // trailing byte -> non-canonical CBOR
    assert!(
        validate_legacy_hot_key_format(&HotKeySlot::DoorHybridKem(door_id), &corrupt_door).is_err()
    );
    // StoredDoorSecret with invalid dummy door_dk must fail closed!
    let mut decoded = super::StoredDoorSecret::from_canonical_cbor(&valid_door).unwrap();
    decoded.door_dk = vec![0xAAu8; 64];
    let bad_dk_cbor = decoded.to_canonical_cbor().unwrap();
    assert!(
        validate_legacy_hot_key_format(&HotKeySlot::DoorHybridKem(door_id), &bad_dk_cbor).is_err()
    );
}

#[test]
fn cleanup_stray_slot_temp_files_removes_only_matching_slot_temps() {
    use std::time::{Duration, SystemTime};

    use super::{
        HotKeySlot, cleanup_stray_slot_temp_files, cleanup_stray_slot_temp_files_older_than,
    };

    let dir = temp_dir("stray-temp-cleanup");
    let keys_dir = dir.join("keys");
    super::fs_security::ensure_private_dir(&keys_dir).unwrap();

    let gid = GroupId::generate().unwrap();
    let seed_slot = HotKeySlot::DeviceTransportMasterSeed;
    let gmk_slot = HotKeySlot::PenGmk(gid);

    let stale_seed_1 = keys_dir.join(".transport-master-seed.key.tmp-0123456789abcdef");
    let stale_seed_2 = keys_dir.join(".transport-master-seed.key.tmp-deadbeefcafebabe");
    let fresh_seed = keys_dir.join(".transport-master-seed.key.tmp-feedface12345678");
    let stale_gmk = keys_dir.join(format!(".{}.key.tmp-1122334455667788", gmk_slot.slot_id()));
    let real_seed = keys_dir.join("transport-master-seed.key");
    let non_hex_unrelated = keys_dir.join(".transport-master-seed.key.tmp-nothex!");
    let matching_dir = keys_dir.join(".transport-master-seed.key.tmp-aaaa1111bbbb2222");

    for p in [
        &stale_seed_1,
        &stale_seed_2,
        &fresh_seed,
        &stale_gmk,
        &real_seed,
        &non_hex_unrelated,
    ] {
        super::fs_security::atomic_write_private(p, b"test-bytes").unwrap();
    }
    std::fs::create_dir(&matching_dir).unwrap();

    // Backdate stale files by 120s (> STRAY_SLOT_TEMP_MIN_AGE = 60s), leaving fresh_seed recent.
    let stale_time = SystemTime::now() - Duration::from_secs(120);
    for p in [&stale_seed_1, &stale_seed_2, &stale_gmk] {
        std::fs::OpenOptions::new()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(stale_time)
            .unwrap();
    }

    #[cfg(unix)]
    let (symlink_target, matching_symlink) = {
        let target = dir.join("do-not-delete.dat");
        std::fs::write(&target, b"keep-me").unwrap();
        let link = keys_dir.join(".transport-master-seed.key.tmp-cccc3333dddd4444");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        (target, link)
    };

    // Default 60s age guard removes ONLY stale matching regular files, preserving fresh temp!
    let removed = cleanup_stray_slot_temp_files(&keys_dir, &seed_slot).unwrap();
    assert_eq!(removed, 2);
    assert!(!stale_seed_1.exists());
    assert!(!stale_seed_2.exists());
    assert!(
        fresh_seed.exists(),
        "fresh (<60s) in-flight temp file MUST NOT be deleted by default age guard"
    );
    assert!(stale_gmk.exists(), "other slot's temp file must remain untouched");
    assert!(real_seed.exists(), "live slot file must remain untouched");
    assert!(
        non_hex_unrelated.exists(),
        "non-hex unrelated file must remain untouched"
    );
    assert!(
        matching_dir.is_dir(),
        "directory matching temp naming pattern must never be removed"
    );
    #[cfg(unix)]
    {
        assert!(matching_symlink.symlink_metadata().is_ok());
        assert_eq!(std::fs::read(&symlink_target).unwrap(), b"keep-me");
    }

    // With min_age = Duration::ZERO, the fresh regular temp IS removed while non-regular/other
    // entries remain untouched.
    let removed_zero =
        cleanup_stray_slot_temp_files_older_than(&keys_dir, &seed_slot, Duration::ZERO).unwrap();
    assert_eq!(removed_zero, 1);
    assert!(!fresh_seed.exists());
    assert!(stale_gmk.exists());
    assert!(real_seed.exists());
    assert!(non_hex_unrelated.exists());
    assert!(matching_dir.is_dir());
    #[cfg(unix)]
    {
        assert!(matching_symlink.symlink_metadata().is_ok());
        assert_eq!(std::fs::read(&symlink_target).unwrap(), b"keep-me");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn live_windows_legacy_plaintext_one_time_migration_stray_temp_dacl_and_readonly() {
    use std::time::{Duration, SystemTime};

    use super::{
        HGDP1_HOT_KEY_MAGIC, HotKeySlot, HotKeychainStore, encode_hybrid_kem_keypair,
        open_hot_keychain, open_hot_keychain_readonly,
    };

    let dir = temp_dir("win-legacy-migrate");
    let keys_dir = dir.join("keys");
    super::fs_security::ensure_private_dir(&keys_dir).unwrap();

    let gid = GroupId::generate().unwrap();
    let door_id = [0x5Au8; 16];

    let seed = [0x71u8; 32];
    let gmk = [0x82u8; 32];
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_kem_bytes = encode_hybrid_kem_keypair(&dev_kem).unwrap().to_vec();
    let door_cbor = make_valid_legacy_door_secret_cbor(door_id, gid);

    let entries: Vec<(HotKeySlot, Vec<u8>)> = vec![
        (HotKeySlot::DeviceTransportMasterSeed, seed.to_vec()),
        (HotKeySlot::DeviceHybridKem(gid), dev_kem_bytes),
        (HotKeySlot::PenGmk(gid), gmk.to_vec()),
        (HotKeySlot::DoorHybridKem(door_id), door_cbor),
    ];

    // Seed all 4 legacy raw plaintext hot-key files + both a stale (>60s) and fresh (<60s) stray temp.
    for (slot, raw) in &entries {
        let path = keys_dir.join(format!("{}.key", slot.slot_id()));
        super::fs_security::atomic_write_private(&path, raw).unwrap();
    }
    let stale_stray_tmp = keys_dir.join(".transport-master-seed.key.tmp-deadbeef01234567");
    let fresh_stray_tmp = keys_dir.join(".transport-master-seed.key.tmp-feedface89abcdef");
    super::fs_security::atomic_write_private(&stale_stray_tmp, b"interrupted-partial-write")
        .unwrap();
    super::fs_security::atomic_write_private(&fresh_stray_tmp, b"concurrent-inflight-write")
        .unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stale_stray_tmp)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(120))
        .unwrap();

    // 1. Readonly HotKeychain loads all 4 legacy files WITHOUT mutating disk or deleting stray temps!
    let ro = open_hot_keychain_readonly(&dir);
    for (slot, expected) in &entries {
        let loaded = ro
            .load_hot_secret(slot)
            .expect("readonly legacy load must succeed")
            .expect("legacy slot present");
        assert_eq!(loaded.as_slice(), expected.as_slice());

        let disk_raw = std::fs::read(keys_dir.join(format!("{}.key", slot.slot_id()))).unwrap();
        assert_eq!(
            disk_raw.as_slice(),
            expected.as_slice(),
            "readonly load MUST NOT rewrite disk file for {}",
            slot.slot_id()
        );
        assert!(!disk_raw.starts_with(HGDP1_HOT_KEY_MAGIC));
    }
    assert!(
        stale_stray_tmp.exists() && fresh_stray_tmp.exists(),
        "readonly load MUST NOT touch stray temp files"
    );

    // 2. Writable HotKeychain performs strict one-time migration on load:
    //    cleans stale (>60s) stray temp, preserves fresh (<60s) temp, wraps in HGDP1 DPAPI with
    //    protected DACL, and re-reads + ct_eq verifies!
    let rw = open_hot_keychain(&dir).expect("open writable HotKeychain");
    for (slot, expected) in &entries {
        let loaded = rw
            .load_hot_secret(slot)
            .expect("writable legacy migration must succeed")
            .expect("migrated slot present");
        assert_eq!(loaded.as_slice(), expected.as_slice());

        let path = keys_dir.join(format!("{}.key", slot.slot_id()));
        let disk_raw = std::fs::read(&path).unwrap();
        assert!(
            disk_raw.starts_with(HGDP1_HOT_KEY_MAGIC),
            "migrated slot '{}' must start with HGDP1 magic",
            slot.slot_id()
        );
        assert!(
            !disk_raw
                .windows(expected.len().min(32))
                .any(|w| w == &expected[..expected.len().min(32)]),
            "migrated DPAPI file '{}' must not leak plaintext",
            slot.slot_id()
        );
        crate::windows_acl::verify_windows_owner_only_dacl(&path)
            .expect("migrated HGDP1 file must pass Windows protected DACL verification");
    }
    assert!(
        !stale_stray_tmp.exists(),
        "writable migration must wipe and remove stale (>60s) stray temp files"
    );
    assert!(
        fresh_stray_tmp.exists(),
        "writable migration must NOT delete fresh (<60s) stray temp files"
    );

    // 3. Subsequent loads via BOTH readonly and writable HotKeychain decrypt the HGDP1 files identically!
    for (slot, expected) in &entries {
        let ro_after = ro
            .load_hot_secret(slot)
            .expect("readonly HGDP1 load")
            .expect("slot present");
        let rw_after = rw
            .load_hot_secret(slot)
            .expect("writable HGDP1 load")
            .expect("slot present");
        assert_eq!(ro_after.as_slice(), expected.as_slice());
        assert_eq!(rw_after.as_slice(), expected.as_slice());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn live_windows_long_path_over_260_atomic_write_and_dacl_verify() {
    use std::os::windows::ffi::OsStrExt;

    let root = temp_dir("win-long-path-atomic");
    let mut deep_dir = root.clone();
    for i in 0..5 {
        deep_dir = deep_dir.join(format!(
            "sealed-secrets-segment-{i}-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
    }
    let long_file = deep_dir.join("sealed-secret-0123456789abcdef0123456789abcdef.cbor");
    let wide_len = long_file.as_os_str().encode_wide().count();
    assert!(
        wide_len > 260,
        "expected >260-char canonical path, got {wide_len}: {}",
        long_file.display()
    );

    let payload = b"long-path-atomic-write-private-secret-payload";
    super::fs_security::atomic_write_private(&long_file, payload)
        .expect("atomic_write_private must succeed on >260-char Windows path");
    assert_eq!(std::fs::read(&long_file).unwrap(), payload);
    crate::windows_acl::verify_windows_owner_only_dacl(&long_file)
        .expect("verify_windows_owner_only_dacl must succeed on >260-char Windows file");
    crate::windows_acl::verify_windows_owner_only_dacl(&deep_dir)
        .expect("verify_windows_owner_only_dacl must succeed on >260-char Windows dir");

    // Overwriting an existing >260-char private file also succeeds cleanly.
    let payload2 = b"long-path-atomic-write-private-updated-payload";
    super::fs_security::atomic_write_private(&long_file, payload2)
        .expect("atomic_write_private overwrite must succeed on >260-char Windows path");
    assert_eq!(std::fs::read(&long_file).unwrap(), payload2);
    crate::windows_acl::verify_windows_owner_only_dacl(&long_file)
        .expect("verify_windows_owner_only_dacl must pass after overwrite");

    let _ = std::fs::remove_dir_all(&root);
}



#[test]
fn rt15_client_core_crate_boundary_excludes_owner_keys_and_cold_deps() {
    use hogman_dag::test_support::lock_boundary::LockGraph;

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(graph) = LockGraph::from_manifest_dir(manifest_dir) else {
        eprintln!("skipping Cargo.lock boundary check: relocated test binary without checkout");
        return;
    };

    // 1. Direct dependencies in Cargo.lock & Cargo.toml must exclude all cold/UI/server/AEAD crates.
    let forbidden_direct = [
        "hogman-owner-keys",
        "argon2",
        "chacha20poly1305",
        "hogman-hostd",
        "hogman-acme",
        "hogman-cli",
        "hogman-mobile",
        "clap",
        "ratatui",
        "crossterm",
        "axum",
        "toml",
        "iroh",
    ];
    graph.assert_forbidden_direct("hogman-client-core", &forbidden_direct);
    LockGraph::assert_forbidden_in_cargo_toml(manifest_dir, &forbidden_direct);

    // 2. Full transitive closure in Cargo.lock must exclude owner-keys, KDF, hostd, acme, UI, and axum.
    //    (Note: `hogman-dag` uses `chacha20poly1305` for DAG directory/host-shares/GMK encryption,
    //    and `hogman-net` uses `iroh`; direct non-dependence on both is enforced above.)
    let visited = graph.transitive_closure("hogman-client-core");
    assert!(
        visited.len() > 10,
        "sanity check: expected non-trivial transitive closure for hogman-client-core, got {}",
        visited.len()
    );

    let forbidden_transitive = [
        "hogman-owner-keys",
        "argon2",
        "hogman-hostd",
        "hogman-acme",
        "hogman-cli",
        "hogman-mobile",
        "clap",
        "ratatui",
        "crossterm",
        "axum",
        "toml",
    ];
    graph.assert_forbidden_transitive("hogman-client-core", &forbidden_transitive);

    // 3. Production source audit inside hogman-client-core/src: zero cold owner-key or UI/hostd symbols.
    let forbidden_src_tokens = [
        "hogman_owner_keys",
        "argon2",
        "chacha20poly1305",
        "OwnerKeyVault",
        "KeychainStore",
        "LocalFileKeychain",
        "HGO1_VAULT_MAGIC",
        "hogman_hostd",
        "hogman_acme",
        "ratatui",
        "crossterm",
        "axum",
    ];
    let mut stack = vec![manifest_dir.join("src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read_dir src") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "tests.rs")
                {
                    continue;
                }
                let raw = std::fs::read_to_string(&path).expect("read rs");
                let prod = raw
                    .find("\n#[cfg(test)]\nmod ")
                    .map_or(raw.as_str(), |idx| &raw[..idx]);
                for (line_idx, raw_line) in prod.lines().enumerate() {
                    let code_part = raw_line.split("//").next().unwrap_or("");
                    for ident in code_part
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .filter(|s| !s.is_empty())
                    {
                        for token in forbidden_src_tokens {
                            assert!(
                                ident != token,
                                "RT-15 source-boundary violation: {}:{} references forbidden token '{token}'",
                                path.display(),
                                line_idx + 1
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn cleanup_retired_wakes_file_zero_wipes_regular_refuses_symlink_and_ignores_missing() {
    let state_dir = temp_dir("retired-wakes-cleanup");
    std::fs::create_dir_all(&state_dir).expect("create temp state dir");
    let gid = GroupId::generate().expect("gid");

    // 1. Missing `pens/` directory and missing `wakes.json` -> clean Ok(false) no-op.
    assert!(
        !cleanup_retired_wakes_file(&state_dir, &gid)
            .expect("missing pens dir must return Ok(false)")
    );
    let pen_dir = state_dir.join("pens").join(gid.to_hex());
    std::fs::create_dir_all(&pen_dir).expect("create pen dir");
    assert!(
        !cleanup_retired_wakes_file(&state_dir, &gid)
            .expect("missing wakes.json must return Ok(false)")
    );

    // 2. Regular owner-owned `wakes.json` containing canary secrets -> zero-overwritten
    //    (proven via hard link to the same inode/file) and removed, returning Ok(true).
    let canary = br#"{"version":1,"target_url":"https://hooks.example.com/secret-wake-canary","authorization":"Bearer canary-hmac-secret"}"#;
    let wakes_path = pen_dir.join("wakes.json");
    std::fs::write(&wakes_path, canary).expect("write regular wakes.json");
    let observer_path = state_dir.join("wakes-hardlink-observer");
    std::fs::hard_link(&wakes_path, &observer_path).expect("create hard link observer");

    assert!(
        cleanup_retired_wakes_file(&state_dir, &gid)
            .expect("regular owner-owned wakes.json must be zero-wiped")
    );
    assert!(
        std::fs::symlink_metadata(&wakes_path)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "wakes.json must be removed after zero-wipe"
    );
    let observed = std::fs::read(&observer_path).expect("read hardlink observer");
    assert_eq!(observed.len(), canary.len());
    assert!(
        observed.iter().all(|&b| b == 0),
        "wakes.json inode must be overwritten with zeroes before unlink, got: {observed:?}"
    );
    // Repeat call is idempotent Ok(false).
    assert!(
        !cleanup_retired_wakes_file(&state_dir, &gid)
            .expect("repeat cleanup after removal must return Ok(false)")
    );

    // 3. Symlink (and on Windows also NTFS reparse-point junction) -> refused with Err,
    //    never followed, and outside target remains untouched with canary bytes intact!
    let outside_target = state_dir.join("outside-target.json");
    let outside_canary = b"OUTSIDE-TARGET-MUST-REMAIN-UNTOUCHED-CANARY";
    std::fs::write(&outside_target, outside_canary).expect("write outside target");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_target, &wakes_path).expect("create wakes.json symlink");
        let err = cleanup_retired_wakes_file(&state_dir, &gid)
            .expect_err("symlink wakes.json must be refused");
        assert!(
            err.to_string().to_ascii_lowercase().contains("symlink"),
            "expected symlink refusal error, got: {err}"
        );
        assert!(
            std::fs::symlink_metadata(&wakes_path)
                .expect("symlink itself must remain untouched")
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read(&outside_target).expect("read outside target"),
            outside_canary,
            "outside symlink target must remain untouched"
        );
        std::fs::remove_file(&wakes_path).expect("remove test symlink");

        // Also refuse a symlinked `pens/<gid>` directory pointing outside.
        let gid_sym_dir = GroupId::generate().expect("gid_sym_dir");
        let outside_dir = state_dir.join("outside-pen-dir");
        std::fs::create_dir_all(&outside_dir).expect("create outside pen dir");
        let outside_dir_wakes = outside_dir.join("wakes.json");
        std::fs::write(&outside_dir_wakes, outside_canary).expect("write outside dir wakes.json");
        let linked_pen_dir = state_dir.join("pens").join(gid_sym_dir.to_hex());
        std::os::unix::fs::symlink(&outside_dir, &linked_pen_dir)
            .expect("create symlinked pen dir");
        assert!(
            cleanup_retired_wakes_file(&state_dir, &gid_sym_dir).is_err(),
            "symlinked pens/<gid> directory must be refused"
        );
        assert_eq!(
            std::fs::read(&outside_dir_wakes).expect("read outside dir wakes.json"),
            outside_canary
        );
        std::fs::remove_file(&linked_pen_dir).expect("remove symlinked pen dir");
    }

    #[cfg(windows)]
    {
        // Try a real file symlink when Developer Mode / SeCreateSymbolicLinkPrivilege is enabled.
        if std::os::windows::fs::symlink_file(&outside_target, &wakes_path).is_ok() {
            let err = cleanup_retired_wakes_file(&state_dir, &gid)
                .expect_err("Windows symlink wakes.json must be refused");
            assert!(
                err.to_string().to_ascii_lowercase().contains("symlink"),
                "expected symlink refusal error, got: {err}"
            );
            assert_eq!(
                std::fs::read(&outside_target).expect("read outside target"),
                outside_canary,
                "outside symlink target must remain untouched on Windows"
            );
            std::fs::remove_file(&wakes_path).expect("remove test file symlink");
        }

        // Unconditionally test real NTFS reparse-point directory junctions (no admin needed):
        // (a) `wakes.json` as an NTFS junction, and (b) `pens/<gid>` as an NTFS junction.
        let outside_dir = state_dir.join("outside-win-dir");
        std::fs::create_dir_all(&outside_dir).expect("create outside win dir");
        let outside_dir_wakes = outside_dir.join("wakes.json");
        std::fs::write(&outside_dir_wakes, outside_canary).expect("write outside win wakes.json");

        let mklink_leaf = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &wakes_path.to_string_lossy(),
                &outside_dir.to_string_lossy(),
            ])
            .output()
            .expect("run mklink /J for wakes.json");
        assert!(
            mklink_leaf.status.success(),
            "mklink /J leaf failed: {}",
            String::from_utf8_lossy(&mklink_leaf.stderr)
        );
        assert!(
            cleanup_retired_wakes_file(&state_dir, &gid).is_err(),
            "NTFS junction at wakes.json must be refused"
        );
        assert_eq!(
            std::fs::read(&outside_dir_wakes).expect("read outside win wakes.json"),
            outside_canary
        );
        std::fs::remove_dir(&wakes_path).expect("remove leaf junction");

        let gid_junc_dir = GroupId::generate().expect("gid_junc_dir");
        let linked_pen_dir = state_dir.join("pens").join(gid_junc_dir.to_hex());
        let mklink_dir = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &linked_pen_dir.to_string_lossy(),
                &outside_dir.to_string_lossy(),
            ])
            .output()
            .expect("run mklink /J for pen dir");
        assert!(
            mklink_dir.status.success(),
            "mklink /J pen dir failed: {}",
            String::from_utf8_lossy(&mklink_dir.stderr)
        );
        assert!(
            cleanup_retired_wakes_file(&state_dir, &gid_junc_dir).is_err(),
            "NTFS junction at pens/<gid> must be refused"
        );
        assert_eq!(
            std::fs::read(&outside_dir_wakes).expect("read outside win wakes.json"),
            outside_canary
        );
        std::fs::remove_dir(&linked_pen_dir).expect("remove dir junction");
    }

    // 4. Non-regular path (directory named `wakes.json`) -> refused and left untouched.
    std::fs::create_dir(&wakes_path).expect("create dir named wakes.json");
    assert!(
        cleanup_retired_wakes_file(&state_dir, &gid).is_err(),
        "directory named wakes.json must be refused"
    );
    assert!(wakes_path.is_dir());

    // 5. Pure-Rust Windows private owner SDDL check (runs on all platforms).
    const OWNER_SID: &str = "S-1-5-21-1000-2000-3000-1001";
    crate::windows_acl::verify_windows_private_owner_sddl(
        &format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})"),
        OWNER_SID,
    )
    .expect("owner-owned SDDL must pass");
    assert!(
        crate::windows_acl::verify_windows_private_owner_sddl(
            "O:S-1-5-21-999-888-777-1002D:P(A;;FA;;;S-1-5-21-999-888-777-1002)",
            OWNER_SID,
        )
        .is_err(),
        "foreign owner SID must be refused"
    );

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn cleanup_retired_sealed_secrets_dir_zero_wipes_regular_refuses_symlinks_and_ignores_missing() {
    #[derive(Debug, Clone)]
    struct CapturedEvent {
        level: tracing::Level,
        fields: Vec<(String, String)>,
        probe_existed_before_wipe: bool,
        probe_bytes_unchanged: bool,
    }

    struct FieldRecorder(Vec<(String, String)>);

    impl tracing::field::Visit for FieldRecorder {
        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.0.push((field.name().to_owned(), value.to_string()));
        }

        fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
            self.0.push((field.name().to_owned(), value.to_string()));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.push((field.name().to_owned(), value.to_owned()));
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push((field.name().to_owned(), format!("{value:?}")));
        }
    }

    struct ProbeFile {
        path: PathBuf,
        expected: Vec<u8>,
    }

    struct WarnCaptureSubscriber {
        events: std::sync::Arc<std::sync::Mutex<Vec<CapturedEvent>>>,
        probe: std::sync::Arc<std::sync::Mutex<Option<ProbeFile>>>,
    }

    impl tracing::Subscriber for WarnCaptureSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut recorder = FieldRecorder(Vec::new());
            event.record(&mut recorder);
            let (probe_existed_before_wipe, probe_bytes_unchanged) =
                if let Some(p) = self.probe.lock().unwrap().as_ref() {
                    match std::fs::read(&p.path) {
                        Ok(bytes) => (true, bytes == p.expected),
                        Err(_) => (false, false),
                    }
                } else {
                    (false, false)
                };
            self.events.lock().unwrap().push(CapturedEvent {
                level: *event.metadata().level(),
                fields: recorder.0,
                probe_existed_before_wipe,
                probe_bytes_unchanged,
            });
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let probe = std::sync::Arc::new(std::sync::Mutex::new(None));
    let subscriber = WarnCaptureSubscriber {
        events: std::sync::Arc::clone(&events),
        probe: std::sync::Arc::clone(&probe),
    };

    tracing::subscriber::with_default(subscriber, || {
        let state_dir = temp_dir("retired-sealed-secrets-cleanup");
        std::fs::create_dir_all(&state_dir).expect("create temp state dir");
        let gid = GroupId::generate().expect("gid");

        // 1. Missing `pobox/`, `pobox/<gid>/`, and `sealed_secrets/` -> clean Ok(false) no-op
        //    with ZERO warning emitted.
        assert!(
            !cleanup_retired_sealed_secrets_dir(&state_dir, &gid)
                .expect("missing pobox dir must return Ok(false)")
        );
        let pobox_pen_dir = state_dir.join("pobox").join(gid.to_hex());
        std::fs::create_dir_all(&pobox_pen_dir).expect("create pobox/<gid> dir");
        assert!(
            !cleanup_retired_sealed_secrets_dir(&state_dir, &gid)
                .expect("missing sealed_secrets dir must return Ok(false)")
        );
        assert!(
            events.lock().unwrap().is_empty(),
            "missing sealed_secrets/ must never emit a warning"
        );

        // 1b. Empty `sealed_secrets/` directory -> removed cleanly returning Ok(true) with ZERO
        //     upgrade warning emitted.
        let sealed_dir = pobox_pen_dir.join("sealed_secrets");
        std::fs::create_dir_all(&sealed_dir).expect("create empty sealed_secrets dir");
        assert!(
            cleanup_retired_sealed_secrets_dir(&state_dir, &gid)
                .expect("empty sealed_secrets/ must be removed cleanly")
        );
        assert!(
            std::fs::symlink_metadata(&sealed_dir)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "empty sealed_secrets/ directory must be removed"
        );
        assert!(
            events.lock().unwrap().is_empty(),
            "empty sealed_secrets/ must never emit a warning"
        );

        // 2. Non-empty regular owner-owned `sealed_secrets/` files -> emits ONE secret-free
        //    tracing::warn! BEFORE zero-wiping (wiped_file_count only), then zero-overwrites
        //    (proven via hard links), unlinks, and removes `sealed_secrets/`, returning Ok(true).
        std::fs::create_dir_all(&sealed_dir).expect("create sealed_secrets dir");
        let canary_blob = b"SEALED-SECRET-DROP-CIPHERTEXT-CANARY-BYTES-0123456789";
        let canary_index = br#"{"version":1,"items":[{"sender_pubkey_hex":"aa","msg_id_hex":"bb","expires_at_unix":1}]}"#;
        let sender_hex = "aa".repeat(32);
        let msg_id_hex = "bb".repeat(16);
        let blob_path = sealed_dir.join(format!("{sender_hex}_{msg_id_hex}.cbor"));
        let index_path = sealed_dir.join("index.json");
        std::fs::write(&blob_path, canary_blob).expect("write sealed blob");
        std::fs::write(&index_path, canary_index).expect("write sealed index");
        let blob_observer = state_dir.join("sealed-blob-hardlink-observer");
        let index_observer = state_dir.join("sealed-index-hardlink-observer");
        std::fs::hard_link(&blob_path, &blob_observer).expect("hard link blob");
        std::fs::hard_link(&index_path, &index_observer).expect("hard link index");

        *probe.lock().unwrap() = Some(ProbeFile {
            path: blob_path.clone(),
            expected: canary_blob.to_vec(),
        });
        assert!(
            cleanup_retired_sealed_secrets_dir(&state_dir, &gid)
                .expect("regular owner-owned sealed_secrets/ must be zero-wiped and removed")
        );
        *probe.lock().unwrap() = None;

        {
            let captured = events.lock().unwrap();
            assert_eq!(
                captured.len(),
                1,
                "non-empty sealed_secrets/ must emit exactly one upgrade warning, got: {captured:?}"
            );
            let ev = &captured[0];
            assert_eq!(ev.level, tracing::Level::WARN);
            assert!(
                ev.probe_existed_before_wipe && ev.probe_bytes_unchanged,
                "upgrade warning must fire BEFORE zero-wiping regular files"
            );

            let field_names: Vec<&str> = ev.fields.iter().map(|(k, _)| k.as_str()).collect();
            assert_eq!(
                field_names.len(),
                2,
                "warning must carry only message and wiped_file_count, got: {:?}",
                ev.fields
            );
            assert!(
                ev.fields
                    .iter()
                    .any(|(k, v)| k == "wiped_file_count" && v == "2"),
                "expected wiped_file_count=2, got: {:?}",
                ev.fields
            );
            let msg = ev
                .fields
                .iter()
                .find(|(k, _)| k == "message")
                .map(|(_, v)| v.as_str())
                .expect("warning must include message");
            assert!(
                msg.contains("D-127")
                    && msg.contains("sealed_secrets/")
                    && msg.contains("hogman send")
                    && msg.contains("hogman msg --app"),
                "warning message missing required D-127 upgrade guidance: {msg}"
            );

            let gid_hex = gid.to_hex();
            let state_dir_str = state_dir.to_string_lossy();
            for (k, v) in &ev.fields {
                for forbidden in [
                    gid_hex.as_str(),
                    sender_hex.as_str(),
                    msg_id_hex.as_str(),
                    "index.json",
                    ".cbor",
                    "CANARY",
                    state_dir_str.as_ref(),
                ] {
                    assert!(
                        !k.contains(forbidden) && !v.contains(forbidden),
                        "warning leaked sensitive/identifying token {forbidden:?} in {k}={v:?}"
                    );
                }
            }
        }
        events.lock().unwrap().clear();

        assert!(
            std::fs::symlink_metadata(&sealed_dir)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "sealed_secrets/ directory must be removed after zero-wiping children"
        );
        let obs_blob = std::fs::read(&blob_observer).expect("read blob hardlink observer");
        assert_eq!(obs_blob.len(), canary_blob.len());
        assert!(
            obs_blob.iter().all(|&b| b == 0),
            "sealed_secrets blob inode must be zero-overwritten before unlink"
        );
        let obs_index = std::fs::read(&index_observer).expect("read index hardlink observer");
        assert_eq!(obs_index.len(), canary_index.len());
        assert!(
            obs_index.iter().all(|&b| b == 0),
            "sealed_secrets index.json inode must be zero-overwritten before unlink"
        );
        // Repeat call is idempotent Ok(false) and emits ZERO additional warnings.
        assert!(
            !cleanup_retired_sealed_secrets_dir(&state_dir, &gid)
                .expect("repeat cleanup after removal must return Ok(false)")
        );
        assert!(
            events.lock().unwrap().is_empty(),
            "repeat cleanup after removal must not emit another warning"
        );

        // 3. Symlinks (and on Windows also real NTFS directory junctions via `mklink /J`) on
        //    `pobox/<gid>`, `sealed_secrets/`, or child entries -> refused without following and
        //    leaving all outside targets untouched!
        let outside_dir = state_dir.join("outside-sealed-target");
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");
        let outside_file = outside_dir.join("precious.cbor");
        let outside_canary = b"OUTSIDE-SEALED-TARGET-MUST-REMAIN-UNTOUCHED";
        std::fs::write(&outside_file, outside_canary).expect("write outside file");

        #[cfg(unix)]
        {
            // (a) Symlink child inside `sealed_secrets/`.
            std::fs::create_dir_all(&sealed_dir).expect("recreate sealed_secrets dir");
            let sym_child = sealed_dir.join("evil-link.cbor");
            std::os::unix::fs::symlink(&outside_file, &sym_child).expect("symlink child");
            let err = cleanup_retired_sealed_secrets_dir(&state_dir, &gid)
                .expect_err("symlink child inside sealed_secrets/ must be refused");
            assert!(
                err.to_string().to_ascii_lowercase().contains("symlink"),
                "expected symlink refusal error, got: {err}"
            );
            assert!(
                events.lock().unwrap().is_empty(),
                "symlink-only sealed_secrets/ must not emit an upgrade wipe warning"
            );
            assert!(
                std::fs::symlink_metadata(&sym_child)
                    .expect("symlink child must remain untouched")
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(std::fs::read(&outside_file).unwrap(), outside_canary);
            std::fs::remove_file(&sym_child).unwrap();
            std::fs::remove_dir(&sealed_dir).unwrap();

            // (b) Symlinked `sealed_secrets` directory itself.
            std::os::unix::fs::symlink(&outside_dir, &sealed_dir)
                .expect("symlink sealed_secrets dir");
            assert!(
                cleanup_retired_sealed_secrets_dir(&state_dir, &gid).is_err(),
                "symlinked sealed_secrets/ directory must be refused"
            );
            assert_eq!(std::fs::read(&outside_file).unwrap(), outside_canary);
            std::fs::remove_file(&sealed_dir).unwrap();

            // (c) Symlinked `pobox/<gid>` directory pointing outside.
            let gid_sym_pen = GroupId::generate().expect("gid_sym_pen");
            let outside_pen = state_dir.join("outside-pobox-pen");
            std::fs::create_dir_all(outside_pen.join("sealed_secrets")).unwrap();
            let outside_pen_file = outside_pen.join("sealed_secrets").join("keep.cbor");
            std::fs::write(&outside_pen_file, outside_canary).unwrap();
            let linked_pen = state_dir.join("pobox").join(gid_sym_pen.to_hex());
            std::os::unix::fs::symlink(&outside_pen, &linked_pen).expect("symlink pobox/<gid>");
            assert!(
                cleanup_retired_sealed_secrets_dir(&state_dir, &gid_sym_pen).is_err(),
                "symlinked pobox/<gid> directory must be refused"
            );
            assert_eq!(std::fs::read(&outside_pen_file).unwrap(), outside_canary);
            std::fs::remove_file(&linked_pen).unwrap();
        }

        #[cfg(windows)]
        {
            // (a) Real NTFS junction at `sealed_secrets` itself (no admin privileges required).
            let mklink_sealed = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &sealed_dir.to_string_lossy(),
                    &outside_dir.to_string_lossy(),
                ])
                .output()
                .expect("run mklink /J for sealed_secrets");
            assert!(
                mklink_sealed.status.success(),
                "mklink /J sealed_secrets failed: {}",
                String::from_utf8_lossy(&mklink_sealed.stderr)
            );
            assert!(
                cleanup_retired_sealed_secrets_dir(&state_dir, &gid).is_err(),
                "NTFS junction at sealed_secrets must be refused"
            );
            assert_eq!(std::fs::read(&outside_file).unwrap(), outside_canary);
            std::fs::remove_dir(&sealed_dir).unwrap();

            // (b) Real NTFS junction child inside `sealed_secrets/`.
            std::fs::create_dir_all(&sealed_dir).unwrap();
            let child_junc = sealed_dir.join("child-junction");
            let mklink_child = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &child_junc.to_string_lossy(),
                    &outside_dir.to_string_lossy(),
                ])
                .output()
                .expect("run mklink /J for sealed_secrets child");
            assert!(
                mklink_child.status.success(),
                "mklink /J child failed: {}",
                String::from_utf8_lossy(&mklink_child.stderr)
            );
            assert!(
                cleanup_retired_sealed_secrets_dir(&state_dir, &gid).is_err(),
                "NTFS junction child inside sealed_secrets/ must be refused"
            );
            assert!(
                events.lock().unwrap().is_empty(),
                "junction-only sealed_secrets/ must not emit an upgrade wipe warning"
            );
            assert_eq!(std::fs::read(&outside_file).unwrap(), outside_canary);
            std::fs::remove_dir(&child_junc).unwrap();
            std::fs::remove_dir(&sealed_dir).unwrap();

            // (c) Real NTFS junction at `pobox/<gid>`.
            let gid_junc_pen = GroupId::generate().expect("gid_junc_pen");
            let outside_pen = state_dir.join("outside-win-pobox-pen");
            std::fs::create_dir_all(outside_pen.join("sealed_secrets")).unwrap();
            let outside_pen_file = outside_pen.join("sealed_secrets").join("keep.cbor");
            std::fs::write(&outside_pen_file, outside_canary).unwrap();
            let linked_pen = state_dir.join("pobox").join(gid_junc_pen.to_hex());
            let mklink_pen = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &linked_pen.to_string_lossy(),
                    &outside_pen.to_string_lossy(),
                ])
                .output()
                .expect("run mklink /J for pobox/<gid>");
            assert!(
                mklink_pen.status.success(),
                "mklink /J pobox/<gid> failed: {}",
                String::from_utf8_lossy(&mklink_pen.stderr)
            );
            assert!(
                cleanup_retired_sealed_secrets_dir(&state_dir, &gid_junc_pen).is_err(),
                "NTFS junction at pobox/<gid> must be refused"
            );
            assert_eq!(std::fs::read(&outside_pen_file).unwrap(), outside_canary);
            std::fs::remove_dir(&linked_pen).unwrap();
        }

        // 4. Regular file named `sealed_secrets` -> refused and left untouched.
        std::fs::write(&sealed_dir, b"not-a-dir").unwrap();
        assert!(
            cleanup_retired_sealed_secrets_dir(&state_dir, &gid).is_err(),
            "non-directory file named sealed_secrets must be refused"
        );
        assert!(sealed_dir.is_file());

        let _ = std::fs::remove_dir_all(&state_dir);
    });
}
