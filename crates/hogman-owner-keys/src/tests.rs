use std::path::{Path, PathBuf};
use std::sync::Arc;

use url::Url;

use hogman_client_core::CliError;
use hogman_client_core::state::{
    ClientStore, ENCODED_HYBRID_KEM_KEYPAIR_LEN, HotKeySlot, HotKeychainStore,
    KeySyncPolicy, PenClientRecord, assert_owner_transport_key_separation, atomic_write_private,
    decode_hybrid_kem_keypair, encode_hybrid_kem_keypair, open_hot_keychain,
};
#[cfg(unix)]
use hogman_client_core::state::{ensure_private_dir, load_authority_state_from_file_with_pin};
use hogman_dag::{
    AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HybridKemKeyPair, LogOp, PROTOCOL_VERSION,
    SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, derive_pen_transport_key,
    encrypt_directory, sign_device_pop, wrap_gmk,
};

use super::*;

fn temp_dir(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
        .expect("rng");
    let dir = std::env::temp_dir().join(format!("hm-owner-keys-{tag}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn keychain_enforces_non_syncable_policy_and_owner_transport_separation() {
    let dir = temp_dir("policy-sep");
    let vault = open_owner_vault(&dir).expect("open owner vault");
    let gid = GroupId::generate().expect("gid");
    let owner_sk = Ed25519SecretKey::generate().expect("owner");
    let transport_sk = derive_pen_transport_key(&[0x77; 32], &gid);

    assert_owner_transport_key_separation(&owner_sk, &transport_sk).expect("distinct");
    assert!(assert_owner_transport_key_separation(&owner_sk, &owner_sk).is_err());

    let slot = OwnerKeySlot::OwnerSigningKey(gid);
    vault
        .store_owner_secret(
            &slot,
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            owner_sk.as_bytes(),
        )
        .expect("store");
    let loaded = vault.load_owner_secret(&slot).expect("load").expect("present");
    assert_eq!(loaded.as_slice(), owner_sk.as_bytes());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hybrid_kem_gmk_roundtrip_and_wipe() {
    use hogman_dag::unwrap_gmk;

    let dir = temp_dir("kem-bind-gmk");
    let _store = ClientStore::open(dir.clone()).expect("open store");
    let hot = open_hot_keychain(&dir).expect("open hot keychain");
    let gid = GroupId::generate().expect("gid");
    let dev_sk = Ed25519SecretKey::generate().expect("dev");
    let kem = HybridKemKeyPair::generate().expect("kem");
    let ek = kem.public_key().expect("ek");

    // Hybrid KEM keypair encode/store/load/decode + PQ unwrap_gmk proof.
    let encoded = encode_hybrid_kem_keypair(&kem).expect("encode kem");
    assert_eq!(encoded.len(), ENCODED_HYBRID_KEM_KEYPAIR_LEN);
    hot.store_hot_secret(
        &HotKeySlot::DeviceHybridKem(gid),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        &encoded,
    )
    .expect("store kem");
    let loaded_bytes = hot
        .load_hot_secret(&HotKeySlot::DeviceHybridKem(gid))
        .expect("load kem")
        .expect("present");
    let decoded = decode_hybrid_kem_keypair(&loaded_bytes).expect("decode kem");
    assert_eq!(decoded.public_key().expect("decoded ek"), ek);

    let gmk = Gmk::generate().expect("gmk");
    let kc_commit = compute_key_commit(&gid, 1, 1, &gmk);
    let wrapped = wrap_gmk(&gmk, &ek, &gid, 1, 1, &dev_sk.public_key()).expect("wrap");
    let unwrapped = unwrap_gmk(
        &wrapped,
        &decoded,
        &gid,
        1,
        1,
        &dev_sk.public_key(),
        &kc_commit,
    )
    .expect("unwrap with restored keypair");
    assert_eq!(unwrapped, gmk);

    // Tampered byte in persisted HybridKemKeyPair fails closed.
    let mut bad = loaded_bytes.to_vec();
    bad[10] ^= 0xff;
    assert!(decode_hybrid_kem_keypair(&bad).is_err());
    assert!(decode_hybrid_kem_keypair(&[0u8; 16]).is_err());

    // GMK persistence + wipe.
    let gmk_slot = HotKeySlot::PenGmk(gid);
    hot.store_hot_secret(
        &gmk_slot,
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        gmk.as_bytes(),
    )
    .expect("store gmk");
    assert_eq!(
        hot.load_hot_secret(&gmk_slot)
            .expect("load gmk")
            .expect("present")
            .as_slice(),
        gmk.as_bytes()
    );
    hot.delete_hot_secret(&gmk_slot).expect("wipe gmk");
    assert!(hot.load_hot_secret(&gmk_slot).expect("after wipe").is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn keychain_delete_secret_enforces_nofollow() {
    let dir = temp_dir("l5-nofollow");
    #[cfg(unix)]
    let vault = open_owner_vault(&dir).expect("open owner vault");
    #[cfg(unix)]
    let gid = GroupId::generate().expect("gid");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let victim = dir.join("victim.dat");
        let victim_bytes = [0x42u8; 32];
        atomic_write_private(&victim, &victim_bytes).unwrap();

        let slot = OwnerKeySlot::OwnerSigningKey(gid);
        let slot_path = vault.slot_path(&slot);
        symlink(&victim, &slot_path).unwrap();
        assert!(
            vault.delete_owner_secret(&slot).is_err(),
            "OwnerKeyVault::delete_owner_secret must refuse symlink via O_NOFOLLOW"
        );
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            victim_bytes,
            "victim behind owner vault symlink MUST NOT be wiped"
        );
        std::fs::remove_file(&slot_path).unwrap();
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_file_keychain_open_readonly_returns_none_without_creating_dir() {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let base = std::env::temp_dir().join(format!("hm-kc-ro-{}", hex::encode(rnd)));
    let nonexistent_keys = base.join("keys");
    assert!(!base.exists());
    assert!(!nonexistent_keys.exists());

    let gid = GroupId::generate().unwrap();
    let slot = OwnerKeySlot::OwnerSigningKey(gid);

    let ro = OwnerKeyVault::open_readonly(&base);
    assert_eq!(
        ro.load_owner_secret(&slot)
            .expect("open_readonly load_owner_secret on missing dir must return Ok(None)"),
        None
    );
    assert!(
        !nonexistent_keys.exists(),
        "open_readonly must NOT create keys directory on disk"
    );
    assert!(
        !base.exists(),
        "open_readonly must NOT create parent directory on disk"
    );

    // Once created via open() + store_owner_secret(), open_readonly() reads the stored secret cleanly.
    let rw = OwnerKeyVault::open(&base).unwrap();
    rw.store_owner_secret(
        &slot,
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        b"owner-secret-test-bytes",
    )
    .unwrap();
    let loaded = ro.load_owner_secret(&slot).unwrap().expect("stored secret");
    assert_eq!(loaded.as_slice(), b"owner-secret-test-bytes");

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cc01_single_lock_atomicity_writes_authority_log_before_client_state_without_rollback_wedge() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use hogman_dag::sign_genesis_freshness_attestation;

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("hm-cc01-atomic-{}", hex::encode(rnd)));
    let mut store = ClientStore::open(dir.clone()).unwrap();
    let vault = open_owner_vault(&dir).unwrap();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (gid, bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let sk_dev = Ed25519SecretKey::generate().unwrap();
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
            initial_device_pubkey: sk_dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek.clone(),
            initial_device_pop: sign_device_pop(&sk_dev, &gid, &dev_ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk, &dev_ek, &gid, 1, 1, &sk_dev.public_key()).unwrap(),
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
    let state1 = AuthorityState::from_genesis(genesis.clone()).unwrap();

    let mut rec = PenClientRecord::new_active(
        gid,
        state1.genesis_hash(),
        "atomicpen".to_owned(),
        "pens.example".to_owned(),
        sk_dev.public_key(),
        sk_owner.public_key(),
        bundle.pk_recovery,
        1,
        1,
        1,
        1,
        state1.head_hash(),
        Url::parse("https://registry.example").unwrap(),
        vec![],
        None,
    );
    rec.record_verified_authority_head(&state1);

    // 1. Failing post_commit in insert_pen_with_authority_log_and_post_commit leaves NEITHER
    //    logs/<gid>.json NOR client_state.json written.
    let fail_insert =
        store.insert_pen_with_authority_log_and_post_commit(rec.clone(), &state1, |_r, _root| {
            Err::<(), _>(CliError::Config("injected keychain failure".to_owned()))
        });
    assert!(fail_insert.is_err());
    assert!(store.get_pen(&gid).is_none());
    assert!(!store.authority_log_path(&gid).exists());

    // 2. Succeeding insert writes keychain + pending op + logs/<gid>.json BEFORE client_state.json.
    store
        .insert_pen_with_authority_log_and_post_commit(rec, &state1, |_r, root_dir| {
            ClientStore::write_pending_op_locked(root_dir, &genesis)?;
            vault.store_owner_secret(
                &OwnerKeySlot::OwnerSigningKey(gid),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                sk_owner.as_bytes(),
            )?;
            Ok(())
        })
        .expect("atomic insert must succeed");
    assert!(store.authority_log_path(&gid).exists());
    assert!(store.load_pending_op(&gid, 1).unwrap().is_some());
    assert_eq!(store.get_pen(&gid).unwrap().head_seq, 1);

    // 3. Build seq=2 state, then obstruct logs/<gid>.json write by replacing it with a directory
    //    so write_pen_authority_log_prebuilt_locked fails: client_state.json MUST remain at seq=1
    //    (proving logs/<gid>.json is written strictly BEFORE client_state.json — zero rollback wedge!).
    let mut state2 = state1.clone();
    let dev2_sk = Ed25519SecretKey::generate().unwrap();
    let dev2_kem = HybridKemKeyPair::generate().unwrap();
    let dev2_ek = dev2_kem.public_key().unwrap();
    let entry2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 2,
        prev_hash: state1.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: dev2_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: dev2_ek.clone(),
            device_pop: sign_device_pop(&dev2_sk, &gid, &dev2_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk, &dev2_ek, &gid, 1, 1, &dev2_sk.public_key()).unwrap(),
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state2.apply_entry(entry2.clone(), None).unwrap();

    let log_path = store.authority_log_path(&gid);
    let saved_log_bytes = std::fs::read(&log_path).unwrap();
    std::fs::remove_file(&log_path).unwrap();
    std::fs::create_dir(&log_path).unwrap();

    let obstructed_err = store
        .mutate_pen_with_locked_post_commit(
            &gid,
            Some(&state2),
            |r| {
                r.record_verified_authority_head(&state2);
                Ok(())
            },
            |_, _| Ok(()),
        )
        .expect_err("obstructed logs/<gid>.json must fail before advancing client_state.json");
    assert!(
        obstructed_err.to_string().contains("non-regular")
            || obstructed_err.to_string().contains("refusing"),
        "unexpected error: {obstructed_err}"
    );
    // Re-open store from disk: client_state.json MUST still be at seq=1!
    std::fs::remove_dir(&log_path).unwrap();
    atomic_write_private(&log_path, &saved_log_bytes).unwrap();
    let mut reopened = ClientStore::open(dir.clone()).unwrap();
    assert_eq!(reopened.get_pen(&gid).unwrap().head_seq, 1);
    let loaded_log = reopened
        .load_pen_authority_log(&gid)
        .expect("no rollback wedge: seq=1 log loads cleanly against seq=1 client_state")
        .expect("log present");
    assert_eq!(loaded_log.head_seq(), 1);

    // 4. persist_pending_op_if_pen_active / _if_pen_exists fail closed after pen removal (hogman leave).
    assert!(reopened.persist_pending_op_if_pen_active(&entry2).is_ok());
    reopened.remove_pen(&gid).unwrap();
    assert!(
        reopened.persist_pending_op_if_pen_active(&entry2).is_err(),
        "removed pen must fail closed on persist_pending_op_if_pen_active"
    );
    assert!(
        reopened.persist_pending_op_if_pen_exists(&entry2).is_err(),
        "removed pen must fail closed on persist_pending_op_if_pen_exists"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cc10_keychain_pending_op_authority_log_and_ensure_private_dir_reject_symlinks_and_unsafe_modes()
{
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::{SystemTime, UNIX_EPOCH};

    use hogman_dag::sign_genesis_freshness_attestation;

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let base = std::env::temp_dir().join(format!("hm-cc10-fs-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&base).unwrap();

    // 1. ensure_private_dir MUST reject symlink directory WITHOUT chmod-ing the symlink target!
    let target_dir = base.join("target-dir");
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::set_permissions(&target_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sym_dir = base.join("sym-dir");
    symlink(&target_dir, &sym_dir).unwrap();
    assert!(
        ensure_private_dir(&sym_dir).is_err(),
        "ensure_private_dir must refuse symlink"
    );
    let target_mode = std::fs::metadata(&target_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        target_mode, 0o755,
        "ensure_private_dir MUST NOT chmod symlink target directory"
    );

    // 2. OwnerKeyVault::load_owner_secret MUST reject 0644, symlinks, and >64 KiB files.
    let vault = OwnerKeyVault::open(&base).unwrap();
    let gid = GroupId::generate().unwrap();
    let slot = OwnerKeySlot::OwnerSigningKey(gid);
    vault
        .store_owner_secret(
            &slot,
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            b"super-secret-owner-key",
        )
        .unwrap();
    let slot_path = vault.slot_path(&slot);

    std::fs::set_permissions(&slot_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        vault.load_owner_secret(&slot).is_err(),
        "OwnerKeyVault::load_owner_secret must reject 0644 key file"
    );
    std::fs::set_permissions(&slot_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(
        vault.load_owner_secret(&slot).unwrap().unwrap().as_slice(),
        b"super-secret-owner-key"
    );

    let decoy = base.join("decoy.key");
    std::fs::write(&decoy, b"decoy").unwrap();
    std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&slot_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(&slot_path).unwrap();
    symlink(&decoy, &slot_path).unwrap();
    assert!(
        vault.load_owner_secret(&slot).is_err(),
        "OwnerKeyVault::load_owner_secret must reject symlink key file"
    );
    std::fs::remove_file(&slot_path).unwrap();

    // Oversized > 64 KiB key file rejected.
    let huge = vec![0xABu8; 64 * 1024 + 1];
    atomic_write_private(&slot_path, &huge).unwrap();
    assert!(
        vault.load_owner_secret(&slot).is_err(),
        "OwnerKeyVault::load_owner_secret must enforce 64 KiB cap"
    );

    // 3. load_authority_state_from_file_with_pin MUST reject 0644 authority log file.
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (agid, bundle) = GeneratedRecoveryBundle::generate_for_genesis(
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
        group_id: agid,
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
            initial_device_pop: sign_device_pop(&dev_sk, &agid, &dev_ek).unwrap(),
            initial_device_is_host: false,
            initial_device_wrap: wrap_gmk(&gmk, &dev_ek, &agid, 1, 1, &dev_sk.public_key())
                .unwrap(),
            recovery_wrap: wrap_gmk(&gmk, &bundle.ek_recovery, &agid, 1, 1, &bundle.pk_recovery)
                .unwrap(),
            key_commit: compute_key_commit(&agid, 1, 1, &gmk),
            directory: encrypt_directory(
                &gmk,
                &agid,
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
                agid,
                now - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    let st = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let state_dir = base.join("store");
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    store
        .upsert_pen(PenClientRecord::new_active(
            agid,
            st.genesis_hash(),
            "permpen".to_owned(),
            "pens.example".to_owned(),
            dev_sk.public_key(),
            sk_owner.public_key(),
            bundle.pk_recovery,
            1,
            1,
            1,
            1,
            st.head_hash(),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        ))
        .unwrap();
    store.save_pen_authority_log(&st).unwrap();
    store.persist_pending_op(&genesis).unwrap();

    let log_path = store.authority_log_path(&agid);
    std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        load_authority_state_from_file_with_pin(
            &log_path,
            &st.genesis_hash(),
            &sk_owner.public_key(),
            1,
        )
        .is_err(),
        "load_authority_state_from_file_with_pin must reject 0644 file"
    );

    let pending_path = state_dir
        .join("pending")
        .join(format!("{}-seq1.json", agid.to_hex()));
    std::fs::set_permissions(&pending_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        store.load_pending_op(&agid, 1).is_err(),
        "load_pending_op must reject 0644 file"
    );

    // 4. atomic_write_private cleans up .tmp-* files on rename error (e.g. target is a dir).
    let dir_target = base.join("atomic-target-dir");
    std::fs::create_dir_all(&dir_target).unwrap();
    assert!(atomic_write_private(&dir_target, b"secret-tmp-bytes").is_err());
    let tmp_leftovers: Vec<_> = std::fs::read_dir(&base)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(
        tmp_leftovers.is_empty(),
        "atomic_write_private must wipe and unlink temp file on error"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn phase0_centralized_keychain_factory_source_audit() {
    fn visit_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                visit_rs_files(&path, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let crates_dir = workspace_root.join("crates");
    if !crates_dir.is_dir() {
        eprintln!("skipping source audit: relocated test binary without checkout");
        return;
    }
    let owner_keys_src = crates_dir.join("hogman-owner-keys").join("src");
    let client_core_state_src = crates_dir
        .join("hogman-client-core")
        .join("src")
        .join("state");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&crates_dir).expect("read crates dir").flatten() {
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| s.starts_with("hogman-")) {
            let crate_src = entry.path().join("src");
            if crate_src.is_dir() {
                visit_rs_files(&crate_src, &mut files);
            }
        }
    }
    assert!(
        !files.is_empty(),
        "source audit must inspect at least one .rs file under {}",
        crates_dir.display()
    );
    files.sort();

    for path in files {
        if path.starts_with(&owner_keys_src) || path.starts_with(&client_core_state_src) {
            continue;
        }
        let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if file_name.contains("tests") {
            continue;
        }
        let raw = std::fs::read_to_string(&path).expect("read source file");
        let prod = raw
            .find("\n#[cfg(test)]\nmod ")
            .map_or(raw.as_str(), |idx| &raw[..idx]);
        let non_comment: String = prod
            .lines()
            .filter(|l| !l.trim().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for forbidden in [
            "LocalFileKeychain::open(",
            "LocalFileKeychain::open_readonly(",
            "DeviceKeychains::open(",
            "SessionDeviceKeychains::open(",
        ] {
            assert!(
                !non_comment.contains(forbidden),
                "production file '{}' MUST use centralized split factories (open_hot_keychain / open_owner_vault / open_owner_vault_with_cache) instead of `{forbidden}` (`I-137`)",
                path.display()
            );
        }
    }
}

#[test]
fn phase0_owner_vault_inspect_unattended_locked_discovery_and_wipe() {
    use super::{
        HGO1_VAULT_MAGIC, OwnerCustodyKind, OwnerKeyAccess, OwnerKeySlot, OwnerKeyVault,
        OwnerKeyVaultStore, OwnerUnlockCache, open_owner_vault, open_owner_vault_readonly,
        open_owner_vault_with_cache,
    };

    let dir = temp_dir("owner-vault-phase0");
    let gid = GroupId::generate().unwrap();
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let pk_owner = sk_owner.public_key();
    let other_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let owner_kem = HybridKemKeyPair::generate().unwrap();
    let expected_ek_hash = hogman_dag::compute_owner_ek_hash(&owner_kem.public_key().unwrap()).unwrap();

    // 1. Absent vault returns Absent without creating directories on readonly open.
    let ro_empty = open_owner_vault_readonly(&dir);
    let empty_info = ro_empty.inspect_owner_state(gid).unwrap();
    assert_eq!(empty_info.custody, OwnerCustodyKind::Absent);
    assert!(!empty_info.matches_active_owner(&pk_owner).unwrap());
    assert!(matches!(
        ro_empty.try_load_unattended(gid).unwrap(),
        OwnerKeyAccess::Absent
    ));
    assert!(!dir.join("keys").exists());

    // 2. Plaintext owner key + hybrid KEM: inspect returns public metadata; unattended unlocks
    //    with redacted Debug output.
    let vault = open_owner_vault(&dir).unwrap();
    vault
        .store_owner_secret(
            &OwnerKeySlot::OwnerSigningKey(gid),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            sk_owner.as_bytes(),
        )
        .unwrap();
    let encoded_kem = encode_hybrid_kem_keypair(&owner_kem).unwrap();
    vault
        .store_owner_secret(
            &OwnerKeySlot::OwnerHybridKem(gid),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            &encoded_kem,
        )
        .unwrap();

    let plain_info = vault.inspect_owner_state(gid).unwrap();
    assert_eq!(plain_info.custody, OwnerCustodyKind::PlaintextFile);
    assert!(plain_info.matches_active_owner(&pk_owner).unwrap());
    assert!(!plain_info.matches_active_owner(&other_pk).unwrap());
    assert_eq!(plain_info.active_owner_ek_hash, Some(expected_ek_hash));
    assert!(OwnerKeyVault::discover_owned_group_ids(&dir).contains(&gid.to_hex()));

    let access = vault.try_load_unattended(gid).unwrap();
    let dbg_str = format!("{access:?}");
    assert!(
        dbg_str.contains("[REDACTED]"),
        "UnlockedOwnerKeys Debug must redact sk_owner: {dbg_str}"
    );
    match access {
        OwnerKeyAccess::Unlocked(keys) => {
            assert_eq!(keys.sk_owner.public_key(), pk_owner);
            assert!(keys.owner_kem.is_some());
        }
        other => panic!("expected Unlocked, got {other:?}"),
    }

    // 3. Sealed HGO1 owner-vault-<gid>.key returns PasswordSealed + OwnerKeyAccess::Locked
    //    with authenticated pk_owner/owner_ek_hash metadata (zero decryption) and is discovered
    //    by OwnerKeyVault::discover_owned_group_ids.
    let gid_sealed = GroupId::generate().unwrap();
    let sealed_sk = Ed25519SecretKey::generate().unwrap();
    let sealed_kem = HybridKemKeyPair::generate().unwrap();
    let sealed_ek_hash =
        hogman_dag::compute_owner_ek_hash(&sealed_kem.public_key().unwrap()).unwrap();
    let sealed_active = crate::seal_active_hgo1_bundle(
        gid_sealed,
        &sealed_sk,
        Some(&sealed_kem),
        "test-owner-password-1",
    )
    .unwrap();
    let sealed_pending = crate::seal_pending_hgo1_bundle(
        gid_sealed,
        2,
        Some(&sealed_sk),
        Some(&sealed_kem),
        "test-owner-password-1",
    )
    .unwrap();
    vault
        .write_sealed_active_owner_vault(gid_sealed, &sealed_active)
        .unwrap();
    vault
        .write_sealed_pending_owner_vault(gid_sealed, &sealed_pending)
        .unwrap();

    let sealed_info = vault.inspect_owner_state(gid_sealed).unwrap();
    assert_eq!(sealed_info.custody, OwnerCustodyKind::PasswordSealed);
    assert!(sealed_info.active_error.is_none());
    assert!(sealed_info.matches_active_owner(&sealed_sk.public_key()).unwrap());
    assert_eq!(sealed_info.active_owner_ek_hash, Some(sealed_ek_hash));
    assert!(sealed_info.sealed_pending_vault);
    assert!(sealed_info.has_staged_owner_signing_key());
    assert!(matches!(
        vault.try_load_unattended(gid_sealed).unwrap(),
        OwnerKeyAccess::Locked(_)
    ));
    assert!(OwnerKeyVault::discover_owned_group_ids(&dir).contains(&gid_sealed.to_hex()));

    // 3b. OwnerKeyVault opened with an OwnerUnlockCache serves unlocked keys directly and
    //     invalidates the cache on sealed-vault write/delete/wipe.
    let cache = Arc::new(OwnerUnlockCache::new());
    let cached_vault = open_owner_vault_with_cache(&dir, Arc::clone(&cache)).unwrap();
    assert!(matches!(
        cached_vault.try_load_unattended(gid_sealed).unwrap(),
        OwnerKeyAccess::Locked(_)
    ));
    let unlocked_sealed = cached_vault
        .unlock_active_vault(gid_sealed, "test-owner-password-1")
        .unwrap()
        .expect("sealed vault unlocks");
    cache.insert_unlocked(gid_sealed, unlocked_sealed);
    assert!(matches!(
        cached_vault.try_load_unattended(gid_sealed).unwrap(),
        OwnerKeyAccess::Unlocked(_)
    ));
    assert_eq!(
        cached_vault
            .load_owner_secret(&OwnerKeySlot::OwnerSigningKey(gid_sealed))
            .unwrap()
            .expect("cached sk")
            .as_slice(),
        sealed_sk.as_bytes()
    );
    cached_vault
        .write_sealed_active_owner_vault(gid_sealed, &sealed_active)
        .unwrap();
    assert!(
        !cache.is_unlocked(gid_sealed),
        "write_sealed_active_owner_vault must invalidate cached unlock entry"
    );

    // 4. Truncated/empty-map HGO1 and non-HGO1 owner-vault-<gid>.key both fail closed.
    let mut empty_hgo1 = Vec::from(HGO1_VAULT_MAGIC.as_slice());
    empty_hgo1.extend_from_slice(&[0xa0]);
    atomic_write_private(&vault.active_vault_path(gid_sealed), &empty_hgo1).unwrap();
    assert!(
        vault
            .inspect_owner_state(gid_sealed)
            .unwrap()
            .matches_active_owner(&pk_owner)
            .is_err()
    );
    atomic_write_private(&vault.active_vault_path(gid_sealed), b"BAD!data").unwrap();
    let corrupt_info = vault.inspect_owner_state(gid_sealed).unwrap();
    assert!(corrupt_info.matches_active_owner(&pk_owner).is_err());

    // 5. delete_all_owner_keys_for_pen wipes both legacy and sealed vault files.
    vault.delete_all_owner_keys_for_pen(gid).unwrap();
    vault.delete_all_owner_keys_for_pen(gid_sealed).unwrap();
    assert!(OwnerKeyVault::discover_owned_group_ids(&dir).is_empty());
    assert!(!vault.active_vault_path(gid_sealed).exists());
    assert!(!vault.pending_vault_path(gid_sealed).exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn live_windows_owner_vault_hgo1_and_plaintext_not_dpapi_wrapped() {
    use hogman_client_core::state::{
        HGDP1_HOT_KEY_MAGIC, HotKeySlot, HotKeychainStore, KeySyncPolicy, open_hot_keychain,
    };

    use super::{
        HGO1_VAULT_MAGIC, OwnerCustodyKind, OwnerKeySlot, OwnerKeyVaultStore, open_owner_vault,
    };

    let dir = temp_dir("win-owner-not-dpapi");
    let hot = open_hot_keychain(&dir).expect("open hot keychain");
    let owner = open_owner_vault(&dir).expect("open owner vault");

    let gid_plain = GroupId::generate().unwrap();
    let gid_sealed = GroupId::generate().unwrap();
    let sk_plain = Ed25519SecretKey::generate().unwrap();
    let sk_sealed = Ed25519SecretKey::generate().unwrap();
    let gmk = [0x77u8; 32];

    // Hot slot via HotKeychain uses Windows DPAPI (HGDP1).
    hot.store_hot_secret(
        &HotKeySlot::PenGmk(gid_plain),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        &gmk,
    )
    .unwrap();
    let gmk_raw = std::fs::read(
        dir.join("keys")
            .join(format!("{}.key", HotKeySlot::PenGmk(gid_plain).slot_id())),
    )
    .unwrap();
    assert!(gmk_raw.starts_with(HGDP1_HOT_KEY_MAGIC));
    assert_eq!(
        hot.load_hot_secret(&HotKeySlot::PenGmk(gid_plain))
            .unwrap()
            .unwrap()
            .as_slice(),
        &gmk
    );

    // Default unsealed owner file stays raw 32-byte file under Windows protected DACL (NOT DPAPI).
    owner
        .store_owner_secret(
            &OwnerKeySlot::OwnerSigningKey(gid_plain),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            sk_plain.as_bytes(),
        )
        .unwrap();
    let owner_plain_raw = std::fs::read(
        dir.join("keys")
            .join(format!("owner-sk-{}.key", gid_plain.to_hex())),
    )
    .unwrap();
    assert_eq!(owner_plain_raw.as_slice(), sk_plain.as_bytes());
    assert!(!owner_plain_raw.starts_with(HGDP1_HOT_KEY_MAGIC));
    assert_eq!(
        owner.inspect_owner_state(gid_plain).unwrap().custody,
        OwnerCustodyKind::PlaintextFile
    );

    // Sealed HGO1 owner vault starts strictly with HGO1 (NEVER outer-wrapped in HGDP1 DPAPI).
    let sealed_bytes =
        crate::seal_active_hgo1_bundle(gid_sealed, &sk_sealed, None, "win-test-owner-pw-123")
            .unwrap();
    owner
        .write_sealed_active_owner_vault(gid_sealed, &sealed_bytes)
        .unwrap();
    let vault_raw = std::fs::read(
        dir.join("keys")
            .join(format!("owner-vault-{}.key", gid_sealed.to_hex())),
    )
    .unwrap();
    assert!(vault_raw.starts_with(HGO1_VAULT_MAGIC));
    assert!(!vault_raw.starts_with(HGDP1_HOT_KEY_MAGIC));
    let info = owner.inspect_owner_state(gid_sealed).unwrap();
    assert_eq!(info.custody, OwnerCustodyKind::PasswordSealed);
    assert_eq!(info.active_pk_owner, Some(sk_sealed.public_key()));

    let _ = std::fs::remove_dir_all(&dir);
}
