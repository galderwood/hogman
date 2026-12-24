//! Regression tests for `G5` lazy `sk_owner` loading across the Layer-0 sync pipeline.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use url::Url;
use zeroize::Zeroizing;

use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HybridKemKeyPair, LogOp, MemberProfile,
    PROTOCOL_VERSION, RevokeDeviceOp, SelfRevokeDeviceOp, SigAlg, SignedDirectorySnapshot,
    UnsignedLogEntry, WrapAlg, compute_key_commit, compute_owner_ek_hash, derive_pen_transport_key,
    encrypt_directory, sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
};

use crate::mock_registry::MockRegistry;
use crate::ops::{
    load_or_init_master_seed, load_owner_secret_key, store_device_hybrid_kem,
    store_owner_kem_keypair, store_owner_secret_key, store_pen_gmk,
};
use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{
    ClientStore, InMemoryKeychain, KeySyncPolicy, KeychainSlot, KeychainStore, PenClientRecord,
};

use super::apply::apply_pen_sync_result_with_hostd_init;
use super::owner_ek::maybe_upgrade_legacy_owner_ek;
use super::{FetchedPenSync, fetch_pen_sync_network_with_owner_fallback, prepare_pen_sync};

#[derive(Debug)]
struct SpyKeychain {
    inner: InMemoryKeychain,
    loaded_slots: Mutex<Vec<KeychainSlot>>,
}

impl SpyKeychain {
    fn new() -> Self {
        Self {
            inner: InMemoryKeychain::new(),
            loaded_slots: Mutex::new(Vec::new()),
        }
    }

    fn owner_key_loads(&self, group_id: GroupId) -> usize {
        let target = KeychainSlot::owner_key(group_id);
        self.loaded_slots
            .lock()
            .expect("spy mutex poisoned")
            .iter()
            .filter(|slot| *slot == &target)
            .count()
    }

    fn reset_counts(&self) {
        self.loaded_slots
            .lock()
            .expect("spy mutex poisoned")
            .clear();
    }
}

impl KeychainStore for SpyKeychain {
    fn store_secret(
        &self,
        slot: &KeychainSlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> crate::Result<()> {
        self.inner.store_secret(slot, policy, secret)
    }

    fn load_secret(&self, slot: &KeychainSlot) -> crate::Result<Option<Zeroizing<Vec<u8>>>> {
        self.loaded_slots
            .lock()
            .expect("spy mutex poisoned")
            .push(slot.clone());
        self.inner.load_secret(slot)
    }

    fn delete_secret(&self, slot: &KeychainSlot) -> crate::Result<()> {
        self.inner.delete_secret(slot)
    }
}

fn unique_tmp_dir(prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct OwnerSyncFixture {
    root: PathBuf,
    registry: MockRegistry,
    reg_url: Url,
    store: ClientStore,
    spy: SpyKeychain,
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    rec_ek: hogman_dag::HybridKemPublicKey,
    pk_recovery: hogman_dag::Ed25519PublicKey,
    state: AuthorityState,
    gmk: Gmk,
    dir: DirectorySnapshot,
}

impl OwnerSyncFixture {
    async fn setup() -> Self {
        hogman_net::ensure_crypto_provider();
        let root = unique_tmp_dir("hm-sync-g5");
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let mut store = ClientStore::open(root.join("owner")).unwrap();
        let spy = SpyKeychain::new();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        store_owner_secret_key(&spy, group_id, &sk_owner).unwrap();

        let owner_kem = HybridKemKeyPair::generate().unwrap();
        store_owner_kem_keypair(&spy, group_id, &owner_kem).unwrap();
        let owner_ek = owner_kem.public_key().unwrap();
        let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();

        let master_seed = load_or_init_master_seed(&spy).unwrap();
        let sk_dev = derive_pen_transport_key(&master_seed, &group_id);
        let dev_pk = sk_dev.public_key();
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&spy, group_id, &dev_kem).unwrap();
        let dev_ek = dev_kem.public_key().unwrap();
        let dev_pop = sign_device_pop(&sk_dev, &group_id, &dev_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        store_pen_gmk(&spy, group_id, &gmk).unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let dev_wrap = wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &dev_pk).unwrap();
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
            pen_name: "Sync Test Pen".to_owned(),
            pen_slug: "syncpen".to_owned(),
            owner_ek: Some(owner_ek),
            ..Default::default()
        };
        dir.members.insert(
            dev_pk,
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "owner-box".to_owned(),
            },
        );
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();
        let now_unix = crate::ops::unix_now_secs();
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
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: dev_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: dev_ek,
                initial_device_pop: dev_pop,
                initial_device_is_host: false,
                initial_device_wrap: dev_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    now_unix - 60,
                )
                .unwrap(),
                owner_ek_hash: Some(owner_ek_hash),
            })),
        }
        .sign(&sk_owner)
        .unwrap();

        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        client
            .create_pen(&sk_owner, &genesis, &[], None)
            .await
            .unwrap();
        let signed_dir =
            SignedDirectorySnapshot::sign(&sk_owner, group_id, 1, 1, 1, &gmk, &dir).unwrap();
        client
            .put_directory(
                &group_id,
                &sk_owner,
                &signed_dir.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();

        let state = AuthorityState::from_genesis(genesis).unwrap();
        let mut rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "syncpen".to_owned(),
            "pens.example".to_owned(),
            dev_pk,
            sk_owner.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            1,
            state.head_hash(),
            reg_url.clone(),
            vec![Url::parse("https://relay.example.net").unwrap()],
            Some(dir.clone()),
        );
        rec.directory_seq = 1;
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        Self {
            root,
            registry,
            reg_url,
            store,
            spy,
            group_id,
            sk_owner,
            rec_ek: rec_bundle.ek_recovery,
            pk_recovery: rec_bundle.pk_recovery,
            state,
            gmk,
            dir,
        }
    }

    async fn shutdown(self) {
        self.registry.shutdown().await;
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[tokio::test]
async fn g5_sync_pipeline_never_loads_owner_key_on_happy_path_and_loads_on_self_revoke() {
    let mut fx = OwnerSyncFixture::setup().await;
    fx.spy.reset_counts();

    // 1. prepare_pen_sync MUST NEVER load KeychainSlot::owner_key(group_id).
    let prepared = prepare_pen_sync(&fx.store, &fx.spy, &fx.group_id.to_hex(), None, true)
        .expect("prepare_pen_sync");
    assert_eq!(
        fx.spy.owner_key_loads(fx.group_id),
        0,
        "prepare_pen_sync must never load sk_owner"
    );

    // 2. fetch_pen_sync_network_with_owner_fallback on 200 OK MUST NOT invoke the owner-key loader.
    let loader_calls = AtomicUsize::new(0);
    let fetched = fetch_pen_sync_network_with_owner_fallback(&prepared, || {
        loader_calls.fetch_add(1, Ordering::SeqCst);
        load_owner_secret_key(&fx.spy, fx.group_id).ok()
    })
    .await
    .expect("fetch 200 OK");
    assert!(matches!(fetched, FetchedPenSync::Active(_)));
    assert_eq!(
        loader_calls.load(Ordering::SeqCst),
        0,
        "owner-key fallback loader must not be invoked on HTTP 200 OK"
    );
    assert_eq!(
        fx.spy.owner_key_loads(fx.group_id),
        0,
        "200 OK network fetch must never load sk_owner"
    );

    // 3. apply_pen_sync_result_with_hostd_init with raw_self_revokes == 0 MUST NOT load sk_owner.
    let (mut outcome, state_opt, _) = apply_pen_sync_result_with_hostd_init(
        &mut fx.store,
        &fx.spy,
        &prepared,
        fetched,
        false,
        false,
    )
    .expect("apply sync");
    let mut state = state_opt.expect("active authority state");
    assert_eq!(outcome.self_revokes_since_gmk_rotation, 0);
    assert_eq!(
        fx.spy.owner_key_loads(fx.group_id),
        0,
        "apply_pen_sync_result_with_hostd_init must not load sk_owner when raw_self_revokes == 0"
    );

    // 4. maybe_upgrade_legacy_owner_ek when owner_ek_hash is committed, directory matches, and
    //    no pending owner KEM exists MUST NOT load sk_owner.
    maybe_upgrade_legacy_owner_ek(&mut fx.store, &fx.spy, &prepared, &mut outcome, &mut state)
        .await;
    assert!(!outcome.committed_owner_ek);
    assert_eq!(
        fx.spy.owner_key_loads(fx.group_id),
        0,
        "maybe_upgrade_legacy_owner_ek must not load sk_owner when owner_ek is already committed"
    );

    // 5. Positive control: when a SelfRevokeDevice lands since last GMK rotation (raw_self_revokes > 0),
    //    apply_pen_sync_result_with_hostd_init DOES load sk_owner to compute the owner banner count.
    let member_sk = Ed25519SecretKey::generate().unwrap();
    let member_kem = HybridKemKeyPair::generate().unwrap();
    let member_ek = member_kem.public_key().unwrap();
    let member_pop = sign_device_pop(&member_sk, &fx.group_id, &member_ek).unwrap();
    let member_wrap = wrap_gmk(
        &fx.gmk,
        &member_ek,
        &fx.group_id,
        1,
        1,
        &member_sk.public_key(),
    )
    .unwrap();
    let add_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: member_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: member_ek,
            device_pop: member_pop,
            is_host: false,
            device_wrap: member_wrap,
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    fx.state.apply_entry(add_entry.clone(), None).unwrap();

    let self_revoke = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: member_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: member_sk.public_key(),
        }),
    }
    .sign(&member_sk)
    .unwrap();
    fx.state.apply_entry(self_revoke.clone(), None).unwrap();

    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    client
        .append_entry(&fx.sk_owner, &fx.group_id, &add_entry, None, &[])
        .await
        .unwrap();
    client
        .append_entry(&member_sk, &fx.group_id, &self_revoke, None, &[])
        .await
        .unwrap();

    fx.spy.reset_counts();
    let prepared2 =
        prepare_pen_sync(&fx.store, &fx.spy, &fx.group_id.to_hex(), None, true).expect("prepare2");
    let fetched2 = fetch_pen_sync_network_with_owner_fallback(&prepared2, || {
        panic!("HTTP 200 OK must not invoke owner fallback")
    })
    .await
    .expect("fetch2");
    assert_eq!(fx.spy.owner_key_loads(fx.group_id), 0);

    let (outcome2, _, _) = apply_pen_sync_result_with_hostd_init(
        &mut fx.store,
        &fx.spy,
        &prepared2,
        fetched2,
        false,
        false,
    )
    .expect("apply2");
    assert_eq!(outcome2.self_revokes_since_gmk_rotation, 1);
    assert_eq!(
        fx.spy.owner_key_loads(fx.group_id),
        1,
        "apply must lazily load sk_owner once when raw_self_revokes > 0"
    );

    fx.shutdown().await;
}

#[tokio::test]
async fn g5_fetch_pen_sync_network_invokes_owner_fallback_only_on_http_403() {
    let mut fx = OwnerSyncFixture::setup().await;
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    // Enroll a second active device so we can revoke the owner's own transport device.
    let dev2_sk = Ed25519SecretKey::generate().unwrap();
    let dev2_kem = HybridKemKeyPair::generate().unwrap();
    let dev2_ek = dev2_kem.public_key().unwrap();
    let dev2_pop = sign_device_pop(&dev2_sk, &fx.group_id, &dev2_ek).unwrap();
    let dev2_wrap = wrap_gmk(&fx.gmk, &dev2_ek, &fx.group_id, 1, 1, &dev2_sk.public_key()).unwrap();
    let add_dev2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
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
    fx.state.apply_entry(add_dev2.clone(), None).unwrap();
    client
        .append_entry(&fx.sk_owner, &fx.group_id, &add_dev2, None, &[])
        .await
        .unwrap();

    // Revoke the local device's transport key so its GET /entries receives HTTP 403.
    let local_dev_pk = fx.store.get_pen(&fx.group_id).unwrap().device_pubkey;
    let new_gmk = Gmk::generate().unwrap();
    let new_commit = compute_key_commit(&fx.group_id, 1, 2, &new_gmk);
    let new_rec_wrap = wrap_gmk(&new_gmk, &fx.rec_ek, &fx.group_id, 1, 2, &fx.pk_recovery).unwrap();
    let new_dev2_wrap = wrap_gmk(
        &new_gmk,
        &dev2_ek,
        &fx.group_id,
        1,
        2,
        &dev2_sk.public_key(),
    )
    .unwrap();
    let enc_dir = encrypt_directory(
        &new_gmk,
        &fx.group_id,
        1,
        2,
        fx.state.head_seq() + 1,
        &fx.sk_owner.public_key(),
        &fx.dir,
    )
    .unwrap();
    let revoke_local = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: local_dev_pk,
            gmk_epoch: 2,
            key_commit: new_commit,
            recovery_wrap: new_rec_wrap,
            directory: enc_dir,
            additional_device_pubkeys: BTreeSet::new(),
        })),
    }
    .sign(&fx.sk_owner)
    .unwrap();
    fx.state.apply_entry(revoke_local.clone(), None).unwrap();
    let dev2_wrap_upload =
        WrapUpload::from_wrapped_gmk(1, 2, &dev2_sk.public_key(), &new_dev2_wrap).unwrap();
    client
        .append_entry(
            &fx.sk_owner,
            &fx.group_id,
            &revoke_local,
            None,
            &[dev2_wrap_upload],
        )
        .await
        .unwrap();

    fx.spy.reset_counts();
    let prepared =
        prepare_pen_sync(&fx.store, &fx.spy, &fx.group_id.to_hex(), None, true).expect("prepare");
    assert_eq!(fx.spy.owner_key_loads(fx.group_id), 0);

    // On HTTP 403, the lazy owner-key loader MUST be invoked once and allow fetching the log
    // to confirm verified Layer-0 self-revocation.
    let calls_with_owner = AtomicUsize::new(0);
    let fetched = fetch_pen_sync_network_with_owner_fallback(&prepared, || {
        calls_with_owner.fetch_add(1, Ordering::SeqCst);
        load_owner_secret_key(&fx.spy, fx.group_id).ok()
    })
    .await
    .expect("403 fallback with sk_owner");
    assert_eq!(calls_with_owner.load(Ordering::SeqCst), 1);
    assert_eq!(fx.spy.owner_key_loads(fx.group_id), 1);
    assert!(
        matches!(fetched, FetchedPenSync::Revoked { .. }),
        "expected verified Revoked via sk_owner 403 fallback, got {fetched:?}"
    );

    // When the lazy loader returns None on HTTP 403, it is still called once and returns
    // RegistryAccessDenied without failing the call.
    let calls_without_owner = AtomicUsize::new(0);
    let denied = fetch_pen_sync_network_with_owner_fallback(&prepared, || {
        calls_without_owner.fetch_add(1, Ordering::SeqCst);
        None
    })
    .await
    .expect("403 fallback without sk_owner");
    assert_eq!(calls_without_owner.load(Ordering::SeqCst), 1);
    assert!(
        matches!(denied, FetchedPenSync::RegistryAccessDenied(_)),
        "expected RegistryAccessDenied when loader returns None, got {denied:?}"
    );

    fx.shutdown().await;
}
