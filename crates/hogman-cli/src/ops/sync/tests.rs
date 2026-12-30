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

use super::apply::apply_pen_sync_result;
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

impl crate::state::HotKeychainStore for SpyKeychain {
    fn store_hot_secret(
        &self,
        slot: &crate::state::HotKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> crate::Result<()> {
        self.store_secret(
            &crate::state::KeychainSlot::from_hot_slot(slot),
            policy,
            secret,
        )
    }

    fn load_hot_secret(
        &self,
        slot: &crate::state::HotKeySlot,
    ) -> crate::Result<Option<Zeroizing<Vec<u8>>>> {
        self.load_secret(&crate::state::KeychainSlot::from_hot_slot(slot))
    }

    fn delete_hot_secret(&self, slot: &crate::state::HotKeySlot) -> crate::Result<()> {
        self.delete_secret(&crate::state::KeychainSlot::from_hot_slot(slot))
    }
}

impl crate::state::OwnerKeyVaultStore for SpyKeychain {
    fn inspect_owner_state(
        &self,
        group_id: GroupId,
    ) -> crate::Result<crate::state::OwnerVaultInspection> {
        crate::state::inspect_owner_state_from_owner_slots(self, group_id)
    }

    fn try_load_unattended(
        &self,
        group_id: GroupId,
    ) -> crate::Result<crate::state::OwnerKeyAccess> {
        crate::state::try_load_unattended_from_owner_slots(self, group_id)
    }

    fn store_owner_secret(
        &self,
        slot: &crate::state::OwnerKeySlot,
        policy: KeySyncPolicy,
        secret: &[u8],
    ) -> crate::Result<()> {
        self.store_secret(&slot.to_keychain_slot(), policy, secret)
    }

    fn load_owner_secret(
        &self,
        slot: &crate::state::OwnerKeySlot,
    ) -> crate::Result<Option<Zeroizing<Vec<u8>>>> {
        self.load_secret(&slot.to_keychain_slot())
    }

    fn delete_owner_secret(&self, slot: &crate::state::OwnerKeySlot) -> crate::Result<()> {
        self.delete_secret(&slot.to_keychain_slot())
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
                member_id: None,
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

    // 3. apply_pen_sync_result with raw_self_revokes == 0 MUST NOT load sk_owner.
    let (mut outcome, state_opt) =
        apply_pen_sync_result(&mut fx.store, &fx.spy, &prepared, fetched, false, false)
            .expect("apply sync");
    let mut state = state_opt.expect("active authority state");
    assert_eq!(outcome.self_revokes_since_gmk_rotation, 0);
    assert_eq!(
        fx.spy.owner_key_loads(fx.group_id),
        0,
        "apply_pen_sync_result must not load sk_owner when raw_self_revokes == 0"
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
    //    apply_pen_sync_result DOES load sk_owner to compute the owner banner count.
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

    let (outcome2, _) =
        apply_pen_sync_result(&mut fx.store, &fx.spy, &prepared2, fetched2, false, false)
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

// ---------------------------------------------------------------------------
// PERF-002: Fail-closed incremental `since_seq` Layer-0 sync & skip no-op fsync
// ---------------------------------------------------------------------------

mod perf002_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::extract::{Path as AxumPath, Query, State};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use serde::Deserialize;
    use tokio::net::TcpListener;
    use url::Url;

    use hogman_dag::{
        AddDeviceOp, AuthorityState, CanonicalCbor, CheckpointBlob, DirectorySnapshot,
        Ed25519SecretKey, EmitCheckpointOp, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
        GroupId, HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, RotateOwnerOp,
        SetDeviceHostOp, SigAlg, SignedDirectorySnapshot, SignedLogEntry, UnsignedLogEntry,
        WrapAlg, compute_key_commit, compute_owner_ek_hash, derive_pen_transport_key,
        encrypt_directory, sign_acme_owner_rotate, sign_device_pop,
        sign_epoch_freshness_attestation, sign_genesis_freshness_attestation, wrap_gmk,
    };

    use super::unique_tmp_dir;
    use crate::ops::sync::{
        FetchedPenSync, apply_pen_sync_result, fetch_pen_sync_network_with_owner_fallback,
        prepare_pen_sync, sync_authority_state_from_registry, sync_pen_once,
    };
    use crate::ops::{
        load_or_init_master_seed, store_device_hybrid_kem, store_owner_kem_keypair,
        store_owner_secret_key, store_pen_gmk, unix_now_secs,
    };
    use crate::registry_client::RegistryClient;
    use crate::state::{ClientStore, InMemoryKeychain, PenClientRecord};

    #[derive(Debug, Deserialize)]
    struct EntriesQuery {
        since_seq: Option<u64>,
    }

    #[derive(Clone)]
    struct ScriptedEntriesState {
        inner: Arc<Mutex<ScriptedEntriesInner>>,
    }

    struct ScriptedEntriesInner {
        group_id: GroupId,
        /// Active entries returned for `since_seq` filtering.
        active_entries: BTreeMap<u64, SignedLogEntry>,
        /// Checkpoint blobs keyed by lowercase 64-hex `blob_hash`.
        checkpoints: BTreeMap<String, Vec<u8>>,
        /// Optional signed directory CBOR.
        directory_cbor: Option<Vec<u8>>,
        /// Reported metadata (defaults to matching latest state).
        head_seq: u64,
        head_hash: EntryHash,
        owner_epoch: u64,
        recovery_epoch: u64,
        gmk_epoch: u64,
        frozen: bool,
        /// Optional one-shot override applied to the next `GET /entries` with `since_seq > 0`.
        incremental_override: Option<serde_json::Value>,
        /// Every `since_seq` query value received by `GET /v2/pens/{gid}/entries`.
        recorded_since_seqs: Vec<u64>,
    }

    impl ScriptedEntriesState {
        fn new(group_id: GroupId, genesis: SignedLogEntry, state: &AuthorityState) -> Self {
            let mut active_entries = BTreeMap::new();
            active_entries.insert(1, genesis);
            Self {
                inner: Arc::new(Mutex::new(ScriptedEntriesInner {
                    group_id,
                    active_entries,
                    checkpoints: BTreeMap::new(),
                    directory_cbor: None,
                    head_seq: state.head_seq(),
                    head_hash: state.head_hash(),
                    owner_epoch: state.owner_epoch(),
                    recovery_epoch: state.recovery_epoch(),
                    gmk_epoch: state.gmk_epoch(),
                    frozen: state.is_frozen(),
                    incremental_override: None,
                    recorded_since_seqs: Vec::new(),
                })),
            }
        }

        fn push_entry(
            &self,
            entry: SignedLogEntry,
            checkpoint_blob: Option<CheckpointBlob>,
            state: &AuthorityState,
        ) {
            let mut g = self.inner.lock().unwrap();
            let seq = entry.body.seq;
            if let Some(blob) = checkpoint_blob {
                let hash_hex = blob.blob_hash().unwrap().to_hex();
                let cbor = blob.to_canonical_cbor().unwrap();
                g.checkpoints.insert(hash_hex, cbor);
                // Compact non-spine entries < seq just like `hogman-registry`.
                g.active_entries
                    .retain(|&k, e| k >= seq || e.body.op.is_spine_op());
            }
            g.active_entries.insert(seq, entry);
            g.head_seq = state.head_seq();
            g.head_hash = state.head_hash();
            g.owner_epoch = state.owner_epoch();
            g.recovery_epoch = state.recovery_epoch();
            g.gmk_epoch = state.gmk_epoch();
            g.frozen = state.is_frozen();
        }

        fn set_directory_cbor(&self, cbor: Vec<u8>) {
            self.inner.lock().unwrap().directory_cbor = Some(cbor);
        }

        fn set_incremental_override(&self, json: serde_json::Value) {
            self.inner.lock().unwrap().incremental_override = Some(json);
        }

        fn take_recorded_since_seqs(&self) -> Vec<u64> {
            std::mem::take(&mut self.inner.lock().unwrap().recorded_since_seqs)
        }
    }

    async fn handle_get_entries(
        State(st): State<ScriptedEntriesState>,
        Query(q): Query<EntriesQuery>,
    ) -> impl IntoResponse {
        let since_seq = q.since_seq.unwrap_or(0);
        let mut g = st.inner.lock().unwrap();
        g.recorded_since_seqs.push(since_seq);
        if since_seq > 0
            && let Some(override_json) = g.incremental_override.take()
        {
            return (StatusCode::OK, axum::Json(override_json));
        }

        let entries: Vec<serde_json::Value> = g
            .active_entries
            .range((since_seq.saturating_add(1))..)
            .map(|(&seq, entry)| {
                let cbor = entry.to_canonical_cbor().unwrap();
                let entry_hash = entry.entry_hash().unwrap();
                serde_json::json!({
                    "seq": seq,
                    "owner_epoch": entry.body.owner_epoch,
                    "entry_hash": entry_hash.to_hex(),
                    "is_spine": entry.body.op.is_spine_op(),
                    "entry_cbor_hex": hex::encode(cbor),
                })
            })
            .collect();
        let next_since_seq = g
            .active_entries
            .range((since_seq.saturating_add(1))..)
            .next_back()
            .map_or(since_seq, |(&seq, _)| seq);
        let body = serde_json::json!({
            "group_id": g.group_id.to_hex(),
            "head_seq": g.head_seq,
            "head_hash": g.head_hash.to_hex(),
            "owner_epoch": g.owner_epoch,
            "recovery_epoch": g.recovery_epoch,
            "gmk_epoch": g.gmk_epoch,
            "frozen": g.frozen,
            "delete_at_unix": null,
            "plan_tier": "free",
            "pinned_relay_url": "https://relay.example.net",
            "allowed_relay_urls": ["https://relay.example.net"],
            "entries": entries,
            "has_more": false,
            "next_since_seq": next_since_seq,
        });
        (StatusCode::OK, axum::Json(body))
    }

    async fn handle_get_checkpoint(
        State(st): State<ScriptedEntriesState>,
        AxumPath((_gid, blob_hash)): AxumPath<(String, String)>,
    ) -> impl IntoResponse {
        let g = st.inner.lock().unwrap();
        match g.checkpoints.get(&blob_hash) {
            Some(cbor) => (StatusCode::OK, cbor.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }

    async fn handle_get_wrap() -> impl IntoResponse {
        // Returning 404 lets sync fall back to the verified inline wrap in Genesis/AddDevice.
        StatusCode::NOT_FOUND
    }

    async fn handle_get_directory(State(st): State<ScriptedEntriesState>) -> impl IntoResponse {
        let g = st.inner.lock().unwrap();
        match &g.directory_cbor {
            Some(cbor) => (StatusCode::OK, cbor.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }

    async fn handle_get_host_shares() -> impl IntoResponse {
        StatusCode::NOT_FOUND
    }

    struct ScriptedRegistryHarness {
        root: std::path::PathBuf,
        url: Url,
        server_task: tokio::task::JoinHandle<()>,
        server_state: ScriptedEntriesState,
        store: ClientStore,
        kc: InMemoryKeychain,
        group_id: GroupId,
        sk_owner: Ed25519SecretKey,
        rec_bundle: GeneratedRecoveryBundle,
        sk_dev: Ed25519SecretKey,
        state: AuthorityState,
        gmk: Gmk,
        dir: DirectorySnapshot,
    }

    impl ScriptedRegistryHarness {
        async fn setup() -> Self {
            hogman_net::ensure_crypto_provider();
            let root = unique_tmp_dir("hm-perf002");
            let mut store = ClientStore::open(root.join("client")).unwrap();
            let kc = InMemoryKeychain::new();

            let sk_owner = Ed25519SecretKey::generate().unwrap();
            let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
                &sk_owner.public_key(),
                WrapAlg::X25519MlKem768,
            )
            .unwrap();
            store_owner_secret_key(&kc, group_id, &sk_owner).unwrap();

            let owner_kem = HybridKemKeyPair::generate().unwrap();
            store_owner_kem_keypair(&kc, group_id, &owner_kem).unwrap();
            let owner_ek = owner_kem.public_key().unwrap();
            let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();

            let master_seed = load_or_init_master_seed(&kc).unwrap();
            let sk_dev = derive_pen_transport_key(&master_seed, &group_id);
            let dev_pk = sk_dev.public_key();
            let dev_kem = HybridKemKeyPair::generate().unwrap();
            store_device_hybrid_kem(&kc, group_id, &dev_kem).unwrap();
            let dev_ek = dev_kem.public_key().unwrap();
            let dev_pop = sign_device_pop(&sk_dev, &group_id, &dev_ek).unwrap();

            let gmk = Gmk::generate().unwrap();
            store_pen_gmk(&kc, group_id, &gmk).unwrap();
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
                pen_name: "Perf002 Pen".to_owned(),
                pen_slug: "perfpen".to_owned(),
                owner_ek: Some(owner_ek),
                ..Default::default()
            };
            dir.members.insert(
                dev_pk,
                MemberProfile {
                    handle: "owner".to_owned(),
                    device_name: "owner-box".to_owned(),
                    member_id: None,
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
                    ek_recovery: rec_bundle.ek_recovery.clone(),
                    enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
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
                        unix_now_secs() - 60,
                    )
                    .unwrap(),
                    owner_ek_hash: Some(owner_ek_hash),
                })),
            }
            .sign(&sk_owner)
            .unwrap();

            let state = AuthorityState::from_genesis(genesis.clone()).unwrap();
            let server_state = ScriptedEntriesState::new(group_id, genesis, &state);
            let signed_dir =
                SignedDirectorySnapshot::sign(&sk_owner, group_id, 1, 1, 1, &gmk, &dir).unwrap();
            server_state.set_directory_cbor(signed_dir.to_canonical_cbor().unwrap());

            let router = Router::new()
                .route("/v2/pens/{group_id}/entries", get(handle_get_entries))
                .route(
                    "/v2/pens/{group_id}/checkpoints/{blob_hash}",
                    get(handle_get_checkpoint),
                )
                .route(
                    "/v2/pens/{group_id}/wraps/{owner_epoch}/{gmk_epoch}/{device_pk}",
                    get(handle_get_wrap),
                )
                .route("/v2/pens/{group_id}/directory", get(handle_get_directory))
                .route(
                    "/v2/pens/{group_id}/hosts/shares",
                    get(handle_get_host_shares),
                )
                .with_state(server_state.clone());

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let url = Url::parse(&format!("http://{addr}")).unwrap();
            let server_task = tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });

            let mut rec = PenClientRecord::new_active(
                group_id,
                state.genesis_hash(),
                "perfpen".to_owned(),
                "pens.example".to_owned(),
                dev_pk,
                sk_owner.public_key(),
                rec_bundle.pk_recovery,
                1,
                1,
                1,
                1,
                state.head_hash(),
                url.clone(),
                vec![Url::parse("https://relay.example.net").unwrap()],
                Some(dir.clone()),
            );
            rec.directory_seq = 1;
            store.upsert_pen(rec).unwrap();
            store.save_pen_authority_log(&state).unwrap();

            Self {
                root,
                url,
                server_task,
                server_state,
                store,
                kc,
                group_id,
                sk_owner,
                rec_bundle,
                sk_dev,
                state,
                gmk,
                dir,
            }
        }

        fn append_add_device(&mut self) -> Ed25519SecretKey {
            let member_sk = Ed25519SecretKey::generate().unwrap();
            let member_kem = HybridKemKeyPair::generate().unwrap();
            let member_ek = member_kem.public_key().unwrap();
            let member_pop = sign_device_pop(&member_sk, &self.group_id, &member_ek).unwrap();
            let member_wrap = wrap_gmk(
                &self.gmk,
                &member_ek,
                &self.group_id,
                self.state.owner_epoch(),
                self.state.gmk_epoch(),
                &member_sk.public_key(),
            )
            .unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: self.group_id,
                seq: self.state.head_seq() + 1,
                prev_hash: self.state.head_hash(),
                owner_epoch: self.state.owner_epoch(),
                recovery_epoch: self.state.recovery_epoch(),
                author: self.sk_owner.public_key(),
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
            .sign(&self.sk_owner)
            .unwrap();
            self.state.apply_entry(entry.clone(), None).unwrap();
            self.server_state.push_entry(entry, None, &self.state);
            member_sk
        }

        fn append_set_device_host(&mut self, target_pk: hogman_dag::Ed25519PublicKey, is_host: bool) {
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: self.group_id,
                seq: self.state.head_seq() + 1,
                prev_hash: self.state.head_hash(),
                owner_epoch: self.state.owner_epoch(),
                recovery_epoch: self.state.recovery_epoch(),
                author: self.sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::SetDeviceHost(SetDeviceHostOp {
                    device_pubkey: target_pk,
                    is_host,
                }),
            }
            .sign(&self.sk_owner)
            .unwrap();
            self.state.apply_entry(entry.clone(), None).unwrap();
            self.server_state.push_entry(entry, None, &self.state);
        }

        fn append_emit_checkpoint(&mut self) {
            let blob = self.state.build_checkpoint_blob().unwrap();
            let blob_hash = blob.blob_hash().unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: self.group_id,
                seq: self.state.head_seq() + 1,
                prev_hash: self.state.head_hash(),
                owner_epoch: self.state.owner_epoch(),
                recovery_epoch: self.state.recovery_epoch(),
                author: self.sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                    checkpoint_blob_hash: blob_hash,
                }),
            }
            .sign(&self.sk_owner)
            .unwrap();
            self.state
                .apply_entry(entry.clone(), Some(blob.clone()))
                .unwrap();
            self.server_state.push_entry(entry, Some(blob), &self.state);
        }

        fn shutdown(self) {
            self.server_task.abort();
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[cfg(unix)]
    fn file_ino_and_mtime(path: &std::path::Path) -> (u64, i64, i64) {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).expect("log file metadata");
        (meta.ino(), meta.mtime(), meta.mtime_nsec())
    }

    #[tokio::test]
    async fn perf002_empty_delta_fast_path_uses_since_seq_and_skips_log_rewrite() {
        let mut h = ScriptedRegistryHarness::setup().await;
        #[cfg(unix)]
        let log_path = h.store.authority_log_path(&h.group_id);
        #[cfg(unix)]
        let stamp_before = file_ino_and_mtime(&log_path);

        // 1. sync_authority_state_from_registry takes empty-delta fast path with 0 log rewrites.
        let client = RegistryClient::new(h.url.clone(), true).unwrap();
        let (st, meta) =
            sync_authority_state_from_registry(&mut h.store, &client, &h.sk_dev, &h.group_id)
                .await
                .expect("empty-delta sync_authority_state_from_registry");
        assert_eq!(st.head_seq(), 1);
        assert_eq!(meta.head_seq, 1);
        assert_eq!(
            h.server_state.take_recorded_since_seqs(),
            vec![1],
            "registry must receive since_seq == head_seq (no since_seq=0 fallback)"
        );
        #[cfg(unix)]
        assert_eq!(
            file_ino_and_mtime(&log_path),
            stamp_before,
            "logs/<gid>.json inode and mtime must remain untouched on empty-delta sync"
        );

        // 2. Full 3-stage sync pipeline (prepare -> fetch -> apply) also sends since_seq == 1
        //    and skips logs/<gid>.json rewrite & fsync.
        let prepared =
            prepare_pen_sync(&h.store, &h.kc, &h.group_id.to_hex(), None, true).unwrap();
        assert!(prepared.local_authority_state.is_some());
        let fetched = fetch_pen_sync_network_with_owner_fallback(&prepared, || None)
            .await
            .unwrap();
        match &fetched {
            FetchedPenSync::Active(active) => {
                assert!(
                    !active.authority_log_changed,
                    "empty-delta active sync must set authority_log_changed == false"
                );
            }
            other => panic!("expected Active sync, got {other:?}"),
        }
        let (outcome, _) =
            apply_pen_sync_result(&mut h.store, &h.kc, &prepared, fetched, false, false).unwrap();
        assert_eq!(outcome.head_seq, 1);
        assert_eq!(h.server_state.take_recorded_since_seqs(), vec![1]);
        #[cfg(unix)]
        assert_eq!(
            file_ino_and_mtime(&log_path),
            stamp_before,
            "apply_pen_sync_result must skip logs/<gid>.json rewrite when authority_log_changed == false"
        );

        h.shutdown();
    }

    #[tokio::test]
    async fn perf002_contiguous_incremental_append_applies_delta_cleanly() {
        let mut h = ScriptedRegistryHarness::setup().await;
        #[cfg(unix)]
        let log_path = h.store.authority_log_path(&h.group_id);
        #[cfg(unix)]
        let stamp_before = file_ino_and_mtime(&log_path);

        let dev2 = h.append_add_device();
        h.append_set_device_host(dev2.public_key(), true);
        assert_eq!(h.state.head_seq(), 3);

        let client = RegistryClient::new(h.url.clone(), true).unwrap();
        let (synced, meta) =
            sync_authority_state_from_registry(&mut h.store, &client, &h.sk_dev, &h.group_id)
                .await
                .expect("incremental append 1 -> 3");
        assert_eq!(synced.head_seq(), 3);
        assert_eq!(meta.head_seq, 3);
        assert!(synced.is_host_active(&dev2.public_key()));
        assert_eq!(
            h.server_state.take_recorded_since_seqs(),
            vec![1],
            "contiguous incremental append must fetch strictly since_seq == 1"
        );
        #[cfg(unix)]
        assert_ne!(
            file_ino_and_mtime(&log_path),
            stamp_before,
            "logs/<gid>.json must be atomically rewritten when entries advance"
        );

        // Advance one more entry and verify sync_pen_once also uses incremental since_seq == 3.
        h.append_set_device_host(dev2.public_key(), false);
        let outcome = sync_pen_once(&mut h.store, &h.kc, &h.group_id.to_hex(), None, false, true)
            .await
            .expect("sync_pen_once 3 -> 4");
        assert_eq!(outcome.head_seq, 4);
        assert_eq!(h.server_state.take_recorded_since_seqs(), vec![3]);
        let reloaded = h
            .store
            .load_pen_authority_log_readonly(&h.group_id)
            .unwrap()
            .unwrap();
        assert_eq!(reloaded.head_seq(), 4);
        assert!(!reloaded.is_host_active(&dev2.public_key()));

        h.shutdown();
    }

    #[tokio::test]
    async fn perf002_meta_head_hash_mismatch_on_empty_delta_falls_back_to_since_seq_zero() {
        let mut h = ScriptedRegistryHarness::setup().await;
        h.append_add_device();
        assert_eq!(h.state.head_seq(), 2);

        // Inject a deceptive empty delta with mismatched meta.head_hash on since_seq == 1.
        h.server_state.set_incremental_override(serde_json::json!({
            "group_id": h.group_id.to_hex(),
            "head_seq": 1,
            "head_hash": EntryHash([0xee; 32]).to_hex(),
            "owner_epoch": 1,
            "recovery_epoch": 1,
            "gmk_epoch": 1,
            "frozen": false,
            "delete_at_unix": null,
            "plan_tier": "free",
            "pinned_relay_url": "https://relay.example.net",
            "allowed_relay_urls": ["https://relay.example.net"],
            "entries": [],
            "has_more": false,
            "next_since_seq": 1,
        }));

        let client = RegistryClient::new(h.url.clone(), true).unwrap();
        let (synced, _meta) =
            sync_authority_state_from_registry(&mut h.store, &client, &h.sk_dev, &h.group_id)
                .await
                .expect("fallback to since_seq=0 succeeds on valid full log");
        assert_eq!(synced.head_seq(), 2);
        assert_eq!(
            h.server_state.take_recorded_since_seqs(),
            vec![1, 0],
            "mismatched empty-delta meta.head_hash MUST fall back to since_seq=0"
        );

        h.shutdown();
    }

    #[tokio::test]
    async fn perf002_rollback_meta_head_seq_below_local_falls_back_to_since_seq_zero() {
        let mut h = ScriptedRegistryHarness::setup().await;
        h.append_add_device();
        let client = RegistryClient::new(h.url.clone(), true).unwrap();
        sync_authority_state_from_registry(&mut h.store, &client, &h.sk_dev, &h.group_id)
            .await
            .expect("advance local client to head_seq = 2");
        assert_eq!(h.server_state.take_recorded_since_seqs(), vec![1]);

        // Inject a rollback lie: empty delta reporting meta.head_seq == 1 (< local head_seq == 2).
        let genesis_hash = h.state.genesis_hash();
        h.server_state.set_incremental_override(serde_json::json!({
            "group_id": h.group_id.to_hex(),
            "head_seq": 1,
            "head_hash": genesis_hash.to_hex(),
            "owner_epoch": 1,
            "recovery_epoch": 1,
            "gmk_epoch": 1,
            "frozen": false,
            "delete_at_unix": null,
            "plan_tier": "free",
            "pinned_relay_url": "https://relay.example.net",
            "allowed_relay_urls": ["https://relay.example.net"],
            "entries": [],
            "has_more": false,
            "next_since_seq": 1,
        }));

        // Also truncate server active_entries to seq 1 so full fallback sees an actual rollback
        // and MUST fail closed!
        {
            let mut g = h.server_state.inner.lock().unwrap();
            g.active_entries.retain(|&seq, _| seq == 1);
            g.head_seq = 1;
            g.head_hash = genesis_hash;
        }

        let err = sync_authority_state_from_registry(&mut h.store, &client, &h.sk_dev, &h.group_id)
            .await
            .expect_err("rolled-back registry MUST fail closed after since_seq=0 fallback");
        assert!(
            err.to_string().to_ascii_lowercase().contains("rollback"),
            "expected rollback error, got: {err:#}"
        );
        assert_eq!(
            h.server_state.take_recorded_since_seqs(),
            vec![2, 0],
            "meta.head_seq < local_head MUST fall back to since_seq=0 and fail closed"
        );

        h.shutdown();
    }

    #[tokio::test]
    async fn perf002_post_compaction_sequence_gap_falls_back_to_since_seq_zero() {
        let mut h = ScriptedRegistryHarness::setup().await;
        // Client stays at head_seq = 1 while registry appends:
        //   seq 2: AddDevice
        //   seq 3: EmitCheckpoint (compacts seq 2 out of active_entries!)
        //   seq 4: SetDeviceHost
        let dev2 = h.append_add_device();
        h.append_emit_checkpoint();
        h.append_set_device_host(dev2.public_key(), true);
        assert_eq!(h.state.head_seq(), 4);

        // With seq 2 compacted away, `since_seq = 1` returns `[seq 3, seq 4]` (`entries[0].seq == 3 > 2`).
        let client = RegistryClient::new(h.url.clone(), true).unwrap();
        let (synced, meta) =
            sync_authority_state_from_registry(&mut h.store, &client, &h.sk_dev, &h.group_id)
                .await
                .expect("post-compaction gap must fall back cleanly to since_seq=0");
        assert_eq!(synced.head_seq(), 4);
        assert_eq!(meta.head_seq, 4);
        assert!(synced.is_host_active(&dev2.public_key()));
        assert_eq!(
            h.server_state.take_recorded_since_seqs(),
            vec![1, 0],
            "sequence gap entries[0].seq > local_head + 1 MUST fall back to since_seq=0"
        );

        // Subsequent sync at seq 4 takes the fast empty-delta path cleanly.
        let (synced2, _) =
            sync_authority_state_from_registry(&mut h.store, &client, &h.sk_dev, &h.group_id)
                .await
                .expect("post-compaction steady-state incremental sync");
        assert_eq!(synced2.head_seq(), 4);
        assert_eq!(h.server_state.take_recorded_since_seqs(), vec![4]);

        h.shutdown();
    }

    #[tokio::test]
    async fn perf002_rotate_owner_incremental_advance_applies_cleanly() {
        let mut h = ScriptedRegistryHarness::setup().await;

        let new_owner_sk = Ed25519SecretKey::generate().unwrap();
        let new_gmk = Gmk::generate().unwrap();
        let new_commit = compute_key_commit(&h.group_id, 2, 2, &new_gmk);
        let new_rec_wrap = wrap_gmk(
            &new_gmk,
            &h.rec_bundle.ek_recovery,
            &h.group_id,
            2,
            2,
            &h.rec_bundle.pk_recovery,
        )
        .unwrap();
        let new_enc_dir = encrypt_directory(
            &new_gmk,
            &h.group_id,
            2,
            2,
            2,
            &new_owner_sk.public_key(),
            &h.dir,
        )
        .unwrap();
        let ns1_rotate_sig = sign_acme_owner_rotate(
            &h.rec_bundle.sk_recovery,
            &h.group_id,
            2,
            &new_owner_sk.public_key(),
        );
        let freshness_attestation = sign_epoch_freshness_attestation(
            &h.rec_bundle.sk_recovery,
            h.group_id,
            2,
            1,
            h.state.head_seq(),
            *h.state.head_hash().as_bytes(),
            unix_now_secs() - 30,
        )
        .unwrap();
        let rotate_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: h.group_id,
            seq: 2,
            prev_hash: h.state.head_hash(),
            owner_epoch: 2,
            recovery_epoch: 1,
            author: h.rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch: 2,
                pk_owner_new: new_owner_sk.public_key(),
                pk_owner_new_alg: SigAlg::Ed25519,
                gmk_epoch: 2,
                key_commit: new_commit,
                recovery_wrap: new_rec_wrap,
                directory: new_enc_dir,
                revoked_device_pubkeys: BTreeSet::new(),
                ns1_rotate_sig,
                freshness_attestation,
                owner_ek_hash: None,
            })),
        }
        .sign(&h.rec_bundle.sk_recovery)
        .unwrap();
        h.state.apply_entry(rotate_entry.clone(), None).unwrap();
        h.server_state.push_entry(rotate_entry, None, &h.state);

        let client = RegistryClient::new(h.url.clone(), true).unwrap();
        let (synced, meta) =
            sync_authority_state_from_registry(&mut h.store, &client, &h.sk_dev, &h.group_id)
                .await
                .expect("incremental RotateOwner advance must succeed");
        assert_eq!(synced.head_seq(), 2);
        assert_eq!(synced.owner_epoch(), 2);
        assert_eq!(synced.gmk_epoch(), 2);
        assert_eq!(synced.pk_owner(), new_owner_sk.public_key());
        assert_eq!(meta.owner_epoch, 2);
        assert_eq!(
            h.server_state.take_recorded_since_seqs(),
            vec![1],
            "forward-only RotateOwner must apply cleanly via incremental since_seq=1"
        );

        let updated_rec = h.store.get_pen(&h.group_id).unwrap();
        assert_eq!(updated_rec.owner_epoch, 2);
        assert_eq!(updated_rec.min_owner_epoch, 2);
        assert_eq!(updated_rec.pk_owner, new_owner_sk.public_key());

        h.shutdown();
    }
}

#[tokio::test]
async fn gmk_rotation_auto_republishes_own_shares_and_streams_for_surviving_peer_and_is_idempotent()
    {
        use hogman_dag::{GrantId, HostShareKind, IssueCertGrantOp, sign_acme_root_grant};
        use hogman_hostd::config::{
            GameProtocol, LocalAllowedPeers, LocalShareKind, LocalShareSpec, LocalSharesFile,
            LocalStreamSpec, LocalStreamsFile,
        };

        use crate::ops::{
            default_shares_file_path, default_streams_file_path,
            resolve_effective_connect_services, resolve_effective_pen_shares,
            save_local_shares_file, sync_pen_once, unix_now_secs,
        };

        let mut fx = OwnerSyncFixture::setup().await;
        let now = unix_now_secs();
        let owner_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

        // Provision 3 non-owner devices (NONE of them hold `sk_owner`!):
        // - Host B: active server (`is_host = true`) with local `shares.json` + `streams.json`
        // - Victim C: member device that will be kicked to rotate GMK 1 -> 2
        // - Peer D: surviving member device that will discover Host B's share & listener after kick
        let host_b_dir = fx.root.join("host_b");
        let peer_d_dir = fx.root.join("peer_d");
        std::fs::create_dir_all(&host_b_dir).unwrap();
        std::fs::create_dir_all(&peer_d_dir).unwrap();

        let host_b_kc = SpyKeychain::new();
        let host_b_seed = load_or_init_master_seed(&host_b_kc).unwrap();
        let host_b_sk = derive_pen_transport_key(&host_b_seed, &fx.group_id);
        let host_b_pk = host_b_sk.public_key();
        let host_b_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&host_b_kc, fx.group_id, &host_b_kem).unwrap();
        let host_b_ek = host_b_kem.public_key().unwrap();

        let victim_sk = Ed25519SecretKey::generate().unwrap();
        let victim_pk = victim_sk.public_key();
        let victim_kem = HybridKemKeyPair::generate().unwrap();
        let victim_ek = victim_kem.public_key().unwrap();

        let peer_d_kc = SpyKeychain::new();
        let peer_d_seed = load_or_init_master_seed(&peer_d_kc).unwrap();
        let peer_d_sk = derive_pen_transport_key(&peer_d_seed, &fx.group_id);
        let peer_d_pk = peer_d_sk.public_key();
        let peer_d_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&peer_d_kc, fx.group_id, &peer_d_kem).unwrap();
        let peer_d_ek = peer_d_kem.public_key().unwrap();

        for (dev_sk, dev_ek, is_host, handle, dev_name) in [
            (&host_b_sk, &host_b_ek, true, "bob", "bob-srv"),
            (&victim_sk, &victim_ek, false, "carol", "carol-phone"),
            (&peer_d_sk, &peer_d_ek, false, "dave", "dave-laptop"),
        ] {
            let pk = dev_sk.public_key();
            let entry = UnsignedLogEntry {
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
                    device_pubkey: pk,
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: dev_ek.clone(),
                    device_pop: sign_device_pop(dev_sk, &fx.group_id, dev_ek).unwrap(),
                    is_host,
                    device_wrap: wrap_gmk(&fx.gmk, dev_ek, &fx.group_id, 1, 1, &pk).unwrap(),
                })),
            }
            .sign(&fx.sk_owner)
            .unwrap();
            fx.state.apply_entry(entry.clone(), None).unwrap();
            owner_client
                .append_entry(&fx.sk_owner, &fx.group_id, &entry, None, &[])
                .await
                .unwrap();
            fx.dir.members.insert(
                pk,
                MemberProfile {
                    handle: handle.to_owned(),
                    device_name: dev_name.to_owned(),
                    member_id: None,
                },
            );
        }

        // Issue active 90-day CertGrant for Host B so its Web share resolves cleanly on Peer D.
        let grant_id = GrantId::generate().unwrap();
        let grant_exp = now + 90 * 86_400;
        let grant_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_b_pk,
                expires_at_unix: grant_exp,
                ns1_grant_sig: sign_acme_root_grant(
                    &fx.sk_owner,
                    &fx.group_id,
                    1,
                    &grant_id,
                    &host_b_pk,
                    grant_exp,
                ),
            }),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(grant_entry.clone(), None).unwrap();
        owner_client
            .append_entry(&fx.sk_owner, &fx.group_id, &grant_entry, None, &[])
            .await
            .unwrap();

        // Seed Host B and Peer D stores at epoch 1.
        let mut host_b_store = ClientStore::open(host_b_dir.clone()).unwrap();
        let mut host_b_rec = PenClientRecord::new_active(
            fx.group_id,
            fx.state.genesis_hash(),
            "g5pen".to_owned(),
            "pens.example".to_owned(),
            host_b_pk,
            fx.sk_owner.public_key(),
            fx.pk_recovery,
            1,
            1,
            1,
            fx.state.head_seq(),
            fx.state.head_hash(),
            fx.reg_url.clone(),
            Vec::new(),
            Some(fx.dir.clone()),
        );
        host_b_rec.is_host = true;
        host_b_store.upsert_pen(host_b_rec).unwrap();
        host_b_store.save_pen_authority_log(&fx.state).unwrap();
        store_pen_gmk(&host_b_kc, fx.group_id, &fx.gmk).unwrap();

        let mut peer_d_store = ClientStore::open(peer_d_dir.clone()).unwrap();
        let peer_d_rec = PenClientRecord::new_active(
            fx.group_id,
            fx.state.genesis_hash(),
            "g5pen".to_owned(),
            "pens.example".to_owned(),
            peer_d_pk,
            fx.sk_owner.public_key(),
            fx.pk_recovery,
            1,
            1,
            1,
            fx.state.head_seq(),
            fx.state.head_hash(),
            fx.reg_url.clone(),
            Vec::new(),
            Some(fx.dir.clone()),
        );
        peer_d_store.upsert_pen(peer_d_rec).unwrap();
        peer_d_store.save_pen_authority_log(&fx.state).unwrap();
        store_pen_gmk(&peer_d_kc, fx.group_id, &fx.gmk).unwrap();

        // Write Host B's local `shares.json` (Web share `app`) + `streams.json` (TCP listener `api`).
        let shares_file = LocalSharesFile::new(
            Some("g5pen".to_owned()),
            vec![LocalShareSpec {
                slug: "app".to_owned(),
                fqdn: Some("app--g5pen.pens.example".to_owned()),
                kind: LocalShareKind::Web,
                upstream_url: Some("http://127.0.0.1:8080".to_owned()),
                tls_pin: None,
                root_dir: None,
                direct_only: false,
            }],
        );
        save_local_shares_file(
            &default_shares_file_path(&host_b_dir, &fx.group_id),
            &shares_file,
        )
        .unwrap();

        let mut streams_file = LocalStreamsFile::new(vec![LocalStreamSpec {
            service: "api".to_owned(),
            proto: GameProtocol::Tcp,
            target_tcp: Some("127.0.0.1:18080".parse().unwrap()),
            target_unix: None,
            allowed_peers: LocalAllowedPeers::Explicit(vec![peer_d_pk.to_hex()]),
            http_identity: false,
            direct_only: true,
        }]);
        streams_file.pen_slug = Some("g5pen".to_owned());
        streams_file
            .save_to_file(&default_streams_file_path(&host_b_dir, &fx.group_id))
            .unwrap();

        // Owner kicks Victim C -> rotates GMK 1 -> 2 (MockRegistry clears epoch-1 host_shares!).
        let gmk2 = Gmk::generate().unwrap();
        fx.dir.members.remove(&victim_pk);
        let revoke_seq = fx.state.head_seq() + 1;
        let revoke_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: revoke_seq,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: victim_pk,
                additional_device_pubkeys: BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&fx.group_id, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &fx.rec_ek,
                    &fx.group_id,
                    1,
                    2,
                    &fx.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &fx.group_id,
                    1,
                    2,
                    revoke_seq,
                    &fx.sk_owner.public_key(),
                    &fx.dir,
                )
                .unwrap(),
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(revoke_entry.clone(), None).unwrap();
        let mut wraps2 = Vec::new();
        for (pk, dev) in fx.state.active_devices() {
            let w = wrap_gmk(&gmk2, &dev.ek, &fx.group_id, 1, 2, pk).unwrap();
            wraps2.push(WrapUpload::from_wrapped_gmk(1, 2, pk, &w).unwrap());
        }
        owner_client
            .append_entry(&fx.sk_owner, &fx.group_id, &revoke_entry, None, &wraps2)
            .await
            .unwrap();
        assert_eq!(fx.registry.count_host_shares(fx.group_id), 0);
        assert_eq!(fx.registry.put_host_shares_attempts(fx.group_id), 0);

        // 1. Host B runs `sync_pen_once` (STRICTLY member host with ZERO `sk_owner`!):
        //    automatically unwraps gmk2 and republishes BOTH `app` (Web) and `api` (Stream) at gmk_epoch=2!
        host_b_kc.reset_counts();
        let b_out = sync_pen_once(
            &mut host_b_store,
            &host_b_kc,
            "g5pen",
            None,
            false,
            true,
        )
        .await
        .expect("Host B sync_pen_once must succeed");
        assert_eq!(b_out.gmk_epoch, 2);
        assert_eq!(
            host_b_kc.owner_key_loads(fx.group_id),
            0,
            "auto-republish MUST NEVER load sk_owner"
        );
        assert_eq!(
            fx.registry.put_host_shares_attempts(fx.group_id),
            1,
            "Host B must emit exactly 1 PUT /host-shares after GMK rotation"
        );
        assert_eq!(fx.registry.count_host_shares(fx.group_id), 1);

        // 2. Peer D syncs and discovers BOTH the Web share and TCP listener WITHOUT Host B
        //    running manual `apply`, `share`, or `listen`!
        let d_out = sync_pen_once(
            &mut peer_d_store,
            &peer_d_kc,
            "g5pen",
            None,
            false,
            true,
        )
        .await
        .expect("Peer D sync_pen_once must succeed");
        assert_eq!(d_out.gmk_epoch, 2);
        let d_state = peer_d_store
            .load_pen_authority_log_readonly(&fx.group_id)
            .unwrap()
            .unwrap();
        let d_rec = peer_d_store.get_pen(&fx.group_id).unwrap();
        let discovered_shares = resolve_effective_pen_shares(&d_state, d_rec, now);
        assert_eq!(discovered_shares.len(), 1);
        assert_eq!(discovered_shares[0].share_slug, "app");
        assert_eq!(discovered_shares[0].kind, HostShareKind::Web);
        assert_eq!(discovered_shares[0].host_pubkey, host_b_pk);

        let discovered_listeners = resolve_effective_connect_services(&d_state, d_rec);
        assert_eq!(discovered_listeners.len(), 1);
        assert_eq!(discovered_listeners[0].slug, "api");
        assert_eq!(discovered_listeners[0].host_peer_id, host_b_pk);

        // 3. Idempotency: Host B syncing again at the same (gmk_epoch=2, content_hash) emits
        //    ZERO additional PUTs!
        let _ = sync_pen_once(
            &mut host_b_store,
            &host_b_kc,
            "g5pen",
            None,
            false,
            true,
        )
        .await
        .expect("repeat Host B sync_pen_once must succeed");
        assert_eq!(
            fx.registry.put_host_shares_attempts(fx.group_id),
            1,
            "repeat sync at same (gmk_epoch, content_hash) MUST emit 0 additional PUTs"
        );

        fx.shutdown().await;
    }

    #[tokio::test]
    async fn gmk_rotation_daemon_auto_republishes_and_is_idempotent_across_ticks() {
        use std::time::Duration;

        use hogman_dag::{GrantId, HostShareKind, IssueCertGrantOp, sign_acme_root_grant};
        use hogman_hostd::config::{
            GameProtocol, LocalAllowedPeers, LocalShareKind, LocalShareSpec, LocalSharesFile,
            LocalStreamSpec, LocalStreamsFile,
        };

        use crate::daemon::{AutoRepublishTiming, DaemonConfig, DaemonRuntime};
        use crate::ops::{
            default_shares_file_path, default_streams_file_path,
            resolve_effective_connect_services, resolve_effective_pen_shares,
            save_local_shares_file, sync_pen_once, unix_now_secs,
        };
        use crate::state::open_device_keychains;

        let mut fx = OwnerSyncFixture::setup().await;
        let now = unix_now_secs();
        let owner_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

        let host_b_dir = fx.root.join("daemon_host_b");
        let peer_d_dir = fx.root.join("daemon_peer_d");
        std::fs::create_dir_all(&host_b_dir).unwrap();
        std::fs::create_dir_all(&peer_d_dir).unwrap();

        // Host B uses real on-disk HotKeychain (ZERO owner key!).
        let host_b_kc = open_device_keychains(&host_b_dir).unwrap();
        let host_b_seed = load_or_init_master_seed(&host_b_kc).unwrap();
        let host_b_sk = derive_pen_transport_key(&host_b_seed, &fx.group_id);
        let host_b_pk = host_b_sk.public_key();
        let host_b_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&host_b_kc, fx.group_id, &host_b_kem).unwrap();
        let host_b_ek = host_b_kem.public_key().unwrap();

        let victim_sk = Ed25519SecretKey::generate().unwrap();
        let victim_pk = victim_sk.public_key();
        let victim_kem = HybridKemKeyPair::generate().unwrap();
        let victim_ek = victim_kem.public_key().unwrap();

        let peer_d_kc = SpyKeychain::new();
        let peer_d_seed = load_or_init_master_seed(&peer_d_kc).unwrap();
        let peer_d_sk = derive_pen_transport_key(&peer_d_seed, &fx.group_id);
        let peer_d_pk = peer_d_sk.public_key();
        let peer_d_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&peer_d_kc, fx.group_id, &peer_d_kem).unwrap();
        let peer_d_ek = peer_d_kem.public_key().unwrap();

        for (dev_sk, dev_ek, is_host, handle, dev_name) in [
            (&host_b_sk, &host_b_ek, true, "bob", "bob-srv"),
            (&victim_sk, &victim_ek, false, "carol", "carol-phone"),
            (&peer_d_sk, &peer_d_ek, false, "dave", "dave-laptop"),
        ] {
            let pk = dev_sk.public_key();
            let entry = UnsignedLogEntry {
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
                    device_pubkey: pk,
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: dev_ek.clone(),
                    device_pop: sign_device_pop(dev_sk, &fx.group_id, dev_ek).unwrap(),
                    is_host,
                    device_wrap: wrap_gmk(&fx.gmk, dev_ek, &fx.group_id, 1, 1, &pk).unwrap(),
                })),
            }
            .sign(&fx.sk_owner)
            .unwrap();
            fx.state.apply_entry(entry.clone(), None).unwrap();
            owner_client
                .append_entry(&fx.sk_owner, &fx.group_id, &entry, None, &[])
                .await
                .unwrap();
            fx.dir.members.insert(
                pk,
                MemberProfile {
                    handle: handle.to_owned(),
                    device_name: dev_name.to_owned(),
                    member_id: None,
                },
            );
        }

        let grant_id = GrantId::generate().unwrap();
        let grant_exp = now + 90 * 86_400;
        let grant_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_b_pk,
                expires_at_unix: grant_exp,
                ns1_grant_sig: sign_acme_root_grant(
                    &fx.sk_owner,
                    &fx.group_id,
                    1,
                    &grant_id,
                    &host_b_pk,
                    grant_exp,
                ),
            }),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(grant_entry.clone(), None).unwrap();
        owner_client
            .append_entry(&fx.sk_owner, &fx.group_id, &grant_entry, None, &[])
            .await
            .unwrap();

        let mut host_b_store = ClientStore::open(host_b_dir.clone()).unwrap();
        let mut host_b_rec = PenClientRecord::new_active(
            fx.group_id,
            fx.state.genesis_hash(),
            "g5pen".to_owned(),
            "pens.example".to_owned(),
            host_b_pk,
            fx.sk_owner.public_key(),
            fx.pk_recovery,
            1,
            1,
            1,
            fx.state.head_seq(),
            fx.state.head_hash(),
            fx.reg_url.clone(),
            Vec::new(),
            Some(fx.dir.clone()),
        );
        host_b_rec.is_host = true;
        host_b_store.upsert_pen(host_b_rec).unwrap();
        host_b_store.save_pen_authority_log(&fx.state).unwrap();
        store_pen_gmk(&host_b_kc, fx.group_id, &fx.gmk).unwrap();

        let mut peer_d_store = ClientStore::open(peer_d_dir.clone()).unwrap();
        let peer_d_rec = PenClientRecord::new_active(
            fx.group_id,
            fx.state.genesis_hash(),
            "g5pen".to_owned(),
            "pens.example".to_owned(),
            peer_d_pk,
            fx.sk_owner.public_key(),
            fx.pk_recovery,
            1,
            1,
            1,
            fx.state.head_seq(),
            fx.state.head_hash(),
            fx.reg_url.clone(),
            Vec::new(),
            Some(fx.dir.clone()),
        );
        peer_d_store.upsert_pen(peer_d_rec).unwrap();
        peer_d_store.save_pen_authority_log(&fx.state).unwrap();
        store_pen_gmk(&peer_d_kc, fx.group_id, &fx.gmk).unwrap();

        // Populate Host B's local `shares.json` + `streams.json` and pre-publish epoch 1.
        let shares_file = LocalSharesFile::new(
            Some("g5pen".to_owned()),
            vec![LocalShareSpec {
                slug: "dash".to_owned(),
                fqdn: Some("dash--g5pen.pens.example".to_owned()),
                kind: LocalShareKind::Web,
                upstream_url: Some("http://127.0.0.1:8081".to_owned()),
                tls_pin: None,
                root_dir: None,
                direct_only: false,
            }],
        );
        save_local_shares_file(
            &default_shares_file_path(&host_b_dir, &fx.group_id),
            &shares_file,
        )
        .unwrap();
        let mut streams_file = LocalStreamsFile::new(vec![LocalStreamSpec {
            service: "rpc".to_owned(),
            proto: GameProtocol::Tcp,
            target_tcp: Some("127.0.0.1:19090".parse().unwrap()),
            target_unix: None,
            allowed_peers: LocalAllowedPeers::Explicit(vec![peer_d_pk.to_hex()]),
            http_identity: false,
            direct_only: true,
        }]);
        streams_file.pen_slug = Some("g5pen".to_owned());
        streams_file
            .save_to_file(&default_streams_file_path(&host_b_dir, &fx.group_id))
            .unwrap();

        // Initial epoch-1 publish so epoch-1 baseline is clean before starting DaemonRuntime.
        let _ = sync_pen_once(&mut host_b_store, &host_b_kc, "g5pen", None, false, true)
            .await
            .unwrap();
        let baseline_puts = fx.registry.put_host_shares_attempts(fx.group_id);
        assert_eq!(baseline_puts, 1);

        // Start live DaemonRuntime on Host B with zero jitter & 200ms sync interval.
        let mut dcfg = DaemonConfig::new(host_b_dir.clone());
        dcfg.allow_insecure_http = true;
        dcfg.allow_relay_disabled = true;
        dcfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        dcfg.sync_interval = Duration::from_millis(200);
        dcfg.auto_republish_timing = AutoRepublishTiming::zero_for_test();
        let runtime = DaemonRuntime::start(dcfg).await.expect("start host B daemon");

        // Confirm daemon startup at unchanged epoch 1 emits ZERO extra PUTs.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            fx.registry.put_host_shares_attempts(fx.group_id),
            baseline_puts,
            "daemon at unchanged (gmk_epoch=1, content_hash) must emit 0 extra PUTs"
        );

        // Kick Victim C -> rotates GMK 1 -> 2 (clears registry epoch-1 host_shares).
        let gmk2 = Gmk::generate().unwrap();
        fx.dir.members.remove(&victim_pk);
        let revoke_seq = fx.state.head_seq() + 1;
        let revoke_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: revoke_seq,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: victim_pk,
                additional_device_pubkeys: BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&fx.group_id, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &fx.rec_ek,
                    &fx.group_id,
                    1,
                    2,
                    &fx.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &fx.group_id,
                    1,
                    2,
                    revoke_seq,
                    &fx.sk_owner.public_key(),
                    &fx.dir,
                )
                .unwrap(),
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(revoke_entry.clone(), None).unwrap();
        let mut wraps2 = Vec::new();
        for (pk, dev) in fx.state.active_devices() {
            let w = wrap_gmk(&gmk2, &dev.ek, &fx.group_id, 1, 2, pk).unwrap();
            wraps2.push(WrapUpload::from_wrapped_gmk(1, 2, pk, &w).unwrap());
        }
        owner_client
            .append_entry(&fx.sk_owner, &fx.group_id, &revoke_entry, None, &wraps2)
            .await
            .unwrap();

        // Wait up to 5s for Host B's live daemon to detect epoch 2 and auto-republish.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while fx.registry.count_host_shares(fx.group_id) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "daemon failed to auto-republish host shares after GMK rotation"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            fx.registry.put_host_shares_attempts(fx.group_id),
            baseline_puts + 1,
            "daemon must emit exactly 1 PUT for epoch 2"
        );

        // Wait across multiple subsequent sync ticks (600ms > 2 * 200ms) -> ZERO additional PUTs!
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(
            fx.registry.put_host_shares_attempts(fx.group_id),
            baseline_puts + 1,
            "subsequent daemon sync ticks at same (gmk_epoch, content_hash) must emit 0 additional PUTs"
        );

        // Peer D syncs and discovers BOTH `dash` (Web) and `rpc` (Stream) automatically!
        sync_pen_once(&mut peer_d_store, &peer_d_kc, "g5pen", None, false, true)
            .await
            .unwrap();
        let d_state = peer_d_store
            .load_pen_authority_log_readonly(&fx.group_id)
            .unwrap()
            .unwrap();
        let d_rec = peer_d_store.get_pen(&fx.group_id).unwrap();
        let shares = resolve_effective_pen_shares(&d_state, d_rec, now);
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].share_slug, "dash");
        assert_eq!(shares[0].kind, HostShareKind::Web);
        let listeners = resolve_effective_connect_services(&d_state, d_rec);
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].slug, "rpc");

        runtime.shutdown().await;
        fx.shutdown().await;
    }

    #[tokio::test]
    async fn gmk_rotation_revoked_host_frozen_pen_and_invalid_local_files_never_republish() {
        use hogman_hostd::config::{LocalShareKind, LocalShareSpec, LocalSharesFile};

        use crate::ops::{
            AutoRepublishHostSharesPlan, default_shares_file_path,
            prepare_auto_republish_local_host_shares, save_local_shares_file, sync_pen_once,
        };

        let mut fx = OwnerSyncFixture::setup().await;
        let owner_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

        let host_b_dir = fx.root.join("revoked_host_b");
        let host_c_dir = fx.root.join("frozen_host_c");
        std::fs::create_dir_all(&host_b_dir).unwrap();
        std::fs::create_dir_all(&host_c_dir).unwrap();

        let host_b_kc = SpyKeychain::new();
        let host_b_seed = load_or_init_master_seed(&host_b_kc).unwrap();
        let host_b_sk = derive_pen_transport_key(&host_b_seed, &fx.group_id);
        let host_b_pk = host_b_sk.public_key();
        let host_b_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&host_b_kc, fx.group_id, &host_b_kem).unwrap();
        let host_b_ek = host_b_kem.public_key().unwrap();

        let host_c_kc = SpyKeychain::new();
        let host_c_seed = load_or_init_master_seed(&host_c_kc).unwrap();
        let host_c_sk = derive_pen_transport_key(&host_c_seed, &fx.group_id);
        let host_c_pk = host_c_sk.public_key();
        let host_c_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&host_c_kc, fx.group_id, &host_c_kem).unwrap();
        let host_c_ek = host_c_kem.public_key().unwrap();

        for (dev_sk, dev_ek, handle, dev_name) in [
            (&host_b_sk, &host_b_ek, "bob", "bob-srv"),
            (&host_c_sk, &host_c_ek, "carol", "carol-srv"),
        ] {
            let pk = dev_sk.public_key();
            let entry = UnsignedLogEntry {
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
                    device_pubkey: pk,
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: dev_ek.clone(),
                    device_pop: sign_device_pop(dev_sk, &fx.group_id, dev_ek).unwrap(),
                    is_host: true,
                    device_wrap: wrap_gmk(&fx.gmk, dev_ek, &fx.group_id, 1, 1, &pk).unwrap(),
                })),
            }
            .sign(&fx.sk_owner)
            .unwrap();
            fx.state.apply_entry(entry.clone(), None).unwrap();
            owner_client
                .append_entry(&fx.sk_owner, &fx.group_id, &entry, None, &[])
                .await
                .unwrap();
            fx.dir.members.insert(
                pk,
                MemberProfile {
                    handle: handle.to_owned(),
                    device_name: dev_name.to_owned(),
                    member_id: None,
                },
            );
        }

        // Seed both Host B and Host C at epoch 1 with valid local shares.json.
        let mut host_b_store = ClientStore::open(host_b_dir.clone()).unwrap();
        let mut host_b_rec = PenClientRecord::new_active(
            fx.group_id,
            fx.state.genesis_hash(),
            "g5pen".to_owned(),
            "pens.example".to_owned(),
            host_b_pk,
            fx.sk_owner.public_key(),
            fx.pk_recovery,
            1,
            1,
            1,
            fx.state.head_seq(),
            fx.state.head_hash(),
            fx.reg_url.clone(),
            Vec::new(),
            Some(fx.dir.clone()),
        );
        host_b_rec.is_host = true;
        host_b_store.upsert_pen(host_b_rec).unwrap();
        host_b_store.save_pen_authority_log(&fx.state).unwrap();
        store_pen_gmk(&host_b_kc, fx.group_id, &fx.gmk).unwrap();
        save_local_shares_file(
            &default_shares_file_path(&host_b_dir, &fx.group_id),
            &LocalSharesFile::new(
                Some("g5pen".to_owned()),
                vec![LocalShareSpec {
                    slug: "webb".to_owned(),
                    fqdn: Some("webb--g5pen.pens.example".to_owned()),
                    kind: LocalShareKind::Web,
                    upstream_url: Some("http://127.0.0.1:8082".to_owned()),
                    tls_pin: None,
                    root_dir: None,
                    direct_only: false,
                }],
            ),
        )
        .unwrap();

        let mut host_c_store = ClientStore::open(host_c_dir.clone()).unwrap();
        let mut host_c_rec = PenClientRecord::new_active(
            fx.group_id,
            fx.state.genesis_hash(),
            "g5pen".to_owned(),
            "pens.example".to_owned(),
            host_c_pk,
            fx.sk_owner.public_key(),
            fx.pk_recovery,
            1,
            1,
            1,
            fx.state.head_seq(),
            fx.state.head_hash(),
            fx.reg_url.clone(),
            Vec::new(),
            Some(fx.dir.clone()),
        );
        host_c_rec.is_host = true;
        host_c_store.upsert_pen(host_c_rec).unwrap();
        host_c_store.save_pen_authority_log(&fx.state).unwrap();
        store_pen_gmk(&host_c_kc, fx.group_id, &fx.gmk).unwrap();

        // Write an INVALID SSRF target into Host C's local `shares.json` to prove fresh disk
        // re-validation fails closed (NEVER replays cached blobs or publishes invalid targets!).
        let bad_shares = LocalSharesFile::new(
            Some("g5pen".to_owned()),
            vec![LocalShareSpec {
                slug: "badweb".to_owned(),
                fqdn: Some("badweb--g5pen.pens.example".to_owned()),
                kind: LocalShareKind::Web,
                upstream_url: Some("http://169.254.169.254/latest/meta-data".to_owned()),
                tls_pin: None,
                root_dir: None,
                direct_only: false,
            }],
        );
        save_local_shares_file(
            &default_shares_file_path(&host_c_dir, &fx.group_id),
            &bad_shares,
        )
        .unwrap();

        // 1. Kick Host B itself -> rotates GMK 1 -> 2.
        let gmk2 = Gmk::generate().unwrap();
        fx.dir.members.remove(&host_b_pk);
        let revoke_seq = fx.state.head_seq() + 1;
        let revoke_b = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: revoke_seq,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: host_b_pk,
                additional_device_pubkeys: BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&fx.group_id, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &fx.rec_ek,
                    &fx.group_id,
                    1,
                    2,
                    &fx.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &fx.group_id,
                    1,
                    2,
                    revoke_seq,
                    &fx.sk_owner.public_key(),
                    &fx.dir,
                )
                .unwrap(),
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(revoke_b.clone(), None).unwrap();
        let mut wraps2 = Vec::new();
        for (pk, dev) in fx.state.active_devices() {
            let w = wrap_gmk(&gmk2, &dev.ek, &fx.group_id, 1, 2, pk).unwrap();
            wraps2.push(WrapUpload::from_wrapped_gmk(1, 2, pk, &w).unwrap());
        }
        owner_client
            .append_entry(&fx.sk_owner, &fx.group_id, &revoke_b, None, &wraps2)
            .await
            .unwrap();

        // Kicked Host B syncs against registry -> receives HTTP 403 (`registry_access_denied`),
        // preserves zero-cloud-kill-switch semantics, and emits ZERO PUT attempts!
        let b_out_403 = sync_pen_once(&mut host_b_store, &host_b_kc, "g5pen", None, false, true)
            .await
            .expect("revoked host sync handles HTTP 403 cleanly");
        assert!(b_out_403.registry_access_denied);
        assert_eq!(
            fx.registry.put_host_shares_attempts(fx.group_id),
            0,
            "kicked/revoked host on HTTP 403 MUST emit 0 PUT attempts"
        );
        // Once signed Layer-0 `RevokeDevice(host_b)` proof reaches Host B (e.g. via gossip),
        // Host B quarantines on sync AND `prepare_auto_republish_local_host_shares` returns
        // `NotEligible` with ZERO PUT attempts!
        host_b_store.save_pen_authority_log(&fx.state).unwrap();
        let b_out = sync_pen_once(&mut host_b_store, &host_b_kc, "g5pen", None, false, true)
            .await
            .expect("revoked host sync with verified Layer-0 proof quarantines");
        assert!(b_out.revoked);
        assert_eq!(
            fx.registry.put_host_shares_attempts(fx.group_id),
            0,
            "kicked/revoked host MUST emit 0 PUT attempts"
        );
        assert!(matches!(
            prepare_auto_republish_local_host_shares(
                &host_b_store,
                &host_b_kc,
                &fx.state,
                None,
                None,
                true,
                None,
            )
            .unwrap(),
            AutoRepublishHostSharesPlan::NotEligible
        ));

        // 2. Host C (with tampered SSRF target in shares.json) syncs -> fresh disk validation
        //    fails closed with 0 PUT attempts!
        let c_out = sync_pen_once(&mut host_c_store, &host_c_kc, "g5pen", None, false, true)
            .await
            .expect("Host C sync itself succeeds even when local share validation fails closed");
        assert_eq!(c_out.gmk_epoch, 2);
        assert_eq!(
            fx.registry.put_host_shares_attempts(fx.group_id),
            0,
            "tampered invalid shares.json MUST fail fresh validation with 0 PUT attempts"
        );

        // 3. Repair Host C's local `shares.json`, then construct a Frozen AuthorityState:
        //    frozen pen MUST NOT republish (NotEligible, 0 PUT attempts)!
        save_local_shares_file(
            &default_shares_file_path(&host_c_dir, &fx.group_id),
            &LocalSharesFile::new(
                Some("g5pen".to_owned()),
                vec![LocalShareSpec {
                    slug: "goodweb".to_owned(),
                    fqdn: Some("goodweb--g5pen.pens.example".to_owned()),
                    kind: LocalShareKind::Web,
                    upstream_url: Some("http://127.0.0.1:8083".to_owned()),
                    tls_pin: None,
                    root_dir: None,
                    direct_only: false,
                }],
            ),
        )
        .unwrap();

        let seq_next = fx.state.head_seq() + 1;
        let prev = fx.state.head_hash();
        let exp_a = crate::ops::unix_now_secs() + 30 * 86_400;
        let gid_a = hogman_dag::GrantId::generate().unwrap();
        let gid_b = hogman_dag::GrantId::generate().unwrap();
        let fork_a = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: seq_next,
            prev_hash: prev,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(hogman_dag::IssueCertGrantOp {
                grant_id: gid_a,
                host_pubkey: host_c_pk,
                expires_at_unix: exp_a,
                ns1_grant_sig: hogman_dag::sign_acme_root_grant(
                    &fx.sk_owner,
                    &fx.group_id,
                    1,
                    &gid_a,
                    &host_c_pk,
                    exp_a,
                ),
            }),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        let fork_b = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: seq_next,
            prev_hash: prev,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(hogman_dag::IssueCertGrantOp {
                grant_id: gid_b,
                host_pubkey: host_c_pk,
                expires_at_unix: exp_a + 86_400,
                ns1_grant_sig: hogman_dag::sign_acme_root_grant(
                    &fx.sk_owner,
                    &fx.group_id,
                    1,
                    &gid_b,
                    &host_c_pk,
                    exp_a + 86_400,
                ),
            }),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        let mut frozen_state = fx.state.clone();
        frozen_state.apply_entry(fork_a, None).unwrap();
        let equiv = frozen_state.observe_conflicting_entry(&fork_b).unwrap();
        assert!(
            matches!(equiv, hogman_dag::EquivocationOutcome::Frozen { .. }),
            "conflicting active-epoch owner entry must freeze state, got {equiv:?}"
        );
        assert!(frozen_state.is_frozen());

        assert!(
            matches!(
                prepare_auto_republish_local_host_shares(
                    &host_c_store,
                    &host_c_kc,
                    &frozen_state,
                    None,
                    None,
                    true,
                    None,
                )
                .unwrap(),
                AutoRepublishHostSharesPlan::NotEligible
            ),
            "frozen pen MUST return NotEligible and never republish"
        );
        assert_eq!(fx.registry.put_host_shares_attempts(fx.group_id), 0);

        fx.shutdown().await;
    }
