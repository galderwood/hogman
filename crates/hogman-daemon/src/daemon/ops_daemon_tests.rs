//! Cross-layer daemon + ops unit tests relocated from `ops/phase_b1_tests.rs` and
//! `ops/sync/tests.rs` during `#244` Phase 3A (`hogman-client-ops` extraction).

#![allow(dead_code, unused_imports)]

//! Regression tests for `G5` lazy `sk_owner` loading across the Layer-0 sync pipeline.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use url::Url;
use zeroize::Zeroizing;

use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HostShareKind, HybridKemKeyPair, LogOp,
    MemberProfile, PROTOCOL_VERSION, RevokeDeviceOp, SelfRevokeDeviceOp, SigAlg,
    SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg, compute_key_commit, compute_owner_ek_hash,
    derive_pen_transport_key, encrypt_directory, sign_device_pop,
    sign_genesis_freshness_attestation, wrap_gmk,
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


use crate::ops::{
    AUTO_SERVER_CERT_GRANT_TTL_DAYS, load_verified_pen_gmk, sync_pen_once, unix_now_secs,
};
use crate::state::{AutoRenewGrantRecord, AutoRenewScope, open_device_keychains};

#[derive(Debug, Default, Clone, Copy)]
struct ApproveCommitOptions {
    no_auto_renew: bool,
}

struct LivePenFixture {
    _root: PathBuf,
    reg_url: Url,
    registry: MockRegistry,
    group_id: hogman_dag::GroupId,
    owner_dir: PathBuf,
    owner_sk: Ed25519SecretKey,
}

impl LivePenFixture {
    async fn setup(initial_device_is_host: bool) -> Self {
        let root = unique_tmp_dir("hm-daemon-ops");
        let owner_dir = root.join("owner");
        std::fs::create_dir_all(&owner_dir).unwrap();
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let mut store = ClientStore::open(owner_dir.clone()).unwrap();
        let keychain = open_device_keychains(&owner_dir).unwrap();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        keychain
            .store_secret(
                &KeychainSlot::owner_key(group_id),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                owner_sk.as_bytes(),
            )
            .unwrap();

        let seed = load_or_init_master_seed(&keychain).unwrap();
        let owner_dev_sk = derive_pen_transport_key(&seed, &group_id);
        let owner_dev_pk = owner_dev_sk.public_key();
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&keychain, group_id, &owner_kem).unwrap();
        let owner_ek = owner_kem.public_key().unwrap();
        let owner_pop = sign_device_pop(&owner_dev_sk, &group_id, &owner_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        store_pen_gmk(&keychain, group_id, &gmk).unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let dev_wrap = wrap_gmk(&gmk, &owner_ek, &group_id, 1, 1, &owner_dev_pk).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();

        let owner_kem_for_pen = HybridKemKeyPair::generate().unwrap();
        store_owner_kem_keypair(&keychain, group_id, &owner_kem_for_pen).unwrap();
        let owner_pen_ek = owner_kem_for_pen.public_key().unwrap();
        let owner_ek_hash = hogman_dag::compute_owner_ek_hash(&owner_pen_ek).unwrap();

        let mut dir = DirectorySnapshot {
            pen_name: "My Farm".to_owned(),
            pen_slug: "myfarm".to_owned(),
            owner_ek: Some(owner_pen_ek),
            ..Default::default()
        };
        dir.members.insert(
            owner_dev_pk,
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "owner-box".to_owned(),
                member_id: None,
            },
        );
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_sk.public_key(), &dir).unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery,
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: owner_dev_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_ek,
                initial_device_pop: owner_pop,
                initial_device_is_host,
                initial_device_wrap: dev_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    unix_now_secs() - 60,
                )
                .unwrap(),
                owner_ek_hash: Some(owner_ek_hash),
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        client
            .create_pen(&owner_sk, &genesis, &[], None)
            .await
            .unwrap();
        let state = AuthorityState::from_genesis(genesis).unwrap();
        let rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "myfarm".to_owned(),
            "pens.example".to_owned(),
            owner_dev_pk,
            owner_sk.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            1,
            state.head_hash(),
            reg_url.clone(),
            vec![Url::parse("https://relay.example.net").unwrap()],
            Some(dir),
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        Self {
            _root: root,
            reg_url,
            registry,
            group_id,
            owner_dir,
            owner_sk,
        }
    }

    async fn enroll_device(
        &self,
        name: &str,
        handle: &str,
        device_name: &str,
        is_server: bool,
        _for_handle: Option<&str>,
        opts: ApproveCommitOptions,
    ) -> (PathBuf, hogman_dag::Ed25519PublicKey, ()) {
        use hogman_dag::{GrantId, IssueCertGrantOp, sign_acme_root_grant};

        let dev_dir = self._root.join(name);
        std::fs::create_dir_all(&dev_dir).unwrap();
        let mut owner_store = ClientStore::open(self.owner_dir.clone()).unwrap();
        let owner_kc = open_device_keychains(&self.owner_dir).unwrap();
        let owner_rec = owner_store.get_pen(&self.group_id).unwrap().clone();
        let mut state = owner_store
            .load_pen_authority_log(&self.group_id)
            .unwrap()
            .unwrap();
        let gmk = load_verified_pen_gmk(&owner_kc, &state).unwrap();

        let dev_kc = open_device_keychains(&dev_dir).unwrap();
        let dev_seed = load_or_init_master_seed(&dev_kc).unwrap();
        let dev_sk = derive_pen_transport_key(&dev_seed, &self.group_id);
        let dev_pk = dev_sk.public_key();
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&dev_kc, self.group_id, &dev_kem).unwrap();
        let dev_ek = dev_kem.public_key().unwrap();
        let pop = sign_device_pop(&dev_sk, &self.group_id, &dev_ek).unwrap();
        let wrap = wrap_gmk(
            &gmk,
            &dev_ek,
            &self.group_id,
            state.owner_epoch(),
            state.gmk_epoch(),
            &dev_pk,
        )
        .unwrap();
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        let add = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: dev_ek,
                device_pop: pop,
                is_host: is_server,
                device_wrap: wrap,
            })),
        }
        .sign(&self.owner_sk)
        .unwrap();
        state.apply_entry(add.clone(), None).unwrap();
        client
            .append_entry(&self.owner_sk, &self.group_id, &add, None, &[])
            .await
            .unwrap();

        let mut new_auto_grant = None;
        if is_server {
            let now_unix = unix_now_secs();
            let grant_id = GrantId::generate().unwrap();
            let expires_at_unix =
                now_unix.saturating_add(AUTO_SERVER_CERT_GRANT_TTL_DAYS.saturating_mul(86_400));
            let ns1_grant_sig = sign_acme_root_grant(
                &self.owner_sk,
                &self.group_id,
                state.owner_epoch(),
                &grant_id,
                &dev_pk,
                expires_at_unix,
            );
            let grant = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: self.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: self.owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::IssueCertGrant(IssueCertGrantOp {
                    grant_id,
                    host_pubkey: dev_pk,
                    expires_at_unix,
                    ns1_grant_sig,
                }),
            }
            .sign(&self.owner_sk)
            .unwrap();
            state.apply_entry(grant.clone(), None).unwrap();
            client
                .append_entry(&self.owner_sk, &self.group_id, &grant, None, &[])
                .await
                .unwrap();
            if !opts.no_auto_renew {
                new_auto_grant = Some(AutoRenewGrantRecord {
                    grant_id,
                    host_pubkey: dev_pk,
                    scope: AutoRenewScope::RootPen,
                    ttl_days: AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
                    last_renewed_at_unix: now_unix,
                    expires_at_unix,
                });
            }
        }

        let mut dir = owner_rec.directory.clone().unwrap();
        dir.members.insert(
            dev_pk,
            MemberProfile {
                handle: handle.to_owned(),
                device_name: device_name.to_owned(),
                member_id: None,
            },
        );
        let dir_seq = owner_rec.directory_seq + 1;
        let signed_dir = hogman_dag::SignedDirectorySnapshot::sign(
            &self.owner_sk,
            self.group_id,
            state.owner_epoch(),
            state.gmk_epoch(),
            dir_seq,
            &gmk,
            &dir,
        )
        .unwrap();
        client
            .put_directory(
                &self.group_id,
                &self.owner_sk,
                &signed_dir.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();
        owner_store.save_pen_authority_log(&state).unwrap();
        owner_store
            .mutate_pen_atomic(&self.group_id, |r| {
                r.record_verified_authority_head(&state);
                r.directory = Some(dir);
                r.directory_seq = dir_seq;
                if let Some(g) = new_auto_grant.clone() {
                    r.auto_renew_grants.push(g);
                }
                Ok(())
            })
            .unwrap();

        let mut dev_store = ClientStore::open(dev_dir.clone()).unwrap();
        let mut dev_rec = PenClientRecord::new_joined_pin(
            self.group_id,
            owner_rec.genesis_hash,
            self.owner_sk.public_key(),
            dev_pk,
        );
        dev_rec.registry_url = self.reg_url.clone();
        dev_rec.pen_slug = "myfarm".to_owned();
        dev_rec.pen_apex = "pens.example".to_owned();
        dev_store.upsert_pen(dev_rec).unwrap();

        sync_pen_once(&mut dev_store, &dev_kc, "myfarm", None, false, true)
            .await
            .unwrap();

        (dev_dir, dev_pk, ())
    }

    async fn shutdown(self) {
        self.registry.shutdown().await;
        let _ = std::fs::remove_dir_all(&self._root);
    }
}

#[tokio::test]
async fn pr3_stream_signed_host_shares_merge_collision_cc10_and_rt4_isolation() {
    use axum::http::StatusCode;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, SocketAddr};

    use crate::daemon::build_native_host_snapshot;
    use crate::ops::{
        LocalStreamSpec, PublishHostShareRequest, PublishHostStreamRequest, PublishShareTarget,
        default_streams_file_path, list_effective_shares, publish_host_share,
        publish_host_stream_service, remove_host_share, remove_host_stream_service,
        resolve_effective_stream_services,
    };

    let fx = LivePenFixture::setup(true).await;

    let (host_dir, host_pk, _) = fx
        .enroll_device(
            "stream-host",
            "alice",
            "host-box",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (member_dir, member_pk, _) = fx
        .enroll_device(
            "stream-client",
            "bob",
            "bob-box",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut host_store = ClientStore::open(host_dir.clone()).unwrap();
    let host_kc = open_device_keychains(&host_dir).unwrap();
    let mut member_store = ClientStore::open(member_dir.clone()).unwrap();
    let member_kc = open_device_keychains(&member_dir).unwrap();
    let pen_target = crate::ops::parse_pen_target("myfarm").unwrap();

    // 1. Publish Web share `webapp` into shares.json + SignedHostShares.
    let web1 = publish_host_share(
        &mut host_store,
        &host_kc,
        PublishHostShareRequest {
            pen_target: pen_target.clone(),
            slug: "webapp".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8080".to_owned(),
                tls_pin: None,
            },
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
            direct_only: false,
        },
    )
    .await
    .expect("publish webapp");
    assert_eq!(web1.shares_seq, 1);

    // 2. Persist stream `tickets` -> publishes HostShareKind::Stream = 4 WITHOUT wiping `webapp`!
    let mut ticket_spec = LocalStreamSpec::tcp(
        "tickets",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 18090)),
        hogman_hostd::config::LocalAllowedPeers::Explicit(vec![member_pk.to_hex()]),
    );
    ticket_spec.http_identity = true;
    ticket_spec.direct_only = false;

    let st1 = publish_host_stream_service(
        &mut host_store,
        &host_kc,
        PublishHostStreamRequest {
            pen_target: pen_target.clone(),
            spec: ticket_spec.clone(),
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("publish persistent stream tickets");
    assert_eq!(st1.shares_seq, 2);
    assert!(st1.registry_synced);
    assert!(default_streams_file_path(&host_dir, &fx.group_id).exists());

    // 3. Publish second Web share `docs` -> preserves `tickets` stream in SignedHostShares!
    let web2 = publish_host_share(
        &mut host_store,
        &host_kc,
        PublishHostShareRequest {
            pen_target: pen_target.clone(),
            slug: "docs".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8081".to_owned(),
                tls_pin: None,
            },
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
            direct_only: false,
        },
    )
    .await
    .expect("publish docs");
    assert_eq!(web2.shares_seq, 3);

    // 4. Slug collisions fail closed in BOTH directions (`listen` vs `shares.json`,
    //    and `hogman share` vs `streams.json`)!
    let collide_stream = publish_host_stream_service(
        &mut host_store,
        &host_kc,
        PublishHostStreamRequest {
            pen_target: pen_target.clone(),
            spec: LocalStreamSpec::tcp(
                "webapp",
                SocketAddr::from((Ipv4Addr::LOCALHOST, 18091)),
                hogman_hostd::config::LocalAllowedPeers::Explicit(vec![member_pk.to_hex()]),
            ),
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("stream slug colliding with shares.json must fail closed");
    assert!(
        collide_stream.to_string().contains("collides"),
        "err={collide_stream:#}"
    );

    let collide_share = publish_host_share(
        &mut host_store,
        &host_kc,
        PublishHostShareRequest {
            pen_target: pen_target.clone(),
            slug: "tickets".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8082".to_owned(),
                tls_pin: None,
            },
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
            direct_only: false,
        },
    )
    .await
    .expect_err("share slug colliding with streams.json must fail closed");
    assert!(
        collide_share.to_string().contains("collides"),
        "err={collide_share:#}"
    );

    // 5. CC-10 crash safety: failed registry PUT leaves `streams.json`, `local_host_shares_seq`,
    //    and `cached_host_shares` completely untouched!
    let streams_bytes_before =
        std::fs::read(default_streams_file_path(&host_dir, &fx.group_id)).unwrap();
    fx.registry.set_put_host_shares_status(Some((
        StatusCode::INTERNAL_SERVER_ERROR,
        "simulated put_host_shares outage".to_owned(),
    )));
    assert!(
        publish_host_stream_service(
            &mut host_store,
            &host_kc,
            PublishHostStreamRequest {
                pen_target: pen_target.clone(),
                spec: LocalStreamSpec::tcp(
                    "metrics",
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 18092)),
                    hogman_hostd::config::LocalAllowedPeers::Explicit(vec![member_pk.to_hex()]),
                ),
                offline: false,
                allow_insecure_http: true,
            },
        )
        .await
        .is_err(),
        "failed PUT must fail closed"
    );
    fx.registry.set_put_host_shares_status(None);
    assert_eq!(
        std::fs::read(default_streams_file_path(&host_dir, &fx.group_id)).unwrap(),
        streams_bytes_before,
        "CC-10: failed PUT must NOT mutate streams.json"
    );
    host_store.reload().unwrap();
    assert_eq!(
        host_store.get_pen(&fx.group_id).unwrap().local_host_shares_seq,
        3,
        "CC-10: failed PUT must NOT bump local_host_shares_seq"
    );

    // 6. Member syncs -> discovers `tickets` ONLY in `resolve_effective_stream_services`,
    //    and ONLY `docs` + `webapp` in `list_effective_shares`, `pinned_share_hosts`, and
    //    browser extension `NativeHostSnapshot` (`RT-4`)!
    sync_pen_once(&mut member_store, &member_kc, "myfarm", None, false, true)
        .await
        .expect("member sync");
    let member_rec = member_store.get_pen(&fx.group_id).unwrap().clone();
    let member_state = member_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();

    let web_shares = list_effective_shares(&mut member_store, "myfarm").unwrap();
    let web_slugs: Vec<&str> = web_shares.iter().map(|s| s.share_slug.as_str()).collect();
    assert_eq!(web_slugs, vec!["docs", "webapp"]);
    assert!(!member_rec.pinned_share_hosts.contains_key("tickets"));

    let discovered_streams = resolve_effective_stream_services(&member_state, &member_rec);
    assert_eq!(discovered_streams.len(), 1);
    assert_eq!(discovered_streams[0].slug, "tickets");
    assert_eq!(discovered_streams[0].host_peer_id, host_pk);
    assert!(discovered_streams[0].http_identity);
    assert!(discovered_streams[0].allow_relay);
    assert!(!discovered_streams[0].local_owned);

    // Check raw cached HostShareEntry exposes zero backend/allowlist/display fields.
    let cached_stream = member_rec
        .cached_host_shares
        .get(&host_pk)
        .unwrap()
        .iter()
        .find(|e| e.slug == "tickets")
        .unwrap();
    assert_eq!(cached_stream.kind, HostShareKind::Stream);
    assert_eq!(cached_stream.display_name, None);
    assert_eq!(cached_stream.game_proto, None);
    assert_eq!(cached_stream.default_port, None);
    assert!(cached_stream.stream_http_identity);
    assert!(cached_stream.stream_allow_relay);

    // NativeHostSnapshot (browser extension) strictly excludes Stream!
    let native_snap =
        build_native_host_snapshot(&member_store, &HashMap::from([(fx.group_id, 44444u16)]));
    assert_eq!(native_snap.pens[0].share_count, 2);
    assert!(native_snap.pens[0].shares.iter().all(|s| s.name != "tickets"));

    // 7. Removing `tickets` unlinks `streams.json` and republishes SignedHostShares preserving
    //    `docs` and `webapp`; then removing all remaining shares publishes empty `[]` cleanly!
    let rem_st = remove_host_stream_service(
        &mut host_store,
        &host_kc,
        &pen_target,
        "tickets",
        false,
        true,
    )
    .await
    .expect("remove tickets stream");
    assert_eq!(rem_st.shares_seq, 4);
    assert!(!default_streams_file_path(&host_dir, &fx.group_id).exists());

    sync_pen_once(&mut member_store, &member_kc, "myfarm", None, false, true)
        .await
        .expect("member sync after stream removal");
    let member_rec2 = member_store.get_pen(&fx.group_id).unwrap().clone();
    let member_state2 = member_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert!(resolve_effective_stream_services(&member_state2, &member_rec2).is_empty());
    assert_eq!(
        list_effective_shares(&mut member_store, "myfarm")
            .unwrap()
            .len(),
        2
    );

    // Remove both Web shares, add & remove stream again so empty `[]` republish path is verified.
    remove_host_share(&mut host_store, &host_kc, &pen_target, "webapp", None, None, false, true)
        .await
        .unwrap();
    remove_host_share(&mut host_store, &host_kc, &pen_target, "docs", None, None, false, true)
        .await
        .unwrap();
    publish_host_stream_service(
        &mut host_store,
        &host_kc,
        PublishHostStreamRequest {
            pen_target: pen_target.clone(),
            spec: ticket_spec,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .unwrap();
    let rem_empty = remove_host_stream_service(
        &mut host_store,
        &host_kc,
        &pen_target,
        "tickets",
        false,
        true,
    )
    .await
    .unwrap();
    assert!(rem_empty.registry_synced);
    assert!(
        host_store
            .get_pen(&fx.group_id)
            .unwrap()
            .cached_host_shares
            .get(&host_pk)
            .unwrap()
            .is_empty()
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

