//! Integration and unit tests for `hogman-host-ops`:
//! - `LocalSharesFile` JSON parity with `hogman-hostd` + SSRF/D-92/symlink validation
//! - 1-command `publish_host_share` / `remove_host_share` / `publish_host_stream_service` /
//!   `remove_host_stream_service` + sync + `resolve_connect_target_with_tofu`
//! - GMK-rotation auto-republish during `sync_pen_once` (surviving peer, idempotency, revoked/frozen/invalid fail-closed)
//! - Surgical D-134 recovery with confirmed/unconfirmed hosts and immediate local host share republish.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use url::Url;

use hogman_client_core::registry_client::{RegistryClient, WrapUpload};
use hogman_client_core::state::{ClientStore, PenClientRecord, open_hot_keychain};
use hogman_client_ops::ops::{
    RecoveryExecuteOptions, RecoveryRevocationPolicy, format_device_fingerprint,
    load_or_init_master_seed, load_owner_secret_key, load_staged_recovery, load_verified_pen_gmk,
    parse_pen_target, plan_recover_rotate_owner_with_options, resolve_connect_target_with_tofu,
    resolve_effective_connect_services, resolve_effective_pen_shares, store_device_hybrid_kem,
    store_owner_kem_keypair, store_owner_secret_key, store_pen_gmk, unix_now_secs,
};
use hogman_dag::test_support::{DagFixture, TempStateDir};
use hogman_dag::{
    AddDeviceOp, AuthorityState, CERT_GRANT_NO_EXPIRY_UNIX, CanonicalCbor, DirectorySnapshot,
    Ed25519PublicKey, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GrantId, GroupId, HostShareKind, HybridKemKeyPair, IssueCertGrantOp, LogOp, MEMBER_ID_LEN,
    MemberProfile, PROTOCOL_VERSION, RevokeDeviceOp, ShareDefinition, SigAlg,
    SignedDirectorySnapshot, StreamProto, UnsignedLogEntry, WrapAlg, compute_key_commit,
    compute_owner_ek_hash, derive_pen_transport_key, encrypt_directory, sign_acme_root_grant,
    sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
};
use hogman_owner_keys::open_owner_vault;
use hogman_test_support::{MockRegistry, SpyHotKeychain, SpyOwnerVault};

use crate::{
    AutoRepublishHostSharesPlan, LOCAL_SHARES_FILE_VERSION, LocalAllowedPeers, LocalShareKind,
    LocalShareSpec, LocalSharesFile, LocalStreamSpec, LocalStreamsFile, PublishHostShareRequest,
    PublishHostStreamRequest, PublishShareTarget, TargetValidationPolicy, default_shares_file_path,
    default_streams_file_path, execute_recover_rotate_owner_with_options,
    prepare_auto_republish_local_host_shares, publish_host_share, publish_host_stream_service,
    remove_host_stream_service, save_local_shares_file, sync_pen_once, validate_folder_target,
    validate_game_target, validate_web_target,
};

// ============================================================================
// Fixtures
// ============================================================================

struct OwnerSyncFixture {
    _root: TempStateDir,
    root: PathBuf,
    registry: MockRegistry,
    reg_url: Url,
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    rec_ek: hogman_dag::HybridKemPublicKey,
    pk_recovery: Ed25519PublicKey,
    state: AuthorityState,
    gmk: Gmk,
    dir: DirectorySnapshot,
}

impl OwnerSyncFixture {
    async fn setup() -> Self {
        hogman_net::ensure_crypto_provider();
        let root_guard = TempStateDir::new("hm-host-ops-sync");
        let root = root_guard.path().to_path_buf();
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let mut store = ClientStore::open(root.join("owner")).unwrap();
        let hot = SpyHotKeychain::new();
        let owner = SpyOwnerVault::new();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        store_owner_secret_key(&owner, group_id, &sk_owner).unwrap();

        let owner_kem = HybridKemKeyPair::generate().unwrap();
        store_owner_kem_keypair(&owner, group_id, &owner_kem).unwrap();
        let owner_ek = owner_kem.public_key().unwrap();
        let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();

        let master_seed = load_or_init_master_seed(&hot).unwrap();
        let sk_dev = derive_pen_transport_key(&master_seed, &group_id);
        let dev_pk = sk_dev.public_key();
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&hot, group_id, &dev_kem).unwrap();
        let dev_ek = dev_kem.public_key().unwrap();
        let dev_pop = sign_device_pop(&sk_dev, &group_id, &dev_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        store_pen_gmk(&hot, group_id, &gmk).unwrap();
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
        let now_unix = unix_now_secs();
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
                initial_device_ek: dev_ek.clone(),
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
            _root: root_guard,
            root,
            registry,
            reg_url,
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
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct ApproveCommitOptions {}

#[derive(Debug, Clone)]
struct ApproveInviteOutcome {
    auto_cert_grant_id: Option<GrantId>,
}

struct LivePenFixture {
    _root: TempStateDir,
    reg_url: Url,
    registry: MockRegistry,
    dag: Mutex<DagFixture>,
    group_id: GroupId,
    owner_dir: PathBuf,
    owner_sk: Ed25519SecretKey,
}

impl LivePenFixture {
    async fn setup(initial_device_is_host: bool) -> Self {
        hogman_net::ensure_crypto_provider();
        let root = TempStateDir::new("hm-host-ops-b1");
        let owner_dir = root.child("owner");
        std::fs::create_dir_all(&owner_dir).unwrap();
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let mut store = ClientStore::open(owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&owner_dir).unwrap();
        let owner = open_owner_vault(&owner_dir).unwrap();
        let seed = load_or_init_master_seed(&hot).unwrap();

        let dag = DagFixture::new_pen_with_builder(
            "myfarm",
            initial_device_is_host,
            true,
            |gid| derive_pen_transport_key(&seed, gid),
            |dir, _, _, dev_pk| {
                dir.pen_name = "My Farm".to_owned();
                dir.members.insert(
                    *dev_pk,
                    MemberProfile {
                        handle: "owner".to_owned(),
                        device_name: "owner-box".to_owned(),
                        member_id: None,
                    },
                );
            },
        );
        let group_id = dag.group_id;
        store_owner_secret_key(&owner, group_id, &dag.owner_sk).unwrap();
        store_owner_kem_keypair(&owner, group_id, dag.owner_kem.as_ref().unwrap()).unwrap();
        store_device_hybrid_kem(&hot, group_id, &dag.initial_device_kem).unwrap();
        store_pen_gmk(&hot, group_id, &dag.gmk).unwrap();

        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        client
            .create_pen(&dag.owner_sk, dag.genesis_entry(), &[], None)
            .await
            .unwrap();

        let rec = PenClientRecord::new_active(
            group_id,
            dag.genesis_hash(),
            "myfarm".to_owned(),
            "pens.example".to_owned(),
            dag.initial_device_pk,
            dag.owner_pk,
            dag.rec_bundle.pk_recovery,
            1,
            1,
            1,
            1,
            dag.state.head_hash(),
            reg_url.clone(),
            vec![Url::parse("https://relay.example.net").unwrap()],
            Some(dag.directory.clone()),
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&dag.state).unwrap();

        let owner_sk = dag.owner_sk.clone();
        Self {
            _root: root,
            reg_url,
            registry,
            dag: Mutex::new(dag),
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
        _opts: ApproveCommitOptions,
    ) -> (PathBuf, Ed25519PublicKey, ApproveInviteOutcome) {
        let dev_dir = self._root.child(name);
        std::fs::create_dir_all(&dev_dir).unwrap();
        let dev_hot = open_hot_keychain(&dev_dir).unwrap();
        let dev_owner = open_owner_vault(&dev_dir).unwrap();
        let dev_seed = load_or_init_master_seed(&dev_hot).unwrap();
        let dev_sk = derive_pen_transport_key(&dev_seed, &self.group_id);

        let (added, grant_opt, signed_dir, state_snap, dir_snap, dir_seq, genesis_hash, slug) = {
            let mut dag = self.dag.lock().unwrap();
            let added = dag.add_device_with_key(dev_sk, is_server);
            let grant_opt = is_server.then(|| dag.issue_grant_no_expiry(added.pk));
            dag.directory.members.insert(
                added.pk,
                MemberProfile {
                    handle: handle.to_owned(),
                    device_name: device_name.to_owned(),
                    member_id: None,
                },
            );
            let signed_dir = dag.signed_directory();
            (
                added,
                grant_opt,
                signed_dir,
                dag.state.clone(),
                dag.directory.clone(),
                dag.directory_seq,
                dag.genesis_hash(),
                dag.pen_slug.clone(),
            )
        };
        store_device_hybrid_kem(&dev_hot, self.group_id, &added.kem).unwrap();

        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .append_entry(&self.owner_sk, &self.group_id, &added.entry, None, &[])
            .await
            .unwrap();
        let mut auto_cert_grant_id = None;
        if let Some((grant_id, grant_entry)) = grant_opt {
            client
                .append_entry(&self.owner_sk, &self.group_id, &grant_entry, None, &[])
                .await
                .unwrap();
            auto_cert_grant_id = Some(grant_id);
        }
        client
            .put_directory(
                &self.group_id,
                &self.owner_sk,
                &signed_dir.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();

        let mut owner_store = ClientStore::open(self.owner_dir.clone()).unwrap();
        owner_store.save_pen_authority_log(&state_snap).unwrap();
        owner_store
            .mutate_pen_atomic(&self.group_id, |r| {
                r.record_verified_authority_head(&state_snap);
                r.directory = Some(dir_snap);
                r.directory_seq = dir_seq;
                Ok(())
            })
            .unwrap();

        let mut dev_store = ClientStore::open(dev_dir.clone()).unwrap();
        let mut dev_rec = PenClientRecord::new_joined_pin(
            self.group_id,
            genesis_hash,
            self.owner_sk.public_key(),
            added.pk,
        );
        dev_rec.registry_url = self.reg_url.clone();
        dev_rec.pen_slug = slug.clone();
        dev_rec.pen_apex = "pens.example".to_owned();
        dev_store.upsert_pen(dev_rec).unwrap();

        sync_pen_once(
            &mut dev_store,
            &dev_hot,
            &dev_owner,
            &slug,
            None,
            false,
            true,
        )
        .await
        .unwrap();

        (
            dev_dir,
            added.pk,
            ApproveInviteOutcome { auto_cert_grant_id },
        )
    }

    async fn shutdown(self) {
        self.registry.shutdown().await;
    }
}

struct D134Fixture {
    _root: TempStateDir,
    registry: MockRegistry,
    reg_url: Url,
    owner_dir: PathBuf,
    dag: DagFixture,
    group_id: GroupId,
}

impl D134Fixture {
    async fn setup(slug: &str, owner_handle: &str, owner_is_host: bool, phase_b: bool) -> Self {
        hogman_net::ensure_crypto_provider();
        let root = TempStateDir::new("hm-host-ops-d134");
        let owner_dir = root.child("owner");
        std::fs::create_dir_all(&owner_dir).unwrap();
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let mut store = ClientStore::open(owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&owner_dir).unwrap();
        let owner = open_owner_vault(&owner_dir).unwrap();
        let seed = load_or_init_master_seed(&hot).unwrap();

        let owner_mid = phase_b.then_some([0x11u8; MEMBER_ID_LEN]);
        let dag = DagFixture::new_pen_with_builder(
            slug,
            owner_is_host,
            true,
            |gid| derive_pen_transport_key(&seed, gid),
            |dir, _, _, dev_pk| {
                dir.pen_name = "Test Farm".to_owned();
                dir.members.insert(
                    *dev_pk,
                    MemberProfile {
                        handle: owner_handle.to_owned(),
                        device_name: "owner-laptop".to_owned(),
                        member_id: owner_mid,
                    },
                );
            },
        );
        let group_id = dag.group_id;
        store_owner_secret_key(&owner, group_id, &dag.owner_sk).unwrap();
        store_owner_kem_keypair(&owner, group_id, dag.owner_kem.as_ref().unwrap()).unwrap();
        store_device_hybrid_kem(&hot, group_id, &dag.initial_device_kem).unwrap();
        store_pen_gmk(&hot, group_id, &dag.gmk).unwrap();

        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        client
            .create_pen(&dag.owner_sk, dag.genesis_entry(), &[], None)
            .await
            .unwrap();

        let mut rec = PenClientRecord::new_active(
            group_id,
            dag.genesis_hash(),
            slug.to_owned(),
            "pens.example".to_owned(),
            dag.initial_device_pk,
            dag.owner_pk,
            dag.rec_bundle.pk_recovery,
            1,
            1,
            1,
            1,
            dag.state.head_hash(),
            reg_url.clone(),
            vec![Url::parse("https://relay1.hogman.example").unwrap()],
            Some(dag.directory.clone()),
        );
        rec.is_host = owner_is_host;
        rec.record_verified_authority_head(&dag.state);
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&dag.state).unwrap();

        Self {
            _root: root,
            registry,
            reg_url,
            owner_dir,
            dag,
            group_id,
        }
    }

    async fn add_device_on_registry(
        &mut self,
        handle: &str,
        device_name: &str,
        is_host: bool,
        member_id: Option<[u8; MEMBER_ID_LEN]>,
        grant_ttl_secs: Option<i64>,
    ) -> (Ed25519PublicKey, Option<GrantId>) {
        let added = self.dag.add_device(is_host);
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .append_entry(&self.dag.owner_sk, &self.group_id, &added.entry, None, &[])
            .await
            .unwrap();

        self.dag.directory.members.insert(
            added.pk,
            MemberProfile {
                handle: handle.to_owned(),
                device_name: device_name.to_owned(),
                member_id,
            },
        );

        let grant_id = if let Some(ttl) = grant_ttl_secs {
            let (gid, grant_entry) = if ttl == CERT_GRANT_NO_EXPIRY_UNIX {
                self.dag.issue_grant_no_expiry(added.pk)
            } else {
                self.dag.issue_grant(added.pk, ttl)
            };
            client
                .append_entry(&self.dag.owner_sk, &self.group_id, &grant_entry, None, &[])
                .await
                .unwrap();
            Some(gid)
        } else {
            None
        };

        (added.pk, grant_id)
    }

    async fn issue_owner_device_grant(&mut self) -> GrantId {
        let (gid, grant_entry) = self.dag.issue_grant_no_expiry(self.dag.initial_device_pk);
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .append_entry(&self.dag.owner_sk, &self.group_id, &grant_entry, None, &[])
            .await
            .unwrap();
        gid
    }

    async fn publish_current_directory(&mut self) -> u64 {
        let dir_seq = self.dag.directory_seq + 1;
        let signed = SignedDirectorySnapshot::sign(
            &self.dag.owner_sk,
            self.group_id,
            self.dag.state.owner_epoch(),
            self.dag.state.gmk_epoch(),
            dir_seq,
            &self.dag.gmk,
            &self.dag.directory,
        )
        .unwrap();
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .put_directory(
                &self.group_id,
                &self.dag.owner_sk,
                &signed.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();
        self.dag.directory_seq = dir_seq;
        dir_seq
    }

    fn sync_local_owner_record_to_dag(&self) {
        let mut store = ClientStore::open(self.owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&self.owner_dir).unwrap();
        store_pen_gmk(&hot, self.group_id, &self.dag.gmk).unwrap();
        store
            .mutate_pen_with_locked_post_commit(
                &self.group_id,
                Some(&self.dag.state),
                |r| {
                    r.record_verified_authority_head(&self.dag.state);
                    r.owner_epoch = self.dag.state.owner_epoch();
                    r.gmk_epoch = self.dag.state.gmk_epoch();
                    r.directory = Some(self.dag.directory.clone());
                    r.directory_seq = self.dag.directory_seq;
                    Ok(())
                },
                |_, _| Ok(()),
            )
            .unwrap();
    }

    async fn shutdown(self) {
        self.registry.shutdown().await;
    }
}

// ============================================================================
// 1. Host Shares & Target Validation Tests (moved from hogman-client-ops)
// ============================================================================

#[test]
fn local_shares_file_json_parity_with_hostd_and_target_validation_ssrf_d92_symlinks() {
    let tmp = TempStateDir::new("share-val");
    let real_folder = tmp.child("docs");
    std::fs::create_dir_all(&real_folder).unwrap();

    let file = LocalSharesFile {
        version: hogman_hostd::config::LOCAL_SHARES_FILE_VERSION,
        pen_slug: Some("myfarm".to_owned()),
        shares: vec![
            LocalShareSpec {
                slug: "plex".to_owned(),
                fqdn: Some("plex--myfarm.pens.example".to_owned()),
                kind: LocalShareKind::Web,
                upstream_url: Some("http://127.0.0.1:32400/".to_owned()),
                tls_pin: None,
                root_dir: None,
                direct_only: false,
            },
            LocalShareSpec {
                slug: "files".to_owned(),
                fqdn: Some("files--myfarm.pens.example".to_owned()),
                kind: LocalShareKind::Folder,
                upstream_url: None,
                tls_pin: None,
                root_dir: Some(real_folder.clone()),
                direct_only: false,
            },
        ],
    };
    let json_text = serde_json::to_string_pretty(&file).unwrap();
    let hostd_parsed: hogman_hostd::config::LocalSharesFile = serde_json::from_str(&json_text)
        .expect("hogman-hostd MUST parse CLI LocalSharesFile identically");
    assert_eq!(
        hostd_parsed.version,
        hogman_hostd::config::LOCAL_SHARES_FILE_VERSION
    );
    assert_eq!(hostd_parsed.shares.len(), 2);

    let policy = TargetValidationPolicy::with_forbidden_self_ports(vec![9443]);
    for ok_url in [
        "http://127.0.0.1:8080",
        "http://localhost:3000",
        "http://192.168.1.25:8096",
        "http://[::1]:8080",
        "https://[fd12:3456::1]:8443",
    ] {
        assert!(
            validate_web_target(ok_url, &policy).is_ok(),
            "should accept {ok_url}"
        );
    }
    for bad_url in [
        "http://169.254.169.254/latest/meta-data",
        "http://[fe80::1]:8080",
        "http://[::ffff:169.254.169.254]:80",
        "http://0.0.0.0:8080",
        "http://[::]:8080",
        "http://1.1.1.1:80",
        "https://example.com/",
        "http://user:pass@127.0.0.1:8080",
        "http://127.0.0.1:9443",
    ] {
        assert!(
            validate_web_target(bad_url, &policy).is_err(),
            "MUST reject {bad_url}"
        );
    }

    assert!(validate_game_target(StreamProto::Udp, "127.0.0.1:25565", &policy).is_ok());
    assert!(validate_game_target(StreamProto::Tcp, "127.0.0.1:443", &policy).is_err());
    assert!(validate_game_target(StreamProto::Tcp, "127.0.0.1:5432", &policy).is_err());
    assert!(validate_game_target(StreamProto::Udp, "127.0.0.1:6379", &policy).is_err());
    assert!(validate_game_target(StreamProto::Udp, "169.254.1.1:25565", &policy).is_err());
    assert!(validate_game_target(StreamProto::Tcp, "8.8.8.8:25565", &policy).is_err());
    assert!(validate_game_target(StreamProto::Tcp, "127.0.0.1:9443", &policy).is_err());

    #[cfg(unix)]
    {
        assert!(validate_folder_target(&real_folder, &policy).is_ok());
        let link = tmp.join("docs-link");
        std::os::unix::fs::symlink(&real_folder, &link).unwrap();
        assert!(
            validate_folder_target(&link, &policy).is_err(),
            "symlink folder share target MUST fail closed"
        );
    }
    #[cfg(windows)]
    {
        assert!(
            validate_folder_target(&real_folder, &policy).is_ok(),
            "real local folder share target MUST succeed on Windows"
        );
        let junction = tmp.join("docs-junction");
        let mklink_out = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &real_folder.to_string_lossy(),
            ])
            .output()
            .expect("cmd /c mklink /J should execute on Windows");
        assert!(
            mklink_out.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&mklink_out.stderr)
        );
        assert!(
            validate_folder_target(&junction, &policy).is_err(),
            "NTFS junction folder share target MUST fail closed"
        );
        for unc in [r"\\server\share\docs", r"\\?\UNC\server\share\docs"] {
            assert!(
                validate_folder_target(Path::new(unc), &policy).is_err(),
                "UNC folder share target {unc:?} MUST fail closed"
            );
        }
        let _ = std::fs::remove_dir(&junction);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let err = validate_folder_target(&real_folder, &policy)
            .expect_err("folder shares must fail closed on unsupported platforms");
        assert!(
            err.to_string().contains("not supported on this platform"),
            "unexpected unsupported-platform folder target error: {err}"
        );
    }
}

#[tokio::test]
async fn publish_remove_host_share_sync_and_resolve_game_share_end_to_end() {
    let fx = LivePenFixture::setup(false).await;
    let (server_dir, server_pk, approve_srv) = fx
        .enroll_device(
            "srv",
            "nas",
            "nas-1",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    assert!(approve_srv.auto_cert_grant_id.is_some());

    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner_vault = open_owner_vault(&fx.owner_dir).unwrap();
    let personal_err = publish_host_share(
        &mut owner_store,
        &owner_hot,
        PublishHostShareRequest {
            pen_target: parse_pen_target("myfarm").unwrap(),
            slug: "bad".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8080".to_owned(),
                tls_pin: None,
            },
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
            direct_only: false,
        },
    )
    .await
    .expect_err("personal device MUST NOT publish host shares");
    assert!(
        personal_err
            .to_string()
            .contains("Hosting is not enabled on this computer")
            && personal_err.to_string().contains("re-enroll this device")
            && !personal_err.to_string().contains("hogman server enable")
            && !personal_err.to_string().contains("--client-only"),
        "expected uniform #4669 hosting gate error without removed flag hints, got: {personal_err}"
    );

    let mut srv_store = ClientStore::open(server_dir.clone()).unwrap();
    let srv_kc = open_hot_keychain(&server_dir).unwrap();
    let web_out = publish_host_share(
        &mut srv_store,
        &srv_kc,
        PublishHostShareRequest {
            pen_target: parse_pen_target("myfarm").unwrap(),
            slug: "plex".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:32400".to_owned(),
                tls_pin: None,
            },
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
            direct_only: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(web_out.shares_seq, 1);
    assert!(web_out.registry_synced);
    assert!(web_out.shares_file.exists());

    let shared_folder = TempStateDir::new("pub-folder");
    let folder_out = publish_host_share(
        &mut srv_store,
        &srv_kc,
        PublishHostShareRequest {
            pen_target: parse_pen_target("myfarm").unwrap(),
            slug: "photos".to_owned(),
            target: PublishShareTarget::Folder {
                root_dir: shared_folder.path().to_path_buf(),
            },
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
            direct_only: false,
        },
    )
    .await
    .expect("valid folder share publish must succeed on both Unix and Windows");
    assert_eq!(folder_out.shares_seq, 2);
    assert_eq!(folder_out.kind, HostShareKind::Folder);

    let game_spec = LocalStreamSpec::udp(
        "minecraft",
        "127.0.0.1:25565".parse().unwrap(),
        LocalAllowedPeers::All,
    );
    let game_out = publish_host_stream_service(
        &mut srv_store,
        &srv_kc,
        PublishHostStreamRequest {
            pen_target: parse_pen_target("myfarm").unwrap(),
            spec: game_spec,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(game_out.shares_seq, 3);
    assert_eq!(game_out.service, "minecraft");

    sync_pen_once(
        &mut owner_store,
        &owner_hot,
        &owner_vault,
        "myfarm",
        None,
        false,
        true,
    )
    .await
    .unwrap();
    let owner_rec = owner_store.get_pen(&fx.group_id).unwrap().clone();
    assert_eq!(owner_rec.host_shares_pins.get(&server_pk), Some(&(1, 3)));
    let state = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();

    let resolved_game = resolve_connect_target_with_tofu(
        Some(&mut owner_store),
        &state,
        &owner_rec,
        "minecraft",
        None,
    )
    .unwrap();
    assert_eq!(resolved_game.service.slug, "minecraft");
    assert_eq!(resolved_game.service.host_peer_id, server_pk);
    assert_eq!(resolved_game.service.proto, StreamProto::Udp);
    assert_eq!(resolved_game.service.default_port, Some(25565));

    assert!(resolve_connect_target_with_tofu(None, &state, &owner_rec, "plex", None).is_err());

    let rm = remove_host_stream_service(
        &mut srv_store,
        &srv_kc,
        &parse_pen_target("myfarm").unwrap(),
        "minecraft",
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(rm.shares_seq, 4);
    assert!(rm.registry_synced);

    sync_pen_once(
        &mut owner_store,
        &owner_hot,
        &owner_vault,
        "myfarm",
        None,
        false,
        true,
    )
    .await
    .unwrap();
    let owner_rec2 = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let state2 = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert!(
        resolve_connect_target_with_tofu(None, &state2, &owner_rec2, "minecraft", None).is_err()
    );
    drop(shared_folder);

    let shares_before = std::fs::read(&web_out.shares_file).unwrap();
    let seq_before = srv_store
        .get_pen(&fx.group_id)
        .unwrap()
        .local_host_shares_seq;
    assert_eq!(seq_before, 4);
    fx.registry.set_put_host_shares_status(Some((
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "simulated registry upload outage".to_owned(),
    )));
    let upload_err = publish_host_share(
        &mut srv_store,
        &srv_kc,
        PublishHostShareRequest {
            pen_target: parse_pen_target("myfarm").unwrap(),
            slug: "shouldnotpersist".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8088".to_owned(),
                tls_pin: None,
            },
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
            direct_only: false,
        },
    )
    .await
    .expect_err("failed registry upload must return Err");
    assert!(
        upload_err.to_string().contains("500"),
        "expected HTTP 500 error, got: {upload_err:#}"
    );
    fx.registry.set_put_host_shares_status(None);

    let shares_after = std::fs::read(&web_out.shares_file).unwrap();
    assert_eq!(
        shares_after, shares_before,
        "shares.json MUST remain untouched on disk when put_host_shares fails"
    );
    let reopened = ClientStore::open(srv_store.root_dir().to_path_buf()).unwrap();
    assert_eq!(
        reopened
            .get_pen(&fx.group_id)
            .unwrap()
            .local_host_shares_seq,
        seq_before,
        "local_host_shares_seq MUST NOT advance when put_host_shares fails"
    );

    fx.shutdown().await;
}

#[test]
fn wildcard_self_listener_blocks_rfc1918_and_ula_targets_in_cli_validation() {
    use std::net::SocketAddr;

    let policy = TargetValidationPolicy::with_self_listeners(
        [],
        [
            SocketAddr::from(([0, 0, 0, 0], 7842)),
            SocketAddr::from(([0u16; 8], 7843)),
        ],
    );
    for blocked_web in [
        "http://192.168.1.50:7842",
        "http://10.0.0.5:7842",
        "http://[fd00::1]:7842",
        "http://127.0.0.1:7842",
        "http://192.168.1.50:7843",
        "http://[fd00::1]:7843",
    ] {
        assert!(
            validate_web_target(blocked_web, &policy).is_err(),
            "CLI wildcard self-listener MUST block web target {blocked_web}"
        );
    }
    for blocked_game in ["192.168.1.50:7842", "[fd00::1]:7842", "192.168.1.50:7843"] {
        assert!(
            validate_game_target(StreamProto::Udp, blocked_game, &policy).is_err(),
            "CLI wildcard self-listener MUST block game target {blocked_game}"
        );
    }
    assert!(validate_web_target("http://192.168.1.50:8080", &policy).is_ok());
    assert!(validate_game_target(StreamProto::Udp, "192.168.1.50:25565", &policy).is_ok());
}

#[cfg(unix)]
#[test]
fn save_local_shares_file_preserves_existing_parent_mode_and_hardens_new_dirs() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempStateDir::new("shares-pm");
    let existing_parent = tmp.child("existing-parent");
    std::fs::create_dir_all(&existing_parent).unwrap();
    std::fs::set_permissions(&existing_parent, std::fs::Permissions::from_mode(0o755)).unwrap();

    let direct_shares = existing_parent.join("shares.json");
    save_local_shares_file(
        &direct_shares,
        &LocalSharesFile::empty(Some("myfarm".to_owned())),
    )
    .unwrap();
    assert_eq!(
        std::fs::metadata(&existing_parent)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "save_local_shares_file MUST NOT chmod pre-existing parent directory"
    );
    assert_eq!(
        std::fs::metadata(&direct_shares)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let created_sub = existing_parent.join("newly-created");
    let nested_shares = created_sub.join("shares.json");
    save_local_shares_file(
        &nested_shares,
        &LocalSharesFile::empty(Some("myfarm".to_owned())),
    )
    .unwrap();
    assert_eq!(
        std::fs::metadata(&created_sub)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700,
        "newly created directory must be chmod 0700"
    );
    assert_eq!(
        std::fs::metadata(&existing_parent)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "pre-existing ancestor mode must remain untouched"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn folder_share_validation_refuses_dotfiles_home_system_sensitive_and_cli_state_dirs() {
    use crate::share_target_validation::validate_folder_target_with_home;

    let tmp = TempStateDir::new("sens-fold");
    let fake_home = tmp.child("fake-home");
    let home_hogman = fake_home.join(".hogman");
    let home_ssh = fake_home.join(".ssh");
    let home_media_photos = fake_home.join("Media").join("Photos");
    let dot_secret = tmp.join(".secret");
    let dot_secret_nested = dot_secret.join("nested");
    let state_dir = tmp.join("state");
    let keys_dir = state_dir.join("keys");
    let shares_dir = tmp.join("custom-shares");
    let pid_dir = tmp.join("custom-pid");
    let safe_dir = tmp.join("safe-share");

    for dir in [
        &fake_home,
        &home_hogman,
        &home_ssh,
        &home_media_photos,
        &dot_secret_nested,
        &keys_dir,
        &shares_dir,
        &pid_dir,
        &safe_dir,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }

    let policy = TargetValidationPolicy::default().with_forbidden_folder_roots([
        state_dir.clone(),
        keys_dir.clone(),
        shares_dir.clone(),
        pid_dir.clone(),
    ]);

    assert!(
        validate_folder_target_with_home(&home_media_photos, &policy, Some(&fake_home)).is_ok(),
        "$HOME/Media/Photos must be permitted"
    );
    assert!(
        validate_folder_target_with_home(&safe_dir, &policy, Some(&fake_home)).is_ok(),
        "sibling non-sensitive temp folder must be permitted"
    );

    for dot in [&home_hogman, &home_ssh, &dot_secret, &dot_secret_nested] {
        assert!(
            validate_folder_target_with_home(dot, &policy, Some(&fake_home)).is_err(),
            "dot-prefixed path {} MUST be refused",
            dot.display()
        );
    }

    assert!(
        validate_folder_target_with_home(&fake_home, &policy, Some(&fake_home)).is_err(),
        "synthetic $HOME itself MUST be refused"
    );
    if let Some(real_home) = std::env::var_os("HOME") {
        let real_home_path = PathBuf::from(real_home);
        if real_home_path.is_absolute() && real_home_path.is_dir() {
            assert!(
                validate_folder_target(&real_home_path, &policy).is_err(),
                "real $HOME {} MUST be refused",
                real_home_path.display()
            );
            assert!(
                validate_folder_target(&real_home_path.join(".hogman"), &policy).is_err(),
                "real ~/.hogman MUST be refused"
            );
        }
    }

    for sys_dir in [
        "/etc",
        "/private/etc",
        "/etc/ssh",
        "/root",
        "/var/lib",
        "/private/var/lib",
        "/proc",
        "/sys",
        "/dev",
    ] {
        assert!(
            validate_folder_target_with_home(Path::new(sys_dir), &policy, Some(&fake_home))
                .is_err(),
            "system sensitive directory {sys_dir} MUST be refused"
        );
    }

    let state_child = state_dir.join("pens");
    std::fs::create_dir_all(&state_child).unwrap();
    for forbidden in [
        tmp.path(),
        state_dir.as_path(),
        state_child.as_path(),
        keys_dir.as_path(),
        shares_dir.as_path(),
        pid_dir.as_path(),
    ] {
        assert!(
            validate_folder_target_with_home(forbidden, &policy, Some(&fake_home)).is_err(),
            "forbidden state/config root {} MUST be refused",
            forbidden.display()
        );
    }

    let fx = LivePenFixture::setup(false).await;
    let (srv_dir, _srv_pk, _) = fx
        .enroll_device(
            "srv",
            "nas",
            "nas-1",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let mut srv_store = ClientStore::open(srv_dir.clone()).unwrap();
    let srv_kc = open_hot_keychain(&srv_dir).unwrap();

    for bad_root in [
        srv_dir.clone(),
        srv_dir.join("keys"),
        srv_dir.parent().unwrap().to_path_buf(),
        dot_secret.clone(),
    ] {
        let res = publish_host_share(
            &mut srv_store,
            &srv_kc,
            PublishHostShareRequest {
                pen_target: parse_pen_target("myfarm").unwrap(),
                slug: "steal".to_owned(),
                target: PublishShareTarget::Folder {
                    root_dir: bad_root.clone(),
                },
                shares_file_override: None,
                forbidden_self_ports: Vec::new(),
                offline: true,
                allow_insecure_http: true,
                direct_only: false,
            },
        )
        .await;
        assert!(
            res.is_err(),
            "publish_host_share MUST refuse sensitive folder root {}",
            bad_root.display()
        );
    }

    fx.shutdown().await;
}

// ============================================================================
// 2. Sync Auto-Republish Tests (moved from hogman-client-ops/src/ops/sync/tests.rs)
// ============================================================================

#[tokio::test]
async fn gmk_rotation_auto_republishes_own_shares_and_streams_for_surviving_peer_and_is_idempotent()
{
    let mut fx = OwnerSyncFixture::setup().await;
    let now = unix_now_secs();
    let owner_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    let host_b_dir = fx.root.join("host_b");
    let peer_d_dir = fx.root.join("peer_d");
    std::fs::create_dir_all(&host_b_dir).unwrap();
    std::fs::create_dir_all(&peer_d_dir).unwrap();

    let host_b_hot = SpyHotKeychain::new();
    let host_b_owner = SpyOwnerVault::new();
    let host_b_seed = load_or_init_master_seed(&host_b_hot).unwrap();
    let host_b_sk = derive_pen_transport_key(&host_b_seed, &fx.group_id);
    let host_b_pk = host_b_sk.public_key();
    let host_b_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&host_b_hot, fx.group_id, &host_b_kem).unwrap();
    let host_b_ek = host_b_kem.public_key().unwrap();

    let victim_sk = Ed25519SecretKey::generate().unwrap();
    let victim_pk = victim_sk.public_key();
    let victim_kem = HybridKemKeyPair::generate().unwrap();
    let victim_ek = victim_kem.public_key().unwrap();

    let peer_d_hot = SpyHotKeychain::new();
    let peer_d_owner = SpyOwnerVault::new();
    let peer_d_seed = load_or_init_master_seed(&peer_d_hot).unwrap();
    let peer_d_sk = derive_pen_transport_key(&peer_d_seed, &fx.group_id);
    let peer_d_pk = peer_d_sk.public_key();
    let peer_d_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&peer_d_hot, fx.group_id, &peer_d_kem).unwrap();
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
    store_pen_gmk(&host_b_hot, fx.group_id, &fx.gmk).unwrap();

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
    store_pen_gmk(&peer_d_hot, fx.group_id, &fx.gmk).unwrap();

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

    let streams_file = LocalStreamsFile::new(vec![LocalStreamSpec {
        service: "api".to_owned(),
        proto: StreamProto::Tcp,
        target_addr: Some("127.0.0.1:18080".parse().unwrap()),
        target_unix: None,
        allowed_peers: LocalAllowedPeers::Explicit(vec![peer_d_pk.to_hex()]),
        http_identity: false,
        direct_only: true,
        peer_identity_key: None,
    }]);
    streams_file
        .save_to_file(&default_streams_file_path(&host_b_dir, &fx.group_id))
        .unwrap();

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

    host_b_owner.reset_counts();
    let b_out = sync_pen_once(
        &mut host_b_store,
        &host_b_hot,
        &host_b_owner,
        "g5pen",
        None,
        false,
        true,
    )
    .await
    .expect("Host B sync_pen_once must succeed");
    assert_eq!(b_out.gmk_epoch, 2);
    assert_eq!(
        host_b_owner.owner_key_loads(fx.group_id),
        0,
        "auto-republish MUST NEVER load sk_owner"
    );
    assert_eq!(
        fx.registry.put_host_shares_attempts(fx.group_id),
        1,
        "Host B must emit exactly 1 PUT /host-shares after GMK rotation"
    );
    assert_eq!(fx.registry.count_host_shares(fx.group_id), 1);

    let d_out = sync_pen_once(
        &mut peer_d_store,
        &peer_d_hot,
        &peer_d_owner,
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

    let _ = sync_pen_once(
        &mut host_b_store,
        &host_b_hot,
        &host_b_owner,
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
async fn gmk_rotation_revoked_host_frozen_pen_and_invalid_local_files_never_republish() {
    let mut fx = OwnerSyncFixture::setup().await;
    let owner_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    let host_b_dir = fx.root.join("revoked_host_b");
    let host_c_dir = fx.root.join("frozen_host_c");
    std::fs::create_dir_all(&host_b_dir).unwrap();
    std::fs::create_dir_all(&host_c_dir).unwrap();

    let host_b_hot = SpyHotKeychain::new();
    let host_b_owner = SpyOwnerVault::new();
    let host_b_seed = load_or_init_master_seed(&host_b_hot).unwrap();
    let host_b_sk = derive_pen_transport_key(&host_b_seed, &fx.group_id);
    let host_b_pk = host_b_sk.public_key();
    let host_b_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&host_b_hot, fx.group_id, &host_b_kem).unwrap();
    let host_b_ek = host_b_kem.public_key().unwrap();

    let host_c_hot = SpyHotKeychain::new();
    let host_c_owner = SpyOwnerVault::new();
    let host_c_seed = load_or_init_master_seed(&host_c_hot).unwrap();
    let host_c_sk = derive_pen_transport_key(&host_c_seed, &fx.group_id);
    let host_c_pk = host_c_sk.public_key();
    let host_c_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&host_c_hot, fx.group_id, &host_c_kem).unwrap();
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
    store_pen_gmk(&host_b_hot, fx.group_id, &fx.gmk).unwrap();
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
    store_pen_gmk(&host_c_hot, fx.group_id, &fx.gmk).unwrap();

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

    let b_out_403 = sync_pen_once(
        &mut host_b_store,
        &host_b_hot,
        &host_b_owner,
        "g5pen",
        None,
        false,
        true,
    )
    .await
    .expect("revoked host sync handles HTTP 403 cleanly");
    assert!(b_out_403.registry_access_denied);
    assert_eq!(
        fx.registry.put_host_shares_attempts(fx.group_id),
        0,
        "kicked/revoked host on HTTP 403 MUST emit 0 PUT attempts"
    );

    host_b_store.save_pen_authority_log(&fx.state).unwrap();
    let b_out = sync_pen_once(
        &mut host_b_store,
        &host_b_hot,
        &host_b_owner,
        "g5pen",
        None,
        false,
        true,
    )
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
            &host_b_hot,
            &fx.state,
            None,
            None,
            true,
            None,
        )
        .unwrap(),
        AutoRepublishHostSharesPlan::NotEligible
    ));

    let c_out = sync_pen_once(
        &mut host_c_store,
        &host_c_hot,
        &host_c_owner,
        "g5pen",
        None,
        false,
        true,
    )
    .await
    .expect("Host C sync itself succeeds even when local share validation fails closed");
    assert_eq!(c_out.gmk_epoch, 2);
    assert_eq!(
        fx.registry.put_host_shares_attempts(fx.group_id),
        0,
        "tampered invalid shares.json MUST fail fresh validation with 0 PUT attempts"
    );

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
    let exp_a = unix_now_secs() + 30 * 86_400;
    let gid_a = GrantId::generate().unwrap();
    let gid_b = GrantId::generate().unwrap();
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
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: gid_a,
            host_pubkey: host_c_pk,
            expires_at_unix: exp_a,
            ns1_grant_sig: sign_acme_root_grant(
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
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: gid_b,
            host_pubkey: host_c_pk,
            expires_at_unix: exp_a + 86_400,
            ns1_grant_sig: sign_acme_root_grant(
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
                &host_c_hot,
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

// ============================================================================
// 3. D-134 Recovery + Local Host Shares Republish Test (moved from hogman-client-ops)
// ============================================================================

#[tokio::test]
async fn d134_surgical_zero_downtime_reissues_confirmed_hosts_strips_unconfirmed_and_republishes_local_shares()
{
    let mut fx = D134Fixture::setup("surgfarm", "owner", true, true).await;
    let owner_dev_pk = fx.dag.initial_device_pk;
    let _owner_old_grant = fx.issue_owner_device_grant().await;

    let (lost_laptop_pk, _) = fx
        .add_device_on_registry("owner", "lost-laptop", false, Some([0x11; 16]), None)
        .await;
    let (h1_pk, h1_old_grant) = fx
        .add_device_on_registry(
            "ops",
            "homebox",
            true,
            Some([0x22; 16]),
            Some(40 * 86_400),
        )
        .await;
    let (h2_pk, h2_old_grant) = fx
        .add_device_on_registry(
            "bob",
            "unconfirmed-srv",
            true,
            Some([0x33; 16]),
            Some(40 * 86_400),
        )
        .await;
    let (alice_pk, _) = fx
        .add_device_on_registry("alice", "alice-mac", false, Some([0x44; 16]), None)
        .await;

    fx.dag.directory.shares.insert(
        "docs--surgfarm".to_owned(),
        ShareDefinition {
            share_slug: "docs".to_owned(),
            display_name: "Docs".to_owned(),
            host_pubkey: h1_pk,
            grant_id: h1_old_grant,
        },
    );
    fx.dag.directory.shares.insert(
        "sketchy--surgfarm".to_owned(),
        ShareDefinition {
            share_slug: "sketchy".to_owned(),
            display_name: "Sketchy".to_owned(),
            host_pubkey: h2_pk,
            grant_id: h2_old_grant,
        },
    );
    fx.dag.directory.allowed_relay_urls = vec!["https://thief-relay.example".to_owned()];
    fx.publish_current_directory().await;
    fx.sync_local_owner_record_to_dag();

    let shares_path = default_shares_file_path(&fx.owner_dir, &fx.group_id);
    let local_shares = LocalSharesFile {
        version: LOCAL_SHARES_FILE_VERSION,
        pen_slug: Some("surgfarm".to_owned()),
        shares: vec![LocalShareSpec {
            slug: "localapp".to_owned(),
            fqdn: Some("localapp--surgfarm.pens.example".to_owned()),
            kind: LocalShareKind::Web,
            upstream_url: Some("http://127.0.0.1:8080".to_owned()),
            tls_pin: None,
            root_dir: None,
            direct_only: false,
        }],
    };
    save_local_shares_file(&shares_path, &local_shares).unwrap();

    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner = open_owner_vault(&fx.owner_dir).unwrap();
    let phrase = fx.dag.rec_bundle.phrase.clone();

    let plan = plan_recover_rotate_owner_with_options(
        &store,
        "surgfarm",
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::from([lost_laptop_pk]),
        },
        None,
        false,
        true,
        false,
    )
    .await
    .expect("surgical plan must succeed");

    assert!(!plan.is_blank_machine);
    assert!(!plan.degraded_pubkey_only);
    assert_eq!(plan.revoked_devices, vec![lost_laptop_pk]);
    assert_eq!(plan.surviving_hosts.len(), 3);
    let h1_sum = plan
        .surviving_hosts
        .iter()
        .find(|d| d.device_pubkey == h1_pk)
        .unwrap();
    assert_eq!(h1_sum.had_active_shares, vec!["docs".to_owned()]);
    assert_eq!(h1_sum.fingerprint, format_device_fingerprint(&h1_pk));
    assert!(h1_sum.kick_command.contains(&h1_pk.to_hex()));

    let out = Box::pin(execute_recover_rotate_owner_with_options(
        &mut store,
        &hot,
        &owner,
        &phrase,
        plan,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::from([owner_dev_pk, h1_pk]),
            blank_machine_enroll: None,
            seal_password: None,
        },
    ))
    .await
    .expect("surgical zero-downtime execute must succeed");

    assert_eq!(out.new_owner_epoch, 2);
    assert_eq!(out.gmk_epoch, 2);
    assert_eq!(out.directory_seq, 1);
    assert!(out.local_host_shares_republished);
    assert!(!out.resumed_from_staged_recovery);
    assert_eq!(out.reissued_grants.len(), 2);
    assert_eq!(out.preserved_share_names, vec!["docs--surgfarm".to_owned()]);
    assert_eq!(out.stripped_share_names, vec!["sketchy--surgfarm".to_owned()]);
    assert!(out.stripped_relay_overrides);

    let reg_st = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_st.owner_epoch(), 2);
    assert!(reg_st.revoked_pubkeys().contains(&lost_laptop_pk));
    assert!(reg_st.active_devices().contains_key(&owner_dev_pk));
    assert!(reg_st.active_devices().contains_key(&h1_pk));
    assert!(reg_st.active_devices().contains_key(&h2_pk));
    assert!(reg_st.active_devices().contains_key(&alice_pk));
    assert!(reg_st.revoked_grants().contains(&h1_old_grant.unwrap()));
    assert!(reg_st.revoked_grants().contains(&h2_old_grant.unwrap()));
    let new_h1_grant = out
        .reissued_grants
        .iter()
        .find(|g| g.host_pubkey == h1_pk)
        .expect("h1 must receive fresh 90-day CertGrant");
    assert!(reg_st.active_grants().contains_key(&new_h1_grant.grant_id));
    assert!(
        reg_st
            .effective_active_grants()
            .all(|(_, g)| g.host_pubkey != h2_pk),
        "unconfirmed surviving host h2 must NOT receive a new CertGrant"
    );

    let owner_sk_2 = load_owner_secret_key(&owner, fx.group_id).unwrap();
    let gmk2 = load_verified_pen_gmk(&hot, &reg_st).unwrap();
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let dir_cbor = reg_client
        .get_directory(&fx.group_id, &owner_sk_2)
        .await
        .unwrap()
        .expect("directory must be published");
    let reg_dir = SignedDirectorySnapshot::from_canonical_cbor(&dir_cbor)
        .unwrap()
        .verify_and_decrypt(&fx.group_id, &reg_st.pk_owner(), 2, 2, &gmk2)
        .unwrap();
    assert!(reg_dir.allowed_relay_urls.is_empty());
    assert_eq!(reg_dir.shares.len(), 1);
    assert_eq!(
        reg_dir.shares["docs--surgfarm"].grant_id,
        Some(new_h1_grant.grant_id)
    );
    assert!(!reg_dir.shares.contains_key("sketchy--surgfarm"));

    assert_eq!(fx.registry.count_host_shares(fx.group_id), 1);
    assert!(
        load_staged_recovery(&fx.owner_dir, &fx.group_id)
            .unwrap()
            .is_none()
    );

    let plan_none = plan_recover_rotate_owner_with_options(
        &store,
        "surgfarm",
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::new(),
        },
        None,
        false,
        true,
        false,
    )
    .await
    .unwrap();
    assert!(plan_none.revoked_devices.is_empty());
    assert_eq!(plan_none.kept_devices.len(), 4);
    let out_none = Box::pin(execute_recover_rotate_owner_with_options(
        &mut store,
        &hot,
        &owner,
        &phrase,
        plan_none,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::from([h1_pk]),
            blank_machine_enroll: None,
            seal_password: None,
        },
    ))
    .await
    .unwrap();
    assert_eq!(out_none.new_owner_epoch, 3);
    assert!(out_none.revoked_devices.is_empty());
    assert_eq!(out_none.kept_devices.len(), 4);
    assert_eq!(out_none.reissued_grants.len(), 1);

    fx.shutdown().await;
}

#[test]
fn should_auto_republish_host_shares_after_sync_enforces_every_guard() {
    let base = hogman_client_ops::ops::SyncPenOutcome {
        group_id: GroupId::from_bytes([0x11; 32]),
        pen_slug: "guardpen".to_owned(),
        head_seq: 1,
        owner_epoch: 1,
        gmk_epoch: 1,
        directory_seq: 1,
        device_pubkey: Ed25519SecretKey::generate().unwrap().public_key(),
        wrapped_gmk_bytes: 1152,
        gmk_unwrap_ok: true,
        revoked: false,
        frozen: false,
        pending_delete: false,
        layer0_revocation_confirmed: false,
        registry_access_denied: false,
        allowed_relay_urls: Vec::new(),
        new_member_devices: Vec::new(),
        hosting_enabled_notice: false,
        pending_notices: Vec::new(),
        self_revokes_since_gmk_rotation: 0,
        directory: None,
    };
    assert!(crate::should_auto_republish_host_shares_after_sync(&base));

    let mut revoked = base.clone();
    revoked.revoked = true;
    assert!(!crate::should_auto_republish_host_shares_after_sync(
        &revoked
    ));

    let mut frozen = base.clone();
    frozen.frozen = true;
    assert!(!crate::should_auto_republish_host_shares_after_sync(
        &frozen
    ));

    let mut pending_delete = base.clone();
    pending_delete.pending_delete = true;
    assert!(!crate::should_auto_republish_host_shares_after_sync(
        &pending_delete
    ));

    let mut access_denied = base.clone();
    access_denied.registry_access_denied = true;
    assert!(!crate::should_auto_republish_host_shares_after_sync(
        &access_denied
    ));

    let mut no_gmk = base;
    no_gmk.gmk_unwrap_ok = false;
    assert!(!crate::should_auto_republish_host_shares_after_sync(
        &no_gmk
    ));
}
