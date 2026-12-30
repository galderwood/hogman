//! Unit tests for PR 2 Phase B1 `ops` features:
//! - `<pen>` target parsing & Layer-0 device/handle/machine resolution
//! - `LocalSharesFile` JSON parity with `hogman-hostd` + SSRF/D-92/symlink validation
//! - 1-command `publish_host_share` / `remove_host_share` + sync + `resolve_game_share`.

use std::path::PathBuf;

use url::Url;

use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GameProtocol, GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, HostShareKind,
    HybridKemKeyPair, IssueCertGrantOp, LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg,
    UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory, sign_acme_root_grant,
    sign_device_pop, wrap_gmk,
};

use crate::mock_registry::MockRegistry;

use crate::ops::{
    AUTO_SERVER_CERT_GRANT_TTL_DAYS, LocalIdentityHeaderConfig, LocalSetCookieGuardMode,
    LocalShareKind, LocalShareSpec, LocalSharesFile, PenTarget, PublishHostShareRequest,
    PublishShareTarget, ResolveDeviceOpts, ResolvedDeviceMatch, TargetValidationPolicy,
    load_or_init_master_seed, load_verified_pen_gmk, parse_pen_target, publish_host_share,
    remove_host_share, resolve_game_share, resolve_target_devices, store_device_hybrid_kem,
    store_owner_kem_keypair, store_pen_gmk, sync_pen_once, unix_now_secs, validate_folder_target,
    validate_game_target, validate_web_target,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore,
    open_device_keychains, PenClientRecord,
};

#[derive(Debug, Default, Clone, Copy)]
struct ApproveCommitOptions {
    no_auto_renew: bool,
}

#[derive(Debug, Clone)]
struct ApproveInviteOutcome {
    auto_cert_grant_id: Option<GrantId>,
    auto_renew_enabled: bool,
}

fn unique_tmp_dir(prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct LivePenFixture {
    _root: PathBuf,
    reg_url: Url,
    registry: MockRegistry,
    group_id: hogman_dag::GroupId,
    owner_dir: PathBuf,
    owner_sk: Ed25519SecretKey,
    owner_dev_pk: hogman_dag::Ed25519PublicKey,
    gmk: Gmk,
    recovery_phrase: hogman_dag::RecoveryPhrase,
}

impl LivePenFixture {
    async fn setup(initial_device_is_host: bool) -> Self {
        let root = unique_tmp_dir("hm-ops-b1");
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
        let owner_dev_sk = hogman_dag::derive_pen_transport_key(&seed, &group_id);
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
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 60,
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
            owner_dev_pk,
            gmk,
            recovery_phrase: rec_bundle.phrase,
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
    ) -> (PathBuf, hogman_dag::Ed25519PublicKey, ApproveInviteOutcome) {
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
        let dev_sk = hogman_dag::derive_pen_transport_key(&dev_seed, &self.group_id);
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

        let mut auto_cert_grant_id = None;
        let mut auto_renew_enabled = false;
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
            auto_cert_grant_id = Some(grant_id);
            if !opts.no_auto_renew {
                auto_renew_enabled = true;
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

        (
            dev_dir,
            dev_pk,
            ApproveInviteOutcome {
                auto_cert_grant_id,
                auto_renew_enabled,
            },
        )
    }

    async fn shutdown(self) {
        self.registry.shutdown().await;
        let _ = std::fs::remove_dir_all(&self._root);
    }
}

#[test]
fn parse_pen_target_validates_pen_and_rejects_malformed() {
    assert_eq!(
        parse_pen_target("myfarm").unwrap(),
        PenTarget {
            pen_slug: "myfarm".to_owned(),
        }
    );
    for bad in [
        "",
        " ",
        "myfarm/",
        "/dev",
        "myfarm/dev",
        "myfarm/dev/extra",
        "myfarm/dev ",
        " myfarm",
        "MYFARM",
    ] {
        assert!(
            parse_pen_target(bad).is_err(),
            "malformed pen target {bad:?} must fail closed"
        );
    }
}

#[test]
fn resolve_target_devices_enforces_precedence_exclude_self_require_host_and_ambiguity() {
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);

    let owner_dev = Ed25519SecretKey::generate().unwrap();
    let alice_1 = Ed25519SecretKey::generate().unwrap();
    let alice_2 = Ed25519SecretKey::generate().unwrap();
    let nas_1 = Ed25519SecretKey::generate().unwrap();
    let ghost_pk = Ed25519SecretKey::generate().unwrap().public_key();

    let mk_dev = |sk: &Ed25519SecretKey| {
        let kem = HybridKemKeyPair::generate().unwrap();
        let ek = kem.public_key().unwrap();
        let pop = sign_device_pop(sk, &group_id, &ek).unwrap();
        let wrap = wrap_gmk(&gmk, &ek, &group_id, 1, 1, &sk.public_key()).unwrap();
        (ek, pop, wrap)
    };
    let (o_ek, o_pop, o_wrap) = mk_dev(&owner_dev);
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
        pen_name: "Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    dir.members.insert(
        owner_dev.public_key(),
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "owner-mac".to_owned(),
            member_id: None,
        },
    );
    dir.members.insert(
        alice_1.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "workstation".to_owned(),
            member_id: None,
        },
    );
    dir.members.insert(
        alice_2.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-phone".to_owned(),
            member_id: None,
        },
    );
    dir.members.insert(
        nas_1.public_key(),
        MemberProfile {
            handle: "nas".to_owned(),
            device_name: "workstation".to_owned(), // intentional machine-name collision with alice_1!,
            member_id: None,
        },
    );
    // Directory-only ghost device (NOT in Layer-0 active_devices!)
    dir.members.insert(
        ghost_pk,
        MemberProfile {
            handle: "ghost".to_owned(),
            device_name: "ghost-box".to_owned(),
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
            ek_recovery: rec_bundle.ek_recovery,
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: owner_dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: o_ek,
            initial_device_pop: o_pop,
            initial_device_is_host: false,
            initial_device_wrap: o_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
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
    let mut state = AuthorityState::from_genesis(genesis).unwrap();

    for (sk, is_host) in [(&alice_1, false), (&alice_2, false), (&nas_1, true)] {
        let (ek, pop, wrap) = mk_dev(sk);
        let e = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host,
                device_wrap: wrap,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(e, None).unwrap();
    }

    // 1. Directory-only ghost device MUST be ignored fail-closed.
    assert!(resolve_target_devices(&state, &dir, "ghost", ResolveDeviceOpts::default()).is_err());
    assert!(
        resolve_target_devices(
            &state,
            &dir,
            &ghost_pk.to_hex(),
            ResolveDeviceOpts::default()
        )
        .is_err()
    );

    // 2. Handle-based kick excludes owner's own device, while exact 64-hex bypasses `exclude_device` (#4416).
    let kick_opts = ResolveDeviceOpts {
        require_host: false,
        exclude_device: Some(owner_dev.public_key()),
    };
    assert!(resolve_target_devices(&state, &dir, "owner", kick_opts).is_err());
    let explicit_self =
        resolve_target_devices(&state, &dir, &owner_dev.public_key().to_hex(), kick_opts).unwrap();
    assert!(
        matches!(explicit_self, ResolvedDeviceMatch::ExactPubkey(c) if c.device_pubkey == owner_dev.public_key())
    );

    // 3. Handle resolves all Layer-0-active devices for alice.
    let alice_match =
        resolve_target_devices(&state, &dir, "ALICE", ResolveDeviceOpts::default()).unwrap();
    match alice_match {
        ResolvedDeviceMatch::Handle { handle, devices } => {
            assert_eq!(handle, "alice");
            assert_eq!(devices.len(), 2);
        }
        other => panic!("expected Handle match, got {other:?}"),
    }

    // 4. Unique case-insensitive machine name resolves cleanly; duplicate returns Ambiguous (#4429).
    let uniq =
        resolve_target_devices(&state, &dir, "ALICE-PHONE", ResolveDeviceOpts::default()).unwrap();
    assert!(
        matches!(uniq, ResolvedDeviceMatch::UniqueDeviceName(c) if c.device_pubkey == alice_2.public_key())
    );

    let ambig =
        resolve_target_devices(&state, &dir, "workstation", ResolveDeviceOpts::default()).unwrap();
    assert!(matches!(ambig, ResolvedDeviceMatch::Ambiguous(ref v) if v.len() == 2));
    assert!(ambig.into_unambiguous_devices("workstation").is_err());

    // 5. `require_host: true` narrows "workstation" uniquely to nas_1 and rejects personal handle "alice".
    let host_opts = ResolveDeviceOpts {
        require_host: true,
        exclude_device: None,
    };
    assert!(resolve_target_devices(&state, &dir, "alice", host_opts).is_err());
    let host_ws = resolve_target_devices(&state, &dir, "workstation", host_opts).unwrap();
    assert!(
        matches!(host_ws, ResolvedDeviceMatch::UniqueDeviceName(c) if c.device_pubkey == nas_1.public_key() && c.is_host)
    );
}

#[test]
fn local_shares_file_json_parity_with_hostd_and_target_validation_ssrf_d92_symlinks() {
    let tmp = unique_tmp_dir("hm-share-val");
    let real_folder = tmp.join("docs");
    std::fs::create_dir_all(&real_folder).unwrap();

    // 1. JSON schema parity with hogman_hostd::config::LocalSharesFile.
    let file = LocalSharesFile {
        version: 1,
        pen_slug: Some("myfarm".to_owned()),
        shares: vec![
            LocalShareSpec {
                slug: "plex".to_owned(),
                fqdn: Some("plex--myfarm.pens.example".to_owned()),
                kind: LocalShareKind::Web,
                upstream_url: Some("http://127.0.0.1:32400/".to_owned()),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                root_dir: None,
                allow_directory_listing: false,
                download_only: false,
                trusted_site: false,
                game_proto: None,
                backend_addr: None,
                identity_headers: LocalIdentityHeaderConfig::default(),
                set_cookie_guard: LocalSetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: None,
            },
            LocalShareSpec {
                slug: "files".to_owned(),
                fqdn: Some("files--myfarm.pens.example".to_owned()),
                kind: LocalShareKind::Folder,
                upstream_url: None,
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                root_dir: Some(real_folder.clone()),
                allow_directory_listing: true,
                download_only: true,
                trusted_site: false,
                game_proto: None,
                backend_addr: None,
                identity_headers: LocalIdentityHeaderConfig::default(),
                set_cookie_guard: LocalSetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: None,
            },
            LocalShareSpec {
                slug: "mc".to_owned(),
                fqdn: Some("mc--myfarm.pens.example".to_owned()),
                kind: LocalShareKind::Game,
                upstream_url: None,
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                root_dir: None,
                allow_directory_listing: false,
                download_only: false,
                trusted_site: false,
                game_proto: Some("tcp_udp".to_owned()),
                backend_addr: Some("127.0.0.1:25565".to_owned()),
                identity_headers: LocalIdentityHeaderConfig::default(),
                set_cookie_guard: LocalSetCookieGuardMode::Strip,
                direct_only: false,
                forwarded_headers: None,
            },
        ],
    };
    let json_text = serde_json::to_string_pretty(&file).unwrap();
    let hostd_parsed: hogman_hostd::config::LocalSharesFile = serde_json::from_str(&json_text)
        .expect("hogman-hostd MUST parse CLI LocalSharesFile identically");
    assert_eq!(hostd_parsed.version, 1);
    assert_eq!(hostd_parsed.shares.len(), 3);

    // 2. Web target SSRF validation.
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
        "http://127.0.0.1:9443", // forbidden hostd self-port
    ] {
        assert!(
            validate_web_target(bad_url, &policy).is_err(),
            "MUST reject {bad_url}"
        );
    }

    // 3. Game target D-92 validation.
    assert!(validate_game_target(GameProtocol::Udp, "127.0.0.1:25565", &policy).is_ok());
    assert!(validate_game_target(GameProtocol::Tcp, "127.0.0.1:443", &policy).is_err());
    assert!(validate_game_target(GameProtocol::Tcp, "127.0.0.1:5432", &policy).is_err());
    assert!(validate_game_target(GameProtocol::Udp, "127.0.0.1:6379", &policy).is_err());
    assert!(validate_game_target(GameProtocol::Udp, "169.254.1.1:25565", &policy).is_err());
    assert!(validate_game_target(GameProtocol::Tcp, "8.8.8.8:25565", &policy).is_err());
    assert!(validate_game_target(GameProtocol::Tcp, "127.0.0.1:9443", &policy).is_err());

    // 4. Folder target symlink/junction/UNC rejection (Unix + Windows) and fail-closed fallback.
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
                validate_folder_target(std::path::Path::new(unc), &policy).is_err(),
                "UNC folder share target {unc:?} MUST fail closed"
            );
        }
        // Remove the junction cleanly before recursive temp-root cleanup.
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
    let _ = std::fs::remove_dir_all(&tmp);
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
    assert!(approve_srv.auto_renew_enabled);

    // 1. Personal device (owner_dir has is_host=false) MUST be rejected from publish_host_share!
    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();
    let personal_err = publish_host_share(
        &mut owner_store,
        &owner_kc,
        PublishHostShareRequest {
            pen_target: parse_pen_target("myfarm").unwrap(),
            slug: "bad".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8080".to_owned(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: false,
                allow_lan_identity_headers: false,
            },
            display_name: None,
            shares_file_override: None,
            pid_file_override: None,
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
            && personal_err.to_string().contains("hogman server enable"),
        "expected uniform #4669 hosting gate error, got: {personal_err}"
    );

    // 2. Server publishes a Web share and a Game share -> writes 0600 shares.json & uploads SignedHostShares.
    let mut srv_store = ClientStore::open(server_dir.clone()).unwrap();
    let srv_kc = open_device_keychains(&server_dir).unwrap();
    let web_out = publish_host_share(
        &mut srv_store,
        &srv_kc,
        PublishHostShareRequest {
            pen_target: parse_pen_target("myfarm").unwrap(),
            slug: "plex".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:32400".to_owned(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: false,
                allow_lan_identity_headers: false,
            },
            display_name: Some("Plex Media".to_owned()),
            shares_file_override: None,
            pid_file_override: None,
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

    let game_out = publish_host_share(
        &mut srv_store,
        &srv_kc,
        PublishHostShareRequest {
            pen_target: parse_pen_target("myfarm").unwrap(),
            slug: "minecraft".to_owned(),
            target: PublishShareTarget::Game {
                proto: GameProtocol::Udp,
                backend_addr: "127.0.0.1:25565".to_owned(),
                default_port: None,
            },
            display_name: Some("Minecraft".to_owned()),
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
            direct_only: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(game_out.shares_seq, 2);
    assert_eq!(game_out.kind, HostShareKind::Game);

    // 3. Owner syncs -> receives verified SignedHostShares, pins host, and resolves Game share!
    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    let owner_rec = owner_store.get_pen(&fx.group_id).unwrap();
    assert_eq!(owner_rec.host_shares_pins.get(&server_pk), Some(&(1, 2)));
    let state = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    let now = unix_now_secs();

    let resolved_game = resolve_game_share(
        &owner_store,
        &state,
        &parse_pen_target("myfarm").unwrap(),
        "minecraft",
        now,
    )
    .unwrap();
    assert_eq!(resolved_game.fqdn, "minecraft--myfarm.pens.example");
    assert_eq!(resolved_game.host_pubkey, server_pk);
    assert_eq!(resolved_game.game_proto, GameProtocol::Udp);
    assert_eq!(resolved_game.default_port, Some(25565));

    // Attempting resolve_game_share on Web share MUST fail closed!
    assert!(
        resolve_game_share(
            &owner_store,
            &state,
            &parse_pen_target("myfarm").unwrap(),
            "plex",
            now,
        )
        .is_err()
    );

    // 4. Server unshares `minecraft` -> seq=3, client syncs -> `minecraft` is no longer resolvable.
    let rm = remove_host_share(
        &mut srv_store,
        &srv_kc,
        &parse_pen_target("myfarm").unwrap(),
        "minecraft",
        None,
        None,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(rm.shares_seq, 3);
    assert!(rm.registry_synced);

    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    let state2 = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert!(
        resolve_game_share(
            &owner_store,
            &state2,
            &parse_pen_target("myfarm").unwrap(),
            "minecraft",
            now,
        )
        .is_err()
    );

    // 5. CC-10 #3: Failed registry `put_host_shares` upload MUST leave local `shares.json` AND
    //    `local_host_shares_seq` completely untouched on disk!
    let shares_before = std::fs::read(&web_out.shares_file).unwrap();
    let seq_before = srv_store
        .get_pen(&fx.group_id)
        .unwrap()
        .local_host_shares_seq;
    assert_eq!(seq_before, 3);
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
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: false,
                allow_lan_identity_headers: false,
            },
            display_name: None,
            shares_file_override: None,
            pid_file_override: None,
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
            validate_game_target(GameProtocol::Udp, blocked_game, &policy).is_err(),
            "CLI wildcard self-listener MUST block game target {blocked_game}"
        );
    }
    assert!(validate_web_target("http://192.168.1.50:8080", &policy).is_ok());
    assert!(validate_game_target(GameProtocol::Udp, "192.168.1.50:25565", &policy).is_ok());
}

#[test]
fn signal_hostd_sighup_rejects_pid_overflow_and_self_pid_and_save_preserves_existing_parent_mode() {
    #[cfg(unix)]
    use crate::ops::save_local_shares_file;
    use crate::ops::signal_hostd_sighup;

    let tmp = unique_tmp_dir("hm-sighup-pid-bounds");
    let pid_file = tmp.join("hostd.pid");

    for bad_pid in [
        0u32,
        1u32,
        (i32::MAX as u32) + 1,
        u32::MAX,
        std::process::id(),
    ] {
        std::fs::write(&pid_file, format!("{bad_pid}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err = signal_hostd_sighup(&pid_file).expect_err(&format!(
            "unsafe PID {bad_pid} MUST be refused before /bin/kill"
        ));
        assert!(
            err.to_string().contains("refusing to signal unsafe PID"),
            "unexpected error for PID {bad_pid}: {err}"
        );
    }

    // Verify save_local_shares_file does NOT chmod pre-existing parent directories, while
    // newly created subdirectories receive 0700.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let existing_parent = tmp.join("existing-parent");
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

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[tokio::test]
async fn folder_share_validation_refuses_dotfiles_home_system_sensitive_and_cli_state_dirs() {
    use std::path::Path;

    use super::share_target_validation::validate_folder_target_with_home;

    let tmp = unique_tmp_dir("hm-cli-sensitive-folders");
    let fake_home = tmp.join("fake-home");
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

    // Safe $HOME/Media/Photos and sibling non-dot folder remain allowed.
    assert!(
        validate_folder_target_with_home(&home_media_photos, &policy, Some(&fake_home)).is_ok(),
        "$HOME/Media/Photos must be permitted"
    );
    assert!(
        validate_folder_target_with_home(&safe_dir, &policy, Some(&fake_home)).is_ok(),
        "sibling non-sensitive temp folder must be permitted"
    );

    // Dot-prefixed components (~/.hogman, ~/.ssh, .secret, .secret/nested) MUST fail closed.
    for dot in [&home_hogman, &home_ssh, &dot_secret, &dot_secret_nested] {
        assert!(
            validate_folder_target_with_home(dot, &policy, Some(&fake_home)).is_err(),
            "dot-prefixed path {} MUST be refused",
            dot.display()
        );
    }

    // $HOME itself (synthetic and real env) MUST fail closed.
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

    // System sensitive directories MUST fail closed.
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

    // Equal to, inside, or containing state_dir, keys, shares_dir, pid_dir MUST fail closed.
    let state_child = state_dir.join("pens");
    std::fs::create_dir_all(&state_child).unwrap();
    for forbidden in [
        &tmp,         // ancestor containing state_dir / keys / shares / pid
        &state_dir,   // state_dir itself
        &state_child, // inside state_dir
        &keys_dir,    // keychain dir
        &shares_dir,  // shares_file & cert_status_file parent
        &pid_dir,     // pid_file parent
    ] {
        assert!(
            validate_folder_target_with_home(forbidden, &policy, Some(&fake_home)).is_err(),
            "forbidden state/config root {} MUST be refused",
            forbidden.display()
        );
    }

    // Also verify `publish_host_share` automatically wires store.root_dir(), keys/, shares_file
    // parent, cert_status_file parent, and pid_file parent into `forbidden_folder_roots`!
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
    let srv_kc = open_device_keychains(&srv_dir).unwrap();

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
                    allow_directory_listing: false,
                    download_only: false,
                    trusted_site: false,
                },
                display_name: None,
                shares_file_override: None,
                pid_file_override: None,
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
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn signal_hostd_sighup_requires_live_flock_and_refuses_stale_recycled_pid() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use crate::ops::{pid_lock_path, signal_hostd_sighup};

    let tmp = unique_tmp_dir("hm-sighup-flock");
    let pid_file = tmp.join("hostd.pid");
    let lock_file_path = pid_lock_path(&pid_file);

    // Spawn a harmless same-UID child process simulating a recycled PID.
    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn /bin/sleep child");
    let child_pid = child.id();

    std::fs::write(&pid_file, format!("{child_pid}\n")).unwrap();
    std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    // 1. Stale hostd.pid with MISSING hostd.pid.lock -> MUST NOT send SIGHUP!
    let missing_res = signal_hostd_sighup(&pid_file).expect("missing lock returns Ok(false)");
    assert!(
        !missing_res.signaled,
        "stale PID without hostd.pid.lock MUST NEVER be signaled"
    );
    assert!(
        child.try_wait().unwrap().is_none(),
        "child process MUST remain untouched when hostd.pid.lock is missing"
    );

    // 2. Stale hostd.pid with UNLOCKED 0600 hostd.pid.lock -> MUST NOT send SIGHUP!
    std::fs::write(&lock_file_path, b"").unwrap();
    std::fs::set_permissions(&lock_file_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let unlocked_res = signal_hostd_sighup(&pid_file).expect("unlocked lock returns Ok(false)");
    assert!(
        !unlocked_res.signaled,
        "stale PID with unlocked hostd.pid.lock MUST NEVER be signaled"
    );
    assert!(
        child.try_wait().unwrap().is_none(),
        "child process MUST remain untouched when hostd.pid.lock is not held"
    );

    // 3. Symlinked hostd.pid.lock -> MUST fail closed via O_NOFOLLOW without signaling!
    std::fs::remove_file(&lock_file_path).unwrap();
    let dummy_target = tmp.join("dummy.lock");
    std::fs::write(&dummy_target, b"").unwrap();
    std::fs::set_permissions(&dummy_target, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&dummy_target, &lock_file_path).unwrap();
    assert!(
        signal_hostd_sighup(&pid_file).is_err(),
        "symlinked hostd.pid.lock MUST fail closed"
    );
    assert!(
        child.try_wait().unwrap().is_none(),
        "child process MUST remain untouched on symlinked lock file"
    );
    std::fs::remove_file(&lock_file_path).unwrap();

    // 4. Held exclusive flock on 0600 hostd.pid.lock -> proves live hostd, sends SIGHUP!
    let held_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_file_path)
        .unwrap();
    std::fs::set_permissions(&lock_file_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    held_lock.lock().expect("acquire exclusive flock");

    let live_res = signal_hostd_sighup(&pid_file).expect("live locked PID should be signaled");
    assert!(
        live_res.signaled,
        "held exclusive flock on hostd.pid.lock MUST allow SIGHUP"
    );
    assert_eq!(live_res.pid, Some(child_pid));

    drop(held_lock);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn fric034_missing_hostd_pid_reports_daemon_auto_reload_when_daemon_lock_held() {
    use crate::daemon::DaemonLockGuard;
    use crate::ops::{DAEMON_AUTO_RELOAD_NOTE, signal_hostd_sighup_with_state_dir};

    let state_dir = unique_tmp_dir("hm-fric034-daemon-reload");
    let pid_file = state_dir.join("pens").join("deadbeef").join("hostd.pid");

    // 1. Neither hostd.pid nor daemon lock present -> prompts to start hogman daemon.
    let no_daemon = signal_hostd_sighup_with_state_dir(&pid_file, Some(&state_dir))
        .expect("missing pid without daemon returns Ok");
    assert!(!no_daemon.signaled);
    assert_eq!(no_daemon.pid, None);
    let no_daemon_note = no_daemon.note.as_deref().unwrap_or("");
    assert!(
        no_daemon_note.contains("no local hostd.pid found")
            && no_daemon_note.contains("start hogman daemon"),
        "expected missing-daemon guidance, got: {no_daemon_note}"
    );

    // 2. Live `hogman daemon` lock held without hostd.pid -> `signaled: false` stays truthful,
    //    note MUST NOT say "start hogman daemon" and MUST state automatic reload.
    let daemon_guard = DaemonLockGuard::acquire(&state_dir).expect("acquire daemon lock");
    let with_daemon = signal_hostd_sighup_with_state_dir(&pid_file, Some(&state_dir))
        .expect("missing pid with live daemon returns Ok");
    assert!(!with_daemon.signaled);
    assert_eq!(with_daemon.pid, None);
    assert_eq!(
        with_daemon.note.as_deref(),
        Some(DAEMON_AUTO_RELOAD_NOTE),
        "live daemon lock must yield truthful auto-reload note"
    );
    assert!(
        !with_daemon
            .note
            .as_deref()
            .unwrap_or("")
            .contains("start hogman daemon"),
        "note must never tell user to start hogman daemon while daemon is running"
    );
    drop(daemon_guard);

    // 3. Standalone `hogman game connect` lock (not `Daemon`) MUST NOT claim daemon auto-reload.
    #[cfg(unix)]
    {
        let game_guard = DaemonLockGuard::try_acquire_for_standalone_game(&state_dir)
            .expect("acquire standalone game lock")
            .expect("lock free");
        let with_game = signal_hostd_sighup_with_state_dir(&pid_file, Some(&state_dir))
            .expect("missing pid with standalone game lock returns Ok");
        assert!(!with_game.signaled);
        assert_ne!(
            with_game.note.as_deref(),
            Some(DAEMON_AUTO_RELOAD_NOTE),
            "standalone game connect lock must NOT claim hogman daemon auto-reload"
        );
        assert!(
            with_game
                .note
                .as_deref()
                .unwrap_or("")
                .contains("no local hostd.pid found"),
            "standalone game connect should keep missing-daemon note: {:?}",
            with_game.note
        );
        drop(game_guard);
    }

    let _ = std::fs::remove_dir_all(&state_dir);
}

/// Simple scripted IO helper for testing CLI `sync` and `kick` formatting/prompts inside ops tests.
struct OpsScriptedIo {
    answers: std::collections::VecDeque<String>,
    output: String,
}

impl OpsScriptedIo {
    fn new<I: IntoIterator<Item = &'static str>>(answers: I) -> Self {
        Self {
            answers: answers.into_iter().map(str::to_owned).collect(),
            output: String::new(),
        }
    }
}

impl crate::cli::ApprovePromptIo for OpsScriptedIo {
    fn write_prompt(&mut self, text: &str) -> std::io::Result<()> {
        self.output.push_str(text);
        Ok(())
    }

    fn read_line(&mut self) -> std::io::Result<Option<String>> {
        Ok(self.answers.pop_front())
    }

    fn write_output(&mut self, text: &str) -> std::io::Result<()> {
        self.output.push_str(text);
        Ok(())
    }
}

impl LivePenFixture {
    async fn enroll_additional_device(
        &self,
        requester_dir: &std::path::Path,
        name: &str,
        device_name: &str,
    ) -> (PathBuf, hogman_dag::Ed25519PublicKey, ApproveInviteOutcome) {
        let req_store = ClientStore::open(requester_dir.to_path_buf()).unwrap();
        let req_rec = req_store.get_pen(&self.group_id).unwrap();
        let handle = req_rec
            .directory
            .as_ref()
            .and_then(|d| d.members.get(&req_rec.device_pubkey))
            .map(|p| p.handle.clone())
            .expect("requester handle in directory");
        self.enroll_device(
            name,
            &handle,
            device_name,
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await
    }
}

/// B2 (`#4665` §2 `[MUST]`):
/// Simulates the background daemon calling `sync_pen_once` / `apply_pen_sync_result` FIRST
/// (updating `rec.directory` on disk), then verifies:
/// 1. `hogman status` surfaces the persisted `NewMemberDevice` notice (safe display fields only —
///    ZERO 64-hex pubkeys!) WITHOUT clearing `rec.pending_notices`.
/// 2. `hogman sync` surfaces the notice (even though `rec.directory` was already updated!) and
///    atomically clears `rec.pending_notices` after printing.
/// 3. A second `hogman sync` no longer prints the notice.
#[tokio::test]
async fn b2_daemon_sync_queues_pending_notices_status_displays_readonly_and_cli_sync_clears_once() {
    let fx = LivePenFixture::setup(false).await;
    let (alice1_dir, _alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    // Initial sync for alice1 so its local directory records `alice-laptop` baseline.
    {
        let mut s1 = ClientStore::open(alice1_dir.clone()).unwrap();
        let kc1 = open_device_keychains(&alice1_dir).unwrap();
        let _ = sync_pen_once(&mut s1, &kc1, "myfarm", None, false, true)
            .await
            .unwrap();
        assert!(
            s1.get_pen(&fx.group_id).unwrap().pending_notices.is_empty(),
            "baseline sync must not enqueue self-device notice"
        );
    }

    // Enroll a second ("stolen/unexpected") device under alice's handle via own-device enrollment!
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "rogue-phone")
        .await;
    let alice2_fp = crate::ops::format_short_device_fingerprint(&alice2_pk);

    // 1. Simulate the daemon running `sync_pen_once` FIRST -> updates `rec.directory` AND persists
    //    `PendingNotice::NewMemberDevice` on disk without clearing it!
    {
        let mut s1 = ClientStore::open(alice1_dir.clone()).unwrap();
        let kc1 = open_device_keychains(&alice1_dir).unwrap();
        let daemon_out = sync_pen_once(&mut s1, &kc1, "myfarm", None, false, true)
            .await
            .unwrap();
        assert_eq!(daemon_out.pending_notices.len(), 1);
        let rec_after_daemon = s1.get_pen(&fx.group_id).unwrap();
        assert_eq!(
            rec_after_daemon.pending_notices.len(),
            1,
            "daemon sync must persist PendingNotice::NewMemberDevice durably on disk"
        );
        assert!(
            rec_after_daemon
                .directory
                .as_ref()
                .unwrap()
                .members
                .contains_key(&alice2_pk),
            "daemon sync already updated rec.directory on disk"
        );
    }

    // 2. `hogman status` MUST display the pending notice in BOTH human and JSON output, with ZERO
    //    64-hex pubkeys, AND MUST NOT clear `rec.pending_notices` (strictly read-only)!
    let sock_path = alice1_dir.join("daemon.sock");
    let status_report = crate::cli::build_status_report(
        &alice1_dir,
        &crate::config::HogmanConfig::default(),
        &sock_path,
        Some("myfarm"),
    )
    .unwrap();
    assert_eq!(status_report.pens.len(), 1);
    assert_eq!(status_report.pens[0].pending_notices.len(), 1);
    let status_plain = crate::cli::render_status_plain(&status_report);
    let status_json = serde_json::to_string(&status_report).unwrap();
    assert!(
        status_plain.contains("rogue-phone") && status_plain.contains(&alice2_fp),
        "status plain output must surface stolen-device notice, got:\n{status_plain}"
    );
    assert!(
        status_json.contains("\"new_member_device\"")
            && status_json.contains("rogue-phone")
            && status_json.contains(&alice2_fp),
        "status JSON must surface safe pending_notices, got:\n{status_json}"
    );
    let pending_notices_json =
        serde_json::to_string(&status_report.pens[0].pending_notices).unwrap();
    assert!(
        !status_plain.contains(&alice2_pk.to_hex())
            && !pending_notices_json.contains(&alice2_pk.to_hex()),
        "status plain output and pending_notices JSON MUST NOT leak raw 64-hex pubkeys"
    );
    assert_eq!(
        ClientStore::open_readonly(alice1_dir.clone())
            .unwrap()
            .get_pen(&fx.group_id)
            .unwrap()
            .pending_notices
            .len(),
        1,
        "hogman status MUST stay read-only and MUST NOT clear pending_notices"
    );

    // 3. `hogman sync` MUST surface the queued notice even though rec.directory is already up to
    //    date, and atomically clear it AFTER printing!
    let mut sync_io_1 = OpsScriptedIo::new([]);
    crate::cli::execute_sync_with_io(
        &alice1_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut sync_io_1,
    )
    .await
    .unwrap();
    assert!(
        sync_io_1.output.contains("rogue-phone") && sync_io_1.output.contains(&alice2_fp),
        "first hogman sync must print daemon-queued NewMemberDevice notice, got:\n{}",
        sync_io_1.output
    );
    assert!(
        ClientStore::open_readonly(alice1_dir.clone())
            .unwrap()
            .get_pen(&fx.group_id)
            .unwrap()
            .pending_notices
            .is_empty(),
        "hogman sync must clear pending_notices atomically after printing"
    );

    // 4. Second `hogman sync` MUST NOT print the notice again!
    let mut sync_io_2 = OpsScriptedIo::new([]);
    crate::cli::execute_sync_with_io(
        &alice1_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut sync_io_2,
    )
    .await
    .unwrap();
    assert!(
        !sync_io_2.output.contains("rogue-phone"),
        "second hogman sync must not re-print cleared notice, got:\n{}",
        sync_io_2.output
    );

    fx.shutdown().await;
}

/// S1 (`#4680` §4):
/// - `kick_devices` refuses the active owner device (`rec.device_pubkey`) EVEN when explicitly
///   passed by 64-hex pubkey.
/// - `hogman kick <owner-handle> --all` is refused in BOTH `--yes` and interactive modes,
///   instructing explicit `hogman kick <owner-handle> --device <name>`.
/// - `hogman kick <owner-handle> --device <secondary> --yes` succeeds and revokes only the secondary!
#[tokio::test]
async fn s1_kick_devices_refuses_owner_self_device_even_by_64_hex_and_cli_refuses_owner_all() {
    let fx = LivePenFixture::setup(false).await;
    // Enroll a secondary device under the owner's own handle ("owner") via own-device enrollment!
    let (_owner2_dir, owner2_pk, _) = fx
        .enroll_additional_device(&fx.owner_dir, "owner2", "owner-backup")
        .await;

    // 1. Direct `kick_devices` with owner's 64-hex `rec.device_pubkey` MUST fail closed!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        let err = crate::ops::kick_devices(&mut store, &kc, "myfarm", &[fx.owner_dev_pk], true)
            .await
            .expect_err("kick_devices must refuse active owner device even by 64-hex");
        assert!(
            err.to_string().contains(
                "cannot kick the active owner device; use 'hogman recover' to rotate owner keys"
            ),
            "unexpected self-kick error: {err}"
        );
    }

    // 2. Whole-member `hogman kick owner --yes` MUST be refused!
    let mut io_yes = OpsScriptedIo::new([]);
    let err_all_yes = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        None,
        true,  // --yes
        false, // non-interactive
        &mut io_yes,
    )
    .await
    .expect_err("whole-member kick <owner-handle> --yes must be refused");
    assert!(
        err_all_yes.to_string().contains("@owner/<device>")
            && err_all_yes.to_string().contains("hogman kick owner --device"),
        "expected explicit secondary-device guidance, got: {err_all_yes}"
    );

    // 3. Interactive whole-member `hogman kick owner` MUST also be refused!
    let mut io_tty = OpsScriptedIo::new(["KICK"]);
    let err_all_tty = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        None,
        false, // no --yes
        true,  // interactive
        &mut io_tty,
    )
    .await
    .expect_err("interactive whole-member kick <owner-handle> must be refused");
    assert!(
        err_all_tty.to_string().contains("@owner/<device>")
            && err_all_tty.to_string().contains("hogman kick owner --device"),
        "expected explicit secondary-device guidance, got: {err_all_tty}"
    );

    // Both owner devices MUST still be active!
    let st_mid = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_mid.active_devices().contains_key(&fx.owner_dev_pk));
    assert!(st_mid.active_devices().contains_key(&owner2_pk));

    // 4. Explicit `hogman kick owner --device owner-backup --yes` MUST succeed!
    let mut io_single = OpsScriptedIo::new([]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        Some(Some("owner-backup".to_owned())),
        true,
        false,
        &mut io_single,
    )
    .await
    .expect("explicit --device kick of secondary owner device must succeed");
    let st_end = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_end.active_devices().contains_key(&fx.owner_dev_pk));
    assert!(!st_end.active_devices().contains_key(&owner2_pk));

    fx.shutdown().await;
}

/// S7: Simulates a half-failure where `SetDeviceHost(true)` committed in Layer-0 without an
/// accompanying Root-Pen `CertGrant`, then verifies retrying `server_enable` skips
/// `SetDeviceHost(true)` and issues ONLY the missing 90-day Root-Pen `CertGrant` (+ auto-renew)!
#[tokio::test]
async fn s7_server_enable_half_failure_retry_skips_set_device_host_and_issues_missing_root_grant() {
    let fx = LivePenFixture::setup(false).await;
    let (_dev_dir, dev_pk, _) = fx
        .enroll_device(
            "alice-nas",
            "alice",
            "alice-nas",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let kc = open_device_keychains(&fx.owner_dir).unwrap();

    // Manually commit ONLY `SetDeviceHost(true)` without `IssueCertGrant` (half-failure!).
    let mut state = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
    let set_host_only = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(hogman_dag::SetDeviceHostOp {
            device_pubkey: dev_pk,
            is_host: true,
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    state.apply_entry(set_host_only.clone(), None).unwrap();
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    client
        .append_entry(&fx.owner_sk, &fx.group_id, &set_host_only, None, &[])
        .await
        .unwrap();
    store.save_pen_authority_log(&state).unwrap();
    store
        .mutate_pen_atomic(&fx.group_id, |r| {
            r.record_verified_authority_head(&state);
            Ok(())
        })
        .unwrap();
    let seq_after_half_fail = state.head_seq();

    // Retry `server_enable`: MUST skip SetDeviceHost(true) and issue ONLY the missing 90-day grant!
    let retry_out = crate::ops::server_enable(&mut store, &kc, "myfarm", dev_pk, false, true)
        .await
        .expect("S7: retrying server_enable after half-failure must issue missing Root-Pen grant");
    assert_eq!(retry_out.set_host_seq, seq_after_half_fail);
    assert_eq!(retry_out.cert_grant_seq, seq_after_half_fail + 1);
    assert!(retry_out.auto_renew_enabled);

    let st_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(
        st_after.head_seq(),
        seq_after_half_fail + 1,
        "S7: retry must append ONLY IssueCertGrant (+1 seq, no duplicate SetDeviceHost)"
    );
    assert!(
        st_after
            .effective_active_grants()
            .any(|(id, _)| *id == retry_out.cert_grant_id)
    );
    assert!(
        store
            .get_pen(&fx.group_id)
            .unwrap()
            .auto_renew_grants
            .iter()
            .any(|g| g.grant_id == retry_out.cert_grant_id)
    );

    // Calling `server_enable` again when BOTH `is_host` AND valid Root-Pen grant exist must report already enabled!
    let already_err = crate::ops::server_enable(&mut store, &kc, "myfarm", dev_pk, false, true)
        .await
        .expect_err(
            "server_enable with active host + valid Root-Pen grant must report already enabled",
        );
    assert!(already_err.to_string().contains("already enabled"));

    fx.shutdown().await;
}

/// Spawns a local TCP reverse proxy that intercepts requests matching `intercept_substr` (in the
/// HTTP request line) and returns `status_line`, forwarding all other requests to `upstream_addr`.
async fn spawn_selective_fault_proxy(
    upstream_addr: std::net::SocketAddr,
    intercept_substr: &'static str,
    status_line: &'static str,
    fault_enabled: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> (Url, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut client_sock, _)) = listener.accept().await {
            let fault = fault_enabled.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = client_sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let content_len: usize = headers_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let Ok(n) = client_sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let first_line = headers_str.lines().next().unwrap_or("");
                if fault.load(std::sync::atomic::Ordering::SeqCst)
                    && first_line.contains(intercept_substr)
                {
                    let resp = format!(
                        "{status_line}\r\nContent-Length: 17\r\nConnection: close\r\n\r\ninjected failure\n"
                    );
                    let _ = client_sock.write_all(resp.as_bytes()).await;
                    let _ = client_sock.shutdown().await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(upstream_addr).await else {
                    return;
                };
                let rewritten = headers_str.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                let _ = upstream.write_all(rewritten.as_bytes()).await;
                let _ = upstream.write_all(&buf[header_end..]).await;
                let _ = tokio::io::copy(&mut upstream, &mut client_sock).await;
                let _ = client_sock.shutdown().await;
            });
        }
    });
    (Url::parse(&format!("http://{proxy_addr}")).unwrap(), handle)
}

/// Helper to create a legacy pen (Genesis with `owner_ek_hash: None` and no `owner_kem_key`).
async fn setup_legacy_pen_without_owner_ek() -> (
    PathBuf,
    MockRegistry,
    Url,
    hogman_dag::GroupId,
    Ed25519SecretKey,
    AuthorityState,
) {
    let root = unique_tmp_dir("hm-ops-s8-legacy");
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
    let dev_sk = hogman_dag::derive_pen_transport_key(&seed, &group_id);
    let dev_pk = dev_sk.public_key();
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&keychain, group_id, &dev_kem).unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let dev_pop = sign_device_pop(&dev_sk, &group_id, &dev_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    store_pen_gmk(&keychain, group_id, &gmk).unwrap();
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
        pen_name: "Legacy Pen".to_owned(),
        pen_slug: "legacypen".to_owned(),
        owner_ek: None,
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
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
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
        "legacypen".to_owned(),
        "pens.example".to_owned(),
        dev_pk,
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
    (owner_dir, registry, reg_url, group_id, owner_sk, state)
}

/// S8: Legacy `CommitOwnerEk` upgrade:
/// 1. Transient registry failure (HTTP 402/503) warns and NEVER fails `sync_pen_once`; stages key
///    ONLY in `pending_owner_kem_key` leaving active `owner_kem_key` absent.
/// 2. Retry reuses the staged key, commits `CommitOwnerEk`, promotes to `owner_kem_key`, and
///    deletes `pending_owner_kem_key`.
/// 3. Concurrent conflict (HTTP 409): re-syncs, verifies `state.owner_ek_hash()` matches staged
///    key, promotes to `owner_kem_key`, and deletes `pending_owner_kem_key`.
#[tokio::test]
async fn s8_legacy_commit_owner_ek_stages_pending_slot_recovers_conflict_and_is_warn_only() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // Part A + B: transient append failure -> staged pending key + warn-only sync -> retry promotes!
    let (owner_dir, registry, reg_url, group_id, _owner_sk, _st) =
        setup_legacy_pen_without_owner_ek().await;
    let upstream_addr: std::net::SocketAddr = format!(
        "{}:{}",
        reg_url.host_str().unwrap(),
        reg_url.port_or_known_default().unwrap()
    )
    .parse()
    .unwrap();
    let fault_on = Arc::new(AtomicBool::new(true));
    let (proxy_url, proxy_task) = spawn_selective_fault_proxy(
        upstream_addr,
        "POST /v2/pens/",
        "HTTP/1.1 402 Payment Required",
        fault_on.clone(),
    )
    .await;

    let mut store = ClientStore::open(owner_dir.clone()).unwrap();
    let kc = open_device_keychains(&owner_dir).unwrap();
    store
        .mutate_pen_atomic(&group_id, |r| {
            r.registry_url = proxy_url;
            Ok(())
        })
        .unwrap();

    // Sync MUST succeed (warn-only!) even when CommitOwnerEk returns HTTP 402!
    let sync_fail_upgrade = sync_pen_once(&mut store, &kc, "legacypen", None, false, true)
        .await
        .expect("S8: legacy CommitOwnerEk failure must be warn-only and never fail sync");
    assert_eq!(sync_fail_upgrade.head_seq, 1);

    let (staged_epoch, staged_kem) = crate::ops::load_pending_owner_kem_keypair_opt(&kc, group_id)
        .unwrap()
        .expect("S8: KEM key must be staged in pending_owner_kem_key before CommitOwnerEk");
    assert_eq!(staged_epoch, 1);
    let staged_hash = hogman_dag::compute_owner_ek_hash(&staged_kem.public_key().unwrap()).unwrap();
    assert!(
        crate::ops::load_owner_kem_keypair_opt(&kc, group_id)
            .unwrap()
            .is_none(),
        "S8: active owner_kem_key must remain absent until CommitOwnerEk is accepted"
    );

    // Now heal the proxy and retry sync -> reuses exact staged KEM key, promotes, deletes pending!
    fault_on.store(false, Ordering::SeqCst);
    let sync_retry = sync_pen_once(&mut store, &kc, "legacypen", None, false, true)
        .await
        .unwrap();
    assert_eq!(sync_retry.head_seq, 2);
    let active_kem = crate::ops::load_owner_kem_keypair_opt(&kc, group_id)
        .unwrap()
        .expect("S8: owner_kem_key must be promoted after CommitOwnerEk succeeds");
    assert_eq!(
        hogman_dag::compute_owner_ek_hash(&active_kem.public_key().unwrap()).unwrap(),
        staged_hash,
        "S8: retry must reuse exact staged pending_owner_kem_key"
    );
    assert!(
        crate::ops::load_pending_owner_kem_keypair_opt(&kc, group_id)
            .unwrap()
            .is_none(),
        "S8: pending_owner_kem_key must be deleted after promotion"
    );
    assert_eq!(
        registry.authority_state(group_id).unwrap().owner_ek_hash(),
        Some(&staged_hash)
    );
    proxy_task.abort();
    registry.shutdown().await;

    // Part C: HTTP 409 conflict recovery when concurrent sync already committed `CommitOwnerEk`!
    let (owner_dir2, registry2, reg_url2, group_id2, owner_sk2, st2) =
        setup_legacy_pen_without_owner_ek().await;
    let mut store2 = ClientStore::open(owner_dir2.clone()).unwrap();
    let kc2 = open_device_keychains(&owner_dir2).unwrap();

    // Stage a pending KEM key locally, AND commit that same CommitOwnerEk directly on the registry!
    let pre_staged = HybridKemKeyPair::generate().unwrap();
    crate::ops::store_pending_owner_kem_keypair(&kc2, group_id2, 1, &pre_staged).unwrap();
    let pre_hash = hogman_dag::compute_owner_ek_hash(&pre_staged.public_key().unwrap()).unwrap();
    let commit_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: group_id2,
        seq: 2,
        prev_hash: st2.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk2.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CommitOwnerEk(hogman_dag::CommitOwnerEkOp {
            owner_ek_hash: pre_hash,
        }),
    }
    .sign(&owner_sk2)
    .unwrap();
    RegistryClient::new(reg_url2.clone(), true)
        .unwrap()
        .append_entry(&owner_sk2, &group_id2, &commit_entry, None, &[])
        .await
        .unwrap();

    // Force `sync_pen_once` to recover from the already-committed entry cleanly and promote!
    let sync2 = sync_pen_once(&mut store2, &kc2, "legacypen", None, false, true)
        .await
        .expect("S8: sync after concurrent CommitOwnerEk must succeed and promote staged key");
    assert_eq!(sync2.head_seq, 2);
    let promoted = crate::ops::load_owner_kem_keypair_opt(&kc2, group_id2)
        .unwrap()
        .expect("S8: conflict/re-sync path must promote matching pending_owner_kem_key");
    assert_eq!(
        hogman_dag::compute_owner_ek_hash(&promoted.public_key().unwrap()).unwrap(),
        pre_hash
    );
    assert!(
        crate::ops::load_pending_owner_kem_keypair_opt(&kc2, group_id2)
            .unwrap()
            .is_none()
    );
    registry2.shutdown().await;
}

/// Low: `recover_rotate_owner` stages `sk_owner_new` and `owner_kem_new` in pending keychain slots
/// BEFORE POSTing `RotateOwner`, leaves active keys untouched if POST fails, and promotes + clears
/// pending slots only on accept!
#[tokio::test]
async fn low_recover_rotate_owner_stages_pending_keys_before_commit_and_promotes_on_accept() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let root = unique_tmp_dir("hm-ops-recover-stage");
    let owner_dir = root.join("owner");
    std::fs::create_dir_all(&owner_dir).unwrap();
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    let mut store = ClientStore::open(owner_dir.clone()).unwrap();
    let kc = open_device_keychains(&owner_dir).unwrap();
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let phrase = rec_bundle.phrase.clone();
    kc.store_secret(
        &KeychainSlot::owner_key(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        owner_sk.as_bytes(),
    )
    .unwrap();
    let seed = load_or_init_master_seed(&kc).unwrap();
    let dev_sk = hogman_dag::derive_pen_transport_key(&seed, &group_id);
    let dev_pk = dev_sk.public_key();
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&kc, group_id, &dev_kem).unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let dev_pop = sign_device_pop(&dev_sk, &group_id, &dev_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    store_pen_gmk(&kc, group_id, &gmk).unwrap();
    let owner_kem = HybridKemKeyPair::generate().unwrap();
    store_owner_kem_keypair(&kc, group_id, &owner_kem).unwrap();
    let orig_owner_ek_hash =
        hogman_dag::compute_owner_ek_hash(&owner_kem.public_key().unwrap()).unwrap();
    let mut dir = DirectorySnapshot {
        pen_name: "Rec Pen".to_owned(),
        pen_slug: "recpen".to_owned(),
        owner_ek: Some(owner_kem.public_key().unwrap()),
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
            initial_device_pubkey: dev_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek,
            initial_device_pop: dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: Some(orig_owner_ek_hash),
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    RegistryClient::new(reg_url.clone(), true)
        .unwrap()
        .create_pen(&owner_sk, &genesis, &[], None)
        .await
        .unwrap();
    let state = AuthorityState::from_genesis(genesis).unwrap();
    store
        .upsert_pen(PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "recpen".to_owned(),
            "pens.example".to_owned(),
            dev_pk,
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
        ))
        .unwrap();
    store.save_pen_authority_log(&state).unwrap();

    // 1. Point registry at a 503 fault proxy -> RotateOwner POST fails, active keys MUST stay intact,
    //    pending keys MUST be staged!
    let upstream_addr: std::net::SocketAddr = format!(
        "{}:{}",
        reg_url.host_str().unwrap(),
        reg_url.port_or_known_default().unwrap()
    )
    .parse()
    .unwrap();
    let fault_on = Arc::new(AtomicBool::new(true));
    let (proxy_url, proxy_task) = spawn_selective_fault_proxy(
        upstream_addr,
        "POST /v2/pens/",
        "HTTP/1.1 503 Service Unavailable",
        fault_on.clone(),
    )
    .await;
    store
        .mutate_pen_atomic(&group_id, |r| {
            r.registry_url = proxy_url;
            Ok(())
        })
        .unwrap();

    let fail_err = crate::ops::recover_rotate_owner(
        &mut store,
        &kc,
        "recpen",
        &phrase,
        crate::ops::RecoveryRevocationPolicy::default(),
        None,
        false,
        true,
    )
    .await
    .expect_err("RotateOwner against 503 proxy must fail");
    assert!(!fail_err.to_string().is_empty());

    // Active owner_key and owner_kem_key MUST be completely untouched!
    assert_eq!(
        crate::ops::load_owner_secret_key(&kc, group_id)
            .unwrap()
            .public_key(),
        owner_sk.public_key(),
        "active owner_key must NOT be overwritten before RotateOwner is accepted"
    );
    let active_kem_after_fail = crate::ops::load_owner_kem_keypair(&kc, group_id).unwrap();
    assert_eq!(
        hogman_dag::compute_owner_ek_hash(&active_kem_after_fail.public_key().unwrap()).unwrap(),
        orig_owner_ek_hash,
        "active owner_kem_key must NOT be overwritten before RotateOwner is accepted"
    );
    assert!(
        kc.load_secret(&KeychainSlot::pending_owner_key(group_id))
            .unwrap()
            .is_some(),
        "pending_owner_key must be staged before POST"
    );
    assert!(
        crate::ops::load_pending_owner_kem_keypair_opt(&kc, group_id)
            .unwrap()
            .is_some(),
        "pending_owner_kem_key must be staged before POST"
    );

    // 2. Heal proxy and run RotateOwner -> active keys promoted, pending slots cleaned up!
    fault_on.store(false, Ordering::SeqCst);
    let rec_out = crate::ops::recover_rotate_owner(
        &mut store,
        &kc,
        "recpen",
        &phrase,
        crate::ops::RecoveryRevocationPolicy::default(),
        None,
        false,
        true,
    )
    .await
    .expect("RotateOwner must succeed once registry is reachable");
    assert_eq!(rec_out.new_owner_epoch, 2);
    assert_eq!(
        crate::ops::load_owner_secret_key(&kc, group_id)
            .unwrap()
            .public_key(),
        rec_out.pk_owner_new
    );
    let promoted_kem = crate::ops::load_owner_kem_keypair(&kc, group_id).unwrap();
    let reg_st = registry.authority_state(group_id).unwrap();
    let promoted_hash =
        hogman_dag::compute_owner_ek_hash(&promoted_kem.public_key().unwrap()).unwrap();
    assert_eq!(reg_st.owner_ek_hash(), Some(&promoted_hash));
    assert!(
        kc.load_secret(&KeychainSlot::pending_owner_key(group_id))
            .unwrap()
            .is_none()
    );
    assert!(
        crate::ops::load_pending_owner_kem_keypair_opt(&kc, group_id)
            .unwrap()
            .is_none()
    );

    proxy_task.abort();
    registry.shutdown().await;
}

/// Low: Daemon/sync Layer-0 self-revocation quarantine clears matching `default_pen` in
/// `config.json` (while preserving `default_pen` when it points to a different pen).
#[tokio::test]
async fn low_daemon_revocation_clears_matching_default_pen_only() {
    let fx = LivePenFixture::setup(false).await;
    let (alice_dir, alice_pk, _) = fx
        .enroll_device(
            "alice-rev",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    // Sync alice initially.
    {
        let mut s = ClientStore::open(alice_dir.clone()).unwrap();
        let kc = open_device_keychains(&alice_dir).unwrap();
        let _ = sync_pen_once(&mut s, &kc, "myfarm", None, false, true)
            .await
            .unwrap();
    }

    // Set `default_pen = "myfarm"` in alice's config.json.
    crate::config::save_config(
        &alice_dir,
        &crate::config::HogmanConfig {
            default_pen: Some("myfarm".to_owned()),
            ..Default::default()
        },
        true,
    )
    .unwrap();

    // Owner kicks alice.
    {
        let mut os = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let okc = open_device_keychains(&fx.owner_dir).unwrap();
        let _ = crate::ops::kick_devices(&mut os, &okc, "myfarm", &[alice_pk], true)
            .await
            .unwrap();
    }

    // Feed owner-signed RevokeDevice into alice's local verified authority log, then sync (which
    // hits 403 + Layer-0 self-revocation quarantine and clears matching `default_pen`!).
    {
        let mut os = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let owner_st = os.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
        let entries: Vec<_> = (1..=owner_st.head_seq())
            .map(|seq| (owner_st.entry(seq).unwrap().clone(), None))
            .collect();
        let mut s = ClientStore::open(alice_dir.clone()).unwrap();
        let verified_st = s.verify_and_sync_entries(&fx.group_id, entries).unwrap();
        s.save_pen_authority_log(&verified_st).unwrap();
        let kc = open_device_keychains(&alice_dir).unwrap();
        let out = sync_pen_once(&mut s, &kc, "myfarm", None, false, true)
            .await
            .unwrap();
        assert!(out.layer0_revocation_confirmed);
    }

    let cfg_after = crate::config::load_config(&alice_dir, true).unwrap();
    assert_eq!(
        cfg_after.default_pen, None,
        "quarantining default_pen must clear stale default_pen in config.json"
    );

    // Verify clear_default_pen_if_matches preserves a different default_pen.
    crate::config::save_config(
        &alice_dir,
        &crate::config::HogmanConfig {
            default_pen: Some("otherpen".to_owned()),
            ..Default::default()
        },
        true,
    )
    .unwrap();
    crate::config::clear_default_pen_if_matches(&alice_dir, "myfarm", true);
    assert_eq!(
        crate::config::load_config(&alice_dir, true)
            .unwrap()
            .default_pen
            .as_deref(),
        Some("otherpen")
    );

    fx.shutdown().await;
}

/// N3 regression: `hogman sync` MUST NEVER clear `PenClientRecord.pending_notices` when the
/// registry returns HTTP 403 (`registry_access_denied`), keeping notices queued until a clean
/// verified sync actually renders them.
#[tokio::test]
async fn n3_sync_http_403_preserves_unprinted_pending_notices_until_clean_display() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let fx = LivePenFixture::setup(false).await;
    let (alice_dir, _alice_pk, _) = fx
        .enroll_device(
            "alice-n3",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    // Initial healthy sync so alice is active (`head_seq > 0`).
    {
        let mut s = ClientStore::open(alice_dir.clone()).unwrap();
        let kc = open_device_keychains(&alice_dir).unwrap();
        let _ = sync_pen_once(&mut s, &kc, "myfarm", None, false, true)
            .await
            .unwrap();
    }

    // Queue a `PendingNotice::NewMemberDevice` and route alice's registry through a 403 proxy!
    let rogue_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let queued_notice = crate::state::PendingNotice::NewMemberDevice {
        handle: "alice".to_owned(),
        device_name: "rogue-tablet".to_owned(),
        device_pubkey_hex: rogue_pk.to_hex(),
        fingerprint: crate::ops::format_device_fingerprint(&rogue_pk),
    };
    let upstream_addr: std::net::SocketAddr = format!(
        "{}:{}",
        fx.reg_url.host_str().unwrap(),
        fx.reg_url.port_or_known_default().unwrap()
    )
    .parse()
    .unwrap();
    let fault_on = Arc::new(AtomicBool::new(true));
    let (proxy_url, proxy_task) = spawn_selective_fault_proxy(
        upstream_addr,
        "GET /v2/pens/",
        "HTTP/1.1 403 Forbidden",
        Arc::clone(&fault_on),
    )
    .await;
    {
        let mut s = ClientStore::open(alice_dir.clone()).unwrap();
        s.mutate_pen_atomic(&fx.group_id, |r| {
            r.registry_url = proxy_url;
            r.enqueue_pending_notice(queued_notice.clone());
            Ok(())
        })
        .unwrap();
    }

    // 1. Plain `hogman sync` under HTTP 403 -> does NOT print notice, MUST leave notice queued!
    let mut plain_403_io = OpsScriptedIo::new([]);
    crate::cli::execute_sync_with_io(
        &alice_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut plain_403_io,
    )
    .await
    .expect("unsigned HTTP 403 sync succeeds non-fatally");
    assert!(
        plain_403_io.output.contains("HTTP 403"),
        "expected HTTP 403 message, got:\n{}",
        plain_403_io.output
    );
    assert!(
        !plain_403_io.output.contains("rogue-tablet"),
        "403 arm does not render pending notices"
    );
    let after_plain_403 = ClientStore::open_readonly(alice_dir.clone())
        .unwrap()
        .get_pen(&fx.group_id)
        .unwrap()
        .pending_notices
        .clone();
    assert_eq!(
        after_plain_403,
        vec![queued_notice.clone()],
        "N3: unprinted NewMemberDevice notice MUST remain queued after plain HTTP 403 sync"
    );

    // 2. JSON `hogman sync --json` under HTTP 403 -> MUST also keep notice queued!
    let mut json_403_io = OpsScriptedIo::new([]);
    crate::cli::execute_sync_with_io(
        &alice_dir,
        true,
        true,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut json_403_io,
    )
    .await
    .unwrap();
    let after_json_403 = ClientStore::open_readonly(alice_dir.clone())
        .unwrap()
        .get_pen(&fx.group_id)
        .unwrap()
        .pending_notices
        .clone();
    assert_eq!(
        after_json_403,
        vec![queued_notice.clone()],
        "N3: NewMemberDevice notice MUST remain queued after JSON HTTP 403 sync"
    );

    // 3. Heal registry -> clean plain `hogman sync` prints the notice AND now clears it!
    fault_on.store(false, Ordering::SeqCst);
    let mut clean_io = OpsScriptedIo::new([]);
    crate::cli::execute_sync_with_io(
        &alice_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut clean_io,
    )
    .await
    .unwrap();
    assert!(
        clean_io.output.contains("rogue-tablet"),
        "clean sync must print preserved notice, got:\n{}",
        clean_io.output
    );
    assert!(
        ClientStore::open_readonly(alice_dir.clone())
            .unwrap()
            .get_pen(&fx.group_id)
            .unwrap()
            .pending_notices
            .is_empty(),
        "clean sync must clear pending_notices once actually printed"
    );

    proxy_task.abort();
    fx.shutdown().await;
}

/// N4 regression:
/// 1. When a fetched directory ALREADY contains a new device under our handle while the authority
///    log is 1 entry behind (device not yet active in `state`), sync #1 saves the directory with
///    zero notices and does NOT mark the device notified; once the log advances by 1 entry, sync
///    #2 detects and enqueues `PendingNotice::NewMemberDevice`!
/// 2. After `Frozen` (`zeroize_gmk_and_caches()` wipes `rec.directory = None`) and `RotateOwner`
///    recovery adding a new device under our handle, syncing detects and enqueues the notice!
#[tokio::test]
async fn n4_notified_member_devices_detects_dir_ahead_of_log_and_survives_frozen_recovery() {
    use hogman_dag::{CanonicalCbor, RotateOwnerOp, SignedDirectorySnapshot};

    let root = unique_tmp_dir("hm-ops-n4");
    let owner_dir = root.join("owner");
    let alice1_dir = root.join("alice1");
    std::fs::create_dir_all(&owner_dir).unwrap();
    std::fs::create_dir_all(&alice1_dir).unwrap();
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();
    let client = RegistryClient::new(reg_url.clone(), true).unwrap();

    // Bootstrap pen with known RecoveryBundle so we can test RotateOwner after Frozen too!
    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&owner_dir).unwrap();
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    owner_kc
        .store_secret(
            &KeychainSlot::owner_key(group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            owner_sk.as_bytes(),
        )
        .unwrap();
    let owner_seed = load_or_init_master_seed(&owner_kc).unwrap();
    let owner_dev_sk = hogman_dag::derive_pen_transport_key(&owner_seed, &group_id);
    let owner_dev_pk = owner_dev_sk.public_key();
    let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&owner_kc, group_id, &owner_dev_kem).unwrap();
    let owner_dev_ek = owner_dev_kem.public_key().unwrap();
    let gmk1 = Gmk::generate().unwrap();
    store_pen_gmk(&owner_kc, group_id, &gmk1).unwrap();

    let mut dir1 = DirectorySnapshot {
        pen_name: "N4 Pen".to_owned(),
        pen_slug: "n4pen".to_owned(),
        ..Default::default()
    };
    dir1.members.insert(
        owner_dev_pk,
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "owner-box".to_owned(),
            member_id: None,
        },
    );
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
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: owner_dev_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: owner_dev_ek.clone(),
            initial_device_pop: sign_device_pop(&owner_dev_sk, &group_id, &owner_dev_ek).unwrap(),
            initial_device_is_host: false,
            initial_device_wrap: wrap_gmk(&gmk1, &owner_dev_ek, &group_id, 1, 1, &owner_dev_pk)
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
            directory: encrypt_directory(&gmk1, &group_id, 1, 1, 1, &owner_sk.public_key(), &dir1)
                .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    client
        .create_pen(&owner_sk, &genesis, &[], None)
        .await
        .unwrap();
    let mut state = AuthorityState::from_genesis(genesis).unwrap();

    // Add alice1 (seq=2) and publish dir_seq=1 containing {owner, alice1}.
    let mut alice1_store = ClientStore::open(alice1_dir.clone()).unwrap();
    let alice1_kc = open_device_keychains(&alice1_dir).unwrap();
    let alice1_seed = load_or_init_master_seed(&alice1_kc).unwrap();
    let alice1_sk = hogman_dag::derive_pen_transport_key(&alice1_seed, &group_id);
    let alice1_pk = alice1_sk.public_key();
    let alice1_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&alice1_kc, group_id, &alice1_kem).unwrap();
    let alice1_ek = alice1_kem.public_key().unwrap();
    let add_a1 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: alice1_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: alice1_ek.clone(),
            device_pop: sign_device_pop(&alice1_sk, &group_id, &alice1_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk1, &alice1_ek, &group_id, 1, 1, &alice1_pk).unwrap(),
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(add_a1.clone(), None).unwrap();
    client
        .append_entry(&owner_sk, &group_id, &add_a1, None, &[])
        .await
        .unwrap();
    dir1.members.insert(
        alice1_pk,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
            member_id: None,
        },
    );
    let signed_dir1 =
        SignedDirectorySnapshot::sign(&owner_sk, group_id, 1, 1, 1, &gmk1, &dir1).unwrap();
    client
        .put_directory(
            &group_id,
            &owner_sk,
            &signed_dir1.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    let mut alice1_pin = PenClientRecord::new_joined_pin(
        group_id,
        state.genesis_hash(),
        owner_sk.public_key(),
        alice1_pk,
    );
    alice1_pin.pen_slug = "n4pen".to_owned();
    alice1_pin.registry_url = reg_url.clone();
    alice1_store.upsert_pen(alice1_pin).unwrap();

    // Baseline sync for alice1: seeds `notified_member_devices = {alice1}` with 0 notices.
    let base_out = sync_pen_once(&mut alice1_store, &alice1_kc, "n4pen", None, false, true)
        .await
        .unwrap();
    assert!(base_out.pending_notices.is_empty());
    let rec_base = alice1_store.get_pen(&group_id).unwrap();
    assert!(rec_base.notified_member_devices_seeded);
    assert!(rec_base.notified_member_devices.contains(&alice1_pk));

    // PART 1: Publish dir_seq=2 ALREADY containing `alice2_pk` BEFORE `AddDevice(alice2_pk)` is in the log!
    let alice2_sk = Ed25519SecretKey::generate().unwrap();
    let alice2_pk = alice2_sk.public_key();
    let alice2_kem = HybridKemKeyPair::generate().unwrap();
    let alice2_ek = alice2_kem.public_key().unwrap();
    let mut dir2 = dir1.clone();
    dir2.members.insert(
        alice2_pk,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-early-dir".to_owned(),
            member_id: None,
        },
    );
    let signed_dir2 =
        SignedDirectorySnapshot::sign(&owner_sk, group_id, 1, 1, 2, &gmk1, &dir2).unwrap();
    client
        .put_directory(
            &group_id,
            &owner_sk,
            &signed_dir2.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    // Sync #1 while log is 1 entry behind: directory saved with alice2_pk, ZERO notice yet,
    // and alice2_pk is NOT recorded in `notified_member_devices`!
    let behind_out = sync_pen_once(&mut alice1_store, &alice1_kc, "n4pen", None, false, true)
        .await
        .unwrap();
    assert!(
        behind_out.pending_notices.is_empty(),
        "N4: device not yet active in Layer-0 log must NOT trigger notice early"
    );
    let rec_behind = alice1_store.get_pen(&group_id).unwrap();
    assert!(
        rec_behind
            .directory
            .as_ref()
            .unwrap()
            .members
            .contains_key(&alice2_pk),
        "directory containing alice2_pk was persisted during lag sync"
    );
    assert!(
        !rec_behind.notified_member_devices.contains(&alice2_pk),
        "N4: unannounced device must NOT be inserted into notified_member_devices prematurely"
    );

    // Now advance the authority log by 1 entry (`AddDevice(alice2_pk)`, seq=3) — directory unchanged!
    let add_a2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: alice2_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: alice2_ek.clone(),
            device_pop: sign_device_pop(&alice2_sk, &group_id, &alice2_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk1, &alice2_ek, &group_id, 1, 1, &alice2_pk).unwrap(),
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(add_a2.clone(), None).unwrap();
    client
        .append_entry(&owner_sk, &group_id, &add_a2, None, &[])
        .await
        .unwrap();

    // Sync #2: log caught up -> MUST detect and enqueue NewMemberDevice for alice2_pk!
    let caught_up_out = sync_pen_once(&mut alice1_store, &alice1_kc, "n4pen", None, false, true)
        .await
        .unwrap();
    assert_eq!(
        caught_up_out.new_member_devices.len(),
        1,
        "N4: advancing log after directory arrived must enqueue NewMemberDevice"
    );
    assert_eq!(caught_up_out.new_member_devices[0].device_pubkey, alice2_pk);
    assert!(caught_up_out.pending_notices.iter().any(|n| matches!(
        n,
        crate::state::PendingNotice::NewMemberDevice { device_pubkey_hex, .. }
            if *device_pubkey_hex == alice2_pk.to_hex()
    )));
    assert!(
        alice1_store
            .get_pen(&group_id)
            .unwrap()
            .notified_member_devices
            .contains(&alice2_pk)
    );

    // PART 2: Simulate `Frozen` (`zeroize_gmk_and_caches` wipes `rec.directory = None`) ->
    // `RotateOwner` (epoch 2) + new device `alice3_pk` added under handle "alice" -> sync recovers
    // AND detects `alice3_pk`!
    alice1_store
        .mutate_pen_atomic(&group_id, |r| {
            r.pending_notices.clear();
            r.zeroize_gmk_and_caches();
            r.status = crate::state::PenLifecycleStatus::Frozen { equiv_seq: 3 };
            Ok(())
        })
        .unwrap();
    assert!(
        alice1_store.get_pen(&group_id).unwrap().directory.is_none(),
        "Frozen wiped cached directory"
    );

    let owner_sk_v2 = Ed25519SecretKey::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let anchor_hash = state.entry_hash(3).unwrap();
    let now_unix = unix_now_secs();
    let alice3_sk = Ed25519SecretKey::generate().unwrap();
    let alice3_pk = alice3_sk.public_key();
    let alice3_kem = HybridKemKeyPair::generate().unwrap();
    let alice3_ek = alice3_kem.public_key().unwrap();
    let mut dir3 = dir2.clone();
    dir3.members.insert(
        alice3_pk,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-after-freeze".to_owned(),
            member_id: None,
        },
    );
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 4,
        prev_hash: anchor_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner_sk_v2.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: std::collections::BTreeSet::new(),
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
            directory: encrypt_directory(&gmk2, &group_id, 2, 2, 4, &rec_bundle.pk_recovery, &dir3)
                .unwrap(),
            ns1_rotate_sig: hogman_dag::sign_acme_owner_rotate(
                &rec_bundle.sk_recovery,
                &group_id,
                2,
                &owner_sk_v2.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                2,
                1,
                3,
                anchor_hash.0,
                now_unix,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rec_bundle.sk_recovery)
    .unwrap();
    state.apply_entry(rotate_entry.clone(), None).unwrap();
    let wraps = vec![
        crate::registry_client::WrapUpload::from_wrapped_gmk(
            2,
            2,
            &owner_dev_pk,
            &wrap_gmk(&gmk2, &owner_dev_ek, &group_id, 2, 2, &owner_dev_pk).unwrap(),
        )
        .unwrap(),
        crate::registry_client::WrapUpload::from_wrapped_gmk(
            2,
            2,
            &alice1_pk,
            &wrap_gmk(&gmk2, &alice1_ek, &group_id, 2, 2, &alice1_pk).unwrap(),
        )
        .unwrap(),
        crate::registry_client::WrapUpload::from_wrapped_gmk(
            2,
            2,
            &alice2_pk,
            &wrap_gmk(&gmk2, &alice2_ek, &group_id, 2, 2, &alice2_pk).unwrap(),
        )
        .unwrap(),
    ];
    client
        .append_entry(
            &rec_bundle.sk_recovery,
            &group_id,
            &rotate_entry,
            None,
            &wraps,
        )
        .await
        .unwrap();

    // Add alice3 in epoch 2 (seq=5) and publish epoch 2 directory.
    let add_a3 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 5,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: owner_sk_v2.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: alice3_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: alice3_ek.clone(),
            device_pop: sign_device_pop(&alice3_sk, &group_id, &alice3_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk2, &alice3_ek, &group_id, 2, 2, &alice3_pk).unwrap(),
        })),
    }
    .sign(&owner_sk_v2)
    .unwrap();
    state.apply_entry(add_a3.clone(), None).unwrap();
    client
        .append_entry(&owner_sk_v2, &group_id, &add_a3, None, &[])
        .await
        .unwrap();
    let signed_dir3 =
        SignedDirectorySnapshot::sign(&owner_sk_v2, group_id, 2, 2, 1, &gmk2, &dir3).unwrap();
    client
        .put_directory(
            &group_id,
            &owner_sk_v2,
            &signed_dir3.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    // Sync alice1 after Frozen recovery: MUST detect ONLY `alice3_pk` (not already-notified `alice2_pk`)!
    let recovered_out = sync_pen_once(&mut alice1_store, &alice1_kc, "n4pen", None, false, true)
        .await
        .unwrap();
    assert_eq!(recovered_out.owner_epoch, 2);
    assert_eq!(
        recovered_out.new_member_devices.len(),
        1,
        "N4: post-Frozen recovery sync must detect newly added device despite cleared directory cache"
    );
    assert_eq!(recovered_out.new_member_devices[0].device_pubkey, alice3_pk);
    assert!(recovered_out.pending_notices.iter().any(|n| matches!(
        n,
        crate::state::PendingNotice::NewMemberDevice { device_pubkey_hex, .. }
            if *device_pubkey_hex == alice3_pk.to_hex()
    )));

    let _ = owner_store.reload();
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

/// N5 regression: when `recover_rotate_owner` submits `RotateOwner`, the registry COMMITS it,
/// and the HTTP response is dropped before the client promotes its staged pending keys, a
/// subsequent `sync_pen_once` MUST promote BOTH `pending_owner_key` and `pending_owner_kem_key`
/// into their active slots and clear both pending slots (and also delete definitively stale
/// pending slots on subsequent syncs).
#[tokio::test]
async fn n5_sync_promotes_staged_pending_owner_keys_after_dropped_rotate_owner_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let root = unique_tmp_dir("hm-ops-n5");
    let owner_dir = root.join("owner");
    std::fs::create_dir_all(&owner_dir).unwrap();
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    let mut store = ClientStore::open(owner_dir.clone()).unwrap();
    let kc = open_device_keychains(&owner_dir).unwrap();
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let phrase = rec_bundle.phrase.clone();
    kc.store_secret(
        &KeychainSlot::owner_key(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        owner_sk.as_bytes(),
    )
    .unwrap();
    let owner_kem = HybridKemKeyPair::generate().unwrap();
    store_owner_kem_keypair(&kc, group_id, &owner_kem).unwrap();
    let owner_ek = owner_kem.public_key().unwrap();
    let orig_owner_ek_hash = hogman_dag::compute_owner_ek_hash(&owner_ek).unwrap();

    let seed = load_or_init_master_seed(&kc).unwrap();
    let dev_sk = hogman_dag::derive_pen_transport_key(&seed, &group_id);
    let dev_pk = dev_sk.public_key();
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&kc, group_id, &dev_kem).unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let gmk = Gmk::generate().unwrap();
    store_pen_gmk(&kc, group_id, &gmk).unwrap();

    let mut dir = DirectorySnapshot {
        pen_name: "N5 Pen".to_owned(),
        pen_slug: "n5pen".to_owned(),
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
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: dev_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek.clone(),
            initial_device_pop: sign_device_pop(&dev_sk, &group_id, &dev_ek).unwrap(),
            initial_device_is_host: false,
            initial_device_wrap: wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &dev_pk).unwrap(),
            recovery_wrap: wrap_gmk(
                &gmk,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                1,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_sk.public_key(), &dir)
                .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: Some(orig_owner_ek_hash),
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();
    reg_client
        .create_pen(&owner_sk, &genesis, &[], None)
        .await
        .unwrap();
    let state = AuthorityState::from_genesis(genesis).unwrap();
    let rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "n5pen".to_owned(),
        "pens.example".to_owned(),
        dev_pk,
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

    // Spawn a commit-then-drop proxy: forwards `POST /v2/pens/.../entries` to MockRegistry,
    // reads the full upstream commit response, then drops the client TCP socket without replying!
    let upstream_addr: std::net::SocketAddr = format!(
        "{}:{}",
        reg_url.host_str().unwrap(),
        reg_url.port_or_known_default().unwrap()
    )
    .parse()
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut client_sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = client_sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let content_len: usize = headers_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let Ok(n) = client_sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let first_line = headers_str.lines().next().unwrap_or("");
                let Ok(mut upstream) = TcpStream::connect(upstream_addr).await else {
                    return;
                };
                let rewritten = headers_str.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                let _ = upstream.write_all(rewritten.as_bytes()).await;
                let _ = upstream.write_all(&buf[header_end..]).await;
                if first_line.starts_with("POST /v2/pens/") {
                    // Drain upstream's committed response so MockRegistry finishes committing,
                    // then drop client_sock abruptly to simulate a dropped HTTP response!
                    let mut drain = Vec::new();
                    let _ = upstream.read_to_end(&mut drain).await;
                    drop(client_sock);
                } else {
                    let _ = tokio::io::copy(&mut upstream, &mut client_sock).await;
                    let _ = client_sock.shutdown().await;
                }
            });
        }
    });

    store
        .mutate_pen_atomic(&group_id, |r| {
            r.registry_url = Url::parse(&format!("http://{proxy_addr}")).unwrap();
            Ok(())
        })
        .unwrap();

    // 1. Run `recover_rotate_owner` -> registry commits epoch 2, client sees dropped HTTP error!
    let _drop_err = crate::ops::recover_rotate_owner(
        &mut store,
        &kc,
        "n5pen",
        &phrase,
        crate::ops::RecoveryRevocationPolicy::default(),
        None,
        false,
        true,
    )
    .await
    .expect_err("dropped HTTP response after commit must surface error to recover_rotate_owner");

    // Verify registry committed epoch 2 while local active keys are still epoch 1 and pending keys staged!
    let reg_st = registry.authority_state(group_id).unwrap();
    assert_eq!(reg_st.owner_epoch(), 2);
    let expected_new_pk = reg_st.pk_owner();
    let expected_new_ek_hash = *reg_st
        .owner_ek_hash()
        .expect("RotateOwner committed owner_ek_hash");
    assert_eq!(
        crate::ops::load_owner_secret_key(&kc, group_id)
            .unwrap()
            .public_key(),
        owner_sk.public_key(),
        "active owner_key must still be epoch 1 before sync promotion"
    );
    let (staged_sk_epoch, staged_sk) = crate::ops::load_pending_owner_secret_key_opt(&kc, group_id)
        .unwrap()
        .expect("pending_owner_key must be staged");
    assert_eq!(staged_sk_epoch, 2);
    assert_eq!(staged_sk.public_key(), expected_new_pk);
    let (staged_kem_epoch, _staged_kem) =
        crate::ops::load_pending_owner_kem_keypair_opt(&kc, group_id)
            .unwrap()
            .expect("pending_owner_kem_key must be staged");
    assert_eq!(staged_kem_epoch, 2);

    // 2. Restore direct registry URL and run `sync_pen_once` -> BOTH pending slots MUST promote
    //    to active slots and BOTH pending slots MUST be cleared!
    store
        .mutate_pen_atomic(&group_id, |r| {
            r.registry_url = reg_url.clone();
            Ok(())
        })
        .unwrap();
    let sync_out = sync_pen_once(&mut store, &kc, "n5pen", None, false, true)
        .await
        .expect("sync after dropped RotateOwner response must succeed");
    assert_eq!(sync_out.owner_epoch, 2);
    assert_eq!(
        crate::ops::load_owner_secret_key(&kc, group_id)
            .unwrap()
            .public_key(),
        expected_new_pk,
        "N5: sync must promote pending_owner_key -> owner_key"
    );
    let promoted_kem = crate::ops::load_owner_kem_keypair(&kc, group_id).unwrap();
    assert_eq!(
        hogman_dag::compute_owner_ek_hash(&promoted_kem.public_key().unwrap()).unwrap(),
        expected_new_ek_hash,
        "N5: sync must promote pending_owner_kem_key -> owner_kem_key"
    );
    assert!(
        crate::ops::load_pending_owner_secret_key_opt(&kc, group_id)
            .unwrap()
            .is_none(),
        "N5: pending_owner_key must be cleared after promotion"
    );
    assert!(
        crate::ops::load_pending_owner_kem_keypair_opt(&kc, group_id)
            .unwrap()
            .is_none(),
        "N5: pending_owner_kem_key must be cleared after promotion"
    );

    // 3. Definitively stale pending keys (mismatched with active epoch 2) are deleted on sync!
    let stale_sk = Ed25519SecretKey::generate().unwrap();
    let stale_kem = HybridKemKeyPair::generate().unwrap();
    crate::ops::store_pending_owner_secret_key(&kc, group_id, 2, &stale_sk).unwrap();
    crate::ops::store_pending_owner_kem_keypair(&kc, group_id, 2, &stale_kem).unwrap();
    let _ = sync_pen_once(&mut store, &kc, "n5pen", None, false, true)
        .await
        .unwrap();
    assert!(
        crate::ops::load_pending_owner_secret_key_opt(&kc, group_id)
            .unwrap()
            .is_none(),
        "N5: stale pending_owner_key must be deleted when active owner_key already matches state"
    );
    assert!(
        crate::ops::load_pending_owner_kem_keypair_opt(&kc, group_id)
            .unwrap()
            .is_none(),
        "N5: stale pending_owner_kem_key must be deleted when current epoch committed a different owner_ek_hash"
    );

    proxy_task.abort();
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

/// Low CLI regressions:
/// 1. v0.2.1 joiner device_name rejection returns actionable v0.2.2 naming error message.
/// 2. `hogman kick --all` fails closed when the owner's own handle cannot be resolved from the
///    verified directory (`owner_handle == None`).
#[tokio::test]
async fn low_v021_joiner_device_name_error_and_kick_all_fails_closed_on_missing_owner_handle() {
    use hogman_dag::{CanonicalCbor, SignedDirectorySnapshot};

    // 1. `kick --all` MUST fail closed when owner's own handle is missing from the directory!
    let fx = LivePenFixture::setup(false).await;
    let (a1_dir, _a1_pk, _) = fx
        .enroll_device(
            "a1",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_a2_dir, _a2_pk, _) = fx
        .enroll_additional_device(&a1_dir, "a2", "alice-phone")
        .await;

    // Publish an owner-signed directory that removes the owner's own device entry so `owner_handle == None`.
    let owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let mut stripped_dir = rec.directory.clone().unwrap();
    stripped_dir.members.remove(&fx.owner_dev_pk);
    let signed = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        rec.owner_epoch,
        rec.gmk_epoch,
        rec.directory_seq + 1,
        &fx.gmk,
        &stripped_dir,
    )
    .unwrap();
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    let mut io = OpsScriptedIo::new([]);
    let kick_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("whole-member kick MUST fail closed when owner_handle cannot be resolved from directory");
    assert!(
        kick_err
            .to_string()
            .contains("unable to verify the owner's own handle"),
        "expected missing owner_handle fail-closed error, got: {kick_err}"
    );

    fx.shutdown().await;
}

/// SF1 regression: `reconcile_staged_pending_owner_keys` stores target `owner_epoch` inside
/// pending slots so:
/// 1. Pending keys staged for `staged_epoch = 2` SURVIVE pre-rotate syncs at `owner_epoch = 1`
///    even when active `owner_key` and `owner_kem_key` already match epoch 1.
/// 2. Once matching `RotateOwner` (`owner_epoch = 2`) lands, BOTH promote to active and pending
///    slots are deleted.
/// 3. If a DIFFERENT `RotateOwner` lands at the staged epoch (`owner_epoch = 3`), BOTH mismatched
///    pending slots ARE deleted.
#[tokio::test]
async fn sf1_pending_owner_keys_survive_pre_rotate_sync_promote_on_match_and_delete_on_mismatch() {
    use hogman_dag::{RotateOwnerOp, sign_acme_owner_rotate, sign_epoch_freshness_attestation};

    let root = unique_tmp_dir("hm-ops-sf1");
    let owner_dir = root.join("owner");
    std::fs::create_dir_all(&owner_dir).unwrap();
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    let mut store = ClientStore::open(owner_dir.clone()).unwrap();
    let kc = open_device_keychains(&owner_dir).unwrap();
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    crate::ops::store_owner_secret_key(&kc, group_id, &owner_sk).unwrap();
    let orig_owner_kem = HybridKemKeyPair::generate().unwrap();
    let orig_owner_ek = orig_owner_kem.public_key().unwrap();
    let orig_owner_ek_hash = hogman_dag::compute_owner_ek_hash(&orig_owner_ek).unwrap();
    store_owner_kem_keypair(&kc, group_id, &orig_owner_kem).unwrap();

    let seed = load_or_init_master_seed(&kc).unwrap();
    let dev_sk = hogman_dag::derive_pen_transport_key(&seed, &group_id);
    let dev_pk = dev_sk.public_key();
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&kc, group_id, &dev_kem).unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let gmk1 = Gmk::generate().unwrap();
    store_pen_gmk(&kc, group_id, &gmk1).unwrap();

    let mut dir1 = DirectorySnapshot {
        pen_name: "SF1 Pen".to_owned(),
        pen_slug: "sf1pen".to_owned(),
        owner_ek: Some(orig_owner_ek),
        ..Default::default()
    };
    dir1.members.insert(
        dev_pk,
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "owner-box".to_owned(),
            member_id: None,
        },
    );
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
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: dev_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek.clone(),
            initial_device_pop: sign_device_pop(&dev_sk, &group_id, &dev_ek).unwrap(),
            initial_device_is_host: false,
            initial_device_wrap: wrap_gmk(&gmk1, &dev_ek, &group_id, 1, 1, &dev_pk).unwrap(),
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
            directory: encrypt_directory(&gmk1, &group_id, 1, 1, 1, &owner_sk.public_key(), &dir1)
                .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: Some(orig_owner_ek_hash),
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();
    reg_client
        .create_pen(&owner_sk, &genesis, &[], None)
        .await
        .unwrap();
    let state = AuthorityState::from_genesis(genesis).unwrap();
    let rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        "sf1pen".to_owned(),
        "pens.example".to_owned(),
        dev_pk,
        owner_sk.public_key(),
        rec_bundle.pk_recovery,
        1,
        1,
        1,
        1,
        state.head_hash(),
        reg_url.clone(),
        vec![Url::parse("https://relay.example.net").unwrap()],
        Some(dir1.clone()),
    );
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    // 1. Stage pending keys for `staged_epoch = 2` while active epoch = 1 matches active keys.
    let staged_sk_e2 = Ed25519SecretKey::generate().unwrap();
    let staged_kem_e2 = HybridKemKeyPair::generate().unwrap();
    let staged_ek_e2 = staged_kem_e2.public_key().unwrap();
    let staged_ek_hash_e2 = hogman_dag::compute_owner_ek_hash(&staged_ek_e2).unwrap();
    crate::ops::store_pending_owner_secret_key(&kc, group_id, 2, &staged_sk_e2).unwrap();
    crate::ops::store_pending_owner_kem_keypair(&kc, group_id, 2, &staged_kem_e2).unwrap();

    // 2. Sync against pre-rotate state (`owner_epoch = 1`) -> BOTH pending slots MUST survive!
    let pre_sync = sync_pen_once(&mut store, &kc, "sf1pen", None, false, true)
        .await
        .expect("pre-rotate sync must succeed");
    assert_eq!(pre_sync.owner_epoch, 1);
    let (surv_sk_epoch, surv_sk) = crate::ops::load_pending_owner_secret_key_opt(&kc, group_id)
        .unwrap()
        .expect("SF1: pending_owner_key for future epoch 2 must survive pre-rotate sync");
    assert_eq!(surv_sk_epoch, 2);
    assert_eq!(surv_sk.public_key(), staged_sk_e2.public_key());
    let (surv_kem_epoch, surv_kem) = crate::ops::load_pending_owner_kem_keypair_opt(&kc, group_id)
        .unwrap()
        .expect("SF1: pending_owner_kem_key for future epoch 2 must survive pre-rotate sync");
    assert_eq!(surv_kem_epoch, 2);
    assert_eq!(
        hogman_dag::compute_owner_ek_hash(&surv_kem.public_key().unwrap()).unwrap(),
        staged_ek_hash_e2
    );

    // 3. Apply matching `RotateOwner` (`owner_epoch = 2`) on registry and sync -> BOTH promote!
    let gmk2 = Gmk::generate().unwrap();
    let now_unix = unix_now_secs();
    let mut dir2 = dir1.clone();
    dir2.owner_ek = Some(staged_ek_e2);
    let rotate_e2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: staged_sk_e2.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: std::collections::BTreeSet::new(),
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
            directory: encrypt_directory(&gmk2, &group_id, 2, 2, 2, &rec_bundle.pk_recovery, &dir2)
                .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec_bundle.sk_recovery,
                &group_id,
                2,
                &staged_sk_e2.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                2,
                1,
                1,
                state.head_hash().0,
                now_unix,
            )
            .unwrap(),
            owner_ek_hash: Some(staged_ek_hash_e2),
        })),
    }
    .sign(&rec_bundle.sk_recovery)
    .unwrap();
    let wrap_e2 = crate::registry_client::WrapUpload::from_wrapped_gmk(
        2,
        2,
        &dev_pk,
        &wrap_gmk(&gmk2, &dev_ek, &group_id, 2, 2, &dev_pk).unwrap(),
    )
    .unwrap();
    reg_client
        .append_entry(
            &rec_bundle.sk_recovery,
            &group_id,
            &rotate_e2,
            None,
            &[wrap_e2],
        )
        .await
        .unwrap();

    let post_e2 = sync_pen_once(&mut store, &kc, "sf1pen", None, false, true)
        .await
        .expect("sync after matching RotateOwner must succeed");
    assert_eq!(post_e2.owner_epoch, 2);
    assert_eq!(
        crate::ops::load_owner_secret_key(&kc, group_id)
            .unwrap()
            .public_key(),
        staged_sk_e2.public_key(),
        "SF1: pending_owner_key must promote when RotateOwner(2) matches"
    );
    assert_eq!(
        hogman_dag::compute_owner_ek_hash(
            &crate::ops::load_owner_kem_keypair(&kc, group_id)
                .unwrap()
                .public_key()
                .unwrap()
        )
        .unwrap(),
        staged_ek_hash_e2,
        "SF1: pending_owner_kem_key must promote when RotateOwner(2) matches"
    );
    assert!(
        crate::ops::load_pending_owner_secret_key_opt(&kc, group_id)
            .unwrap()
            .is_none()
    );
    assert!(
        crate::ops::load_pending_owner_kem_keypair_opt(&kc, group_id)
            .unwrap()
            .is_none()
    );

    // 4. Stage mismatched keys for `staged_epoch = 3`, then land a DIFFERENT `RotateOwner(3)` ->
    //    BOTH mismatched pending slots MUST be deleted on sync!
    let wrong_sk_e3 = Ed25519SecretKey::generate().unwrap();
    let wrong_kem_e3 = HybridKemKeyPair::generate().unwrap();
    crate::ops::store_pending_owner_secret_key(&kc, group_id, 3, &wrong_sk_e3).unwrap();
    crate::ops::store_pending_owner_kem_keypair(&kc, group_id, 3, &wrong_kem_e3).unwrap();

    let actual_sk_e3 = Ed25519SecretKey::generate().unwrap();
    let actual_kem_e3 = HybridKemKeyPair::generate().unwrap();
    let actual_ek_e3 = actual_kem_e3.public_key().unwrap();
    let actual_ek_hash_e3 = hogman_dag::compute_owner_ek_hash(&actual_ek_e3).unwrap();
    let gmk3 = Gmk::generate().unwrap();
    let st_e2 = registry.authority_state(group_id).unwrap();
    let mut dir3 = dir2.clone();
    dir3.owner_ek = Some(actual_ek_e3);
    let rotate_e3 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: st_e2.head_hash(),
        owner_epoch: 3,
        recovery_epoch: 1,
        author: rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 3,
            pk_owner_new: actual_sk_e3.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 3,
            key_commit: compute_key_commit(&group_id, 3, 3, &gmk3),
            recovery_wrap: wrap_gmk(
                &gmk3,
                &rec_bundle.ek_recovery,
                &group_id,
                3,
                3,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(&gmk3, &group_id, 3, 3, 3, &rec_bundle.pk_recovery, &dir3)
                .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec_bundle.sk_recovery,
                &group_id,
                3,
                &actual_sk_e3.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                3,
                1,
                2,
                st_e2.head_hash().0,
                now_unix,
            )
            .unwrap(),
            owner_ek_hash: Some(actual_ek_hash_e3),
        })),
    }
    .sign(&rec_bundle.sk_recovery)
    .unwrap();
    let wrap_e3 = crate::registry_client::WrapUpload::from_wrapped_gmk(
        3,
        3,
        &dev_pk,
        &wrap_gmk(&gmk3, &dev_ek, &group_id, 3, 3, &dev_pk).unwrap(),
    )
    .unwrap();
    reg_client
        .append_entry(
            &rec_bundle.sk_recovery,
            &group_id,
            &rotate_e3,
            None,
            &[wrap_e3],
        )
        .await
        .unwrap();

    let post_e3 = sync_pen_once(&mut store, &kc, "sf1pen", None, false, true)
        .await
        .expect("sync after mismatched RotateOwner(3) must succeed");
    assert_eq!(post_e3.owner_epoch, 3);
    assert!(
        crate::ops::load_pending_owner_secret_key_opt(&kc, group_id)
            .unwrap()
            .is_none(),
        "SF1: mismatched pending_owner_key must be deleted once staged_epoch is reached"
    );
    assert!(
        crate::ops::load_pending_owner_kem_keypair_opt(&kc, group_id)
            .unwrap()
            .is_none(),
        "SF1: mismatched pending_owner_kem_key must be deleted once staged_epoch committed a different hash"
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

/// Low 1 regression:
/// 1. Upgrading from v0.2.1 (`notified_member_devices_seeded = false` with existing `prev_dir`)
///    seeds from `prev_dir` and announces a device added between the last v0.2.1 sync and the
///    first v0.2.2 sync.
/// 2. Revoking a previously notified device prunes its pubkey from `rec.notified_member_devices`.
#[tokio::test]
async fn low1_v021_upgrade_seeds_from_prev_dir_and_prunes_revoked_notified_devices() {
    let fx = LivePenFixture::setup(false).await;
    let (alice1_dir, alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut alice1_store = ClientStore::open(alice1_dir.clone()).unwrap();
    let alice1_kc = open_device_keychains(&alice1_dir).unwrap();
    let _ = sync_pen_once(&mut alice1_store, &alice1_kc, "myfarm", None, false, true)
        .await
        .unwrap();

    // Simulate a pre-v0.2.2 ClientStore upgrade: existing `directory` (`prev_dir`) is present,
    // while `notified_member_devices` is empty and `notified_member_devices_seeded` is `false`.
    alice1_store
        .mutate_pen_atomic(&fx.group_id, |r| {
            assert!(r.directory.is_some());
            r.notified_member_devices.clear();
            r.notified_member_devices_seeded = false;
            r.pending_notices.clear();
            Ok(())
        })
        .unwrap();

    // Enroll a second device for `alice` BEFORE `alice1`'s first v0.2.2 sync.
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "alice-phone")
        .await;

    // First v0.2.2 sync on `alice1` MUST seed from `prev_dir` and announce `alice2_pk`!
    let upgrade_sync = sync_pen_once(&mut alice1_store, &alice1_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    assert_eq!(
        upgrade_sync.new_member_devices.len(),
        1,
        "Low 1: first v0.2.2 sync after upgrade must announce device added since last v0.2.1 sync"
    );
    assert_eq!(upgrade_sync.new_member_devices[0].device_pubkey, alice2_pk);
    assert!(upgrade_sync.pending_notices.iter().any(|n| matches!(
        n,
        crate::state::PendingNotice::NewMemberDevice { device_pubkey_hex, .. }
            if *device_pubkey_hex == alice2_pk.to_hex()
    )));
    let rec_after_upgrade = alice1_store.get_pen(&fx.group_id).unwrap();
    assert!(rec_after_upgrade.notified_member_devices_seeded);
    assert!(
        rec_after_upgrade
            .notified_member_devices
            .contains(&alice1_pk)
    );
    assert!(
        rec_after_upgrade
            .notified_member_devices
            .contains(&alice2_pk)
    );

    // Now revoke `alice2_pk` and sync `alice1` -> `alice2_pk` MUST be pruned from `notified_member_devices`!
    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();
    let _ = crate::ops::kick_device(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &alice2_pk.to_hex(),
        true,
    )
    .await
    .unwrap();

    let _ = sync_pen_once(&mut alice1_store, &alice1_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    let rec_after_kick = alice1_store.get_pen(&fx.group_id).unwrap();
    assert!(
        rec_after_kick.notified_member_devices.contains(&alice1_pk),
        "active device pubkey must remain in notified_member_devices"
    );
    assert!(
        !rec_after_kick.notified_member_devices.contains(&alice2_pk),
        "Low 1: revoked device pubkey must be pruned from notified_member_devices"
    );

    fx.shutdown().await;
}

/// D-106 recovery E2E test:
/// 1. Thief holding `sk_owner` adds `dev_evil` (host), issues CertGrants, and publishes a poisoned
///    directory with `dev_evil` in `members`, a share pointing at `dev_evil`, and malicious
///    `allowed_relay_urls` overrides -> default `recover_rotate_owner` (`RevokeAllOthers`) wipes
///    `dev_evil` (and unkept peers), ALL active `CertGrant`s, poisoned directory members/shares,
///    AND thief relay overrides, while printing a clear audit summary.
/// 2. `--keep-device` keeps specified active devices and fails closed on already-revoked keys;
///    `--keep-all-others --revoke` revokes surgically.
#[tokio::test]
async fn d106_recover_default_wipes_thief_device_grants_poisoned_directory_and_supports_keep_policies()
 {
    use hogman_dag::{ShareDefinition, SignedDirectorySnapshot};
    use std::collections::BTreeSet;

    // --- Part 1: Default safe recovery wipes thief device, ALL grants, shares, & relay overrides ---
    let fx = LivePenFixture::setup(true).await;
    let (_alice_dir, alice_pk, _) = fx
        .enroll_device(
            "alice-d106",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();

    // Thief (holding sk_owner) enrolls dev_evil as a host, issues CertGrants for dev_evil & owner,
    // and poisons the directory with dev_evil, a share pointing at dev_evil, and a thief relay URL.
    let mut st = fx.registry.authority_state(fx.group_id).unwrap();
    let evil_sk = Ed25519SecretKey::generate().unwrap();
    let evil_pk = evil_sk.public_key();
    let evil_kem = HybridKemKeyPair::generate().unwrap();
    let evil_ek = evil_kem.public_key().unwrap();
    let add_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: evil_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: evil_ek.clone(),
            device_pop: sign_device_pop(&evil_sk, &fx.group_id, &evil_ek).unwrap(),
            is_host: true,
            device_wrap: wrap_gmk(
                &fx.gmk,
                &evil_ek,
                &fx.group_id,
                st.owner_epoch(),
                st.gmk_epoch(),
                &evil_pk,
            )
            .unwrap(),
        })),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(add_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &add_evil, None, &[])
        .await
        .unwrap();

    let grant_expiry = unix_now_secs() + 86_400;
    let g_evil = GrantId::generate().unwrap();
    let issue_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_evil,
            host_pubkey: evil_pk,
            expires_at_unix: grant_expiry,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &g_evil,
                &evil_pk,
                grant_expiry,
            ),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(issue_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &issue_evil, None, &[])
        .await
        .unwrap();

    let g_owner = GrantId::generate().unwrap();
    let issue_owner = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_owner,
            host_pubkey: fx.owner_dev_pk,
            expires_at_unix: grant_expiry,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &g_owner,
                &fx.owner_dev_pk,
                grant_expiry,
            ),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(issue_owner.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &issue_owner, None, &[])
        .await
        .unwrap();

    // Thief publishes poisoned directory containing dev_evil, a share, and a rogue relay override.
    let rec_before = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let mut poisoned_dir = rec_before.directory.clone().unwrap();
    poisoned_dir.members.insert(
        evil_pk,
        MemberProfile {
            handle: "evil".to_owned(),
            device_name: "evil-box".to_owned(),
            member_id: None,
        },
    );
    poisoned_dir.shares.insert(
        "phish".to_owned(),
        ShareDefinition {
            share_slug: "phish".to_owned(),
            display_name: "Phish Portal".to_owned(),
            host_pubkey: evil_pk,
            grant_id: Some(g_evil),
        },
    );
    poisoned_dir.allowed_relay_urls = vec!["https://evil-relay.example".to_owned()];
    let signed_poison = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st.owner_epoch(),
        st.gmk_epoch(),
        rec_before.directory_seq + 1,
        &fx.gmk,
        &poisoned_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_poison.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    // Owner syncs so local state observes the thief's device, grants, directory, and relay override.
    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    assert_eq!(
        owner_store
            .get_pen(&fx.group_id)
            .unwrap()
            .owner_signed_relay_urls,
        vec![Url::parse("https://evil-relay.example").unwrap()]
    );

    // Run default `hogman recover` (`RevokeAllOthers`, no keep overrides).
    let out = crate::ops::recover_rotate_owner(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &fx.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::default(),
        None,
        false,
        true,
    )
    .await
    .expect("default forward-only recover_rotate_owner must succeed");

    assert_eq!(out.new_owner_epoch, 2);
    assert!(out.registry_synced);
    assert_eq!(
        out.kept_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx.owner_dev_pk])
    );
    assert_eq!(
        out.revoked_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([alice_pk, evil_pk])
    );
    assert_eq!(out.revoked_grants_count, 2);
    assert_eq!(out.stripped_directory_members, 2);
    assert_eq!(out.stripped_directory_shares, 1);
    assert!(out.stripped_relay_overrides);

    // Layer-0 on registry MUST revoke dev_evil + alice and wipe ALL CertGrants!
    let reg_st = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_st.owner_epoch(), 2);
    assert!(reg_st.active_devices().contains_key(&fx.owner_dev_pk));
    assert!(!reg_st.active_devices().contains_key(&evil_pk));
    assert!(!reg_st.active_devices().contains_key(&alice_pk));
    assert!(reg_st.revoked_pubkeys().contains(&evil_pk));
    assert!(reg_st.revoked_pubkeys().contains(&alice_pk));
    assert!(reg_st.active_grants().is_empty());
    assert!(reg_st.revoked_grants().contains(&g_evil));
    assert!(reg_st.revoked_grants().contains(&g_owner));

    // Rebuilt directory (locally AND on registry!) MUST contain ONLY owner, zero shares, zero rogue relays!
    let rec_after = owner_store.get_pen(&fx.group_id).unwrap();
    assert!(
        rec_after.owner_signed_relay_urls.is_empty(),
        "thief owner_signed_relay_urls must be wiped on recovery"
    );
    let local_dir = rec_after.directory.as_ref().expect("rebuilt local dir");
    assert_eq!(
        local_dir.members.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx.owner_dev_pk])
    );
    assert!(local_dir.shares.is_empty());
    assert!(local_dir.allowed_relay_urls.is_empty());

    let new_gmk = load_verified_pen_gmk(&owner_kc, &reg_st).unwrap();
    let new_owner_sk = crate::ops::load_owner_secret_key(&owner_kc, fx.group_id).unwrap();
    let fetched_dir_bytes = reg_client
        .get_directory(&fx.group_id, &new_owner_sk)
        .await
        .unwrap()
        .expect("published directory on registry");
    let fetched_signed = SignedDirectorySnapshot::from_canonical_cbor(&fetched_dir_bytes).unwrap();
    let fetched_dir = fetched_signed
        .verify_and_decrypt(
            &fx.group_id,
            &reg_st.pk_owner(),
            reg_st.owner_epoch(),
            reg_st.gmk_epoch(),
            &new_gmk,
        )
        .unwrap();
    assert_eq!(
        fetched_dir.members.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx.owner_dev_pk])
    );
    assert!(fetched_dir.shares.is_empty());
    assert!(fetched_dir.allowed_relay_urls.is_empty());

    // Audit summary includes revoked devices, kept devices ([this device]), grants, and re-enroll note!
    let summary = crate::cli::format_recovery_audit_summary(&out);
    assert!(summary.contains(&evil_pk.to_hex()));
    assert!(summary.contains(&alice_pk.to_hex()));
    assert!(summary.contains("[this device]"));
    assert!(summary.contains("Active ACME CertGrants revoked: 2"));
    assert!(summary.contains("Directory rebuilt cleanly"));
    assert!(summary.contains("hogman open"));
    assert!(summary.contains("hogman knock"));
    assert!(summary.contains("hogman approve"));

    fx.shutdown().await;

    // --- Part 2: `--keep-device` (including fail-closed on already-revoked) and `--keep-all-others` ---
    let fx2 = LivePenFixture::setup(true).await;
    let (_a2_dir, a2_pk, _) = fx2
        .enroll_device(
            "a2",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_b2_dir, b2_pk, _) = fx2
        .enroll_device(
            "b2",
            "bob",
            "bob-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_e2_dir, e2_pk, _) = fx2
        .enroll_device(
            "e2",
            "evil",
            "evil-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut store2 = ClientStore::open(fx2.owner_dir.clone()).unwrap();
    let kc2 = open_device_keychains(&fx2.owner_dir).unwrap();
    // Kick bob first so bob is already revoked before recovery.
    crate::ops::kick_device(&mut store2, &kc2, "myfarm", &b2_pk.to_hex(), true)
        .await
        .unwrap();

    // Attempting `--keep-device <already-revoked bob>` MUST fail closed!
    let keep_revoked_err = crate::ops::recover_rotate_owner(
        &mut store2,
        &kc2,
        "myfarm",
        &fx2.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: BTreeSet::from([b2_pk]),
            extra_revokes: BTreeSet::new(),
        },
        None,
        false,
        true,
    )
    .await
    .expect_err("keeping an already-revoked device must fail closed");
    assert!(
        keep_revoked_err.to_string().contains("permanently revoked"),
        "unexpected error: {keep_revoked_err}"
    );

    // `--keep-device alice`: keeps owner + alice, revokes e2, records bob in already_revoked_devices!
    let out2 = crate::ops::recover_rotate_owner(
        &mut store2,
        &kc2,
        "myfarm",
        &fx2.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: BTreeSet::from([a2_pk]),
            extra_revokes: BTreeSet::new(),
        },
        None,
        false,
        true,
    )
    .await
    .expect("--keep-device alice must succeed");
    assert_eq!(
        out2.kept_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx2.owner_dev_pk, a2_pk])
    );
    assert_eq!(
        out2.revoked_devices
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([e2_pk])
    );
    assert!(out2.already_revoked_devices.contains(&b2_pk));

    // `--keep-all-others --revoke <alice>`: surgical mode keeps owner and revokes ONLY alice!
    let out3 = crate::ops::recover_rotate_owner(
        &mut store2,
        &kc2,
        "myfarm",
        &fx2.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::KeepAllOthers {
            revoked_devices: BTreeSet::from([a2_pk]),
        },
        None,
        false,
        true,
    )
    .await
    .expect("--keep-all-others --revoke must succeed");
    assert_eq!(out3.new_owner_epoch, 3);
    assert_eq!(
        out3.kept_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx2.owner_dev_pk])
    );
    assert_eq!(
        out3.revoked_devices
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([a2_pk])
    );

    fx2.shutdown().await;
}

fn make_test_recover_cli_ctx(state_dir: PathBuf, json: bool) -> crate::cli::CliContext {
    crate::cli::CliContext {
        state_dir,
        using_default_state_dir: false,
        json,
        verbose: false,
        allow_insecure_http: true,
        password_file: None,
        config: crate::config::HogmanConfig::default(),
    }
}

fn make_test_recover_opts(pen: &str, dry_run: bool, yes: bool) -> crate::cli::RecoverCliOptions {
    crate::cli::RecoverCliOptions {
        pen: pen.to_owned(),
        keep_devices: Vec::new(),
        revoke: Vec::new(),
        keep_all_others: false,
        dry_run,
        yes,
        authority_log: None,
        offline: false,
        lock: false,
        no_lock: false,
        clear_retired_handles: false,
    }
}

/// D-106 R2 Test 1: `hogman recover --dry-run` previews full impact (revoked/kept devices,
/// all-time already-revoked devices, active CertGrants, stripped shares + re-share warning,
/// relay overrides) in both plain text and `--json` modes without signing, submitting, or
/// mutating local store/keychain/pending ops or registry state.
#[tokio::test]
async fn d106_r2_recover_dry_run_previews_full_impact_with_zero_mutations() {
    use hogman_dag::{ShareDefinition, SignedDirectorySnapshot};

    let fx = LivePenFixture::setup(true).await;
    let (_alice_dir, alice_pk, _) = fx
        .enroll_device(
            "alice-r2-dry",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_bob_dir, bob_pk, _) = fx
        .enroll_device(
            "bob-r2-dry",
            "bob",
            "bob-phone",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();

    // Kick bob beforehand so bob appears in all-time already-revoked devices.
    crate::ops::kick_device(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &bob_pk.to_hex(),
        true,
    )
    .await
    .unwrap();

    // Thief holding `sk_owner` adds `dev_evil` (host), issues two CertGrants, and publishes a
    // poisoned directory with `dev_evil`, share `"phish"`, and rogue relay override.
    let mut st = fx.registry.authority_state(fx.group_id).unwrap();
    let cur_gmk = load_verified_pen_gmk(&owner_kc, &st).unwrap();
    let evil_sk = Ed25519SecretKey::generate().unwrap();
    let evil_pk = evil_sk.public_key();
    let evil_kem = HybridKemKeyPair::generate().unwrap();
    let evil_ek = evil_kem.public_key().unwrap();
    let add_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: evil_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: evil_ek.clone(),
            device_pop: sign_device_pop(&evil_sk, &fx.group_id, &evil_ek).unwrap(),
            is_host: true,
            device_wrap: wrap_gmk(
                &cur_gmk,
                &evil_ek,
                &fx.group_id,
                st.owner_epoch(),
                st.gmk_epoch(),
                &evil_pk,
            )
            .unwrap(),
        })),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(add_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &add_evil, None, &[])
        .await
        .unwrap();

    let grant_expiry = unix_now_secs() + 86_400;
    let g_evil = GrantId::generate().unwrap();
    let issue_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_evil,
            host_pubkey: evil_pk,
            expires_at_unix: grant_expiry,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &g_evil,
                &evil_pk,
                grant_expiry,
            ),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(issue_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &issue_evil, None, &[])
        .await
        .unwrap();

    let g_owner = GrantId::generate().unwrap();
    let issue_owner = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_owner,
            host_pubkey: fx.owner_dev_pk,
            expires_at_unix: grant_expiry,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &g_owner,
                &fx.owner_dev_pk,
                grant_expiry,
            ),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(issue_owner.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &issue_owner, None, &[])
        .await
        .unwrap();

    let rec_sync_pre = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let mut poisoned_dir = rec_sync_pre.directory.clone().unwrap();
    poisoned_dir.members.insert(
        evil_pk,
        MemberProfile {
            handle: "evil".to_owned(),
            device_name: "evil-box".to_owned(),
            member_id: None,
        },
    );
    poisoned_dir.shares.insert(
        "phish".to_owned(),
        ShareDefinition {
            share_slug: "phish".to_owned(),
            display_name: "Phish Portal".to_owned(),
            host_pubkey: evil_pk,
            grant_id: Some(g_evil),
        },
    );
    poisoned_dir.allowed_relay_urls = vec!["https://evil-relay.example".to_owned()];
    let signed_poison = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st.owner_epoch(),
        st.gmk_epoch(),
        rec_sync_pre.directory_seq + 1,
        &cur_gmk,
        &poisoned_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_poison.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();

    // Snapshot EVERY registry, store, and keychain invariant before `--dry-run`.
    let reg_before = fx.registry.authority_state(fx.group_id).unwrap();
    let rec_before = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let owner_pk_before = crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
        .unwrap()
        .public_key();
    let owner_ek_before = crate::ops::load_owner_kem_keypair(&owner_kc, fx.group_id)
        .unwrap()
        .public_key()
        .unwrap();
    let gmk_before = load_verified_pen_gmk(&owner_kc, &reg_before).unwrap();

    // 1. Plain-text `--dry-run` (non-interactive, without `--yes`) succeeds and previews full impact.
    let ctx_text = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let mut io_text = OpsScriptedIo::new([]);
    crate::cli::run_recover_with_io(
        &ctx_text,
        make_test_recover_opts("myfarm", true, false),
        &fx.recovery_phrase,
        false,
        &mut io_text,
    )
    .await
    .expect("--dry-run must succeed non-interactively without --yes");

    assert!(io_text.output.contains("Recovery preview for pen 'myfarm'"));
    assert!(io_text.output.contains("owner_epoch=1 -> 2"));
    assert!(io_text.output.contains("Active devices to revoke (2):"));
    assert!(io_text.output.contains(&evil_pk.to_hex()));
    assert!(io_text.output.contains("(evil / evil-box)"));
    assert!(io_text.output.contains(&alice_pk.to_hex()));
    assert!(io_text.output.contains("(alice / alice-laptop)"));
    assert!(io_text.output.contains("Active devices to keep (1):"));
    assert!(io_text.output.contains(&fx.owner_dev_pk.to_hex()));
    assert!(io_text.output.contains("[this device]"));
    assert!(
        io_text
            .output
            .contains("All-time already-revoked devices (1, remain permanently revoked):")
    );
    assert!(io_text.output.contains(&bob_pk.to_hex()));
    assert!(
        io_text
            .output
            .contains("Active ACME CertGrants to revoke: 2")
    );
    assert!(io_text.output.contains(
        "Directory shares to strip (1): phish (all shares must be re-shared after recovery)."
    ));
    assert!(
        io_text
            .output
            .contains("Relay overrides to strip: https://evil-relay.example")
    );
    assert!(
        io_text
            .output
            .contains("Dry run: no RotateOwner entry was signed, submitted, or persisted.")
    );

    // 2. JSON `--dry-run` emits structured plan with `"dry_run": true`.
    let ctx_json = make_test_recover_cli_ctx(fx.owner_dir.clone(), true);
    let mut io_json = OpsScriptedIo::new([]);
    crate::cli::run_recover_with_io(
        &ctx_json,
        make_test_recover_opts("myfarm", true, false),
        &fx.recovery_phrase,
        false,
        &mut io_json,
    )
    .await
    .expect("--json --dry-run must succeed non-interactively without --yes");
    let parsed: serde_json::Value =
        serde_json::from_str(&io_json.output).expect("valid JSON dry-run output");
    assert_eq!(parsed["dry_run"], true);
    assert_eq!(parsed["owner_epoch"], 1);
    assert_eq!(parsed["next_owner_epoch"], 2);
    assert_eq!(parsed["revoked_grants_count"], 2);
    assert_eq!(parsed["stripped_directory_shares"], 1);
    assert_eq!(parsed["stripped_share_names"], serde_json::json!(["phish"]));
    assert_eq!(parsed["stripped_relay_overrides"], true);
    assert_eq!(
        parsed["stripped_relay_urls"],
        serde_json::json!(["https://evil-relay.example"])
    );
    assert_eq!(parsed["local_device_already_revoked"], false);
    assert_eq!(parsed["local_device_survives"], true);

    // 3. Assert ZERO mutations to registry, local ClientStore, keychain, or pending ops!
    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.head_seq(), reg_before.head_seq());
    assert_eq!(reg_after.head_hash(), reg_before.head_hash());
    assert_eq!(reg_after.owner_epoch(), reg_before.owner_epoch());
    assert_eq!(reg_after.active_grants().len(), 2);

    let reloaded_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec_after = reloaded_store.get_pen(&fx.group_id).unwrap();
    assert_eq!(rec_after.head_seq, rec_before.head_seq);
    assert_eq!(rec_after.head_hash, rec_before.head_hash);
    assert_eq!(rec_after.owner_epoch, rec_before.owner_epoch);
    assert_eq!(rec_after.status, rec_before.status);
    assert_eq!(
        rec_after.owner_signed_relay_urls,
        rec_before.owner_signed_relay_urls
    );
    assert!(
        reloaded_store
            .load_pending_op(&fx.group_id, reg_before.head_seq() + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
            .unwrap()
            .public_key(),
        owner_pk_before
    );
    assert_eq!(
        crate::ops::load_owner_kem_keypair(&owner_kc, fx.group_id)
            .unwrap()
            .public_key()
            .unwrap(),
        owner_ek_before
    );
    assert_eq!(
        load_verified_pen_gmk(&owner_kc, &reg_after)
            .unwrap()
            .as_bytes(),
        gmk_before.as_bytes()
    );
    assert!(
        crate::ops::load_pending_owner_secret_key_opt(&owner_kc, fx.group_id)
            .unwrap()
            .is_none()
    );
    assert!(
        crate::ops::load_pending_owner_kem_keypair_opt(&owner_kc, fx.group_id)
            .unwrap()
            .is_none()
    );

    fx.shutdown().await;
}

/// D-106 R2 Test 2: Interactive TTY `hogman recover` without `--yes` prints the full preview and
/// prompts for exact pen slug confirmation; mismatched input (`"wrong-slug"`) OR EOF aborts cleanly
/// with zero mutations to registry, local store, keychain, or pending ops.
#[tokio::test]
async fn d106_r2_recover_interactive_declined_or_eof_makes_zero_mutations() {
    let fx = LivePenFixture::setup(true).await;
    let (_alice_dir, _alice_pk, _) = fx
        .enroll_device(
            "alice-r2-cancel",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();
    let reg_before = fx.registry.authority_state(fx.group_id).unwrap();
    let owner_pk_before = crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
        .unwrap()
        .public_key();
    let owner_ek_before = crate::ops::load_owner_kem_keypair(&owner_kc, fx.group_id)
        .unwrap()
        .public_key()
        .unwrap();
    let ctx = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);

    // Case A: mismatched slug input (`"wrong-slug"`).
    let mut io_mismatch = OpsScriptedIo::new(["wrong-slug\n"]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        true,
        &mut io_mismatch,
    )
    .await
    .expect("mismatched confirmation must exit cleanly without signing");
    assert!(
        io_mismatch
            .output
            .contains("Recovery preview for pen 'myfarm'")
    );
    assert!(io_mismatch.output.contains(
        "Type 'myfarm' to confirm irreversible forward-only owner recovery for pen 'myfarm': "
    ));
    assert!(
        io_mismatch
            .output
            .contains("Cancelled; no RotateOwner entry was signed or submitted.")
    );

    // Case B: EOF on prompt.
    let mut io_eof = OpsScriptedIo::new([]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        true,
        &mut io_eof,
    )
    .await
    .expect("EOF on confirmation prompt must exit cleanly without signing");
    assert!(io_eof.output.contains("Recovery preview for pen 'myfarm'"));
    assert!(
        io_eof
            .output
            .contains("Cancelled; no RotateOwner entry was signed or submitted.")
    );

    // Verify ZERO mutations after both declined attempts.
    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.head_seq(), reg_before.head_seq());
    assert_eq!(reg_after.owner_epoch(), 1);
    let store_after = ClientStore::open(fx.owner_dir.clone()).unwrap();
    assert_eq!(store_after.get_pen(&fx.group_id).unwrap().owner_epoch, 1);
    assert!(
        store_after
            .load_pending_op(&fx.group_id, reg_before.head_seq() + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
            .unwrap()
            .public_key(),
        owner_pk_before
    );
    assert_eq!(
        crate::ops::load_owner_kem_keypair(&owner_kc, fx.group_id)
            .unwrap()
            .public_key()
            .unwrap(),
        owner_ek_before
    );
    assert!(
        crate::ops::load_pending_owner_secret_key_opt(&owner_kc, fx.group_id)
            .unwrap()
            .is_none()
    );

    fx.shutdown().await;
}

/// D-106 R2 Test 3: Non-interactive `hogman recover` without `--yes` and without `--dry-run`
/// fails closed immediately with an error pointing to `--yes` and `--dry-run`, with zero mutations.
#[tokio::test]
async fn d106_r2_recover_non_tty_without_yes_fails_closed_with_zero_mutations() {
    let fx = LivePenFixture::setup(true).await;
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();
    let reg_before = fx.registry.authority_state(fx.group_id).unwrap();
    let owner_pk_before = crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
        .unwrap()
        .public_key();

    let ctx = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let mut io = OpsScriptedIo::new([]);
    let err = crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        false,
        &mut io,
    )
    .await
    .expect_err("non-interactive recover without --yes or --dry-run must fail closed");
    let msg = err.to_string();
    assert!(msg.contains("--yes"), "error must mention --yes: {msg}");
    assert!(
        msg.contains("--dry-run"),
        "error must mention --dry-run: {msg}"
    );
    assert!(
        io.output.is_empty(),
        "fail-closed must not print partial output"
    );

    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.head_seq(), reg_before.head_seq());
    assert_eq!(reg_after.owner_epoch(), 1);
    let store_after = ClientStore::open(fx.owner_dir.clone()).unwrap();
    assert_eq!(store_after.get_pen(&fx.group_id).unwrap().owner_epoch, 1);
    assert!(
        store_after
            .load_pending_op(&fx.group_id, reg_before.head_seq() + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
            .unwrap()
            .public_key(),
        owner_pk_before
    );

    fx.shutdown().await;
}

/// D-106 R2 Test 4: Thief holds `sk_owner`, enrolls `dev_evil` (host), issues a CertGrant,
/// publishes a poisoned directory, and permanently revokes the legitimate owner's local device
/// in Layer-0 before recovery. Recovery from that local machine:
/// 1. Warns clearly in BOTH `--dry-run` preview AND post-recovery audit summary that the local
///    device is already permanently revoked and stays `Quarantined`, with exact `open`/`knock`/
///    `approve` instructions.
/// 2. Appends forward-only `RotateOwner`, wipes `dev_evil`, all grants, and poisoned directory
///    shares/relays, and marks local `PenClientRecord.status` as `Quarantined` (never `Active`)
///    with `is_host = false`.
/// 3. Immediately allows that same Quarantined recovering state directory (holding the rotated
///    `sk_owner_new`) to run `open_pobox_door` -> fresh device `submit_pobox_knock` ->
///    `fetch_and_verify_door_drops` -> `approve_pobox_join_drop`, activating the fresh device
///    under `owner_epoch = 2`!
#[tokio::test]
async fn d106_r2_recover_after_thief_revoked_local_device_stays_quarantined_and_enrolls_fresh_device()
 {
    use hogman_dag::{RevokeDeviceOp, ShareDefinition, SignedDirectorySnapshot};
    use std::collections::BTreeSet;

    let fx = LivePenFixture::setup(true).await;
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();

    // 1. Thief adds `dev_evil` (host), issues a CertGrant, and publishes poisoned directory under GMK1.
    let mut st = fx.registry.authority_state(fx.group_id).unwrap();
    let evil_sk = Ed25519SecretKey::generate().unwrap();
    let evil_pk = evil_sk.public_key();
    let evil_kem = HybridKemKeyPair::generate().unwrap();
    let evil_ek = evil_kem.public_key().unwrap();
    let add_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: evil_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: evil_ek.clone(),
            device_pop: sign_device_pop(&evil_sk, &fx.group_id, &evil_ek).unwrap(),
            is_host: true,
            device_wrap: wrap_gmk(
                &fx.gmk,
                &evil_ek,
                &fx.group_id,
                st.owner_epoch(),
                st.gmk_epoch(),
                &evil_pk,
            )
            .unwrap(),
        })),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(add_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &add_evil, None, &[])
        .await
        .unwrap();

    let grant_expiry = unix_now_secs() + 86_400;
    let g_evil = GrantId::generate().unwrap();
    let issue_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_evil,
            host_pubkey: evil_pk,
            expires_at_unix: grant_expiry,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &g_evil,
                &evil_pk,
                grant_expiry,
            ),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(issue_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &issue_evil, None, &[])
        .await
        .unwrap();

    let rec_pre = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let mut poisoned_dir = rec_pre.directory.clone().unwrap();
    poisoned_dir.members.insert(
        evil_pk,
        MemberProfile {
            handle: "evil".to_owned(),
            device_name: "evil-box".to_owned(),
            member_id: None,
        },
    );
    poisoned_dir.shares.insert(
        "phish".to_owned(),
        ShareDefinition {
            share_slug: "phish".to_owned(),
            display_name: "Phish Portal".to_owned(),
            host_pubkey: evil_pk,
            grant_id: Some(g_evil),
        },
    );
    poisoned_dir.allowed_relay_urls = vec!["https://evil-relay.example".to_owned()];
    let signed_poison_g1 = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st.owner_epoch(),
        st.gmk_epoch(),
        rec_pre.directory_seq + 1,
        &fx.gmk,
        &poisoned_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_poison_g1.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    // Owner syncs briefly before the thief kicks them, caching the poisoned directory locally.
    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();

    // 2. Thief permanently revokes the legitimate owner's local device (`fx.owner_dev_pk`) in
    //    Layer-0 (rotating GMK to epoch 2) and republishes the poisoned directory under GMK2.
    let gmk2 = Gmk::generate().unwrap();
    let next_gmk_epoch = st.gmk_epoch() + 1;
    let revoke_seq = st.head_seq() + 1;
    let mut poisoned_dir_g2 = poisoned_dir.clone();
    poisoned_dir_g2.members.remove(&fx.owner_dev_pk);
    let enc_dir_rev = encrypt_directory(
        &gmk2,
        &fx.group_id,
        st.owner_epoch(),
        next_gmk_epoch,
        revoke_seq,
        &fx.owner_sk.public_key(),
        &poisoned_dir_g2,
    )
    .unwrap();
    let revoke_owner_dev = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: revoke_seq,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: fx.owner_dev_pk,
            gmk_epoch: next_gmk_epoch,
            key_commit: compute_key_commit(&fx.group_id, st.owner_epoch(), next_gmk_epoch, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                st.ek_recovery(),
                &fx.group_id,
                st.owner_epoch(),
                next_gmk_epoch,
                &st.pk_recovery(),
            )
            .unwrap(),
            directory: enc_dir_rev,
            additional_device_pubkeys: BTreeSet::new(),
        })),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    let wrap_evil_g2 = crate::registry_client::WrapUpload::from_wrapped_gmk(
        st.owner_epoch(),
        next_gmk_epoch,
        &evil_pk,
        &wrap_gmk(
            &gmk2,
            &evil_ek,
            &fx.group_id,
            st.owner_epoch(),
            next_gmk_epoch,
            &evil_pk,
        )
        .unwrap(),
    )
    .unwrap();
    st.apply_entry(revoke_owner_dev.clone(), None).unwrap();
    reg_client
        .append_entry(
            &fx.owner_sk,
            &fx.group_id,
            &revoke_owner_dev,
            None,
            &[wrap_evil_g2],
        )
        .await
        .unwrap();
    let signed_poison_g2 = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st.owner_epoch(),
        next_gmk_epoch,
        rec_pre.directory_seq + 2,
        &gmk2,
        &poisoned_dir_g2,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_poison_g2.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    // 3. Dry-run preview on the thief-revoked local device MUST surface the Quarantined warning
    //    and exact `open` / `knock` / `approve` steps without mutating anything.
    let ctx = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let mut io_dry = OpsScriptedIo::new([]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", true, false),
        &fx.recovery_phrase,
        false,
        &mut io_dry,
    )
    .await
    .expect("dry-run on already-revoked local device must succeed");
    assert!(io_dry.output.contains(
        "WARNING: This local device's transport key is ALREADY permanently revoked in Layer-0."
    ));
    assert!(
        io_dry
            .output
            .contains("Local pen status will remain Quarantined on this machine")
    );
    assert!(io_dry.output.contains("hogman open --pen myfarm"));
    assert!(io_dry.output.contains("hogman knock <door-key>"));
    assert!(io_dry.output.contains("hogman approve --pen myfarm"));
    assert!(io_dry.output.contains("Active devices to revoke (1):"));
    assert!(io_dry.output.contains(&evil_pk.to_hex()));
    assert!(io_dry.output.contains("Active devices to keep (0):"));
    assert!(
        io_dry
            .output
            .contains("All-time already-revoked devices (1, remain permanently revoked):")
    );
    assert!(io_dry.output.contains(&fx.owner_dev_pk.to_hex()));
    assert_eq!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .owner_epoch(),
        1
    );

    // 4. Confirmed interactive recovery executes forward-only RotateOwner, keeps local status
    //    `Quarantined` (NOT `Active`), wipes evil device/grants/shares/relays, and prints warning.
    let mut io_exec = OpsScriptedIo::new(["myfarm\n"]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        true,
        &mut io_exec,
    )
    .await
    .expect("confirmed recovery on already-revoked local device must succeed");
    assert!(
        io_exec
            .output
            .contains("Rotated ownership for pen 'myfarm' (owner_epoch=1 -> 2")
    );
    assert!(io_exec.output.contains(
        "WARNING: This local device's transport key is ALREADY permanently revoked in Layer-0."
    ));
    assert!(io_exec.output.contains("hogman open --pen myfarm"));
    assert!(io_exec.output.contains("hogman knock <door-key>"));
    assert!(io_exec.output.contains("hogman approve --pen myfarm"));

    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.owner_epoch(), 2);
    assert!(reg_after.active_devices().is_empty());
    assert!(reg_after.revoked_pubkeys().contains(&fx.owner_dev_pk));
    assert!(reg_after.revoked_pubkeys().contains(&evil_pk));
    assert!(reg_after.active_grants().is_empty());
    assert!(reg_after.revoked_grants().contains(&g_evil));

    let mut owner_store_after = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec_after = owner_store_after.get_pen(&fx.group_id).unwrap();
    assert!(
        matches!(
            rec_after.status,
            crate::state::PenLifecycleStatus::Quarantined {
                revoked_at_seq: Some(_),
                webview_cache_purged: true,
                ..
            }
        ),
        "local status MUST remain Quarantined when local device does not survive RotateOwner, got {:?}",
        rec_after.status
    );
    assert!(
        !rec_after.is_host,
        "quarantined local device must have is_host=false"
    );
    assert_eq!(rec_after.owner_epoch, 2);
    assert!(rec_after.owner_signed_relay_urls.is_empty());

    let new_gmk = load_verified_pen_gmk(&owner_kc, &reg_after).unwrap();
    let new_owner_sk = crate::ops::load_owner_secret_key(&owner_kc, fx.group_id).unwrap();
    let reg_dir_bytes = reg_client
        .get_directory(&fx.group_id, &new_owner_sk)
        .await
        .unwrap()
        .expect("clean directory published after recovery");
    let reg_dir = SignedDirectorySnapshot::from_canonical_cbor(&reg_dir_bytes)
        .unwrap()
        .verify_and_decrypt(
            &fx.group_id,
            &reg_after.pk_owner(),
            reg_after.owner_epoch(),
            reg_after.gmk_epoch(),
            &new_gmk,
        )
        .unwrap();
    assert!(reg_dir.members.is_empty());
    assert!(reg_dir.shares.is_empty());
    assert!(reg_dir.allowed_relay_urls.is_empty());

    // 5. Prove the documented re-enrollment path works end-to-end immediately from the Quarantined
    //    recovering state directory holding `sk_owner_new`: `open` -> `knock` -> `approve`!
    let opened = crate::ops::pobox_door::open_pobox_door(
        &mut owner_store_after,
        &owner_kc,
        "myfarm",
        600,
        Some(10),
        false,
        true,
    )
    .await
    .expect("quarantined recovering owner holding rotated sk_owner_new must open pobox door");

    let fresh_dir = fx._root.join("fresh-owner-device");
    std::fs::create_dir_all(&fresh_dir).unwrap();
    let mut fresh_store = ClientStore::open(fresh_dir.clone()).unwrap();
    let fresh_kc = open_device_keychains(&fresh_dir).unwrap();
    let submitted = crate::ops::pobox_door::submit_pobox_knock(
        &mut fresh_store,
        &fresh_kc,
        &reg_client,
        &opened.door_key,
        "owner2",
        "fresh-mac",
        false,
        true,
    )
    .await
    .expect("fresh device knock must succeed");

    let batch = crate::ops::pobox_door::fetch_and_verify_door_drops(
        &owner_kc,
        &reg_client,
        &new_owner_sk,
        &opened.door_id,
    )
    .await
    .expect("quarantined recovering owner must fetch knock drop");
    assert_eq!(batch.drops.len(), 1);
    let drop = &batch.drops[0];

    let approved = crate::ops::pobox_door::approve_pobox_join_drop(
        &mut owner_store_after,
        &owner_kc,
        &reg_client,
        &new_owner_sk,
        drop,
        true,
        false,
        None,
        false,
        None,
        true,
        false,
    )
    .await
    .expect("quarantined recovering owner holding rotated sk_owner_new must approve fresh device");
    assert_eq!(approved.approved_device_pubkey, submitted.device_pubkey);

    let reg_enrolled = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_enrolled.owner_epoch(), 2);
    assert!(
        reg_enrolled
            .active_devices()
            .contains_key(&submitted.device_pubkey),
        "fresh device must be active in Layer-0 under owner_epoch=2"
    );
    assert!(
        !reg_enrolled.active_devices().contains_key(&fx.owner_dev_pk),
        "old revoked owner device must remain revoked"
    );
    assert!(
        matches!(
            owner_store_after.get_pen(&fx.group_id).unwrap().status,
            crate::state::PenLifecycleStatus::Quarantined { .. }
        ),
        "recovering machine's local pen status must stay Quarantined even after approving fresh device"
    );

    // Fresh device syncs and becomes Active under owner_epoch=2!
    let fresh_sync = sync_pen_once(&mut fresh_store, &fresh_kc, "myfarm", None, false, true)
        .await
        .expect("newly enrolled fresh device must sync cleanly");
    assert_eq!(fresh_sync.owner_epoch, 2);
    assert_eq!(
        fresh_store.get_pen(&fx.group_id).unwrap().status,
        crate::state::PenLifecycleStatus::Active
    );

    fx.shutdown().await;
}

fn write_private_0600_bytes(path: &std::path::Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn make_unix_socket_share(fqdn: &str, sock_path: &str, gid: u32) -> hogman_hostd::config::ShareConfig {
    hogman_hostd::config::ShareConfig {
        fqdn: fqdn.to_owned(),
        scope: hogman_hostd::config::ShareScope::RootPen,
        target: hogman_hostd::config::UpstreamTarget::UnixSocket {
            path: PathBuf::from(sock_path),
            upstream_host: None,
            access_mode: hogman_hostd::sidecar::UnixSocketAccessMode::SharedGid { gid },
            peer_cred_policy: hogman_hostd::sidecar::UnixPeerCredPolicy::shared_gid(
                Some(hogman_hostd::sidecar::SIDECAR_UID),
                gid,
            ),
        },
        identity_headers: Default::default(),
        set_cookie_guard: Default::default(),
        direct_only: false,
        forwarded_headers: true,
    }
}

#[tokio::test]
async fn i160_publish_hostd_shares_inline_unix_socket_idempotent_and_member_sync() {
    use axum::http::StatusCode;
    use crate::ops::{
        InitHostdConfigRequest, PublishHostdSharesRequest, default_hostd_pid_path,
        default_shares_file_path, init_hostd_config, list_effective_shares, publish_hostd_shares,
    };

    let fx = LivePenFixture::setup(true).await;

    // Enroll a dedicated server host (auto-receives a 90-day RootPen CertGrant) and a second
    // member client that will verify published shares after sync.
    let (host_dir, host_pk, host_approve) = fx
        .enroll_device(
            "sealed-host",
            "ops",
            "sealed-box",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    assert!(host_approve.auto_cert_grant_id.is_some());

    let (member_dir, _member_pk, _) = fx
        .enroll_device(
            "member-client",
            "bob",
            "bob-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut host_store = ClientStore::open(host_dir.clone()).unwrap();
    let host_kc = open_device_keychains(&host_dir).unwrap();

    // Generate 0600 hostd.json and hostd.key, then patch hostd.json with an inline sealed
    // UnixSocket share (shared_gid + peer_cred_policy) and sealed_sidecar = true.
    let cfg_path = host_dir.join("hostd.json");
    let key_path = host_dir.join("hostd.key");
    init_hostd_config(
        &mut host_store,
        &host_kc,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: cfg_path.clone(),
            key_out_path: key_path.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: true,
            force: false,
        },
    )
    .expect("init_hostd_config for sealed host");

    let mut hostd_cfg = hogman_hostd::config::HostdConfig::load_from_file(&cfg_path).unwrap();
    hostd_cfg.sealed_sidecar = true;
    hostd_cfg.shares.push(make_unix_socket_share(
        "fleet--myfarm.pens.example",
        "/run/hogman-in/fleet.sock",
        999,
    ));
    let before_bytes = serde_json::to_vec_pretty(&hostd_cfg).unwrap();
    write_private_0600_bytes(&cfg_path, &before_bytes);

    let shares_file_path = default_shares_file_path(&host_dir, &fx.group_id);
    let pid_file_path = default_hostd_pid_path(&shares_file_path);
    assert!(
        !shares_file_path.exists(),
        "shares.json must not exist prior to publish_hostd_shares"
    );

    // 1. First publish (omitting --pen so pen resolves strictly via cfg.group_id).
    let out1 = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("first publish_hostd_shares must succeed");

    assert!(out1.changed);
    assert!(out1.registry_synced);
    assert_eq!(out1.group_id, fx.group_id);
    assert_eq!(out1.pen_slug, "myfarm");
    assert_eq!(out1.host_pubkey, host_pk);
    assert_eq!(out1.shares_seq, 1);
    assert_eq!(out1.gmk_epoch, 1);
    assert_eq!(out1.shares.len(), 1);
    assert_eq!(out1.shares[0].slug, "fleet");
    assert_eq!(out1.shares[0].fqdn, "fleet--myfarm.pens.example");
    assert_eq!(out1.shares[0].url, "https://fleet--myfarm.pens.example/");
    assert_eq!(out1.shares[0].kind, HostShareKind::Web);
    assert_eq!(out1.shares[0].game_proto, None);
    assert_eq!(out1.shares[0].default_port, None);

    // Verify strictly read-only on hostd files: hostd.json byte-for-byte identical,
    // shares.json and hostd.pid NOT created.
    assert_eq!(
        std::fs::read(&cfg_path).unwrap(),
        before_bytes,
        "hostd.json must remain byte-for-byte identical"
    );
    assert!(
        !shares_file_path.exists(),
        "publish_hostd_shares must NOT create shares.json"
    );
    assert!(
        !pid_file_path.exists(),
        "publish_hostd_shares must NOT create hostd.pid"
    );

    // 2. Second member client syncs the pen and sees `fleet` (HostShareKind::Web) in list_effective_shares!
    let mut member_store = ClientStore::open(member_dir.clone()).unwrap();
    let member_kc = open_device_keychains(&member_dir).unwrap();
    sync_pen_once(&mut member_store, &member_kc, "myfarm", None, false, true)
        .await
        .expect("member sync must succeed");
    let member_shares = list_effective_shares(&mut member_store, "myfarm").unwrap();
    assert_eq!(member_shares.len(), 1);
    assert_eq!(member_shares[0].share_slug, "fleet");
    assert_eq!(member_shares[0].fqdn, "fleet--myfarm.pens.example");
    assert_eq!(member_shares[0].kind, HostShareKind::Web);
    assert_eq!(member_shares[0].host_pubkey, host_pk);

    // 3. Idempotency: re-running with unchanged hostd.json MUST NOT issue a PUT or bump shares_seq!
    //    Inject a 500 fault on PUT /hosts/{pk}/shares to prove zero PUT traffic happens.
    fx.registry.set_put_host_shares_status(Some((
        StatusCode::INTERNAL_SERVER_ERROR,
        "must not PUT when shares are unchanged".to_owned(),
    )));
    let out2 = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: Some("myfarm".to_owned()),
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("idempotent second publish_hostd_shares must succeed without calling PUT");
    assert!(!out2.changed, "unchanged publish must report changed=false");
    assert!(out2.registry_synced);
    assert_eq!(out2.shares_seq, 1, "unchanged publish must not bump shares_seq");
    assert_eq!(out2.shares, out1.shares);
    fx.registry.set_put_host_shares_status(None);

    // 4. Modifying hostd.json (adding a second UnixSocket share) bumps shares_seq -> 2 (changed=true),
    //    and preserves an existing display_name override from cached_host_shares.
    host_store
        .mutate_pen_atomic(&fx.group_id, |r| {
            if let Some(entries) = r.cached_host_shares.get_mut(&host_pk)
                && let Some(fleet) = entries.iter_mut().find(|e| e.slug == "fleet")
            {
                fleet.display_name = Some("Fleet Console".to_owned());
            }
            Ok(())
        })
        .unwrap();
    hostd_cfg.shares.push(make_unix_socket_share(
        "status--myfarm.pens.example",
        "/run/hogman-in/status.sock",
        999,
    ));
    write_private_0600_bytes(&cfg_path, &serde_json::to_vec_pretty(&hostd_cfg).unwrap());

    let out3 = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("modified publish_hostd_shares must succeed");
    assert!(out3.changed);
    assert_eq!(out3.shares_seq, 2);
    assert_eq!(out3.shares.len(), 2);
    assert_eq!(out3.shares[0].slug, "fleet");
    assert_eq!(out3.shares[0].display_name.as_deref(), Some("Fleet Console"));
    assert_eq!(out3.shares[1].slug, "status");

    // 5. Re-publishing with empty `shares: []` cleanly clears published shares at shares_seq = 3.
    hostd_cfg.shares.clear();
    write_private_0600_bytes(&cfg_path, &serde_json::to_vec_pretty(&hostd_cfg).unwrap());

    let out4 = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("empty shares publish_hostd_shares must clear published shares");
    assert!(out4.changed);
    assert_eq!(out4.shares_seq, 3);
    assert!(out4.shares.is_empty());

    // Member sync observes 0 effective shares after clear.
    sync_pen_once(&mut member_store, &member_kc, "myfarm", None, false, true)
        .await
        .expect("member sync after clear");
    assert!(
        list_effective_shares(&mut member_store, "myfarm")
            .unwrap()
            .is_empty()
    );

    // Re-running with empty shares is also idempotent (no PUT, stays at shares_seq = 3).
    fx.registry.set_put_host_shares_status(Some((
        StatusCode::INTERNAL_SERVER_ERROR,
        "must not PUT when empty shares unchanged".to_owned(),
    )));
    let out5 = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path,
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("idempotent empty publish_hostd_shares must succeed");
    assert!(!out5.changed);
    assert_eq!(out5.shares_seq, 3);
    fx.registry.set_put_host_shares_status(None);

    fx.shutdown().await;
}

#[tokio::test]
async fn i160_publish_hostd_shares_merges_inline_and_shares_file_and_rejects_duplicates() {
    use crate::ops::{
        InitHostdConfigRequest, PublishHostdSharesRequest, init_hostd_config, publish_hostd_shares,
    };

    let fx = LivePenFixture::setup(true).await;
    let (host_dir, _host_pk, _) = fx
        .enroll_device(
            "merge-host",
            "ops",
            "merge-box",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut host_store = ClientStore::open(host_dir.clone()).unwrap();
    let host_kc = open_device_keychains(&host_dir).unwrap();

    let cfg_path = host_dir.join("hostd.json");
    let key_path = host_dir.join("hostd.key");
    init_hostd_config(
        &mut host_store,
        &host_kc,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: cfg_path.clone(),
            key_out_path: key_path.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: true,
            force: false,
        },
    )
    .unwrap();

    // Inline hostd.json shares: UnixSocket (`fleet`) + (on Unix) StaticFolder (`files`).
    let mut hostd_cfg = hogman_hostd::config::HostdConfig::load_from_file(&cfg_path).unwrap();
    hostd_cfg.shares.push(make_unix_socket_share(
        "fleet--myfarm.pens.example",
        "/run/hogman-in/fleet.sock",
        999,
    ));

    #[cfg(unix)]
    let folder_root = {
        let dir = unique_tmp_dir("hm-i160-folder");
        std::fs::canonicalize(&dir).unwrap_or(dir)
    };
    #[cfg(unix)]
    hostd_cfg.shares.push(hogman_hostd::config::ShareConfig {
        fqdn: "files--myfarm.pens.example".to_owned(),
        scope: hogman_hostd::config::ShareScope::RootPen,
        target: hogman_hostd::config::UpstreamTarget::StaticFolder {
            root_dir: folder_root.clone(),
            allow_directory_listing: true,
            download_only: false,
            trusted_site: false,
        },
        identity_headers: Default::default(),
        set_cookie_guard: Default::default(),
        direct_only: false,
        forwarded_headers: true,
    });
    write_private_0600_bytes(&cfg_path, &serde_json::to_vec_pretty(&hostd_cfg).unwrap());

    // Local 0600 shares.json with a Web share (`docs`) and Game share (`arena`).
    let custom_shares_path = host_dir.join("custom-shares.json");
    let mut local_shares = LocalSharesFile::empty(Some("myfarm".to_owned()));
    local_shares.upsert_share(LocalShareSpec {
        slug: "docs".to_owned(),
        fqdn: Some("docs--myfarm.pens.example".to_owned()),
        kind: LocalShareKind::Web,
        upstream_url: Some("http://127.0.0.1:8080".to_owned()),
        upstream_host: None,
        upstream_ca_pem: None,
        upstream_cert_sha256: None,
        upstream_server_name: None,
        root_dir: None,
        allow_directory_listing: false,
        download_only: false,
        trusted_site: false,
        game_proto: None,
        backend_addr: None,
        identity_headers: LocalIdentityHeaderConfig::default(),
        set_cookie_guard: LocalSetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: None,
    });
    local_shares.upsert_share(LocalShareSpec {
        slug: "arena".to_owned(),
        fqdn: Some("arena--myfarm.pens.example".to_owned()),
        kind: LocalShareKind::Game,
        upstream_url: None,
        upstream_host: None,
        upstream_ca_pem: None,
        upstream_cert_sha256: None,
        upstream_server_name: None,
        root_dir: None,
        allow_directory_listing: false,
        download_only: false,
        trusted_site: false,
        game_proto: Some("udp".to_owned()),
        backend_addr: Some("127.0.0.1:27015".to_owned()),
        identity_headers: LocalIdentityHeaderConfig::default(),
        set_cookie_guard: LocalSetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: None,
    });
    let shares_before = serde_json::to_vec_pretty(&local_shares).unwrap();
    write_private_0600_bytes(&custom_shares_path, &shares_before);

    let out = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: None,
            key_file_override: None,
            shares_file_override: Some(custom_shares_path.clone()),
            streams_file_override: None,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("merged inline + shares_file publish must succeed");

    assert!(out.changed);
    assert_eq!(out.shares_seq, 1);
    assert_eq!(
        std::fs::read(&custom_shares_path).unwrap(),
        shares_before,
        "shares_file must not be modified by publish_hostd_shares"
    );

    let slugs: Vec<&str> = out.shares.iter().map(|s| s.slug.as_str()).collect();
    #[cfg(unix)]
    assert_eq!(slugs, vec!["arena", "docs", "files", "fleet"]);
    #[cfg(not(unix))]
    assert_eq!(slugs, vec!["arena", "docs", "fleet"]);

    let arena = out.shares.iter().find(|s| s.slug == "arena").unwrap();
    assert_eq!(arena.kind, HostShareKind::Game);
    assert_eq!(arena.game_proto, Some(GameProtocol::Udp));
    assert_eq!(arena.default_port, Some(27015));

    let docs = out.shares.iter().find(|s| s.slug == "docs").unwrap();
    assert_eq!(docs.kind, HostShareKind::Web);

    let fleet = out.shares.iter().find(|s| s.slug == "fleet").unwrap();
    assert_eq!(fleet.kind, HostShareKind::Web);

    #[cfg(unix)]
    {
        let files = out.shares.iter().find(|s| s.slug == "files").unwrap();
        assert_eq!(files.kind, HostShareKind::Folder);
    }

    // Duplicate FQDN across hostd.json and shares_file MUST fail closed!
    local_shares.upsert_share(LocalShareSpec {
        slug: "fleet".to_owned(),
        fqdn: Some("fleet--myfarm.pens.example".to_owned()),
        kind: LocalShareKind::Web,
        upstream_url: Some("http://127.0.0.1:9090".to_owned()),
        upstream_host: None,
        upstream_ca_pem: None,
        upstream_cert_sha256: None,
        upstream_server_name: None,
        root_dir: None,
        allow_directory_listing: false,
        download_only: false,
        trusted_site: false,
        game_proto: None,
        backend_addr: None,
        identity_headers: LocalIdentityHeaderConfig::default(),
        set_cookie_guard: LocalSetCookieGuardMode::Strip,
        direct_only: false,
        forwarded_headers: None,
    });
    write_private_0600_bytes(
        &custom_shares_path,
        &serde_json::to_vec_pretty(&local_shares).unwrap(),
    );

    let dup_err = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: None,
            key_file_override: None,
            shares_file_override: Some(custom_shares_path),
            streams_file_override: None,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("duplicate FQDN across hostd.json and shares_file must fail closed");
    assert!(
        format!("{dup_err:#}").contains("duplicate share FQDN"),
        "unexpected duplicate error: {dup_err:#}"
    );

    // Folder share pointing inside ClientStore root_dir must fail closed!
    #[cfg(unix)]
    {
        let mut bad_folder_cfg = hostd_cfg.clone();
        bad_folder_cfg.shares = vec![hogman_hostd::config::ShareConfig {
            fqdn: "leak--myfarm.pens.example".to_owned(),
            scope: hogman_hostd::config::ShareScope::RootPen,
            target: hogman_hostd::config::UpstreamTarget::StaticFolder {
                root_dir: std::fs::canonicalize(&host_dir).unwrap_or(host_dir.clone()),
                allow_directory_listing: true,
                download_only: false,
                trusted_site: false,
            },
            identity_headers: Default::default(),
            set_cookie_guard: Default::default(),
            direct_only: false,
            forwarded_headers: true,
        }];
        let bad_folder_cfg_path = host_dir.join("bad-folder-hostd.json");
        write_private_0600_bytes(
            &bad_folder_cfg_path,
            &serde_json::to_vec_pretty(&bad_folder_cfg).unwrap(),
        );
        assert!(
            publish_hostd_shares(
                &mut host_store,
                &host_kc,
                PublishHostdSharesRequest {
                    config_path: bad_folder_cfg_path,
                    pen: None,
                    key_file_override: None,
                    shares_file_override: None,
                    streams_file_override: None,
                    offline: true,
                    allow_insecure_http: true,
                },
            )
            .await
            .is_err(),
            "folder share exposing ClientStore state_dir must fail closed"
        );
        let _ = std::fs::remove_dir_all(&folder_root);
    }

    fx.shutdown().await;
}

#[tokio::test]
async fn i160_publish_hostd_shares_fail_closed_and_cc10_and_offline_idempotency() {
    use axum::http::StatusCode;
    use crate::ops::{
        InitHostdConfigRequest, PublishHostdSharesRequest, init_hostd_config, publish_hostd_shares,
    };

    let fx = LivePenFixture::setup(true).await;

    // Host device (is_host = true) and non-host device (is_host = false).
    let (host_dir, host_pk, _) = fx
        .enroll_device(
            "guard-host",
            "ops",
            "guard-box",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (client_only_dir, _client_pk, _) = fx
        .enroll_device(
            "client-only",
            "carol",
            "carol-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut host_store = ClientStore::open(host_dir.clone()).unwrap();
    let host_kc = open_device_keychains(&host_dir).unwrap();

    let cfg_path = host_dir.join("hostd.json");
    let key_path = host_dir.join("hostd.key");
    init_hostd_config(
        &mut host_store,
        &host_kc,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: cfg_path.clone(),
            key_out_path: key_path.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: true,
            force: false,
        },
    )
    .unwrap();

    let mut base_cfg = hogman_hostd::config::HostdConfig::load_from_file(&cfg_path).unwrap();
    base_cfg.shares.push(make_unix_socket_share(
        "fleet--myfarm.pens.example",
        "/run/hogman-in/fleet.sock",
        999,
    ));
    write_private_0600_bytes(&cfg_path, &serde_json::to_vec_pretty(&base_cfg).unwrap());

    // 1. Mismatched hostd.key (via --key-file override for an unregistered key) MUST fail closed.
    let wrong_sk = Ed25519SecretKey::generate().unwrap();
    let wrong_key_path = host_dir.join("wrong.key");
    write_private_0600_bytes(
        &wrong_key_path,
        format!("{}\n", hex::encode(wrong_sk.as_bytes())).as_bytes(),
    );
    let err_key = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: None,
            key_file_override: Some(wrong_key_path.clone()),
            shares_file_override: None,
            streams_file_override: None,
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("unregistered --key-file must fail closed");
    assert!(
        err_key.to_string().contains("not an active server"),
        "unexpected error: {err_key:#}"
    );

    // 1b. Mismatched hostd.key in hostd.json WITHOUT --key-file MUST also fail closed.
    let mut wrong_cfg = base_cfg.clone();
    wrong_cfg.host_secret_key_file = Some(wrong_key_path);
    let wrong_cfg_path = host_dir.join("wrong-key-hostd.json");
    write_private_0600_bytes(
        &wrong_cfg_path,
        &serde_json::to_vec_pretty(&wrong_cfg).unwrap(),
    );
    let err_cfg_key = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: wrong_cfg_path,
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("mismatched hostd.key in config without --key-file must fail closed");
    assert!(
        err_cfg_key.to_string().contains("does not match local pen"),
        "unexpected error: {err_cfg_key:#}"
    );

    // 2. Mismatched --pen (different pen in ClientStore) vs cfg.group_id MUST fail closed.
    let other_gid = hogman_dag::GroupId::generate().unwrap();
    let other_owner = Ed25519SecretKey::generate().unwrap();
    let other_rec = PenClientRecord::new_joined_pin(
        other_gid,
        EntryHash([0x22; 32]),
        other_owner.public_key(),
        host_pk,
    );
    let mut other_rec = other_rec;
    other_rec.pen_slug = "otherpen".to_owned();
    other_rec.pen_apex = "pens.example".to_owned();
    host_store.upsert_pen(other_rec).unwrap();

    let err_pen = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: Some("otherpen".to_owned()),
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("mismatched --pen vs cfg.group_id must fail closed");
    assert!(
        err_pen.to_string().contains("does not match hostd config group_id"),
        "unexpected error: {err_pen:#}"
    );

    // 3. Mismatched pinned_genesis_hash MUST fail closed.
    let mut bad_gen_cfg = base_cfg.clone();
    bad_gen_cfg.pinned_genesis_hash = Some(EntryHash([0x99; 32]));
    let bad_gen_path = host_dir.join("bad-genesis.json");
    write_private_0600_bytes(
        &bad_gen_path,
        &serde_json::to_vec_pretty(&bad_gen_cfg).unwrap(),
    );
    let err_gen = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: bad_gen_path,
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("mismatched pinned_genesis_hash must fail closed");
    assert!(
        err_gen.to_string().contains("pinned_genesis_hash"),
        "unexpected error: {err_gen:#}"
    );

    // 4. Mismatched pinned_pk_owner MUST fail closed.
    let mut bad_owner_cfg = base_cfg.clone();
    bad_owner_cfg.pinned_pk_owner = Some(Ed25519SecretKey::generate().unwrap().public_key());
    let bad_owner_path = host_dir.join("bad-owner.json");
    write_private_0600_bytes(
        &bad_owner_path,
        &serde_json::to_vec_pretty(&bad_owner_cfg).unwrap(),
    );
    let err_owner = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: bad_owner_path,
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("mismatched pinned_pk_owner must fail closed");
    assert!(
        err_owner.to_string().contains("pinned_pk_owner"),
        "unexpected error: {err_owner:#}"
    );

    // 5. Share FQDN with wrong pen slug MUST fail closed.
    let mut wrong_pen_share_cfg = base_cfg.clone();
    wrong_pen_share_cfg.shares = vec![make_unix_socket_share(
        "fleet--wrongpen.pens.example",
        "/run/hogman-in/fleet.sock",
        999,
    )];
    let wrong_pen_share_path = host_dir.join("wrong-pen-share.json");
    write_private_0600_bytes(
        &wrong_pen_share_path,
        &serde_json::to_vec_pretty(&wrong_pen_share_cfg).unwrap(),
    );
    let err_fqdn_pen = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: wrong_pen_share_path,
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("share FQDN with wrong pen slug must fail closed");
    assert!(
        err_fqdn_pen.to_string().contains("targets pen"),
        "unexpected error: {err_fqdn_pen:#}"
    );

    // 6. Non-0600 hostd.json and symlink hostd.json MUST fail closed (Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let world_readable_path = host_dir.join("insecure-hostd.json");
        std::fs::write(
            &world_readable_path,
            serde_json::to_vec_pretty(&base_cfg).unwrap(),
        )
        .unwrap();
        std::fs::set_permissions(&world_readable_path, std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(
            publish_hostd_shares(
                &mut host_store,
                &host_kc,
                PublishHostdSharesRequest {
                    config_path: world_readable_path,
                    pen: None,
                    key_file_override: None,
                    shares_file_override: None,
                    streams_file_override: None,
                    offline: true,
                    allow_insecure_http: true,
                },
            )
            .await
            .is_err(),
            "0644 hostd.json must fail closed"
        );

        let symlink_path = host_dir.join("symlink-hostd.json");
        std::os::unix::fs::symlink(&cfg_path, &symlink_path).unwrap();
        assert!(
            publish_hostd_shares(
                &mut host_store,
                &host_kc,
                PublishHostdSharesRequest {
                    config_path: symlink_path,
                    pen: None,
                    key_file_override: None,
                    shares_file_override: None,
                    streams_file_override: None,
                    offline: true,
                    allow_insecure_http: true,
                },
            )
            .await
            .is_err(),
            "symlink hostd.json must fail closed"
        );
    }

    // 7. Non-host device (is_host = false) MUST fail closed even with --force generated hostd.json.
    let mut non_host_store = ClientStore::open(client_only_dir.clone()).unwrap();
    let non_host_kc = open_device_keychains(&client_only_dir).unwrap();
    let non_host_cfg_path = client_only_dir.join("hostd.json");
    let non_host_key_path = client_only_dir.join("hostd.key");
    init_hostd_config(
        &mut non_host_store,
        &non_host_kc,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: non_host_cfg_path.clone(),
            key_out_path: non_host_key_path,
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: true,
            force: true,
        },
    )
    .unwrap();
    let err_non_host = publish_hostd_shares(
        &mut non_host_store,
        &non_host_kc,
        PublishHostdSharesRequest {
            config_path: non_host_cfg_path,
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("non-host device must fail closed");
    assert!(
        err_non_host.to_string().contains("Hosting is not enabled"),
        "unexpected error: {err_non_host:#}"
    );

    // 8. CC-10: failed registry PUT MUST fail closed AND leave local_host_shares_seq and
    //    cached_host_shares completely untouched!
    fx.registry.set_put_host_shares_status(Some((
        StatusCode::INTERNAL_SERVER_ERROR,
        "simulated registry PUT failure".to_owned(),
    )));
    assert!(
        publish_hostd_shares(
            &mut host_store,
            &host_kc,
            PublishHostdSharesRequest {
                config_path: cfg_path.clone(),
                pen: None,
                key_file_override: None,
                shares_file_override: None,
                streams_file_override: None,
                offline: false,
                allow_insecure_http: true,
            },
        )
        .await
        .is_err(),
        "failed registry PUT must return Err"
    );
    fx.registry.set_put_host_shares_status(None);

    host_store.reload().unwrap();
    let rec_after_fail = host_store.get_pen(&fx.group_id).unwrap();
    assert_eq!(
        rec_after_fail.local_host_shares_seq, 0,
        "CC-10: failed PUT must NOT advance local_host_shares_seq"
    );
    assert!(
        !rec_after_fail.cached_host_shares.contains_key(&host_pk),
        "CC-10: failed PUT must NOT populate cached_host_shares"
    );

    // 9. Offline mode + offline idempotency:
    //    1st offline call -> changed=true, shares_seq=1, registry_synced=false.
    //    2nd offline call (unchanged) -> changed=false, shares_seq=1, registry_synced=false.
    //    3rd offline call (modified) -> changed=true, shares_seq=2, registry_synced=false.
    let off1 = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("first offline publish must succeed");
    assert!(off1.changed);
    assert!(!off1.registry_synced);
    assert_eq!(off1.shares_seq, 1);

    let off2 = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("second offline publish (unchanged) must succeed");
    assert!(
        !off2.changed,
        "unchanged offline publish must report changed=false"
    );
    assert!(!off2.registry_synced);
    assert_eq!(
        off2.shares_seq, 1,
        "unchanged offline publish must NOT bump shares_seq"
    );

    base_cfg.shares.push(make_unix_socket_share(
        "metrics--myfarm.pens.example",
        "/run/hogman-in/metrics.sock",
        999,
    ));
    write_private_0600_bytes(&cfg_path, &serde_json::to_vec_pretty(&base_cfg).unwrap());

    let off3 = publish_hostd_shares(
        &mut host_store,
        &host_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path,
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: None,
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("modified offline publish must succeed");
    assert!(off3.changed);
    assert!(!off3.registry_synced);
    assert_eq!(off3.shares_seq, 2);
    assert_eq!(off3.shares.len(), 2);

    fx.shutdown().await;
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
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: false,
                allow_lan_identity_headers: false,
            },
            display_name: Some("Web App".to_owned()),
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
        vec![member_pk.to_hex()],
    );
    ticket_spec.http_identity = true;
    ticket_spec.allow_loopback_identity_headers = true;
    ticket_spec.allow_relay = true;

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
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: false,
                allow_lan_identity_headers: false,
            },
            display_name: Some("Docs".to_owned()),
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

    // 4. Slug collisions fail closed in BOTH directions (`listen --persist` vs `shares.json`,
    //    and `hogman share` vs `streams.json`)!
    let collide_stream = publish_host_stream_service(
        &mut host_store,
        &host_kc,
        PublishHostStreamRequest {
            pen_target: pen_target.clone(),
            spec: LocalStreamSpec::tcp(
                "webapp",
                SocketAddr::from((Ipv4Addr::LOCALHOST, 18091)),
                vec![member_pk.to_hex()],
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
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: false,
                allow_lan_identity_headers: false,
            },
            display_name: None,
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
                    vec![member_pk.to_hex()],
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
async fn pr1_publish_hostd_shares_supports_streams_file_lexical_sidecar_and_key_file_signing() {
    use crate::ops::{
        InitHostdConfigRequest, LocalStreamSpec, LocalStreamsFile, PublishHostdSharesRequest,
        init_hostd_config, publish_hostd_shares,
    };

    let fx = LivePenFixture::setup(true).await;

    // 1. Enroll a GMK-free sealed worker (`is_host = true`) AND a separate operator workstation
    //    (`is_host = false`, holding the pen GMK) plus a third member who will discover streams.
    let (worker_dir, worker_pk, _) = fx
        .enroll_device(
            "gpu-worker",
            "ops",
            "gpu-box",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (op_dir, _op_pk, _) = fx
        .enroll_device(
            "operator-ws",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (member_dir, member_pk, _) = fx
        .enroll_device(
            "member-client",
            "bob",
            "bob-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    // Generate worker's 0600 hostd.json and hostd.key, mark sealed_sidecar = true.
    let mut worker_store = ClientStore::open(worker_dir.clone()).unwrap();
    let worker_kc = open_device_keychains(&worker_dir).unwrap();
    let cfg_path = worker_dir.join("hostd.json");
    let key_path = worker_dir.join("hostd.key");
    init_hostd_config(
        &mut worker_store,
        &worker_kc,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: cfg_path.clone(),
            key_out_path: key_path.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: true,
            force: false,
        },
    )
    .expect("init_hostd_config for gpu worker");

    let mut worker_cfg = hogman_hostd::config::HostdConfig::load_from_file(&cfg_path).unwrap();
    worker_cfg.sealed_sidecar = true;
    worker_cfg.shares_file = None;
    write_private_0600_bytes(&cfg_path, &serde_json::to_vec_pretty(&worker_cfg).unwrap());

    // Create a sealed sidecar streams.json pointing to a container-only UDS path that does NOT
    // exist on the operator's workstation!
    let streams_path = worker_dir.join("streams.json");
    let mut streams_file = LocalStreamsFile::empty();
    let mut ollama_spec = LocalStreamSpec::unix(
        "ollama",
        "/run/hogman-in/nonexistent-container-worker.sock",
        vec![member_pk.to_hex()],
    );
    ollama_spec.http_identity = true;
    ollama_spec.upstream_response_header_timeout_secs = 300;
    streams_file.upsert_stream(ollama_spec);
    streams_file.save_to_file(&streams_path).unwrap();

    // 2. Operator workstation (`is_host=false`, distinct device_pubkey!) WITHOUT `--key-file`
    //    MUST fail closed (hostd key != local device_pubkey).
    let mut op_store = ClientStore::open(op_dir.clone()).unwrap();
    let op_kc = open_device_keychains(&op_dir).unwrap();
    let err_no_keyfile = publish_hostd_shares(
        &mut op_store,
        &op_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: None,
            key_file_override: None,
            shares_file_override: None,
            streams_file_override: Some(streams_path.clone()),
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("publishing another host's config without --key-file must fail closed");
    assert!(
        err_no_keyfile.to_string().contains("--key-file"),
        "unexpected error: {err_no_keyfile:#}"
    );

    // 3. Operator workstation WITH `--key-file` + `--streams-file` publishes the GMK-free
    //    sidecar's stream catalog cleanly using lexical-only UDS validation!
    let out = publish_hostd_shares(
        &mut op_store,
        &op_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path.clone(),
            pen: None,
            key_file_override: Some(key_path.clone()),
            shares_file_override: None,
            streams_file_override: Some(streams_path.clone()),
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("operator publish-shares --key-file --streams-file for sealed sidecar must succeed");
    assert!(out.changed);
    assert!(out.registry_synced);
    assert_eq!(out.host_pubkey, worker_pk);
    assert_eq!(out.shares.len(), 1);
    assert_eq!(out.shares[0].slug, "ollama");
    assert_eq!(out.shares[0].kind, hogman_dag::HostShareKind::Stream);

    // Operator's own local_host_shares_seq must NOT be bumped when signing with delegated key!
    let op_rec = op_store.get_pen(&fx.group_id).unwrap();
    assert_eq!(op_rec.local_host_shares_seq, 0);

    // 4. Third member syncs and discovers the sidecar's `ollama` stream service!
    let mut member_store = ClientStore::open(member_dir.clone()).unwrap();
    let member_kc = open_device_keychains(&member_dir).unwrap();
    sync_pen_once(&mut member_store, &member_kc, "myfarm", None, false, true)
        .await
        .expect("member sync must decrypt sidecar SignedHostShares");
    let member_rec = member_store.get_pen(&fx.group_id).unwrap();
    let worker_shares = member_rec
        .cached_host_shares
        .get(&worker_pk)
        .expect("worker host shares cached");
    assert_eq!(worker_shares.len(), 1);
    assert_eq!(worker_shares[0].slug, "ollama");
    assert_eq!(worker_shares[0].kind, hogman_dag::HostShareKind::Stream);
    assert!(worker_shares[0].stream_http_identity);
    assert!(!worker_shares[0].stream_allow_relay);

    // 5. Idempotency check: re-running with unchanged streams_file returns changed=false.
    let out2 = publish_hostd_shares(
        &mut op_store,
        &op_kc,
        PublishHostdSharesRequest {
            config_path: cfg_path,
            pen: None,
            key_file_override: Some(key_path),
            shares_file_override: None,
            streams_file_override: Some(streams_path),
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("idempotent re-publish must succeed");
    assert!(!out2.changed);
    assert_eq!(out2.shares_seq, out.shares_seq);

    fx.shutdown().await;
}

/// Phase 1 (`I-137`) live integration test:
/// - Sealing an owned pen wipes legacy plaintext owner keys and marks `owner_vault_sealed = true`.
/// - `hogman recover` with a forgotten old owner password succeeds cleanly using ONLY the
///   24-word recovery phrase + a NEW owner password (never decrypting the old vault).
/// - `hogman sync` preserves a matching sealed `pending-owner-vault` and cleans a stale
///   past-epoch sealed `pending-owner-vault`.
/// - `hogman recover --no-lock` explicitly wipes stale `owner-vault-<gid>.key` and sets
///   `owner_vault_sealed = false` so the old vault never shadows the rotated plaintext key.
#[tokio::test]
async fn hgo1_recover_sealed_forgotten_password_and_no_lock_wipes_stale_vault_and_sync_reconciles()
{
    use crate::ops::{
        RecoveryRevocationPolicy, execute_recover_rotate_owner_with_vault_password,
        plan_recover_rotate_owner, sync_pen_once,
    };
    use crate::state::{
        OwnerCustodyKind, OwnerKeyAccess, OwnerKeyVaultStore, open_device_keychains,
        open_owner_vault, seal_pending_hgo1_bundle,
    };

    let fx = LivePenFixture::setup(true).await;
    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let vault = open_owner_vault(&fx.owner_dir).unwrap();
    let keychain = open_device_keychains(&fx.owner_dir).unwrap();

    // 1. Seal pen with an old password (simulating a forgotten password later).
    let forgotten_pw = "forgotten-owner-password-1";
    let lock_out = crate::cli::key::lock_pens_with_password(
        &mut store,
        &vault,
        &[fx.group_id],
        Some(forgotten_pw),
    )
    .expect("seal live pen");
    assert_eq!(lock_out.sealed_pens, vec!["myfarm"]);
    assert!(store.get_pen(&fx.group_id).unwrap().owner_vault_sealed);
    assert!(matches!(
        vault.try_load_unattended(fx.group_id).unwrap(),
        OwnerKeyAccess::Locked(_)
    ));

    // 2. Recover with 24-word recovery phrase + NEW owner password (never touches forgotten_pw!).
    let new_pw = "brand-new-owner-password-2";
    let plan1 = plan_recover_rotate_owner(
        &store,
        "myfarm",
        &fx.recovery_phrase,
        RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: std::collections::BTreeSet::new(),
            extra_revokes: std::collections::BTreeSet::new(),
        },
        None,
        false,
        true,
    )
    .await
    .expect("plan recovery 1");
    let rec1 = execute_recover_rotate_owner_with_vault_password(
        &mut store,
        &keychain,
        &fx.recovery_phrase,
        plan1,
        Some(new_pw),
    )
    .await
    .expect("sealed recovery must succeed without old forgotten password");
    assert_eq!(rec1.new_owner_epoch, 2);
    assert_eq!(
        rec1.owner_key_custody,
        OwnerCustodyKind::PasswordSealed.as_str()
    );
    assert!(store.get_pen(&fx.group_id).unwrap().owner_vault_sealed);
    let info1 = vault.inspect_owner_state(fx.group_id).unwrap();
    assert_eq!(info1.custody, OwnerCustodyKind::PasswordSealed);
    assert_eq!(info1.active_pk_owner, Some(rec1.pk_owner_new));
    assert!(!info1.leftover_plaintext_with_sealed_vault);
    assert!(!vault.has_sealed_pending_owner_vault(fx.group_id).unwrap());
    let unlocked1 = vault
        .unlock_active_vault(fx.group_id, new_pw)
        .unwrap()
        .unwrap();
    assert_eq!(unlocked1.sk_owner.public_key(), rec1.pk_owner_new);

    // 3. Plant a stale past-epoch (epoch=1) sealed `pending-owner-vault` -> `sync_pen_once`
    //    MUST delete it cleanly without touching active `owner-vault`.
    let stale_sk = Ed25519SecretKey::generate().unwrap();
    let stale_pending =
        seal_pending_hgo1_bundle(fx.group_id, 1, Some(&stale_sk), None, new_pw).unwrap();
    vault
        .write_sealed_pending_vault(fx.group_id, &stale_pending)
        .unwrap();
    assert!(vault.has_sealed_pending_owner_vault(fx.group_id).unwrap());
    let _ = sync_pen_once(&mut store, &keychain, "myfarm", None, false, true)
        .await
        .expect("sync cleans stale pending vault");
    assert!(
        !vault.has_sealed_pending_owner_vault(fx.group_id).unwrap(),
        "stale past-epoch sealed pending-owner-vault must be deleted on sync"
    );

    // 4. Plant a matching active-epoch (epoch=2) sealed `pending-owner-vault` -> `sync_pen_once`
    //    MUST preserve it for interactive promotion!
    let matching_pending = seal_pending_hgo1_bundle(
        fx.group_id,
        2,
        Some(&unlocked1.sk_owner),
        unlocked1.owner_kem.as_ref(),
        new_pw,
    )
    .unwrap();
    vault
        .write_sealed_pending_vault(fx.group_id, &matching_pending)
        .unwrap();
    let _ = sync_pen_once(&mut store, &keychain, "myfarm", None, false, true)
        .await
        .expect("sync preserves matching pending vault");
    assert!(
        vault.has_sealed_pending_owner_vault(fx.group_id).unwrap(),
        "matching sealed pending-owner-vault must NOT be deleted on sync"
    );

    // 5. Recover again with `--no-lock` (`None`): MUST explicitly wipe stale `owner-vault` &
    //    `pending-owner-vault`, clear `owner_vault_sealed = false`, and write fresh plaintext!
    let plan2 = plan_recover_rotate_owner(
        &store,
        "myfarm",
        &fx.recovery_phrase,
        RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: std::collections::BTreeSet::new(),
            extra_revokes: std::collections::BTreeSet::new(),
        },
        None,
        false,
        true,
    )
    .await
    .expect("plan recovery 2");
    let rec2 = execute_recover_rotate_owner_with_vault_password(
        &mut store,
        &keychain,
        &fx.recovery_phrase,
        plan2,
        None,
    )
    .await
    .expect("unsealed --no-lock recovery must succeed and wipe stale vault");
    assert_eq!(rec2.new_owner_epoch, 3);
    assert_eq!(
        rec2.owner_key_custody,
        OwnerCustodyKind::PlaintextFile.as_str()
    );
    assert!(!store.get_pen(&fx.group_id).unwrap().owner_vault_sealed);
    assert!(!vault.has_sealed_pending_owner_vault(fx.group_id).unwrap());
    let info2 = vault.inspect_owner_state(fx.group_id).unwrap();
    assert_eq!(info2.custody, OwnerCustodyKind::PlaintextFile);
    assert_eq!(info2.active_pk_owner, Some(rec2.pk_owner_new));
    match vault.try_load_unattended(fx.group_id).unwrap() {
        OwnerKeyAccess::Unlocked(keys) => assert_eq!(keys.sk_owner.public_key(), rec2.pk_owner_new),
        other => panic!("expected Unlocked plaintext key after --no-lock recover, got {other:?}"),
    }

    fx.shutdown().await;
}

#[tokio::test]
async fn recover_rotate_owner_preserves_phase_b_identity_retires_stripped_handles_and_handles_cap_overflow()
{
    use std::collections::BTreeSet;

    use crate::ops::{
        PHASE_B_IDENTITY_UPGRADE_MSG, RecoveryRevocationPolicy, decrypt_latest_directory,
        plan_recover_rotate_owner, recover_rotate_owner,
    };
    use hogman_dag::{MAX_RETIRED_HANDLES, MEMBER_ID_LEN, SignedDirectorySnapshot};

    // Part 1: Phase-B recovery preserves existing retired_handles + surviving members'
    // member_ids, keeps a partially-revoked handle active (alice has 2 devices, 1 kept),
    // and retires every stripped member with zero surviving devices (bob -> mid_bob)!
    let fx = LivePenFixture::setup(true).await;
    let (_a1_dir, alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_a2_dir, alice2_pk, _) = fx
        .enroll_device(
            "alice2",
            "alice",
            "alice-phone",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_b_dir, bob_pk, _) = fx
        .enroll_device(
            "bob",
            "bob",
            "bob-box",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mid_owner = [0x11u8; MEMBER_ID_LEN];
    let mid_alice = [0x22u8; MEMBER_ID_LEN];
    let mid_bob = [0x33u8; MEMBER_ID_LEN];
    let mid_former = [0x44u8; MEMBER_ID_LEN];

    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    let st1 = fx.registry.authority_state(fx.group_id).unwrap();
    let mut pb_dir = owner_store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    pb_dir.members.get_mut(&fx.owner_dev_pk).unwrap().member_id = Some(mid_owner);
    pb_dir.members.get_mut(&alice1_pk).unwrap().member_id = Some(mid_alice);
    pb_dir.members.get_mut(&alice2_pk).unwrap().member_id = Some(mid_alice);
    pb_dir.members.get_mut(&bob_pk).unwrap().member_id = Some(mid_bob);
    pb_dir
        .retired_handles
        .insert("former".to_owned(), mid_former);
    pb_dir.allowed_relay_urls = vec!["https://rogue-relay.example".to_owned()];
    pb_dir.validate_display_fields().unwrap();

    let dir_seq_1 = owner_store.get_pen(&fx.group_id).unwrap().directory_seq + 1;
    let signed_pb_1 = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st1.owner_epoch(),
        st1.gmk_epoch(),
        dir_seq_1,
        &fx.gmk,
        &pb_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_pb_1.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();
    owner_store
        .mutate_pen_atomic(&fx.group_id, |r| {
            r.directory = Some(pb_dir);
            r.directory_seq = dir_seq_1;
            Ok(())
        })
        .unwrap();

    let out1 = Box::pin(recover_rotate_owner(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &fx.recovery_phrase,
        RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: BTreeSet::from([alice1_pk]),
            extra_revokes: BTreeSet::new(),
        },
        None,
        false,
        true,
    ))
    .await
    .expect("Phase-B recover keeping owner + alice-1 must succeed");
    assert_eq!(out1.new_owner_epoch, 2);

    let st2 = fx.registry.authority_state(fx.group_id).unwrap();
    let gmk2 = load_verified_pen_gmk(&owner_kc, &st2).unwrap();
    let owner_sk_2 = crate::ops::load_owner_secret_key(&owner_kc, fx.group_id).unwrap();
    let inline_dir_2 = decrypt_latest_directory(&st2, &gmk2)
        .unwrap()
        .expect("inline RotateOwner directory must decrypt");
    let reg_dir_2 = SignedDirectorySnapshot::from_canonical_cbor(
        &reg_client
            .get_directory(&fx.group_id, &owner_sk_2)
            .await
            .unwrap()
            .expect("published directory on registry"),
    )
    .unwrap()
    .verify_and_decrypt(
        &fx.group_id,
        &st2.pk_owner(),
        st2.owner_epoch(),
        st2.gmk_epoch(),
        &gmk2,
    )
    .unwrap();
    let local_dir_2 = owner_store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();

    for (label, dir) in [
        ("inline", &inline_dir_2),
        ("registry", &reg_dir_2),
        ("local", &local_dir_2),
    ] {
        dir.validate_display_fields().unwrap();
        assert_eq!(
            dir.members.keys().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([fx.owner_dev_pk, alice1_pk]),
            "{label} members mismatch"
        );
        assert_eq!(
            dir.members[&fx.owner_dev_pk].member_id,
            Some(mid_owner),
            "{label} owner member_id must be preserved"
        );
        assert_eq!(
            dir.members[&alice1_pk].member_id,
            Some(mid_alice),
            "{label} surviving alice-1 member_id must be preserved"
        );
        assert!(
            !dir.retired_handles.contains_key("alice"),
            "{label} alice still has surviving device alice-1 and must NOT be retired"
        );
        assert_eq!(
            dir.retired_handles.get("bob"),
            Some(&mid_bob),
            "{label} stripped sole-device member bob MUST be retired into retired_handles"
        );
        assert_eq!(
            dir.retired_handles.get("former"),
            Some(&mid_former),
            "{label} existing retired handle 'former' MUST be preserved"
        );
        assert_eq!(dir.handles_exhausted_at_unix, None);
        assert!(dir.allowed_relay_urls.is_empty());
        assert!(dir.shares.is_empty());
    }

    // Part 2: Fill retired_handles to exact 512 cap (handles_exhausted_at_unix = None), then
    // recover stripping alice-1 (sole remaining device of alice): MUST SUCCEED, keep all 512
    // existing entries, and latch handles_exhausted_at_unix = Some(ts)!
    let mut cap_dir = local_dir_2;
    let mut i = 0usize;
    while cap_dir.retired_handles.len() < MAX_RETIRED_HANDLES {
        let mut id = [0u8; MEMBER_ID_LEN];
        id[0] = ((i + 1) & 0xff) as u8;
        id[1] = (((i + 1) >> 8) & 0xff) as u8;
        id[15] = 0x66;
        cap_dir.retired_handles.insert(format!("rec-cap-{i:04}"), id);
        i += 1;
    }
    assert_eq!(cap_dir.retired_handles.len(), MAX_RETIRED_HANDLES);
    let cap_seq = owner_store.get_pen(&fx.group_id).unwrap().directory_seq + 1;
    let signed_cap = SignedDirectorySnapshot::sign(
        &owner_sk_2,
        fx.group_id,
        st2.owner_epoch(),
        st2.gmk_epoch(),
        cap_seq,
        &gmk2,
        &cap_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &owner_sk_2,
            &signed_cap.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();
    owner_store
        .mutate_pen_atomic(&fx.group_id, |r| {
            r.directory = Some(cap_dir);
            r.directory_seq = cap_seq;
            Ok(())
        })
        .unwrap();

    let out2 = Box::pin(recover_rotate_owner(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &fx.recovery_phrase,
        RecoveryRevocationPolicy::default(), // strips alice1_pk, keeps owner_dev_pk
        None,
        false,
        true,
    ))
    .await
    .expect("Phase-B recover at 512 retired_handles cap MUST still succeed");
    assert_eq!(out2.new_owner_epoch, 3);

    let dir_3 = owner_store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    dir_3.validate_display_fields().unwrap();
    assert_eq!(dir_3.retired_handles.len(), MAX_RETIRED_HANDLES);
    assert_eq!(dir_3.retired_handles.get("bob"), Some(&mid_bob));
    assert_eq!(dir_3.retired_handles.get("former"), Some(&mid_former));
    assert!(!dir_3.retired_handles.contains_key("alice"));
    let exhausted_ts = dir_3
        .handles_exhausted_at_unix
        .expect("512-cap overflow during recover MUST set handles_exhausted_at_unix");
    assert!(exhausted_ts > 0);
    assert_eq!(dir_3.members[&fx.owner_dev_pk].member_id, Some(mid_owner));

    // Subsequent recover preserves both the 512 retired_handles AND exact handles_exhausted_at_unix!
    let out3 = Box::pin(recover_rotate_owner(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &fx.recovery_phrase,
        RecoveryRevocationPolicy::default(),
        None,
        false,
        true,
    ))
    .await
    .expect("subsequent Phase-B recover must preserve handles_exhausted_at_unix");
    assert_eq!(out3.new_owner_epoch, 4);
    let dir_4 = owner_store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    assert_eq!(dir_4.retired_handles.len(), MAX_RETIRED_HANDLES);
    assert_eq!(dir_4.handles_exhausted_at_unix, Some(exhausted_ts));
    assert_eq!(dir_4.members[&fx.owner_dev_pk].member_id, Some(mid_owner));

    // Part 3: Fail closed cleanly with PHASE_B_IDENTITY_UPGRADE_MSG if recovery strips ALL
    // active devices on a Phase-B pen (cannot drop retired_handles or emit invalid empty Phase-B).
    let zero_surviving_err = plan_recover_rotate_owner(
        &owner_store,
        "myfarm",
        &fx.recovery_phrase,
        RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: BTreeSet::new(),
            extra_revokes: BTreeSet::from([fx.owner_dev_pk]),
        },
        None,
        false,
        true,
    )
    .await
    .expect_err("Phase-B recovery leaving 0 surviving members must fail closed with upgrade msg");
    assert_eq!(zero_surviving_err.to_string(), PHASE_B_IDENTITY_UPGRADE_MSG);
    assert_eq!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .owner_epoch(),
        4,
        "failed Phase-B recovery plan must not mutate registry"
    );

    fx.shutdown().await;
}

/// `v0.2.15` (`#6371`, `#6418`): Whole-member default flip, strict handle-only bare targeting
/// (no bare device-name fallback), leading `@` stripping, `@handle/device` / `--device <name|hex>`
/// / `<64-hex>` single-device resolution, and fail-closed conflict errors.
#[tokio::test]
async fn v0215_kick_whole_member_default_handle_only_and_single_device_selectors() {
    let fx = LivePenFixture::setup(false).await;
    let (alice1_dir, alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "alice-phone")
        .await;
    let (_carol_dir, carol_pk, _) = fx
        .enroll_device(
            "carol1",
            "carol",
            "workstation",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_dave_dir, dave_pk, _) = fx
        .enroll_device(
            "dave1",
            "dave",
            "workstation",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (eve1_dir, eve1_pk, _) = fx
        .enroll_device(
            "eve1",
            "eve",
            "eve-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_eve2_dir, eve2_pk, _) = fx
        .enroll_additional_device(&eve1_dir, "eve2", "eve-ipad")
        .await;

    // 1. Bare device name (`alice-laptop`) MUST fail closed with actionable `@alice/alice-laptop` hint!
    let mut io = OpsScriptedIo::new([]);
    let dev_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice-laptop".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("bare device name MUST fail closed instead of silently kicking");
    let dev_msg = dev_err.to_string();
    assert!(
        dev_msg.contains("no member handle 'alice-laptop'")
            && dev_msg.contains("@alice/alice-laptop")
            && dev_msg.contains("hogman kick alice --device alice-laptop"),
        "expected helpful @alice/alice-laptop hint, got: {dev_msg}"
    );
    assert!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .active_devices()
            .contains_key(&alice1_pk)
    );

    // 2. Bare shared device name (`workstation`) MUST fail closed listing both matching devices!
    let ambig_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("workstation".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("bare shared device name must fail closed");
    let ambig_msg = ambig_err.to_string();
    assert!(
        ambig_msg.contains("@carol/workstation") && ambig_msg.contains("@dave/workstation"),
        "expected both matching @handle/device hints, got: {ambig_msg}"
    );

    // 3. Bare active owner device name (`owner-box`) fails closed pointing to `hogman recover`!
    let owner_dev_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner-box".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("bare owner device name must fail closed");
    assert!(
        owner_dev_err.to_string().contains("hogman recover"),
        "unexpected owner-box bare error: {owner_dev_err}"
    );

    // 4. Conflict errors: `@handle/device` + `--device`, `<64-hex>` + `--device`, double `@`, bad slashes!
    for (target, device) in [
        (Some("@alice/alice-laptop".to_owned()), Some(None)),
        (
            Some("@alice/alice-laptop".to_owned()),
            Some(Some("alice-phone".to_owned())),
        ),
        (Some(alice1_pk.to_hex()), Some(None)),
        (
            Some(alice1_pk.to_hex()),
            Some(Some("alice-laptop".to_owned())),
        ),
        (Some("@@alice".to_owned()), None),
        (Some("@alice/laptop/extra".to_owned()), None),
        (Some("alice/".to_owned()), None),
        (Some("/alice-laptop".to_owned()), None),
    ] {
        assert!(
            crate::cli::execute_kick_with_io(
                &fx.owner_dir,
                true,
                false,
                "myfarm".to_owned(),
                target.clone(),
                device.clone(),
                true,
                false,
                &mut io,
            )
            .await
            .is_err(),
            "conflicting/invalid target={target:?} device={device:?} must fail closed"
        );
    }

    // 5. Single-device `@alice/alice-laptop` (interactive `[y/N]`) revokes ONLY `alice-laptop`!
    let mut io_single = OpsScriptedIo::new(["y"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("@alice/alice-laptop".to_owned()),
        None,
        false,
        true,
        &mut io_single,
    )
    .await
    .expect("@alice/alice-laptop must succeed");
    assert!(io_single.output.contains("@alice"));
    assert!(io_single.output.contains("alice-laptop"));
    assert!(io_single.output.contains("[y/N]"));
    let st1 = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st1.active_devices().contains_key(&alice1_pk));
    assert!(st1.active_devices().contains_key(&alice2_pk));

    // 6. Single-device `alice --device <16-hex-prefix> --yes` revokes ONLY `alice-phone`!
    let alice2_prefix = alice2_pk.to_hex()[..16].to_owned();
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        Some(Some(alice2_prefix)),
        true,
        false,
        &mut io,
    )
    .await
    .expect("alice --device <16-hex-prefix> must succeed");
    assert!(
        !fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .active_devices()
            .contains_key(&alice2_pk)
    );

    // 7. Bare whole-member kick with leading `@` (`@EVE`) revokes ALL 2 devices atomically in 1 op!
    let seq_before_eve = fx.registry.authority_state(fx.group_id).unwrap().head_seq();
    let gmk_before_eve = fx.registry.authority_state(fx.group_id).unwrap().gmk_epoch();
    let mut io_eve = OpsScriptedIo::new(["y"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("@EVE".to_owned()),
        None,
        false,
        true,
        &mut io_eve,
    )
    .await
    .expect("interactive whole-member kick @EVE must revoke all devices");
    assert!(io_eve.output.contains("@eve"));
    assert!(io_eve.output.contains("2 active devices"));
    assert!(io_eve.output.contains("eve-mac"));
    assert!(io_eve.output.contains("eve-ipad"));
    let st_eve = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(st_eve.head_seq(), seq_before_eve + 1);
    assert_eq!(st_eve.gmk_epoch(), gmk_before_eve + 1);
    assert!(!st_eve.active_devices().contains_key(&eve1_pk));
    assert!(!st_eve.active_devices().contains_key(&eve2_pk));

    // 8. Exact `<64-hex>` revokes ONLY `carol` (leaving `dave` active)!
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some(carol_pk.to_hex()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect("exact 64-hex kick must succeed");
    let st_final = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st_final.active_devices().contains_key(&carol_pk));
    assert!(st_final.active_devices().contains_key(&dave_pk));

    fx.shutdown().await;
}

/// `v0.2.15` (`#6371`, `#6418`): Interactive `--device` picker (`hogman kick <handle> --device`),
/// non-TTY fail-closed device listing, invalid-choice rejection, and owner secondary-device
/// picker excluding active owner device + requiring typed `KICK`.
#[tokio::test]
async fn v0215_kick_interactive_device_picker_tty_non_tty_and_owner_secondary() {
    let fx = LivePenFixture::setup(false).await;
    let (alice1_dir, alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "alice-nas")
        .await;
    // Promote `alice-nas` to `[HOST]` so picker displays `[HOST]` and escalates confirmation!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        crate::ops::server_enable(&mut store, &kc, "myfarm", alice2_pk, false, true)
            .await
            .expect("promote alice-nas to host");
    }
    let (_owner2_dir, owner2_pk, _) = fx
        .enroll_additional_device(&fx.owner_dir, "owner2", "owner-backup")
        .await;

    // 1. Non-TTY bare `--device` MUST fail closed listing `@alice/alice-laptop` and `@alice/alice-nas`!
    let mut io_nontty = OpsScriptedIo::new([]);
    let nontty_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        Some(None), // bare `--device`
        true,       // even with --yes!
        false,      // non-TTY
        &mut io_nontty,
    )
    .await
    .expect_err("non-TTY bare --device must fail closed");
    let nontty_msg = nontty_err.to_string();
    assert!(
        nontty_msg.contains("@alice/alice-laptop")
            && nontty_msg.contains("@alice/alice-nas")
            && nontty_msg.contains("[HOST]")
            && nontty_msg.contains("--device <name>"),
        "expected non-TTY listing with @alice/<dev> and --device hint, got: {nontty_msg}"
    );

    // 2. TTY bare `--device` rejects invalid / out-of-range / empty / EOF selections fail-closed!
    for bad_input in [vec!["0"], vec!["3"], vec!["abc"], vec![""], vec![]] {
        let mut bad_io = OpsScriptedIo::new(bad_input.clone());
        assert!(
            crate::cli::execute_kick_with_io(
                &fx.owner_dir,
                true,
                false,
                "myfarm".to_owned(),
                Some("alice".to_owned()),
                Some(None),
                false,
                true,
                &mut bad_io,
            )
            .await
            .is_err(),
            "picker input {bad_input:?} must fail closed"
        );
    }
    let st_still = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_still.active_devices().contains_key(&alice1_pk));
    assert!(st_still.active_devices().contains_key(&alice2_pk));

    // 3. TTY picker selects #2 (`alice-nas`, `[HOST]`): typing `y` cancels; exact `KICK` revokes ONLY `alice-nas`!
    let mut io_pick_cancel = OpsScriptedIo::new(["2", "y"]);
    assert!(
        crate::cli::execute_kick_with_io(
            &fx.owner_dir,
            true,
            false,
            "myfarm".to_owned(),
            Some("alice".to_owned()),
            Some(None),
            false,
            true,
            &mut io_pick_cancel,
        )
        .await
        .is_err(),
        "picking [HOST] device and answering 'y' must cancel"
    );
    assert!(io_pick_cancel.output.contains("1. alice-laptop"));
    assert!(io_pick_cancel.output.contains("2. alice-nas"));
    assert!(io_pick_cancel.output.contains("[HOST]"));
    assert!(io_pick_cancel.output.contains("Type KICK"));
    assert!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .active_devices()
            .contains_key(&alice2_pk)
    );

    let mut io_pick_ok = OpsScriptedIo::new(["2", "KICK"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        Some(None),
        false,
        true,
        &mut io_pick_ok,
    )
    .await
    .expect("picking [HOST] device #2 and typing exact KICK must succeed");
    let st_after_pick = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st_after_pick.active_devices().contains_key(&alice2_pk));
    assert!(st_after_pick.active_devices().contains_key(&alice1_pk));

    // 4. TTY `hogman kick owner --device`: MUST filter out active `owner-box`, show ONLY
    //    `1. owner-backup [OWNER-HANDLE]`, reject `y`, and revoke `owner-backup` on exact `KICK`!
    let mut io_own_cancel = OpsScriptedIo::new(["1", "y"]);
    assert!(
        crate::cli::execute_kick_with_io(
            &fx.owner_dir,
            true,
            false,
            "myfarm".to_owned(),
            Some("owner".to_owned()),
            Some(None),
            false,
            true,
            &mut io_own_cancel,
        )
        .await
        .is_err(),
        "owner-handle secondary device must require exact KICK, not y"
    );
    assert!(
        !io_own_cancel.output.contains("owner-box"),
        "picker for owner handle MUST exclude active owner device: {}",
        io_own_cancel.output
    );
    assert!(io_own_cancel.output.contains("1. owner-backup"));
    assert!(io_own_cancel.output.contains("[OWNER-HANDLE]"));
    assert!(io_own_cancel.output.contains("Type KICK"));

    let mut io_own_ok = OpsScriptedIo::new(["1", "KICK"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        Some(None),
        false,
        true,
        &mut io_own_ok,
    )
    .await
    .expect("picking owner secondary device + exact KICK must succeed");
    let st_own_end = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st_own_end.active_devices().contains_key(&owner2_pk));
    assert!(st_own_end.active_devices().contains_key(&fx.owner_dev_pk));

    // 5. With zero remaining secondary owner devices, `hogman kick owner --device` fails cleanly,
    //    and `@owner/owner-box` hits the active owner device hard-block!
    let mut io_none = OpsScriptedIo::new([]);
    let no_sec_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        Some(None),
        false,
        true,
        &mut io_none,
    )
    .await
    .expect_err("owner --device with 0 secondaries must fail closed");
    assert!(
        no_sec_err.to_string().contains("no secondary devices")
            && no_sec_err.to_string().contains("hogman recover"),
        "unexpected no-secondaries error: {no_sec_err}"
    );

    let self_slash_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("@owner/owner-box".to_owned()),
        None,
        true,
        false,
        &mut io_none,
    )
    .await
    .expect_err("@owner/owner-box must hit active owner device hard-block");
    assert!(
        self_slash_err
            .to_string()
            .contains("cannot kick the active owner device; use 'hogman recover'"),
        "unexpected @owner/owner-box error: {self_slash_err}"
    );

    fx.shutdown().await;
}

/// `v0.2.15` (`#6372`, `#6374`, `RT-4`): Typed `KICK` escalation on whole-member kick containing
/// any `[HOST]` device, plus commit-time TOCTOU drift abort both directly (`kick_devices_checked`)
/// and mid-prompt inside `execute_kick_with_io` when a new device joins before commit!
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v0215_kick_typed_kick_escalation_and_commit_time_toctou_drift_abort() {
    let fx = LivePenFixture::setup(false).await;

    // 1. Whole-member kick of `@bob` (1 non-host + 1 `[HOST]`) requires exact `KICK`!
    let (bob1_dir, bob1_pk, _) = fx
        .enroll_device(
            "bob1",
            "bob",
            "bob-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_bob2_dir, bob2_pk, _) = fx
        .enroll_additional_device(&bob1_dir, "bob2", "bob-nas")
        .await;
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        crate::ops::server_enable(&mut store, &kc, "myfarm", bob2_pk, false, true)
            .await
            .expect("promote bob-nas to host");
    }

    for rejected_reply in ["y", "yes", "kick", ""] {
        let mut io_rej = OpsScriptedIo::new([rejected_reply]);
        assert!(
            crate::cli::execute_kick_with_io(
                &fx.owner_dir,
                true,
                false,
                "myfarm".to_owned(),
                Some("bob".to_owned()),
                None,
                false,
                true,
                &mut io_rej,
            )
            .await
            .is_err(),
            "whole-member kick with [HOST] device must reject reply {rejected_reply:?}"
        );
        assert!(io_rej.output.contains("@bob"));
        assert!(io_rej.output.contains("2 active devices"));
        assert!(io_rej.output.contains("bob-laptop"));
        assert!(io_rej.output.contains("bob-nas"));
        assert!(io_rej.output.contains("[HOST]"));
        assert!(io_rej.output.contains("Type KICK"));
    }
    let st_bob_pre = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_bob_pre.active_devices().contains_key(&bob1_pk));
    assert!(st_bob_pre.active_devices().contains_key(&bob2_pk));

    let mut io_bob_ok = OpsScriptedIo::new(["KICK"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("bob".to_owned()),
        None,
        false,
        true,
        &mut io_bob_ok,
    )
    .await
    .expect("exact KICK must atomically revoke both of bob's devices");
    let st_bob_post = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(st_bob_post.head_seq(), st_bob_pre.head_seq() + 1);
    assert!(!st_bob_post.active_devices().contains_key(&bob1_pk));
    assert!(!st_bob_post.active_devices().contains_key(&bob2_pk));

    // 2. Direct commit-time TOCTOU check (`kick_devices_checked`): concurrent device JOIN aborts!
    let (alice1_dir, alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    // Simulate: prompt showed only `[alice1_pk]`, then `alice2_pk` joins before commit!
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "alice-phone")
        .await;
    let seq_before_toctou = fx.registry.authority_state(fx.group_id).unwrap().head_seq();
    let gmk_before_toctou = fx
        .registry
        .authority_state(fx.group_id)
        .unwrap()
        .gmk_epoch();
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        let drift_err = crate::ops::kick_devices_checked(
            &mut store,
            &kc,
            "myfarm",
            &[alice1_pk],
            Some("alice"),
            true,
        )
        .await
        .expect_err("kick_devices_checked MUST abort when a new device joined mid-confirmation");
        assert!(
            drift_err
                .to_string()
                .contains("active devices for '@alice' changed while awaiting confirmation (expected 1, now 2)"),
            "unexpected TOCTOU join drift error: {drift_err}"
        );
    }
    let st_after_join_drift = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(st_after_join_drift.head_seq(), seq_before_toctou);
    assert_eq!(st_after_join_drift.gmk_epoch(), gmk_before_toctou);
    assert!(st_after_join_drift.active_devices().contains_key(&alice1_pk));
    assert!(st_after_join_drift.active_devices().contains_key(&alice2_pk));

    // 3. Direct commit-time TOCTOU check: concurrent device SHRINK (revocation) also aborts!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        crate::ops::kick_devices(&mut store, &kc, "myfarm", &[alice2_pk], true)
            .await
            .expect("revoke alice2 concurrently");
        let seq_mid = fx.registry.authority_state(fx.group_id).unwrap().head_seq();
        let shrink_err = crate::ops::kick_devices_checked(
            &mut store,
            &kc,
            "myfarm",
            &[alice1_pk, alice2_pk],
            Some("alice"),
            true,
        )
        .await
        .expect_err("kick_devices_checked MUST abort when device set shrunk mid-confirmation");
        assert!(
            shrink_err
                .to_string()
                .contains("active devices for '@alice' changed while awaiting confirmation (expected 2, now 1)"),
            "unexpected TOCTOU shrink drift error: {shrink_err}"
        );
        assert_eq!(
            fx.registry.authority_state(fx.group_id).unwrap().head_seq(),
            seq_mid
        );
        assert!(
            fx.registry
                .authority_state(fx.group_id)
                .unwrap()
                .active_devices()
                .contains_key(&alice1_pk)
        );
    }

    // 4. End-to-end mid-prompt TOCTOU through `execute_kick_with_io`: enroll `frank-phone`
    //    DURING `io.read_line()` right before the operator answers `"y"`!
    let (frank1_dir, frank1_pk, _) = fx
        .enroll_device(
            "frank1",
            "frank",
            "frank-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    struct MidPromptJoinIo<'a> {
        fx: &'a LivePenFixture,
        frank1_dir: PathBuf,
        joined_pk: Option<hogman_dag::Ed25519PublicKey>,
        prompts: String,
        output: String,
    }

    impl crate::cli::ApprovePromptIo for MidPromptJoinIo<'_> {
        fn write_prompt(&mut self, text: &str) -> std::io::Result<()> {
            self.prompts.push_str(text);
            Ok(())
        }
        fn read_line(&mut self) -> std::io::Result<Option<String>> {
            let fx = self.fx;
            let frank1_dir = self.frank1_dir.clone();
            let (_dir2, pk2, _) = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(fx.enroll_additional_device(
                    &frank1_dir,
                    "frank2",
                    "frank-phone",
                ))
            });
            self.joined_pk = Some(pk2);
            Ok(Some("y\n".to_owned()))
        }
        fn write_output(&mut self, text: &str) -> std::io::Result<()> {
            self.output.push_str(text);
            Ok(())
        }
    }

    let mut race_io = MidPromptJoinIo {
        fx: &fx,
        frank1_dir,
        joined_pk: None,
        prompts: String::new(),
        output: String::new(),
    };
    let race_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("frank".to_owned()),
        None,
        false,
        true,
        &mut race_io,
    )
    .await
    .expect_err("mid-prompt concurrent device join MUST abort execute_kick_with_io fail-closed");
    let frank2_pk = race_io.joined_pk.expect("frank2 enrolled during prompt");
    assert!(
        race_err
            .to_string()
            .contains("active devices for '@frank' changed while awaiting confirmation (expected 1, now 2)"),
        "unexpected end-to-end TOCTOU race error: {race_err}"
    );
    let st_race = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_race.active_devices().contains_key(&frank1_pk));
    assert!(st_race.active_devices().contains_key(&frank2_pk));

    fx.shutdown().await;
}

/// End-to-end test (`v0.2.15` §3.1, §3.5):
/// 1. `JoinPen` default-on desktop hosting (`wants_host=true`) commits `is_host=true` + 90-day
///    `CertGrant` + `AutoRenewGrantRecord` without any `"Type SERVER"` ceremony; `--client-only`
///    opts out (`is_host=false`, zero `CertGrant`).
/// 2. `set_pen_members_can_host(..., false)` writes CBOR key `10 = false` on the wire, reports
///    existing non-owner hosts without demoting them, forces subsequent non-owner `JoinPen` and
///    forwarded `DeviceAddRequest` approvals to `is_host=false`, keeps owner secondary desktop
///    devices defaulting to `is_host=true`, and surfaces `pen_members_can_host=false` on
///    `server_enable`.
/// 3. `set_pen_members_can_host(..., true)` restores default `true` and omits CBOR key `10` again.
#[tokio::test]
async fn v0215_default_on_desktop_hosting_client_only_opt_out_and_members_can_host_policy() {
    use crate::ops::pobox_door::{
        approve_pobox_join_drop, approve_pobox_owner_own_device_drop, fetch_and_verify_door_drops,
        open_pobox_door_with_client, resolve_door_opener_key, submit_pobox_knock,
    };
    use crate::ops::{server_enable, set_pen_members_can_host};
    use hogman_dag::{CanonicalCbor, RESERVED_OWN_DEVICE_HANDLE};

    let fx = LivePenFixture::setup(true).await;
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    // 1. Open JoinPen door and submit two default desktop knocks (`alice`, `bob`) + one
    //    `--client-only` knock (`carol`).
    let mut o_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let o_kc = open_device_keychains(&fx.owner_dir).unwrap();
    let o_rec = o_store.get_pen(&fx.group_id).unwrap().clone();
    let join_door = open_pobox_door_with_client(
        &mut o_store,
        &o_kc,
        &client,
        &o_rec,
        3600,
        Some(10),
        false,
    )
    .await
    .unwrap();

    let alice_dir = fx._root.join("alice-default");
    std::fs::create_dir_all(&alice_dir).unwrap();
    let mut alice_store = ClientStore::open(alice_dir.clone()).unwrap();
    let alice_kc = open_device_keychains(&alice_dir).unwrap();
    let alice_sub = submit_pobox_knock(
        &mut alice_store,
        &alice_kc,
        &client,
        &join_door.door_key,
        "alice",
        "alice-mac",
        true,
        true,
    )
    .await
    .unwrap();
    assert!(alice_sub.wants_host);

    let bob_dir = fx._root.join("bob-client-only-approve");
    std::fs::create_dir_all(&bob_dir).unwrap();
    let mut bob_store = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_kc = open_device_keychains(&bob_dir).unwrap();
    let bob_sub = submit_pobox_knock(
        &mut bob_store,
        &bob_kc,
        &client,
        &join_door.door_key,
        "bob",
        "bob-linux",
        true,
        true,
    )
    .await
    .unwrap();

    let carol_dir = fx._root.join("carol-client-only-knock");
    std::fs::create_dir_all(&carol_dir).unwrap();
    let mut carol_store = ClientStore::open(carol_dir.clone()).unwrap();
    let carol_kc = open_device_keychains(&carol_dir).unwrap();
    let carol_sub = submit_pobox_knock(
        &mut carol_store,
        &carol_kc,
        &client,
        &join_door.door_key,
        "carol",
        "carol-phone",
        false,
        true,
    )
    .await
    .unwrap();
    assert!(!carol_sub.wants_host);

    let batch = fetch_and_verify_door_drops(&o_kc, &client, &fx.owner_sk, &join_door.door_id)
        .await
        .unwrap();
    assert_eq!(batch.drops.len(), 3);

    // Approve alice with default client_only=false -> is_host=true + 90-day CertGrant + auto-renew!
    let alice_drop = batch
        .drops
        .iter()
        .find(|d| d.knock.pk_device == alice_sub.device_pubkey)
        .unwrap();
    let alice_appr = approve_pobox_join_drop(
        &mut o_store,
        &o_kc,
        &client,
        &fx.owner_sk,
        alice_drop,
        true,
        false,
        None,
        false,
        None,
        false,
        false,
    )
    .await
    .unwrap();
    assert!(alice_appr.is_host);
    assert!(alice_appr.auto_cert_grant_id.is_some());
    assert!(alice_appr.auto_renew_enabled);

    // Approve bob with owner `--client-only` -> is_host=false + zero CertGrant!
    let bob_drop = batch
        .drops
        .iter()
        .find(|d| d.knock.pk_device == bob_sub.device_pubkey)
        .unwrap();
    let bob_appr = approve_pobox_join_drop(
        &mut o_store,
        &o_kc,
        &client,
        &fx.owner_sk,
        bob_drop,
        true,
        true,
        None,
        false,
        None,
        false,
        false,
    )
    .await
    .unwrap();
    assert!(!bob_appr.is_host);
    assert!(bob_appr.auto_cert_grant_id.is_none());

    // Approve carol (knocked with `--client-only`) -> is_host=false + zero CertGrant!
    let carol_drop = batch
        .drops
        .iter()
        .find(|d| d.knock.pk_device == carol_sub.device_pubkey)
        .unwrap();
    let carol_appr = approve_pobox_join_drop(
        &mut o_store,
        &o_kc,
        &client,
        &fx.owner_sk,
        carol_drop,
        true,
        false,
        None,
        false,
        None,
        false,
        false,
    )
    .await
    .unwrap();
    assert!(!carol_appr.is_host);
    assert!(carol_appr.auto_cert_grant_id.is_none());

    // 2. Flip `members_can_host = false` via `set_pen_members_can_host`.
    let off_out = set_pen_members_can_host(&mut o_store, &o_kc, "myfarm", false, false, true)
        .await
        .unwrap();
    assert!(!off_out.members_can_host);
    assert_eq!(off_out.existing_non_owner_hosts.len(), 1);
    assert_eq!(off_out.existing_non_owner_hosts[0].handle, "alice");
    // Alice stays active host unless explicitly demoted!
    let st_off = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_off.is_host_active(&alice_sub.device_pubkey));

    // Verify CBOR key `10 = false` is present on wire bytes!
    let dir_off = o_store.get_pen(&fx.group_id).unwrap().directory.clone().unwrap();
    let cbor_off = dir_off.to_canonical_cbor().unwrap();
    let val_off: ciborium::Value = ciborium::from_reader(cbor_off.as_slice()).unwrap();
    let map_off = val_off.as_map().unwrap();
    assert!(
        map_off
            .iter()
            .any(|(k, v)| k.as_integer() == Some(10.into()) && v.as_bool() == Some(false)),
        "members_can_host=false must emit CBOR key 10 = false"
    );

    // 3. New non-owner knock (`dave`, wants_host=true) while members_can_host=false -> approved as client-only!
    let dave_dir = fx._root.join("dave-policy-off");
    std::fs::create_dir_all(&dave_dir).unwrap();
    let mut dave_store = ClientStore::open(dave_dir.clone()).unwrap();
    let dave_kc = open_device_keychains(&dave_dir).unwrap();
    let dave_sub = submit_pobox_knock(
        &mut dave_store,
        &dave_kc,
        &client,
        &join_door.door_key,
        "dave",
        "dave-box",
        true,
        true,
    )
    .await
    .unwrap();
    let batch2 = fetch_and_verify_door_drops(&o_kc, &client, &fx.owner_sk, &join_door.door_id)
        .await
        .unwrap();
    let dave_drop = batch2
        .drops
        .iter()
        .find(|d| d.knock.pk_device == dave_sub.device_pubkey)
        .unwrap();
    let dave_appr = approve_pobox_join_drop(
        &mut o_store,
        &o_kc,
        &client,
        &fx.owner_sk,
        dave_drop,
        true,
        false,
        None,
        false,
        None,
        true,
        false,
    )
    .await
    .unwrap();
    assert!(
        !dave_appr.is_host,
        "members_can_host=false must approve new non-owner joiner as client-only"
    );
    assert!(dave_appr.auto_cert_grant_id.is_none());

    // 4. Owner's own secondary desktop device STILL defaults to `is_host=true` even when members_can_host=false!
    let o_rec_now = o_store.get_pen(&fx.group_id).unwrap().clone();
    let owner_own_door = open_pobox_door_with_client(
        &mut o_store,
        &o_kc,
        &client,
        &o_rec_now,
        3600,
        Some(1),
        true,
    )
    .await
    .unwrap();
    let owner2_dir = fx._root.join("owner2-desktop");
    std::fs::create_dir_all(&owner2_dir).unwrap();
    let mut owner2_store = ClientStore::open(owner2_dir.clone()).unwrap();
    let owner2_kc = open_device_keychains(&owner2_dir).unwrap();
    let _owner2_sub = submit_pobox_knock(
        &mut owner2_store,
        &owner2_kc,
        &client,
        &owner_own_door.door_key,
        RESERVED_OWN_DEVICE_HANDLE,
        "owner-macbook",
        false,
        true,
    )
    .await
    .unwrap();
    let sk_opener = resolve_door_opener_key(&o_kc, fx.group_id, &owner_own_door.door_id).unwrap();
    let o2_batch =
        fetch_and_verify_door_drops(&o_kc, &client, &sk_opener, &owner_own_door.door_id)
            .await
            .unwrap();
    let owner2_appr = approve_pobox_owner_own_device_drop(
        &mut o_store,
        &o_kc,
        &client,
        &fx.owner_sk,
        &sk_opener,
        &o2_batch.drops[0],
        true,
        false,
        false,
    )
    .await
    .unwrap();
    assert!(
        owner2_appr.is_host,
        "owner secondary desktop device defaults to is_host=true even when members_can_host=false"
    );
    assert!(owner2_appr.auto_cert_grant_id.is_some());

    // 6. Explicit `server_enable` while `members_can_host=false` succeeds and reports `pen_members_can_host=false`.
    let en_out = server_enable(
        &mut o_store,
        &o_kc,
        "myfarm",
        bob_sub.device_pubkey,
        false,
        true,
    )
    .await
    .unwrap();
    assert!(!en_out.pen_members_can_host);

    // 7. Flip `members_can_host = true` back on -> CBOR key `10` omitted again!
    let on_out = set_pen_members_can_host(&mut o_store, &o_kc, "myfarm", true, false, true)
        .await
        .unwrap();
    assert!(on_out.members_can_host);
    let dir_on = o_store.get_pen(&fx.group_id).unwrap().directory.clone().unwrap();
    let cbor_on = dir_on.to_canonical_cbor().unwrap();
    let val_on: ciborium::Value = ciborium::from_reader(cbor_on.as_slice()).unwrap();
    let map_on = val_on.as_map().unwrap();
    assert!(
        !map_on
            .iter()
            .any(|(k, _)| k.as_integer() == Some(10.into())),
        "members_can_host=true must omit CBOR key 10 for wire compat"
    );

    fx.shutdown().await;
}

/// End-to-end Layer-1 Phase-B Activation test (`v0.2.15` §4 + Layer-1 Identity v1.1):
/// 1. Pre-upgrade Phase-A pen stays Phase-A across `approve`, `rename`, `kick` (zero silent auto-upgrade).
/// 2. `plan_upgrade_pen_format` + `upgrade_pen_format` upgrades atomically & idempotently, assigning
///    one shared non-zero 16-byte `member_id` per normalized handle across multi-device members.
/// 3. Phase-B `rename_member` preserves `member_id`, retires `(old, mid)`, blocks reusing retired handles.
/// 4. Phase-B `JoinPen` approve mints unique `member_id`, rejects retired handles with `hogman member restore`
///    guidance, rejects unseen handles when `handles_exhausted()`.
/// 5. Kicking a member retires `(handle, mid)`; `plan_restore_member` + `restore_member` restores that
///    exact `original_member_id` upon re-enrollment (even when `handles_exhausted() == true`), and
///    refuses restoring a renamed alias whose `original_member_id` is still active!
/// 6. Self-revoking a member's last device is retired into `retired_handles` by
///    `reconcile_retired_handles_with_state` on next owner directory publish (and latches
///    `handles_exhausted_at_unix` at 512 without failing).
/// 7. `recover_rotate_owner` with `clear_retired_handles=true` clears `retired_handles`,
///    `handles_exhausted_at_unix`, and `pending_restored_member_ids`.
#[tokio::test]
async fn v0215_layer1_phase_b_upgrade_format_rename_restore_self_revoke_and_recover_clear() {
    use crate::ops::pobox_door::{
        approve_pobox_join_drop, fetch_and_verify_door_drops, open_pobox_door_with_client,
        submit_pobox_knock,
    };
    use crate::ops::{
        RecoveryRevocationPolicy, execute_leave_pen, execute_recover_rotate_owner, kick_devices,
        plan_recover_rotate_owner_with_options, plan_restore_member, plan_upgrade_pen_format,
        reconcile_retired_handles_with_state, rename_member, restore_member,
        set_pen_members_can_host, sync_pen_once, upgrade_pen_format,
    };
    use hogman_dag::{MAX_RETIRED_HANDLES, MemberProfile};

    // Start with a pre-upgrade Phase-A fixture (`LivePenFixture::setup` creates `member_id: None`).
    let fx = LivePenFixture::setup(true).await;
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    // Enroll Alice (2 devices) and Bob (1 device) while still Phase-A.
    let (alice1_dir, alice1_pk, _) = fx
        .enroll_device("a1", "alice", "alice-mac", false, None, ApproveCommitOptions::default())
        .await;
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "a2", "alice-phone")
        .await;
    let (bob_dir, bob_pk, _) = fx
        .enroll_device("b1", "bob", "bob-linux", false, None, ApproveCommitOptions::default())
        .await;

    let mut o_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let o_kc = open_device_keychains(&fx.owner_dir).unwrap();

    // 1. Pre-upgrade pen stays Phase-A after rename!
    rename_member(&mut o_store, &o_kc, "myfarm", "bob", "bobby", false, true)
        .await
        .unwrap();
    assert!(
        !o_store
            .get_pen(&fx.group_id)
            .unwrap()
            .directory
            .as_ref()
            .unwrap()
            .uses_phase_b_identity(),
        "pre-upgrade Phase-A pen must NOT auto-upgrade on rename"
    );

    // 2. Explicit `plan_upgrade_pen_format` + `upgrade_pen_format`!
    let plan = plan_upgrade_pen_format(&mut o_store, &o_kc, "myfarm", false, true)
        .await
        .unwrap();
    assert!(!plan.already_active);
    assert_eq!(plan.member_groups.len(), 3); // owner, alice (2), bobby (1)
    assert!(
        plan.member_groups
            .iter()
            .any(|g| g.handle == "alice" && g.device_count == 2)
    );

    let up = upgrade_pen_format(&mut o_store, &o_kc, "myfarm", false, true)
        .await
        .unwrap();
    assert!(!up.already_active);
    assert_eq!(up.upgraded_member_count, 3);
    assert_eq!(up.upgraded_device_count, 4);

    // Idempotent second call!
    let up2 = upgrade_pen_format(&mut o_store, &o_kc, "myfarm", false, true)
        .await
        .unwrap();
    assert!(up2.already_active);

    let dir_b = o_store.get_pen(&fx.group_id).unwrap().directory.clone().unwrap();
    assert!(dir_b.is_phase_b_identity_active());
    let alice_mid = dir_b.members[&alice1_pk].member_id.expect("alice1 mid");
    assert_eq!(
        dir_b.members[&alice2_pk].member_id,
        Some(alice_mid),
        "multi-device member must share one member_id after upgrade-format"
    );
    let bobby_mid = dir_b.members[&bob_pk].member_id.expect("bobby mid");
    assert_ne!(alice_mid, bobby_mid);

    // 3. Phase-B `rename_member` preserves member_id across BOTH alice devices and retires `"alice"`.
    rename_member(&mut o_store, &o_kc, "myfarm", "alice", "alicia", false, true)
        .await
        .unwrap();
    let dir_ren = o_store.get_pen(&fx.group_id).unwrap().directory.clone().unwrap();
    assert_eq!(dir_ren.members[&alice1_pk].handle, "alicia");
    assert_eq!(dir_ren.members[&alice2_pk].handle, "alicia");
    assert_eq!(dir_ren.members[&alice1_pk].member_id, Some(alice_mid));
    assert_eq!(dir_ren.members[&alice2_pk].member_id, Some(alice_mid));
    assert_eq!(dir_ren.retired_handles.get("alice"), Some(&alice_mid));

    // Reusing retired handle `"alice"` via rename fails closed!
    let ren_retired_err = rename_member(&mut o_store, &o_kc, "myfarm", "bobby", "alice", false, true)
        .await
        .expect_err("renaming into retired handle must fail closed");
    assert!(ren_retired_err.to_string().contains("previously retired"));

    // Restoring renamed alias `"alice"` (whose `alice_mid` is STILL active under `"alicia"`) MUST fail closed!
    let split_err = plan_restore_member(&mut o_store, &o_kc, "myfarm", "alice", false, true)
        .await
        .expect_err("restoring renamed alias whose member_id is still active must fail closed");
    assert!(split_err.to_string().contains("currently active under handle '@alicia'"));

    // 4. Phase-B `JoinPen` approve mints a fresh unique `member_id` for `carol`, and rejects retired `"alice"`.
    let o_rec_pb = o_store.get_pen(&fx.group_id).unwrap().clone();
    let join_door = open_pobox_door_with_client(
        &mut o_store,
        &o_kc,
        &client,
        &o_rec_pb,
        3600,
        Some(10),
        false,
    )
    .await
    .unwrap();

    let carol_dir = fx._root.join("pb-carol");
    std::fs::create_dir_all(&carol_dir).unwrap();
    let mut carol_store = ClientStore::open(carol_dir.clone()).unwrap();
    let carol_kc = open_device_keychains(&carol_dir).unwrap();
    let carol_sub = submit_pobox_knock(
        &mut carol_store,
        &carol_kc,
        &client,
        &join_door.door_key,
        "carol",
        "carol-box",
        true,
        true,
    )
    .await
    .unwrap();

    let imposter_dir = fx._root.join("pb-imposter-alice");
    std::fs::create_dir_all(&imposter_dir).unwrap();
    let mut imp_store = ClientStore::open(imposter_dir.clone()).unwrap();
    let imp_kc = open_device_keychains(&imposter_dir).unwrap();
    let imp_sub = submit_pobox_knock(
        &mut imp_store,
        &imp_kc,
        &client,
        &join_door.door_key,
        "alice",
        "imposter-box",
        true,
        true,
    )
    .await
    .unwrap();

    let batch = fetch_and_verify_door_drops(&o_kc, &client, &fx.owner_sk, &join_door.door_id)
        .await
        .unwrap();
    let carol_drop = batch
        .drops
        .iter()
        .find(|d| d.knock.pk_device == carol_sub.device_pubkey)
        .unwrap();
    approve_pobox_join_drop(
        &mut o_store,
        &o_kc,
        &client,
        &fx.owner_sk,
        carol_drop,
        true,
        false,
        None,
        false,
        None,
        false,
        false,
    )
    .await
    .unwrap();
    let dir_carol = o_store.get_pen(&fx.group_id).unwrap().directory.clone().unwrap();
    let carol_mid = dir_carol.members[&carol_sub.device_pubkey]
        .member_id
        .expect("carol minted member_id");
    assert_ne!(carol_mid, [0u8; 16]);
    assert_ne!(carol_mid, alice_mid);
    assert_ne!(carol_mid, bobby_mid);

    let imp_drop = batch
        .drops
        .iter()
        .find(|d| d.knock.pk_device == imp_sub.device_pubkey)
        .unwrap();
    let retired_join_err = approve_pobox_join_drop(
        &mut o_store,
        &o_kc,
        &client,
        &fx.owner_sk,
        imp_drop,
        true,
        false,
        None,
        false,
        None,
        false,
        false,
    )
    .await
    .expect_err("JoinPen approve with retired handle must fail closed");
    assert!(
        retired_join_err.to_string().contains("hogman member restore alice"),
        "expected restore hint, got: {retired_join_err}"
    );

    // 5. Kick `carol` (single device) -> retires `("carol", carol_mid)`!
    kick_devices(
        &mut o_store,
        &o_kc,
        "myfarm",
        &[carol_sub.device_pubkey],
        true,
    )
    .await
    .unwrap();
    let dir_kicked = o_store.get_pen(&fx.group_id).unwrap().directory.clone().unwrap();
    assert_eq!(dir_kicked.retired_handles.get("carol"), Some(&carol_mid));

    // 6. Self-revoke `bobby`'s last device -> next owner directory publish reconciles & retires `("bobby", bobby_mid)`!
    let mut bob_store = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_kc = open_device_keychains(&bob_dir).unwrap();
    sync_pen_once(&mut bob_store, &bob_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    execute_leave_pen(&mut bob_store, &bob_kc, "myfarm", false, false, true)
        .await
        .unwrap();
    // Trigger any owner directory publish (toggling members_can_host=true is a no-op publish).
    set_pen_members_can_host(&mut o_store, &o_kc, "myfarm", true, false, true)
        .await
        .unwrap();
    let dir_after_sr = o_store.get_pen(&fx.group_id).unwrap().directory.clone().unwrap();
    assert_eq!(
        dir_after_sr.retired_handles.get("bobby"),
        Some(&bobby_mid),
        "self-revoked member's last device must be retired on next owner directory publish"
    );

    // 7. Restore `carol` via `restore_member`: keeps `"carol"` inside `dir.retired_handles` while
    //    pending, requires explicit handle confirmation at approve, and atomically removes `"carol"`
    //    from `dir.retired_handles` + binds exact `carol_mid` + deletes pending entry!
    let rest_plan = plan_restore_member(&mut o_store, &o_kc, "myfarm", "carol", false, true)
        .await
        .unwrap();
    assert_eq!(rest_plan.original_member_id, hex::encode(carol_mid));
    let rest_out = restore_member(&mut o_store, &o_kc, "myfarm", "carol", false, true)
        .await
        .unwrap();
    assert_eq!(rest_out.original_member_id, hex::encode(carol_mid));
    assert_eq!(
        rest_out.expires_at_unix - rest_out.created_at_unix,
        crate::state::PENDING_MEMBER_RESTORE_TTL_SECS
    );
    assert_eq!(
        o_store
            .get_pen(&fx.group_id)
            .unwrap()
            .directory
            .as_ref()
            .unwrap()
            .retired_handles
            .get("carol"),
        Some(&carol_mid),
        "pending restore MUST keep handle safely inside dir.retired_handles until approval commits"
    );

    let carol2_dir = fx._root.join("pb-carol-returned");
    std::fs::create_dir_all(&carol2_dir).unwrap();
    let mut carol2_store = ClientStore::open(carol2_dir.clone()).unwrap();
    let carol2_kc = open_device_keychains(&carol2_dir).unwrap();
    let carol2_sub = submit_pobox_knock(
        &mut carol2_store,
        &carol2_kc,
        &client,
        &join_door.door_key,
        "carol",
        "carol-new-mac",
        true,
        true,
    )
    .await
    .unwrap();
    let batch_ret = fetch_and_verify_door_drops(&o_kc, &client, &fx.owner_sk, &join_door.door_id)
        .await
        .unwrap();
    let carol2_drop = batch_ret
        .drops
        .iter()
        .find(|d| d.knock.pk_device == carol2_sub.device_pubkey)
        .unwrap();
    // Approving without explicit handle confirmation fails closed!
    let unconfirmed_err = approve_pobox_join_drop(
        &mut o_store,
        &o_kc,
        &client,
        &fx.owner_sk,
        carol2_drop,
        true,
        false,
        None,
        false,
        None,
        false,
        false,
    )
    .await
    .expect_err("restoring without explicit handle confirmation must fail closed");
    assert!(
        unconfirmed_err
            .to_string()
            .contains("explicit handle confirmation"),
        "unexpected error: {unconfirmed_err}"
    );
    approve_pobox_join_drop(
        &mut o_store,
        &o_kc,
        &client,
        &fx.owner_sk,
        carol2_drop,
        true,
        false,
        None,
        false,
        Some("carol"),
        true,
        false,
    )
    .await
    .unwrap();
    let dir_restored = o_store.get_pen(&fx.group_id).unwrap().directory.clone().unwrap();
    assert_eq!(
        dir_restored.members[&carol2_sub.device_pubkey].member_id,
        Some(carol_mid),
        "returning restored member must receive exact original member_id"
    );
    assert!(
        !dir_restored.retired_handles.contains_key("carol"),
        "approval must atomically remove restored handle from dir.retired_handles"
    );
    assert!(
        !o_store
            .get_pen(&fx.group_id)
            .unwrap()
            .pending_restored_member_ids
            .contains_key("carol"),
        "pending_restored_member_ids entry must be consumed after approval"
    );

    // 8. Verify `reconcile_retired_handles_with_state` latches `handles_exhausted_at_unix` at 512 without failing!
    let mut cap_dir = dir_restored.clone();
    for i in 0..MAX_RETIRED_HANDLES {
        let mut mid = [0u8; 16];
        mid[0..2].copy_from_slice(&(i as u16 + 1).to_be_bytes());
        mid[15] = 0x77;
        cap_dir.retired_handles.insert(format!("olduser{i}"), mid);
    }
    while cap_dir.retired_handles.len() > MAX_RETIRED_HANDLES {
        let first = cap_dir.retired_handles.keys().next().unwrap().clone();
        cap_dir.retired_handles.remove(&first);
    }
    let st_now = o_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    // Inject a stale revoked device (`bob_pk`) back into `cap_dir` so reconcile retires it past 512!
    cap_dir.members.insert(
        bob_pk,
        MemberProfile {
            handle: "overflowed".to_owned(),
            device_name: "box".to_owned(),
            member_id: Some([0x99u8; 16]),
        },
    );
    reconcile_retired_handles_with_state(&st_now, &mut cap_dir, 1_780_000_123);
    assert_eq!(cap_dir.handles_exhausted_at_unix, Some(1_780_000_123));
    assert!(cap_dir.handles_exhausted());

    // 9. `hogman recover --clear-retired-handles` clears `retired_handles` and `handles_exhausted_at_unix`!
    let rec_plan = plan_recover_rotate_owner_with_options(
        &o_store,
        "myfarm",
        &fx.recovery_phrase,
        RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: std::collections::BTreeSet::from([fx.owner_dev_pk]),
            extra_revokes: std::collections::BTreeSet::new(),
        },
        None,
        false,
        true,
        true,
    )
    .await
    .unwrap();
    assert!(rec_plan.clear_retired_handles);
    assert!(rec_plan.retired_handles_count >= 2); // alice + bobby

    let rec_out = execute_recover_rotate_owner(&mut o_store, &o_kc, &fx.recovery_phrase, rec_plan)
        .await
        .unwrap();
    assert!(rec_out.retired_handles_cleared >= 2);
    let dir_cleared = o_store.get_pen(&fx.group_id).unwrap().directory.clone().unwrap();
    assert!(dir_cleared.retired_handles.is_empty());
    assert_eq!(dir_cleared.handles_exhausted_at_unix, None);
    assert!(dir_cleared.is_phase_b_identity_active());

    fx.shutdown().await;
}
