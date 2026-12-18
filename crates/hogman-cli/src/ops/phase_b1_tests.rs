//! Unit tests for PR 2 Phase B1 `ops` features:
//! - `<pen>` / `<pen>/<subpen>` target parsing & Layer-0 device/handle/machine resolution
//! - `LocalSharesFile` JSON parity with `hogman-hostd` + SSRF/D-92/symlink validation
//! - 1-command `publish_host_share` / `remove_host_share` + sync + `resolve_game_share`
//! - `subpen_add_handle` & `subpen_remove_handle` (server auto-grant + revoke-all-grants)
//! - No implicit Sub-Pen inheritance on `--for` additional device approvals (`#4433` #2).

use std::path::PathBuf;

use url::Url;

use hogman_dag::{
    AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GameProtocol,
    GeneratedRecoveryBundle, GenesisOp, Gmk, HostShareKind, HybridKemKeyPair, InviteSubmission,
    InviteSubmissionMeta, LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
    WrapAlg, compute_key_commit, encrypt_directory, parse_invite_token, sign_device_pop, wrap_gmk,
};

use crate::mock_registry::MockRegistry;

use crate::ops::{
    ApproveCommitOptions, DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER, LocalIdentityHeaderConfig,
    LocalSetCookieGuardMode, LocalShareKind, LocalShareSpec, LocalSharesFile, PenTarget,
    PublishHostShareRequest, PublishShareTarget, ResolveDeviceOpts, ResolvedDeviceMatch,
    SubpenTargetSelector, TargetValidationPolicy, commit_approve_invite_with_options,
    create_device_add_invite, create_invite, create_subpen, issue_cert_grant,
    load_or_init_master_seed, parse_pen_target, prepare_approve_invite, publish_host_share,
    remove_host_share, resolve_game_share, resolve_target_devices, revoke_cert_grant,
    store_device_hybrid_kem, store_owner_kem_keypair, store_pen_gmk, subpen_add_target,
    subpen_remove_target, sync_pen_once, unix_now_secs, validate_folder_target,
    validate_game_target, validate_web_target,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
};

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
}

impl LivePenFixture {
    async fn setup(initial_device_is_host: bool) -> Self {
        let root = unique_tmp_dir("hm-ops-b1");
        let owner_dir = root.join("owner");
        std::fs::create_dir_all(&owner_dir).unwrap();
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let mut store = ClientStore::open(owner_dir.clone()).unwrap();
        let keychain = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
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
    ) -> (
        PathBuf,
        hogman_dag::Ed25519PublicKey,
        crate::ops::ApproveInviteOutcome,
    ) {
        let dev_dir = self._root.join(name);
        std::fs::create_dir_all(&dev_dir).unwrap();
        let mut owner_store = ClientStore::open(self.owner_dir.clone()).unwrap();
        let owner_kc = LocalFileKeychain::open(self.owner_dir.join("keys")).unwrap();

        let inv = create_invite(&mut owner_store, &owner_kc, "myfarm", 600, false, true)
            .await
            .unwrap();
        let secret = parse_invite_token(&inv.invite_token_oob).unwrap();

        let dev_kc = LocalFileKeychain::open(dev_dir.join("keys")).unwrap();
        let dev_seed = load_or_init_master_seed(&dev_kc).unwrap();
        let dev_sk = hogman_dag::derive_pen_transport_key(&dev_seed, &self.group_id);
        let dev_pk = dev_sk.public_key();
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&dev_kc, self.group_id, &dev_kem).unwrap();
        let dev_ek = dev_kem.public_key().unwrap();

        let meta = InviteSubmissionMeta::new(handle, device_name, is_server).unwrap();
        let sub = InviteSubmission::create(
            &secret,
            self.group_id,
            owner_store.get_pen(&self.group_id).unwrap().genesis_hash,
            self.owner_sk.public_key(),
            inv.invite_id,
            &dev_sk,
            SigAlg::Ed25519,
            dev_ek,
            &meta,
        )
        .unwrap();
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        let cbor = hogman_dag::CanonicalCbor::to_canonical_cbor(&sub).unwrap();
        client
            .submit_invite(
                &self.group_id,
                &inv.invite_id,
                &secret.submit_token(),
                &cbor,
            )
            .await
            .unwrap();

        let mut dev_store = ClientStore::open(dev_dir.clone()).unwrap();
        let mut dev_rec = PenClientRecord::new_joined_pin(
            self.group_id,
            owner_store.get_pen(&self.group_id).unwrap().genesis_hash,
            self.owner_sk.public_key(),
            dev_pk,
        );
        dev_rec.registry_url = self.reg_url.clone();
        dev_rec.pen_slug = "myfarm".to_owned();
        dev_rec.pen_apex = "pens.example".to_owned();
        dev_store.upsert_pen(dev_rec).unwrap();

        let prepared = prepare_approve_invite(
            &mut owner_store,
            &owner_kc,
            "myfarm",
            &inv.invite_id.to_hex(),
            None,
            false,
            true,
        )
        .await
        .unwrap();
        let outcome =
            commit_approve_invite_with_options(&mut owner_store, &owner_kc, &prepared, &opts, true)
                .await
                .unwrap();

        sync_pen_once(&mut dev_store, &dev_kc, "myfarm", None, false, true)
            .await
            .unwrap();

        (dev_dir, dev_pk, outcome)
    }

    async fn shutdown(self) {
        self.registry.shutdown().await;
        let _ = std::fs::remove_dir_all(&self._root);
    }
}

#[test]
fn parse_pen_target_validates_root_subpen_and_rejects_malformed() {
    assert_eq!(
        parse_pen_target("myfarm").unwrap(),
        PenTarget {
            pen_slug: "myfarm".to_owned(),
            subpen_slug: None,
        }
    );
    assert_eq!(
        parse_pen_target("myfarm/dev").unwrap(),
        PenTarget {
            pen_slug: "myfarm".to_owned(),
            subpen_slug: Some("dev".to_owned()),
        }
    );
    for bad in [
        "",
        " ",
        "myfarm/",
        "/dev",
        "myfarm/dev/extra",
        "myfarm/dev ",
        " myfarm",
        "MYFARM",
        "myfarm/DEV",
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
        },
    );
    dir.members.insert(
        alice_1.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "workstation".to_owned(),
        },
    );
    dir.members.insert(
        alice_2.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "alice-phone".to_owned(),
        },
    );
    dir.members.insert(
        nas_1.public_key(),
        MemberProfile {
            handle: "nas".to_owned(),
            device_name: "workstation".to_owned(), // intentional machine-name collision with alice_1!
        },
    );
    // Directory-only ghost device (NOT in Layer-0 active_devices!)
    dir.members.insert(
        ghost_pk,
        MemberProfile {
            handle: "ghost".to_owned(),
            device_name: "ghost-box".to_owned(),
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
                subpen_slug: None,
                subpen_id: None,
                scope_salt: None,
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
            },
            LocalShareSpec {
                slug: "files".to_owned(),
                fqdn: Some("files--myfarm.pens.example".to_owned()),
                subpen_slug: None,
                subpen_id: None,
                scope_salt: None,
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
            },
            LocalShareSpec {
                slug: "mc".to_owned(),
                fqdn: Some("mc--myfarm.pens.example".to_owned()),
                subpen_slug: None,
                subpen_id: None,
                scope_salt: None,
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

    // 4. Folder target symlink rejection.
    assert!(validate_folder_target(&real_folder, &policy).is_ok());
    #[cfg(unix)]
    {
        let link = tmp.join("docs-link");
        std::os::unix::fs::symlink(&real_folder, &link).unwrap();
        assert!(
            validate_folder_target(&link, &policy).is_err(),
            "symlink folder share target MUST fail closed"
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
    let owner_kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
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
            },
            display_name: None,
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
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
    let srv_kc = LocalFileKeychain::open(server_dir.join("keys")).unwrap();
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
            },
            display_name: Some("Plex Media".to_owned()),
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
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

    fx.shutdown().await;
}

#[tokio::test]
async fn subpen_add_remove_handles_and_for_invite_no_implicit_subpen_inheritance() {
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
    let (_srv_dir, srv_pk, _) = fx
        .enroll_device(
            "srv",
            "nas",
            "nas-1",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
    let sp = create_subpen(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        "dev",
        None,
        false,
        true,
    )
    .await
    .unwrap();
    let target = parse_pen_target("myfarm/dev").unwrap();

    // 1. Add personal handle `alice` -> added to Sub-Pen `dev`, 0 CertGrants issued.
    let add_alice = subpen_add_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::MemberHandle("alice"),
        false,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(add_alice.added_devices, vec![alice1_pk]);
    assert!(add_alice.issued_grants.is_empty());

    // 2. #4665 §4: Enroll second device for `alice` via member-initiated `device add` WITHOUT
    //    explicitly confirming Sub-Pen -> MUST NOT implicitly inherit existing Sub-Pens!
    let mut alice1_store = ClientStore::open(alice1_dir.clone()).unwrap();
    let alice1_kc = LocalFileKeychain::open(alice1_dir.join("keys")).unwrap();
    sync_pen_once(&mut alice1_store, &alice1_kc, "myfarm", None, false, true)
        .await
        .unwrap();

    let enroll_alice_device_add = |dev_name: &'static str, opts: ApproveCommitOptions| {
        let alice1_dir = alice1_dir.clone();
        let root_dir = fx._root.clone();
        let owner_dir = fx.owner_dir.clone();
        let group_id = fx.group_id;
        let owner_pk = fx.owner_sk.public_key();
        let reg_url = fx.reg_url.clone();
        async move {
            let mut a1_store = ClientStore::open(alice1_dir.clone()).unwrap();
            let a1_kc = LocalFileKeychain::open(alice1_dir.join("keys")).unwrap();
            let dev_inv = create_device_add_invite(&mut a1_store, &a1_kc, "myfarm", 600, true)
                .await
                .unwrap();
            let secret = parse_invite_token(&dev_inv.invite_token_oob).unwrap();
            let dev_dir = root_dir.join(dev_name);
            std::fs::create_dir_all(&dev_dir).unwrap();
            let dev_kc = LocalFileKeychain::open(dev_dir.join("keys")).unwrap();
            let dev_seed = load_or_init_master_seed(&dev_kc).unwrap();
            let dev_sk = hogman_dag::derive_pen_transport_key(&dev_seed, &group_id);
            let dev_pk = dev_sk.public_key();
            let dev_kem = HybridKemKeyPair::generate().unwrap();
            store_device_hybrid_kem(&dev_kc, group_id, &dev_kem).unwrap();
            let dev_ek = dev_kem.public_key().unwrap();
            let meta = InviteSubmissionMeta::new(
                DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER,
                dev_name,
                false,
            )
            .unwrap();
            let mut o_store = ClientStore::open(owner_dir.clone()).unwrap();
            let o_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
            let sub = InviteSubmission::create(
                &secret,
                group_id,
                o_store.get_pen(&group_id).unwrap().genesis_hash,
                owner_pk,
                dev_inv.invite_id,
                &dev_sk,
                SigAlg::Ed25519,
                dev_ek,
                &meta,
            )
            .unwrap();
            let client = RegistryClient::new(reg_url, true).unwrap();
            let cbor = hogman_dag::CanonicalCbor::to_canonical_cbor(&sub).unwrap();
            client
                .submit_invite(&group_id, &dev_inv.invite_id, &secret.submit_token(), &cbor)
                .await
                .unwrap();
            let prepared = prepare_approve_invite(
                &mut o_store,
                &o_kc,
                "myfarm",
                &dev_inv.invite_id.to_hex(),
                None,
                false,
                true,
            )
            .await
            .unwrap();
            let out =
                commit_approve_invite_with_options(&mut o_store, &o_kc, &prepared, &opts, true)
                    .await
                    .unwrap();
            (dev_pk, out)
        }
    };

    let (alice2_pk, _) = enroll_alice_device_add(
        "alice-phone",
        ApproveCommitOptions {
            add_to_subpens: Vec::new(),
            no_auto_renew: false,
        },
    )
    .await;
    let state_after_a2 = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert!(
        !state_after_a2
            .subpen_members()
            .get(&sp.subpen_id)
            .is_some_and(|s| s.contains(&alice2_pk)),
        "#4665 §4: device-add device MUST NOT implicitly inherit existing Sub-Pens"
    );

    // Enroll third device for `alice` WITH explicit confirmation of `sp.subpen_id`!
    let (alice3_pk, out_a3) = enroll_alice_device_add(
        "alice-tablet",
        ApproveCommitOptions {
            add_to_subpens: vec![sp.subpen_id],
            no_auto_renew: false,
        },
    )
    .await;
    assert_eq!(out_a3.added_to_subpens, vec![sp.subpen_id]);
    let state_after_a3 = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert!(
        state_after_a3
            .subpen_members()
            .get(&sp.subpen_id)
            .is_some_and(|s| s.contains(&alice3_pk))
    );

    // 3. Add server `nas-1` explicitly via `--server` to `myfarm/dev` -> adds member + chains 90-day Sub-Pen CertGrant + auto-renew!
    let add_nas = subpen_add_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-1"),
        false,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(add_nas.added_devices, vec![srv_pk]);
    assert_eq!(add_nas.issued_grants.len(), 1);
    assert!(add_nas.auto_renew_enabled);
    let sp_grant_id = add_nas.issued_grants[0];

    // Also issue an extra manual Sub-Pen grant via handle resolution (auto-loading scope_salt! Opt-in auto_renew=true).
    let extra_grant = issue_cert_grant(
        &mut owner_store,
        &owner_kc,
        &target,
        "nas",
        None,
        30,
        true,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(extra_grant.host_pubkey, srv_pk);
    assert!(extra_grant.auto_renew_enabled);

    // 4. Remove server `nas-1` via `--server` from `myfarm/dev` -> atomically revokes ALL active Sub-Pen grants + removes member + clears auto-renew!
    let rm_nas = subpen_remove_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-1"),
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(rm_nas.removed_devices, vec![srv_pk]);
    assert_eq!(rm_nas.revoked_grants.len(), 2);
    assert!(rm_nas.revoked_grants.contains(&sp_grant_id));
    assert!(rm_nas.revoked_grants.contains(&extra_grant.grant_id));

    let state_after_rm = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert!(
        !state_after_rm
            .subpen_members()
            .get(&sp.subpen_id)
            .is_some_and(|s| s.contains(&srv_pk))
    );
    assert!(
        !state_after_rm
            .effective_active_grants()
            .any(|(id, _)| *id == sp_grant_id),
        "SubPenRemoveMember must invalidate sp_grant_id"
    );
    assert!(
        !state_after_rm
            .effective_active_grants()
            .any(|(id, _)| *id == extra_grant.grant_id),
        "SubPenRemoveMember must invalidate extra_grant"
    );

    // Owner's RootPen auto-renew for `nas` stays intact, while Sub-Pen auto-renew records are cleared!
    let rec = owner_store.get_pen(&fx.group_id).unwrap();
    assert!(
        rec.auto_renew_grants
            .iter()
            .all(|g| matches!(g.scope, crate::state::AutoRenewScope::RootPen))
    );

    // 5. Revoke RootPen grant via `revoke_cert_grant` -> clears remaining RootPen auto-renew record!
    let root_gid = rec.auto_renew_grants[0].grant_id;
    let rev_out = revoke_cert_grant(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &root_gid.to_hex(),
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(rev_out.grant_id, root_gid);
    assert!(
        owner_store
            .get_pen(&fx.group_id)
            .unwrap()
            .auto_renew_grants
            .is_empty()
    );

    // 6. Remove personal handle `alice` from `myfarm/dev` -> removes both member devices (alice1 & alice3).
    let rm_alice = subpen_remove_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::MemberHandle("alice"),
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(rm_alice.removed_devices.len(), 2);
    assert!(rm_alice.removed_devices.contains(&alice1_pk));
    assert!(rm_alice.removed_devices.contains(&alice3_pk));

    let _ = fx.owner_dev_pk;
    let _ = &fx.gmk;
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
    let srv_kc = LocalFileKeychain::open(srv_dir.join("keys")).unwrap();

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

#[tokio::test]
async fn subpen_remove_handle_is_idempotent_after_grant_revocation_and_reports_partial_failure() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let fx = LivePenFixture::setup(false).await;
    let (_srv_dir, srv_pk, _) = fx
        .enroll_device(
            "srv",
            "nas",
            "nas-1",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
    let sp = create_subpen(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        "ops",
        None,
        false,
        true,
    )
    .await
    .unwrap();
    let target = parse_pen_target("myfarm/ops").unwrap();

    // 1. Add server `nas-1` via `--server` to `myfarm/ops` -> becomes member + gets 90d Sub-Pen CertGrant + auto-renew.
    let added = subpen_add_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-1"),
        false,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(added.added_devices, vec![srv_pk]);
    assert_eq!(added.issued_grants.len(), 1);
    let first_grant_id = added.issued_grants[0];

    // Manually revoke the server's Sub-Pen grant BEFORE calling `subpen_remove_target`!
    let _ = revoke_cert_grant(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &first_grant_id.to_hex(),
        false,
        true,
    )
    .await
    .unwrap();

    // Re-running `subpen_remove_target` when 0 active Sub-Pen grants remain MUST succeed cleanly
    // and still complete `SubPenRemoveMember`!
    let rm_idempotent = subpen_remove_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-1"),
        false,
        true,
    )
    .await
    .expect("subpen_remove_target must succeed idempotently when grants are already revoked");
    assert!(rm_idempotent.revoked_grants.is_empty());
    assert_eq!(rm_idempotent.removed_devices, vec![srv_pk]);
    let state_after_idem = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert!(
        !state_after_idem
            .subpen_members()
            .get(&sp.subpen_id)
            .is_some_and(|s| s.contains(&srv_pk)),
        "SubPenRemoveMember must complete cleanly when grant was already revoked"
    );

    // 2. Re-add `nas-1` to `myfarm/ops`, then simulate transient 503 on the single atomic
    //    `SubPenRemoveMember` POST and prove retry atomically removes membership + revokes grant!
    let re_added = subpen_add_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-1"),
        false,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(re_added.issued_grants.len(), 1);
    let second_grant_id = re_added.issued_grants[0];

    let upstream_addr = fx.reg_url.socket_addrs(|| Some(80)).unwrap()[0];
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let post_count = Arc::new(AtomicUsize::new(0));
    let post_count_srv = Arc::clone(&post_count);
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut client_sock, _)) = proxy_listener.accept().await {
            let counter = Arc::clone(&post_count_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp_buf = [0u8; 4096];
                let header_end = loop {
                    let n = match client_sock.read(&mut tmp_buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp_buf[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let is_post = headers_str.starts_with("POST ");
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
                    let n = match client_sock.read(&mut tmp_buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp_buf[..n]);
                }

                if is_post && counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 17\r\nConnection: close\r\n\r\ninjected failure\n";
                    let _ = client_sock.write_all(resp.as_bytes()).await;
                    let _ = client_sock.shutdown().await;
                    return;
                }

                let Ok(mut upstream) = TcpStream::connect(upstream_addr).await else {
                    return;
                };
                let rewritten_headers =
                    headers_str.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                let _ = upstream.write_all(rewritten_headers.as_bytes()).await;
                let _ = upstream.write_all(&buf[header_end..]).await;
                let _ = tokio::io::copy(&mut upstream, &mut client_sock).await;
                let _ = client_sock.shutdown().await;
            });
        }
    });

    let proxy_url = Url::parse(&format!("http://{proxy_addr}")).unwrap();
    owner_store
        .mutate_pen_atomic(&fx.group_id, |r| {
            r.registry_url = proxy_url;
            Ok(())
        })
        .unwrap();

    let _transient_err = subpen_remove_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-1"),
        false,
        true,
    )
    .await
    .expect_err("injected 503 on SubPenRemoveMember must fail cleanly");

    // Neither membership nor grant should be partially altered on failure!
    let state_after_fail = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert!(
        !state_after_fail.revoked_grants().contains(&second_grant_id),
        "failed atomic SubPenRemoveMember must not leave partially revoked grants"
    );
    assert!(
        state_after_fail
            .subpen_members()
            .get(&sp.subpen_id)
            .is_some_and(|s| s.contains(&srv_pk)),
        "member must still be present after SubPenRemoveMember failed"
    );

    owner_store
        .mutate_pen_atomic(&fx.group_id, |r| {
            r.registry_url = fx.reg_url.clone();
            Ok(())
        })
        .unwrap();
    let rm_retry = subpen_remove_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-1"),
        false,
        true,
    )
    .await
    .expect("re-running subpen_remove_target after transient failure must complete cleanly");
    assert_eq!(rm_retry.revoked_grants, vec![second_grant_id]);
    assert_eq!(rm_retry.removed_devices, vec![srv_pk]);
    let state_final = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert!(
        !state_final
            .effective_active_grants()
            .any(|(id, _)| *id == second_grant_id),
        "SubPenRemoveMember must invalidate second_grant_id"
    );
    assert!(
        !state_final
            .subpen_members()
            .get(&sp.subpen_id)
            .is_some_and(|s| s.contains(&srv_pk))
    );
    assert!(
        !owner_store
            .get_pen(&fx.group_id)
            .unwrap()
            .auto_renew_grants
            .iter()
            .any(|g| g.grant_id == second_grant_id)
    );

    proxy_task.abort();
    fx.shutdown().await;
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
    /// Adds a secondary device to an existing enrolled member via the real v0.2.2 `device add`
    /// flow (`create_device_add_invite` -> `submit_invite` -> owner `approve`).
    async fn enroll_additional_device(
        &self,
        requester_dir: &std::path::Path,
        name: &str,
        device_name: &str,
    ) -> (
        PathBuf,
        hogman_dag::Ed25519PublicKey,
        crate::ops::ApproveInviteOutcome,
    ) {
        // Ensure requester is synced so it has the latest verified directory (`owner_ek`).
        {
            let mut req_store = ClientStore::open(requester_dir.to_path_buf()).unwrap();
            let req_kc = LocalFileKeychain::open(requester_dir.join("keys")).unwrap();
            let _ = sync_pen_once(&mut req_store, &req_kc, "myfarm", None, false, true)
                .await
                .unwrap();
        }
        let dev_add_inv = {
            let mut req_store = ClientStore::open(requester_dir.to_path_buf()).unwrap();
            let req_kc = LocalFileKeychain::open(requester_dir.join("keys")).unwrap();
            create_device_add_invite(&mut req_store, &req_kc, "myfarm", 600, true)
                .await
                .unwrap()
        };
        let secret = parse_invite_token(&dev_add_inv.invite_token_oob).unwrap();
        let dev_dir = self._root.join(name);
        std::fs::create_dir_all(&dev_dir).unwrap();
        let dev_kc = LocalFileKeychain::open(dev_dir.join("keys")).unwrap();
        let dev_seed = load_or_init_master_seed(&dev_kc).unwrap();
        let dev_sk = hogman_dag::derive_pen_transport_key(&dev_seed, &self.group_id);
        let dev_pk = dev_sk.public_key();
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&dev_kc, self.group_id, &dev_kem).unwrap();
        let meta =
            InviteSubmissionMeta::new(DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER, device_name, false)
                .unwrap();
        let sub = InviteSubmission::create(
            &secret,
            self.group_id,
            self.registry
                .authority_state(self.group_id)
                .unwrap()
                .genesis_hash(),
            self.owner_sk.public_key(),
            dev_add_inv.invite_id,
            &dev_sk,
            SigAlg::Ed25519,
            dev_kem.public_key().unwrap(),
            &meta,
        )
        .unwrap();
        RegistryClient::new(self.reg_url.clone(), true)
            .unwrap()
            .submit_invite(
                &self.group_id,
                &dev_add_inv.invite_id,
                &secret.submit_token(),
                &hogman_dag::CanonicalCbor::to_canonical_cbor(&sub).unwrap(),
            )
            .await
            .unwrap();

        let mut owner_store = ClientStore::open(self.owner_dir.clone()).unwrap();
        let owner_kc = LocalFileKeychain::open(self.owner_dir.join("keys")).unwrap();
        let prepared = prepare_approve_invite(
            &mut owner_store,
            &owner_kc,
            "myfarm",
            &dev_add_inv.invite_id.to_hex(),
            None,
            false,
            true,
        )
        .await
        .unwrap();
        let out = commit_approve_invite_with_options(
            &mut owner_store,
            &owner_kc,
            &prepared,
            &ApproveCommitOptions::default(),
            true,
        )
        .await
        .unwrap();
        (dev_dir, dev_pk, out)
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
        let kc1 = LocalFileKeychain::open(alice1_dir.join("keys")).unwrap();
        let _ = sync_pen_once(&mut s1, &kc1, "myfarm", None, false, true)
            .await
            .unwrap();
        assert!(
            s1.get_pen(&fx.group_id).unwrap().pending_notices.is_empty(),
            "baseline sync must not enqueue self-device notice"
        );
    }

    // Enroll a second ("stolen/unexpected") device under alice's handle via `device add`!
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "rogue-phone")
        .await;
    let alice2_fp = crate::ops::format_short_device_fingerprint(&alice2_pk);

    // 1. Simulate the daemon running `sync_pen_once` FIRST -> updates `rec.directory` AND persists
    //    `PendingNotice::NewMemberDevice` on disk without clearing it!
    {
        let mut s1 = ClientStore::open(alice1_dir.clone()).unwrap();
        let kc1 = LocalFileKeychain::open(alice1_dir.join("keys")).unwrap();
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
    assert!(
        !status_plain.contains(&alice2_pk.to_hex()) && !status_json.contains(&alice2_pk.to_hex()),
        "status output MUST NOT leak raw 64-hex pubkeys in pending_notices"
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
    // Enroll a secondary device under the owner's own handle ("owner") via `device add`!
    let (_owner2_dir, owner2_pk, _) = fx
        .enroll_additional_device(&fx.owner_dir, "owner2", "owner-backup")
        .await;

    // 1. Direct `kick_devices` with owner's 64-hex `rec.device_pubkey` MUST fail closed!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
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

    // 2. `hogman kick owner --all --yes` MUST be refused!
    let mut io_yes = OpsScriptedIo::new([]);
    let err_all_yes = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        None,
        true,  // --all
        true,  // --yes
        false, // non-interactive
        &mut io_yes,
    )
    .await
    .expect_err("kick <owner-handle> --all --yes must be refused");
    assert!(
        err_all_yes
            .to_string()
            .contains("hogman kick owner --device <name>"),
        "expected explicit --device guidance, got: {err_all_yes}"
    );

    // 3. Interactive `hogman kick owner --all` MUST also be refused!
    let mut io_tty = OpsScriptedIo::new(["yes"]);
    let err_all_tty = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        None,
        true,  // --all
        false, // no --yes
        true,  // interactive
        &mut io_tty,
    )
    .await
    .expect_err("interactive kick <owner-handle> --all must be refused");
    assert!(
        err_all_tty
            .to_string()
            .contains("hogman kick owner --device <name>"),
        "expected explicit --device guidance, got: {err_all_tty}"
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
        Some("owner-backup".to_owned()),
        false,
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

/// S2: `subpen remove <pen/subpen> <handle>` MUST remove BOTH personal AND server devices of
/// `<handle>` currently in `subpen_members[subpen_id]`, invalidate the server's Sub-Pen CertGrant,
/// and clear matching `auto_renew_grants` (while `subpen add <pen/subpen> <handle>` stays personal-only).
#[tokio::test]
async fn s2_subpen_remove_handle_removes_both_personal_and_server_devices_and_invalidates_grants() {
    let fx = LivePenFixture::setup(false).await;
    let (laptop_dir, laptop_pk, _) = fx
        .enroll_device(
            "alice-laptop",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_nas_dir, nas_pk, _) = fx
        .enroll_additional_device(&laptop_dir, "alice-nas", "alice-nas")
        .await;

    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();

    // Promote alice-nas to server.
    let _ = crate::ops::server_enable(&mut store, &kc, "myfarm", nas_pk, false, true)
        .await
        .unwrap();
    let sp = create_subpen(&mut store, &kc, "myfarm", "media", None, false, true)
        .await
        .unwrap();
    let target = PenTarget {
        pen_slug: "myfarm".to_owned(),
        subpen_slug: Some("media".to_owned()),
    };

    // 1. `subpen add myfarm/media alice` MUST add ONLY personal laptop (zero CertGrants!).
    let add_alice = subpen_add_target(
        &mut store,
        &kc,
        &target,
        SubpenTargetSelector::MemberHandle("alice"),
        false,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(add_alice.added_devices, vec![laptop_pk]);
    assert!(add_alice.issued_grants.is_empty());

    // 2. Explicitly add alice's NAS server to `myfarm/media` (issues Sub-Pen CertGrant + auto-renew).
    let add_nas = subpen_add_target(
        &mut store,
        &kc,
        &target,
        SubpenTargetSelector::ServerDevice("alice-nas"),
        false,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(add_nas.added_devices, vec![nas_pk]);
    assert_eq!(add_nas.issued_grants.len(), 1);
    let nas_sp_grant_id = add_nas.issued_grants[0];

    // 3. S2: `subpen remove myfarm/media alice` MUST remove BOTH laptop AND NAS from subpen_members,
    //    invalidate NAS's Sub-Pen CertGrant, and clear NAS's Sub-Pen auto-renew entry!
    let rm_alice = subpen_remove_target(
        &mut store,
        &kc,
        &target,
        SubpenTargetSelector::MemberHandle("alice"),
        false,
        true,
    )
    .await
    .unwrap();
    assert!(rm_alice.removed_devices.contains(&laptop_pk));
    assert!(rm_alice.removed_devices.contains(&nas_pk));
    assert_eq!(rm_alice.removed_devices.len(), 2);
    assert!(rm_alice.revoked_grants.contains(&nas_sp_grant_id));

    let st_after = fx.registry.authority_state(fx.group_id).unwrap();
    let members = st_after.subpen_members().get(&sp.subpen_id);
    assert!(!members.is_some_and(|s| s.contains(&laptop_pk)));
    assert!(!members.is_some_and(|s| s.contains(&nas_pk)));
    assert!(
        st_after.active_grants().get(&nas_sp_grant_id).is_none(),
        "N2/S2: removing member handle from Sub-Pen must explicitly remove NAS's Sub-Pen CertGrant from active_grants"
    );
    assert!(
        st_after.revoked_grants().contains(&nas_sp_grant_id),
        "N2/S2: removing member handle from Sub-Pen must permanently record NAS's Sub-Pen CertGrant in revoked_grants"
    );
    assert!(
        st_after.acme_grant_proof_bundle(&nas_sp_grant_id).is_err(),
        "N2/S2: revoked Sub-Pen CertGrant must fail acme_grant_proof_bundle"
    );
    assert!(
        !st_after
            .effective_active_grants()
            .any(|(id, _)| *id == nas_sp_grant_id)
    );
    assert!(
        !store
            .get_pen(&fx.group_id)
            .unwrap()
            .auto_renew_grants
            .iter()
            .any(|g| g.grant_id == nas_sp_grant_id),
        "S2: Sub-Pen auto_renew_grants for alice's NAS must be cleared"
    );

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
    let kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();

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
    let keychain = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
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
    let kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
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
    let kc2 = LocalFileKeychain::open(owner_dir2.join("keys")).unwrap();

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

/// Lows:
/// 1. `approve` for a member device-add invite includes `stolen_device_warning: Some(...)` while
///    a standard invite leaves `stolen_device_warning: None`.
/// 2. `verify_device_add_item` rejects envelopes with `expires_at_unix > now + MAX_INVITE_TTL_SECS`
///    or `<= now`.
#[tokio::test]
async fn low_device_add_approve_includes_stolen_device_warning_and_enforces_expiry_ttl_cap() {
    let fx = LivePenFixture::setup(false).await;
    let (alice1_dir, alice1_pk, std_approve_out) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    assert!(
        std_approve_out.stolen_device_warning.is_none(),
        "standard owner invite must not carry stolen_device_warning"
    );

    // Sync alice1 so it learns owner_ek and can initiate `device add`.
    {
        let mut s1 = ClientStore::open(alice1_dir.clone()).unwrap();
        let kc1 = LocalFileKeychain::open(alice1_dir.join("keys")).unwrap();
        let _ = sync_pen_once(&mut s1, &kc1, "myfarm", None, false, true)
            .await
            .unwrap();
    }

    // 1. Real device-add flow -> `commit_approve_invite_with_options` MUST set `stolen_device_warning`!
    let dev_add_inv = {
        let mut s1 = ClientStore::open(alice1_dir.clone()).unwrap();
        let kc1 = LocalFileKeychain::open(alice1_dir.join("keys")).unwrap();
        create_device_add_invite(&mut s1, &kc1, "myfarm", 600, true)
            .await
            .unwrap()
    };
    let secret = parse_invite_token(&dev_add_inv.invite_token_oob).unwrap();
    let alice2_dir = fx._root.join("alice2-devadd");
    std::fs::create_dir_all(&alice2_dir).unwrap();
    let alice2_kc = LocalFileKeychain::open(alice2_dir.join("keys")).unwrap();
    let alice2_seed = load_or_init_master_seed(&alice2_kc).unwrap();
    let alice2_sk = hogman_dag::derive_pen_transport_key(&alice2_seed, &fx.group_id);
    let alice2_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&alice2_kc, fx.group_id, &alice2_kem).unwrap();
    let meta = InviteSubmissionMeta::new(
        DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER,
        "alice-phone",
        false,
    )
    .unwrap();
    let sub = InviteSubmission::create(
        &secret,
        fx.group_id,
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .genesis_hash(),
        fx.owner_sk.public_key(),
        dev_add_inv.invite_id,
        &alice2_sk,
        SigAlg::Ed25519,
        alice2_kem.public_key().unwrap(),
        &meta,
    )
    .unwrap();
    RegistryClient::new(fx.reg_url.clone(), true)
        .unwrap()
        .submit_invite(
            &fx.group_id,
            &dev_add_inv.invite_id,
            &secret.submit_token(),
            &hogman_dag::CanonicalCbor::to_canonical_cbor(&sub).unwrap(),
        )
        .await
        .unwrap();

    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
    let prepared = prepare_approve_invite(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &dev_add_inv.invite_id.to_hex(),
        None,
        false,
        true,
    )
    .await
    .unwrap();
    let approved = commit_approve_invite_with_options(
        &mut owner_store,
        &owner_kc,
        &prepared,
        &ApproveCommitOptions::default(),
        true,
    )
    .await
    .unwrap();
    assert!(
        approved.stolen_device_warning.is_some(),
        "device-add approve JSON outcome MUST include stolen_device_warning"
    );

    // 2. Envelope expiry cap (`expires_at_unix > now + MAX_INVITE_TTL_SECS`) rejected fail-closed!
    let now = unix_now_secs();
    let owner_kem = crate::ops::load_owner_kem_keypair(&owner_kc, fx.group_id).unwrap();
    let owner_ek = owner_kem.public_key().unwrap();
    let owner_ek_hash = hogman_dag::compute_owner_ek_hash(&owner_ek).unwrap();
    let alice1_kc = LocalFileKeychain::open(alice1_dir.join("keys")).unwrap();
    let alice1_seed = load_or_init_master_seed(&alice1_kc).unwrap();
    let alice1_sk = hogman_dag::derive_pen_transport_key(&alice1_seed, &fx.group_id);
    assert_eq!(alice1_sk.public_key(), alice1_pk);

    let bad_secrets = hogman_dag::DeviceAddOwnerSecrets {
        bind_key: *secret.bind_key().as_bytes(),
        invite_meta_key: secret.meta_key(),
    };
    let oversized_env = hogman_dag::seal_device_add_envelope(
        &bad_secrets,
        &owner_ek,
        &owner_ek_hash,
        fx.group_id,
        1,
        dev_add_inv.invite_id,
        &alice1_sk,
        now + hogman_dag::MAX_INVITE_TTL_SECS + 3_600,
    )
    .unwrap();
    let bad_item = crate::registry_client::PendingDeviceAddInviteItem {
        invite_id: dev_add_inv.invite_id,
        requester_device_pubkey: alice1_pk,
        sealed_device_add_envelope_cbor: hogman_dag::CanonicalCbor::to_canonical_cbor(
            &oversized_env,
        )
        .unwrap(),
        step2_submission_cbor: Some(hogman_dag::CanonicalCbor::to_canonical_cbor(&sub).unwrap()),
        expires_at_unix: now + 600,
    };
    let rec = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let state = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    let dir = rec.directory.as_ref().unwrap();
    let cap_err = match crate::ops::approve::verify_device_add_item(
        &rec, &state, dir, &owner_kem, &bad_item, now,
    ) {
        Ok(_) => {
            panic!("device-add envelope exceeding MAX_INVITE_TTL_SECS must be rejected fail-closed")
        }
        Err(err) => err,
    };
    assert!(
        cap_err.to_string().contains("exceeds maximum TTL"),
        "expected TTL cap error, got: {cap_err}"
    );

    fx.shutdown().await;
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
    let kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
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
        1,
        std::collections::BTreeSet::new(),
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
        1,
        std::collections::BTreeSet::new(),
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
        let kc = LocalFileKeychain::open(alice_dir.join("keys")).unwrap();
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
        let okc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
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
        let kc = LocalFileKeychain::open(alice_dir.join("keys")).unwrap();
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

/// N2 regression: `subpen add --server -> subpen remove -> subpen add --server` MUST emit an
/// explicit `LogOp::RevokeGrant` on removal so the OLD `grant_id` permanently fails
/// `acme_grant_proof_bundle` even after the server is re-added to the Sub-Pen (for BOTH
/// `--server <device>` AND `<handle>` removal paths).
#[tokio::test]
async fn n2_subpen_remove_explicitly_revokes_grants_preventing_reactivation_on_readd() {
    let fx = LivePenFixture::setup(false).await;
    let (_srv_dir, srv_pk, _) = fx
        .enroll_device(
            "nas",
            "alice",
            "nas-box",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
    let sp = create_subpen(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        "media",
        None,
        false,
        true,
    )
    .await
    .unwrap();
    let target = PenTarget {
        pen_slug: "myfarm".to_owned(),
        subpen_slug: Some("media".to_owned()),
    };

    // 1. Add server -> capture `old_grant_id`, verify `acme_grant_proof_bundle` succeeds.
    let add1 = subpen_add_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-box"),
        false,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(add1.issued_grants.len(), 1);
    let old_grant_id = add1.issued_grants[0];
    let st_add1 = fx.registry.authority_state(fx.group_id).unwrap();
    st_add1
        .acme_grant_proof_bundle(&old_grant_id)
        .expect("freshly issued Sub-Pen grant must produce valid ACME proof bundle");

    // 2. Remove via `--server` -> explicit RevokeGrant permanently revokes `old_grant_id`!
    let rm1 = subpen_remove_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-box"),
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(rm1.removed_devices, vec![srv_pk]);
    assert_eq!(rm1.revoked_grants, vec![old_grant_id]);
    let st_rm1 = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_rm1.revoked_grants().contains(&old_grant_id));
    assert!(st_rm1.active_grants().get(&old_grant_id).is_none());
    assert!(st_rm1.acme_grant_proof_bundle(&old_grant_id).is_err());

    // 3. Re-add the exact same server -> OLD `old_grant_id` MUST STILL fail `acme_grant_proof_bundle`!
    let add2 = subpen_add_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-box"),
        false,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(add2.issued_grants.len(), 1);
    let second_grant_id = add2.issued_grants[0];
    assert_ne!(old_grant_id, second_grant_id);
    let st_add2 = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(
        st_add2.acme_grant_proof_bundle(&old_grant_id).is_err(),
        "N2: old Sub-Pen grant MUST stay permanently invalid after server is re-added"
    );
    st_add2
        .acme_grant_proof_bundle(&second_grant_id)
        .expect("new Sub-Pen grant must produce valid ACME proof bundle");

    // 4. Remove via `<handle>` -> re-add server -> `second_grant_id` ALSO permanently fails!
    let rm2 = subpen_remove_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::MemberHandle("alice"),
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(rm2.removed_devices, vec![srv_pk]);
    assert_eq!(rm2.revoked_grants, vec![second_grant_id]);

    let add3 = subpen_add_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-box"),
        false,
        false,
        true,
    )
    .await
    .unwrap();
    let third_grant_id = add3.issued_grants[0];
    let st_add3 = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_add3.acme_grant_proof_bundle(&old_grant_id).is_err());
    assert!(
        st_add3.acme_grant_proof_bundle(&second_grant_id).is_err(),
        "N2: handle-removed Sub-Pen grant MUST stay permanently invalid after re-add"
    );
    st_add3
        .acme_grant_proof_bundle(&third_grant_id)
        .expect("third Sub-Pen grant must be valid");
    let _ = sp;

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
        let kc = LocalFileKeychain::open(alice_dir.join("keys")).unwrap();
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
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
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
    let alice1_kc = LocalFileKeychain::open(alice1_dir.join("keys")).unwrap();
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
            rollback_to_seq: 3,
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
    let kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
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
        1,
        std::collections::BTreeSet::new(),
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

    // 1. Actionable v0.2.1 joiner submission device-name errors (invalid chars AND non-canonical case).
    for bad_name in ["Alice's MacBook Pro", "My-Laptop"] {
        let err = crate::ops::approve::validate_owner_ingested_device_name(bad_name)
            .expect_err("non-v0.2.2 device name must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("does not meet v0.2.2 naming rules (lowercase letters, digits, hyphens, max 32 chars)")
                && msg.contains("ask them to upgrade Hogman or re-join with --device-name <name>"),
            "expected actionable v0.2.1 joiner error for {bad_name:?}, got: {msg}"
        );
    }

    // 2. `kick --all` MUST fail closed when owner's own handle is missing from the directory!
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
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("kick --all MUST fail closed when owner_handle cannot be resolved from directory");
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
    let kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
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
            rollback_to_seq: 1,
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
            rollback_to_seq: 2,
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
    let alice1_kc = LocalFileKeychain::open(alice1_dir.join("keys")).unwrap();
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
    let owner_kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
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

/// Low 3 regression: `subpen add --server` scans raw `state.active_grants()` and explicitly
/// revokes any stray raw `(host, subpen)` grant (e.g. v0.2.1 pattern on a non-member host) before
/// adding membership and issuing a fresh grant so re-add never revives a stale raw grant.
#[tokio::test]
async fn low3_subpen_add_server_revokes_stray_raw_subpen_grants_before_readd() {
    use hogman_dag::{CertGrantScope, GrantId, IssueCertGrantOp, sign_acme_subpen_grant};

    let fx = LivePenFixture::setup(false).await;
    let (_srv_dir, srv_pk, _) = fx
        .enroll_device(
            "nas1",
            "ops",
            "nas-legacy",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
    let sp = create_subpen(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        "ops",
        None,
        false,
        true,
    )
    .await
    .unwrap();

    // Simulate a stray raw Sub-Pen CertGrant on non-member host `nas-legacy` (v0.2.1 pattern).
    let st_before = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(
        !st_before
            .subpen_members()
            .get(&sp.subpen_id)
            .is_some_and(|s| s.contains(&srv_pk)),
        "host must not yet be a member of Sub-Pen 'ops'"
    );
    let stray_grant_id = GrantId::generate().unwrap();
    let stray_expires = unix_now_secs() + 90 * 86_400;
    let stray_sig = sign_acme_subpen_grant(
        &fx.owner_sk,
        &fx.group_id,
        st_before.owner_epoch(),
        &stray_grant_id,
        &srv_pk,
        &sp.dns_scope_commit,
        stray_expires,
    );
    let stray_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st_before.head_seq() + 1,
        prev_hash: st_before.head_hash(),
        owner_epoch: st_before.owner_epoch(),
        recovery_epoch: st_before.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: stray_grant_id,
            host_pubkey: srv_pk,
            scope: CertGrantScope::SubPen {
                subpen_id: sp.subpen_id,
                dns_scope_commit: sp.dns_scope_commit,
            },
            expires_at_unix: stray_expires,
            ns1_grant_sig: stray_sig,
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    RegistryClient::new(fx.reg_url.clone(), true)
        .unwrap()
        .append_entry(&fx.owner_sk, &fx.group_id, &stray_entry, None, &[])
        .await
        .unwrap();

    let st_with_stray = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(
        st_with_stray.active_grants().contains_key(&stray_grant_id),
        "stray raw Sub-Pen grant must exist in raw active_grants before subpen add"
    );

    // Run `subpen add --server` -> MUST explicitly revoke `stray_grant_id` and issue a fresh grant!
    let target = parse_pen_target("myfarm/ops").unwrap();
    let add_out = subpen_add_target(
        &mut owner_store,
        &owner_kc,
        &target,
        SubpenTargetSelector::ServerDevice("nas-legacy"),
        false,
        false,
        true,
    )
    .await
    .expect("subpen add --server must succeed while revoking stray raw grant");
    assert_eq!(add_out.added_devices, vec![srv_pk]);
    assert_eq!(add_out.issued_grants.len(), 1);
    let new_grant_id = add_out.issued_grants[0];
    assert_ne!(new_grant_id, stray_grant_id);

    let st_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(
        st_after.revoked_grants().contains(&stray_grant_id),
        "Low 3: stray raw grant MUST be explicitly revoked in Layer-0"
    );
    assert!(
        !st_after.active_grants().contains_key(&stray_grant_id),
        "Low 3: stray raw grant MUST be removed from active_grants"
    );
    assert!(
        st_after.acme_grant_proof_bundle(&stray_grant_id).is_err(),
        "Low 3: stray raw grant MUST NOT produce a valid ACME proof bundle"
    );
    st_after
        .acme_grant_proof_bundle(&new_grant_id)
        .expect("Low 3: newly issued Sub-Pen grant must be active and valid");

    fx.shutdown().await;
}

/// Low 4 regression: legacy v0.2.1 invite submissions with non-canonical device names remain
/// visible in `list_verified_pending_approvals` and interactive `hogman approve` with actionable
/// upgrade guidance, while refusing approval via interactive mode, verify code, `--device`,
/// `--invite-id`, and direct commit.
#[tokio::test]
async fn low4_legacy_v021_non_canonical_device_name_visible_in_pending_list_and_refused() {
    use hogman_dag::{
        CanonicalCbor, InviteSecret, InviteSubmission, InviteSubmissionMeta,
        derive_invite_verify_code, format_verify_code,
    };

    let fx = LivePenFixture::setup(false).await;
    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();

    let inv = create_invite(&mut owner_store, &owner_kc, "myfarm", 3600, false, true)
        .await
        .unwrap();
    let secret = InviteSecret::from_token_string(&inv.invite_token_oob).unwrap();

    // Simulate a legacy v0.2.1 joiner submitting a non-canonical device_name ("Bob's MacBook Pro").
    let bob_sk = Ed25519SecretKey::generate().unwrap();
    let bob_pk = bob_sk.public_key();
    let bob_kem = HybridKemKeyPair::generate().unwrap();
    let bob_ek = bob_kem.public_key().unwrap();
    let legacy_meta = InviteSubmissionMeta {
        handle: "bob".to_owned(),
        device_name: "Bob's MacBook Pro".to_owned(),
        requested_server: false,
    };
    let owner_rec = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let submission = InviteSubmission::create(
        &secret,
        fx.group_id,
        owner_rec.genesis_hash,
        owner_rec.genesis_pk_owner,
        inv.invite_id,
        &bob_sk,
        SigAlg::Ed25519,
        bob_ek,
        &legacy_meta,
    )
    .unwrap();
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    reg_client
        .submit_invite(
            &fx.group_id,
            &inv.invite_id,
            &secret.submit_token(),
            &submission.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    // 1. `list_verified_pending_approvals` MUST keep the submission visible with the exact reason!
    let listed =
        crate::ops::list_verified_pending_approvals(&mut owner_store, &owner_kc, "myfarm", true)
            .await
            .unwrap();
    assert_eq!(
        listed.len(),
        1,
        "Low 4: legacy v0.2.1 submission must not be silently dropped"
    );
    assert_eq!(listed[0].handle, "bob");
    assert_eq!(listed[0].device_name, "Bob's MacBook Pro");
    assert_eq!(
        listed[0].unapprovable_reason.as_deref(),
        Some(crate::ops::LEGACY_DEVICE_NAME_UNAPPROVABLE_REASON)
    );

    // 2. Direct `commit_approve_invite_with_options` MUST refuse to approve it!
    let commit_err = crate::ops::commit_approve_invite_with_options(
        &mut owner_store,
        &owner_kc,
        &listed[0],
        &ApproveCommitOptions::default(),
        true,
    )
    .await
    .expect_err("Low 4: committing a non-approvable legacy submission must fail closed");
    assert!(
        commit_err
            .to_string()
            .contains(crate::ops::LEGACY_DEVICE_NAME_UNAPPROVABLE_REASON),
        "unexpected commit error: {commit_err}"
    );

    // 3. Interactive `hogman approve` listing MUST display the submission with actionable guidance
    //    and refuse approval!
    let mut interactive_io = OpsScriptedIo::new([]);
    let interactive_err = crate::cli::execute_approve_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        None,
        None,
        None,
        None,
        false,
        false,
        true,
        &mut interactive_io,
    )
    .await
    .expect_err("Low 4: interactive approve with only legacy submission must refuse approval");
    assert!(
        interactive_io.output.contains("Bob's MacBook Pro")
            && interactive_io
                .output
                .contains(crate::ops::LEGACY_DEVICE_NAME_UNAPPROVABLE_REASON),
        "Low 4: interactive pending list must show legacy submission and guidance, got:\n{}",
        interactive_io.output
    );
    assert!(
        interactive_err.to_string().contains("no approvable"),
        "unexpected interactive error: {interactive_err}"
    );

    // 4. Targeting by verify code, `--device`, or `--invite-id` MUST all refuse approval!
    let code = derive_invite_verify_code(&secret.bind_key(), &bob_pk, "bob", false);
    let mut code_io = OpsScriptedIo::new([]);
    let code_err = crate::cli::execute_approve_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some(format_verify_code(code)),
        None,
        None,
        None,
        true,
        false,
        false,
        &mut code_io,
    )
    .await
    .expect_err("Low 4: targeting legacy submission by verify code must fail closed");
    assert!(
        code_err
            .to_string()
            .contains(crate::ops::LEGACY_DEVICE_NAME_UNAPPROVABLE_REASON),
        "unexpected code error: {code_err}"
    );

    let mut dev_io = OpsScriptedIo::new([]);
    let dev_err = crate::cli::execute_approve_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        None,
        None,
        Some(bob_pk.to_hex()),
        None,
        true,
        false,
        false,
        &mut dev_io,
    )
    .await
    .expect_err("Low 4: targeting legacy submission by --device must fail closed");
    assert!(
        dev_err
            .to_string()
            .contains(crate::ops::LEGACY_DEVICE_NAME_UNAPPROVABLE_REASON),
        "unexpected --device error: {dev_err}"
    );

    let mut inv_io = OpsScriptedIo::new([]);
    let inv_err = crate::cli::execute_approve_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some(format_verify_code(code)),
        Some(inv.invite_id.to_hex()),
        None,
        None,
        true,
        false,
        false,
        &mut inv_io,
    )
    .await
    .expect_err("Low 4: targeting legacy submission by --invite-id must fail closed");
    assert!(
        inv_err.to_string().contains("v0.2.2 naming rules"),
        "unexpected --invite-id error: {inv_err}"
    );

    // Confirm Bob was NEVER added to Layer-0 active_devices.
    let st_final = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st_final.active_devices().contains_key(&bob_pk));

    fx.shutdown().await;
}
