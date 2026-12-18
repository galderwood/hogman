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
    assert!(state_after_rm.revoked_grants().contains(&sp_grant_id));
    assert!(
        state_after_rm
            .revoked_grants()
            .contains(&extra_grant.grant_id)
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
    use crate::ops::{save_local_shares_file, signal_hostd_sighup};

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
    assert!(state_final.revoked_grants().contains(&second_grant_id));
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
