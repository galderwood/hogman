//! Comprehensive unit & integration tests for declarative `hogman.toml` (`hogman apply` /
//! `hogman export`), `ValidatePenConfig` / `ReloadPenConfig`, standalone `hogman-hostd`
//! runtime mode file gates (`#6211`), widened elevation gates (`#6204` Q2), `seq+2` rollback,
//! multi-pen stop-and-report, Windows Phase 0 fail-closed rules, and `#5608` `sk_owner` isolation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use hogman_dag::{
    AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile,
    PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
    derive_pen_transport_key, encrypt_directory, sign_device_pop, wrap_gmk,
};
#[cfg(unix)]
use hogman_hostd::config::{HostdRuntimeModeFile, pid_mode_path, write_pid_file_with_mode};
use hogman_hostd::config::{
    HostdConfig, LocalStreamSpec, LocalStreamsFile, SetCookieGuardMode, ShareConfig, ShareScope,
    UpstreamTarget,
};
use hogman_hostd::sidecar::{CaBundleConfig, UnixPeerCredPolicy, UnixSocketAccessMode};
use hogman_hostd::ssrf::{IdentityHeaderConfig, UpstreamPolicy};
use url::Url;

use crate::cli::{Cli, Commands};
#[cfg(unix)]
use crate::daemon::LocalDialSpec;
use crate::mock_registry::MockRegistry;
#[cfg(unix)]
use crate::ops::default_hostd_pid_path;
use crate::ops::{
    default_shares_file_path, default_streams_file_path, load_local_shares_file_optional,
    load_or_init_master_seed, store_device_hybrid_kem, store_pen_gmk,
};
use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, PenClientRecord, open_device_keychains,
    open_hot_keychain,
};

use super::apply::{
    ApplyOptions, ApplyPenStatus, ApplyPromptIo, apply_manifest_with_io,
};
use super::export::{ExportOptions, export_manifest};
use super::schema::{
    ABSOLUTE_PATH_ERROR_MSG, UTF16_BOM_ERROR_MSG, parse_manifest_bytes,
    sniff_and_decode_manifest_utf8, validate_manifest_absolute_path,
};
#[cfg(unix)]
use super::validate::ElevationFlag;
use super::validate::validate_platform_constraints;
use clap::Parser;

fn unique_tmp_dir(prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

struct MockPromptIo {
    tty: bool,
    answer: bool,
    prompts: Vec<String>,
    plans_printed: Vec<String>,
}

impl MockPromptIo {
    fn non_tty() -> Self {
        Self {
            tty: false,
            answer: false,
            prompts: Vec::new(),
            plans_printed: Vec::new(),
        }
    }

    #[cfg(unix)]
    fn tty(answer: bool) -> Self {
        Self {
            tty: true,
            answer,
            prompts: Vec::new(),
            plans_printed: Vec::new(),
        }
    }
}

impl ApplyPromptIo for MockPromptIo {
    fn is_tty(&self) -> bool {
        self.tty
    }

    fn print_plan(&mut self, plan_text: &str) -> anyhow::Result<()> {
        self.plans_printed.push(plan_text.to_owned());
        Ok(())
    }

    fn prompt_confirm(&mut self, prompt: &str) -> anyhow::Result<bool> {
        self.prompts.push(prompt.to_owned());
        Ok(self.answer)
    }
}

struct ManifestTestPen {
    group_id: hogman_dag::GroupId,
    owner_sk: Ed25519SecretKey,
    local_dev_pk: Ed25519PublicKey,
    peer_alice_pk: Ed25519PublicKey,
    peer_bob_pk: Ed25519PublicKey,
    revoked_pk: Ed25519PublicKey,
    state: AuthorityState,
}

struct ManifestFixture {
    root: PathBuf,
    state_dir: PathBuf,
    _registry: MockRegistry,
    reg_url: Url,
    pens: BTreeMap<String, ManifestTestPen>,
}

impl ManifestFixture {
    async fn start() -> Self {
        let root = unique_tmp_dir("hm-manifest-test");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();
        Self {
            root,
            state_dir,
            _registry: registry,
            reg_url,
            pens: BTreeMap::new(),
        }
    }

    async fn add_pen(&mut self, pen_slug: &str, local_is_host: bool) -> &ManifestTestPen {
        let mut store = ClientStore::open(self.state_dir.clone()).unwrap();
        let keychain = open_device_keychains(&self.state_dir).unwrap();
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
        let local_dev_sk = derive_pen_transport_key(&seed, &group_id);
        let local_dev_pk = local_dev_sk.public_key();
        let local_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&keychain, group_id, &local_kem).unwrap();
        let local_ek = local_kem.public_key().unwrap();
        let local_pop = sign_device_pop(&local_dev_sk, &group_id, &local_ek).unwrap();

        let alice_sk = Ed25519SecretKey::generate().unwrap();
        let alice_pk = alice_sk.public_key();
        let alice_kem = HybridKemKeyPair::generate().unwrap();
        let alice_ek = alice_kem.public_key().unwrap();
        let alice_pop = sign_device_pop(&alice_sk, &group_id, &alice_ek).unwrap();

        let bob_sk = Ed25519SecretKey::generate().unwrap();
        let bob_pk = bob_sk.public_key();
        let bob_kem = HybridKemKeyPair::generate().unwrap();
        let bob_ek = bob_kem.public_key().unwrap();
        let bob_pop = sign_device_pop(&bob_sk, &group_id, &bob_ek).unwrap();

        let revoked_sk = Ed25519SecretKey::generate().unwrap();
        let revoked_pk = revoked_sk.public_key();
        let revoked_kem = HybridKemKeyPair::generate().unwrap();
        let revoked_ek = revoked_kem.public_key().unwrap();
        let revoked_pop = sign_device_pop(&revoked_sk, &group_id, &revoked_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        store_pen_gmk(&keychain, group_id, &gmk).unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let dev_wrap = wrap_gmk(&gmk, &local_ek, &group_id, 1, 1, &local_dev_pk).unwrap();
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
            pen_name: format!("Pen {pen_slug}"),
            pen_slug: pen_slug.to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            local_dev_pk,
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "local-box".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            alice_pk,
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "laptop".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            bob_pk,
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "workstation".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            revoked_pk,
            MemberProfile {
                handle: "old".to_owned(),
                device_name: "retired".to_owned(),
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
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: local_dev_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: local_ek,
                initial_device_pop: local_pop,
                initial_device_is_host: local_is_host,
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
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .create_pen(&owner_sk, &genesis, &[], None)
            .await
            .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        // Add alice (active host), bob (active client), and revoked_pk (then revoke it!).
        for (pk, ek, pop, is_host) in [
            (alice_pk, alice_ek, alice_pop, true),
            (bob_pk, bob_ek, bob_pop, false),
            (revoked_pk, revoked_ek, revoked_pop, false),
        ] {
            let wrap = wrap_gmk(&gmk, &ek, &group_id, 1, 1, &pk).unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: pk,
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek,
                    device_pop: pop,
                    is_host,
                    device_wrap: wrap,
                })),
            }
            .sign(&owner_sk)
            .unwrap();
            client
                .append_entry(&owner_sk, &group_id, &entry, None, &[])
                .await
                .unwrap();
            state.apply_entry(entry, None).unwrap();
        }

        // Revoke `revoked_pk` (using a new GMK epoch 2 wrapped to remaining active devices).
        let gmk2 = Gmk::generate().unwrap();
        store_pen_gmk(&keychain, group_id, &gmk2).unwrap();
        let key_commit2 = compute_key_commit(&group_id, 1, 2, &gmk2);
        let rec_wrap2 = wrap_gmk(
            &gmk2,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            2,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let enc_dir2 =
            encrypt_directory(&gmk2, &group_id, 1, 2, state.head_seq() + 1, &owner_sk.public_key(), &dir)
                .unwrap();
        let wraps2 = vec![
            WrapUpload::from_wrapped_gmk(
                1,
                2,
                &local_dev_pk,
                &wrap_gmk(&gmk2, &local_kem.public_key().unwrap(), &group_id, 1, 2, &local_dev_pk)
                    .unwrap(),
            )
            .unwrap(),
            WrapUpload::from_wrapped_gmk(
                1,
                2,
                &alice_pk,
                &wrap_gmk(&gmk2, &alice_kem.public_key().unwrap(), &group_id, 1, 2, &alice_pk)
                    .unwrap(),
            )
            .unwrap(),
            WrapUpload::from_wrapped_gmk(
                1,
                2,
                &bob_pk,
                &wrap_gmk(&gmk2, &bob_kem.public_key().unwrap(), &group_id, 1, 2, &bob_pk)
                    .unwrap(),
            )
            .unwrap(),
        ];
        let revoke_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: revoked_pk,
                gmk_epoch: 2,
                key_commit: key_commit2,
                recovery_wrap: rec_wrap2,
                directory: enc_dir2,
                additional_device_pubkeys: std::collections::BTreeSet::new(),
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        client
            .append_entry(&owner_sk, &group_id, &revoke_entry, None, &wraps2)
            .await
            .unwrap();
        state.apply_entry(revoke_entry, None).unwrap();

        let mut rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            pen_slug.to_owned(),
            "pens.example".to_owned(),
            local_dev_pk,
            owner_sk.public_key(),
            rec_bundle.pk_recovery,
            state.owner_epoch(),
            state.owner_epoch(),
            state.gmk_epoch(),
            state.head_seq(),
            state.head_hash(),
            self.reg_url.clone(),
            vec![Url::parse("https://relay.example.net").unwrap()],
            Some(dir),
        );
        rec.is_host = local_is_host;
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        self.pens.insert(
            pen_slug.to_owned(),
            ManifestTestPen {
                group_id,
                owner_sk,
                local_dev_pk,
                peer_alice_pk: alice_pk,
                peer_bob_pk: bob_pk,
                revoked_pk,
                state,
            },
        );
        self.pens.get(pen_slug).unwrap()
    }

    fn write_manifest(&self, filename: &str, body: &str) -> PathBuf {
        let p = self.root.join(filename);
        std::fs::write(&p, body).unwrap();
        p
    }
}

impl Drop for ManifestFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn schema_parse_serialize_deny_unknown_fields_bom_and_absolute_paths() {
    // 1. UTF-16LE & UTF-16BE BOMs fail closed with PowerShell hint.
    let err_le = sniff_and_decode_manifest_utf8(&[0xFF, 0xFE, b'v', 0]).unwrap_err();
    assert!(
        err_le.to_string().contains(UTF16_BOM_ERROR_MSG),
        "unexpected UTF-16LE error: {err_le}"
    );
    let err_be = sniff_and_decode_manifest_utf8(&[0xFE, 0xFF, 0, b'v']).unwrap_err();
    assert!(
        err_be.to_string().contains(UTF16_BOM_ERROR_MSG),
        "unexpected UTF-16BE error: {err_be}"
    );

    // 2. UTF-8 BOM stripped cleanly before TOML parse.
    let mut with_utf8_bom = vec![0xEF, 0xBB, 0xBF];
    with_utf8_bom.extend_from_slice(
        br#"version = 1

[pens.homelab.shares.jellyfin]
kind = "web"
target = "http://127.0.0.1:8096"
direct_only = true
"#,
    );
    let parsed = parse_manifest_bytes(&with_utf8_bom).expect("UTF-8 BOM must parse cleanly");
    assert_eq!(parsed.version, 1);
    assert_eq!(
        parsed.pens["homelab"].shares["jellyfin"].direct_only,
        Some(true)
    );

    // 3. Unknown fields / version != 1 fail closed.
    assert!(
        parse_manifest_bytes(b"version = 2\n").is_err(),
        "version != 1 must fail closed"
    );
    assert!(
        parse_manifest_bytes(b"version = 1\nextra_top_key = true\n").is_err(),
        "unknown top-level key must fail closed"
    );
    assert!(
        parse_manifest_bytes(
            br#"version = 1
[pens.homelab.tunnels.ssh]
target = "127.0.0.1:22"
allow_peers = ["@alice/laptop"]
"#
        )
        .is_err(),
        "legacy [pens.*.tunnels] table MUST fail closed (canonical name is listeners)"
    );
    assert!(
        parse_manifest_bytes(
            br#"version = 1
[pens.homelab.shares.app]
kind = "web"
target = "http://127.0.0.1:8080"
bogus_key = 1
"#
        )
        .is_err(),
        "unknown share key must fail closed"
    );

    // 4. Absolute path validator emits exact actionable error message.
    for bad in [
        "",
        "./drops",
        "drops",
        "~/drops",
        "$HOME/drops",
        "%USERPROFILE%\\drops",
        "unix:///tmp/app.sock",
        "/srv/media/../etc",
    ] {
        let err = validate_manifest_absolute_path("path", bad).unwrap_err();
        assert!(
            err.to_string().contains(ABSOLUTE_PATH_ERROR_MSG),
            "bad path {bad:?} error missing standard message: {err}"
        );
    }
    #[cfg(unix)]
    assert!(validate_manifest_absolute_path("path", "/srv/media/drops").is_ok());

    // 5. Canonical deterministic TOML round-trip.
    let rendered = parsed.to_canonical_toml().unwrap();
    let reparsed = parse_manifest_bytes(rendered.as_bytes()).unwrap();
    assert_eq!(parsed, reparsed);
}

#[test]
fn windows_phase0_platform_constraints_fail_closed_for_listeners_dials_folders_and_unix_shares() {
    let web_and_game = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.shares.app]
kind = "web"
target = "http://127.0.0.1:8080"
direct_only = true

[pens.homelab.shares.mc]
kind = "game"
proto = "tcp"
target = "127.0.0.1:25565"
"#,
    )
    .unwrap();
    validate_platform_constraints(&web_and_game, &["homelab".to_owned()], true)
        .expect("web and game shares must be permitted on Windows");

    let with_listener = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.listeners.ssh]
target = "127.0.0.1:22"
allow_peers = ["@alice/laptop"]
"#,
    )
    .unwrap();
    let err = validate_platform_constraints(&with_listener, &["homelab".to_owned()], true)
        .unwrap_err();
    assert!(err.to_string().contains("not yet supported on Windows"));

    let with_dial = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.dials.db]
service = "postgres"
peer = "@alice/laptop"
bind = "127.0.0.1:15432"
"#,
    )
    .unwrap();
    let err =
        validate_platform_constraints(&with_dial, &["homelab".to_owned()], true).unwrap_err();
    assert!(err.to_string().contains("not yet supported on Windows"));

    let with_folder = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.shares.drops]
kind = "folder"
path = "/srv/media/drops"
"#,
    )
    .unwrap();
    let err =
        validate_platform_constraints(&with_folder, &["homelab".to_owned()], true).unwrap_err();
    assert!(err.to_string().contains("not yet supported on Windows"));

    let with_unix_target = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.shares.sock]
kind = "web"
target = "unix:///tmp/app.sock"
"#,
    )
    .unwrap();
    let err =
        validate_platform_constraints(&with_unix_target, &["homelab".to_owned()], true)
            .unwrap_err();
    assert!(err.to_string().contains("not yet supported on Windows"));
}

#[tokio::test]
async fn apply_rejects_invalid_kind_field_combinations_and_game_direct_only() {
    let mut fx = ManifestFixture::start().await;
    fx.add_pen("homelab", true).await;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    let bad_cases = [
        (
            "game_direct_only_true",
            r#"version = 1
[pens.homelab.shares.minecraft]
kind = "game"
proto = "tcp"
target = "127.0.0.1:25565"
direct_only = true
"#,
            "already direct-only",
        ),
        (
            "game_direct_only_false",
            r#"version = 1
[pens.homelab.shares.minecraft]
kind = "game"
proto = "tcp"
target = "127.0.0.1:25565"
direct_only = false
"#,
            "already direct-only",
        ),
        (
            "web_download_only",
            r#"version = 1
[pens.homelab.shares.app]
kind = "web"
target = "http://127.0.0.1:8080"
download_only = true
"#,
            "must not set folder or game fields",
        ),
        (
            "http_with_tls_pin",
            r#"version = 1
[pens.homelab.shares.app]
kind = "web"
target = "http://127.0.0.1:8080"
upstream_server_name = "app.local"
"#,
            "HTTPS-only TLS fields",
        ),
    ];

    for (name, toml_body, expected_substr) in bad_cases {
        let path = fx.write_manifest(&format!("{name}.toml"), toml_body);
        let opts = ApplyOptions {
            file: Some(path),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        };
        let mut io = MockPromptIo::non_tty();
        let err = apply_manifest_with_io(&fx.state_dir, &keychain, &opts, &mut io)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains(expected_substr),
            "case {name}: expected {expected_substr:?}, got: {err}"
        );
    }

    #[cfg(unix)]
    {
        let folder_dir = fx.root.join("drops");
        std::fs::create_dir_all(&folder_dir).unwrap();
        let folder_cases = [
            (
                "folder_identity_headers",
                format!(
                    "version = 1\n[pens.homelab.shares.drops]\nkind = \"folder\"\npath = {:?}\nidentity_headers = true\n",
                    folder_dir.display().to_string()
                ),
                "must not set web or game fields",
            ),
            (
                "folder_download_and_trusted",
                format!(
                    "version = 1\n[pens.homelab.shares.drops]\nkind = \"folder\"\npath = {:?}\ndownload_only = true\ntrusted_site = true\n",
                    folder_dir.display().to_string()
                ),
                "both download_only and trusted_site",
            ),
        ];
        for (name, toml_body, expected_substr) in folder_cases {
            let path = fx.write_manifest(&format!("{name}.toml"), &toml_body);
            let opts = ApplyOptions {
                file: Some(path),
                yes: true,
                allow_insecure_http: true,
                ..Default::default()
            };
            let mut io = MockPromptIo::non_tty();
            let err = apply_manifest_with_io(&fx.state_dir, &keychain, &opts, &mut io)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains(expected_substr),
                "case {name}: expected {expected_substr:?}, got: {err}"
            );
        }
    }
}

#[tokio::test]
async fn apply_idempotent_single_publish_additive_prune_and_export_round_trip() {
    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let local_pk = pen.local_dev_pk;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    #[cfg(unix)]
    let folder_dir = {
        let d = fx.root.join("drops");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(&d).unwrap()
    };

    #[cfg(unix)]
    let manifest_body = format!(
        r#"version = 1

[pens.homelab.shares.jellyfin]
kind = "web"
target = "http://127.0.0.1:8096"
display_name = "Media Server"
identity_headers = true
direct_only = true

[pens.homelab.shares.drops]
kind = "folder"
path = {folder_path:?}
display_name = "File Drops"
download_only = true

[pens.homelab.shares.minecraft]
kind = "game"
proto = "tcp"
target = "127.0.0.1:25565"
default_port = 26665
display_name = "Survival"

[pens.homelab.listeners.ollama]
target = "127.0.0.1:11434"
allow_peers = ["@alice/laptop", "@bob/workstation"]
response_header_timeout_secs = 120
log_requests = true

[pens.homelab.dials.ci-db]
service = "postgres"
peer = "@alice/laptop"
bind = "127.0.0.1:15432"
"#,
        folder_path = folder_dir.display().to_string()
    );
    #[cfg(not(unix))]
    let manifest_body = r#"version = 1

[pens.homelab.shares.jellyfin]
kind = "web"
target = "http://127.0.0.1:8096"
display_name = "Media Server"
identity_headers = true
direct_only = true

[pens.homelab.shares.minecraft]
kind = "game"
proto = "tcp"
target = "127.0.0.1:25565"
default_port = 26665
display_name = "Survival"
"#
    .to_owned();

    let manifest_path = fx.write_manifest("hogman.toml", &manifest_body);

    // 1. Dry-run: zero disk writes, zero registry PUTs, plan shows badges & folder highlight.
    let dry_opts = ApplyOptions {
        file: Some(manifest_path.clone()),
        dry_run: true,
        allow_insecure_http: true,
        ..Default::default()
    };
    let mut io = MockPromptIo::non_tty();
    let dry_rep = apply_manifest_with_io(&fx.state_dir, &keychain, &dry_opts, &mut io)
        .await
        .expect("dry-run must succeed without --yes");
    assert!(dry_rep.dry_run);
    assert!(dry_rep.plan_text.contains("[loopback]"));
    #[cfg(unix)]
    assert!(
        dry_rep.plan_text.contains("newly added folder share"),
        "plan should highlight newly added folder shares:\n{}",
        dry_rep.plan_text
    );
    assert!(
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .is_none(),
        "dry-run MUST NOT write shares.json"
    );

    // 2. Real apply: single SignedHostShares publish at seq = 1.
    let apply_opts = ApplyOptions {
        file: Some(manifest_path.clone()),
        yes: true,
        allow_insecure_http: true,
        ..Default::default()
    };
    let rep1 = apply_manifest_with_io(&fx.state_dir, &keychain, &apply_opts, &mut io)
        .await
        .expect("initial apply must succeed");
    assert!(!rep1.has_failure());
    assert_eq!(rep1.outcomes[0].status, ApplyPenStatus::Applied);
    assert_eq!(rep1.outcomes[0].published_seq, Some(1));
    #[cfg(not(unix))]
    assert!(
        rep1.outcomes[0]
            .message
            .contains("saved; daemon watcher will reload"),
        "Windows apply must report watcher reload message, got: {}",
        rep1.outcomes[0].message
    );

    // 3. Export -> apply --dry-run round-trip yields ZERO diffs!
    let exported_path = fx.root.join("exported.toml");
    let exp = export_manifest(
        &fx.state_dir,
        &ExportOptions {
            pen: None,
            out_file: Some(exported_path.clone()),
        },
    )
    .expect("export must succeed");
    assert!(exp.warnings.is_empty());
    assert!(!exp.toml.starts_with('\u{FEFF}'), "export must be BOM-free UTF-8");
    assert!(exp.toml.contains("direct_only = true"));
    assert!(exp.toml.contains("display_name = \"Media Server\""));
    assert!(exp.toml.contains("default_port = 26665"));
    #[cfg(unix)]
    {
        assert!(exp.toml.contains("@alice/laptop"));
        assert!(exp.toml.contains("@bob/workstation"));
        // Normal user permissions matching the active process umask (NOT forced 0600)!
        use std::os::unix::fs::PermissionsExt;
        let ref_file = fx.root.join("umask-ref.txt");
        std::fs::write(&ref_file, b"ref").unwrap();
        let expected_umask_mode = std::fs::symlink_metadata(&ref_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let mode = std::fs::symlink_metadata(&exported_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, expected_umask_mode,
            "hogman export -o must respect normal process umask permissions (not forced 0600)"
        );
    }

    let rt_dry = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(exported_path.clone()),
            dry_run: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("round-trip dry-run must succeed");
    assert!(
        !rt_dry.plan.has_any_change(),
        "export -> apply --dry-run MUST have zero diffs, got:\n{}",
        rt_dry.plan_text
    );

    // 4. Toggling host-local `direct_only` skips registry PUT completely (`shares_seq` stays 1)!
    let toggled_body = manifest_body.replace("direct_only = true", "direct_only = false");
    let toggled_path = fx.write_manifest("toggled.toml", &toggled_body);
    let rep_toggle = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(toggled_path),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("host-local direct_only toggle must succeed");
    assert_eq!(rep_toggle.outcomes[0].status, ApplyPenStatus::Applied);
    assert_eq!(
        rep_toggle.outcomes[0].published_seq, None,
        "host-local direct_only change MUST skip SignedHostShares PUT"
    );
    let store_check = ClientStore::open_readonly(fx.state_dir.clone()).unwrap();
    assert_eq!(
        store_check.get_pen(&gid).unwrap().local_host_shares_seq,
        1,
        "local_host_shares_seq must remain 1 when published metadata did not change"
    );

    // 5. Additive mode (no --prune) preserves existing unmanaged entries; --prune removes them.
    let subset_path = fx.write_manifest(
        "subset.toml",
        r#"version = 1
[pens.homelab.shares.jellyfin]
kind = "web"
target = "http://127.0.0.1:8096"
display_name = "Media Server"
identity_headers = true
"#,
    );
    let rep_add = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(subset_path.clone()),
            yes: true,
            prune: false,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert_eq!(rep_add.outcomes[0].status, ApplyPenStatus::Unchanged);
    let shares_after_add =
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap();
    assert!(
        shares_after_add.shares.iter().any(|s| s.slug == "minecraft"),
        "additive mode MUST preserve unlisted shares"
    );

    let rep_prune = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(subset_path),
            yes: true,
            prune: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert_eq!(rep_prune.outcomes[0].status, ApplyPenStatus::Applied);
    assert_eq!(rep_prune.outcomes[0].published_seq, Some(2));
    let shares_after_prune =
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap();
    assert_eq!(shares_after_prune.shares.len(), 1);
    assert_eq!(shares_after_prune.shares[0].slug, "jellyfin");

    // Verify symlink destination rejected on `export -o`!
    #[cfg(unix)]
    {
        let victim = fx.root.join("victim.txt");
        std::fs::write(&victim, "keep-me").unwrap();
        let sym = fx.root.join("out-link.toml");
        std::os::unix::fs::symlink(&victim, &sym).unwrap();
        assert!(
            export_manifest(
                &fx.state_dir,
                &ExportOptions {
                    pen: None,
                    out_file: Some(sym),
                },
            )
            .is_err(),
            "export -o MUST refuse overwriting a symlink"
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep-me");
    }
    let _ = local_pk;
}

#[tokio::test]
async fn widened_elevation_gate_blocks_new_retargeted_peer_expanded_and_relay_flipped_entries() {
    let mut fx = ManifestFixture::start().await;
    fx.add_pen("homelab", true).await;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    // 1. Web `allow_lan_identity_headers` + `upstream_host` change.
    let lan_v1 = fx.write_manifest(
        "lan_v1.toml",
        r#"version = 1
[pens.homelab.shares.nas]
kind = "web"
target = "http://192.168.1.50:8080"
upstream_host = "nas-a.local"
identity_headers = true
allow_lan_identity_headers = true
"#,
    );
    let mut non_tty = MockPromptIo::non_tty();

    // Non-TTY with --yes ONLY must fail closed on elevation!
    let err = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(lan_v1.clone()),
            yes: true,
            allow_unsafe: false,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut non_tty,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("--allow-unsafe"), "got: {err}");

    // Non-TTY with BOTH --yes AND --allow-unsafe succeeds.
    let rep = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(lan_v1.clone()),
            yes: true,
            allow_unsafe: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut non_tty,
    )
    .await
    .expect("--yes --allow-unsafe must succeed");
    assert_eq!(rep.outcomes[0].status, ApplyPenStatus::Applied);
    assert!(
        rep.plan_text.contains("[LAN]") && rep.plan_text.contains("newly added LAN web target"),
        "plan should display [LAN] badge and newly-added LAN banner:\n{}",
        rep.plan_text
    );

    // Re-applying identical manifest triggers ZERO elevations (passes without --allow-unsafe).
    let re_dry = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(lan_v1),
            dry_run: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut non_tty,
    )
    .await
    .unwrap();
    assert!(
        re_dry.plan.all_elevations().is_empty(),
        "unchanged elevated target must NOT re-trigger elevation"
    );

    // Changing `upstream_host` on an already-elevated LAN identity share MUST re-trigger elevation!
    let lan_v2 = fx.write_manifest(
        "lan_v2.toml",
        r#"version = 1
[pens.homelab.shares.nas]
kind = "web"
target = "http://192.168.1.50:8080"
upstream_host = "nas-b.local"
identity_headers = true
allow_lan_identity_headers = true
"#,
    );
    let err_host = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(lan_v2),
            yes: true,
            allow_unsafe: false,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut non_tty,
    )
    .await
    .unwrap_err();
    assert!(
        err_host.to_string().contains("allow_lan_identity_headers"),
        "changing upstream_host must trigger elevation: {err_host}"
    );

    // 2. Unix-only: Listener `allow_sensitive_port` + `allow_loopback_identity_headers` +
    //    adding a peer to `allow_peers` + flipping `allow_relay: false -> true`, plus Folder `trusted_site`.
    #[cfg(unix)]
    {
        let dir_a = fx.root.join("site-a");
        let dir_b = fx.root.join("site-b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let unix_v1 = fx.write_manifest(
            "unix_v1.toml",
            &format!(
                r#"version = 1
[pens.homelab.shares.site]
kind = "folder"
path = {:?}
trusted_site = true

[pens.homelab.listeners.ssh]
target = "127.0.0.1:22"
allow_peers = ["@alice/laptop"]
allow_sensitive_port = true

[pens.homelab.listeners.api]
target = "127.0.0.1:18080"
allow_peers = ["@alice/laptop"]
http_identity = true
allow_loopback_identity_headers = true
"#,
                dir_a.display().to_string()
            ),
        );

        // Apply initially with --yes --allow-unsafe.
        let rep = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(unix_v1),
                yes: true,
                allow_unsafe: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut non_tty,
        )
        .await
        .unwrap();
        assert_eq!(rep.outcomes[0].status, ApplyPenStatus::Applied);
        let flags: Vec<ElevationFlag> = rep.plan.all_elevations().iter().map(|e| e.flag).collect();
        assert!(flags.contains(&ElevationFlag::TrustedSite));
        assert!(flags.contains(&ElevationFlag::AllowSensitivePort));
        assert!(flags.contains(&ElevationFlag::AllowLoopbackIdentityHeaders));

        // Adding `@bob/workstation` to `allow_peers` on `ssh` MUST trigger elevation!
        let add_peer = fx.write_manifest(
            "add_peer.toml",
            r#"version = 1
[pens.homelab.listeners.ssh]
target = "127.0.0.1:22"
allow_peers = ["@alice/laptop", "@bob/workstation"]
allow_sensitive_port = true
"#,
        );
        let err_peer = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(add_peer),
                yes: true,
                allow_unsafe: false,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut non_tty,
        )
        .await
        .unwrap_err();
        assert!(
            err_peer.to_string().contains("allow_sensitive_port"),
            "adding peer to sensitive-port listener must trigger elevation: {err_peer}"
        );

        // Flipping `allow_relay: false -> true` on `api` (loopback identity) MUST trigger elevation!
        let flip_relay = fx.write_manifest(
            "flip_relay.toml",
            r#"version = 1
[pens.homelab.listeners.api]
target = "127.0.0.1:18080"
allow_peers = ["@alice/laptop"]
http_identity = true
allow_loopback_identity_headers = true
allow_relay = true
"#,
        );
        let err_relay = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(flip_relay),
                yes: true,
                allow_unsafe: false,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut non_tty,
        )
        .await
        .unwrap_err();
        assert!(
            err_relay
                .to_string()
                .contains("allow_loopback_identity_headers"),
            "flipping allow_relay on loopback-identity listener must trigger elevation: {err_relay}"
        );

        // Changing folder `path` on `trusted_site` MUST trigger elevation even in interactive TTY with --yes!
        let change_path = fx.write_manifest(
            "change_path.toml",
            &format!(
                r#"version = 1
[pens.homelab.shares.site]
kind = "folder"
path = {:?}
trusted_site = true
"#,
                dir_b.display().to_string()
            ),
        );
        let mut tty_decline = MockPromptIo::tty(false);
        let dec = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(change_path),
                yes: true,
                allow_unsafe: false,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut tty_decline,
        )
        .await
        .unwrap();
        assert!(dec.declined, "TTY without --allow-unsafe must still prompt even with --yes");
        assert_eq!(tty_decline.prompts.len(), 1);
        assert_eq!(tty_decline.plans_printed.len(), 1);
    }
}

#[tokio::test]
async fn phase3_failure_rolls_back_at_seq_plus_2_and_preserves_monotonic_seq() {
    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let local_pk = pen.local_dev_pk;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();
    let mut io = MockPromptIo::non_tty();

    // Seed initial share at seq = 1.
    let v1_path = fx.write_manifest(
        "v1.toml",
        r#"version = 1
[pens.homelab.shares.alpha]
kind = "web"
target = "http://127.0.0.1:8081"
"#,
    );
    let rep1 = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(v1_path),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert_eq!(rep1.outcomes[0].published_seq, Some(1));

    // Apply v2 adding `beta`, injecting a Phase 3 failure AFTER Phase 2 published at seq = 2!
    let v2_path = fx.write_manifest(
        "v2.toml",
        r#"version = 1
[pens.homelab.shares.beta]
kind = "web"
target = "http://127.0.0.1:8082"
"#,
    );
    let rep2 = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(v2_path),
            yes: true,
            allow_insecure_http: true,
            fail_phase3_after_publish_for_test: Some("simulated reload failure".to_owned()),
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert!(rep2.has_failure());
    assert_eq!(rep2.outcomes[0].status, ApplyPenStatus::Failed);
    assert!(!rep2.outcomes[0].registry_ahead);
    // Rollback MUST publish a NEW blob at prev_seq + 2 == 3 (NEVER replay seq 1!).
    assert_eq!(rep2.outcomes[0].published_seq, Some(3));
    assert!(
        rep2.outcomes[0].message.contains("rolled back at seq 3"),
        "got: {}",
        rep2.outcomes[0].message
    );

    // Local disk restored to `alpha` only; monotonic local_host_shares_seq == 3.
    let shares_disk =
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap();
    assert_eq!(shares_disk.shares.len(), 1);
    assert_eq!(shares_disk.shares[0].slug, "alpha");

    let store = ClientStore::open_readonly(fx.state_dir.clone()).unwrap();
    let rec = store.get_pen(&gid).unwrap();
    assert_eq!(rec.local_host_shares_seq, 3);
    let cached = rec.cached_host_shares.get(&local_pk).unwrap();
    assert_eq!(cached.len(), 1);
    assert_eq!(cached[0].slug, "alpha");
}

#[tokio::test]
async fn multi_pen_stop_and_report_processes_sorted_order_and_skips_after_first_failure() {
    let mut fx = ManifestFixture::start().await;
    fx.add_pen("alpha", true).await;
    fx.add_pen("beta", true).await;
    fx.add_pen("gamma", true).await;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();
    let mut io = MockPromptIo::non_tty();

    // Unsorted pen declarations in TOML; BTreeMap guarantees sorted order: alpha -> beta -> gamma.
    // Force `beta` to fail in Phase 2 by pointing beta's registry URL to a dead port!
    let beta_gid = fx.pens["beta"].group_id;
    {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let mut rec = store.get_pen(&beta_gid).unwrap().clone();
        rec.registry_url = Url::parse("http://127.0.0.1:1").unwrap();
        store.upsert_pen(rec).unwrap();
    }

    let path = fx.write_manifest(
        "multi.toml",
        r#"version = 1
[pens.gamma.shares.app-g]
kind = "web"
target = "http://127.0.0.1:8083"

[pens.alpha.shares.app-a]
kind = "web"
target = "http://127.0.0.1:8081"

[pens.beta.shares.app-b]
kind = "web"
target = "http://127.0.0.1:8082"
"#,
    );

    // Note: beta fails during Phase 0 online sync if !offline, so use --offline? No, we want
    // Phase 0 to succeed on all 3 pens and beta to fail during Phase 1/2/3!
    // Restore beta's registry URL to live MockRegistry, and instead inject a Phase 3 failure?
    // Even cleaner: restore beta's URL and corrupt beta's `shares.json` path into a directory
    // AFTER Phase 0? No, easiest deterministic way is: give `alpha` a real change, make `beta`
    // have a live `hostd.pid` + `sealed_sidecar = false` on Unix (wait: cross-platform!).
    // Cross-platform way: keep `alpha`, `beta`, `gamma` all valid in Phase 0, and put a live
    // MockRegistry on `alpha` and `gamma` while giving `beta` a valid cached authority log in
    // `--offline` mode? Even simpler: use `fail_phase3_after_publish_for_test`!
    // If `alpha` is already unchanged and `beta` is changed, `alpha` is Unchanged, `beta` Failed,
    // `gamma` Skipped — OR pre-apply `alpha`? Wait: we want `alpha` Applied (already live), `beta`
    // Failed, `gamma` Skipped! Let's restore beta's URL, apply `alpha` + `beta` + `gamma` where
    // `beta`'s `registry_url` points to a separate stopped MockRegistry... no, Phase 0 syncs online.
    // Let's test BOTH:
    //   1) `alpha` unchanged, `beta` fails Phase 3 -> `gamma` skipped (all platforms!)
    //   2) On Unix, `alpha` applies cleanly, `beta` has standalone hostd SIGHUP (returns Failed),
    //      `gamma` is Skipped AND status table explicitly names `alpha` as already live!
    {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let mut rec = store.get_pen(&beta_gid).unwrap().clone();
        rec.registry_url = fx.reg_url.clone();
        store.upsert_pen(rec).unwrap();
    }

    // Apply alpha first so alpha is already live when testing cross-platform skip, then test
    // full Applied -> Failed -> Skipped on Unix using standalone hostd on beta.
    let rep_all_fail_first = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(path.clone()),
            yes: true,
            allow_insecure_http: true,
            fail_phase3_after_publish_for_test: Some("boom".to_owned()),
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert_eq!(rep_all_fail_first.outcomes.len(), 3);
    assert_eq!(rep_all_fail_first.outcomes[0].pen_slug, "alpha");
    assert_eq!(rep_all_fail_first.outcomes[0].status, ApplyPenStatus::Failed);
    assert_eq!(rep_all_fail_first.outcomes[1].pen_slug, "beta");
    assert_eq!(rep_all_fail_first.outcomes[1].status, ApplyPenStatus::Skipped);
    assert_eq!(rep_all_fail_first.outcomes[2].pen_slug, "gamma");
    assert_eq!(rep_all_fail_first.outcomes[2].status, ApplyPenStatus::Skipped);

    #[cfg(unix)]
    {
        let beta_pid = default_hostd_pid_path(&default_shares_file_path(&fx.state_dir, &beta_gid));
        let _beta_guard = write_pid_file_with_mode(&beta_pid, false).unwrap();

        let rep = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(path),
                yes: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .unwrap();
        assert!(rep.has_failure());
        assert_eq!(rep.outcomes[0].pen_slug, "alpha");
        assert_eq!(rep.outcomes[0].status, ApplyPenStatus::Applied);
        assert_eq!(rep.outcomes[1].pen_slug, "beta");
        assert_eq!(rep.outcomes[1].status, ApplyPenStatus::Failed);
        assert!(
            !rep.outcomes[1].message.starts_with("applied"),
            "standalone SIGHUP MUST NEVER claim applied: {}",
            rep.outcomes[1].message
        );
        assert!(
            rep.outcomes[1].message.contains("reload result unknown"),
            "standalone SIGHUP must state reload result unknown: {}",
            rep.outcomes[1].message
        );
        assert_eq!(rep.outcomes[2].pen_slug, "gamma");
        assert_eq!(rep.outcomes[2].status, ApplyPenStatus::Skipped);

        let table = rep.format_status_table();
        assert!(
            table.contains("already live: alpha"),
            "status table must explicitly name already-live pens:\n{table}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn standalone_hostd_mode_file_gates_shares_listeners_and_allows_dials_only() {
    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();
    let mut io = MockPromptIo::non_tty();

    let pid_path = default_hostd_pid_path(&default_shares_file_path(&fx.state_dir, &gid));
    let mode_path = pid_mode_path(&pid_path);

    // Case 1: Live standalone hostd with MISSING `<pid_file>.mode.json`:
    //   - Rejects shares/listeners BEFORE Phase 2 publish (local_host_shares_seq stays 0!)
    //   - Permits dials-only change cleanly!
    {
        let _guard = write_pid_file_with_mode(&pid_path, false).unwrap();
        std::fs::remove_file(&mode_path).unwrap();

        let share_manifest = fx.write_manifest(
            "share.toml",
            r#"version = 1
[pens.homelab.shares.app]
kind = "web"
target = "http://127.0.0.1:8080"
"#,
        );
        let err = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(share_manifest),
                yes: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("mode file"),
            "missing mode file must fail closed on shares: {err}"
        );
        assert_eq!(
            ClientStore::open_readonly(fx.state_dir.clone())
                .unwrap()
                .get_pen(&gid)
                .unwrap()
                .local_host_shares_seq,
            0,
            "must fail BEFORE Phase 2 registry publish"
        );

        let dial_only = fx.write_manifest(
            "dial_only.toml",
            r#"version = 1
[pens.homelab.dials.pgdb]
service = "postgres"
peer = "@alice/laptop"
bind = "127.0.0.1:15432"
"#,
        );
        // Dials-only passes Phase 0 validation cleanly even when mode file is missing!
        let dry = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(dial_only),
                dry_run: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .expect("dials-only change must still be allowed when mode file is missing");
        assert!(dry.plan.has_any_change());
    }

    // Case 2: Live standalone hostd with `sealed_sidecar: true` in `<pid_file>.mode.json`
    // (even though there is NO `hostd.json` on disk!):
    //   - Rejects web/folder/game shares AND TCP listeners BEFORE Phase 2 publish!
    //   - `hogman export` fails closed per D-56!
    {
        let _guard = write_pid_file_with_mode(&pid_path, true).unwrap();
        let loaded = HostdRuntimeModeFile::load_from_file(&mode_path).unwrap();
        assert!(loaded.sealed_sidecar);

        let web_manifest = fx.write_manifest(
            "sealed_web.toml",
            r#"version = 1
[pens.homelab.shares.app]
kind = "web"
target = "http://127.0.0.1:8080"
"#,
        );
        let err_web = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(web_manifest),
                yes: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .unwrap_err();
        assert!(err_web.to_string().contains("sealed_sidecar = true"));

        let tcp_listener = fx.write_manifest(
            "sealed_tcp.toml",
            r#"version = 1
[pens.homelab.listeners.rpc]
target = "127.0.0.1:18080"
allow_peers = ["@alice/laptop"]
"#,
        );
        let err_tcp = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(tcp_listener),
                yes: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .unwrap_err();
        assert!(err_tcp.to_string().contains("sealed_sidecar = true"));

        let exp_err = export_manifest(&fx.state_dir, &ExportOptions::default()).unwrap_err();
        assert!(
            exp_err.to_string().contains("sealed_sidecar"),
            "export must fail closed when standalone hostd is in sealed_sidecar mode: {exp_err}"
        );
    }
}

#[tokio::test]
async fn export_d56_rejects_inline_unix_socket_hostd_json_and_handles_ambiguous_and_revoked_peers() {
    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let alice_pk = pen.peer_alice_pk;
    let revoked_pk = pen.revoked_pk;
    let owner_pk = pen.owner_sk.public_key();

    // 1. Ambiguous `@alice/laptop` (bob renamed to duplicate alice/laptop) -> falls back to 64-hex!
    //    Revoked peer -> falls back to 64-hex + emits sanitized stderr warning!
    let streams_path = default_streams_file_path(&fx.state_dir, &gid);
    let streams_file = LocalStreamsFile::new(vec![LocalStreamSpec::tcp(
        "rpc",
        "127.0.0.1:18080".parse().unwrap(),
        vec![alice_pk.to_hex(), revoked_pk.to_hex()],
    )]);
    streams_file.save_to_file(&streams_path).unwrap();

    // Inject duplicate `@alice/laptop` on bob's profile in ClientStore directory to create ambiguity.
    {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let mut rec = store.get_pen(&gid).unwrap().clone();
        let bob_pk = fx.pens["homelab"].peer_bob_pk;
        rec.directory.as_mut().unwrap().members.insert(
            bob_pk,
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "laptop".to_owned(),
                member_id: None,
            },
        );
        store.upsert_pen(rec).unwrap();
    }

    let exp = export_manifest(&fx.state_dir, &ExportOptions::default()).unwrap();
    let exported_peers = &exp.manifest.pens["homelab"].listeners["rpc"].allow_peers;
    assert!(
        exported_peers.contains(&alice_pk.to_hex()),
        "ambiguous @alice/laptop MUST fall back to exact 64-hex peer_id, got: {exported_peers:?}"
    );
    assert!(
        exported_peers.contains(&revoked_pk.to_hex()),
        "revoked peer MUST export as exact 64-hex peer_id"
    );
    assert_eq!(exp.warnings.len(), 1);
    assert!(
        exp.warnings[0].contains(&revoked_pk.to_hex()[..12]),
        "warning should include 12-hex prefix of revoked peer: {:?}",
        exp.warnings
    );

    // 2. D-56 truthfulness: inline UnixSocket share in `<pen_dir>/hostd.json` causes export to fail closed!
    let hostd_json_path = fx
        .state_dir
        .join("pens")
        .join(gid.to_hex())
        .join("hostd.json");
    let cfg = HostdConfig {
        group_id: gid,
        pen_apex: "pens.example".to_owned(),
        host_secret_key_hex: hex::encode([0x44u8; 32]),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(fx.pens["homelab"].state.genesis_hash()),
        pinned_pk_owner: Some(owner_pk),
        min_owner_epoch: 1,
        allowed_relay_urls: vec![Url::parse("https://relay.example.net").unwrap()],
        allow_relay_disabled: false,
        allow_insecure_http: false,
        bind_addrs: Vec::new(),
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: "sock--homelab.pens.example".to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::UnixSocket {
                path: PathBuf::from("/run/hogman-in/app.sock"),
                upstream_host: None,
                access_mode: UnixSocketAccessMode::PrivateOwnerOnly,
                peer_cred_policy: UnixPeerCredPolicy::sealed_default(),
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }],
        config_path: None,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 8,
        max_requests_per_share: 64,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
    };
    cfg.save_to_file(&hostd_json_path).unwrap();

    let exp_err = export_manifest(&fx.state_dir, &ExportOptions::default()).unwrap_err();
    assert!(
        exp_err.to_string().contains("inline shares"),
        "export MUST fail closed on inline hostd.json shares: {exp_err}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn live_daemon_validate_pen_config_blocks_ephemeral_and_rt5_collisions_and_reloads_atomically()
{
    use crate::daemon::{
        DaemonConfig, DaemonIpcRequest, DaemonRuntime, connect_stream_listen_via_daemon_ipc,
        default_ipc_socket_path, validate_pen_config_via_daemon_ipc,
    };

    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let alice_pk = pen.peer_alice_pk;
    let work_pen = fx.add_pen("work", true).await;
    let work_gid = work_pen.group_id;
    let work_alice_pk = work_pen.peer_alice_pk;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    let mut dcfg = DaemonConfig::new(fx.state_dir.clone());
    dcfg.allow_insecure_http = true;
    dcfg.allow_relay_disabled = true;
    dcfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    dcfg.socket_path = None;
    let ipc_sock = default_ipc_socket_path(&fx.state_dir);
    dcfg.ipc_socket_path = Some(ipc_sock.clone());

    let runtime = DaemonRuntime::start(dcfg).await.expect("start daemon");

    // 1. Register an ephemeral `hogman listen` session on slug `ephem`.
    let eph_req = DaemonIpcRequest::StreamListen {
        group_id_hex: gid.to_hex(),
        service: "ephem".to_owned(),
        target_tcp: Some("127.0.0.1:18100".parse().unwrap()),
        target_unix: None,
        allowed_peer_ids_hex: vec![alice_pk.to_hex()],
        allow_sensitive_port: false,
        allow_relay: false,
        http_identity: false,
        allow_loopback_identity_headers: false,
        max_body_bytes: 64 * 1024 * 1024,
        max_concurrent_streams: 32,
        max_streams_per_peer: 8,
        upstream_response_header_timeout_secs: 30,
        log_requests: false,
    };
    let eph_listen = connect_stream_listen_via_daemon_ipc(&ipc_sock, &eph_req)
        .await
        .expect("start ephemeral stream listen");

    // `ValidatePenConfig` MUST reject persistent listener colliding with live ephemeral `ephem`
    // BEFORE Phase 2 publish (0 registry PUTs, 0 disk writes!).
    let eph_manifest = fx.write_manifest(
        "eph_collide.toml",
        r#"version = 1
[pens.homelab.listeners.ephem]
target = "127.0.0.1:18101"
allow_peers = ["@alice/laptop"]
"#,
    );
    let mut io = MockPromptIo::non_tty();
    let rep_eph = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(eph_manifest),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert!(rep_eph.has_failure());
    assert!(
        rep_eph.outcomes[0].message.contains("ephemeral"),
        "expected ephemeral collision rejection, got: {}",
        rep_eph.outcomes[0].message
    );
    assert_eq!(
        ClientStore::open_readonly(fx.state_dir.clone())
            .unwrap()
            .get_pen(&gid)
            .unwrap()
            .local_host_shares_seq,
        0,
        "ValidatePenConfig rejection MUST occur BEFORE Phase 2 registry PUT"
    );

    // 2. `ValidatePenConfig` MUST reject RT-5 self-dial loop (listener targeting candidate dial port)
    //    AND live daemon proxy port collision!
    let proxy_port = runtime.pen_proxy_addr(&gid).await.unwrap().port();
    let rt5_err = validate_pen_config_via_daemon_ipc(
        &ipc_sock,
        gid.to_hex(),
        Vec::new(),
        vec![LocalStreamSpec::tcp(
            "loopsvc",
            "127.0.0.1:19432".parse().unwrap(),
            vec![alice_pk.to_hex()],
        )],
        vec![LocalDialSpec::tcp(
            "loopdial",
            "postgres",
            alice_pk.to_hex(),
            "127.0.0.1:19432".parse().unwrap(),
        )],
    )
    .await
    .unwrap_err();
    assert!(
        rt5_err.to_string().contains("forbidden") || rt5_err.to_string().contains("loop"),
        "RT-5 self-dial loop must be rejected by ValidatePenConfig: {rt5_err}"
    );

    let proxy_collide_err = validate_pen_config_via_daemon_ipc(
        &ipc_sock,
        gid.to_hex(),
        Vec::new(),
        Vec::new(),
        vec![LocalDialSpec::tcp(
            "proxydial",
            "postgres",
            alice_pk.to_hex(),
            format!("127.0.0.1:{proxy_port}").parse().unwrap(),
        )],
    )
    .await
    .unwrap_err();
    assert!(
        proxy_collide_err.to_string().contains("collides"),
        "dial binding live proxy/ephemeral port must be rejected: {proxy_collide_err}"
    );

    drop(eph_listen);

    // 3. Full end-to-end `hogman apply` against live `DaemonRuntime` -> ValidatePenConfig ->
    //    single Phase 2 PUT -> single `.state.lock` write -> single `ReloadPenConfig` (`RT-5`)!
    let ok_manifest = fx.write_manifest(
        "live_ok.toml",
        r#"version = 1
[pens.homelab.shares.webapp]
kind = "web"
target = "http://127.0.0.1:18090"
direct_only = true

[pens.homelab.listeners.rpc]
target = "127.0.0.1:18091"
allow_peers = ["@alice/laptop"]

[pens.homelab.dials.pgdb]
service = "postgres"
peer = "@alice/laptop"
bind = "127.0.0.1:18092"
"#,
    );
    let rep_ok = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(ok_manifest),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert!(!rep_ok.has_failure(), "got: {:?}", rep_ok.outcomes);
    assert_eq!(rep_ok.outcomes[0].status, ApplyPenStatus::Applied);
    assert!(rep_ok.outcomes[0].message.contains("reloaded hogman daemon"));
    assert_eq!(rep_ok.outcomes[0].published_seq, Some(1));
    assert!(
        runtime.is_pen_hosting(&gid).await,
        "embedded HostdServer must be active after ReloadPenConfig"
    );

    // 4. Re-validating the SAME pen with its own already-bound persistent dial (`127.0.0.1:18092`)
    //    MUST SUCCEED (baseline subtraction removes ONLY this pen's own persistent dial!),
    //    whereas a SECOND pen trying to claim `127.0.0.1:18092` MUST FAIL!
    validate_pen_config_via_daemon_ipc(
        &ipc_sock,
        gid.to_hex(),
        Vec::new(),
        Vec::new(),
        vec![LocalDialSpec::tcp(
            "pgdb",
            "postgres",
            alice_pk.to_hex(),
            "127.0.0.1:18092".parse().unwrap(),
        )],
    )
    .await
    .expect("re-validating own persistent dial bind must succeed via baseline subtraction");

    let cross_pen_err = validate_pen_config_via_daemon_ipc(
        &ipc_sock,
        work_gid.to_hex(),
        Vec::new(),
        Vec::new(),
        vec![LocalDialSpec::tcp(
            "workdb",
            "postgres",
            work_alice_pk.to_hex(),
            "127.0.0.1:18092".parse().unwrap(),
        )],
    )
    .await
    .unwrap_err();
    assert!(
        cross_pen_err.to_string().contains("already claimed"),
        "cross-pen persistent dial collision must be rejected by ValidatePenConfig: {cross_pen_err}"
    );

    runtime.shutdown().await;
}

#[test]
fn cli_parses_apply_and_export_within_visible_flag_budget() {
    match Cli::try_parse_from([
        "hogman",
        "apply",
        "custom.toml",
        "--pen",
        "homelab",
        "--dry-run",
        "--prune",
        "--yes",
        "--allow-unsafe",
        "--offline",
    ])
    .unwrap()
    .command
    {
        Commands::Apply(a) => {
            assert_eq!(a.file, Some(PathBuf::from("custom.toml")));
            assert_eq!(a.pen.as_deref(), Some("homelab"));
            assert!(a.dry_run);
            assert!(a.prune);
            assert!(a.yes);
            assert!(a.allow_unsafe);
            assert!(a.offline);
        }
        other => panic!("expected Apply, got {other:?}"),
    }

    match Cli::try_parse_from(["hogman", "export", "--pen", "homelab", "-o", "out.toml"])
        .unwrap()
        .command
    {
        Commands::Export(e) => {
            assert_eq!(e.pen.as_deref(), Some("homelab"));
            assert_eq!(e.out, Some(PathBuf::from("out.toml")));
        }
        other => panic!("expected Export, got {other:?}"),
    }
}

#[test]
fn manifest_apply_and_export_source_audit_zero_owner_key_vault_or_sk_owner_access() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if !manifest_dir.is_dir() {
        eprintln!("skipping source audit: relocated test binary without checkout");
        return;
    }
    let audited_files = [
        manifest_dir.join("src/manifest/mod.rs"),
        manifest_dir.join("src/manifest/schema.rs"),
        manifest_dir.join("src/manifest/validate.rs"),
        manifest_dir.join("src/manifest/export.rs"),
        manifest_dir.join("src/manifest/apply.rs"),
        manifest_dir.join("src/cli/manifest.rs"),
    ];
    let forbidden_tokens = [
        "OwnerKeyVault",
        "open_owner_vault",
        "open_device_keychains",
        "load_verified_host_context(",
        "sk_owner",
        "HOGMAN_SEALED_SIDECAR",
    ];
    for path in audited_files {
        let src = std::fs::read_to_string(&path).expect("read audited file");
        for (line_idx, raw_line) in src.lines().enumerate() {
            let code_part = raw_line.split("//").next().unwrap_or("");
            for token in forbidden_tokens {
                assert!(
                    !code_part.contains(token),
                    "#5608/#6211 boundary violation: forbidden token {token:?} in {}:{} -> {}",
                    path.display(),
                    line_idx + 1,
                    raw_line.trim()
                );
            }
        }
    }
}

#[tokio::test]
async fn manifest_forwarded_headers_opt_out_round_trip_host_local_toggle_and_kind_guards() {
    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();
    let mut io = MockPromptIo::non_tty();

    // 1. Web share with `forwarded_headers = false` + default web share omitting it:
    //    applies cleanly, persists `Some(false)` / `None` in shares.json, and round-trips via export!
    let initial_path = fx.write_manifest(
        "fwd_v1.toml",
        r#"version = 1

[pens.homelab.shares.rails]
kind = "web"
target = "http://127.0.0.1:3000"
forwarded_headers = false

[pens.homelab.shares.nextcloud]
kind = "web"
target = "http://127.0.0.1:8080"
"#,
    );

    let rep1 = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(initial_path),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("apply with forwarded_headers = false must succeed");
    assert!(!rep1.has_failure());
    assert_eq!(rep1.outcomes[0].status, ApplyPenStatus::Applied);
    assert_eq!(rep1.outcomes[0].published_seq, Some(1));
    #[cfg(unix)]
    assert_eq!(
        rep1.outcomes[0].message,
        "saved; no running hogman daemon or discoverable hogman-hostd found — nothing has reloaded these changes yet"
    );

    let shares_disk =
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap();
    let rails = shares_disk.shares.iter().find(|s| s.slug == "rails").unwrap();
    let nextcloud = shares_disk
        .shares
        .iter()
        .find(|s| s.slug == "nextcloud")
        .unwrap();
    assert_eq!(rails.forwarded_headers, Some(false));
    assert_eq!(nextcloud.forwarded_headers, None);

    // Export preserves `forwarded_headers = false` on `rails` and omits it on `nextcloud`!
    let exported = export_manifest(&fx.state_dir, &ExportOptions::default()).unwrap();
    assert_eq!(
        exported.manifest.pens["homelab"].shares["rails"].forwarded_headers,
        Some(false)
    );
    assert_eq!(
        exported.manifest.pens["homelab"].shares["nextcloud"].forwarded_headers,
        None
    );
    assert!(exported.toml.contains("forwarded_headers = false"));
    assert_eq!(
        exported.toml.matches("forwarded_headers").count(),
        1,
        "default web share must omit forwarded_headers in exported TOML:\n{}",
        exported.toml
    );

    let exported_file = fx.write_manifest("exported_fwd.toml", &exported.toml);
    let rt_dry = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(exported_file),
            dry_run: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert!(
        !rt_dry.plan.has_any_change(),
        "export -> apply --dry-run must be zero-diff:\n{}",
        rt_dry.plan_text
    );

    // 2. Toggling `forwarded_headers` (`false` -> `true`) is strictly host-local:
    //    updates shares.json to `None` and skips SignedHostShares registry PUT (`seq` stays 1)!
    let toggled_path = fx.write_manifest(
        "fwd_v2.toml",
        r#"version = 1

[pens.homelab.shares.rails]
kind = "web"
target = "http://127.0.0.1:3000"
forwarded_headers = true

[pens.homelab.shares.nextcloud]
kind = "web"
target = "http://127.0.0.1:8080"
"#,
    );
    let rep_toggle = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(toggled_path),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert_eq!(rep_toggle.outcomes[0].status, ApplyPenStatus::Applied);
    assert_eq!(
        rep_toggle.outcomes[0].published_seq, None,
        "host-local forwarded_headers toggle MUST skip SignedHostShares PUT"
    );
    let shares_after_toggle =
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap();
    assert_eq!(
        shares_after_toggle
            .shares
            .iter()
            .find(|s| s.slug == "rails")
            .unwrap()
            .forwarded_headers,
        None
    );

    // 3. Newly added LAN http:// web share plan mentions plaintext X-Forwarded-Host transparency note.
    let lan_http_path = fx.write_manifest(
        "lan_http.toml",
        r#"version = 1

[pens.homelab.shares.lanapp]
kind = "web"
target = "http://192.168.1.40:8080"
"#,
    );
    let lan_dry = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(lan_http_path),
            dry_run: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert!(
        lan_dry.plan_text.contains("X-Forwarded-Host")
            && lan_dry.plan_text.contains("forwarded_headers = false"),
        "newly added LAN http:// web share plan should note X-Forwarded-Host plaintext behavior:\n{}",
        lan_dry.plan_text
    );

    // 4. Folder and Game shares reject `forwarded_headers` fail-closed (both true and false)!
    for val in [false, true] {
        let bad_game = fx.write_manifest(
            &format!("bad_game_fwd_{val}.toml"),
            &format!(
                "version = 1\n[pens.homelab.shares.mcsrv]\nkind = \"game\"\nproto = \"tcp\"\ntarget = \"127.0.0.1:25565\"\nforwarded_headers = {val}\n"
            ),
        );
        let err = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(bad_game),
                yes: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("forwarded_headers is only valid on web shares"),
            "game forwarded_headers={val} error: {err}"
        );
    }

    #[cfg(unix)]
    {
        let folder_dir = fx.root.join("drops-fwd");
        std::fs::create_dir_all(&folder_dir).unwrap();
        for val in [false, true] {
            let bad_folder = fx.write_manifest(
                &format!("bad_folder_fwd_{val}.toml"),
                &format!(
                    "version = 1\n[pens.homelab.shares.drops]\nkind = \"folder\"\npath = {:?}\nforwarded_headers = {val}\n",
                    folder_dir.display().to_string()
                ),
            );
            let err = apply_manifest_with_io(
                &fx.state_dir,
                &keychain,
                &ApplyOptions {
                    file: Some(bad_folder),
                    yes: true,
                    allow_insecure_http: true,
                    ..Default::default()
                },
                &mut io,
            )
            .await
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains("forwarded_headers is only valid on web shares"),
                "folder forwarded_headers={val} error: {err}"
            );
        }
    }
}

#[tokio::test]
async fn manifest_accept_incoming_sends_round_trip_and_owner_vault_elevation_gate() {
    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", false).await;
    let gid = pen.group_id;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    // 1. Mark local device as holding an HGO1 owner vault for this pen.
    let keys_dir = fx.state_dir.join("keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    std::fs::write(
        keys_dir.join(format!("owner-vault-{}.key", gid.to_hex())),
        b"HGO1sealed-test",
    )
    .unwrap();

    // 2. Enabling `accept_incoming_sends = true` non-interactively without `--allow-unsafe`
    //    MUST fail closed (elevation gate on Unix; I-156 platform gate on Windows)!
    let enable_toml = fx.write_manifest(
        "send_enable.toml",
        "version = 1\n[pens.homelab]\naccept_incoming_sends = true\n",
    );
    let mut io = MockPromptIo::non_tty();
    let err = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(enable_toml.clone()),
            yes: true,
            allow_unsafe: false,
            offline: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect_err("accept_incoming_sends false->true must fail closed");
    assert!(
        err.to_string().contains("accept_incoming_sends"),
        "expected accept_incoming_sends error, got: {err}"
    );

    #[cfg(not(unix))]
    {
        // On Windows, even with `--yes --allow-unsafe`, `accept_incoming_sends = true` MUST
        // fail closed citing I-156 (named-pipe IPC + reparse-point confinement + MOTW).
        let win_apply_err = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(enable_toml),
                yes: true,
                allow_unsafe: true,
                offline: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .expect_err("Windows apply must fail closed on accept_incoming_sends = true");
        assert!(
            win_apply_err.to_string().contains("I-156"),
            "expected I-156 Windows gate error, got: {win_apply_err}"
        );
    }

    #[cfg(unix)]
    {
        // 3. With `--yes --allow-unsafe`, apply succeeds even on a non-host device (`is_host = false`)
        //    and round-trips cleanly through `hogman export`!
        let report = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(enable_toml),
                yes: true,
                allow_unsafe: true,
                offline: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .expect("apply accept_incoming_sends with --allow-unsafe");
        assert!(!report.has_failure());

        let store = ClientStore::open_readonly(fx.state_dir.clone()).unwrap();
        assert!(store.get_pen(&gid).unwrap().accept_incoming_sends);

        let exported = export_manifest(
            &fx.state_dir,
            &ExportOptions {
                pen: Some("homelab".to_owned()),
                out_file: None,
            },
        )
        .expect("export accept_incoming_sends");
        assert!(
            exported.toml.contains("accept_incoming_sends = true"),
            "exported TOML must include accept_incoming_sends = true:\n{}",
            exported.toml
        );

        // 4. Windows platform constraint gate rejects `accept_incoming_sends = true` citing I-156.
        let win_err = crate::manifest::validate::validate_platform_constraints(
            &exported.manifest,
            &["homelab".to_owned()],
            true,
        )
        .expect_err("Windows manifest validation must reject accept_incoming_sends = true");
        assert!(win_err.to_string().contains("I-156"));
    }
}
