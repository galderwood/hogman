//! Comprehensive unit & integration tests for declarative `hogman.toml` (`hogman apply`),
//! `ValidatePenConfig` / `ReloadPenConfig`,
//! widened elevation gates (`#6204` Q2), `seq+2` rollback,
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
use hogman_hostd::config::{LocalAllowedPeers, LocalStreamSpec};
use hogman_hostd::config::LocalStreamsFile;
use url::Url;

use crate::cli::{Cli, Commands};
#[cfg(unix)]
use crate::daemon::LocalConnectSpec;
use crate::mock_registry::MockRegistry;
use crate::ops::{
    default_shares_file_path, default_streams_file_path, load_local_shares_file_optional,
    load_or_init_master_seed, store_device_hybrid_kem, store_pen_gmk,
};
use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{
    ClientStore, KeySyncPolicy, OwnerKeySlot, OwnerKeyVaultStore, PenClientRecord,
    open_hot_keychain, open_owner_vault,
};

use super::apply::{
    ApplyOptions, ApplyPenStatus, ApplyPromptIo, apply_manifest_with_io, parse_confirm_answer,
};
use super::schema::{
    ABSOLUTE_PATH_ERROR_MSG, UTF16_BOM_ERROR_MSG, parse_manifest_bytes,
    sniff_and_decode_manifest_utf8, validate_manifest_absolute_path,
};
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
    stdin_tty: bool,
    stdout_tty: bool,
    /// Simulated line read from stdin (`None` = EOF, `Some(line)` parsed with `parse_confirm_answer`).
    input_line: Option<String>,
    prompts: Vec<String>,
    plans_printed: Vec<String>,
}

impl MockPromptIo {
    fn non_tty() -> Self {
        Self {
            stdin_tty: false,
            stdout_tty: false,
            input_line: None,
            prompts: Vec::new(),
            plans_printed: Vec::new(),
        }
    }

    fn piped_stdout(answer: bool) -> Self {
        Self {
            stdin_tty: true,
            stdout_tty: false,
            input_line: Some(if answer { "y\n" } else { "n\n" }.to_owned()),
            prompts: Vec::new(),
            plans_printed: Vec::new(),
        }
    }

    fn tty(answer: bool) -> Self {
        Self {
            stdin_tty: true,
            stdout_tty: true,
            input_line: Some(if answer { "y\n" } else { "n\n" }.to_owned()),
            prompts: Vec::new(),
            plans_printed: Vec::new(),
        }
    }

    fn tty_with_input(input_line: Option<&str>) -> Self {
        Self {
            stdin_tty: true,
            stdout_tty: true,
            input_line: input_line.map(str::to_owned),
            prompts: Vec::new(),
            plans_printed: Vec::new(),
        }
    }
}

impl ApplyPromptIo for MockPromptIo {
    fn is_stdin_tty(&self) -> bool {
        self.stdin_tty
    }

    fn is_stdout_tty(&self) -> bool {
        self.stdout_tty
    }

    fn print_plan(&mut self, plan_text: &str) -> anyhow::Result<()> {
        self.plans_printed.push(plan_text.to_owned());
        Ok(())
    }

    fn prompt_confirm(&mut self, prompt: &str) -> anyhow::Result<bool> {
        self.prompts.push(prompt.to_owned());
        Ok(self
            .input_line
            .as_deref()
            .is_some_and(parse_confirm_answer))
    }
}

struct ManifestTestPen {
    group_id: hogman_dag::GroupId,
    local_dev_pk: Ed25519PublicKey,
    peer_alice_pk: Ed25519PublicKey,
    peer_bob_pk: Ed25519PublicKey,
    #[allow(dead_code)]
    revoked_pk: Ed25519PublicKey,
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
        let keychain = open_hot_keychain(&self.state_dir).unwrap();
        let owner = open_owner_vault(&self.state_dir).unwrap();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        owner
            .store_owner_secret(
                &OwnerKeySlot::OwnerSigningKey(group_id),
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
                local_dev_pk,
                peer_alice_pk: alice_pk,
                peer_bob_pk: bob_pk,
                revoked_pk,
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

    // 2. UTF-8 BOM stripped cleanly before TOML parse (11-field schema infers web from `target`).
    let mut with_utf8_bom = vec![0xEF, 0xBB, 0xBF];
    with_utf8_bom.extend_from_slice(
        br#"version = 1

[pens.homelab.shares.jellyfin]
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

    // 3. Unknown fields / version != 1 / removed v0.2.14 keys fail closed with actionable hints.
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
allow = ["@alice/laptop"]
"#
        )
        .is_err(),
        "legacy [pens.*.tunnels] table MUST fail closed (canonical name is listeners)"
    );
    assert!(
        parse_manifest_bytes(
            br#"version = 1
[pens.homelab.shares.app]
target = "http://127.0.0.1:8080"
bogus_key = 1
"#
        )
        .is_err(),
        "unknown share key must fail closed"
    );
    // Removed/unknown keys fail closed via `#[serde(deny_unknown_fields)]`.
    let dials_err = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.dials.pg]
service = "postgres"
bind = "127.0.0.1:15432"
"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        dials_err.contains("unknown field"),
        "expected deny_unknown_fields rejection for dials, got: {dials_err}"
    );
    let kind_err = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.shares.app]
kind = "web"
target = "http://127.0.0.1:8080"
"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        kind_err.contains("unknown field"),
        "expected deny_unknown_fields rejection for kind, got: {kind_err}"
    );
    let allow_peers_err = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.listeners.ssh]
target = "127.0.0.1:22"
allow_peers = ["@alice/laptop"]
"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        allow_peers_err.contains("unknown field"),
        "expected deny_unknown_fields rejection for allow_peers, got: {allow_peers_err}"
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
    // Web, folder shares, loopback TCP/UDP listeners, and loopback TCP
    // connects are all permitted on Windows (`I-156`).
    let supported_windows = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.shares.app]
target = "http://127.0.0.1:8080"
direct_only = true

[pens.homelab.shares.drops]
path = "C:/Media/Drops"

[pens.homelab.listeners.mc]
target = "127.0.0.1:25565"
proto = "tcp_udp"
allow = "all"

[pens.homelab.listeners.ssh]
target = "127.0.0.1:22"
allow = ["@alice/laptop"]

[pens.homelab.connects.db]
service = "postgres"
peer = "@alice/laptop"
bind = "127.0.0.1:15432"
"#,
    )
    .unwrap();
    validate_platform_constraints(&supported_windows, &["homelab".to_owned()], true).expect(
        "web, folder, TCP/UDP listeners, and TCP connects must be permitted on Windows",
    );

    // Unix-socket listener targets (`/path.sock`) MUST remain rejected on Windows.
    let with_unix_listener = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.listeners.api]
target = "/tmp/api.sock"
allow = ["@alice/laptop"]
"#,
    )
    .unwrap();
    let err = validate_platform_constraints(&with_unix_listener, &["homelab".to_owned()], true)
        .unwrap_err();
    assert!(err.to_string().contains("not supported on Windows"), "{err}");

    // Unix-socket connect binds (`/path.sock`) MUST remain rejected on Windows.
    let with_unix_connect = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.connects.api]
service = "api"
peer = "@alice/laptop"
bind = "/tmp/api-client.sock"
"#,
    )
    .unwrap();
    let err = validate_platform_constraints(&with_unix_connect, &["homelab".to_owned()], true)
        .unwrap_err();
    assert!(err.to_string().contains("not supported on Windows"), "{err}");

    // Unix-socket share targets (`unix://` / `.sock`) MUST remain rejected on Windows.
    let with_unix_target = parse_manifest_bytes(
        br#"version = 1
[pens.homelab.shares.sock]
target = "unix:///tmp/app.sock"
"#,
    )
    .unwrap();
    let err = validate_platform_constraints(&with_unix_target, &["homelab".to_owned()], true)
        .unwrap_err();
    assert!(err.to_string().contains("not supported on Windows"), "{err}");
}

#[tokio::test]
async fn apply_rejects_invalid_kind_field_combinations_and_game_direct_only() {
    let mut fx = ManifestFixture::start().await;
    fx.add_pen("homelab", true).await;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    let bad_cases = [
        (
            "udp_direct_only_false",
            r#"version = 1
[pens.homelab.listeners.valheim]
target = "127.0.0.1:2456"
proto = "udp"
allow = "all"
direct_only = false
"#,
            "Direct-Only",
        ),
        (
            "udp_http_identity",
            r#"version = 1
[pens.homelab.listeners.valheim]
target = "127.0.0.1:2456"
proto = "udp"
allow = ["@alice/laptop"]
http_identity = true
"#,
            "http_identity",
        ),
        (
            "sensitive_port_allow_all",
            r#"version = 1
[pens.homelab.listeners.ssh]
target = "127.0.0.1:22"
allow = "all"
"#,
            "unconditionally forbidden on sensitive port",
        ),
        (
            "http_identity_allow_all",
            r#"version = 1
[pens.homelab.listeners.api]
target = "127.0.0.1:18080"
allow = "all"
http_identity = true
"#,
            "unconditionally forbidden with http_identity = true",
        ),
        (
            "http_with_tls_pin",
            r#"version = 1
[pens.homelab.shares.app]
target = "http://127.0.0.1:8080"
tls_pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#,
            "tls_pin",
        ),
        (
            "share_both_target_and_path",
            r#"version = 1
[pens.homelab.shares.both]
target = "http://127.0.0.1:8080"
path = "/tmp/drops"
"#,
            "not both",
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
                "folder_with_tls_pin",
                format!(
                    "version = 1\n[pens.homelab.shares.drops]\npath = {:?}\ntls_pin = \"{}\"\n",
                    folder_dir.display().to_string(),
                    "aa".repeat(32)
                ),
                "tls_pin",
            ),
            (
                "folder_removed_trusted_site",
                format!(
                    "version = 1\n[pens.homelab.shares.drops]\npath = {:?}\ntrusted_site = true\n",
                    folder_dir.display().to_string()
                ),
                "trusted_site",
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

    let folder_dir = {
        let d = fx.root.join("drops");
        std::fs::create_dir_all(&d).unwrap();
        let canon = std::fs::canonicalize(&d).unwrap();
        #[cfg(windows)]
        {
            let s = canon.to_string_lossy();
            PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
        }
        #[cfg(not(windows))]
        {
            canon
        }
    };

    let manifest_body = format!(
        r#"version = 1

[pens.homelab.shares.jellyfin]
target = "http://127.0.0.1:8096"
direct_only = true

[pens.homelab.shares.drops]
path = {folder_path:?}

[pens.homelab.listeners.minecraft]
target = "127.0.0.1:25565"
proto = "tcp_udp"
allow = "all"
direct_only = true

[pens.homelab.listeners.ollama]
target = "127.0.0.1:11434"
allow = ["@alice/laptop", "@bob/workstation"]
direct_only = true

[pens.homelab.connects.ci-db]
service = "postgres"
peer = "@alice/laptop"
bind = "127.0.0.1:15432"
"#,
        folder_path = folder_dir.display().to_string()
    );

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
    assert!(
        rep1.outcomes[0]
            .message
            .contains("no running hogman daemon"),
        "offline apply must report no running daemon reload message, got: {}",
        rep1.outcomes[0].message
    );

    // 3. Re-applying the same manifest in dry-run yields ZERO diffs (idempotent).
    let rt_dry = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path.clone()),
            dry_run: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("idempotent dry-run must succeed");
    assert!(
        !rt_dry.plan.has_any_change(),
        "re-applying unchanged manifest MUST have zero diffs, got:\n{}",
        rt_dry.plan_text
    );

    // 4. Toggling host-local `direct_only` on a web share skips registry PUT completely (`shares_seq` stays 1)!
    let toggled_body = manifest_body.replacen("direct_only = true", "direct_only = false", 1);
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
        "host-local web direct_only change MUST skip SignedHostShares PUT"
    );
    let store_check = ClientStore::open_readonly(fx.state_dir.clone()).unwrap();
    assert_eq!(
        store_check.get_pen(&gid).unwrap().local_host_shares_seq,
        1,
        "local_host_shares_seq must remain 1 when published metadata did not change"
    );

    // 5. Prune-by-default (`T-65`): omitting entries in a declared pen schedules `- remove`
    //    automatically (requiring confirmation / `--yes` and removing unlisted items).
    let subset_path = fx.write_manifest(
        "subset.toml",
        r#"version = 1
[pens.homelab.shares.jellyfin]
target = "http://127.0.0.1:8096"
"#,
    );
    let err_no_yes = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(subset_path.clone()),
            yes: false,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect_err("non-TTY removal plan must fail closed without --yes");
    assert!(
        err_no_yes.to_string().contains("--yes"),
        "expected --yes error, got: {err_no_yes}"
    );
    let shares_after_blocked =
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap();
    assert!(
        shares_after_blocked.shares.iter().any(|s| s.slug == "drops"),
        "failed confirmation gate MUST leave disk untouched"
    );

    let rep_prune = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(subset_path),
            yes: true,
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

    let _ = local_pk;
}

#[tokio::test]
async fn widened_elevation_gate_blocks_new_retargeted_peer_expanded_and_relay_flipped_entries() {
    let mut fx = ManifestFixture::start().await;
    fx.add_pen("homelab", true).await;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();
    let mut non_tty = MockPromptIo::non_tty();

    // 1. E1 (`SensitivePortListener`) + E2 (`LoopbackHttpIdentity`) trigger elevation!
    let elev_v1 = fx.write_manifest(
        "elev_v1.toml",
        r#"version = 1
[pens.homelab.shares.nas]
target = "http://192.168.1.50:8080"

[pens.homelab.listeners.ssh]
target = "127.0.0.1:22"
allow = ["@alice/laptop"]

[pens.homelab.listeners.api]
target = "127.0.0.1:18080"
allow = ["@alice/laptop"]
http_identity = true
"#,
    );

    // Non-TTY with --yes ONLY must fail closed on elevation!
    let err = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(elev_v1.clone()),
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

    // Non-TTY with BOTH --yes AND --allow-unsafe succeeds and reports E1 + E2 + LAN badge.
    let rep = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(elev_v1.clone()),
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
    let flags: Vec<ElevationFlag> = rep.plan.all_elevations().iter().map(|e| e.flag).collect();
    assert!(flags.contains(&ElevationFlag::SensitivePortListener));
    assert!(flags.contains(&ElevationFlag::LoopbackHttpIdentity));

    // Re-applying identical manifest triggers ZERO elevations (passes without --allow-unsafe).
    let re_dry = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(elev_v1),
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

    // E1 re-trigger: adding `@bob/workstation` to `allow` on sensitive-port `ssh` MUST re-trigger!
    let add_peer = fx.write_manifest(
        "add_peer.toml",
        r#"version = 1
[pens.homelab.listeners.ssh]
target = "127.0.0.1:22"
allow = ["@alice/laptop", "@bob/workstation"]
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
        err_peer.to_string().contains("sensitive_port"),
        "adding peer to sensitive-port listener must trigger E1 elevation: {err_peer}"
    );

    // E2 re-trigger: retargeting loopback TCP `http_identity` listener MUST re-trigger even on TTY with --yes!
    let retarget_api = fx.write_manifest(
        "retarget_api.toml",
        r#"version = 1
[pens.homelab.listeners.api]
target = "127.0.0.1:18081"
allow = ["@alice/laptop"]
http_identity = true
"#,
    );
    let mut tty_decline = MockPromptIo::tty(false);
    let dec = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(retarget_api),
            yes: true,
            allow_unsafe: false,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut tty_decline,
    )
    .await
    .unwrap();
    assert!(
        dec.declined,
        "TTY without --allow-unsafe must still prompt on E2 elevation even with --yes"
    );
    assert_eq!(tty_decline.prompts.len(), 1);
    assert_eq!(tty_decline.plans_printed.len(), 1);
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
target = "http://127.0.0.1:8083"

[pens.alpha.shares.app-a]
target = "http://127.0.0.1:8081"

[pens.beta.shares.app-b]
target = "http://127.0.0.1:8082"
"#,
    );

    // Restore beta's URL and inject a deterministic Phase 3 failure on the first pen (`alpha`)
    // to verify stop-and-report skips remaining pens (`beta`, `gamma`) cross-platform.
    {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let mut rec = store.get_pen(&beta_gid).unwrap().clone();
        rec.registry_url = fx.reg_url.clone();
        store.upsert_pen(rec).unwrap();
    }

    let rep_all_fail_first = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(path),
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
        target_addr: Some("127.0.0.1:18100".parse().unwrap()),
        target_unix: None,
        proto: hogman_dag::StreamProto::Tcp,
        allow_all: false,
        allowed_peer_ids_hex: vec![alice_pk.to_hex()],
        direct_only: true,
        http_identity: false,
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
allow = ["@alice/laptop"]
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

    // 2. `ValidatePenConfig` MUST reject RT-5 self-dial loop (listener targeting candidate connect port)
    //    AND live daemon proxy port collision!
    let proxy_port = runtime.pen_proxy_addr(&gid).await.unwrap().port();
    let rt5_err = validate_pen_config_via_daemon_ipc(
        &ipc_sock,
        gid.to_hex(),
        Vec::new(),
        vec![LocalStreamSpec::tcp(
            "loopsvc",
            "127.0.0.1:19432".parse().unwrap(),
            LocalAllowedPeers::Explicit(vec![alice_pk.to_hex()]),
        )],
        vec![LocalConnectSpec::tcp(
            "loopdial",
            "postgres",
            Some(alice_pk.to_hex()),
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
        vec![LocalConnectSpec::tcp(
            "proxydial",
            "postgres",
            Some(alice_pk.to_hex()),
            format!("127.0.0.1:{proxy_port}").parse().unwrap(),
        )],
    )
    .await
    .unwrap_err();
    assert!(
        proxy_collide_err.to_string().contains("collides"),
        "connect binding live proxy/ephemeral port must be rejected: {proxy_collide_err}"
    );

    drop(eph_listen);

    // 3. Full end-to-end `hogman apply` against live `DaemonRuntime` -> ValidatePenConfig ->
    //    single Phase 2 PUT -> single `.state.lock` write -> single `ReloadPenConfig` (`RT-5`)!
    let ok_manifest = fx.write_manifest(
        "live_ok.toml",
        r#"version = 1
[pens.homelab.shares.webapp]
target = "http://127.0.0.1:18090"
direct_only = true

[pens.homelab.listeners.rpc]
target = "127.0.0.1:18091"
allow = ["@alice/laptop"]

[pens.homelab.connects.pgdb]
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

    // 4. Re-validating the SAME pen with its own already-bound persistent connect (`127.0.0.1:18092`)
    //    MUST SUCCEED (baseline subtraction removes ONLY this pen's own persistent connect!),
    //    whereas a SECOND pen trying to claim `127.0.0.1:18092` MUST FAIL!
    validate_pen_config_via_daemon_ipc(
        &ipc_sock,
        gid.to_hex(),
        Vec::new(),
        Vec::new(),
        vec![LocalConnectSpec::tcp(
            "pgdb",
            "postgres",
            Some(alice_pk.to_hex()),
            "127.0.0.1:18092".parse().unwrap(),
        )],
    )
    .await
    .expect("re-validating own persistent connect bind must succeed via baseline subtraction");

    let cross_pen_err = validate_pen_config_via_daemon_ipc(
        &ipc_sock,
        work_gid.to_hex(),
        Vec::new(),
        Vec::new(),
        vec![LocalConnectSpec::tcp(
            "workdb",
            "postgres",
            Some(work_alice_pk.to_hex()),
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
    use clap::CommandFactory;

    match Cli::try_parse_from([
        "hogman",
        "apply",
        "custom.toml",
        "--pen",
        "homelab",
        "--dry-run",
        "-y",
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
            assert!(a.yes);
            assert!(a.allow_unsafe);
            assert!(a.offline);
        }
        other => panic!("expected Apply, got {other:?}"),
    }

    // `--prune` was removed in T-65 (prune is now default for declared pens).
    assert!(
        Cli::try_parse_from(["hogman", "apply", "--prune"]).is_err(),
        "removed `--prune` must be rejected by Clap"
    );
    assert!(
        Cli::try_parse_from(["hogman", "apply", "hogman.toml", "--prune"]).is_err(),
        "removed `--prune` with positional manifest must be rejected by Clap"
    );
    let mut cmd = Cli::command();
    let apply_help = cmd
        .find_subcommand_mut("apply")
        .unwrap()
        .render_help()
        .to_string();
    assert!(
        !apply_help.contains("--prune"),
        "`hogman apply --help` must not mention removed --prune:\n{apply_help}"
    );
    assert!(
        apply_help.contains("-y, --yes") && apply_help.contains("--dry-run"),
        "`hogman apply --help` must show -y, --yes and --dry-run:\n{apply_help}"
    );

    // `hogman export` was removed in D-133 Option A.
    assert!(
        Cli::try_parse_from(["hogman", "export", "--pen", "homelab", "-o", "out.toml"]).is_err(),
        "removed `hogman export` must be rejected"
    );
}

#[test]
fn manifest_apply_source_audit_zero_owner_key_vault_or_sk_owner_access() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if !manifest_dir.is_dir() {
        eprintln!("skipping source audit: relocated test binary without checkout");
        return;
    }
    let audited_files = [
        manifest_dir.join("src/manifest/mod.rs"),
        manifest_dir.join("src/manifest/schema.rs"),
        manifest_dir.join("src/manifest/validate.rs"),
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

    // 1. Removed v0.2.14 `forwarded_headers` fails closed with an explicit migration hint
    //    (in v0.2.15 forwarded headers are unconditionally ON for all web shares).
    let legacy_fwd = fx.write_manifest(
        "fwd_legacy.toml",
        r#"version = 1

[pens.homelab.shares.rails]
target = "http://127.0.0.1:3000"
forwarded_headers = false
"#,
    );
    let err_legacy = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(legacy_fwd),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect_err("removed forwarded_headers must fail closed with migration hint");
    assert!(
        err_legacy.to_string().contains("forwarded_headers"),
        "expected forwarded_headers migration hint, got: {err_legacy}"
    );

    // 2. Slim 11-field web shares apply cleanly and round-trip with zero diffs via export!
    let initial_path = fx.write_manifest(
        "fwd_v1.toml",
        r#"version = 1

[pens.homelab.shares.rails]
target = "http://127.0.0.1:3000"

[pens.homelab.shares.nextcloud]
target = "http://127.0.0.1:8080"
"#,
    );
    let rep1 = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(initial_path.clone()),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("apply slim web shares must succeed");
    assert!(!rep1.has_failure());
    assert_eq!(rep1.outcomes[0].status, ApplyPenStatus::Applied);
    assert_eq!(rep1.outcomes[0].published_seq, Some(1));
    #[cfg(unix)]
    assert_eq!(
        rep1.outcomes[0].message,
        "saved; no running hogman daemon found — nothing has reloaded these changes yet"
    );

    let shares_disk =
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap();
    assert_eq!(shares_disk.shares.len(), 2);

    let rt_dry = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(initial_path.clone()),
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
        "re-applying slim web shares in dry-run must be zero-diff:\n{}",
        rt_dry.plan_text
    );

    // 3. Newly added LAN http:// web share plan mentions LAN warning badge!
    let lan_http_path = fx.write_manifest(
        "lan_http.toml",
        r#"version = 1

[pens.homelab.shares.lanapp]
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
        lan_dry.plan_text.contains("[LAN]")
            && lan_dry.plan_text.contains("newly added LAN web target"),
        "newly added LAN http:// web share plan should display LAN notice:\n{}",
        lan_dry.plan_text
    );

    // 4. Every removed v0.2.14 share/listener/connect key emits an actionable migration error!
    for (bad_key, toml_snippet) in [
        (
            "allow_relay",
            "version = 1\n[pens.homelab.listeners.rpc]\ntarget = \"127.0.0.1:18080\"\nallow = [\"@alice/laptop\"]\nallow_relay = true\n",
        ),
        (
            "set_cookie_guard",
            "version = 1\n[pens.homelab.shares.app]\ntarget = \"http://127.0.0.1:8080\"\nset_cookie_guard = \"reject\"\n",
        ),
        (
            "upstream_cert_sha256",
            "version = 1\n[pens.homelab.shares.app]\ntarget = \"https://127.0.0.1:8443\"\nupstream_cert_sha256 = \"aa\"\n",
        ),
        (
            "default_port",
            "version = 1\n[pens.homelab.listeners.mc]\ntarget = \"127.0.0.1:25565\"\nallow = \"all\"\ndefault_port = 25565\n",
        ),
    ] {
        let err = parse_manifest_bytes(toml_snippet.as_bytes())
            .expect_err("removed v0.2.14 key must fail closed")
            .to_string();
        assert!(
            err.contains(bad_key),
            "expected migration hint naming {bad_key:?}, got: {err}"
        );
    }
}

#[tokio::test]
async fn apply_dry_run_json_emits_structured_plan_and_elevations() {
    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let remote_host_hex = pen.peer_alice_pk.to_hex();
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();
    let manifest_path = fx.root.join("hogman.toml");

    // Initial dry-run with a new web share, a new loopback TCP http_identity listener (elevation!),
    // and a new connect.
    let toml_v1 = format!(
        r#"version = 1

[pens.homelab.shares.web-app]
target = "http://127.0.0.1:8080"

[pens.homelab.listeners.api]
target = "127.0.0.1:18080"
allow = ["@bob/workstation"]
http_identity = true
direct_only = true

[pens.homelab.connects.remote-db]
service = "pgdb"
bind = "127.0.0.1:15432"
peer = "{remote_host_hex}"
"#,
    );
    std::fs::write(&manifest_path, &toml_v1).unwrap();

    let mut io = MockPromptIo::non_tty();
    let dry_rep = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path.clone()),
            dry_run: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("dry-run must succeed");
    assert!(dry_rep.dry_run);
    assert_eq!(dry_rep.outcomes[0].status, ApplyPenStatus::DryRun);

    let json = serde_json::to_value(dry_rep.to_json_output()).unwrap();
    assert_eq!(json["status"], "dry_run");
    assert_eq!(json["dry_run"], true);
    assert_eq!(json["ok"], true);
    assert_eq!(json["elevations"].as_array().unwrap().len(), 1);
    assert_eq!(json["elevations"][0]["flag"], "http_identity");
    assert_eq!(json["elevations"][0]["resource"], "listener:api");

    let pen_json = &json["pens"][0];
    assert_eq!(pen_json["pen"], "homelab");
    assert_eq!(pen_json["status"], "dry_run");
    assert_eq!(pen_json["shares"].as_array().unwrap().len(), 1);
    assert_eq!(pen_json["shares"][0]["action"], "create");
    assert_eq!(pen_json["shares"][0]["name"], "web-app");
    assert_eq!(pen_json["shares"][0]["target_badge"], "[loopback]");
    assert_eq!(pen_json["listeners"].as_array().unwrap().len(), 1);
    assert_eq!(pen_json["listeners"][0]["action"], "create");
    assert_eq!(pen_json["listeners"][0]["name"], "api");
    assert_eq!(pen_json["connects"].as_array().unwrap().len(), 1);
    assert_eq!(pen_json["connects"][0]["action"], "create");
    assert_eq!(pen_json["connects"][0]["name"], "remote-db");
    assert_eq!(pen_json["elevations"].as_array().unwrap().len(), 1);
    assert_eq!(pen_json["elevations"][0]["flag"], "http_identity");

    // Apply v1 offline, then dry-run v2 (prune-by-default) updating web-app and removing api & remote-db.
    apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path.clone()),
            yes: true,
            allow_unsafe: true,
            offline: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("apply v1 offline");

    let toml_v2 = r#"version = 1

[pens.homelab.shares.web-app]
target = "http://127.0.0.1:9090"
"#;
    std::fs::write(&manifest_path, toml_v2).unwrap();

    let dry_v2 = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path),
            dry_run: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("dry-run v2 prune-by-default");
    let json_v2 = serde_json::to_value(dry_v2.to_json_output()).unwrap();
    assert_eq!(json_v2["status"], "dry_run");
    assert!(
        json_v2.get("prune").is_none(),
        "JSON output must not expose removed prune flag: {json_v2}"
    );
    assert_eq!(json_v2["elevations"].as_array().unwrap().len(), 0);
    let pen_v2 = &json_v2["pens"][0];
    assert_eq!(pen_v2["shares"][0]["action"], "update");
    assert_eq!(pen_v2["shares"][0]["name"], "web-app");
    assert_eq!(pen_v2["listeners"][0]["action"], "remove");
    assert_eq!(pen_v2["listeners"][0]["name"], "api");
    assert_eq!(pen_v2["connects"][0]["action"], "remove");
    assert_eq!(pen_v2["connects"][0]["name"], "remote-db");
}

#[test]
fn compute_recipes_doc_toml_snippets_parse_cleanly_under_locked_schema() {
    let doc = include_str!("../../../../docs/compute-recipes.md");
    let mut in_toml = false;
    let mut buf = String::new();
    let mut checked = 0usize;

    for line in doc.lines() {
        let trimmed = line.trim();
        if !in_toml && trimmed == "```toml" {
            in_toml = true;
            buf.clear();
            continue;
        }
        if in_toml && trimmed == "```" {
            in_toml = false;
            checked += 1;
            let parsed = super::schema::parse_manifest_bytes(buf.as_bytes()).unwrap_or_else(|err| {
                panic!("docs/compute-recipes.md TOML snippet #{checked} failed locked schema:\n{buf}\nerr: {err:#}")
            });
            assert_eq!(parsed.version, super::MANIFEST_VERSION);
            assert!(
                !parsed.pens.is_empty(),
                "docs/compute-recipes.md TOML snippet #{checked} must declare a pen"
            );
            continue;
        }
        if in_toml {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    assert!(
        checked >= 10,
        "expected >= 10 TOML snippets in docs/compute-recipes.md, checked {checked}"
    );
}

#[tokio::test]
async fn apply_replaces_unmigratable_legacy_v1_shares_and_streams_and_still_fails_closed_on_tampering()
{
    use hogman_hostd::config::{
        LOCAL_SHARES_FILE_VERSION, LOCAL_STREAMS_FILE_VERSION, LocalSharesFile,
        MAX_LOCAL_SHARES_FILE_BYTES, MAX_LOCAL_STREAMS_FILE_BYTES, write_strict_owner_file,
    };

    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let peer_bob_hex = pen.peer_bob_pk.to_hex();
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    let shares_path = default_shares_file_path(&fx.state_dir, &gid);
    let streams_path = default_streams_file_path(&fx.state_dir, &gid);

    // 1. Seed authentic 0600 un-migratable legacy v1 shares.json (game share) AND
    //    un-migratable legacy v1 streams.json (tightened max_concurrent_streams).
    let legacy_shares_v1 = r#"{
        "version": 1,
        "pen_slug": "homelab",
        "shares": [
            {
                "slug": "mcsrv",
                "kind": "game",
                "game_proto": "tcp",
                "backend_addr": "127.0.0.1:25565"
            }
        ]
    }"#;
    let legacy_streams_v1 = format!(
        r#"{{
            "version": 1,
            "streams": [
                {{
                    "service": "api",
                    "target_tcp": "127.0.0.1:18080",
                    "allowed_peers": ["{peer_bob_hex}"],
                    "max_concurrent_streams": 4
                }}
            ]
        }}"#
    );
    write_strict_owner_file(
        &shares_path,
        legacy_shares_v1.as_bytes(),
        MAX_LOCAL_SHARES_FILE_BYTES,
    )
    .unwrap();
    write_strict_owner_file(
        &streams_path,
        legacy_streams_v1.as_bytes(),
        MAX_LOCAL_STREAMS_FILE_BYTES,
    )
    .unwrap();

    // Manifest declares a web share + loopback http_identity listener (triggers E2 elevation!)
    // + the moved game server as a listener.
    let manifest_path = fx.write_manifest(
        "migrate.toml",
        r#"version = 1

[pens.homelab.shares.web-app]
target = "http://127.0.0.1:8080"

[pens.homelab.listeners.api]
target = "127.0.0.1:18080"
allow = ["@bob/workstation"]
http_identity = true

[pens.homelab.listeners.mcsrv]
target = "127.0.0.1:25565"
allow = "all"
"#,
    );

    let mut io = MockPromptIo::non_tty();

    // 2. Dry-run succeeds, prints explicit replacement notes, and triggers full E2 elevation!
    let dry = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path.clone()),
            dry_run: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("hogman apply --dry-run must break v1 catch-22 cleanly");
    assert!(
        dry.plan_text
            .contains("replacing unmigrated legacy v1 shares.json")
            && dry.plan_text.contains("mcsrv")
            && dry
                .plan_text
                .contains("replacing unmigrated legacy v1 streams.json")
            && dry.plan_text.contains("max_concurrent_streams"),
        "expected legacy replacement notes (including sanitized reasons) in apply plan:\n{}",
        dry.plan_text
    );
    assert!(
        dry.plan
            .all_elevations()
            .iter()
            .any(|e| e.flag == ElevationFlag::LoopbackHttpIdentity && e.resource == "listener:api"),
        "replacing legacy v1 streams.json must run full E2 elevation checks"
    );
    let dry_json = serde_json::to_value(dry.to_json_output()).unwrap();
    let notices = dry_json["pens"][0]["notices"].as_array().unwrap();
    assert!(
        notices.iter().any(|n| n
            .as_str()
            .unwrap()
            .contains("replacing unmigrated legacy v1 shares.json"))
            && notices.iter().any(|n| n
                .as_str()
                .unwrap()
                .contains("replacing unmigrated legacy v1 streams.json")),
        "JSON notices must include legacy replacement notes: {notices:?}"
    );

    // 3. Non-interactive apply WITHOUT --allow-unsafe is blocked by the elevation gate.
    let elev_err = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path.clone()),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect_err("elevation gate must still block non-interactive apply without --allow-unsafe");
    assert!(elev_err.to_string().contains("--allow-unsafe"));

    // 4. Apply with --yes --allow-unsafe atomically replaces both legacy v1 files with v2
    //    AND preserves 0600 `<path>.v1.bak` backups with the exact original v1 bytes (`I-181`).
    let shares_bak = hogman_hostd::config::legacy_v1_backup_path(&shares_path).unwrap();
    let streams_bak = hogman_hostd::config::legacy_v1_backup_path(&streams_path).unwrap();
    assert!(!shares_bak.exists());
    assert!(!streams_bak.exists());

    let applied = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path),
            yes: true,
            allow_unsafe: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("apply with --yes --allow-unsafe must replace legacy v1 files with v2");
    assert!(!applied.has_failure());
    assert_eq!(applied.outcomes[0].status, ApplyPenStatus::Applied);

    assert_eq!(
        std::fs::read_to_string(&shares_bak).unwrap(),
        legacy_shares_v1,
        "hogman apply must preserve exact v1 bytes in shares.json.v1.bak"
    );
    assert_eq!(
        std::fs::read_to_string(&streams_bak).unwrap(),
        legacy_streams_v1,
        "hogman apply must preserve exact v1 bytes in streams.json.v1.bak"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for bak in [&shares_bak, &streams_bak] {
            let mode = std::fs::symlink_metadata(bak)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o600, "v1 backup {} must have mode 0600", bak.display());
        }
    }

    let (shares_v2, shares_ver) =
        LocalSharesFile::load_from_file_optional_with_source_version(&shares_path)
            .unwrap()
            .expect("shares.json must exist as v2");
    assert_eq!(shares_ver, LOCAL_SHARES_FILE_VERSION);
    assert_eq!(shares_v2.version, LOCAL_SHARES_FILE_VERSION);
    assert_eq!(shares_v2.shares.len(), 1);
    assert_eq!(shares_v2.shares[0].slug, "web-app");

    let (streams_v2, streams_ver) =
        LocalStreamsFile::load_from_file_optional_with_source_version(&streams_path)
            .unwrap()
            .expect("streams.json must exist as v2");
    assert_eq!(streams_ver, LOCAL_STREAMS_FILE_VERSION);
    assert_eq!(streams_v2.version, LOCAL_STREAMS_FILE_VERSION);
    assert_eq!(streams_v2.streams.len(), 2);

    // Pre-existing symlink at `<path>.v1.bak` MUST fail closed in `hogman apply` (`I-181`).
    #[cfg(unix)]
    {
        let victim = fx.root.join("bak-victim.txt");
        std::fs::write(&victim, "UNTOUCHED").unwrap();
        std::fs::remove_file(&shares_bak).unwrap();
        write_strict_owner_file(
            &shares_path,
            legacy_shares_v1.as_bytes(),
            MAX_LOCAL_SHARES_FILE_BYTES,
        )
        .unwrap();
        std::os::unix::fs::symlink(&victim, &shares_bak).unwrap();
        let bak_symlink_err = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(fx.write_manifest(
                    "bak_symlink_check.toml",
                    "version = 1\n[pens.homelab.shares.web-app]\ntarget = \"http://127.0.0.1:8080\"\n",
                )),
                yes: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .expect_err("symlink at shares.json.v1.bak must fail closed in hogman apply");
        assert!(
            bak_symlink_err.to_string().contains("symlink"),
            "expected symlink error, got: {bak_symlink_err}"
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "UNTOUCHED");
        std::fs::remove_file(&shares_bak).unwrap();
    }

    // 5. Moving a sole legacy game share to [pens.homelab.listeners] with ZERO shares in
    //    hogman.toml MUST still overwrite legacy v1 shares.json with an empty v2 file.
    write_strict_owner_file(
        &shares_path,
        legacy_shares_v1.as_bytes(),
        MAX_LOCAL_SHARES_FILE_BYTES,
    )
    .unwrap();
    let listeners_only_manifest = fx.write_manifest(
        "listeners_only.toml",
        r#"version = 1

[pens.homelab.listeners.mcsrv]
target = "127.0.0.1:25565"
allow = "all"
"#,
    );
    let rep_listeners_only = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(listeners_only_manifest.clone()),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("listeners-only apply must overwrite legacy v1 game shares.json with empty v2");
    assert!(!rep_listeners_only.has_failure());
    let (empty_shares_v2, empty_shares_ver) =
        LocalSharesFile::load_from_file_optional_with_source_version(&shares_path)
            .unwrap()
            .expect("shares.json must be rewritten as clean empty v2");
    assert_eq!(empty_shares_ver, LOCAL_SHARES_FILE_VERSION);
    assert!(empty_shares_v2.shares.is_empty());

    // 6. Security fail-closed invariants: corrupt JSON, version 99, 0644, and symlink MUST
    //    all STILL fail closed in hogman apply for BOTH shares.json and streams.json!
    let valid_shares_v2 = std::fs::read(&shares_path).unwrap();
    let valid_streams_v2 = std::fs::read(&streams_path).unwrap();

    for (label, target_path, bad_bytes) in [
        ("corrupt shares.json", &shares_path, b"{not valid json".as_slice()),
        (
            "future version 99 shares.json",
            &shares_path,
            br#"{"version":99,"shares":[]}"#.as_slice(),
        ),
        ("corrupt streams.json", &streams_path, b"{not valid json".as_slice()),
        (
            "future version 99 streams.json",
            &streams_path,
            br#"{"version":99,"streams":[]}"#.as_slice(),
        ),
    ] {
        write_strict_owner_file(&shares_path, &valid_shares_v2, MAX_LOCAL_SHARES_FILE_BYTES)
            .unwrap();
        write_strict_owner_file(
            &streams_path,
            &valid_streams_v2,
            MAX_LOCAL_STREAMS_FILE_BYTES,
        )
        .unwrap();
        write_strict_owner_file(target_path, bad_bytes, MAX_LOCAL_SHARES_FILE_BYTES).unwrap();
        let err = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(listeners_only_manifest.clone()),
                dry_run: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .expect_err("corrupt or future-version state file must fail closed in hogman apply");
        assert!(
            !err.to_string().is_empty(),
            "{label}: expected non-empty fail-closed error"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        for (label, target_path) in [
            ("shares.json", &shares_path),
            ("streams.json", &streams_path),
        ] {
            write_strict_owner_file(
                &shares_path,
                &valid_shares_v2,
                MAX_LOCAL_SHARES_FILE_BYTES,
            )
            .unwrap();
            write_strict_owner_file(
                &streams_path,
                &valid_streams_v2,
                MAX_LOCAL_STREAMS_FILE_BYTES,
            )
            .unwrap();

            // 0644 on an authentic legacy v1 file MUST still fail closed!
            if *target_path == shares_path {
                write_strict_owner_file(
                    target_path,
                    legacy_shares_v1.as_bytes(),
                    MAX_LOCAL_SHARES_FILE_BYTES,
                )
                .unwrap();
            } else {
                write_strict_owner_file(
                    target_path,
                    legacy_streams_v1.as_bytes(),
                    MAX_LOCAL_STREAMS_FILE_BYTES,
                )
                .unwrap();
            }
            std::fs::set_permissions(target_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                apply_manifest_with_io(
                    &fx.state_dir,
                    &keychain,
                    &ApplyOptions {
                        file: Some(listeners_only_manifest.clone()),
                        dry_run: true,
                        allow_insecure_http: true,
                        ..Default::default()
                    },
                    &mut io,
                )
                .await
                .is_err(),
                "{label}: 0644 legacy v1 file must fail closed in hogman apply"
            );
            std::fs::set_permissions(target_path, std::fs::Permissions::from_mode(0o600)).unwrap();

            // Symlink at shares.json / streams.json MUST fail closed!
            let decoy = fx.root.join(format!("decoy-{label}"));
            write_strict_owner_file(
                &decoy,
                if *target_path == shares_path {
                    legacy_shares_v1.as_bytes()
                } else {
                    legacy_streams_v1.as_bytes()
                },
                MAX_LOCAL_SHARES_FILE_BYTES,
            )
            .unwrap();
            std::fs::remove_file(target_path).unwrap();
            std::os::unix::fs::symlink(&decoy, target_path).unwrap();
            assert!(
                apply_manifest_with_io(
                    &fx.state_dir,
                    &keychain,
                    &ApplyOptions {
                        file: Some(listeners_only_manifest.clone()),
                        dry_run: true,
                        allow_insecure_http: true,
                        ..Default::default()
                    },
                    &mut io,
                )
                .await
                .is_err(),
                "{label}: symlinked legacy v1 file must fail closed in hogman apply"
            );
            std::fs::remove_file(target_path).unwrap();
        }
    }
}

#[tokio::test]
async fn export_share_and_apply_seamlessly_upgrade_lossless_v1_shares_and_streams() {
    use hogman_hostd::config::{
        LOCAL_SHARES_FILE_VERSION, LOCAL_STREAMS_FILE_VERSION, LocalSharesFile,
        MAX_LOCAL_SHARES_FILE_BYTES, MAX_LOCAL_STREAMS_FILE_BYTES, write_strict_owner_file,
    };

    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let peer_bob_hex = pen.peer_bob_pk.to_hex();
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    let shares_path = default_shares_file_path(&fx.state_dir, &gid);
    let streams_path = default_streams_file_path(&fx.state_dir, &gid);
    let folder_dir = fx.root.join("shared-docs");
    std::fs::create_dir_all(&folder_dir).unwrap();
    let folder_json = serde_json::to_string(&folder_dir).unwrap();
    let pin = format!("sha256:{}", "cd".repeat(32));

    let lossless_shares_v1 = format!(
        r#"{{
            "version": 1,
            "pen_slug": "homelab",
            "shares": [
                {{
                    "slug": "app",
                    "kind": "web",
                    "upstream_url": "https://127.0.0.1:8443",
                    "upstream_cert_sha256": "{pin}",
                    "allow_directory_listing": false,
                    "download_only": false,
                    "identity_headers": {{"enabled": false}},
                    "set_cookie_guard": "strip",
                    "direct_only": true
                }},
                {{
                    "slug": "docs",
                    "kind": "folder",
                    "root_dir": {folder_json},
                    "allow_directory_listing": true,
                    "download_only": false,
                    "identity_headers": {{"enabled": false}},
                    "set_cookie_guard": "strip"
                }}
            ]
        }}"#
    );
    let lossless_streams_v1 = format!(
        r#"{{
            "version": 1,
            "streams": [
                {{
                    "service": "ollama",
                    "target_tcp": "127.0.0.1:11434",
                    "allowed_peers": ["{peer_bob_hex}"],
                    "allow_relay": true
                }}
            ]
        }}"#
    );
    write_strict_owner_file(
        &shares_path,
        lossless_shares_v1.as_bytes(),
        MAX_LOCAL_SHARES_FILE_BYTES,
    )
    .unwrap();
    write_strict_owner_file(
        &streams_path,
        lossless_streams_v1.as_bytes(),
        MAX_LOCAL_STREAMS_FILE_BYTES,
    )
    .unwrap();

    // 1. `hogman apply` using equivalent v1 manifest persists v2 on disk for both files!
    let equivalent_toml = format!(
        r#"version = 1

[pens.homelab.shares.app]
target = "https://127.0.0.1:8443"
tls_pin = "{pin}"
direct_only = true

[pens.homelab.shares.docs]
path = {folder_json}

[pens.homelab.listeners.ollama]
target = "127.0.0.1:11434"
allow = ["{peer_bob_hex}"]
direct_only = false
"#
    );
    let exported_file = fx.write_manifest("equivalent_from_v1.toml", &equivalent_toml);
    let mut io = MockPromptIo::non_tty();
    let dry = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(exported_file.clone()),
            dry_run: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert!(
        dry.plan.has_any_change()
            && dry.plan_text.contains("upgrading legacy v1 shares.json")
            && dry.plan_text.contains("upgrading legacy v1 streams.json"),
        "dry-run against lossless v1 files should plan v2 upgrade:\n{}",
        dry.plan_text
    );

    let applied = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(exported_file),
            yes: true,
            offline: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .unwrap();
    assert!(!applied.has_failure());
    let shares_bak = hogman_hostd::config::legacy_v1_backup_path(&shares_path).unwrap();
    let streams_bak = hogman_hostd::config::legacy_v1_backup_path(&streams_path).unwrap();
    assert_eq!(std::fs::read_to_string(&shares_bak).unwrap(), lossless_shares_v1);
    assert_eq!(std::fs::read_to_string(&streams_bak).unwrap(), lossless_streams_v1);
    let (_, shares_ver_after_apply) =
        LocalSharesFile::load_from_file_optional_with_source_version(&shares_path)
            .unwrap()
            .unwrap();
    let (_, streams_ver_after_apply) =
        LocalStreamsFile::load_from_file_optional_with_source_version(&streams_path)
            .unwrap()
            .unwrap();
    assert_eq!(shares_ver_after_apply, LOCAL_SHARES_FILE_VERSION);
    assert_eq!(streams_ver_after_apply, LOCAL_STREAMS_FILE_VERSION);

    // 3. `hogman share` (`publish_host_share`) seamlessly upgrades a lossless v1 shares.json to v2
    //    while preserving existing v1 shares AND creating a 0600 `shares.json.v1.bak` backup.
    std::fs::remove_file(&shares_bak).unwrap();
    write_strict_owner_file(
        &shares_path,
        lossless_shares_v1.as_bytes(),
        MAX_LOCAL_SHARES_FILE_BYTES,
    )
    .unwrap();
    let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
    let out = crate::ops::publish_host_share(
        &mut store,
        &keychain,
        crate::ops::PublishHostShareRequest {
            pen_target: crate::ops::parse_pen_target("homelab").unwrap(),
            slug: "extra".to_owned(),
            target: crate::ops::PublishShareTarget::Web {
                url: "http://127.0.0.1:9000".to_owned(),
                tls_pin: None,
            },
            direct_only: false,
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("hogman share must seamlessly upgrade lossless v1 shares.json to v2");
    assert_eq!(out.slug, "extra");
    assert_eq!(
        std::fs::read_to_string(&shares_bak).unwrap(),
        lossless_shares_v1,
        "hogman share must preserve exact v1 bytes in shares.json.v1.bak"
    );

    let (shares_after_cmd, ver_after_cmd) =
        LocalSharesFile::load_from_file_optional_with_source_version(&shares_path)
            .unwrap()
            .unwrap();
    assert_eq!(ver_after_cmd, LOCAL_SHARES_FILE_VERSION);
    assert_eq!(shares_after_cmd.version, LOCAL_SHARES_FILE_VERSION);
    assert_eq!(shares_after_cmd.shares.len(), 3);
    assert!(shares_after_cmd.shares.iter().any(|s| s.slug == "app" && s.tls_pin.as_deref() == Some(pin.as_str())));
    assert!(shares_after_cmd.shares.iter().any(|s| s.slug == "docs"));
    assert!(shares_after_cmd.shares.iter().any(|s| s.slug == "extra"));
}

// ===========================================================================
// D-129: Declarative OS-Native Addon Services (`[services.<name>]`) Tests
// ===========================================================================

#[cfg(unix)]
fn make_test_addon_binary(dir: &Path, name: &str) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = dir.join(name);
    std::fs::write(&path, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

#[cfg(unix)]
type ServiceCallHook = Box<dyn Fn(&str, &[String]) + Send + Sync>;

#[cfg(unix)]
struct RecordingServiceRunner {
    calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
    fail_on_bootstrap: bool,
    on_call: Option<ServiceCallHook>,
}

#[cfg(unix)]
impl RecordingServiceRunner {
    fn ok() -> Self {
        Self {
            calls: std::sync::Mutex::new(Vec::new()),
            fail_on_bootstrap: false,
            on_call: None,
        }
    }

    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().unwrap().clone()
    }
}

#[cfg(unix)]
impl crate::service::CommandRunner for RecordingServiceRunner {
    fn run(&self, program: &str, args: &[String]) -> std::io::Result<crate::service::CmdOutput> {
        self.calls
            .lock()
            .unwrap()
            .push((program.to_owned(), args.to_vec()));
        if let Some(ref cb) = self.on_call {
            cb(program, args);
        }
        let is_bootstrap = args.first().map(String::as_str) == Some("bootstrap")
            || args.first().map(String::as_str) == Some("/Create");
        if self.fail_on_bootstrap && is_bootstrap {
            return Ok(crate::service::CmdOutput {
                success: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: "mocked service bootstrap failure".to_owned(),
            });
        }
        Ok(crate::service::CmdOutput {
            success: true,
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

#[test]
fn d129_schema_services_placeholders_and_deny_unknown_env() {
    use super::schema::{expand_service_placeholders, shorten_service_placeholders};

    // 1. Omitted `[services]` parses as `None`; `[services]` / `services = {}` parses as `Some(empty)`.
    let no_svc = parse_manifest_bytes(b"version = 1\n").expect("empty manifest");
    assert!(no_svc.services.is_none());

    let empty_svc_tbl = parse_manifest_bytes(b"version = 1\n[services]\n").expect("[services]");
    assert_eq!(empty_svc_tbl.services, Some(BTreeMap::new()));

    let empty_svc_inline =
        parse_manifest_bytes(b"version = 1\nservices = {}\n").expect("services = {}");
    assert_eq!(empty_svc_inline.services, Some(BTreeMap::new()));

    // 2. Valid `[services.<name>]` parses exec + optional cwd; inline `env` MUST fail closed!
    let valid_toml = br#"version = 1

[services.auth-bridge]
exec = ["{home}/.local/bin/auth-bridge", "--state", "{state_dir}/api/api.sock"]
cwd = "{home}/work"
"#;
    let parsed = parse_manifest_bytes(valid_toml).expect("valid services section");
    let svcs = parsed.services.as_ref().unwrap();
    assert_eq!(svcs["auth-bridge"].exec.len(), 3);
    assert_eq!(svcs["auth-bridge"].cwd.as_deref(), Some("{home}/work"));

    let with_env = br#"version = 1

[services.auth-bridge]
exec = ["/usr/local/bin/auth-bridge"]
env = { TOKEN = "secret" }
"#;
    let env_err = parse_manifest_bytes(with_env).expect_err("inline env MUST be rejected");
    assert!(
        env_err.to_string().contains("unknown field") || env_err.to_string().contains("env"),
        "{env_err:#}"
    );

    // 3. Exact `{home}` and `{state_dir}` expansion ONLY; never expands `$HOME`, `%USERPROFILE%`, `~/`, or unknown tokens.
    #[cfg(windows)]
    let (home_base, state_base, sep) = (r"C:\opt\example-home", r"C:\opt\example-home\.hogman", "\\");
    #[cfg(not(windows))]
    let (home_base, state_base, sep) = ("/opt/example-home", "/opt/example-home/.hogman", "/");
    let home = Path::new(home_base);
    let state = Path::new(state_base);
    assert_eq!(
        expand_service_placeholders("test", "{home}/.local/bin/tool", Some(home), state).unwrap(),
        format!("{home_base}/.local/bin/tool")
    );
    assert_eq!(
        expand_service_placeholders("test", "{state_dir}/api/api.sock", Some(home), state).unwrap(),
        format!("{state_base}/api/api.sock")
    );
    // Verbatim Windows prefix (`\\?\`) on home/state_dir must be stripped identically.
    #[cfg(windows)]
    {
        let vhome = Path::new(r"\\?\C:\opt\example-home\");
        let vstate = Path::new(r"\\?\C:\opt\example-home\.hogman\");
        assert_eq!(
            expand_service_placeholders("test", "{home}/bin/app.exe", Some(vhome), vstate).unwrap(),
            r"C:\opt\example-home/bin/app.exe"
        );
        assert_eq!(
            expand_service_placeholders("test", "{state_dir}/api.sock", Some(vhome), vstate).unwrap(),
            r"C:\opt\example-home\.hogman/api.sock"
        );
    }

    // Unknown `{...}` placeholders and ANY `$` env-var syntax MUST fail closed (`#6792`)!
    for bad_placeholder in [
        "{HOME}/bin/tool",
        "{foo}/bin/tool",
        "{}/bin/tool",
        "{unclosed/bin/tool",
        "{home}/{unknown}/tool",
        "$HOME/bin/tool",
        "${USER}/bin/tool",
        "/usr/local/bin/tool-$FOO",
    ] {
        let err = expand_service_placeholders("services.foo.exec[0]", bad_placeholder, Some(home), state)
            .expect_err(&format!(
                "placeholder/env syntax {bad_placeholder:?} MUST fail closed"
            ));
        let msg = err.to_string();
        assert!(
            msg.contains("{home}") && msg.contains("{state_dir}"),
            "expected actionable placeholder error for {bad_placeholder:?}, got: {msg}"
        );
    }

    // `~/` and relative paths stay untouched by placeholder expansion so validate_manifest_absolute_path
    // rejects them with ABSOLUTE_PATH_ERROR_MSG!
    let tilde = expand_service_placeholders("test", "~/bin/tool", Some(home), state).unwrap();
    assert_eq!(tilde, "~/bin/tool");
    let tilde_err = validate_manifest_absolute_path("services.foo.exec[0]", &tilde).unwrap_err();
    assert!(tilde_err.to_string().contains(ABSOLUTE_PATH_ERROR_MSG));

    let rel_err = validate_manifest_absolute_path("services.foo.exec[0]", "./bin/tool").unwrap_err();
    assert!(rel_err.to_string().contains(ABSOLUTE_PATH_ERROR_MSG));

    // `{home}` fails closed when home is unset.
    assert!(expand_service_placeholders("test", "{home}/bin/tool", None, state).is_err());

    // 4. Shortening: `<state_dir>` prefix FIRST, then `$HOME`, strictly on path boundaries!
    assert_eq!(
        shorten_service_placeholders(
            &format!("{state_base}{sep}api{sep}api.sock"),
            Some(home),
            state
        ),
        format!("{{state_dir}}{sep}api{sep}api.sock")
    );
    assert_eq!(
        shorten_service_placeholders(state_base, Some(home), state),
        "{state_dir}"
    );
    assert_eq!(
        shorten_service_placeholders(
            &format!("{home_base}{sep}.local{sep}bin{sep}tool"),
            Some(home),
            state
        ),
        format!("{{home}}{sep}.local{sep}bin{sep}tool")
    );
    assert_eq!(
        shorten_service_placeholders(
            &format!("--config={home_base}{sep}.config{sep}app.json"),
            Some(home),
            state
        ),
        format!("--config={{home}}{sep}.config{sep}app.json")
    );
    // Non-boundary sibling paths MUST NOT be shortened!
    let sibling_home = format!("{home_base}2{sep}bin{sep}tool");
    assert_eq!(
        shorten_service_placeholders(&sibling_home, Some(home), state),
        sibling_home
    );
    assert_eq!(
        shorten_service_placeholders(
            &format!("{home_base}{sep}.hogman-backup{sep}x"),
            Some(home),
            state
        ),
        format!("{{home}}{sep}.hogman-backup{sep}x")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn d129_apply_services_only_reconciliation_idempotency_omit_untouched_and_dry_run() {
    use super::apply::{ApplyServiceStatus, apply_manifest_with_io_and_service_runtime};
    use crate::service::{
        ServiceEnv, ServicePlatform, load_services_ledger_optional, services_ledger_path,
    };

    let root = unique_tmp_dir("hm-d129-svc-only");
    let home_dir = root.join("home");
    let state_dir = home_dir.join(".hogman");
    let bin_dir = home_dir.join(".local/bin");
    let work_dir = home_dir.join("work");
    let units_dir = root.join("LaunchAgents");
    std::fs::create_dir_all(&work_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&work_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let addon_bin = make_test_addon_binary(&bin_dir, "auth-bridge");
    let hogman_bin = make_test_addon_binary(&bin_dir, "hogman");
    let canon_addon = std::fs::canonicalize(&addon_bin).unwrap();
    let canon_work = std::fs::canonicalize(&work_dir).unwrap();

    let svc_env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(home_dir.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: state_dir.clone(),
        service_dir_override: Some(units_dir.clone()),
        uid: Some(501),
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: Some(hogman_bin),
    };
    let keychain = open_hot_keychain(&state_dir).unwrap();

    let manifest_path = root.join("hogman.toml");
    std::fs::write(
        &manifest_path,
        r#"version = 1

[services.auth-bridge]
exec = ["{home}/.local/bin/auth-bridge", "--sock", "{state_dir}/api/api.sock"]
cwd = "{home}/work"
"#,
    )
    .unwrap();

    // 1. `--dry-run`: validates everything, prints full resolved exec + cwd, writes NOTHING!
    let dry_runner = RecordingServiceRunner::ok();
    let mut io_dry = MockPromptIo::non_tty();
    let dry_rep = apply_manifest_with_io_and_service_runtime(
        &state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path.clone()),
            dry_run: true,
            ..Default::default()
        },
        &mut io_dry,
        &svc_env,
        &dry_runner,
    )
    .await
    .expect("services-only dry-run must succeed");
    assert!(dry_rep.dry_run);
    assert!(dry_rep.plan_text.contains(&canon_addon.display().to_string()));
    assert!(dry_rep.plan_text.contains(&canon_work.display().to_string()));
    assert!(dry_rep.plan_text.contains("api/api.sock"));
    assert!(dry_runner.calls().is_empty(), "dry-run must execute zero service calls");
    assert!(
        !services_ledger_path(&state_dir).exists(),
        "dry-run must not create services.json"
    );
    let dry_json = serde_json::to_value(dry_rep.to_json_output()).unwrap();
    assert_eq!(dry_json["status"], "dry_run");
    assert_eq!(dry_json["services"][0]["action"], "create");
    assert_eq!(dry_json["services"][0]["name"], "auth-bridge");
    assert_eq!(dry_json["services"][0]["exec"][0], canon_addon.display().to_string());
    assert_eq!(dry_json["services"][0]["cwd"], canon_work.display().to_string());

    // 2. TTY decline (`n`): writes NOTHING!
    let decline_runner = RecordingServiceRunner::ok();
    let mut io_decline = MockPromptIo::tty(false);
    let dec_rep = apply_manifest_with_io_and_service_runtime(
        &state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path.clone()),
            ..Default::default()
        },
        &mut io_decline,
        &svc_env,
        &decline_runner,
    )
    .await
    .unwrap();
    assert!(dec_rep.declined);
    assert_eq!(io_decline.prompts, vec!["Apply these changes? [y/N] "]);
    assert!(decline_runner.calls().is_empty());
    assert!(!services_ledger_path(&state_dir).exists());

    // 3. Non-TTY with `--yes` applies WITHOUT needing `--allow-unsafe` (D-129 slim UX)
    //    AND STILL prints the full resolved services plan to stderr (`#6792`) + includes it in `--json`!
    let apply_runner = RecordingServiceRunner::ok();
    let mut io_yes = MockPromptIo::non_tty();
    let rep1 = apply_manifest_with_io_and_service_runtime(
        &state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path.clone()),
            yes: true,
            ..Default::default()
        },
        &mut io_yes,
        &svc_env,
        &apply_runner,
    )
    .await
    .expect("apply services-only with --yes");
    assert!(!rep1.has_failure());
    assert_eq!(rep1.service_outcomes.len(), 1);
    assert_eq!(rep1.service_outcomes[0].status, ApplyServiceStatus::Applied);
    assert!(
        !io_yes.plans_printed.is_empty()
            && io_yes.plans_printed[0].contains(&canon_addon.display().to_string())
            && io_yes.plans_printed[0].contains(&canon_work.display().to_string())
            && io_yes.plans_printed[0].contains("api/api.sock"),
        "`--yes` apply MUST still print full resolved services plan to stderr: {:?}",
        io_yes.plans_printed
    );
    let rep1_json = serde_json::to_value(rep1.to_json_output()).unwrap();
    assert_eq!(rep1_json["services"][0]["action"], "create");
    assert_eq!(rep1_json["services"][0]["exec"][0], canon_addon.display().to_string());
    assert_eq!(rep1_json["services"][0]["cwd"], canon_work.display().to_string());
    assert!(!apply_runner.calls().is_empty());
    let ledger = load_services_ledger_optional(&state_dir).unwrap();
    assert!(ledger.services.contains_key("auth-bridge"));

    // 3b. Unknown `{HOME}` / `$HOME` placeholders and root `euid == 0` MUST fail closed in Phase 0!
    let bad_placeholder_path = root.join("bad_placeholder.toml");
    std::fs::write(
        &bad_placeholder_path,
        "version = 1\n[services.bad]\nexec = [\"{HOME}/.local/bin/auth-bridge\"]\n",
    )
    .unwrap();
    assert!(
        apply_manifest_with_io_and_service_runtime(
            &state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(bad_placeholder_path),
                dry_run: true,
                ..Default::default()
            },
            &mut MockPromptIo::non_tty(),
            &svc_env,
            &RecordingServiceRunner::ok(),
        )
        .await
        .is_err(),
        "unknown {{HOME}} placeholder must fail closed in Phase 0"
    );
    let bad_dollar_path = root.join("bad_dollar.toml");
    std::fs::write(
        &bad_dollar_path,
        "version = 1\n[services.bad]\nexec = [\"$HOME/.local/bin/auth-bridge\"]\n",
    )
    .unwrap();
    assert!(
        apply_manifest_with_io_and_service_runtime(
            &state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(bad_dollar_path),
                dry_run: true,
                ..Default::default()
            },
            &mut MockPromptIo::non_tty(),
            &svc_env,
            &RecordingServiceRunner::ok(),
        )
        .await
        .is_err(),
        "`$HOME` syntax must fail closed in Phase 0"
    );
    let root_svc_env = ServiceEnv {
        uid: Some(0),
        ..svc_env.clone()
    };
    assert!(
        apply_manifest_with_io_and_service_runtime(
            &state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(manifest_path.clone()),
                dry_run: true,
                ..Default::default()
            },
            &mut MockPromptIo::non_tty(),
            &root_svc_env,
            &RecordingServiceRunner::ok(),
        )
        .await
        .is_err(),
        "root euid == 0 must fail closed in apply Phase 0"
    );

    // 4. Re-applying identical manifest is silent no-op (0 runner calls)!
    let noop_runner = RecordingServiceRunner::ok();
    let mut io_noop = MockPromptIo::non_tty();
    let rep2 = apply_manifest_with_io_and_service_runtime(
        &state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path.clone()),
            yes: true,
            ..Default::default()
        },
        &mut io_noop,
        &svc_env,
        &noop_runner,
    )
    .await
    .unwrap();
    assert!(!rep2.plan.has_any_change());
    assert!(noop_runner.calls().is_empty());

    // 5. Applying `services = {}` removes all managed addon services and shows removed exec+cwd!
    let clear_path = root.join("clear.toml");
    std::fs::write(&clear_path, "version = 1\nservices = {}\n").unwrap();
    let clear_runner = RecordingServiceRunner::ok();
    let mut io_clear = MockPromptIo::non_tty();
    let rep_clear = apply_manifest_with_io_and_service_runtime(
        &state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(clear_path),
            yes: true,
            ..Default::default()
        },
        &mut io_clear,
        &svc_env,
        &clear_runner,
    )
    .await
    .unwrap();
    assert!(!rep_clear.has_failure());
    assert!(rep_clear.plan_text.contains("- service auth-bridge: removed"));
    assert!(rep_clear.plan_text.contains(&canon_addon.display().to_string()));
    assert!(rep_clear.plan_text.contains(&canon_work.display().to_string()));
    assert!(
        !io_clear.plans_printed.is_empty()
            && io_clear.plans_printed[0].contains("- service auth-bridge: removed")
            && io_clear.plans_printed[0].contains(&canon_addon.display().to_string()),
        "`--yes` removal MUST also print full resolved removed services plan to stderr: {:?}",
        io_clear.plans_printed
    );
    assert!(load_services_ledger_optional(&state_dir).unwrap().services.is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[tokio::test]
async fn d129_apply_reconciles_services_before_pens_omits_when_absent_and_exports_roundtrip() {
    use std::sync::Arc;
    use super::apply::{ApplyServiceStatus, apply_manifest_with_io_and_service_runtime};
    use crate::service::{ServiceEnv, ServicePlatform, load_services_ledger_optional};

    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    let home_dir = fx.root.join("home");
    let bin_dir = home_dir.join(".local/bin");
    let work_dir = home_dir.join("work");
    let units_dir = fx.root.join("LaunchAgents");
    std::fs::create_dir_all(&work_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&work_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let addon_bin = make_test_addon_binary(&bin_dir, "addon-bridge");
    let hogman_bin = make_test_addon_binary(&bin_dir, "hogman");

    let svc_env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(home_dir.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: fx.state_dir.clone(),
        service_dir_override: Some(units_dir),
        uid: Some(501),
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: Some(hogman_bin),
    };

    // 1. Verify `[services.*]` reconciles STRICTLY BEFORE `[pens.*]` writes/reloads!
    let streams_path = default_streams_file_path(&fx.state_dir, &gid);
    let streams_absent_during_bootstrap = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let streams_absent_flag = Arc::clone(&streams_absent_during_bootstrap);
    let streams_path_check = streams_path.clone();

    let ordered_runner = RecordingServiceRunner {
        calls: std::sync::Mutex::new(Vec::new()),
        fail_on_bootstrap: false,
        on_call: Some(Box::new(move |_prog, args| {
            if args.first().map(String::as_str) == Some("bootstrap") {
                assert!(
                    !streams_path_check.exists(),
                    "services MUST be installed BEFORE pen streams.json is written/reloaded!"
                );
                streams_absent_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        })),
    };

    let combined = fx.write_manifest(
        "combined.toml",
        r#"version = 1

[services.addon-bridge]
exec = ["{home}/.local/bin/addon-bridge", "--state", "{state_dir}/api/api.sock"]
cwd = "{home}/work"

[pens.homelab.listeners.addon-bridge]
target = "127.0.0.1:18222"
allow = ["@alice/laptop"]
"#,
    );

    let mut io = MockPromptIo::non_tty();
    let rep = apply_manifest_with_io_and_service_runtime(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(combined),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
        &svc_env,
        &ordered_runner,
    )
    .await
    .expect("combined apply must succeed");
    assert!(!rep.has_failure());
    assert!(
        streams_absent_during_bootstrap.load(std::sync::atomic::Ordering::SeqCst),
        "service bootstrap must have executed before pen commit/reload"
    );
    assert!(streams_path.exists(), "pen streams.json must exist after apply");
    assert!(
        load_services_ledger_optional(&fx.state_dir)
            .unwrap()
            .services
            .contains_key("addon-bridge")
    );

    // 2. Applying a pen-only manifest (omitting `[services]`) MUST leave `addon-bridge` untouched!
    let pen_only = fx.write_manifest(
        "pen_only.toml",
        r#"version = 1

[pens.homelab.shares.site]
target = "http://127.0.0.1:18080"
"#,
    );
    let untouched_runner = RecordingServiceRunner::ok();
    let rep_pen_only = apply_manifest_with_io_and_service_runtime(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(pen_only),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
        &svc_env,
        &untouched_runner,
    )
    .await
    .expect("pen-only apply must leave managed services untouched while pruning unlisted pen items");
    assert!(!rep_pen_only.has_failure());
    assert!(
        untouched_runner.calls().is_empty(),
        "omitted [services] must not invoke any service manager command"
    );
    assert!(
        load_services_ledger_optional(&fx.state_dir)
            .unwrap()
            .services
            .contains_key("addon-bridge"),
        "omitted [services] must preserve existing services.json entries"
    );

    // 3. Re-applying a manifest with identical `[services]` is a no-op!
    let rt_path = fx.write_manifest(
        "roundtrip.toml",
        r#"version = 1

[services.addon-bridge]
exec = ["{home}/.local/bin/addon-bridge", "--state", "{state_dir}/api/api.sock"]
cwd = "{home}/work"
"#,
    );
    let rt_runner = RecordingServiceRunner::ok();
    let rt_rep = apply_manifest_with_io_and_service_runtime(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(rt_path),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
        &svc_env,
        &rt_runner,
    )
    .await
    .expect("re-applying unchanged services manifest must succeed");
    assert!(!rt_rep.plan.has_any_change());
    assert!(rt_runner.calls().is_empty());

    // 4. If a service install fails, pens MUST be skipped rather than reloaded against a broken addon!
    let fail_manifest = fx.write_manifest(
        "fail_svc.toml",
        r#"version = 1

[services.addon-bridge]
exec = ["{home}/.local/bin/addon-bridge", "--changed-flag"]

[pens.homelab.shares.site2]
target = "http://127.0.0.1:18081"
"#,
    );
    let failing_runner = RecordingServiceRunner {
        calls: std::sync::Mutex::new(Vec::new()),
        fail_on_bootstrap: true,
        on_call: None,
    };
    let rep_fail = apply_manifest_with_io_and_service_runtime(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(fail_manifest),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
        &svc_env,
        &failing_runner,
    )
    .await
    .unwrap();
    assert!(rep_fail.has_failure());
    assert_eq!(rep_fail.service_outcomes[0].status, ApplyServiceStatus::Failed);
    assert_eq!(rep_fail.outcomes[0].status, ApplyPenStatus::Skipped);
    let shares_after = load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
        .unwrap()
        .unwrap();
    assert!(
        !shares_after.shares.iter().any(|s| s.slug == "site2"),
        "failed service install must prevent pen changes from being written"
    );
    let _ = addon_bin;
}

#[test]
fn d129_schema_services_literal_brace_escaping_single_pass_and_fail_closed() {
    use super::schema::{expand_service_placeholders, shorten_service_placeholders};

    #[cfg(windows)]
    let (home_base, state_base, sep) = (r"C:\opt\example-home", r"C:\opt\example-home\.hogman", "\\");
    #[cfg(not(windows))]
    let (home_base, state_base, sep) = ("/opt/example-home", "/opt/example-home/.hogman", "/");
    let home = Path::new(home_base);
    let state = Path::new(state_base);

    // 1. Single-pass `{{` / `}}` literal-brace escaping (ZERO re-scanning!).
    assert_eq!(
        expand_service_placeholders("test", "{{home}}", Some(home), state).unwrap(),
        "{home}",
        "`{{home}}` must yield literal `{{home}}`, never expanding to $HOME"
    );
    assert_eq!(
        expand_service_placeholders("test", "{{state_dir}}", Some(home), state).unwrap(),
        "{state_dir}",
        "`{{state_dir}}` must yield literal `{{state_dir}}`, never expanding to state_dir"
    );
    assert_eq!(
        expand_service_placeholders(
            "test",
            "notify {{handle}} in {{pen}}",
            Some(home),
            state
        )
        .unwrap(),
        "notify {handle} in {pen}"
    );
    assert_eq!(
        expand_service_placeholders(
            "test",
            ".[] | {{name: .name, id: .id}}",
            Some(home),
            state
        )
        .unwrap(),
        ".[] | {name: .name, id: .id}"
    );
    assert_eq!(
        expand_service_placeholders("test", "{{{home}}}", Some(home), state).unwrap(),
        format!("{{{home_base}}}")
    );
    assert_eq!(
        expand_service_placeholders(
            "test",
            "{home}/bin/hook --arg {{handle}} --state {state_dir}/api.sock",
            Some(home),
            state
        )
        .unwrap(),
        format!("{home_base}/bin/hook --arg {{handle}} --state {state_base}/api.sock")
    );

    // 2. Bare unknown `{...}`, unclosed `{`, lone `}`, and `$` MUST STILL fail closed!
    for bad in [
        "{handle}",
        "{HOME}",
        "{foo}",
        "{}",
        "{unclosed",
        "{{{",
        "}",
        "foo}bar",
        "{{}",
        "{{{handle}}}",
        "$HOME/bin/tool",
        "${USER}",
        "echo $FOO",
    ] {
        let err = expand_service_placeholders("services.penhq.exec[1]", bad, Some(home), state)
            .expect_err(&format!("input {bad:?} MUST fail closed"));
        let msg = err.to_string();
        assert!(
            msg.contains("{home}") && msg.contains("{state_dir}"),
            "expected actionable error for {bad:?}, got: {msg}"
        );
    }

    // 3. `shorten_service_placeholders` escapes `{` -> `{{` / `}` -> `}}` FIRST, then shortens
    //    `<state_dir>` and `$HOME` on strict path boundaries for lossless round-trips!
    let roundtrip_cases = [
        (
            "notify {handle} from {pen}".to_owned(),
            "notify {{handle}} from {{pen}}".to_owned(),
        ),
        (
            ".[] | {name: .name}".to_owned(),
            ".[] | {{name: .name}}".to_owned(),
        ),
        ("{home}".to_owned(), "{{home}}".to_owned()),
        ("{state_dir}".to_owned(), "{{state_dir}}".to_owned()),
        (
            format!("{home_base}{sep}scripts{sep}{{handle}}.sh"),
            format!("{{home}}{sep}scripts{sep}{{{{handle}}}}.sh"),
        ),
        (
            format!("--config={state_base}{sep}hooks{sep}{{handle}}.json"),
            format!("--config={{state_dir}}{sep}hooks{sep}{{{{handle}}}}.json"),
        ),
        ("echo }".to_owned(), "echo }}".to_owned()),
    ];
    for (unescaped, expected_exported) in roundtrip_cases {
        let exported = shorten_service_placeholders(&unescaped, Some(home), state);
        assert_eq!(exported, expected_exported, "shorten mismatch for {unescaped:?}");
        let re_expanded = expand_service_placeholders("test", &exported, Some(home), state)
            .expect("exported value must expand cleanly");
        assert_eq!(
            re_expanded, unescaped,
            "round-trip expand(shorten(x)) must equal x"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn d129_literal_braces_export_apply_roundtrip_and_yes_stderr_plan_prints_unescaped_argv() {
    use super::apply::{ApplyServiceStatus, apply_manifest_with_io_and_service_runtime};
    use crate::service::{ServiceEnv, ServicePlatform, load_services_ledger_optional};

    let root = unique_tmp_dir("hm-d129-braces-rt");
    let home_dir = root.join("home");
    let state_dir = home_dir.join(".hogman");
    let bin_dir = home_dir.join(".local/bin");
    let units_dir = root.join("LaunchAgents");
    let penhq_bin = make_test_addon_binary(&bin_dir, "penhq");
    let hogman_bin = make_test_addon_binary(&bin_dir, "hogman");
    let canon_penhq = std::fs::canonicalize(&penhq_bin).unwrap();

    let svc_env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(home_dir.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: state_dir.clone(),
        service_dir_override: Some(units_dir.clone()),
        uid: Some(501),
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: Some(hogman_bin),
    };
    let keychain = open_hot_keychain(&state_dir).unwrap();

    let manifest_path = root.join("hogman.toml");
    std::fs::write(
        &manifest_path,
        r#"version = 1

[services.penhq]
exec = [
    "{home}/.local/bin/penhq",
    "--wake-hook-cmd",
    "notify {{handle}} from {{home}}",
    "--jq",
    ".[] | {{name: .name}}",
]
"#,
    )
    .unwrap();

    // 1. Apply with `--yes`: stderr plan MUST print the actual unescaped argv that will run!
    let mut io_yes = MockPromptIo::non_tty();
    let runner1 = RecordingServiceRunner::ok();
    let rep1 = apply_manifest_with_io_and_service_runtime(
        &state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path),
            yes: true,
            ..Default::default()
        },
        &mut io_yes,
        &svc_env,
        &runner1,
    )
    .await
    .expect("apply manifest with escaped braces");
    assert!(!rep1.has_failure());
    assert_eq!(rep1.service_outcomes[0].status, ApplyServiceStatus::Applied);

    let printed_plan = io_yes
        .plans_printed
        .first()
        .expect("--yes MUST print resolved service plan to stderr");
    assert!(
        printed_plan.contains("notify {handle} from {home}")
            && printed_plan.contains(".[] | {name: .name}")
            && !printed_plan.contains("{{handle}}")
            && !printed_plan.contains("{{home}}"),
        "--yes stderr plan must print unescaped runtime argv, got:\n{printed_plan}"
    );

    let ledger = load_services_ledger_optional(&state_dir).unwrap();
    assert_eq!(
        ledger.services["penhq"].exec,
        vec![
            canon_penhq.display().to_string(),
            "--wake-hook-cmd".to_owned(),
            "notify {handle} from {home}".to_owned(),
            "--jq".to_owned(),
            ".[] | {name: .name}".to_owned(),
        ]
    );

    // 2. Re-applying the manifest with escaped braces is a no-op with ZERO changes!
    let runner2 = RecordingServiceRunner::ok();
    let mut io2 = MockPromptIo::non_tty();
    let rep2 = apply_manifest_with_io_and_service_runtime(
        &state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(root.join("hogman.toml")),
            yes: true,
            ..Default::default()
        },
        &mut io2,
        &svc_env,
        &runner2,
    )
    .await
    .expect("re-applying manifest with literal braces must be idempotent");
    assert!(!rep2.plan.has_any_change());
    assert!(runner2.calls().is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn d130_listener_home_placeholder_expansion_escaping_and_shortening() {
    use super::schema::{expand_listener_placeholders, shorten_listener_home_placeholder};

    let home = if cfg!(windows) {
        Path::new(r"C:\opt\example-home")
    } else {
        Path::new("/opt/example-home")
    };
    let sep = std::path::MAIN_SEPARATOR;
    let home_base = home.to_str().unwrap();

    // 1. `{home}` expands cleanly; TCP/UDP loopback literals pass through unchanged.
    assert_eq!(
        expand_listener_placeholders(
            "pens.p.listeners.ssh.target",
            "{home}/.hogman-ssh/run/hogman-ssh.sock",
            Some(home),
        )
        .unwrap(),
        format!("{home_base}/.hogman-ssh/run/hogman-ssh.sock")
    );
    assert_eq!(
        expand_listener_placeholders("pens.p.listeners.web.target", "127.0.0.1:8080", Some(home))
            .unwrap(),
        "127.0.0.1:8080"
    );
    assert_eq!(
        expand_listener_placeholders("pens.p.listeners.web.target", "[::1]:8080", Some(home))
            .unwrap(),
        "[::1]:8080"
    );

    // 2. Single-pass `{{` / `}}` literal-brace escaping (zero re-scanning!).
    assert_eq!(
        expand_listener_placeholders("test", "{{home}}/run.sock", Some(home)).unwrap(),
        "{home}/run.sock"
    );
    assert_eq!(
        expand_listener_placeholders("test", "{home}/dir-{{1}}/app.sock", Some(home)).unwrap(),
        format!("{home_base}/dir-{{1}}/app.sock")
    );

    // 3. Rejects `{state_dir}`, unknown `{...}`, unclosed `{`, stray `}`, `$`, and unset HOME.
    for bad in [
        "{state_dir}/api.sock",
        "{HOME}/run/app.sock",
        "{foo}/app.sock",
        "{}/app.sock",
        "{home/app.sock",
        "dir}/app.sock",
        "$HOME/run/app.sock",
        "${HOME}/run/app.sock",
        "127.0.0.1:$PORT",
    ] {
        assert!(
            expand_listener_placeholders("pens.p.listeners.ssh.target", bad, Some(home)).is_err(),
            "listener placeholder expander must reject {bad:?}"
        );
    }
    assert!(
        expand_listener_placeholders("test", "{home}/app.sock", None).is_err(),
        "unset HOME must fail closed when expanding {{home}}"
    );

    // 4. Shortening escapes literal `{`/`}` FIRST, then shortens `$HOME` on strict path boundary.
    let inside_home = format!("{home_base}{sep}.hogman-ssh{sep}run{sep}peer_identity.key");
    let shortened = shorten_listener_home_placeholder(&inside_home, Some(home));
    assert_eq!(shortened, format!("{{home}}{sep}.hogman-ssh{sep}run{sep}peer_identity.key"));
    assert_eq!(
        expand_listener_placeholders("test", &shortened, Some(home)).unwrap(),
        inside_home
    );

    let sibling_dir = format!("{home_base}2{sep}app.sock");
    assert_eq!(
        shorten_listener_home_placeholder(&sibling_dir, Some(home)),
        sibling_dir,
        "sibling prefix without path separator must NOT be shortened"
    );

    let braced_path = format!("{home_base}{sep}{{tag}}{sep}app.sock");
    let braced_short = shorten_listener_home_placeholder(&braced_path, Some(home));
    assert_eq!(braced_short, format!("{{home}}{sep}{{{{tag}}}}{sep}app.sock"));
    assert_eq!(
        expand_listener_placeholders("test", &braced_short, Some(home)).unwrap(),
        braced_path
    );
}

#[test]
fn d130_windows_platform_constraints_reject_peer_identity_key_and_home_unix_target() {
    let manifest_key = parse_manifest_bytes(
        br#"version = 1

[pens.lab.listeners.home-server]
target = "{home}/.hogman-ssh/run/hogman-ssh.sock"
peer_identity_key = "{home}/.hogman-ssh/run/peer_identity.key"
allow = "all"
"#,
    )
    .expect("parse manifest with peer_identity_key");

    let err = validate_platform_constraints(&manifest_key, &["lab".to_owned()], true)
        .expect_err("Windows must reject peer_identity_key fail-closed");
    assert!(
        err.to_string()
            .contains("Unix-socket peer_identity_key is not supported on Windows"),
        "unexpected Windows error: {err}"
    );

    // Unix target using `{home}/...` (without peer_identity_key) is also rejected on Windows.
    let manifest_home_uds = parse_manifest_bytes(
        br#"version = 1

[pens.lab.listeners.raw-uds]
target = "{home}/.addon/run/app.sock"
allow = "all"
"#,
    )
    .unwrap();
    let err2 = validate_platform_constraints(&manifest_home_uds, &["lab".to_owned()], true)
        .expect_err("Windows must reject {home} Unix-socket target");
    assert!(
        err2.to_string().contains("Unix-socket target is not supported on Windows"),
        "unexpected Windows error: {err2}"
    );

    // Both pass platform gate on Unix (`is_windows = false`).
    assert!(validate_platform_constraints(&manifest_key, &["lab".to_owned()], false).is_ok());
    assert!(validate_platform_constraints(&manifest_home_uds, &["lab".to_owned()], false).is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn d130_manifest_peer_identity_key_apply_export_roundtrip_and_validation_matrix() {
    use std::os::unix::fs::PermissionsExt;

    use super::apply::apply_manifest_with_io_and_service_runtime;
    use crate::service::{ServiceEnv, ServicePlatform};

    let mut fx = ManifestFixture::start().await;
    fx.add_pen("my-pen", true).await;
    let gid = fx.pens["my-pen"].group_id;

    let home_dir = fx.root.join("home");
    let run_dir = home_dir.join(".hogman-ssh").join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::set_permissions(&home_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(
        home_dir.join(".hogman-ssh"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let canon_home = std::fs::canonicalize(&home_dir).unwrap();

    let svc_env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(home_dir.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: fx.state_dir.clone(),
        service_dir_override: Some(fx.root.join("LaunchAgents")),
        uid: Some(501),
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: None,
    };
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();
    let runner = RecordingServiceRunner::ok();

    // 1. Apply manifest with `{home}` Unix target + `{home}` `peer_identity_key` + `allow = "all"`
    //    while key file does NOT exist yet -> succeeds with ZERO elevations (no interactive prompt)!
    let manifest_path = fx.root.join("hogman.toml");
    std::fs::write(
        &manifest_path,
        r#"version = 1

[pens.my-pen.listeners.home-server]
target = "{home}/.hogman-ssh/run/hogman-ssh.sock"
peer_identity_key = "{home}/.hogman-ssh/run/peer_identity.key"
allow = "all"
direct_only = false
"#,
    )
    .unwrap();

    let mut io = MockPromptIo::non_tty();
    let report = apply_manifest_with_io_and_service_runtime(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(manifest_path),
            yes: true,
            offline: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
        &svc_env,
        &runner,
    )
    .await
    .expect("apply peer_identity_key manifest with absent key file must succeed");
    assert!(!report.has_failure());
    assert!(
        report.plan.all_elevations().is_empty(),
        "UDS peer_identity_key + allow=\"all\" must require ZERO elevations/prompts"
    );
    assert!(
        report.plan_text.contains("peer_identity_key="),
        "apply plan must display peer_identity_key, got:\n{}",
        report.plan_text
    );

    let streams_path = default_streams_file_path(&fx.state_dir, &gid);
    let saved = LocalStreamsFile::load_from_file(&streams_path).unwrap();
    assert_eq!(saved.streams.len(), 1);
    let expected_sock = format!("{}/.hogman-ssh/run/hogman-ssh.sock", canon_home.display());
    let expected_key = format!("{}/.hogman-ssh/run/peer_identity.key", canon_home.display());
    assert_eq!(saved.streams[0].target_unix.as_deref(), Some(expected_sock.as_str()));
    assert_eq!(
        saved.streams[0].peer_identity_key.as_deref(),
        Some(expected_key.as_str())
    );
    assert_eq!(saved.streams[0].allowed_peers, LocalAllowedPeers::All);
    assert!(!saved.streams[0].direct_only);

    // 2. Re-applying the manifest produces ZERO changes (idempotent)!
    let mut io2 = MockPromptIo::non_tty();
    let rep2 = apply_manifest_with_io_and_service_runtime(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(fx.root.join("hogman.toml")),
            yes: true,
            offline: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io2,
        &svc_env,
        &runner,
    )
    .await
    .expect("re-applying peer_identity_key manifest must be idempotent");
    assert!(!rep2.plan.has_any_change());

    // 4. Negative manifest matrix: TCP target, UDP proto, http_identity=true, {state_dir},
    //    and literal state_dir key path MUST ALL be rejected fail-closed!
    let bad_dir = fx.root.join("bad-perms");
    std::fs::create_dir_all(&bad_dir).unwrap();
    std::fs::set_permissions(&bad_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    let bad_manifests = [
        (
            "tcp loopback with peer_identity_key",
            r#"version = 1
[pens.my-pen.listeners.bad-tcp]
target = "127.0.0.1:18022"
peer_identity_key = "{home}/.hogman-ssh/run/peer_identity.key"
allow = "all"
"#
            .to_owned(),
        ),
        (
            "udp proto with peer_identity_key",
            r#"version = 1
[pens.my-pen.listeners.bad-udp]
target = "{home}/.hogman-ssh/run/hogman-ssh.sock"
proto = "udp"
peer_identity_key = "{home}/.hogman-ssh/run/peer_identity.key"
allow = "all"
"#
            .to_owned(),
        ),
        (
            "http_identity=true with peer_identity_key",
            format!(
                r#"version = 1
[pens.my-pen.listeners.bad-http]
target = "{{home}}/.hogman-ssh/run/hogman-ssh.sock"
http_identity = true
peer_identity_key = "{{home}}/.hogman-ssh/run/peer_identity.key"
allow = ["{}"]
"#,
                fx.pens["my-pen"].peer_alice_pk.to_hex()
            ),
        ),
        (
            "{state_dir} placeholder in listener",
            r#"version = 1
[pens.my-pen.listeners.bad-state-tok]
target = "{home}/.hogman-ssh/run/hogman-ssh.sock"
peer_identity_key = "{state_dir}/peer_identity.key"
allow = "all"
"#
            .to_owned(),
        ),
        (
            "literal state_dir key path",
            format!(
                r#"version = 1
[pens.my-pen.listeners.bad-state-path]
target = "{{home}}/.hogman-ssh/run/hogman-ssh.sock"
peer_identity_key = "{}/peer_identity.key"
allow = "all"
"#,
                fx.state_dir.display()
            ),
        ),
        (
            "non-0700 parent dir",
            format!(
                r#"version = 1
[pens.my-pen.listeners.bad-parent]
target = "{{home}}/.hogman-ssh/run/hogman-ssh.sock"
peer_identity_key = "{}/peer_identity.key"
allow = "all"
"#,
                bad_dir.display()
            ),
        ),
    ];

    for (idx, (label, toml_src)) in bad_manifests.iter().enumerate() {
        let p = fx.root.join(format!("bad-{idx}.toml"));
        std::fs::write(&p, toml_src).unwrap();
        let mut io_bad = MockPromptIo::non_tty();
        let res = apply_manifest_with_io_and_service_runtime(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(p),
                dry_run: true,
                offline: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io_bad,
            &svc_env,
            &runner,
        )
        .await;
        assert!(res.is_err(), "manifest case {label:?} MUST be rejected fail-closed");
    }

    let _ = std::fs::remove_dir_all(&fx.root);
}

#[tokio::test]
async fn d131_browser_exit_manifest_validation_apply_plan_toggle_export_roundtrip() {
    use hogman_dag::{HostShareEntry, HostShareKind, StreamProto};

    use super::validate::{PlanDiffOp, format_apply_plan};
    use crate::daemon::{LocalConnectsFile, default_connects_file_path};

    let mut fx = ManifestFixture::start().await;
    fx.add_pen("home-pen", true).await;
    let pen_gid = fx.pens["home-pen"].group_id;
    let host_pk = fx.pens["home-pen"].peer_alice_pk;

    // Seed remote host `peer_alice_pk` with:
    // - `home-exit`: valid raw TCP listener
    // - `udp-svc`: UDP listener (forbidden for browser_exit)
    // - `tcpudp-svc`: TCP+UDP listener (forbidden for browser_exit)
    // - `http-id-svc`: TCP listener with http_identity = true (forbidden for browser_exit)
    {
        let mut store = ClientStore::open(fx.state_dir.clone()).unwrap();
        let mut rec = store.get_pen(&pen_gid).unwrap().clone();
        rec.cached_host_shares.insert(
            host_pk,
            vec![
                HostShareEntry {
                    slug: "home-exit".to_owned(),
                    kind: HostShareKind::Stream,
                    display_name: None,
                    stream_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: true,
                },
                HostShareEntry {
                    slug: "udp-svc".to_owned(),
                    kind: HostShareKind::Stream,
                    display_name: None,
                    stream_proto: Some(StreamProto::Udp),
                    default_port: Some(2456),
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "tcpudp-svc".to_owned(),
                    kind: HostShareKind::Stream,
                    display_name: None,
                    stream_proto: Some(StreamProto::TcpUdp),
                    default_port: Some(25565),
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "http-id-svc".to_owned(),
                    kind: HostShareKind::Stream,
                    display_name: None,
                    stream_proto: None,
                    default_port: None,
                    stream_http_identity: true,
                    stream_allow_relay: false,
                },
            ],
        );
        rec.host_shares_pins
            .insert(host_pk, (rec.gmk_epoch, 1));
        store.upsert_pen(rec).unwrap();
    }

    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    // 1. Apply valid browser_exit = true connect + plain connect; verify plan renders [browser_exit]
    //    and connects.json persists browser_exit accurately.
    let m1 = fx.write_manifest(
        "m1.toml",
        r#"version = 1

[pens.home-pen.connects.home-exit]
service = "home-exit"
bind = "127.0.0.1:1080"
browser_exit = true

[pens.home-pen.connects.plain-conn]
service = "home-exit"
bind = "127.0.0.1:1081"
"#,
    );
    let mut io = MockPromptIo::non_tty();
    let rep1 = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(m1),
            yes: true,
            offline: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io,
    )
    .await
    .expect("valid browser_exit manifest must apply");
    assert!(!rep1.has_failure());
    let rendered_plan = format_apply_plan(&rep1.plan);
    assert!(
        rendered_plan.contains("[browser_exit]"),
        "apply plan must render [browser_exit] marker, got:\n{rendered_plan}"
    );
    let connects_path = default_connects_file_path(&fx.state_dir, &pen_gid);
    let saved = LocalConnectsFile::load_from_file(&connects_path).unwrap();
    assert_eq!(saved.connects.len(), 2);
    assert!(
        saved
            .connects
            .iter()
            .find(|c| c.name == "home-exit")
            .unwrap()
            .browser_exit
    );
    assert!(
        !saved
            .connects
            .iter()
            .find(|c| c.name == "plain-conn")
            .unwrap()
            .browser_exit
    );

    // 2. Re-applying the same manifest is idempotent (zero diffs).
    let mut io_rt = MockPromptIo::non_tty();
    let rep_rt = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(fx.root.join("m1.toml")),
            yes: true,
            offline: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io_rt,
    )
    .await
    .expect("re-applying browser_exit manifest succeeds");
    assert!(!rep_rt.plan.has_any_change());

    // 3. Toggling browser_exit true -> false MUST be detected as connects_changed = true (Update).
    let m_off = fx.write_manifest(
        "m_off.toml",
        r#"version = 1

[pens.home-pen.connects.home-exit]
service = "home-exit"
bind = "127.0.0.1:1080"
browser_exit = false
"#,
    );
    let mut io_off = MockPromptIo::non_tty();
    let rep_off = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(m_off),
            dry_run: true,
            offline: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut io_off,
    )
    .await
    .expect("toggle off dry-run succeeds");
    assert!(rep_off.plan.pens[0].connects_changed);
    assert!(
        rep_off.plan.pens[0]
            .diff_items
            .iter()
            .any(|d| d.name == "home-exit" && d.op == PlanDiffOp::Update)
    );

    // 4. Negative matrix: IPv6 [::1], Unix socket, port < 1024, UDP, TCP+UDP, and http_identity MUST FAIL CLOSED!
    let bad_cases = [
        (
            "ipv6 loopback [::1]",
            r#"version = 1
[pens.home-pen.connects.bad-exit]
service = "home-exit"
bind = "[::1]:1080"
browser_exit = true
"#,
        ),
        (
            "unix socket bind",
            r#"version = 1
[pens.home-pen.connects.bad-exit]
service = "home-exit"
bind = "/tmp/bad-exit.sock"
browser_exit = true
"#,
        ),
        (
            "privileged port < 1024",
            r#"version = 1
[pens.home-pen.connects.bad-exit]
service = "home-exit"
bind = "127.0.0.1:80"
browser_exit = true
"#,
        ),
        (
            "udp target listener",
            r#"version = 1
[pens.home-pen.connects.bad-exit]
service = "udp-svc"
bind = "127.0.0.1:1082"
browser_exit = true
"#,
        ),
        (
            "tcp_udp target listener",
            r#"version = 1
[pens.home-pen.connects.bad-exit]
service = "tcpudp-svc"
bind = "127.0.0.1:1083"
browser_exit = true
"#,
        ),
        (
            "http_identity target listener",
            r#"version = 1
[pens.home-pen.connects.bad-exit]
service = "http-id-svc"
bind = "127.0.0.1:1084"
browser_exit = true
"#,
        ),
    ];

    for (idx, (label, toml_src)) in bad_cases.iter().enumerate() {
        let p = fx.write_manifest(&format!("bad-exit-{idx}.toml"), toml_src);
        let mut io_bad = MockPromptIo::non_tty();
        let res = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(p),
                dry_run: true,
                offline: true,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io_bad,
        )
        .await;
        assert!(
            res.is_err(),
            "browser_exit negative case {label:?} MUST fail closed"
        );
    }
}

// ===========================================================================
// T-65: Prune-by-default for declared pens & safe confirmation gates
// ===========================================================================

#[tokio::test]
async fn t65_apply_prunes_declared_pen_by_default_and_leaves_undeclared_pen_untouched() {
    use super::validate::PlanDiffOp;
    use crate::daemon::{LocalConnectsFile, default_connects_file_path};

    let mut fx = ManifestFixture::start().await;
    let home_gid = fx.add_pen("homelab", true).await.group_id;
    let work_gid = fx.add_pen("work", true).await.group_id;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    // 1. Seed BOTH pens (`homelab` and `work`) with shares, listeners, and connects.
    let seed_path = fx.write_manifest(
        "seed_two_pens.toml",
        r#"version = 1

[pens.homelab.shares.keep-web]
target = "http://127.0.0.1:8081"

[pens.homelab.shares.drop-web]
target = "http://127.0.0.1:8082"

[pens.homelab.listeners.keep-svc]
target = "127.0.0.1:18081"
allow = ["@alice/laptop"]

[pens.homelab.listeners.drop-svc]
target = "127.0.0.1:18082"
allow = ["@alice/laptop"]

[pens.homelab.connects.keep-conn]
service = "pgdb"
peer = "@alice/laptop"
bind = "127.0.0.1:15431"

[pens.homelab.connects.drop-conn]
service = "redis"
peer = "@alice/laptop"
bind = "127.0.0.1:15432"

[pens.work.shares.work-web]
target = "http://127.0.0.1:8091"

[pens.work.listeners.work-svc]
target = "127.0.0.1:18091"
allow = ["@alice/laptop"]

[pens.work.connects.work-conn]
service = "api"
peer = "@alice/laptop"
bind = "127.0.0.1:15433"
"#,
    );

    // Seed both pens non-interactively with `--yes` (every non-empty plan requires confirmation
    // on TTY or `--yes` in non-TTY).
    let mut non_tty = MockPromptIo::non_tty();
    let seed_rep = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(seed_path),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut non_tty,
    )
    .await
    .expect("non-TTY initial seed with --yes must succeed");
    assert!(!seed_rep.has_failure());
    assert!(non_tty.prompts.is_empty());

    // 2. Declare ONLY `homelab` omitting `drop-web`, `drop-svc`, and `drop-conn`; omit `work` completely!
    let prune_home_path = fx.write_manifest(
        "prune_homelab_only.toml",
        r#"version = 1

[pens.homelab.shares.keep-web]
target = "http://127.0.0.1:8081"

[pens.homelab.listeners.keep-svc]
target = "127.0.0.1:18081"
allow = ["@alice/laptop"]

[pens.homelab.connects.keep-conn]
service = "pgdb"
peer = "@alice/laptop"
bind = "127.0.0.1:15431"
"#,
    );

    // 2a. `--dry-run` (plain & JSON) previews `- remove` without prompting or mutating!
    let mut tty_no = MockPromptIo::tty(false);
    let dry_rep = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(prune_home_path.clone()),
            dry_run: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut tty_no,
    )
    .await
    .expect("dry-run preview with removals must succeed without prompting");
    assert!(dry_rep.dry_run);
    assert!(!dry_rep.declined);
    assert!(tty_no.prompts.is_empty(), "dry-run must NEVER prompt");
    assert_eq!(dry_rep.plan.removal_count(), 3);
    assert!(
        dry_rep.plan_text.contains("- share drop-web")
            && dry_rep.plan_text.contains("- listener drop-svc")
            && dry_rep.plan_text.contains("- connect drop-conn"),
        "dry-run plan must render `- remove` lines:\n{}",
        dry_rep.plan_text
    );
    assert!(
        !dry_rep.plan_text.contains("Pen: work"),
        "undeclared pen `work` must not appear in apply plan:\n{}",
        dry_rep.plan_text
    );
    let dry_json = serde_json::to_value(dry_rep.to_json_output()).unwrap();
    assert_eq!(dry_json["status"], "dry_run");
    assert!(dry_json.get("prune").is_none());
    assert_eq!(dry_json["pens"].as_array().unwrap().len(), 1);
    assert_eq!(dry_json["pens"][0]["pen"], "homelab");
    assert!(
        dry_json["pens"][0]["shares"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "drop-web" && s["action"] == "remove")
    );
    assert!(
        dry_json["pens"][0]["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "drop-svc" && s["action"] == "remove")
    );
    assert!(
        dry_json["pens"][0]["connects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "drop-conn" && s["action"] == "remove")
    );

    // Dry-run wrote ZERO mutations.
    assert_eq!(
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &home_gid))
            .unwrap()
            .unwrap()
            .shares
            .len(),
        2
    );

    // 2b. Apply with `--yes`: prunes omitted items in `homelab` ONLY; leaves `work` 100% untouched!
    let applied = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(prune_home_path),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut non_tty,
    )
    .await
    .expect("apply with --yes must prune declared pen");
    assert!(!applied.has_failure());
    assert_eq!(applied.outcomes.len(), 1);
    assert_eq!(applied.outcomes[0].pen_slug, "homelab");
    assert_eq!(applied.outcomes[0].status, ApplyPenStatus::Applied);
    assert_eq!(applied.outcomes[0].published_seq, Some(2));
    assert!(
        applied.plan.pens[0]
            .diff_items
            .iter()
            .any(|d| d.name == "drop-web" && d.op == PlanDiffOp::Remove)
    );

    let home_shares =
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &home_gid))
            .unwrap()
            .unwrap();
    let home_streams =
        LocalStreamsFile::load_from_file(&default_streams_file_path(&fx.state_dir, &home_gid))
            .unwrap();
    let home_connects =
        LocalConnectsFile::load_from_file(&default_connects_file_path(&fx.state_dir, &home_gid))
            .unwrap();
    assert_eq!(home_shares.shares.len(), 1);
    assert_eq!(home_shares.shares[0].slug, "keep-web");
    assert_eq!(home_streams.streams.len(), 1);
    assert_eq!(home_streams.streams[0].service, "keep-svc");
    assert_eq!(home_connects.connects.len(), 1);
    assert_eq!(home_connects.connects[0].name, "keep-conn");

    // Undeclared pen `work` MUST remain 100% untouched!
    let work_shares =
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &work_gid))
            .unwrap()
            .unwrap();
    let work_streams =
        LocalStreamsFile::load_from_file(&default_streams_file_path(&fx.state_dir, &work_gid))
            .unwrap();
    let work_connects =
        LocalConnectsFile::load_from_file(&default_connects_file_path(&fx.state_dir, &work_gid))
            .unwrap();
    assert_eq!(work_shares.shares.len(), 1);
    assert_eq!(work_shares.shares[0].slug, "work-web");
    assert_eq!(work_streams.streams.len(), 1);
    assert_eq!(work_streams.streams[0].service, "work-svc");
    assert_eq!(work_connects.connects.len(), 1);
    assert_eq!(work_connects.connects[0].name, "work-conn");
    let store = ClientStore::open_readonly(fx.state_dir.clone()).unwrap();
    assert_eq!(
        store.get_pen(&work_gid).unwrap().local_host_shares_seq,
        1,
        "undeclared pen `work` seq must not advance"
    );
}

#[tokio::test]
async fn t65_apply_interactive_tty_confirm_declines_on_n_enter_eof_and_applies_on_y() {
    // 1. Unit-check `[y/N]` answer parser directly (default N on empty/EOF/invalid).
    for accepted in ["y", "Y", "yes", "YES", "Yes", " y \r\n", "  yes\n"] {
        assert!(
            parse_confirm_answer(accepted),
            "expected {accepted:?} to confirm"
        );
    }
    for declined in ["", "\n", "\r\n", "   ", "n", "N", "no", "NO", "yep", "true", "1"] {
        assert!(
            !parse_confirm_answer(declined),
            "expected {declined:?} to decline (default N)"
        );
    }

    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    // Seed two shares on `homelab` via interactive TTY with explicit confirmation `y\n`.
    let seed_path = fx.write_manifest(
        "seed.toml",
        r#"version = 1

[pens.homelab.shares.alpha]
target = "http://127.0.0.1:8081"

[pens.homelab.shares.beta]
target = "http://127.0.0.1:8082"
"#,
    );
    let mut tty_add = MockPromptIo::tty_with_input(Some("y\n"));
    let seed_rep = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(seed_path),
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut tty_add,
    )
    .await
    .expect("additive TTY apply must succeed after confirmation");
    assert!(!seed_rep.has_failure());
    assert!(!seed_rep.declined);
    assert_eq!(
        tty_add.prompts.len(),
        1,
        "every non-empty TTY apply (including additions-only) must confirm interactively"
    );
    assert_eq!(tty_add.prompts[0], "Apply these changes? [y/N] ");

    // Prepare manifest removing `beta`.
    let prune_path = fx.write_manifest(
        "prune_beta.toml",
        r#"version = 1

[pens.homelab.shares.alpha]
target = "http://127.0.0.1:8081"
"#,
    );

    // 2. Interactive TTY decline via `n`, Enter (`\n`), EOF (`None`), and `no` MUST abort cleanly
    //    with ZERO disk or registry mutations!
    for (label, input) in [
        ("n", Some("n\n")),
        ("Enter", Some("\n")),
        ("EOF", None),
        ("no", Some("no\n")),
    ] {
        let mut tty_decline = MockPromptIo::tty_with_input(input);
        let rep = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(prune_path.clone()),
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut tty_decline,
        )
        .await
        .expect("interactive decline must return Ok(declined=true)");
        assert!(rep.declined, "case {label}: expected declined=true");
        assert!(rep.plan_printed, "case {label}: plan must be printed before prompt");
        assert!(rep.outcomes.is_empty(), "case {label}: declined apply must have no outcomes");
        assert_eq!(tty_decline.prompts.len(), 1, "case {label}: expected single [y/N] prompt");
        assert!(
            tty_decline.prompts[0].contains("remove 1 item(s)")
                && tty_decline.prompts[0].contains("[y/N]"),
            "case {label}: prompt must include removal count and default [y/N], got: {:?}",
            tty_decline.prompts[0]
        );
        assert!(
            tty_decline.plans_printed[0].contains("- share beta"),
            "case {label}: printed plan must show `- share beta`:\n{}",
            tty_decline.plans_printed[0]
        );

        let shares =
            load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
                .unwrap()
                .unwrap();
        assert_eq!(shares.shares.len(), 2, "case {label}: decline must NOT mutate shares.json");
        let store = ClientStore::open_readonly(fx.state_dir.clone()).unwrap();
        assert_eq!(
            store.get_pen(&gid).unwrap().local_host_shares_seq,
            1,
            "case {label}: decline must NOT publish to registry"
        );
    }

    // 3. Interactive TTY accept (`y\n`) applies and removes `beta` cleanly!
    let mut tty_yes = MockPromptIo::tty_with_input(Some("y\n"));
    let rep_ok = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(prune_path),
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut tty_yes,
    )
    .await
    .expect("interactive y must apply removal");
    assert!(!rep_ok.declined);
    assert!(!rep_ok.has_failure());
    assert!(rep_ok.plan_printed);
    assert_eq!(tty_yes.prompts.len(), 1);
    assert_eq!(rep_ok.outcomes[0].status, ApplyPenStatus::Applied);
    assert_eq!(rep_ok.outcomes[0].published_seq, Some(2));

    let shares_after =
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap();
    assert_eq!(shares_after.shares.len(), 1);
    assert_eq!(shares_after.shares[0].slug, "alpha");
}

#[tokio::test]
async fn t65_apply_non_tty_piped_stdout_and_json_fail_closed_on_removals_and_preserve_elevation_gate()
{
    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    // Seed two shares (`--yes` required in piped-stdout mode for every non-empty plan).
    let seed_path = fx.write_manifest(
        "seed.toml",
        r#"version = 1

[pens.homelab.shares.alpha]
target = "http://127.0.0.1:8081"

[pens.homelab.shares.beta]
target = "http://127.0.0.1:8082"
"#,
    );
    let mut piped_add = MockPromptIo::piped_stdout(false);
    let seed_rep = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(seed_path),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut piped_add,
    )
    .await
    .expect("additive apply on piped stdout must succeed with --yes");
    assert!(!seed_rep.has_failure());
    assert!(piped_add.prompts.is_empty());

    // Removal plan (drops `beta`).
    let remove_only_path = fx.write_manifest(
        "remove_beta.toml",
        r#"version = 1

[pens.homelab.shares.alpha]
target = "http://127.0.0.1:8081"
"#,
    );

    // 1. Non-TTY (`stdin=false, stdout=false`), piped-stdout (`stdin=true, stdout=false`), AND
    //    `--json` on TTY (`stdin=true, stdout=true, json=true`) ALL fail closed without `--yes`!
    let mut non_tty = MockPromptIo::non_tty();
    let err_non_tty = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(remove_only_path.clone()),
            yes: false,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut non_tty,
    )
    .await
    .expect_err("non-TTY removal plan must fail closed without --yes");
    assert!(err_non_tty.to_string().contains("--yes"), "got: {err_non_tty}");
    assert!(non_tty.prompts.is_empty());

    let mut piped = MockPromptIo::piped_stdout(true);
    let err_piped = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(remove_only_path.clone()),
            yes: false,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut piped,
    )
    .await
    .expect_err("piped-stdout (stdin=TTY, stdout=pipe) removal plan must fail closed without --yes");
    assert!(err_piped.to_string().contains("--yes"), "got: {err_piped}");
    assert!(piped.prompts.is_empty(), "piped stdout must NEVER attempt interactive prompt");

    let mut tty_json = MockPromptIo::tty(true);
    let err_json = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(remove_only_path.clone()),
            yes: false,
            json: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut tty_json,
    )
    .await
    .expect_err("--json removal plan on TTY must fail closed without --yes");
    assert!(err_json.to_string().contains("--yes"), "got: {err_json}");
    assert!(tty_json.prompts.is_empty(), "--json must NEVER attempt interactive prompt");

    // Verify ZERO mutations occurred across all three fail-closed checks.
    assert_eq!(
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap()
            .shares
            .len(),
        2
    );

    // 2. Removal plan + widened elevation (`sensitive_port`): `--yes` ALONE must STILL fail closed
    //    (NEVER bypasses `--allow-unsafe`) across non-TTY, piped-stdout, AND `--json`!
    let remove_plus_elev_path = fx.write_manifest(
        "remove_plus_elev.toml",
        r#"version = 1

[pens.homelab.shares.alpha]
target = "http://127.0.0.1:8081"

[pens.homelab.listeners.ssh]
target = "127.0.0.1:22"
allow = ["@alice/laptop"]
"#,
    );

    for (label, mut io, json_flag) in [
        ("non-tty", MockPromptIo::non_tty(), false),
        ("piped-stdout", MockPromptIo::piped_stdout(true), false),
        ("json-on-tty", MockPromptIo::tty(true), true),
    ] {
        let err = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(remove_plus_elev_path.clone()),
                yes: true,
                allow_unsafe: false,
                json: json_flag,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .expect_err(&format!(
            "{label}: --yes MUST NEVER bypass --allow-unsafe widened elevation gate"
        ));
        assert!(
            err.to_string().contains("--allow-unsafe"),
            "{label}: expected --allow-unsafe error, got: {err}"
        );
        assert!(io.prompts.is_empty());
    }

    // Also verify `--allow-unsafe` ALONE without `--yes` fails closed in non-interactive mode.
    let err_no_yes_with_unsafe = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(remove_plus_elev_path.clone()),
            yes: false,
            allow_unsafe: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut MockPromptIo::piped_stdout(true),
    )
    .await
    .expect_err("piped-stdout elevation + removal must still require --yes alongside --allow-unsafe");
    assert!(err_no_yes_with_unsafe.to_string().contains("--yes"));

    // 3. Removal-only plan WITH `--yes` succeeds on piped-stdout!
    let mut piped_yes = MockPromptIo::piped_stdout(false);
    let ok_piped = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(remove_only_path),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut piped_yes,
    )
    .await
    .expect("piped-stdout removal plan must succeed with --yes");
    assert!(!ok_piped.has_failure());
    assert!(piped_yes.prompts.is_empty());
    assert_eq!(ok_piped.outcomes[0].status, ApplyPenStatus::Applied);
    let shares_after_rm =
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap();
    assert_eq!(shares_after_rm.shares.len(), 1);
    assert_eq!(shares_after_rm.shares[0].slug, "alpha");

    // 4. Combined elevation + removal succeeds non-interactively ONLY when BOTH `--yes` and `--allow-unsafe` are passed.
    let ok_elev = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(remove_plus_elev_path),
            yes: true,
            allow_unsafe: true,
            json: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut MockPromptIo::tty(false),
    )
    .await
    .expect("--yes --allow-unsafe must succeed in --json mode");
    assert!(!ok_elev.has_failure());
    assert_eq!(ok_elev.outcomes[0].status, ApplyPenStatus::Applied);
}

#[tokio::test]
async fn t65_apply_additions_only_requires_confirm_on_tty_and_yes_non_interactive() {
    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    // Purely additive plan (0 removals, 0 services, 0 elevations) — protects against running
    // `hogman apply` in an untrusted cloned directory containing `./hogman.toml`.
    let add_path = fx.write_manifest(
        "add_only.toml",
        r#"version = 1

[pens.homelab.shares.docs]
target = "http://127.0.0.1:8081"
"#,
    );

    // 1. Non-TTY, piped-stdout, and `--json` on TTY ALL fail closed without `--yes`.
    for (label, mut io, json_flag) in [
        ("non-tty", MockPromptIo::non_tty(), false),
        ("piped-stdout", MockPromptIo::piped_stdout(true), false),
        ("json-on-tty", MockPromptIo::tty(true), true),
    ] {
        let err = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(add_path.clone()),
                yes: false,
                json: json_flag,
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut io,
        )
        .await
        .expect_err(&format!(
            "{label}: additions-only plan must fail closed without --yes"
        ));
        assert!(
            err.to_string().contains("--yes"),
            "{label}: expected --yes error, got: {err}"
        );
        assert!(io.prompts.is_empty());
    }
    assert!(
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .is_none(),
        "fail-closed non-interactive additions-only plan must leave shares.json untouched"
    );

    // 2. Interactive foreground TTY prompts `[y/N]` and aborts cleanly on Enter / EOF / `n`.
    for (label, input) in [("n", Some("n\n")), ("Enter", Some("\n")), ("EOF", None)] {
        let mut tty_no = MockPromptIo::tty_with_input(input);
        let rep = apply_manifest_with_io(
            &fx.state_dir,
            &keychain,
            &ApplyOptions {
                file: Some(add_path.clone()),
                allow_insecure_http: true,
                ..Default::default()
            },
            &mut tty_no,
        )
        .await
        .expect("interactive decline must return Ok(declined=true)");
        assert!(rep.declined, "case {label}: expected declined=true");
        assert!(rep.plan_printed);
        assert_eq!(tty_no.prompts, vec!["Apply these changes? [y/N] ".to_owned()]);
        assert!(
            load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
                .unwrap()
                .is_none(),
            "case {label}: declined additions-only apply must not write shares.json"
        );
    }

    // 3. Interactive foreground TTY `y` applies cleanly, and subsequent no-op apply needs ZERO prompt.
    let mut tty_yes = MockPromptIo::tty_with_input(Some("y\n"));
    let rep_ok = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(add_path.clone()),
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut tty_yes,
    )
    .await
    .expect("interactive y must apply additions-only plan");
    assert!(!rep_ok.declined);
    assert!(!rep_ok.has_failure());
    assert_eq!(tty_yes.prompts, vec!["Apply these changes? [y/N] ".to_owned()]);
    assert_eq!(
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap()
            .shares
            .len(),
        1
    );

    let mut noop_non_tty = MockPromptIo::non_tty();
    let rep_noop = apply_manifest_with_io(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(add_path),
            yes: false,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut noop_non_tty,
    )
    .await
    .expect("empty no-op plan must succeed non-interactively without --yes");
    assert!(!rep_noop.has_failure());
    assert_eq!(rep_noop.outcomes[0].status, ApplyPenStatus::Unchanged);
}

#[cfg(unix)]
#[tokio::test]
async fn t65_apply_services_omit_untouched_and_explicit_removal_requires_confirm_or_yes() {
    use super::apply::apply_manifest_with_io_and_service_runtime;
    use crate::service::{ServiceEnv, ServicePlatform, load_services_ledger_optional};

    let mut fx = ManifestFixture::start().await;
    let pen = fx.add_pen("homelab", true).await;
    let gid = pen.group_id;
    let keychain = open_hot_keychain(&fx.state_dir).unwrap();

    let home_dir = fx.root.join("home");
    let bin_dir = home_dir.join(".local/bin");
    let units_dir = fx.root.join("LaunchAgents");
    let addon_bin = make_test_addon_binary(&bin_dir, "addon-tool");
    let hogman_bin = make_test_addon_binary(&bin_dir, "hogman");

    let svc_env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(home_dir),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: fx.state_dir.clone(),
        service_dir_override: Some(units_dir),
        uid: Some(501),
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: Some(hogman_bin),
    };

    // 1. Seed one managed service + two shares on `homelab`.
    let seed_path = fx.write_manifest(
        "seed_svc_and_pen.toml",
        r#"version = 1

[services.addon-tool]
exec = ["{home}/.local/bin/addon-tool"]

[pens.homelab.shares.keep]
target = "http://127.0.0.1:8081"

[pens.homelab.shares.drop]
target = "http://127.0.0.1:8082"
"#,
    );
    let seed_runner = RecordingServiceRunner::ok();
    apply_manifest_with_io_and_service_runtime(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(seed_path),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut MockPromptIo::non_tty(),
        &svc_env,
        &seed_runner,
    )
    .await
    .expect("seed apply with service + pen must succeed");
    assert!(
        load_services_ledger_optional(&fx.state_dir)
            .unwrap()
            .services
            .contains_key("addon-tool")
    );

    // 2. Omitted `[services]` while pruning `drop` from `homelab` MUST leave `addon-tool` untouched!
    let pen_prune_omit_svc = fx.write_manifest(
        "pen_prune_omit_svc.toml",
        r#"version = 1

[pens.homelab.shares.keep]
target = "http://127.0.0.1:8081"
"#,
    );
    let omit_runner = RecordingServiceRunner::ok();
    let rep_omit = apply_manifest_with_io_and_service_runtime(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(pen_prune_omit_svc),
            yes: true,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut MockPromptIo::non_tty(),
        &svc_env,
        &omit_runner,
    )
    .await
    .expect("pen prune with omitted [services] must succeed");
    assert!(!rep_omit.has_failure());
    assert!(omit_runner.calls().is_empty(), "omitted [services] must run ZERO service commands");
    assert!(
        load_services_ledger_optional(&fx.state_dir)
            .unwrap()
            .services
            .contains_key("addon-tool"),
        "omitted [services] must leave existing managed services untouched"
    );
    assert_eq!(
        load_local_shares_file_optional(&default_shares_file_path(&fx.state_dir, &gid))
            .unwrap()
            .unwrap()
            .shares
            .len(),
        1,
        "declared pen `homelab` still pruned `drop` by default"
    );

    // 3. Explicit `services = {}` triggers removal gate: piped-stdout fails closed without `--yes`,
    //    interactive Enter declines with zero mutations, and interactive `y` removes cleanly!
    let clear_svcs = fx.write_manifest("clear_svcs.toml", "version = 1\nservices = {}\n");
    let piped_err = apply_manifest_with_io_and_service_runtime(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(clear_svcs.clone()),
            yes: false,
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut MockPromptIo::piped_stdout(true),
        &svc_env,
        &RecordingServiceRunner::ok(),
    )
    .await
    .expect_err("piped-stdout service removal must fail closed without --yes");
    assert!(piped_err.to_string().contains("--yes"));

    let decline_runner = RecordingServiceRunner::ok();
    let dec = apply_manifest_with_io_and_service_runtime(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(clear_svcs.clone()),
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut MockPromptIo::tty_with_input(Some("\n")),
        &svc_env,
        &decline_runner,
    )
    .await
    .unwrap();
    assert!(dec.declined);
    assert!(decline_runner.calls().is_empty());
    assert!(
        load_services_ledger_optional(&fx.state_dir)
            .unwrap()
            .services
            .contains_key("addon-tool")
    );

    let accept_runner = RecordingServiceRunner::ok();
    let acc = apply_manifest_with_io_and_service_runtime(
        &fx.state_dir,
        &keychain,
        &ApplyOptions {
            file: Some(clear_svcs),
            allow_insecure_http: true,
            ..Default::default()
        },
        &mut MockPromptIo::tty_with_input(Some("y\n")),
        &svc_env,
        &accept_runner,
    )
    .await
    .unwrap();
    assert!(!acc.declined && !acc.has_failure());
    assert!(!accept_runner.calls().is_empty());
    assert!(
        load_services_ledger_optional(&fx.state_dir)
            .unwrap()
            .services
            .is_empty()
    );
    let _ = addon_bin;
}
