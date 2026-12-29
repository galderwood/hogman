use std::io::Write;
use std::path::PathBuf;

use url::Url;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
    GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg,
    SignedLogEntry, UnsignedLogEntry, WrapAlg, compute_key_commit, compute_owner_ek_hash,
    encrypt_directory, sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
};

use crate::cli::DEFAULT_PEN_APEX;
use crate::ops::unix_now_secs;
use crate::state::{ClientStore, PenClientRecord};

use super::init::{
    existing_pens_summary_and_default_handle, format_existing_pens_headsup,
    format_init_created_line, format_init_ready_footer,
};
use super::recovery::run_with_recovery_phrase_guard;

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
        let dir = std::env::temp_dir().join(format!("hm-pen-test-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn build_genesis_fixture() -> (
    GeneratedRecoveryBundle,
    hogman_dag::GroupId,
    SignedLogEntry,
    AuthorityState,
    Ed25519SecretKey,
    Ed25519SecretKey,
    Gmk,
    DirectorySnapshot,
) {
    let sk_owner = Ed25519SecretKey::generate().expect("sk_owner");
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .expect("recovery bundle");
    let sk_transport = Ed25519SecretKey::generate().expect("sk_transport");
    let owner_kem = HybridKemKeyPair::generate().expect("owner_kem");
    let dev_kem = HybridKemKeyPair::generate().expect("dev_kem");
    let gmk = Gmk::generate().expect("gmk");
    let now = unix_now_secs();
    let dev_ek = dev_kem.public_key().expect("dev_ek");
    let dev_pop = sign_device_pop(&sk_transport, &group_id, &dev_ek).expect("dev_pop");
    let owner_ek_hash =
        compute_owner_ek_hash(&owner_kem.public_key().expect("owner_ek")).expect("ek_hash");
    let dev_wrap =
        wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &sk_transport.public_key()).expect("dev wrap");
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .expect("rec wrap");
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let mut dir_snap = DirectorySnapshot {
        pen_name: "testpen".to_owned(),
        pen_slug: "testpen".to_owned(),
        ..DirectorySnapshot::default()
    };
    dir_snap.members.insert(
        sk_transport.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "hostbox".to_owned(),
            member_id: None,
        },
    );
    let enc_dir = encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir_snap)
        .expect("encrypt dir");
    let freshness = sign_genesis_freshness_attestation(&rec_bundle.sk_recovery, group_id, now)
        .expect("freshness");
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
            initial_device_pubkey: sk_transport.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek,
            initial_device_pop: dev_pop,
            initial_device_is_host: true,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: freshness,
            owner_ek_hash: Some(owner_ek_hash),
        })),
    }
    .sign(&sk_owner)
    .expect("sign genesis");
    let state = AuthorityState::from_genesis(genesis.clone()).expect("authority state");
    (
        rec_bundle,
        group_id,
        genesis,
        state,
        sk_owner,
        sk_transport,
        gmk,
        dir_snap,
    )
}

#[test]
fn recovery_phrase_guard_emits_phrase_on_save_authority_log_failure() {
    for json_mode in [false, true] {
        let tmp = TestDir::new(if json_mode { "json" } else { "human" });
        let mut store = ClientStore::open(tmp.path().to_path_buf()).expect("open store");
        // Replace `<state_dir>/logs` with a regular file so `persist_pending_op` and
        // `upsert_pen` succeed while `save_pen_authority_log` deterministically fails.
        let logs_dir = tmp.path().join("logs");
        if logs_dir.is_dir() {
            std::fs::remove_dir_all(&logs_dir).expect("remove logs dir");
        }
        std::fs::write(&logs_dir, b"not-a-directory").expect("block logs dir");

        let (rec_bundle, group_id, genesis, state, sk_owner, sk_transport, gmk, dir_snap) =
            build_genesis_fixture();
        let words = rec_bundle.phrase.to_phrase_string();
        let mut phrase_printed = false;
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let registry = Url::parse("https://registry.hogman.network").unwrap();

        let res = run_with_recovery_phrase_guard(
            json_mode,
            false,
            &words,
            &mut phrase_printed,
            &mut stdout_buf,
            &mut stderr_buf,
            || {
                let pending = store.persist_pending_op(&genesis)?;
                let mut rec = PenClientRecord::new_active(
                    group_id,
                    state.genesis_hash(),
                    "testpen".to_owned(),
                    DEFAULT_PEN_APEX.to_owned(),
                    sk_transport.public_key(),
                    sk_owner.public_key(),
                    rec_bundle.pk_recovery,
                    state.owner_epoch(),
                    state.recovery_epoch(),
                    state.gmk_epoch(),
                    state.head_seq(),
                    pending.entry_hash,
                    registry,
                    Vec::new(),
                    Some(dir_snap),
                );
                rec.record_verified_authority_head(&state);
                rec.set_gmk(gmk)?;
                store.upsert_pen(rec)?;
                store.save_pen_authority_log(&state)?;
                Ok(())
            },
        );

        assert!(
            res.is_err(),
            "expected save_pen_authority_log failure (json_mode={json_mode})"
        );
        assert!(
            store
                .load_pending_op(&group_id, 1)
                .expect("load pending op")
                .is_some(),
            "pending genesis op should have been persisted before failure"
        );
        assert!(phrase_printed);

        let stdout = String::from_utf8(stdout_buf).expect("utf8 stdout");
        let stderr = String::from_utf8(stderr_buf).expect("utf8 stderr");
        let phrase_str = words.as_str();
        if json_mode {
            assert_eq!(stdout, "", "json mode must not write phrase to stdout");
            assert_eq!(
                stderr.matches(phrase_str).count(),
                1,
                "json mode failure must emit recovery phrase once on stderr:\n{stderr}"
            );
        } else {
            assert_eq!(stderr, "", "human mode must not duplicate phrase on stderr");
            assert_eq!(
                stdout.matches(phrase_str).count(),
                1,
                "human mode failure must emit recovery phrase once on stdout:\n{stdout}"
            );
        }
    }
}

#[test]
fn recovery_phrase_guard_emits_once_in_human_mode_and_defers_in_json_success() {
    let sk_owner = Ed25519SecretKey::generate().expect("sk_owner");
    let (_, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .expect("recovery bundle");
    let words = rec_bundle.phrase.to_phrase_string();

    // Human mode success: prints once before op runs.
    let mut printed = false;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    run_with_recovery_phrase_guard(
        false,
        false,
        &words,
        &mut printed,
        &mut stdout,
        &mut stderr,
        || Ok(()),
    )
    .expect("ok");
    assert!(printed);
    assert_eq!(
        String::from_utf8(stdout)
            .unwrap()
            .matches(words.as_str())
            .count(),
        1
    );
    assert!(stderr.is_empty());

    // Calling again with the same `phrase_printed` flag must not print a second time.
    let mut stdout_second = Vec::new();
    let mut stderr_second = Vec::new();
    run_with_recovery_phrase_guard(
        false,
        false,
        &words,
        &mut printed,
        &mut stdout_second,
        &mut stderr_second,
        || Ok(()),
    )
    .expect("ok");
    assert!(stdout_second.is_empty());
    assert!(stderr_second.is_empty());

    // JSON mode success: neither stdout nor stderr receives the plain-text callout.
    let mut printed_json = false;
    let mut stdout_json = Vec::new();
    let mut stderr_json = Vec::new();
    run_with_recovery_phrase_guard(
        true,
        false,
        &words,
        &mut printed_json,
        &mut stdout_json,
        &mut stderr_json,
        || Ok(()),
    )
    .expect("ok");
    assert!(!printed_json);
    assert!(stdout_json.is_empty());
    assert!(stderr_json.is_empty());
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "broken pipe",
        ))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "broken pipe",
        ))
    }
}

#[test]
fn recovery_phrase_guard_falls_back_to_stderr_and_aborts_if_both_fail() {
    let sk_owner = Ed25519SecretKey::generate().expect("sk_owner");
    let (_, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .expect("recovery bundle");
    let words = rec_bundle.phrase.to_phrase_string();

    // stdout fails -> falls back to stderr, runs op, marks phrase_printed = true.
    let mut printed_fallback = false;
    let mut stderr_buf = Vec::new();
    let mut op_ran = false;
    run_with_recovery_phrase_guard(
        false,
        true,
        &words,
        &mut printed_fallback,
        &mut FailingWriter,
        &mut stderr_buf,
        || {
            op_ran = true;
            Ok(())
        },
    )
    .expect("stderr fallback should succeed");
    assert!(printed_fallback);
    assert!(op_ran);
    let stderr = String::from_utf8(stderr_buf).unwrap();
    assert_eq!(stderr.matches(words.as_str()).count(), 1);

    // Both stdout and stderr fail -> returns Err BEFORE op runs, phrase_printed stays false.
    let mut printed_both_fail = false;
    let mut op_ran_both_fail = false;
    let err = run_with_recovery_phrase_guard(
        false,
        false,
        &words,
        &mut printed_both_fail,
        &mut FailingWriter,
        &mut FailingWriter,
        || {
            op_ran_both_fail = true;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(!printed_both_fail);
    assert!(!op_ran_both_fail);
    assert!(err.to_string().contains("broken pipe"));
}

fn seed_pen_with_handle(store: &mut ClientStore, slug: &str, handle: &str) {
    let (rec_bundle, group_id, genesis, state, sk_owner, sk_transport, gmk, mut dir_snap) =
        build_genesis_fixture();
    dir_snap.pen_name = slug.to_owned();
    dir_snap.pen_slug = slug.to_owned();
    dir_snap.members.insert(
        sk_transport.public_key(),
        MemberProfile {
            handle: handle.to_owned(),
            device_name: "hostbox".to_owned(),
            member_id: None,
        },
    );
    let registry = Url::parse("https://registry.hogman.network").unwrap();
    let mut rec = PenClientRecord::new_active(
        group_id,
        state.genesis_hash(),
        slug.to_owned(),
        DEFAULT_PEN_APEX.to_owned(),
        sk_transport.public_key(),
        sk_owner.public_key(),
        rec_bundle.pk_recovery,
        state.owner_epoch(),
        state.recovery_epoch(),
        state.gmk_epoch(),
        state.head_seq(),
        state.head_hash(),
        registry,
        Vec::new(),
        Some(dir_snap),
    );
    rec.record_verified_authority_head(&state);
    rec.set_gmk(gmk).expect("set gmk");
    store.persist_pending_op(&genesis).expect("persist genesis");
    store.upsert_pen(rec).expect("upsert pen");
}

#[test]
fn existing_pens_summary_and_default_handle_prefers_default_pen_and_os_fallback() {
    // Missing state dir gracefully falls back to OS user (or None if invalid).
    let missing = std::env::temp_dir().join("hm-pen-does-not-exist-4889");
    assert_eq!(
        existing_pens_summary_and_default_handle(&missing, None, Some("Alice")),
        (Vec::new(), Some("alice".to_owned()))
    );
    assert_eq!(
        existing_pens_summary_and_default_handle(&missing, None, Some("bad user!")),
        (Vec::new(), None)
    );
    assert_eq!(
        existing_pens_summary_and_default_handle(&missing, None, Some("owner")),
        (Vec::new(), None)
    );

    // Populated store sorts slugs and prefers `default_pen`'s local device handle.
    let tmp = TestDir::new("existing-pens");
    let mut store = ClientStore::open(tmp.path().to_path_buf()).expect("open store");
    seed_pen_with_handle(&mut store, "zebra", "zoe");
    seed_pen_with_handle(&mut store, "alpha", "alice");
    drop(store);

    let (slugs, def) =
        existing_pens_summary_and_default_handle(tmp.path(), Some("zebra"), Some("osuser"));
    assert_eq!(slugs, vec!["alpha".to_owned(), "zebra".to_owned()]);
    assert_eq!(def, Some("zoe".to_owned()));

    // Without matching `default_pen`, picks the first sorted pen's handle.
    let (slugs2, def2) =
        existing_pens_summary_and_default_handle(tmp.path(), Some("missing"), Some("osuser"));
    assert_eq!(slugs2, vec!["alpha".to_owned(), "zebra".to_owned()]);
    assert_eq!(def2, Some("alice".to_owned()));

    let headsup = format_existing_pens_headsup(&slugs);
    assert!(headsup.contains("already in 2 pens (alpha, zebra)"));
    assert!(headsup.contains("press Ctrl-C to cancel"));
}

#[test]
fn init_summary_and_ready_footer_format_cleanly() {
    let online_plain = format_init_created_line("myfarm", DEFAULT_PEN_APEX, false, false);
    assert_eq!(
        online_plain,
        format!("✓ Created pen 'myfarm' (myfarm.{DEFAULT_PEN_APEX})")
    );
    assert!(!online_plain.contains('\x1b'));

    let online_color = format_init_created_line("myfarm", DEFAULT_PEN_APEX, false, true);
    assert!(online_color.contains("✓ Created pen"));
    assert!(online_color.contains(&format!("(myfarm.{DEFAULT_PEN_APEX})")));

    let offline_plain = format_init_created_line("myfarm", DEFAULT_PEN_APEX, true, false);
    assert_eq!(offline_plain, "✓ Created pen 'myfarm' (offline)");

    let footer_host = format_init_ready_footer(true);
    assert!(footer_host.starts_with("\nReady! Next steps:\n"));
    assert!(footer_host.contains("hogman vt100"));
    assert!(footer_host.contains("hogman share <name> <target>"));
    assert!(footer_host.contains("hogman open"));

    let footer_client = format_init_ready_footer(false);
    assert!(footer_client.contains("hogman vt100"));
    assert!(!footer_client.contains("hogman share"));
    assert!(footer_client.contains("hogman open"));
}

#[test]
fn propose_default_handle_and_device_name_reuse_across_pens_and_respect_readonly_config() {
    use crate::cli::terminal::{
        persist_identity_defaults_best_effort, propose_default_device_name_with_store_and_config,
        propose_default_handle_with_store_and_config,
    };
    use crate::config::{HogmanConfig, load_config};
    use hogman_dag::DefaultDeviceNameProposal;

    let tmp = TestDir::new("identity-reuse");
    let state_dir = tmp.path().join("state");
    let mut store = ClientStore::open(state_dir.clone()).expect("open store");
    // Seed pen #1 with custom handle and non-hostname device name (`hostbox`).
    seed_pen_with_handle(&mut store, "alpha", "alice_dev");

    // Without config.json, store DirectorySnapshot provides both handle and device name!
    let empty_cfg = HogmanConfig::default();
    assert_eq!(
        propose_default_handle_with_store_and_config(Some(&store), &empty_cfg, Some("osuser")),
        Some("alice_dev".to_owned())
    );
    assert_eq!(
        propose_default_device_name_with_store_and_config(Some(&store), &empty_cfg),
        DefaultDeviceNameProposal::Valid("hostbox".to_owned())
    );

    // Config defaults take priority over store DirectorySnapshot and OS fallbacks.
    let cfg_priority = HogmanConfig {
        default_handle: Some("preferred".to_owned()),
        device_name: Some("custom-laptop".to_owned()),
        ..Default::default()
    };
    assert_eq!(
        propose_default_handle_with_store_and_config(Some(&store), &cfg_priority, Some("osuser")),
        Some("preferred".to_owned())
    );
    assert_eq!(
        propose_default_device_name_with_store_and_config(Some(&store), &cfg_priority),
        DefaultDeviceNameProposal::Valid("custom-laptop".to_owned())
    );

    // `"owner"` in config.default_handle is ignored in favor of store / OS fallback.
    let cfg_owner = HogmanConfig {
        default_handle: Some("owner".to_owned()),
        ..Default::default()
    };
    assert_eq!(
        propose_default_handle_with_store_and_config(Some(&store), &cfg_owner, Some("osuser")),
        Some("alice_dev".to_owned())
    );

    // `persist_identity_defaults_best_effort` writes both fields, skips `"owner"`, and respects `overwrite_existing`.
    persist_identity_defaults_best_effort(&state_dir, true, "owner", "first-box", false);
    let c1 = load_config(&state_dir, true).unwrap();
    assert_eq!(c1.default_handle, None);
    assert_eq!(c1.device_name.as_deref(), Some("first-box"));

    persist_identity_defaults_best_effort(&state_dir, true, "bob_dev", "second-box", false);
    let c2 = load_config(&state_dir, true).unwrap();
    assert_eq!(c2.default_handle.as_deref(), Some("bob_dev"));
    assert_eq!(
        c2.device_name.as_deref(),
        Some("first-box"),
        "overwrite_existing=false must preserve existing device_name"
    );

    persist_identity_defaults_best_effort(&state_dir, true, "carol_dev", "third-box", true);
    let c3 = load_config(&state_dir, true).unwrap();
    assert_eq!(c3.default_handle.as_deref(), Some("carol_dev"));
    assert_eq!(c3.device_name.as_deref(), Some("third-box"));

    // Read-only `0400` config.json on Unix is preserved and never fails.
    #[cfg(unix)]
    {
        use crate::config::{config_path, save_config};
        use std::os::unix::fs::PermissionsExt;
        save_config(&state_dir, &c3, true).unwrap();
        let cfg_file = config_path(&state_dir);
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o400)).unwrap();
        persist_identity_defaults_best_effort(&state_dir, true, "dave", "fourth-box", true);
        let reloaded = load_config(&state_dir, true).unwrap();
        assert_eq!(reloaded.default_handle.as_deref(), Some("carol_dev"));
        assert_eq!(reloaded.device_name.as_deref(), Some("third-box"));
    }
}

#[tokio::test]
async fn init_offline_persists_identity_defaults_and_survives_readonly_config() {
    use crate::cli::CliContext;
    use crate::cli::pen::init::{InitCommandArgs, run_init_with_verbosity};
    use crate::config::{HogmanConfig, load_config};

    let tmp = TestDir::new("init-defaults");
    let state_dir = tmp.path().join("state");
    let ctx = CliContext {
        state_dir: state_dir.clone(),
        using_default_state_dir: false,
        json: true,
        verbose: false,
        allow_insecure_http: true,
        password_file: None,
        config: HogmanConfig::default(),
    };
    run_init_with_verbosity(
        &ctx,
        InitCommandArgs {
            code: None,
            pen: Some("penone".to_owned()),
            name: None,
            apex: None,
            handle: Some("devone".to_owned()),
            device_name: Some("dev-laptop-1".to_owned()),
            registry: Some(Url::parse("https://registry.example").unwrap()),
            relays: Vec::new(),
            server: false,
            client_only: true,
            no_browser_open: true,
            offline: true,
            no_service: true,
            no_browser_setup: true,
            admission_voucher_file: None,
            claim_code_file: None,
            claim_code_stdin: false,
            email: None,
            signup_url: None,
            lock: false,
        },
        false,
    )
    .await
    .expect("offline init succeeds");

    let cfg = load_config(&state_dir, true).unwrap();
    assert_eq!(cfg.default_handle.as_deref(), Some("devone"));
    assert_eq!(cfg.device_name.as_deref(), Some("dev-laptop-1"));

    // Read-only `0400` config.json must NOT fail offline init for pen #2!
    #[cfg(unix)]
    {
        use crate::config::{config_path, save_config};
        use std::os::unix::fs::PermissionsExt;
        save_config(&state_dir, &cfg, true).unwrap();
        let cfg_file = config_path(&state_dir);
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o400)).unwrap();

        let ctx2 = CliContext {
            state_dir: state_dir.clone(),
            using_default_state_dir: false,
            json: true,
            verbose: false,
            allow_insecure_http: true,
            password_file: None,
            config: cfg.clone(),
        };
        run_init_with_verbosity(
            &ctx2,
            InitCommandArgs {
                code: None,
                pen: Some("pentwo".to_owned()),
                name: None,
                apex: None,
                handle: Some("devtwo".to_owned()),
                device_name: Some("dev-laptop-2".to_owned()),
                registry: Some(Url::parse("https://registry.example").unwrap()),
                relays: Vec::new(),
                server: false,
                client_only: true,
                no_browser_open: true,
                offline: true,
                no_service: true,
                no_browser_setup: true,
                admission_voucher_file: None,
                claim_code_file: None,
                claim_code_stdin: false,
                email: None,
                signup_url: None,
                lock: false,
            },
            false,
        )
        .await
        .expect("read-only 0400 config.json must not fail init");
    }
}

#[test]
fn pen_list_is_readonly_sorted_marks_default_and_excludes_all_secrets() {
    use super::{build_pen_list_report, render_pen_list_with_color};
    use crate::config::HogmanConfig;
    use crate::state::{KeySyncPolicy, KeychainSlot, KeychainStore, open_device_keychains};
    use hogman_dag::{GrantId, ShareDefinition, SignupAdmissionVoucher};

    // 1. Missing directory stays strictly read-only.
    let tmp = TestDir::new("pen-list");
    let missing = tmp.path().join("missing-state");
    let empty_report = build_pen_list_report(&missing, &HogmanConfig::default()).unwrap();
    assert!(empty_report.pens.is_empty());
    assert_eq!(empty_report.default_pen, None);
    assert!(
        !missing.exists(),
        "hogman pen list MUST NOT create state_dir"
    );
    let empty_plain = render_pen_list_with_color(&empty_report, false);
    assert!(empty_plain.contains("No pens configured locally."));

    // 2. Populated store with owner pen + share + voucher + proxy credential.
    let state_dir = tmp.path().join("state");
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();
    let (rb, gid, _genesis, state, sk_owner, sk_transport, gmk, mut dir) = build_genesis_fixture();
    let grant_id = GrantId::from_bytes([0x55; 16]);
    dir.pen_slug = "zeta".to_owned();
    dir.shares.insert(
        "app--zeta".to_owned(),
        ShareDefinition {
            share_slug: "app".to_owned(),
            host_pubkey: sk_transport.public_key(),
            display_name: "App".to_owned(),
            grant_id: Some(grant_id),
        },
    );
    keychain
        .store_secret(
            &KeychainSlot::owner_key(gid),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            sk_owner.as_bytes(),
        )
        .unwrap();
    let mut rec = PenClientRecord::new_active(
        gid,
        state.genesis_hash(),
        "zeta".to_owned(),
        DEFAULT_PEN_APEX.to_owned(),
        sk_transport.public_key(),
        sk_owner.public_key(),
        rb.pk_recovery,
        1,
        1,
        1,
        state.head_seq(),
        state.head_hash(),
        Url::parse("https://registry.example").unwrap(),
        Vec::new(),
        Some(dir),
    );
    rec.record_verified_authority_head(&state);
    rec.admission_voucher = Some(SignupAdmissionVoucher {
        version: "v1".to_owned(),
        group_id: gid.to_hex(),
        pen_slug: "zeta".to_owned(),
        tier: "free".to_owned(),
        issued_at: 100,
        expires_at: 200,
        nonce: "PENLIST_VOUCHER_NONCE".to_owned(),
        signature_hex: "PENLIST_VOUCHER_SIG".to_owned(),
    });
    store.upsert_pen(rec).unwrap();
    store.save_pen_authority_log(&state).unwrap();

    // Add a second pen sorted earlier (`alpha`, not owner).
    seed_pen_with_handle(&mut store, "alpha", "bob");

    let cfg = HogmanConfig {
        default_pen: Some("zeta".to_owned()),
        proxy: Some("https://secretuser:SUPER_SECRET_PROXY@proxy.example:8443".to_owned()),
        ..Default::default()
    };
    let report = build_pen_list_report(&state_dir, &cfg).unwrap();
    assert_eq!(report.default_pen.as_deref(), Some("zeta"));
    assert_eq!(report.pens.len(), 2);
    assert_eq!(report.pens[0].pen_slug, "alpha");
    assert!(!report.pens[0].is_default);
    assert!(!report.pens[0].is_owner);
    assert_eq!(report.pens[1].pen_slug, "zeta");
    assert!(report.pens[1].is_default);
    assert!(report.pens[1].is_owner);
    assert_eq!(report.pens[1].member_count, 1);
    assert_eq!(report.pens[1].share_count, 1);

    let plain = render_pen_list_with_color(&report, false);
    let json = serde_json::to_string_pretty(&report).unwrap();
    assert!(plain.contains("  alpha"), "plain=\n{plain}");
    assert!(plain.contains("* zeta"), "plain=\n{plain}");
    assert!(plain.contains("[Owner]"), "plain=\n{plain}");
    assert!(plain.contains("(1 member, 1 share)"), "plain=\n{plain}");
    assert!(plain.contains(DEFAULT_PEN_APEX), "plain=\n{plain}");
    assert!(!plain.contains(&gid.to_hex()));

    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["default_pen"], "zeta");
    let zeta_json = &parsed["pens"][1];
    assert_eq!(zeta_json["pen_slug"], "zeta");
    assert_eq!(zeta_json["pen_apex"], DEFAULT_PEN_APEX);
    assert_eq!(zeta_json["group_id"], gid.to_hex());
    assert_eq!(zeta_json["status"], "active");
    assert_eq!(zeta_json["is_default"], true);
    assert_eq!(zeta_json["is_owner"], true);
    assert_eq!(zeta_json["member_count"], 1);
    assert_eq!(zeta_json["share_count"], 1);

    for secret in [
        hex::encode(sk_owner.as_bytes()),
        sk_owner.public_key().to_hex(),
        hex::encode(gmk.as_bytes()),
        grant_id.to_hex(),
        "PENLIST_VOUCHER_NONCE".to_owned(),
        "PENLIST_VOUCHER_SIG".to_owned(),
        "secretuser".to_owned(),
        "SUPER_SECRET_PROXY".to_owned(),
    ] {
        assert!(!plain.contains(&secret), "secret {secret} leaked in plain");
        assert!(!json.contains(&secret), "secret {secret} leaked in json");
    }
}
