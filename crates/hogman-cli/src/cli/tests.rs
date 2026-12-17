use clap::Parser;
use hogman_dag::{
    AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, InviteId, InviteSecret, LogOp,
    PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
    sign_device_pop, wrap_gmk,
};

use crate::state::ClientStore;

use super::*;

#[test]
fn clap_parses_all_v2_subcommands() {
    for argv in [
        vec!["hogman", "init", "--pen", "myfarm", "--name", "My Farm"],
        vec!["hogman", "init", "--pen", "myfarm", "--name", "My Farm", "--offline"],
        vec!["hogman", "invite", "--pen", "myfarm"],
        vec!["hogman", "invite", "--pen", "myfarm", "--offline"],
        vec![
            "hogman",
            "join",
            "--group-id",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--genesis-hash",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "--pk-owner",
            "2222222222222222222222222222222222222222222222222222222222222222",
            "--invite-id",
            "00000000000000000000000000000000",
            "--registry",
            "https://registry.example.net",
            "--relay",
            "https://relay.example.net",
            "--pen",
            "myfarm",
            "--apex",
            "p.hogpen.network",
            "--invite-secret-stdin",
            "--offline",
        ],
        vec![
            "hogman",
            "approve",
            "--pen",
            "myfarm",
            "--invite-id",
            "00000000000000000000000000000000",
            "--is-host",
            "--handle",
            "host1",
            "--device-name",
            "nas-box",
        ],
        vec![
            "hogman",
            "sync",
            "--group-id",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ],
        vec!["hogman", "sync", "--pen", "myfarm"],
        vec![
            "hogman",
            "sync",
            "--pen",
            "myfarm",
            "--registry",
            "https://alt-registry.example.net",
        ],
        vec![
            "hogman",
            "sync",
            "--pen",
            "myfarm",
            "--registry",
            "https://alt-registry.example.net",
            "--save-registry",
        ],
        vec![
            "hogman",
            "issue-grant",
            "--pen",
            "myfarm",
            "--host-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--ttl-days",
            "30",
        ],
        vec![
            "hogman",
            "issue-grant",
            "--pen",
            "myfarm",
            "--host-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--subpen",
            "dev",
            "--scope-salt",
            "3333333333333333333333333333333333333333333333333333333333333333",
        ],
        vec![
            "hogman",
            "kick",
            "--pen",
            "myfarm",
            "--device",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--confirm",
        ],
        vec!["hogman", "subpen", "commit", "--pen", "myfarm", "--subpen", "dev"],
        vec!["hogman", "subpen", "create", "--pen", "myfarm", "--subpen", "dev"],
        vec!["hogman", "share", "url", "--pen", "myfarm", "--share", "photos"],
        vec!["hogman", "share", "pac", "--pen", "myfarm", "--port", "54321"],
        vec![
            "hogman",
            "share",
            "add",
            "--pen",
            "myfarm",
            "--share",
            "photos",
            "--host-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--display-name",
            "Family Photos",
            "--subpen",
            "dev",
            "--grant-id",
            "00000000000000000000000000000000",
            "--offline",
        ],
        vec![
            "hogman",
            "share",
            "remove",
            "--pen",
            "myfarm",
            "--share",
            "photos",
            "--subpen",
            "dev",
            "--offline",
        ],
        vec!["hogman", "share", "list", "--pen", "myfarm"],
        vec![
            "hogman",
            "hostd",
            "init-config",
            "--pen",
            "myfarm",
            "--out",
            "/tmp/hostd.json",
            "--key-out",
            "/tmp/hostd.key",
            "--acme-ns1",
            "https://ns1.example.net",
            "--acme-dir",
            "https://acme-staging-v02.api.letsencrypt.org/directory",
            "--acme-storage-dir",
            "/tmp/acme",
            "--acme-contact",
            "mailto:ops@example.net",
            "--bind-addr",
            "127.0.0.1:0",
            "--force",
        ],
        vec![
            "hogman",
            "game",
            "connect",
            "--pen",
            "myfarm",
            "--share-fqdn",
            "valheim--myfarm.hogmanpens.example",
            "--peer",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ],
        vec!["hogman", "recover", "--pen", "myfarm", "--rollback-to-seq", "3"],
        vec!["hogman", "admin"],
        vec!["hogman", "doctor"],
        vec!["hogman", "native-host"],
        vec!["hogman", "daemon", "--admin"],
    ] {
        assert!(
            Cli::try_parse_from(argv.clone()).is_ok(),
            "failed parsing {argv:?}"
        );
    }

    for argv in [
        vec![
            "hogman",
            "kick",
            "--pen",
            "myfarm",
            "--device",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--confirm",
            "--offline",
        ],
        vec!["hogman", "sync", "--pen", "myfarm", "--save-registry"],
    ] {
        assert!(
            Cli::try_parse_from(argv.clone()).is_err(),
            "expected invalid CLI invocation to fail closed: {argv:?}"
        );
    }
}

#[test]
fn cli_defaults_pen_apex_to_production_p_hogpen_network() {
    assert_eq!(DEFAULT_PEN_APEX, "p.hogpen.network");

    let init = Cli::try_parse_from(["hogman", "init", "--pen", "myfarm", "--name", "My Farm"])
        .expect("parse init");
    match init.command {
        Commands::Init { apex, name, .. } => {
            assert_eq!(apex, "p.hogpen.network");
            assert_eq!(name.as_deref(), Some("My Farm"));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let init_default_name =
        Cli::try_parse_from(["hogman", "init", "--pen", "homelab"]).expect("parse init without --name");
    match init_default_name.command {
        Commands::Init { pen, name, .. } => {
            assert_eq!(pen, "homelab");
            assert_eq!(name, None);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let share_url =
        Cli::try_parse_from(["hogman", "share", "url", "--pen", "myfarm", "--share", "photos"])
            .expect("parse share url");
    match share_url.command {
        Commands::Share {
            action: ShareCommand::Url { apex, .. },
        } => assert_eq!(apex, "p.hogpen.network"),
        other => panic!("unexpected command: {other:?}"),
    }

    let share_pac =
        Cli::try_parse_from(["hogman", "share", "pac", "--pen", "myfarm", "--port", "54321"])
            .expect("parse share pac");
    match share_pac.command {
        Commands::Share {
            action: ShareCommand::Pac { apex, .. },
        } => assert_eq!(apex, "p.hogpen.network"),
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn default_state_dir_errors_when_xdg_and_home_unset_without_tmp_fallback() {
    assert_eq!(
        resolve_default_state_dir(Some(OsStr::new("/srv/state")), Some(OsStr::new("/srv/home")))
            .expect("xdg wins"),
        PathBuf::from("/srv/state/hogman")
    );
    assert_eq!(
        resolve_default_state_dir(None, Some(OsStr::new("/srv/home"))).expect("home fallback"),
        PathBuf::from("/srv/home/.hogman")
    );
    assert_eq!(
        resolve_default_state_dir(Some(OsStr::new("")), Some(OsStr::new("/srv/home")))
            .expect("empty xdg falls back to home"),
        PathBuf::from("/srv/home/.hogman")
    );

    let err_none = resolve_default_state_dir(None, None)
        .expect_err("must fail closed when XDG_STATE_HOME and HOME are unset");
    assert!(err_none.to_string().contains("XDG_STATE_HOME"));

    let err_empty = resolve_default_state_dir(Some(OsStr::new("")), Some(OsStr::new("")))
        .expect_err("must fail closed when XDG_STATE_HOME and HOME are empty");
    assert!(err_empty.to_string().contains("HOGMAN_STATE_DIR"));
}

#[tokio::test]
async fn init_refuses_http_by_default_and_pins_deterministic_group_id_and_genesis_hash() {
    let mut r = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut r)
        .expect("rng");
    let dir = std::env::temp_dir().join(format!("hogman-cli-init-test-{}", hex::encode(r)));

    // Plaintext http:// registry rejected by default.
    let cli_http_denied = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        dir.to_str().unwrap(),
        "init",
        "--pen",
        "myfarm",
        "--name",
        "My Farm",
        "--registry",
        "http://127.0.0.1:8080",
    ])
    .unwrap();
    assert!(
        run_cli(cli_http_denied).await.is_err(),
        "http:// registry must be refused without --allow-insecure-http"
    );

    // Plaintext http:// relay also rejected by default.
    let cli_relay_denied = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        dir.to_str().unwrap(),
        "init",
        "--pen",
        "myfarm",
        "--name",
        "My Farm",
        "--relay",
        "http://127.0.0.1:3340",
    ])
    .unwrap();
    assert!(
        run_cli(cli_relay_denied).await.is_err(),
        "http:// relay must be refused without --allow-insecure-http"
    );

    // Non-loopback http:// MUST STILL be rejected even with --allow-insecure-http (#4324)!
    let cli_remote_http_denied = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        dir.to_str().unwrap(),
        "--allow-insecure-http",
        "init",
        "--pen",
        "myfarm",
        "--name",
        "My Farm",
        "--registry",
        "http://registry.example.com",
    ])
    .unwrap();
    assert!(
        run_cli(cli_remote_http_denied).await.is_err(),
        "non-loopback http:// registry MUST be rejected even with --allow-insecure-http"
    );

    // Explicit --allow-insecure-http succeeds for loopback (offline) and pins deterministic GroupId + genesis_hash.
    let cli_ok = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        dir.to_str().unwrap(),
        "--allow-insecure-http",
        "init",
        "--pen",
        "myfarm",
        "--name",
        "My Farm",
        "--registry",
        "http://127.0.0.1:8080",
        "--relay",
        "http://127.0.0.1:3340",
        "--offline",
    ])
    .unwrap();
    run_cli(cli_ok).await.expect("init with opt-in succeeds");

    let mut store = ClientStore::open(dir.clone()).unwrap();
    let rec = store.find_by_slug("myfarm").expect("pen stored").clone();
    assert_eq!(
        rec.group_id,
        GenesisOp::deterministic_group_id(&rec.pk_owner, &rec.pk_recovery),
        "hogman init must derive deterministic GroupId bound to (pk_owner, pk_recovery)"
    );
    assert_ne!(rec.genesis_hash, EntryHash::ZERO);
    assert_eq!(rec.min_owner_epoch, 1);

    let loaded = store
        .load_pen_authority_log(&rec.group_id)
        .unwrap()
        .expect("genesis log saved");
    loaded
        .verify_genesis_and_epoch_pin(&rec.genesis_hash, &rec.genesis_pk_owner, rec.min_owner_epoch)
        .expect("saved genesis passes pin check");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn join_persists_genesis_pin_and_load_enforces_it_fail_closed() {
    let mut r = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut r)
        .expect("rng");
    let dir = std::env::temp_dir().join(format!("hogman-cli-join-pin-{}", hex::encode(r)));

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let gmk1 = Gmk::generate().unwrap();
    let make_genesis = |gmk: &Gmk| {
        UnsignedLogEntry {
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
                initial_device_pubkey: dev_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: dev_ek.clone(),
                initial_device_pop: sign_device_pop(&dev_sk, &group_id, &dev_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(
                    gmk,
                    &dev_ek,
                    &group_id,
                    1,
                    1,
                    &dev_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    gmk,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, gmk),
                directory: encrypt_directory(
                    gmk,
                    &group_id,
                    1,
                    1,
                    1,
                    &owner_sk.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
            })),
        }
        .sign(&owner_sk)
        .unwrap()
    };

    let real_state = AuthorityState::from_genesis(make_genesis(&gmk1)).unwrap();
    let real_genesis_hash = real_state.genesis_hash();
    let invite_id = InviteId::generate().unwrap();
    let invite_secret = InviteSecret::generate().unwrap();

    let join_out = execute_join_with_secret(
        &dir,
        &group_id.to_hex(),
        &real_genesis_hash.to_hex(),
        &owner_sk.public_key().to_hex(),
        &hex::encode(invite_id.as_bytes()),
        &invite_secret,
        false,
    )
    .expect("hogman join must succeed and persist Genesis pin");
    assert_eq!(join_out["min_owner_epoch"], 1);
    assert_eq!(join_out["registry_synced"], false);
    assert!(
        join_out.get("bind_mac").is_none(),
        "join stdout MUST NOT emit bind_mac"
    );
    assert_eq!(
        join_out["submit_token"].as_str().unwrap().len(),
        64,
        "offline join output must include submit_token for manual Step-2 submission"
    );

    // Verify ClientStore immediately holds the pinned PenClientRecord!
    let mut store = ClientStore::open(dir.clone()).unwrap();
    let pinned = store
        .get_pen(&group_id)
        .expect("hogman join must immediately persist PenClientRecord pin");
    assert_eq!(pinned.genesis_hash, real_genesis_hash);
    assert_eq!(pinned.genesis_pk_owner, owner_sk.public_key());
    assert_eq!(pinned.min_owner_epoch, 1);

    // Matching Genesis saves and reloads cleanly under the join pin.
    store
        .save_pen_authority_log(&real_state)
        .expect("matching Genesis log passes join pin");
    let reloaded = store
        .load_pen_authority_log(&group_id)
        .expect("load_pen_authority_log passes matching Genesis")
        .expect("log file exists");
    assert_eq!(reloaded.genesis_hash(), real_genesis_hash);

    // Swapped Genesis with different genesis_hash under same group_id MUST fail closed!
    let alt_gmk = Gmk::generate().unwrap();
    let alt_state = AuthorityState::from_genesis(make_genesis(&alt_gmk)).unwrap();
    assert_ne!(alt_state.genesis_hash(), real_genesis_hash);
    assert!(
        store.save_pen_authority_log(&alt_state).is_err(),
        "swapped Genesis MUST be rejected by join pin"
    );

    // Overwriting disk log with swapped Genesis MUST fail closed on load_pen_authority_log!
    let tampered_log = serde_json::json!({
        "entries_cbor_hex": [hex::encode(alt_state.entry(1).unwrap().to_canonical_cbor().unwrap())],
        "checkpoints_cbor_hex": {},
    });
    std::fs::write(
        dir.join("logs").join(format!("{}.json", group_id.to_hex())),
        serde_json::to_vec(&tampered_log).unwrap(),
    )
    .unwrap();
    assert!(
        store.load_pen_authority_log(&group_id).is_err(),
        "tampered disk log violating join pin MUST fail load_pen_authority_log closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pairing_code_suppressed_on_non_tty_stdout_and_shown_on_tty() {
    use super::runtime::render_pairing_code_notice;

    let code = "ABCD-EFGH-IJKL-MNOP";
    let non_tty_admin = render_pairing_code_notice(code, Some(120), false);
    assert!(!non_tty_admin.contains(code));
    assert!(non_tty_admin.contains("Pairing code suppressed on non-TTY stdout"));

    let non_tty_daemon = render_pairing_code_notice(code, None, false);
    assert!(!non_tty_daemon.contains(code));
    assert!(non_tty_daemon.contains("Pairing code suppressed on non-TTY stdout"));

    let tty_admin = render_pairing_code_notice(code, Some(120), true);
    assert!(tty_admin.contains(code));
    assert!(tty_admin.contains("120s"));

    let tty_daemon = render_pairing_code_notice(code, None, true);
    assert!(tty_daemon.contains(code));
}

#[test]
fn share_list_cli_display_sanitizer_escapes_ansi_c1_and_bidi_controls() {
    use super::share::sanitize_cli_display;

    let raw = "Legit\x1b[31mRED\r\n\t\u{009b}2K\u{202e}spoof";
    let safe = sanitize_cli_display(raw);
    assert!(
        safe.bytes().all(|b| (0x20..=0x7E).contains(&b)),
        "sanitized output must contain only printable ASCII: {safe:?}"
    );
    assert!(safe.contains("\\x1b[31mRED\\r\\n\\t"));
    assert!(safe.contains("\\x9b2K\\u{202e}spoof"));
    assert_eq!(sanitize_cli_display("My Clean Share 01"), "My Clean Share 01");
}
