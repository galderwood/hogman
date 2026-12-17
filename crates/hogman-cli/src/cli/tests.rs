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
        vec!["hogman", "init", "--pen", "myfarm", "--handle", "alice", "--name", "My Farm"],
        vec![
            "hogman",
            "init",
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--server",
            "--offline",
            "--no-service",
            "--no-browser-setup",
        ],
        vec!["hogman", "invite", "--pen", "myfarm"],
        vec!["hogman", "invite", "--pen", "myfarm", "--for", "alice", "--offline"],
        vec!["hogman", "pen", "relays", "myfarm"],
        vec!["hogman", "pen", "relays", "myfarm", "--json"],
        vec![
            "hogman",
            "pen",
            "set-relays",
            "myfarm",
            "--relay",
            "https://relay.example.net",
        ],
        vec!["hogman", "pen", "set-relays", "myfarm", "--clear", "--offline"],
        vec![
            "hogman",
            "join",
            "--handle",
            "bob",
            "--server",
            "--stdin",
            "--no-service",
            "--no-browser-setup",
        ],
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
            "--handle",
            "bob",
            "--device-name",
            "nas-box",
            "--server",
            "--stdin",
            "--offline",
        ],
        vec![
            "hogman",
            "approve",
            "--pen",
            "myfarm",
            "482-917",
            "--handle",
            "bob2",
            "--yes",
            "--confirm-server",
        ],
        vec![
            "hogman",
            "approve",
            "--pen",
            "myfarm",
            "--invite-id",
            "00000000000000000000000000000000",
            "--device",
            "0123456789abcdef",
            "--yes",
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
            "--server",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--ttl-days",
            "30",
        ],
        vec![
            "hogman",
            "issue-grant",
            "--pen",
            "myfarm/dev",
            "--server",
            "nas",
            "--auto-renew",
            "--scope-salt",
            "3333333333333333333333333333333333333333333333333333333333333333",
        ],
        vec![
            "hogman",
            "kick",
            "--pen",
            "myfarm",
            "alice",
            "--all",
            "--confirm",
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
        vec!["hogman", "subpen", "commit", "myfarm/dev"],
        vec!["hogman", "subpen", "create", "myfarm/dev", "--admin", "alice"],
        vec![
            "hogman",
            "subpen",
            "add",
            "myfarm/dev",
            "--handle",
            "nas",
            "--no-auto-renew",
            "--yes",
        ],
        vec![
            "hogman",
            "subpen",
            "remove",
            "myfarm/dev",
            "--handle",
            "nas",
            "--yes",
        ],
        vec![
            "hogman",
            "share",
            "immich",
            "http://127.0.0.1:2283",
            "--pen",
            "homelab",
        ],
        vec![
            "hogman",
            "share",
            "photos",
            "/srv/photos",
            "--pen",
            "homelab/family",
            "--no-wait",
        ],
        vec![
            "hogman",
            "share",
            "mc",
            "127.0.0.1:25565",
            "--game",
            "tcp",
            "--default-port",
            "25565",
            "--pen",
            "homelab",
        ],
        vec!["hogman", "unshare", "immich", "--pen", "homelab"],
        vec!["hogman", "share", "url", "--pen", "myfarm", "--share", "photos"],
        vec![
            "hogman",
            "share",
            "url",
            "--pen",
            "homelab/family",
            "--share",
            "immich",
        ],
        vec!["hogman", "share", "pac", "--pen", "myfarm", "--port", "54321"],
        vec!["hogman", "share", "list", "--pen", "homelab"],
        vec!["hogman", "game", "connect", "--pen", "homelab", "mc"],
        vec!["hogman", "admin", "--logout-all"],
        vec![
            "hogman",
            "approve",
            "--pen",
            "homelab",
            "123-456",
            "--yes",
            "--confirm-server",
            "--no-auto-renew",
            "--add-to-subpens",
            "family,dev",
        ],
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
        vec![
            "hogman",
            "native-host",
            "chrome-extension://mgokdogedagoejnjmjpmbcmicbmhplkk/",
            "--parent-window=12345",
        ],
        vec![
            "hogman",
            "native-host",
            "--parent-window=12345",
            "chrome-extension://mgokdogedagoejnjmjpmbcmicbmhplkk/",
        ],
        vec![
            "hogman",
            "native-host",
            "/usr/local/share/mozilla/native-messaging-hosts/network.hogman.browser.json",
            "hogman-browser@hogman.network",
        ],
        vec!["hogman", "service", "install"],
        vec![
            "hogman",
            "service",
            "install",
            "--hostd",
            "--hostd-binary",
            "/usr/local/bin/hogman-hostd",
        ],
        vec!["hogman", "service", "status", "--json"],
        vec!["hogman", "service", "status", "--hostd"],
        vec!["hogman", "service", "start"],
        vec!["hogman", "service", "stop", "--hostd"],
        vec!["hogman", "service", "restart"],
        vec!["hogman", "service", "uninstall", "--all"],
        vec!["hogman", "browser-setup"],
        vec!["hogman", "browser-setup", "--status", "--json"],
        vec!["hogman", "browser-setup", "--uninstall"],
        vec!["hogman", "browser-setup", "--all"],
        vec!["hogman", "update"],
        vec!["hogman", "update", "--check-only"],
        vec![
            "hogman",
            "update",
            "--version",
            "v2.0.1",
            "--releases-base-url",
            "https://github.com/galderwood/hogman/releases",
        ],
        vec!["hogman", "daemon", "--admin"],
    ] {
        assert!(
            Cli::try_parse_from(argv.clone()).is_ok(),
            "failed parsing {argv:?}"
        );
    }

    for argv in [
        // #4391: init MUST require --handle (no default "owner").
        vec!["hogman", "init", "--pen", "myfarm"],
        // #4371: --is-host is replaced by --server.
        vec!["hogman", "init", "--pen", "myfarm", "--handle", "alice", "--is-host"],
        // #4375: approve MUST NOT accept --is-host or --server (role comes from verified enc_meta).
        vec!["hogman", "approve", "--pen", "myfarm", "--is-host"],
        vec!["hogman", "approve", "--pen", "myfarm", "--server"],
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
        // B-M1: explicit `issue-grant` is opt-in (`--auto-renew`, default false), never `--no-auto-renew`.
        vec![
            "hogman",
            "issue-grant",
            "--pen",
            "myfarm",
            "--server",
            "nas",
            "--no-auto-renew",
        ],
    ] {
        assert!(
            Cli::try_parse_from(argv.clone()).is_err(),
            "expected invalid CLI invocation to fail closed: {argv:?}"
        );
    }

    // Verify `issue-grant` defaults `auto_renew` to false and opts in via `--auto-renew`.
    let ig_default = Cli::try_parse_from([
        "hogman",
        "issue-grant",
        "--pen",
        "myfarm",
        "--server",
        "nas",
        "--ttl-days",
        "7",
    ])
    .expect("parse default issue-grant");
    match ig_default.command {
        Commands::IssueGrant {
            ttl_days,
            auto_renew,
            ..
        } => {
            assert_eq!(ttl_days, 7);
            assert!(!auto_renew, "issue-grant must default auto_renew=false");
        }
        other => panic!("unexpected command: {other:?}"),
    }
    let ig_opt_in = Cli::try_parse_from([
        "hogman",
        "issue-grant",
        "--pen",
        "myfarm",
        "--server",
        "nas",
        "--ttl-days",
        "7",
        "--auto-renew",
    ])
    .expect("parse opt-in issue-grant");
    match ig_opt_in.command {
        Commands::IssueGrant {
            ttl_days,
            auto_renew,
            ..
        } => {
            assert_eq!(ttl_days, 7);
            assert!(auto_renew, "issue-grant --auto-renew must opt in");
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn cli_defaults_pen_apex_to_production_p_hogpen_network() {
    assert_eq!(DEFAULT_PEN_APEX, "p.hogpen.network");

    let init = Cli::try_parse_from([
        "hogman",
        "init",
        "--pen",
        "myfarm",
        "--handle",
        "alice",
        "--name",
        "My Farm",
    ])
    .expect("parse init");
    match init.command {
        Commands::Init { apex, name, .. } => {
            assert_eq!(apex, "p.hogpen.network");
            assert_eq!(name.as_deref(), Some("My Farm"));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let init_default_name = Cli::try_parse_from([
        "hogman",
        "init",
        "--pen",
        "homelab",
        "--handle",
        "alice",
    ])
    .expect("parse init without --name");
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
        Commands::Share(ShareArgs {
            action: Some(ShareCommand::Url { apex, .. }),
            ..
        }) => assert_eq!(apex, "p.hogpen.network"),
        other => panic!("unexpected command: {other:?}"),
    }

    let share_pac =
        Cli::try_parse_from(["hogman", "share", "pac", "--pen", "myfarm", "--port", "54321"])
            .expect("parse share pac");
    match share_pac.command {
        Commands::Share(ShareArgs {
            action: Some(ShareCommand::Pac { apex, .. }),
            ..
        }) => assert_eq!(apex, "p.hogpen.network"),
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
        "--handle",
        "alice",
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
        "--handle",
        "alice",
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
        "--handle",
        "alice",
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
        "--handle",
        "alice",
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
        "bob",
        Some("bob-laptop"),
        false,
    )
    .expect("hogman join must succeed and persist Genesis pin");
    assert_eq!(join_out["min_owner_epoch"], 1);
    assert_eq!(join_out["registry_synced"], false);
    assert_eq!(join_out["handle"], "bob");
    assert_eq!(join_out["device_name"], "bob-laptop");
    assert_eq!(join_out["requested_server"], false);
    assert!(join_out["verify_code"].as_str().unwrap().contains('-'));
    assert!(
        join_out.get("bind_mac").is_none(),
        "join stdout MUST NOT emit bind_mac"
    );
    assert!(
        join_out.get("submit_token").is_none(),
        "execute_join_with_secret JSON MUST NOT leak submit_token"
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
    use super::terminal::sanitize_cli_display;

    let raw = "Legit\x1b[31mRED\r\n\t\u{009b}2K\u{202e}spoof";
    let safe = sanitize_cli_display(raw);
    assert!(
        safe.bytes().all(|b| (0x20..=0x7E).contains(&b)),
        "sanitized output must contain only printable ASCII: {safe:?}"
    );
    assert!(safe.contains("\\u{1b}[31mRED\\u{d}\\u{a}\\u{9}"));
    assert!(safe.contains("\\u{9b}2K\\u{202e}spoof"));
    assert_eq!(sanitize_cli_display("My Clean Share 01"), "My Clean Share 01");
}

#[test]
fn approve_verify_code_matching_fails_closed_on_duplicate_code_or_missing() {
    use std::collections::BTreeSet;
    use hogman_dag::{Ed25519SecretKey, GroupId, InviteId};
    use crate::ops::PreparedApproveInvite;

    let make_cand = |code: u32, handle: &str| {
        let inv_id = InviteId::generate().unwrap();
        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        PreparedApproveInvite {
            group_id: GroupId::generate().unwrap(),
            pen_slug: "myfarm".to_owned(),
            pen_apex: "pens.example".to_owned(),
            invite_id: inv_id,
            invite_id_hex: inv_id.to_hex(),
            submitter_device_pubkey: pk,
            submitter_fingerprint: "AAAA-BBBB-CCCC-DDDD".to_owned(),
            submitted_handle: handle.to_owned(),
            handle: handle.to_owned(),
            device_name: "laptop".to_owned(),
            requested_server: false,
            approved_is_host: false,
            pinned_handle: None,
            is_additional_device: false,
            verify_code: code,
            verify_code_formatted: hogman_dag::format_verify_code(code),
            handle_collision: false,
            active_handles: BTreeSet::new(),
            existing_handle_subpens: Vec::new(),
        }
    };

    // 0 matches -> fail closed.
    let err_none = super::approve::match_candidate_by_verify_code(
        vec![make_cand(123_456, "bob")],
        "999-999",
    )
    .expect_err("missing verify code must fail closed");
    assert!(err_none.to_string().contains("no pending invite"));

    // 1 match (with or without hyphen) -> succeeds.
    let ok = super::approve::match_candidate_by_verify_code(
        vec![make_cand(482_917, "bob")],
        "482917",
    )
    .expect("unique verify code must match");
    assert_eq!(ok.handle, "bob");

    // >1 matches sharing the same 6-digit code -> fail closed requiring --invite-id!
    let err_dup = super::approve::match_candidate_by_verify_code(
        vec![make_cand(482_917, "bob"), make_cand(482_917, "charlie")],
        "482-917",
    )
    .expect_err("ambiguous duplicate 6-digit verify code MUST fail closed");
    assert!(
        err_dup
            .to_string()
            .contains("multiple pending invites match code 482-917; disambiguate with --invite-id"),
        "unexpected duplicate-code error: {err_dup}"
    );
}

#[test]
fn interactive_approve_hides_verify_code_and_requires_exact_server_confirmation() {
    use std::collections::{BTreeSet, VecDeque};
    use std::io;
    use hogman_dag::{Ed25519SecretKey, GroupId, InviteId};
    use crate::ops::PreparedApproveInvite;

    struct ScriptedIo {
        inputs: VecDeque<String>,
        prompts: String,
        outputs: String,
    }

    impl ScriptedIo {
        fn new(lines: &[&str]) -> Self {
            Self {
                inputs: lines.iter().map(|s| format!("{s}\n")).collect(),
                prompts: String::new(),
                outputs: String::new(),
            }
        }
    }

    impl ApprovePromptIo for ScriptedIo {
        fn write_prompt(&mut self, text: &str) -> io::Result<()> {
            self.prompts.push_str(text);
            Ok(())
        }

        fn read_line(&mut self) -> io::Result<Option<String>> {
            Ok(self.inputs.pop_front())
        }

        fn write_output(&mut self, text: &str) -> io::Result<()> {
            self.outputs.push_str(text);
            Ok(())
        }
    }

    let make_cand = |code: u32, handle: &str, device_name: &str, is_server: bool| {
        let inv_id = InviteId::generate().unwrap();
        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        PreparedApproveInvite {
            group_id: GroupId::generate().unwrap(),
            pen_slug: "myfarm".to_owned(),
            pen_apex: "pens.example".to_owned(),
            invite_id: inv_id,
            invite_id_hex: inv_id.to_hex(),
            submitter_device_pubkey: pk,
            submitter_fingerprint: "AAAA-BBBB-CCCC-DDDD".to_owned(),
            submitted_handle: handle.to_owned(),
            handle: handle.to_owned(),
            device_name: device_name.to_owned(),
            requested_server: is_server,
            approved_is_host: is_server,
            pinned_handle: None,
            is_additional_device: false,
            verify_code: code,
            verify_code_formatted: hogman_dag::format_verify_code(code),
            handle_collision: false,
            active_handles: BTreeSet::new(),
            existing_handle_subpens: Vec::new(),
        }
    };

    // 1. Pending list MUST NOT print verify code and MUST require typing the matching 6-digit code.
    let personal = make_cand(731_904, "bob", "bob-laptop", false);
    let server = make_cand(482_917, "ops", "nas-1", true);

    let mut wrong_io = ScriptedIo::new(&["111-111"]);
    let wrong_err = super::approve::select_candidate_interactive_io(
        "myfarm",
        vec![personal.clone(), server.clone()],
        &mut wrong_io,
    )
    .expect_err("wrong 6-digit verify code must fail closed");
    assert!(wrong_err.to_string().contains("no pending invite"));
    assert!(!wrong_err.to_string().contains("731-904"));
    assert!(!wrong_err.to_string().contains("482-917"));
    assert!(
        !wrong_io.prompts.contains("731-904")
            && !wrong_io.prompts.contains("731904")
            && !wrong_io.prompts.contains("482-917")
            && !wrong_io.prompts.contains("482917"),
        "interactive pending list MUST NEVER leak expected 6-digit verify codes:\n{}",
        wrong_io.prompts
    );
    assert!(wrong_io.prompts.contains("role=personal"));
    assert!(wrong_io.prompts.contains("role=SERVER"));
    assert!(wrong_io.prompts.contains(VERIFY_CODE_PROMPT));
    assert!(wrong_io.prompts.contains(&personal.invite_id_hex[..12]));
    assert!(wrong_io.prompts.contains(&server.invite_id_hex[..12]));

    // Entering matching code selects the exact candidate without ever printing it first.
    let mut match_io = ScriptedIo::new(&["482-917"]);
    let chosen = super::approve::select_candidate_interactive_io(
        "myfarm",
        vec![personal.clone(), server.clone()],
        &mut match_io,
    )
    .expect("matching 6-digit verify code must select server candidate");
    assert_eq!(chosen.handle, "ops");
    assert!(chosen.approved_is_host);
    assert!(!match_io.prompts.contains("482-917"));

    // 2. --invite-id interactive path ALSO hides expected code and strictly checks entered code.
    let mut wrong_id_io = ScriptedIo::new(&["000-000"]);
    let wrong_id_err =
        super::approve::verify_selected_code_interactive_io(&server, &mut wrong_id_io)
            .expect_err("mismatched code for --invite-id must fail closed");
    assert!(
        !wrong_id_err.to_string().contains("482-917")
            && !wrong_id_io.prompts.contains("482-917"),
        "mismatch error and prompt must never reveal expected code"
    );
    let mut right_id_io = ScriptedIo::new(&["482917"]);
    super::approve::verify_selected_code_interactive_io(&server, &mut right_id_io)
        .expect("matching code for --invite-id must pass");

    // 3. SERVER confirmation MUST refuse "y", "yes", "server", "", EOF; ONLY exact "SERVER" approves!
    for rejected in ["y", "yes", "YES", "server", "Server", "no", ""] {
        let mut io = ScriptedIo::new(&[rejected]);
        assert!(
            super::approve::confirm_approval_interactive_io(&server, &mut io).is_err(),
            "interactive SERVER confirmation MUST refuse {rejected:?}"
        );
        assert!(
            io.prompts
                .contains("Type SERVER to approve server access for 'ops' (nas-1) and grant certificates for *.pens.example for 90 days"),
            "unexpected SERVER prompt: {}",
            io.prompts
        );
    }
    let mut eof_io = ScriptedIo::new(&[]);
    assert!(super::approve::confirm_approval_interactive_io(&server, &mut eof_io).is_err());

    let mut exact_srv_io = ScriptedIo::new(&["SERVER"]);
    super::approve::confirm_approval_interactive_io(&server, &mut exact_srv_io)
        .expect("typing exact SERVER must approve server access");

    // 4. Personal device confirmation accepts y/yes and rejects n/empty.
    for ok_ans in ["y", "yes", "Y", "YES"] {
        let mut io = ScriptedIo::new(&[ok_ans]);
        super::approve::confirm_approval_interactive_io(&personal, &mut io)
            .expect("personal approval should accept y/yes");
    }
    for no_ans in ["n", "no", ""] {
        let mut io = ScriptedIo::new(&[no_ans]);
        assert!(super::approve::confirm_approval_interactive_io(&personal, &mut io).is_err());
    }
}

#[test]
fn approve_device_selector_validates_strict_hex_length_and_prefix_matching() {
    use std::collections::BTreeSet;
    use hogman_dag::{Ed25519SecretKey, GroupId, InviteId};
    use crate::ops::PreparedApproveInvite;

    // Reject < 16 chars, > 64 chars, and any non-hex characters (including hyphens/spaces).
    for bad in [
        "",
        "0123456789abcde",
        "0123456789abcdefg",
        "0123-4567-89ab-cdef",
        "zzzzzzzzzzzzzzzz",
        &"a".repeat(65),
    ] {
        assert!(
            super::approve::parse_device_selector(bad).is_err(),
            "M1: invalid --device selector {bad:?} must fail closed"
        );
    }

    let pk = Ed25519SecretKey::generate().unwrap().public_key();
    let other_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let pk_hex = pk.to_hex();
    let prefix_16_upper = pk_hex[..16].to_ascii_uppercase();

    assert_eq!(
        super::approve::parse_device_selector(&prefix_16_upper).unwrap(),
        pk_hex[..16]
    );
    assert_eq!(
        super::approve::parse_device_selector(&pk_hex.to_ascii_uppercase()).unwrap(),
        pk_hex
    );

    let inv_id = InviteId::generate().unwrap();
    let cand = PreparedApproveInvite {
        group_id: GroupId::generate().unwrap(),
        pen_slug: "myfarm".to_owned(),
        pen_apex: "pens.example".to_owned(),
        invite_id: inv_id,
        invite_id_hex: inv_id.to_hex(),
        submitter_device_pubkey: pk,
        submitter_fingerprint: crate::ops::format_device_fingerprint(&pk),
        submitted_handle: "bob".to_owned(),
        handle: "bob".to_owned(),
        device_name: "laptop".to_owned(),
        requested_server: false,
        approved_is_host: false,
        pinned_handle: None,
        is_additional_device: false,
        verify_code: 123_456,
        verify_code_formatted: "123-456".to_owned(),
        handle_collision: false,
        active_handles: BTreeSet::new(),
        existing_handle_subpens: Vec::new(),
    };

    super::approve::verify_device_matches(&cand, &pk_hex).expect("full 64-hex must match");
    super::approve::verify_device_matches(&cand, &pk_hex[..16]).expect("16-hex prefix must match");
    assert!(
        super::approve::verify_device_matches(&cand, &other_pk.to_hex()).is_err(),
        "wrong pubkey must fail closed"
    );
}

#[tokio::test]
async fn terminal_no_echo_fails_closed_without_path_fallback_and_restores_guard_on_cancel() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[cfg(unix)]
    {
        // Bare "stty" (relative PATH lookup) MUST NEVER be accepted.
        assert_eq!(
            super::terminal::resolve_trusted_stty_path_in(&["stty", "/nonexistent/stty"]),
            None
        );
        for bad_bin in ["stty", "/nonexistent/hogman-missing-stty"] {
            let err = super::terminal::NoEchoGuard::disable_echo_with_bin(bad_bin)
                .err()
                .expect("missing/relative stty path must fail closed");
            assert!(
                err.to_string().contains("--stdin"),
                "expected actionable --stdin error, got: {err}"
            );
        }

        // A failing absolute binary (/usr/bin/false or /bin/false) MUST fail closed instead of
        // silently reading the invite key with echo ON.
        let false_bin = ["/usr/bin/false", "/bin/false"]
            .into_iter()
            .find(|p| std::path::Path::new(p).is_file())
            .expect("Unix system must have /usr/bin/false or /bin/false");
        let err = super::terminal::NoEchoGuard::disable_echo_with_bin(false_bin)
            .err()
            .expect("non-zero stty exit must fail closed");
        assert_eq!(err.to_string(), super::terminal::UNIX_NO_ECHO_FAIL_MSG);
    }

    // Verify Ctrl-C / cancellation drops the no-echo guard BEFORE returning so terminal echo is restored!
    struct TrackingGuard(Arc<AtomicBool>);
    impl Drop for TrackingGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let restored = Arc::new(AtomicBool::new(false));
    let (_tx, rx) = tokio::sync::oneshot::channel();
    let err = super::terminal::read_secret_with_guard_and_cancel(
        TrackingGuard(Arc::clone(&restored)),
        rx,
        std::future::ready(()),
    )
    .await
    .expect_err("interrupt cancellation must return error");
    assert!(err.to_string().contains("canceled"));
    assert!(
        restored.load(Ordering::SeqCst),
        "L1: NoEchoGuard Drop MUST run on Ctrl-C interrupt before returning"
    );
}

#[tokio::test]
async fn b3_join_only_pins_owner_signed_invite_relays_not_non_owner_invites() {
    use hogman_dag::{InviteBundle, compute_submit_token_hash, encrypt_invite_bundle, hash_fetch_token};
    use url::Url;

    use crate::mock_registry::MockRegistry;
    use crate::registry_client::RegistryClient;

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-b3-join-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&work).unwrap();

    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    // 1. Initialize an owner pen with an owner-signed relay URL.
    let owner_dir = work.join("owner");
    let init_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        owner_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "init",
        "--pen",
        "trustpen",
        "--handle",
        "alice",
        "--registry",
        reg_url.as_str(),
        "--relay",
        "https://owner-relay.hogman.example",
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(init_cli).await.expect("owner init succeeds");

    let owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_rec = owner_store.find_by_slug("trustpen").unwrap().clone();
    let owner_kc = crate::state::LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let sk_owner = crate::ops::load_owner_secret_key(&owner_kc, owner_rec.group_id).unwrap();
    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();
    let now = crate::ops::unix_now_secs();

    // 2. Owner-signed invite (`bundle.sign_by_owner(&sk_owner)`) -> joiner MUST pin `owner_signed_relay_urls`!
    let owner_inv = crate::ops::create_invite(
        &mut ClientStore::open(owner_dir.clone()).unwrap(),
        &owner_kc,
        "trustpen",
        None,
        3600,
        false,
        true,
    )
    .await
    .expect("create owner-signed invite");
    let owner_join_dir = work.join("joiner-owner-inv");
    let join_owner_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        owner_join_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "join",
        &*owner_inv.invite_token_oob,
        "--handle",
        "bob",
        "--registry",
        reg_url.as_str(),
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(join_owner_cli)
        .await
        .expect("join with owner-signed invite succeeds");
    let joiner_owner_store = ClientStore::open(owner_join_dir).unwrap();
    let joiner_owner_rec = joiner_owner_store.get_pen(&owner_rec.group_id).unwrap();
    assert_eq!(
        joiner_owner_rec.owner_signed_relay_urls,
        vec![Url::parse("https://owner-relay.hogman.example").unwrap()],
        "owner-signed InviteBundle relay_urls MUST be stored in owner_signed_relay_urls"
    );

    // 3. Non-owner invite (signed by a non-owner / Sub-Pen Admin key != pk_owner) -> MUST NOT pin `owner_signed_relay_urls`!
    let non_owner_sk = Ed25519SecretKey::generate().unwrap();
    let non_owner_secret = InviteSecret::generate().unwrap();
    let non_owner_id = non_owner_secret.invite_id();
    let mut non_owner_bundle = InviteBundle {
        group_id: owner_rec.group_id,
        genesis_hash: owner_rec.genesis_hash,
        pk_owner: owner_rec.genesis_pk_owner,
        pen_slug: owner_rec.pen_slug.clone(),
        pen_apex: owner_rec.pen_apex.clone(),
        expires_at_unix: now + 3600,
        registry_url: Some(reg_url.to_string()),
        relay_urls: vec!["https://subpen-admin-relay.hogman.example".to_owned()],
        pinned_handle: None,
        owner_sig: None,
    };
    let non_owner_msg = non_owner_bundle.owner_signing_bytes().unwrap();
    non_owner_bundle.owner_sig = Some(non_owner_sk.sign(&non_owner_msg));
    assert!(
        !non_owner_bundle.has_verified_owner_signature(),
        "signature from non-owner key MUST NOT verify as pk_owner"
    );
    let enc_non_owner =
        encrypt_invite_bundle(&non_owner_secret, &non_owner_id, &non_owner_bundle, now).unwrap();
    let fth = hash_fetch_token(&non_owner_secret.fetch_token());
    let sth = compute_submit_token_hash(&non_owner_secret.submit_token());
    reg_client
        .register_invite(
            &sk_owner,
            &owner_rec.group_id,
            &non_owner_id,
            &sth,
            3600,
            Some((&fth, &enc_non_owner)),
        )
        .await
        .unwrap();

    let non_owner_join_dir = work.join("joiner-non-owner-inv");
    let join_non_owner_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        non_owner_join_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "join",
        &non_owner_secret.to_token_string(),
        "--handle",
        "carol",
        "--registry",
        reg_url.as_str(),
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(join_non_owner_cli)
        .await
        .expect("join with non-owner invite succeeds");
    let joiner_non_owner_store = ClientStore::open(non_owner_join_dir).unwrap();
    let joiner_non_owner_rec = joiner_non_owner_store.get_pen(&owner_rec.group_id).unwrap();
    assert!(
        joiner_non_owner_rec.owner_signed_relay_urls.is_empty(),
        "non-owner InviteBundle relay_urls MUST NOT be stored in owner_signed_relay_urls"
    );
    assert_eq!(
        joiner_non_owner_rec.allowed_relay_urls,
        vec![Url::parse("https://subpen-admin-relay.hogman.example").unwrap()],
        "non-owner invite relay_urls remain advisory only until owner-signed DirectorySnapshot syncs"
    );

    // 4. Unsigned InviteBundle (`owner_sig: None`) ALSO MUST NOT pin `owner_signed_relay_urls`!
    let unsigned_secret = InviteSecret::generate().unwrap();
    let unsigned_id = unsigned_secret.invite_id();
    let unsigned_bundle = InviteBundle {
        group_id: owner_rec.group_id,
        genesis_hash: owner_rec.genesis_hash,
        pk_owner: owner_rec.genesis_pk_owner,
        pen_slug: owner_rec.pen_slug.clone(),
        pen_apex: owner_rec.pen_apex.clone(),
        expires_at_unix: now + 3600,
        registry_url: Some(reg_url.to_string()),
        relay_urls: vec!["https://unsigned-bundle-relay.hogman.example".to_owned()],
        pinned_handle: None,
        owner_sig: None,
    };
    let enc_unsigned =
        encrypt_invite_bundle(&unsigned_secret, &unsigned_id, &unsigned_bundle, now).unwrap();
    let fth2 = hash_fetch_token(&unsigned_secret.fetch_token());
    let sth2 = compute_submit_token_hash(&unsigned_secret.submit_token());
    reg_client
        .register_invite(
            &sk_owner,
            &owner_rec.group_id,
            &unsigned_id,
            &sth2,
            3600,
            Some((&fth2, &enc_unsigned)),
        )
        .await
        .unwrap();

    let unsigned_join_dir = work.join("joiner-unsigned-inv");
    let join_unsigned_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        unsigned_join_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "join",
        &unsigned_secret.to_token_string(),
        "--handle",
        "dave",
        "--registry",
        reg_url.as_str(),
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(join_unsigned_cli)
        .await
        .expect("join with unsigned invite succeeds");
    let joiner_unsigned_store = ClientStore::open(unsigned_join_dir).unwrap();
    let joiner_unsigned_rec = joiner_unsigned_store.get_pen(&owner_rec.group_id).unwrap();
    assert!(
        joiner_unsigned_rec.owner_signed_relay_urls.is_empty(),
        "unsigned InviteBundle relay_urls MUST NOT be stored in owner_signed_relay_urls"
    );

    let _ = std::fs::remove_dir_all(&work);
}
