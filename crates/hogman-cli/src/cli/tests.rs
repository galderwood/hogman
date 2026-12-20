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
        vec![
            "hogman", "init", "--pen", "myfarm", "--handle", "alice", "--name", "My Farm",
        ],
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
        vec!["hogman", "invite", "--pen", "myfarm", "--offline"],
        vec!["hogman", "device", "add", "--pen", "myfarm"],
        vec![
            "hogman", "server", "enable", "alice", "macbook", "--pen", "myfarm",
        ],
        vec![
            "hogman", "server", "disable", "alice", "macbook", "--pen", "myfarm",
        ],
        vec!["hogman", "subpen", "add", "myfarm/dev", "alice", "--yes"],
        vec![
            "hogman",
            "subpen",
            "add",
            "myfarm/dev",
            "--server",
            "nas-1",
            "--yes",
        ],
        vec!["hogman", "subpen", "remove", "myfarm/dev", "alice", "--yes"],
        vec![
            "hogman",
            "subpen",
            "remove",
            "myfarm/dev",
            "--server",
            "nas-1",
            "--yes",
        ],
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
        vec![
            "hogman",
            "pen",
            "set-relays",
            "myfarm",
            "--clear",
            "--offline",
        ],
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
        vec![
            "hogman",
            "subpen",
            "create",
            "myfarm/dev",
            "--admin",
            "alice",
        ],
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
            "drop",
            "/srv/drop",
            "--download-only",
            "--pen",
            "homelab",
        ],
        vec!["hogman", "sync"],
        vec!["hogman", "hostd", "init-config"],
        vec!["hogman", "hostd", "init-config", "--no-acme"],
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
        vec![
            "hogman", "share", "url", "--pen", "myfarm", "--share", "photos",
        ],
        vec![
            "hogman",
            "share",
            "url",
            "--pen",
            "homelab/family",
            "--share",
            "immich",
        ],
        vec![
            "hogman", "share", "pac", "--pen", "myfarm", "--port", "54321",
        ],
        vec!["hogman", "share", "list", "--pen", "homelab"],
        vec!["hogman", "game", "connect", "--pen", "homelab", "mc"],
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
        vec![
            "hogman",
            "recover",
            "--pen",
            "myfarm",
            "--rollback-to-seq",
            "3",
        ],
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
        vec!["hogman", "daemon"],
    ] {
        assert!(
            Cli::try_parse_from(argv.clone()).is_ok(),
            "failed parsing {argv:?}"
        );
    }

    for argv in [
        // #4371: --is-host is replaced by --server.
        vec![
            "hogman",
            "init",
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--is-host",
        ],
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
        // Retired local Admin UI command and daemon flag must be rejected (#4904).
        vec!["hogman", "admin"],
        vec!["hogman", "admin", "--no-open"],
        vec!["hogman", "admin", "--logout-all"],
        vec!["hogman", "daemon", "--admin"],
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
        "hogman", "init", "--pen", "myfarm", "--handle", "alice", "--name", "My Farm",
    ])
    .expect("parse init");
    match init.command {
        Commands::Init { apex, name, .. } => {
            assert_eq!(apex, None);
            assert_eq!(name.as_deref(), Some("My Farm"));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let init_default_name =
        Cli::try_parse_from(["hogman", "init", "--pen", "homelab", "--handle", "alice"])
            .expect("parse init without --name");
    match init_default_name.command {
        Commands::Init { pen, name, .. } => {
            assert_eq!(pen.as_deref(), Some("homelab"));
            assert_eq!(name, None);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let share_url = Cli::try_parse_from([
        "hogman", "share", "url", "--pen", "myfarm", "--share", "photos",
    ])
    .expect("parse share url");
    match share_url.command {
        Commands::Share(ShareArgs {
            action: Some(ShareCommand::Url { apex, .. }),
            ..
        }) => assert_eq!(apex, "p.hogpen.network"),
        other => panic!("unexpected command: {other:?}"),
    }

    let share_pac = Cli::try_parse_from([
        "hogman", "share", "pac", "--pen", "myfarm", "--port", "54321",
    ])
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
        resolve_default_state_dir(
            Some(OsStr::new("/srv/state")),
            Some(OsStr::new("/srv/home"))
        )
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
        "--device-name",
        "alice-dev",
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
        .verify_genesis_and_epoch_pin(
            &rec.genesis_hash,
            &rec.genesis_pk_owner,
            rec.min_owner_epoch,
        )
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
                initial_device_wrap: wrap_gmk(gmk, &dev_ek, &group_id, 1, 1, &dev_sk.public_key())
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
                owner_ek_hash: None,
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
    assert_eq!(
        sanitize_cli_display("My Clean Share 01"),
        "My Clean Share 01"
    );
}

#[test]
fn approve_verify_code_matching_fails_closed_on_duplicate_code_or_missing() {
    use crate::ops::PreparedApproveInvite;
    use hogman_dag::{Ed25519SecretKey, GroupId, InviteId};
    use std::collections::BTreeSet;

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
            is_device_add: false,
            is_door_vouched: false,
            requester_device_pubkey: None,
            requester_device_name: None,
            verify_code: code,
            verify_code_formatted: hogman_dag::format_verify_code(code),
            handle_collision: false,
            device_name_collision: false,
            active_handles: BTreeSet::new(),
            existing_handle_subpens: Vec::new(),
            unapprovable_reason: None,
        }
    };

    // 0 matches -> fail closed.
    let err_none =
        super::approve::match_candidate_by_verify_code(vec![make_cand(123_456, "bob")], "999-999")
            .expect_err("missing verify code must fail closed");
    assert!(err_none.to_string().contains("no pending invite"));

    // 1 match (with or without hyphen) -> succeeds.
    let ok =
        super::approve::match_candidate_by_verify_code(vec![make_cand(482_917, "bob")], "482917")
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
    use crate::ops::PreparedApproveInvite;
    use hogman_dag::{Ed25519SecretKey, GroupId, InviteId};
    use std::collections::{BTreeSet, VecDeque};
    use std::io;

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
            is_device_add: false,
            is_door_vouched: false,
            requester_device_pubkey: None,
            requester_device_name: None,
            verify_code: code,
            verify_code_formatted: hogman_dag::format_verify_code(code),
            handle_collision: false,
            device_name_collision: false,
            active_handles: BTreeSet::new(),
            existing_handle_subpens: Vec::new(),
            unapprovable_reason: None,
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
        !wrong_id_err.to_string().contains("482-917") && !wrong_id_io.prompts.contains("482-917"),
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
    use crate::ops::PreparedApproveInvite;
    use hogman_dag::{Ed25519SecretKey, GroupId, InviteId};
    use std::collections::BTreeSet;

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
        is_device_add: false,
        is_door_vouched: false,
        requester_device_pubkey: None,
        requester_device_name: None,
        verify_code: 123_456,
        verify_code_formatted: "123-456".to_owned(),
        handle_collision: false,
        device_name_collision: false,
        active_handles: BTreeSet::new(),
        existing_handle_subpens: Vec::new(),
        unapprovable_reason: None,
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
    use hogman_dag::{
        InviteBundle, compute_submit_token_hash, encrypt_invite_bundle, hash_fetch_token,
    };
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
        "--device-name",
        "alice-dev",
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
        "--device-name",
        "bob-dev",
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
        owner_epoch: 1,
        owner_dir_seq: 0,
        active_pk_owner: Some(owner_rec.genesis_pk_owner),
        is_device_add: false,
        requester_device_pubkey: None,
        requester_sig: None,
    };
    let non_owner_msg = non_owner_bundle.owner_signing_bytes(&non_owner_id).unwrap();
    non_owner_bundle.owner_sig = Some(non_owner_sk.sign(&non_owner_msg));
    assert!(
        !non_owner_bundle.has_verified_owner_signature(&non_owner_id),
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
        "--device-name",
        "carol-dev",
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
        owner_epoch: 1,
        owner_dir_seq: 0,
        active_pk_owner: Some(owner_rec.genesis_pk_owner),
        is_device_add: false,
        requester_device_pubkey: None,
        requester_sig: None,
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
        "--device-name",
        "dave-dev",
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

#[tokio::test]
async fn r2_1_fresh_joiner_rejects_directory_rollback_and_rewrapped_invite_id() {
    use hogman_dag::{
        CanonicalCbor, DirectorySnapshot, SignedDirectorySnapshot, compute_submit_token_hash,
        decrypt_invite_bundle, encrypt_invite_bundle, hash_fetch_token, parse_invite_token,
    };
    use url::Url;

    use crate::mock_registry::MockRegistry;
    use crate::ops::{approve_invite, create_invite, load_owner_secret_key, sync_pen_once};
    use crate::registry_client::RegistryClient;
    use crate::state::LocalFileKeychain;

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-r2-1-rollback-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&work).unwrap();

    let registry =
        MockRegistry::start_with_relays(vec!["https://rogue-relay.hogman.example".to_owned()])
            .await;
    let reg_url = registry.public_url().clone();

    // 1. Owner creates pen with owner-signed relay URL.
    let owner_dir = work.join("owner");
    let init_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        owner_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "init",
        "--pen",
        "r2pen",
        "--handle",
        "alice",
        "--device-name",
        "alice-dev",
        "--registry",
        reg_url.as_str(),
        "--relay",
        "https://owner-relay.hogman.example",
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(init_cli).await.expect("owner init succeeds");

    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let owner_rec = owner_store.find_by_slug("r2pen").unwrap().clone();
    let gid = owner_rec.group_id;
    let sk_owner = load_owner_secret_key(&owner_kc, gid).unwrap();
    let gmk = crate::ops::load_pen_gmk(&owner_kc, gid)
        .unwrap()
        .expect("owner GMK");
    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();

    // Build an older signed directory snapshot at dir_seq=3 with empty allowed_relay_urls,
    // and publish a newer owner-signed directory snapshot at dir_seq=5 with owner relay.
    let mut snap_empty = owner_rec.directory.clone().unwrap_or(DirectorySnapshot {
        pen_name: "r2pen".to_owned(),
        pen_slug: "r2pen".to_owned(),
        ..Default::default()
    });
    snap_empty.allowed_relay_urls.clear();
    let old_dir_seq3 = SignedDirectorySnapshot::sign(&sk_owner, gid, 1, 1, 3, &gmk, &snap_empty)
        .unwrap()
        .to_canonical_cbor()
        .unwrap();
    let eq_dir_seq5_empty =
        SignedDirectorySnapshot::sign(&sk_owner, gid, 1, 1, 5, &gmk, &snap_empty)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
    let newer_dir_seq6_empty =
        SignedDirectorySnapshot::sign(&sk_owner, gid, 1, 1, 6, &gmk, &snap_empty)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();

    let mut snap_with_relay = snap_empty.clone();
    snap_with_relay.allowed_relay_urls = vec!["https://owner-relay.hogman.example".to_owned()];
    let dir_seq5_relay =
        SignedDirectorySnapshot::sign(&sk_owner, gid, 1, 1, 5, &gmk, &snap_with_relay)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
    reg_client
        .put_directory(&gid, &sk_owner, &dir_seq5_relay)
        .await
        .expect("publish dir_seq=5 with owner relay");
    sync_pen_once(&mut owner_store, &owner_kc, "r2pen", None, false, true)
        .await
        .expect("owner syncs to dir_seq=5");
    assert_eq!(owner_store.get_pen(&gid).unwrap().directory_seq, 5);

    // 2. Owner creates invite at (owner_epoch=1, dir_seq=5).
    let inv = create_invite(&mut owner_store, &owner_kc, "r2pen", 3600, false, true)
        .await
        .expect("create invite at dir_seq=5");
    let inv_secret = parse_invite_token(&inv.invite_token_oob).unwrap();
    let inv_id = inv_secret.invite_id();
    let enc_bundle = reg_client
        .fetch_invite_bundle(&inv_id, &inv_secret.fetch_token())
        .await
        .unwrap();
    let now = crate::ops::unix_now_secs();
    let dec_bundle = decrypt_invite_bundle(&inv_secret, &inv_id, &enc_bundle, now).unwrap();
    assert_eq!(dec_bundle.owner_epoch, 1);
    assert_eq!(dec_bundle.owner_dir_seq, 5);
    assert!(dec_bundle.has_verified_owner_signature(&inv_id));

    // 3. Re-wrapping the signed InviteBundle under a different invite_id MUST fail owner_sig verification
    //    and MUST NOT pin owner_signed_relay_urls or pending_invite_owner_pin on join!
    let rewrapped_secret = InviteSecret::generate().unwrap();
    let rewrapped_id = rewrapped_secret.invite_id();
    assert!(
        dec_bundle
            .verify_owner_signature(&sk_owner.public_key(), &rewrapped_id)
            .is_err(),
        "re-wrapped InviteBundle MUST fail verify_owner_signature under a different invite_id"
    );
    let enc_rewrapped =
        encrypt_invite_bundle(&rewrapped_secret, &rewrapped_id, &dec_bundle, now).unwrap();
    let rw_fth = hash_fetch_token(&rewrapped_secret.fetch_token());
    let rw_sth = compute_submit_token_hash(&rewrapped_secret.submit_token());
    reg_client
        .register_invite(
            &sk_owner,
            &gid,
            &rewrapped_id,
            &rw_sth,
            3600,
            Some((&rw_fth, &enc_rewrapped)),
        )
        .await
        .unwrap();
    let rewrapped_join_dir = work.join("joiner-rewrapped");
    let join_rw_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        rewrapped_join_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "join",
        &rewrapped_secret.to_token_string(),
        "--handle",
        "mallory",
        "--device-name",
        "mallory-dev",
        "--registry",
        reg_url.as_str(),
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(join_rw_cli)
        .await
        .expect("join with re-wrapped bundle runs with advisory relays only");
    let rw_rec = ClientStore::open(rewrapped_join_dir)
        .unwrap()
        .get_pen(&gid)
        .unwrap()
        .clone();
    assert!(
        rw_rec.owner_signed_relay_urls.is_empty(),
        "re-wrapped InviteBundle MUST NOT pin owner_signed_relay_urls"
    );
    assert!(
        rw_rec.pending_invite_owner_pin.is_none(),
        "re-wrapped InviteBundle MUST NOT record pending_invite_owner_pin"
    );

    // 4. Legitimate fresh joiner joins with the dir_seq=5 owner-signed invite.
    let joiner_dir = work.join("joiner-bob");
    let join_bob_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        joiner_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "join",
        &*inv.invite_token_oob,
        "--handle",
        "bob",
        "--device-name",
        "bob-dev",
        "--registry",
        reg_url.as_str(),
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(join_bob_cli)
        .await
        .expect("bob joins with owner-signed invite");

    let expected_owner_relay = vec![Url::parse("https://owner-relay.hogman.example").unwrap()];
    let mut joiner_store = ClientStore::open(joiner_dir.clone()).unwrap();
    let joiner_kc = LocalFileKeychain::open(joiner_dir.join("keys")).unwrap();
    let joiner_rec_pre = joiner_store.get_pen(&gid).unwrap().clone();
    assert_eq!(joiner_rec_pre.owner_epoch, 1);
    assert_eq!(joiner_rec_pre.min_owner_epoch, 1);
    assert_eq!(joiner_rec_pre.directory_seq, 5);
    assert_eq!(joiner_rec_pre.owner_signed_relay_urls, expected_owner_relay);
    assert_eq!(
        joiner_rec_pre
            .pending_invite_owner_pin
            .as_ref()
            .map(|p| p.owner_dir_seq),
        Some(5)
    );

    // Owner approves bob so bob is active in Layer-0 and has a WrappedGmk.
    approve_invite(
        &mut owner_store,
        &owner_kc,
        "r2pen",
        &inv_id.to_hex(),
        None,
        false,
        true,
    )
    .await
    .expect("owner approves bob");

    // 5. Rogue registry serves an older signed directory snapshot (dir_seq=3, relays=[])!
    //    Fresh joiner's sync MUST fail closed and MUST NOT clear owner_signed_relay_urls!
    registry.force_directory_snapshot(&gid, Some((1, 1, 3, old_dir_seq3.clone())));
    let rollback_err = sync_pen_once(&mut joiner_store, &joiner_kc, "r2pen", None, false, true)
        .await
        .expect_err("rogue registry serving dir_seq=3 < owner_dir_seq=5 MUST fail closed");
    assert!(
        rollback_err.to_string().contains("directory rollback"),
        "expected directory rollback error, got: {rollback_err:#}"
    );
    let after_rollback = joiner_store.get_pen(&gid).unwrap().clone();
    assert_eq!(
        after_rollback.owner_signed_relay_urls, expected_owner_relay,
        "failed rollback sync MUST NOT clear joiner's owner_signed_relay_urls"
    );
    assert_eq!(after_rollback.directory_seq, 5);

    // 6. Rogue registry tries 404 on first sync to reset directory_seq to 0 -> MUST preserve
    //    both owner_signed_relay_urls AND directory_seq=5 so a subsequent dir_seq=3 STILL fails!
    registry.force_directory_snapshot(&gid, None);
    let sync_404 = sync_pen_once(&mut joiner_store, &joiner_kc, "r2pen", None, false, true)
        .await
        .expect("sync with 404 directory succeeds while keeping pins");
    assert_eq!(
        sync_404.allowed_relay_urls,
        vec!["https://owner-relay.hogman.example".to_owned()]
    );
    let after_404 = joiner_store.get_pen(&gid).unwrap().clone();
    assert_eq!(after_404.owner_signed_relay_urls, expected_owner_relay);
    assert_eq!(after_404.directory_seq, 5);

    registry.force_directory_snapshot(&gid, Some((1, 1, 3, old_dir_seq3)));
    assert!(
        sync_pen_once(&mut joiner_store, &joiner_kc, "r2pen", None, false, true)
            .await
            .is_err(),
        "second sync with rolled-back dir_seq=3 after 404 MUST still fail closed"
    );

    // 7. Rogue registry serves dir_seq=5 (<= prev_pinned_dir_seq=5) with relays=[] -> MUST NOT clear!
    registry.force_directory_snapshot(&gid, Some((1, 1, 5, eq_dir_seq5_empty)));
    let sync_eq = sync_pen_once(&mut joiner_store, &joiner_kc, "r2pen", None, false, true)
        .await
        .expect("sync at equal dir_seq=5 succeeds without clearing owner relays");
    assert_eq!(
        sync_eq.allowed_relay_urls,
        vec!["https://owner-relay.hogman.example".to_owned()]
    );
    assert_eq!(
        joiner_store.get_pen(&gid).unwrap().owner_signed_relay_urls,
        expected_owner_relay
    );

    // 8. Owner genuinely publishes dir_seq=6 > 5 with relays=[] -> clears owner_signed_relay_urls cleanly!
    registry.force_directory_snapshot(&gid, Some((1, 1, 6, newer_dir_seq6_empty)));
    let _sync_clear = sync_pen_once(&mut joiner_store, &joiner_kc, "r2pen", None, false, true)
        .await
        .expect("sync at strictly newer dir_seq=6 with [] clears owner relays");
    assert!(
        joiner_store
            .get_pen(&gid)
            .unwrap()
            .owner_signed_relay_urls
            .is_empty(),
        "strictly newer same-epoch dir_seq=6 > 5 with [] MUST clear owner_signed_relay_urls"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn r2_1_post_rotate_owner_epoch2_rejects_retired_genesis_owner_sig_and_preserves_member_relays()
 {
    use hogman_dag::{
        AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, InviteBundle, LogOp,
        PROTOCOL_VERSION, RotateOwnerOp, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry,
        WrapAlg, compute_key_commit, compute_submit_token_hash, encrypt_directory,
        encrypt_invite_bundle, hash_fetch_token, sign_acme_owner_rotate, sign_device_pop,
        sign_epoch_freshness_attestation, sign_genesis_freshness_attestation, wrap_gmk,
    };
    use url::Url;

    use crate::mock_registry::MockRegistry;
    use crate::ops::{load_device_hybrid_kem, sync_pen_once};
    use crate::registry_client::{RegistryClient, WrapUpload};
    use crate::state::{LocalFileKeychain, PenClientRecord};

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-r2-1-epoch2-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&work).unwrap();

    let registry =
        MockRegistry::start_with_relays(vec!["https://fallback-relay.hogman.example".to_owned()])
            .await;
    let reg_url = registry.public_url().clone();
    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();

    // 1. Build a pen that starts in epoch 1 (owner1), then rotates via RotateOwner to epoch 2 (owner2).
    let owner1 = Ed25519SecretKey::generate().unwrap();
    let owner2 = Ed25519SecretKey::generate().unwrap();
    let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner1.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let now = crate::ops::unix_now_secs();

    // Existing member device enrolled at Genesis (epoch 1) with owner-signed relays.
    let member_dir = work.join("existing-member");
    let member_kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
    let member_seed = super::load_or_init_master_seed(&member_kc).unwrap();
    let member_sk = hogman_dag::derive_pen_transport_key(&member_seed, &gid);
    let member_kem = HybridKemKeyPair::generate().unwrap();
    let member_ek = member_kem.public_key().unwrap();
    super::store_device_hybrid_kem(&member_kc, gid, &member_kem).unwrap();

    let gmk1 = Gmk::generate().unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner1.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rb.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rb.ek_recovery.clone(),
            enc_dk_recovery: rb.enc_dk_recovery.clone(),
            initial_device_pubkey: member_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: member_ek.clone(),
            initial_device_pop: sign_device_pop(&member_sk, &gid, &member_ek).unwrap(),
            initial_device_is_host: false,
            initial_device_wrap: wrap_gmk(&gmk1, &member_ek, &gid, 1, 1, &member_sk.public_key())
                .unwrap(),
            recovery_wrap: wrap_gmk(&gmk1, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery).unwrap(),
            key_commit: compute_key_commit(&gid, 1, 1, &gmk1),
            directory: encrypt_directory(
                &gmk1,
                &gid,
                1,
                1,
                1,
                &owner1.public_key(),
                &DirectorySnapshot {
                    pen_name: "Rot Pen".to_owned(),
                    pen_slug: "rotpen".to_owned(),
                    allowed_relay_urls: vec!["https://member-pinned.hogman.example".to_owned()],
                    ..Default::default()
                },
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &rb.sk_recovery,
                gid,
                now - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&owner1)
    .unwrap();
    let mut state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    reg_client
        .create_pen(&owner1, &genesis, &[], None)
        .await
        .expect("register genesis");

    // Persist member's epoch-1 synced state BEFORE RotateOwner.
    let mut member_store = ClientStore::open(member_dir.clone()).unwrap();
    let mut member_rec = PenClientRecord::new_active(
        gid,
        state.genesis_hash(),
        "rotpen".to_owned(),
        "p.hogpen.network".to_owned(),
        member_sk.public_key(),
        owner1.public_key(),
        rb.pk_recovery,
        1,
        1,
        1,
        1,
        state.head_hash(),
        reg_url.clone(),
        vec![Url::parse("https://member-pinned.hogman.example").unwrap()],
        None,
    );
    member_rec.owner_signed_relay_urls =
        vec![Url::parse("https://member-pinned.hogman.example").unwrap()];
    member_store.upsert_pen(member_rec).unwrap();

    // RotateOwner (1 -> 2) with gmk2 and a new wrap for member_ek!
    let gmk2 = Gmk::generate().unwrap();
    let rot_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rb.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: 1,
            revoked_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&gid, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rb.ek_recovery, &gid, 2, 2, &rb.pk_recovery).unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &gid,
                2,
                2,
                2,
                &owner2.public_key(),
                &DirectorySnapshot {
                    pen_name: "Rot Pen".to_owned(),
                    pen_slug: "rotpen".to_owned(),
                    ..Default::default()
                },
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(&rb.sk_recovery, &gid, 2, &owner2.public_key()),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rb.sk_recovery,
                gid,
                2,
                1,
                1,
                *state.head_hash().as_bytes(),
                now - 30,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rb.sk_recovery)
    .unwrap();
    state.apply_entry(rot_entry.clone(), None).unwrap();
    let member_wrap_ep2 = wrap_gmk(&gmk2, &member_ek, &gid, 2, 2, &member_sk.public_key()).unwrap();
    let member_wrap_upload =
        WrapUpload::from_wrapped_gmk(2, 2, &member_sk.public_key(), &member_wrap_ep2).unwrap();
    reg_client
        .append_entry(
            &rb.sk_recovery,
            &gid,
            &rot_entry,
            None,
            &[member_wrap_upload],
        )
        .await
        .expect("append RotateOwner(2)");

    // 2a. Before owner2 publishes any epoch-2 SignedDirectorySnapshot (GET /directory = 404),
    //     an existing member syncing across RotateOwner (1 -> 2) MUST preserve its pinned relays
    //     so a rogue registry hiding GET /directory cannot clear owner_signed_relay_urls.
    let member_dir_no_dir = work.join("existing-member-no-dir");
    let mut member_store_no_dir = ClientStore::open(member_dir_no_dir.clone()).unwrap();
    member_store_no_dir
        .upsert_pen(member_store.get_pen(&gid).unwrap().clone())
        .unwrap();
    sync_pen_once(
        &mut member_store_no_dir,
        &member_kc,
        "rotpen",
        None,
        false,
        true,
    )
    .await
    .expect("existing member syncs to epoch 2 without published epoch-2 directory");
    assert_eq!(
        member_store_no_dir
            .get_pen(&gid)
            .unwrap()
            .owner_signed_relay_urls,
        vec![Url::parse("https://member-pinned.hogman.example").unwrap()],
        "missing epoch-2 directory (404) MUST NOT clear existing member's owner_signed_relay_urls"
    );

    // 2b. Publish an epoch-2 signed directory with empty allowed_relay_urls at dir_seq=1:
    //     because it is cryptographically signed by the new epoch-2 pk_owner, an epoch-1 member
    //     syncing across epoch 1 -> 2 treats it as authoritative and clears retired epoch-1 pins (#4487).
    let ep2_empty_dir = SignedDirectorySnapshot::sign(
        &owner2,
        gid,
        2,
        2,
        1,
        &gmk2,
        &DirectorySnapshot {
            pen_name: "Rot Pen".to_owned(),
            pen_slug: "rotpen".to_owned(),
            ..Default::default()
        },
    )
    .unwrap()
    .to_canonical_cbor()
    .unwrap();
    reg_client
        .put_directory(&gid, &owner2, &ep2_empty_dir)
        .await
        .expect("put epoch-2 empty directory");

    sync_pen_once(&mut member_store, &member_kc, "rotpen", None, false, true)
        .await
        .expect("existing member syncs to epoch 2 with authoritative epoch-2 empty directory");
    let member_after = member_store.get_pen(&gid).unwrap();
    assert_eq!(member_after.owner_epoch, 2);
    assert!(
        member_after.owner_signed_relay_urls.is_empty(),
        "verified epoch-2 SignedDirectorySnapshot with [] MUST clear retired epoch-1 owner_signed_relay_urls"
    );

    // 3. Retired epoch-1 genesis key (owner1) bundle is NOT accepted as owner-signed against
    //    epoch-2 state! Both direct verify_owner_signature(&owner2.pk) AND join+sync discard its
    //    retired-epoch relay claim.
    let retired_inv_secret = InviteSecret::generate().unwrap();
    let retired_inv_id = retired_inv_secret.invite_id();
    let mut retired_bundle = InviteBundle {
        group_id: gid,
        genesis_hash: state.genesis_hash(),
        pk_owner: owner1.public_key(),
        pen_slug: "rotpen".to_owned(),
        pen_apex: "p.hogpen.network".to_owned(),
        expires_at_unix: now + 3600,
        registry_url: Some(reg_url.to_string()),
        relay_urls: vec!["https://retired-owner1-relay.hogman.example".to_owned()],
        pinned_handle: None,
        owner_sig: None,
        owner_epoch: 1,
        owner_dir_seq: 1,
        active_pk_owner: Some(owner1.public_key()),
        is_device_add: false,
        requester_device_pubkey: None,
        requester_sig: None,
    };
    retired_bundle
        .sign_by_owner(&owner1, &retired_inv_id)
        .expect("owner1 signs epoch-1 bundle");
    assert!(
        retired_bundle
            .verify_owner_signature(&owner2.public_key(), &retired_inv_id)
            .is_err(),
        "retired epoch-1 genesis pk_owner bundle MUST NOT verify against active epoch-2 pk_owner"
    );
    let enc_retired =
        encrypt_invite_bundle(&retired_inv_secret, &retired_inv_id, &retired_bundle, now).unwrap();
    reg_client
        .register_invite(
            &owner2,
            &gid,
            &retired_inv_id,
            &compute_submit_token_hash(&retired_inv_secret.submit_token()),
            3600,
            Some((
                &hash_fetch_token(&retired_inv_secret.fetch_token()),
                &enc_retired,
            )),
        )
        .await
        .unwrap();

    let retired_joiner_dir = work.join("joiner-retired-inv");
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            retired_joiner_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "join",
            &retired_inv_secret.to_token_string(),
            "--handle",
            "carol",
            "--device-name",
            "carol-dev",
            "--registry",
            reg_url.as_str(),
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect("join with retired epoch-1 invite");

    let mut retired_joiner_store = ClientStore::open(retired_joiner_dir.clone()).unwrap();
    let retired_joiner_kc = LocalFileKeychain::open(retired_joiner_dir.join("keys")).unwrap();
    let carol_pk = retired_joiner_store.get_pen(&gid).unwrap().device_pubkey;
    let carol_ek = load_device_hybrid_kem(&retired_joiner_kc, gid)
        .unwrap()
        .public_key()
        .unwrap();
    let carol_seed = super::load_or_init_master_seed(&retired_joiner_kc).unwrap();
    let carol_sk = hogman_dag::derive_pen_transport_key(&carol_seed, &gid);

    // Owner2 approves carol in epoch 2.
    let add_carol = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 3,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: owner2.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: carol_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: carol_ek.clone(),
            device_pop: sign_device_pop(&carol_sk, &gid, &carol_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk2, &carol_ek, &gid, 2, 2, &carol_pk).unwrap(),
        })),
    }
    .sign(&owner2)
    .unwrap();
    state.apply_entry(add_carol.clone(), None).unwrap();
    reg_client
        .append_entry(&owner2, &gid, &add_carol, None, &[])
        .await
        .expect("append AddDevice(carol) in epoch 2");

    sync_pen_once(
        &mut retired_joiner_store,
        &retired_joiner_kc,
        "rotpen",
        None,
        false,
        true,
    )
    .await
    .expect("carol syncs to epoch 2");
    let carol_after = retired_joiner_store.get_pen(&gid).unwrap();
    assert_eq!(carol_after.owner_epoch, 2);
    assert!(
        carol_after.owner_signed_relay_urls.is_empty(),
        "retired epoch-1 genesis owner invite relays MUST NOT be kept as owner_signed_relay_urls in epoch 2"
    );
    assert!(
        !carol_after
            .allowed_relay_urls
            .iter()
            .any(|u| u.as_str().contains("retired-owner1-relay")),
        "retired epoch-1 relay MUST NOT linger in allowed_relay_urls after syncing to epoch 2"
    );

    // 4. Forged epoch-2 bundle claiming owner_epoch=2 signed by an attacker key MUST fail closed
    //    on first sync when cross-checked against epoch-2 AuthorityState.pk_owner!
    let attacker_sk = Ed25519SecretKey::generate().unwrap();
    let forged_secret = InviteSecret::generate().unwrap();
    let forged_id = forged_secret.invite_id();
    let mut forged_bundle = InviteBundle {
        group_id: gid,
        genesis_hash: state.genesis_hash(),
        pk_owner: owner1.public_key(),
        pen_slug: "rotpen".to_owned(),
        pen_apex: "p.hogpen.network".to_owned(),
        expires_at_unix: now + 3600,
        registry_url: Some(reg_url.to_string()),
        relay_urls: vec!["https://attacker-relay.hogman.example".to_owned()],
        pinned_handle: None,
        owner_sig: None,
        owner_epoch: 2,
        owner_dir_seq: 1,
        active_pk_owner: Some(attacker_sk.public_key()),
        is_device_add: false,
        requester_device_pubkey: None,
        requester_sig: None,
    };
    forged_bundle
        .sign_by_owner(&attacker_sk, &forged_id)
        .expect("attacker self-signs forged active_pk_owner");
    let enc_forged =
        encrypt_invite_bundle(&forged_secret, &forged_id, &forged_bundle, now).unwrap();
    reg_client
        .register_invite(
            &owner2,
            &gid,
            &forged_id,
            &compute_submit_token_hash(&forged_secret.submit_token()),
            3600,
            Some((&hash_fetch_token(&forged_secret.fetch_token()), &enc_forged)),
        )
        .await
        .unwrap();

    let forged_joiner_dir = work.join("joiner-forged-ep2");
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            forged_joiner_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "join",
            &forged_secret.to_token_string(),
            "--handle",
            "dave",
            "--device-name",
            "dave-dev",
            "--registry",
            reg_url.as_str(),
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect("dave joins with forged epoch-2 invite");
    let mut forged_joiner_store = ClientStore::open(forged_joiner_dir.clone()).unwrap();
    let forged_joiner_kc = LocalFileKeychain::open(forged_joiner_dir.join("keys")).unwrap();
    let dave_pk = forged_joiner_store.get_pen(&gid).unwrap().device_pubkey;
    let dave_ek = load_device_hybrid_kem(&forged_joiner_kc, gid)
        .unwrap()
        .public_key()
        .unwrap();
    let dave_seed = super::load_or_init_master_seed(&forged_joiner_kc).unwrap();
    let dave_sk = hogman_dag::derive_pen_transport_key(&dave_seed, &gid);
    let add_dave = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 4,
        prev_hash: state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: owner2.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: dave_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: dave_ek.clone(),
            device_pop: sign_device_pop(&dave_sk, &gid, &dave_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk2, &dave_ek, &gid, 2, 2, &dave_pk).unwrap(),
        })),
    }
    .sign(&owner2)
    .unwrap();
    state.apply_entry(add_dave.clone(), None).unwrap();
    reg_client
        .append_entry(&owner2, &gid, &add_dave, None, &[])
        .await
        .expect("append AddDevice(dave)");

    let forged_err = sync_pen_once(
        &mut forged_joiner_store,
        &forged_joiner_kc,
        "rotpen",
        None,
        false,
        true,
    )
    .await
    .expect_err("forged epoch-2 active_pk_owner invite MUST fail closed on first sync");
    assert!(
        forged_err.to_string().contains("active_pk_owner"),
        "expected active_pk_owner mismatch error, got: {forged_err:#}"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn cutover_4487_unsigned_invite_caps_min_owner_epoch_to_one() {
    use hogman_dag::{
        AddDeviceOp, AuthorityState, DirectorySnapshot, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, Gmk, HybridKemKeyPair, InviteBundle, LogOp, PROTOCOL_VERSION, SigAlg,
        UnsignedLogEntry, WrapAlg, compute_key_commit, compute_submit_token_hash,
        encrypt_directory, encrypt_invite_bundle, hash_fetch_token, sign_device_pop,
        sign_genesis_freshness_attestation, wrap_gmk,
    };

    use crate::mock_registry::MockRegistry;
    use crate::ops::{load_device_hybrid_kem, sync_pen_once};
    use crate::registry_client::RegistryClient;
    use crate::state::LocalFileKeychain;

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-4487-unsigned-inv-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&work).unwrap();

    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();
    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let now = crate::ops::unix_now_secs();
    let owner_dev = Ed25519SecretKey::generate().unwrap();
    let owner_dev_kem = HybridKemKeyPair::generate().unwrap();
    let owner_dev_ek = owner_dev_kem.public_key().unwrap();
    let gmk = Gmk::generate().unwrap();

    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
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
            pk_recovery: rb.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rb.ek_recovery.clone(),
            enc_dk_recovery: rb.enc_dk_recovery.clone(),
            initial_device_pubkey: owner_dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: owner_dev_ek.clone(),
            initial_device_pop: sign_device_pop(&owner_dev, &gid, &owner_dev_ek).unwrap(),
            initial_device_is_host: false,
            initial_device_wrap: wrap_gmk(&gmk, &owner_dev_ek, &gid, 1, 1, &owner_dev.public_key())
                .unwrap(),
            recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery).unwrap(),
            key_commit: compute_key_commit(&gid, 1, 1, &gmk),
            directory: encrypt_directory(
                &gmk,
                &gid,
                1,
                1,
                1,
                &owner_sk.public_key(),
                &DirectorySnapshot {
                    pen_name: "Unsigned Invite Pen".to_owned(),
                    pen_slug: "uinvpen".to_owned(),
                    ..Default::default()
                },
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &rb.sk_recovery,
                gid,
                now - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    let mut state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    reg_client
        .create_pen(&owner_sk, &genesis, &[], None)
        .await
        .expect("register epoch-1 pen");

    // Craft an UNSIGNED InviteBundle with inflated untrusted owner_epoch = 999_999.
    let inv_secret = InviteSecret::generate().unwrap();
    let inv_id = inv_secret.invite_id();
    let inflated_unsigned_bundle = InviteBundle {
        group_id: gid,
        genesis_hash: state.genesis_hash(),
        pk_owner: owner_sk.public_key(),
        pen_slug: "uinvpen".to_owned(),
        pen_apex: "p.hogpen.network".to_owned(),
        expires_at_unix: now + 3600,
        registry_url: Some(reg_url.to_string()),
        relay_urls: Vec::new(),
        pinned_handle: None,
        owner_sig: None,
        owner_epoch: 999_999,
        owner_dir_seq: 42,
        active_pk_owner: Some(Ed25519SecretKey::generate().unwrap().public_key()),
        is_device_add: false,
        requester_device_pubkey: None,
        requester_sig: None,
    };
    assert!(!inflated_unsigned_bundle.has_verified_owner_signature(&inv_id));

    let enc = encrypt_invite_bundle(&inv_secret, &inv_id, &inflated_unsigned_bundle, now).unwrap();
    reg_client
        .register_invite(
            &owner_sk,
            &gid,
            &inv_id,
            &compute_submit_token_hash(&inv_secret.submit_token()),
            3600,
            Some((&hash_fetch_token(&inv_secret.fetch_token()), &enc)),
        )
        .await
        .unwrap();

    let joiner_dir = work.join("joiner");
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            joiner_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "join",
            &inv_secret.to_token_string(),
            "--handle",
            "bob",
            "--device-name",
            "bob-dev",
            "--registry",
            reg_url.as_str(),
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect("join with unsigned inflated bundle succeeds without self-bricking");

    let mut joiner_store = ClientStore::open(joiner_dir.clone()).unwrap();
    let joiner_rec = joiner_store.get_pen(&gid).unwrap().clone();
    assert_eq!(
        joiner_rec.min_owner_epoch, 1,
        "unsigned InviteBundle MUST cap min_owner_epoch to 1"
    );
    assert_eq!(
        joiner_rec.owner_epoch, 1,
        "unsigned InviteBundle MUST cap owner_epoch to 1"
    );
    assert_eq!(
        joiner_rec.max_attestation_owner_epoch, 1,
        "unsigned InviteBundle MUST cap max_attestation_owner_epoch to 1"
    );
    assert_eq!(
        joiner_rec.pk_owner,
        owner_sk.public_key(),
        "unsigned InviteBundle MUST ignore unauthenticated active_pk_owner"
    );
    assert!(joiner_rec.pending_invite_owner_pin.is_none());

    // Approve joiner in epoch 1 and verify sync succeeds cleanly (not self-bricked!).
    let joiner_kc = LocalFileKeychain::open(joiner_dir.join("keys")).unwrap();
    let joiner_seed = super::load_or_init_master_seed(&joiner_kc).unwrap();
    let joiner_sk = hogman_dag::derive_pen_transport_key(&joiner_seed, &gid);
    let joiner_ek = load_device_hybrid_kem(&joiner_kc, gid)
        .unwrap()
        .public_key()
        .unwrap();
    let add_bob = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: joiner_rec.device_pubkey,
            device_key_alg: SigAlg::Ed25519,
            device_ek: joiner_ek.clone(),
            device_pop: sign_device_pop(&joiner_sk, &gid, &joiner_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(&gmk, &joiner_ek, &gid, 1, 1, &joiner_rec.device_pubkey).unwrap(),
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(add_bob.clone(), None).unwrap();
    reg_client
        .append_entry(&owner_sk, &gid, &add_bob, None, &[])
        .await
        .expect("append AddDevice(bob) in epoch 1");

    let synced = sync_pen_once(&mut joiner_store, &joiner_kc, "uinvpen", None, false, true)
        .await
        .expect("joiner MUST sync cleanly at epoch 1 instead of self-bricking at 999999");
    assert_eq!(synced.owner_epoch, 1);

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn admission_cli_forbids_argv_secrets_and_enforces_mutual_exclusion() {
    // Raw argv secret flags (--claim-code, --admission-voucher) MUST NOT exist (#4501).
    assert!(
        Cli::try_parse_from([
            "hogman",
            "init",
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--claim-code",
            "PIG-AAAA-BBBB",
        ])
        .is_err(),
        "--claim-code argv flag MUST NOT exist"
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "init",
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--admission-voucher",
            "{}",
        ])
        .is_err(),
        "--admission-voucher argv flag MUST NOT exist"
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "pen",
            "register",
            "myfarm",
            "--claim-code",
            "PIG-AAAA-BBBB",
        ])
        .is_err(),
        "pen register --claim-code argv flag MUST NOT exist"
    );

    // Mutual exclusion between --admission-voucher-file and --claim-code-file / --claim-code-stdin.
    assert!(
        Cli::try_parse_from([
            "hogman",
            "init",
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--admission-voucher-file",
            "voucher.json",
            "--claim-code-file",
            "code.txt",
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "pen",
            "register",
            "myfarm",
            "--admission-voucher-file",
            "-",
            "--claim-code-stdin",
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "init",
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--claim-code-file",
            "code.txt",
            "--claim-code-stdin",
        ])
        .is_err()
    );

    // Valid safe invocations parse cleanly.
    assert!(
        Cli::try_parse_from([
            "hogman",
            "pen",
            "register",
            "myfarm",
            "--registry",
            "https://registry.hogman.example",
            "--admission-voucher-file",
            "-",
            "--json",
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "init",
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--claim-code-file",
            "code.txt",
            "--email",
            "alice@example.com",
            "--signup-url",
            "https://get.hogman.example",
        ])
        .is_ok()
    );
}

#[tokio::test]
async fn l2_online_init_and_pen_register_require_admission_input_unless_dev_mode_or_offline() {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-l2-admission-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&work).unwrap();

    // 1. Online `hogman init` against https:// without admission input in non-interactive mode
    //    MUST fail fast BEFORE network and lead with `--claim-code-stdin` (S10).
    let err_init = run_cli(
        Cli::try_parse_from([
            "hogman",
            "--json",
            "--state-dir",
            work.to_str().unwrap(),
            "init",
            "--pen",
            "prodpen",
            "--handle",
            "alice",
            "--device-name",
            "alice-dev",
            "--registry",
            "https://127.0.0.1:9",
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect_err("online init against https:// without admission input must fail fast");
    let init_msg = err_init.to_string();
    assert!(
        init_msg.contains("--claim-code-stdin")
            && init_msg.contains("--admission-voucher-file")
            && init_msg.contains("--offline"),
        "expected actionable admission flags in error, got: {init_msg}"
    );
    let stdin_pos = init_msg.find("--claim-code-stdin").unwrap();
    let voucher_pos = init_msg.find("--admission-voucher-file").unwrap();
    assert!(
        stdin_pos < voucher_pos,
        "S10: non-TTY online init error must lead with --claim-code-stdin, got: {init_msg}"
    );
    assert!(
        ClientStore::open(work.clone())
            .unwrap()
            .list_pens()
            .is_empty(),
        "fail-fast admission check must not persist a partial pen"
    );

    // 2. `--offline` init without admission input MUST still succeed cleanly.
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            work.to_str().unwrap(),
            "init",
            "--offline",
            "--pen",
            "prodpen",
            "--handle",
            "alice",
            "--device-name",
            "alice-dev",
            "--registry",
            "https://127.0.0.1:9",
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect("--offline init without admission input must succeed");

    // 3. Online `hogman pen register` against https:// without admission input or saved voucher
    //    MUST fail fast BEFORE hitting the network.
    let err_reg = run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            work.to_str().unwrap(),
            "pen",
            "register",
            "prodpen",
            "--registry",
            "https://127.0.0.1:9",
        ])
        .unwrap(),
    )
    .await
    .expect_err("online pen register against https:// without admission input must fail fast");
    let reg_msg = err_reg.to_string();
    assert!(
        reg_msg.contains("--claim-code-stdin") && reg_msg.contains("--admission-voucher-file"),
        "expected actionable admission flags in pen register error, got: {reg_msg}"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn sync_with_no_flags_syncs_all_local_pens_and_errors_when_empty() {
    use crate::mock_registry::MockRegistry;
    use crate::ops::{approve_invite, create_invite};

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-sync-all-{}", hex::encode(rnd)));
    let owner_dir = work.join("owner");
    let client_dir = work.join("client");
    let empty_dir = work.join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();

    // 1. 0 local pens -> clear actionable error message.
    let empty_err = run_cli(
        Cli::try_parse_from(["hogman", "--state-dir", empty_dir.to_str().unwrap(), "sync"])
            .unwrap(),
    )
    .await
    .expect_err("sync with 0 pens must error clearly");
    assert!(
        empty_err.to_string().contains("no local pens found"),
        "expected 'no local pens found' message, got: {empty_err}"
    );

    // 2. Enroll one client into TWO pens, then run `hogman sync` with zero pen flags!
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    for slug in ["penalpha", "penbeta"] {
        run_cli(
            Cli::try_parse_from([
                "hogman",
                "--state-dir",
                owner_dir.to_str().unwrap(),
                "--allow-insecure-http",
                "init",
                "--pen",
                slug,
                "--handle",
                "alice",
                "--device-name",
                "alice-dev",
                "--registry",
                reg_url.as_str(),
                "--no-service",
                "--no-browser-setup",
            ])
            .unwrap(),
        )
        .await
        .expect("owner init succeeds");

        let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
        let owner_kc = crate::state::LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
        let inv = create_invite(&mut owner_store, &owner_kc, slug, 3600, false, true)
            .await
            .unwrap();
        run_cli(
            Cli::try_parse_from([
                "hogman",
                "--state-dir",
                client_dir.to_str().unwrap(),
                "--allow-insecure-http",
                "join",
                &*inv.invite_token_oob,
                "--handle",
                "bob",
                "--device-name",
                "bob-dev",
                "--registry",
                reg_url.as_str(),
                "--no-service",
                "--no-browser-setup",
            ])
            .unwrap(),
        )
        .await
        .expect("client join succeeds");
        approve_invite(
            &mut owner_store,
            &owner_kc,
            slug,
            &inv.invite_id.to_hex(),
            None,
            false,
            true,
        )
        .await
        .expect("owner approve succeeds");
    }

    // Both pens start unsynced (head_seq == 0).
    {
        let before = ClientStore::open(client_dir.clone()).unwrap();
        assert_eq!(before.find_by_slug("penalpha").unwrap().head_seq, 0);
        assert_eq!(before.find_by_slug("penbeta").unwrap().head_seq, 0);
    }

    // Run `hogman sync` with NO `--pen` and NO `--group-id` -> MUST sync BOTH pens!
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            client_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "sync",
        ])
        .unwrap(),
    )
    .await
    .expect("hogman sync with no flags must sync all local pens");

    let after = ClientStore::open(client_dir.clone()).unwrap();
    let rec_a = after.find_by_slug("penalpha").unwrap();
    let rec_b = after.find_by_slug("penbeta").unwrap();
    assert!(rec_a.head_seq > 0 && rec_a.gmk_epoch >= 1);
    assert!(rec_b.head_seq > 0 && rec_b.gmk_epoch >= 1);

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn hostd_init_config_uses_smart_defaults_and_respects_no_acme() {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-hostd-def-{}", hex::encode(rnd)));
    let single_dir = work.join("single");
    let multi_dir = work.join("multi");

    // 1. Single HTTPS server pen -> `hogman hostd init-config` with ZERO flags defaults
    //    `--pen`, `--out`, `--key-out`, and `--acme-ns1 https://acme.hogman.network`.
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            single_dir.to_str().unwrap(),
            "init",
            "--offline",
            "--server",
            "--pen",
            "solepen",
            "--handle",
            "alice",
            "--device-name",
            "alice-srv",
            "--registry",
            "https://registry.hogman.network",
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect("offline init succeeds");

    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            single_dir.to_str().unwrap(),
            "hostd",
            "init-config",
        ])
        .unwrap(),
    )
    .await
    .expect("zero-flag hostd init-config succeeds");

    let default_cfg_path = single_dir.join("hostd.json");
    let default_key_path = single_dir.join("hostd.key");
    assert!(default_cfg_path.exists());
    assert!(default_key_path.exists());
    let cfg_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&default_cfg_path).unwrap()).unwrap();
    assert_eq!(cfg_val["acme"]["ns1_url"], "https://acme.hogman.network/");

    // 2. `--no-acme` disables default ACME even on HTTPS registry.
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            single_dir.to_str().unwrap(),
            "hostd",
            "init-config",
            "--no-acme",
        ])
        .unwrap(),
    )
    .await
    .expect("hostd init-config --no-acme succeeds");
    let cfg_no_acme: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&default_cfg_path).unwrap()).unwrap();
    assert!(cfg_no_acme.get("acme").is_none());

    // 3. Multiple pens without `--pen` fails clearly listing available pens.
    for slug in ["alpha", "beta"] {
        run_cli(
            Cli::try_parse_from([
                "hogman",
                "--state-dir",
                multi_dir.to_str().unwrap(),
                "init",
                "--offline",
                "--server",
                "--pen",
                slug,
                "--handle",
                "alice",
                "--device-name",
                "alice-srv",
                "--no-service",
                "--no-browser-setup",
            ])
            .unwrap(),
        )
        .await
        .unwrap();
    }
    let multi_err = run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            multi_dir.to_str().unwrap(),
            "hostd",
            "init-config",
        ])
        .unwrap(),
    )
    .await
    .expect_err("multiple pens without --pen must fail clearly");
    let msg = multi_err.to_string();
    assert!(msg.contains("alpha") && msg.contains("beta"), "got: {msg}");

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn recovery_phrase_callout_formats_ansi_box_for_tty_and_plain_text_for_no_color_or_pipe() {
    use std::ffi::OsStr;

    let words = [
        "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd",
        "abuse", "access", "accident", "account", "accuse", "achieve", "acid", "acoustic",
        "acquire", "across", "act", "action", "actor", "actress", "actual",
    ];
    let phrase = words.join(" ");

    assert!(super::pen::should_use_color(true, None));
    assert!(super::pen::should_use_color(true, Some(OsStr::new(""))));
    assert!(!super::pen::should_use_color(true, Some(OsStr::new("1"))));
    assert!(!super::pen::should_use_color(false, None));

    let colored = super::pen::format_recovery_phrase_callout(&phrase, true);
    assert!(colored.contains("\x1b[1;93m"));
    assert!(colored.contains("\x1b[1;97m"));
    assert!(colored.contains("\x1b[0m"));
    assert!(colored.contains("╔") && colored.contains("║") && colored.contains("╚"));
    assert!(
        colored
            .contains("IMPORTANT — WRITE DOWN YOUR 24-WORD OFFLINE RECOVERY PHRASE (SHOWN ONCE):")
    );
    for w in words {
        assert!(colored.contains(w), "colored callout missing word {w}");
    }

    let plain = super::pen::format_recovery_phrase_callout(&phrase, false);
    assert!(
        !plain.contains('\x1b'),
        "plain output must have zero ANSI escapes"
    );
    assert!(plain.contains("Write down your 24-word offline recovery phrase (shown ONCE):"));
    assert!(plain.contains(&phrase));
}

#[test]
fn share_list_line_and_folder_target_defaults_behave_cleanly() {
    use crate::ops::{LocalShareKind, LocalShareSpec, PublishShareTarget, ShareCertStatus};
    use hogman_dag::HostShareKind;

    let pk = "aa".repeat(32);

    // Active grant with no local cert_status.json MUST omit `[cert=unknown]`!
    let client_line = super::share::format_share_list_line(
        "photos--myfarm",
        "https://photos--myfarm.p.hogpen.network/",
        &pk,
        HostShareKind::Web,
        true,
        None,
        1_700_000_000,
        "Family Photos",
    );
    assert!(!client_line.contains("cert=unknown"));
    assert!(!client_line.contains('['));
    assert!(client_line.contains("(Family Photos)"));

    // Pending grant keeps `[cert=pending_grant]`.
    let pending_line = super::share::format_share_list_line(
        "photos--myfarm",
        "https://photos--myfarm.p.hogpen.network/",
        &pk,
        HostShareKind::Web,
        false,
        None,
        1_700_000_000,
        "Family Photos",
    );
    assert!(pending_line.contains("[cert=pending_grant]"));

    // Local cert_status.json Ready renders `[cert=ready]`.
    let ready_status = ShareCertStatus::Ready {
        issued_at_unix: 1_700_000_000,
    };
    let host_line = super::share::format_share_list_line(
        "photos--myfarm",
        "https://photos--myfarm.p.hogpen.network/",
        &pk,
        HostShareKind::Web,
        true,
        Some(&ready_status),
        1_700_000_000,
        "Family Photos",
    );
    assert!(host_line.contains("[cert=ready]"));

    // Game share keeps `[game (direct-only)]`.
    let game_line = super::share::format_share_list_line(
        "mc--myfarm",
        "https://mc--myfarm.p.hogpen.network/",
        &pk,
        HostShareKind::Game,
        true,
        None,
        1_700_000_000,
        "Minecraft",
    );
    assert!(game_line.contains("[game (direct-only)]"));

    // Folder share defaults to `allow_directory_listing: true`, `download_only: false`, `trusted_site: false`.
    let folder = super::share::infer_publish_target("/srv/videos", None, None, false, false, false)
        .expect("folder target inferred");
    match folder {
        PublishShareTarget::Folder {
            allow_directory_listing,
            download_only,
            trusted_site,
            ..
        } => {
            assert!(allow_directory_listing);
            assert!(!download_only);
            assert!(!trusted_site);
        }
        other => panic!("expected Folder target, got {other:?}"),
    }

    // `--download-only` sets `download_only: true` on folder shares and fails on web/game shares.
    let drop_folder =
        super::share::infer_publish_target("/srv/drop", None, None, false, true, false)
            .expect("download-only folder target inferred");
    assert!(matches!(
        drop_folder,
        PublishShareTarget::Folder {
            allow_directory_listing: true,
            download_only: true,
            trusted_site: false,
            ..
        }
    ));
    assert!(
        super::share::infer_publish_target("http://127.0.0.1:8080", None, None, false, true, false)
            .is_err()
    );
    assert!(
        super::share::infer_publish_target(
            "127.0.0.1:25565",
            Some(CliGameProto::Tcp),
            None,
            false,
            true,
            false
        )
        .is_err()
    );

    // `--trusted-site` sets `trusted_site: true` (with `download_only: false`), fails on web/game
    // shares, and conflicts with `--download-only` at both CLI arg parsing and inference layers.
    let trusted_folder =
        super::share::infer_publish_target("/srv/app", None, None, false, false, true)
            .expect("trusted-site folder target inferred");
    assert!(matches!(
        trusted_folder,
        PublishShareTarget::Folder {
            allow_directory_listing: true,
            download_only: false,
            trusted_site: true,
            ..
        }
    ));
    assert!(
        super::share::infer_publish_target("http://127.0.0.1:8080", None, None, false, false, true)
            .is_err()
    );
    assert!(
        super::share::infer_publish_target(
            "127.0.0.1:25565",
            Some(CliGameProto::Tcp),
            None,
            false,
            false,
            true
        )
        .is_err()
    );
    assert!(
        super::share::infer_publish_target("/srv/app", None, None, false, true, true).is_err(),
        "--download-only and --trusted-site must conflict"
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "share",
            "site",
            "/srv/site",
            "--download-only",
            "--trusted-site",
        ])
        .is_err(),
        "clap must reject --download-only combined with --trusted-site"
    );

    // Legacy pre-v0.2.1 LocalShareSpec JSON omitting `download_only` MUST default `download_only`
    // to `true` and `trusted_site` to `false` so existing shares keep strict drop posture.
    let legacy_json = r#"{"slug":"videos","kind":"folder","root_dir":"/srv/videos"}"#;
    let parsed_legacy: LocalShareSpec = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(parsed_legacy.kind, LocalShareKind::Folder);
    assert!(parsed_legacy.allow_directory_listing);
    assert!(parsed_legacy.download_only);
    assert!(!parsed_legacy.trusted_site);

    // Newly created v0.2.1 static-site share explicitly serializes `"download_only":false`
    // and omits `"trusted_site"` when false.
    let mut site_spec = parsed_legacy.clone();
    site_spec.download_only = false;
    let ser_site = serde_json::to_string(&site_spec).unwrap();
    assert!(
        ser_site.contains("\"download_only\":false"),
        "download_only=false must serialize explicitly, got: {ser_site}"
    );
    assert!(!ser_site.contains("trusted_site"));

    let mut trusted_spec = site_spec;
    trusted_spec.trusted_site = true;
    let ser_trusted = serde_json::to_string(&trusted_spec).unwrap();
    assert!(ser_trusted.contains("\"download_only\":false"));
    assert!(ser_trusted.contains("\"trusted_site\":true"));
}

#[tokio::test]
async fn dashboard_snapshot_reflects_live_daemon_proxy_ports() {
    use crate::native_host::{
        DaemonSnapshotSource, NativeHostSnapshot, NativePenEntry, SnapshotFuture,
    };

    #[derive(Debug)]
    struct MockDaemonSource(Result<NativeHostSnapshot, String>);

    impl DaemonSnapshotSource for MockDaemonSource {
        fn fetch_snapshot(&self) -> SnapshotFuture<'_> {
            let res = self.0.clone();
            Box::pin(
                async move { res.map_err(crate::native_host::NativeHostError::InvalidSnapshot) },
            )
        }
    }

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-cli-admin-proxy-{}", hex::encode(rnd)));

    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "init",
            "--offline",
            "--pen",
            "livepen",
            "--handle",
            "alice",
            "--device-name",
            "alice-dev",
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect("offline init succeeds");

    let mut store = ClientStore::open(state_dir.clone()).expect("open store");

    // 1. Live daemon serving `livepen` on port 50913 -> AdminDashboardSnapshot shows `Some(50913)`!
    let live_src = MockDaemonSource(Ok(NativeHostSnapshot::v2(vec![
        NativePenEntry::new("livepen", DEFAULT_PEN_APEX, 50913, true).unwrap(),
    ])));
    let live_ports = super::runtime::fetch_live_daemon_proxy_ports(&store, &live_src).await;
    let snap = crate::daemon::build_admin_dashboard_snapshot(&mut store, &live_ports);
    assert_eq!(snap.pens.len(), 1);
    assert_eq!(snap.pens[0].pen_slug, "livepen");
    assert_eq!(snap.pens[0].proxy_port, Some(50913));

    // 2. Unreachable daemon -> falls back gracefully to `None` without erroring!
    let down_src = MockDaemonSource(Err("daemon not running".to_owned()));
    let down_ports = super::runtime::fetch_live_daemon_proxy_ports(&store, &down_src).await;
    let down_snap = crate::daemon::build_admin_dashboard_snapshot(&mut store, &down_ports);
    assert_eq!(down_snap.pens[0].proxy_port, None);

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test]
async fn phase2b_pen_use_lifecycle_local_relays_and_hostd_config_isolation() {
    #[cfg(unix)]
    use crate::config::config_path;
    use crate::config::{HogmanConfig, load_config, save_config};

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-2b-penuse-{}", hex::encode(rnd)));
    let state_dir = work.join("state");

    // Pre-configure local config.json with custom relays (`#4651` #9):
    // - `config.relays` MUST stay strictly local preference (NEVER signed into DirectorySnapshot
    //   and NEVER leaked into `hostd init-config`!).
    save_config(
        &state_dir,
        &HogmanConfig {
            device_name: Some("cfg-box".to_owned()),
            relays: Some(vec!["https://local-pref-relay.hogman.example".to_owned()]),
            ..Default::default()
        },
        false,
    )
    .unwrap();

    // Initialize two offline server pens (`alpha` and `beta`).
    for slug in ["alpha", "beta"] {
        run_cli(
            Cli::try_parse_from([
                "hogman",
                "--state-dir",
                state_dir.to_str().unwrap(),
                "init",
                "--offline",
                "--server",
                "--pen",
                slug,
                "--handle",
                "alice",
                "--device-name",
                "alice-srv",
                "--no-service",
                "--no-browser-setup",
            ])
            .unwrap(),
        )
        .await
        .expect("offline init succeeds");
    }

    // Verify `config.relays` was NEVER owner-signed into DirectorySnapshot on `init`!
    {
        let store = ClientStore::open_readonly(state_dir.clone()).unwrap();
        let rec = store.find_by_slug("alpha").unwrap();
        assert!(
            rec.owner_signed_relay_urls.is_empty(),
            "config.relays MUST NEVER be owner-signed into pen record"
        );
        assert!(
            rec.directory
                .as_ref()
                .unwrap()
                .allowed_relay_urls
                .is_empty(),
            "config.relays MUST NEVER be published to DirectorySnapshot"
        );
    }

    // `hogman pen use` (no args) works when unset.
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "pen",
            "use",
        ])
        .unwrap(),
    )
    .await
    .expect("pen use with no args succeeds");

    // `hogman pen use nonexistent` fails closed.
    assert!(
        run_cli(
            Cli::try_parse_from([
                "hogman",
                "--state-dir",
                state_dir.to_str().unwrap(),
                "pen",
                "use",
                "nonexistent",
            ])
            .unwrap(),
        )
        .await
        .is_err(),
        "pen use must reject unknown pen slug"
    );

    // `hogman pen use alpha` persists `default_pen: "alpha"` atomically (`0600`).
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "pen",
            "use",
            "alpha",
        ])
        .unwrap(),
    )
    .await
    .expect("pen use alpha succeeds");
    let cfg_after_set = load_config(&state_dir, false).unwrap();
    assert_eq!(cfg_after_set.default_pen.as_deref(), Some("alpha"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(config_path(&state_dir))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Now `hostd init-config` resolves `alpha` implicitly via `default_pen` AND MUST NOT read
    // `config.acme_ns1` / `config.acme_dir` / `config.acme_storage_dir` / `config.acme_contact` / `config.relays`!
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "hostd",
            "init-config",
        ])
        .unwrap(),
    )
    .await
    .expect("hostd init-config resolves default_pen");
    let hostd_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state_dir.join("hostd.json")).unwrap()).unwrap();
    let hostd_str = serde_json::to_string(&hostd_json).unwrap();
    assert_eq!(
        hostd_json["acme"]["ns1_url"], "https://acme.hogman.network/",
        "hostd init-config must use default ns1 URL, never config.acme_ns1"
    );
    assert!(
        !hostd_str.contains("rogue-acme")
            && !hostd_str.contains("rogue-ca")
            && !hostd_str.contains("rogue@hogman.example")
            && !hostd_str.contains("local-pref-relay"),
        "hostd.json MUST NEVER inherit user config.json ACME or relay overrides: {hostd_str}"
    );

    // `hogman pen use --clear` clears `default_pen` cleanly.
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "pen",
            "use",
            "--clear",
        ])
        .unwrap(),
    )
    .await
    .expect("pen use --clear succeeds");
    assert_eq!(load_config(&state_dir, false).unwrap().default_pen, None);

    // After clearing `default_pen`, multi-pen `hostd init-config` fails closed again.
    assert!(
        run_cli(
            Cli::try_parse_from([
                "hogman",
                "--state-dir",
                state_dir.to_str().unwrap(),
                "hostd",
                "init-config",
            ])
            .unwrap(),
        )
        .await
        .is_err(),
        "multi-pen without default_pen must fail closed"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn phase2b_member_rename_updates_all_active_devices_and_enforces_guards() {
    use crate::mock_registry::MockRegistry;
    use crate::ops::{approve_invite, create_invite, rename_member, sync_pen_once};
    use crate::state::LocalFileKeychain;

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-2b-rename-{}", hex::encode(rnd)));
    let owner_dir = work.join("owner");
    let bob1_dir = work.join("bob1");
    let bob2_dir = work.join("bob2");

    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    // 1. Owner initializes pen online.
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            owner_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "init",
            "--pen",
            "renamepen",
            "--handle",
            "alice",
            "--device-name",
            "alice-laptop",
            "--registry",
            reg_url.as_str(),
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect("owner init");

    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();

    // 2. Enroll bob's FIRST device and SECOND device (via member-initiated `device add`).
    let inv1 = create_invite(&mut owner_store, &owner_kc, "renamepen", 3600, false, true)
        .await
        .unwrap();
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            bob1_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "join",
            &*inv1.invite_token_oob,
            "--handle",
            "bob",
            "--device-name",
            "bob-laptop",
            "--registry",
            reg_url.as_str(),
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .unwrap();
    approve_invite(
        &mut owner_store,
        &owner_kc,
        "renamepen",
        &inv1.invite_id.to_hex(),
        None,
        false,
        true,
    )
    .await
    .unwrap();

    let mut bob1_store = ClientStore::open(bob1_dir.clone()).unwrap();
    let bob1_kc = LocalFileKeychain::open(bob1_dir.join("keys")).unwrap();
    sync_pen_once(&mut bob1_store, &bob1_kc, "renamepen", None, false, true)
        .await
        .unwrap();

    let inv2 =
        crate::ops::create_device_add_invite(&mut bob1_store, &bob1_kc, "renamepen", 3600, true)
            .await
            .unwrap();
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            bob2_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "join",
            &*inv2.invite_token_oob,
            "--device-name",
            "bob-phone",
            "--registry",
            reg_url.as_str(),
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .unwrap();
    approve_invite(
        &mut owner_store,
        &owner_kc,
        "renamepen",
        &inv2.invite_id.to_hex(),
        None,
        false,
        true,
    )
    .await
    .unwrap();

    // Verify non-owner rename is rejected!
    assert!(
        rename_member(
            &mut bob1_store,
            &bob1_kc,
            "renamepen",
            "bob",
            "robert",
            false,
            true
        )
        .await
        .is_err(),
        "non-owner MUST be rejected from member rename"
    );

    // 3. Reject guard checks on Owner: no-op, invalid handle, missing old, collision.
    assert!(
        rename_member(
            &mut owner_store,
            &owner_kc,
            "renamepen",
            "bob",
            "bob",
            false,
            true
        )
        .await
        .is_err(),
        "no-op rename must fail"
    );
    assert!(
        rename_member(
            &mut owner_store,
            &owner_kc,
            "renamepen",
            "bob",
            "bad!name",
            false,
            true
        )
        .await
        .is_err(),
        "invalid handle must fail"
    );
    assert!(
        rename_member(
            &mut owner_store,
            &owner_kc,
            "renamepen",
            "ghost",
            "robert",
            false,
            true
        )
        .await
        .is_err(),
        "missing old handle must fail"
    );
    assert!(
        rename_member(
            &mut owner_store,
            &owner_kc,
            "renamepen",
            "bob",
            "alice",
            false,
            true
        )
        .await
        .is_err(),
        "collision with existing active handle must fail"
    );

    // 4. Open legacy local pending invite pinned to `bob` MUST still block rename!
    let gid = owner_store.find_by_slug("renamepen").unwrap().group_id;
    let open_inv_secret = hogman_dag::InviteSecret::generate().unwrap();
    let open_inv_id = open_inv_secret.invite_id();
    owner_store
        .save_pending_invite(
            &gid,
            &open_inv_id,
            &crate::state::PendingInviteRecord::new(
                open_inv_secret.bind_key(),
                open_inv_secret.meta_key(),
                Some("bob".to_owned()),
                crate::ops::unix_now_secs() + 3600,
            )
            .unwrap(),
        )
        .unwrap();
    let pending_err = rename_member(
        &mut owner_store,
        &owner_kc,
        "renamepen",
        "bob",
        "robert",
        false,
        true,
    )
    .await
    .expect_err("open pending invite targeting bob must block rename");
    assert!(
        pending_err.to_string().contains("pending invite"),
        "{pending_err}"
    );

    // Remove that pending invite record so rename can proceed cleanly.
    owner_store
        .delete_pending_invite(&gid, &open_inv_id)
        .unwrap();

    // 5. Rename `bob` -> `robert` via CLI (`hogman member rename bob robert`, resolving sole pen implicitly!).
    let dir_seq_before = owner_store.find_by_slug("renamepen").unwrap().directory_seq;
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            owner_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "member",
            "rename",
            "bob",
            "robert",
        ])
        .unwrap(),
    )
    .await
    .expect("CLI member rename succeeds");

    owner_store.reload().unwrap();
    let dir_seq_after_online = {
        let owner_rec = owner_store.find_by_slug("renamepen").unwrap();
        assert_eq!(owner_rec.directory_seq, dir_seq_before + 1);
        let dir = owner_rec.directory.as_ref().unwrap();
        let robert_devices: Vec<_> = dir
            .members
            .values()
            .filter(|m| m.handle == "robert")
            .collect();
        assert_eq!(
            robert_devices.len(),
            2,
            "BOTH active devices for bob must be updated to robert"
        );
        assert!(
            !dir.members.values().any(|m| m.handle == "bob"),
            "old handle bob must be gone from active devices"
        );
        owner_rec.directory_seq
    };

    // 6. Sync bob1 and verify updated directory propagated through registry!
    sync_pen_once(&mut bob1_store, &bob1_kc, "renamepen", None, false, true)
        .await
        .unwrap();
    let bob1_dir_snap = bob1_store
        .find_by_slug("renamepen")
        .unwrap()
        .directory
        .as_ref()
        .unwrap();
    assert_eq!(
        bob1_dir_snap
            .members
            .values()
            .filter(|m| m.handle == "robert")
            .count(),
        2
    );

    // 7. Offline rename also works and increments dir_seq locally.
    let out_off = rename_member(
        &mut owner_store,
        &owner_kc,
        "renamepen",
        "robert",
        "bobby",
        true,
        true,
    )
    .await
    .expect("offline rename succeeds");
    assert!(!out_off.registry_synced);
    assert_eq!(out_off.updated_device_count, 2);
    assert_eq!(out_off.dir_seq, dir_seq_after_online + 1);

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn phase2b_simplified_init_claim_code_and_interactive_device_name_prompts() {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Router, routing::post};

    use crate::config::HogmanConfig;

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

    // 1. Positional [CODE] and hidden --code parse cleanly; --claim-code stays rejected.
    assert!(
        Cli::try_parse_from([
            "hogman",
            "init",
            "PIG-AB12-CD34",
            "--pen",
            "myfarm",
            "--handle",
            "alice"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "init",
            "--code",
            "PIG-AB12-CD34",
            "--pen",
            "myfarm",
            "--handle",
            "alice"
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from(["hogman", "init", "--claim-code", "PIG-AB12-CD34"]).is_err(),
        "--claim-code must remain rejected"
    );

    // 2. Pre-redemption failure with claim code NEVER hits signup server AND prints unused notice!
    let signup_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&signup_hits);
    let app = Router::new().route(
        "/v2/signup/admit",
        post(move || {
            let h = Arc::clone(&hits_bg);
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                axum::http::StatusCode::INTERNAL_SERVER_ERROR
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signup_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let signup_url = format!("http://{signup_addr}");

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-2b-init-{}", hex::encode(rnd)));

    // 2a. Invalid PIG code format rejected BEFORE network.
    let bad_code_err = run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            work.to_str().unwrap(),
            "--allow-insecure-http",
            "init",
            "NOT-A-VALID-CODE",
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--device-name",
            "alice-dev",
            "--signup-url",
            &signup_url,
            "--registry",
            "http://127.0.0.1:9",
        ])
        .unwrap(),
    )
    .await
    .expect_err("invalid PIG code must fail before network");
    assert!(
        bad_code_err.to_string().contains(CLAIM_CODE_UNUSED_NOTICE),
        "expected unused-code notice, got: {bad_code_err}"
    );
    assert_eq!(signup_hits.load(Ordering::SeqCst), 0);

    // 2b. Valid PIG code + invalid --registry fails BEFORE network and reassures user code is unused!
    let bad_reg_err = run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            work.to_str().unwrap(),
            "init",
            "PIG-AB12-CD34",
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--device-name",
            "alice-dev",
            "--registry",
            "http://insecure-remote.hogman.example",
        ])
        .unwrap(),
    )
    .await
    .expect_err("invalid http registry must fail before redeeming code");
    assert!(
        bad_reg_err.to_string().contains(CLAIM_CODE_UNUSED_NOTICE),
        "expected unused-code notice, got: {bad_reg_err}"
    );
    assert_eq!(signup_hits.load(Ordering::SeqCst), 0);

    // 3. Non-TTY `resolve_init_prompts_with_io` fails closed if --pen or --handle omitted (never defaults to "owner").
    let mut dummy_io = ScriptedIo::new(&[]);
    assert!(
        resolve_init_prompts_with_io(
            None,
            Some("alice"),
            None,
            &HogmanConfig::default(),
            false,
            &mut dummy_io
        )
        .is_err(),
        "non-TTY init without --pen must fail closed"
    );
    assert!(
        resolve_init_prompts_with_io(
            Some("myfarm"),
            None,
            None,
            &HogmanConfig::default(),
            false,
            &mut dummy_io
        )
        .is_err(),
        "non-TTY init without --handle must fail closed (never default to owner)"
    );
    let (p, h, dn) = resolve_init_prompts_with_io(
        Some("myfarm"),
        Some("alice"),
        None,
        &HogmanConfig {
            device_name: Some("cfg-laptop".to_owned()),
            ..Default::default()
        },
        false,
        &mut dummy_io,
    )
    .unwrap();
    assert_eq!(
        (p.as_str(), h.as_str(), dn.as_str()),
        ("myfarm", "alice", "cfg-laptop")
    );

    // 4. Interactive TTY `resolve_init_prompts_with_io`: prompts Pen name, Your handle, Device name
    //    with visibility hint; Enter accepts default; NO server prompt!
    let cfg_with_dn = HogmanConfig {
        device_name: Some("studio-mac".to_owned()),
        ..Default::default()
    };
    let mut init_io = ScriptedIo::new(&["myfarm", "alice", ""]);
    let (p2, h2, dn2) =
        resolve_init_prompts_with_io(None, None, None, &cfg_with_dn, true, &mut init_io).unwrap();
    assert_eq!(
        (p2.as_str(), h2.as_str(), dn2.as_str()),
        ("myfarm", "alice", "studio-mac")
    );
    assert!(init_io.prompts.contains("Pen name:"), "{}", init_io.prompts);
    assert!(
        init_io.prompts.contains("Your handle:"),
        "{}",
        init_io.prompts
    );
    assert!(
        init_io.prompts.contains("Device name [studio-mac]:"),
        "{}",
        init_io.prompts
    );
    assert!(
        init_io.prompts.contains(DEVICE_NAME_VISIBILITY_HINT),
        "{}",
        init_io.prompts
    );
    assert!(
        !init_io.prompts.to_ascii_lowercase().contains("server")
            && !init_io.outputs.to_ascii_lowercase().contains("share apps"),
        "hogman init MUST NOT ask upfront about sharing apps/server mode"
    );

    // 5. Strict device-name validation in interactive prompts: reject spaces, >32 chars, ANSI without truncating!
    let long_33 = "a".repeat(33);
    for bad_dn in ["my laptop", long_33.as_str(), "bad\x1bname", "-leading"] {
        let mut bad_io = ScriptedIo::new(&[bad_dn]);
        assert!(
            resolve_init_prompts_with_io(
                Some("myfarm"),
                Some("alice"),
                None,
                &cfg_with_dn,
                true,
                &mut bad_io,
            )
            .is_err(),
            "invalid typed device name {bad_dn:?} MUST be rejected without silent truncation"
        );
    }

    // 6. Interactive TTY `resolve_join_prompts_with_io`: prompts handle (for unpinned) + Device name with hint.
    let mut join_io = ScriptedIo::new(&["bob", "bob-desk"]);
    let (jh, jdn) = resolve_join_prompts_with_io(
        false,
        None,
        false,
        None,
        None,
        &cfg_with_dn,
        true,
        &mut join_io,
    )
    .unwrap();
    assert_eq!((jh.as_str(), jdn.as_str()), ("bob", "bob-desk"));
    assert!(
        join_io.prompts.contains("Your handle:"),
        "{}",
        join_io.prompts
    );
    assert!(
        join_io.prompts.contains("Device name [studio-mac]:"),
        "{}",
        join_io.prompts
    );
    assert!(join_io.prompts.contains(DEVICE_NAME_VISIBILITY_HINT));

    // Device-add invite skips handle prompt and uses Enter for default device name!
    let mut join_dev_add_io = ScriptedIo::new(&[""]);
    let (ph, pdn) = resolve_join_prompts_with_io(
        true,
        None,
        false,
        None,
        None,
        &cfg_with_dn,
        true,
        &mut join_dev_add_io,
    )
    .unwrap();
    assert_eq!(
        (ph.as_str(), pdn.as_str()),
        (
            crate::ops::DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER,
            "studio-mac"
        )
    );
    assert!(!join_dev_add_io.prompts.contains("Your handle:"));

    server_task.abort();
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn phase2b_public_help_cleanliness_and_kick_yes_confirm_alias() {
    use clap::CommandFactory;

    let mut root = Cli::command();
    let root_help = root.render_help().to_string();

    // Hidden internal/plumbing commands MUST NOT appear in top-level `--help`.
    for hidden_cmd in ["native-host", "daemon", "issue-grant", "hostd"] {
        assert!(
            !root_help.contains(&format!("  {hidden_cmd}")),
            "hidden plumbing command {hidden_cmd:?} leaked into root --help:\n{root_help}"
        );
    }
    // Hidden global flags MUST NOT appear in root `--help`.
    for hidden_global in ["--allow-insecure-http", "--state-dir"] {
        assert!(
            !root_help.contains(hidden_global),
            "hidden global flag {hidden_global} leaked into root --help:\n{root_help}"
        );
    }

    // Check hidden subcommands under `pen`, `subpen`, `share`.
    let pen_help = root
        .find_subcommand_mut("pen")
        .unwrap()
        .render_help()
        .to_string();
    assert!(
        !pen_help.contains("register"),
        "pen register must be hidden:\n{pen_help}"
    );
    assert!(
        pen_help.contains("use"),
        "pen use must be visible:\n{pen_help}"
    );
    assert!(
        pen_help.contains("delete"),
        "pen delete must be visible:\n{pen_help}"
    );
    assert!(
        pen_help.contains("cancel-delete"),
        "pen cancel-delete must be visible:\n{pen_help}"
    );
    let delete_help = root
        .find_subcommand_mut("pen")
        .unwrap()
        .find_subcommand_mut("delete")
        .unwrap()
        .render_help()
        .to_string();
    assert!(
        !delete_help.contains("--yes") && !delete_help.contains("-y,"),
        "pen delete must NOT expose -y/--yes:\n{delete_help}"
    );
    assert!(
        delete_help.contains("--confirm"),
        "pen delete must expose --confirm:\n{delete_help}"
    );
    let cancel_delete_help = root
        .find_subcommand_mut("pen")
        .unwrap()
        .find_subcommand_mut("cancel-delete")
        .unwrap()
        .render_help()
        .to_string();
    assert!(
        cancel_delete_help.contains("--recovery") && cancel_delete_help.contains("--phrase-file"),
        "pen cancel-delete must expose --recovery and --phrase-file:\n{cancel_delete_help}"
    );
    let leave_help = root
        .find_subcommand_mut("leave")
        .unwrap()
        .render_help()
        .to_string();
    assert!(
        leave_help.contains("--yes") && leave_help.contains("-y"),
        "leave must expose -y/--yes:\n{leave_help}"
    );

    let subpen_help = root
        .find_subcommand_mut("subpen")
        .unwrap()
        .render_help()
        .to_string();
    assert!(
        !subpen_help.contains("  commit"),
        "subpen commit must be hidden:\n{subpen_help}"
    );

    let share_help = root
        .find_subcommand_mut("share")
        .unwrap()
        .render_help()
        .to_string();
    for hidden_share in ["  url", "  pac", "  add", "  remove"] {
        assert!(
            !share_help.contains(hidden_share),
            "hidden share subcommand {hidden_share:?} leaked into share --help:\n{share_help}"
        );
    }

    // Verify EVERY public leaf command exposes <= 3 command-specific visible option flags
    // (excluding global `--json` and built-in `--help`/`--version`).
    fn check_visible_flag_budget(cmd: &clap::Command, path: &str) {
        if cmd.is_hide_set() {
            return;
        }
        let visible_opts: Vec<_> = cmd
            .get_arguments()
            .filter(|a| {
                !a.is_hide_set()
                    && !a.is_positional()
                    && !a.is_global_set()
                    && !matches!(a.get_id().as_str(), "help" | "version")
            })
            .map(|a| a.get_id().as_str().to_owned())
            .collect();
        let max_flags = if path == "hogman init" { 4 } else { 3 };
        assert!(
            visible_opts.len() <= max_flags,
            "public command `{path}` has {} visible flags (max {max_flags}): {visible_opts:?}",
            visible_opts.len()
        );
        for sub in cmd.get_subcommands() {
            if sub.get_name() == "help" {
                continue;
            }
            check_visible_flag_budget(sub, &format!("{path} {}", sub.get_name()));
        }
    }
    check_visible_flag_budget(&root, "hogman");

    // Verify `kick --help` shows `--yes` (not `--confirm`), while `--confirm` still parses as alias!
    let kick_help = root
        .find_subcommand_mut("kick")
        .unwrap()
        .render_help()
        .to_string();
    assert!(
        kick_help.contains("--yes"),
        "kick help must show --yes:\n{kick_help}"
    );
    assert!(
        !kick_help.contains("--confirm"),
        "kick help must not expose legacy --confirm:\n{kick_help}"
    );
    match Cli::try_parse_from(["hogman", "kick", "bob", "--yes"])
        .unwrap()
        .command
    {
        Commands::Kick { yes, .. } => assert!(yes),
        other => panic!("unexpected: {other:?}"),
    }
    match Cli::try_parse_from(["hogman", "kick", "bob", "--confirm"])
        .unwrap()
        .command
    {
        Commands::Kick { yes, .. } => assert!(yes, "--confirm alias must still set yes=true"),
        other => panic!("unexpected: {other:?}"),
    }

    // Verify hidden flags on `init` don't show in `--help` yet still parse cleanly!
    let init_help = root
        .find_subcommand_mut("init")
        .unwrap()
        .render_help()
        .to_string();
    for hidden_init in [
        "--offline",
        "--registry",
        "--claim-code-stdin",
        "--claim-code-file",
        "--admission-voucher-file",
        "--email",
        "--signup-url",
        "--no-service",
        "--no-browser-setup",
    ] {
        assert!(
            !init_help.contains(hidden_init),
            "hidden init flag {hidden_init} leaked into init --help:\n{init_help}"
        );
    }
    assert!(
        Cli::try_parse_from([
            "hogman",
            "--allow-insecure-http",
            "init",
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--offline",
            "--no-service",
            "--no-browser-setup",
        ])
        .is_ok(),
        "hidden flags must continue to parse cleanly"
    );
}

#[tokio::test]
async fn phase2b_canonical_cbor_maps_to_upgrade_message_at_sync_and_join_boundaries() {
    use axum::{
        Json, Router,
        routing::{get, post},
    };
    use hogman_dag::{InviteSecret, compute_submit_token_hash};

    use crate::ops::{NEWER_FORMAT_UPGRADE_MSG, is_canonical_cbor_error, sync_pen_once};
    use crate::state::LocalFileKeychain;

    // A future-version canonical CBOR 1-entry map `{99: 1}` (`0xa1 0x18 0x63 0x01`)
    // that triggers `DagError::CanonicalCbor` during strict canonical CBOR decoding.
    let future_cbor_hex = hex::encode([0xa1u8, 0x18, 0x63, 0x01]);
    let entries_hex = future_cbor_hex.clone();
    let invite_hex = future_cbor_hex;

    let app = Router::new()
        .route(
            "/v2/pens/{group_id}/entries",
            get(
                move |axum::extract::Path(group_id): axum::extract::Path<String>| {
                    let cbor_hex = entries_hex.clone();
                    async move {
                        Json(serde_json::json!({
                            "group_id": group_id,
                            "head_seq": 2,
                            "head_hash": "aa".repeat(32),
                            "owner_epoch": 1,
                            "recovery_epoch": 1,
                            "gmk_epoch": 1,
                            "frozen": false,
                            "plan_tier": "free",
                            "pinned_relay_url": "",
                            "allowed_relay_urls": [],
                            "entries": [
                                {
                                    "seq": 2,
                                    "owner_epoch": 1,
                                    "entry_hash": "aa".repeat(32),
                                    "is_spine": false,
                                    "entry_cbor_hex": cbor_hex
                                }
                            ],
                            "has_more": false,
                            "next_since_seq": 2
                        }))
                    }
                },
            ),
        )
        .route(
            "/v2/invites/{invite_id}/bundle",
            post(move || {
                let cbor_hex = invite_hex.clone();
                async move {
                    Json(serde_json::json!({
                        "enc_bundle_cbor_hex": cbor_hex
                    }))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let reg_url = format!("http://{addr}");
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-2b-cbor-{}", hex::encode(rnd)));
    let owner_dir = work.join("owner");
    let joiner_dir = work.join("joiner");

    // 1. Sync boundary: offline init pen pointing at mock future-format registry, then `sync_pen_once`.
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            owner_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "init",
            "--offline",
            "--pen",
            "futurepen",
            "--handle",
            "alice",
            "--device-name",
            "alice-dev",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .unwrap();

    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let sync_err = sync_pen_once(&mut owner_store, &owner_kc, "futurepen", None, false, true)
        .await
        .expect_err("future CBOR entry on sync MUST fail with upgrade message");
    assert!(
        sync_err.to_string().contains(NEWER_FORMAT_UPGRADE_MSG),
        "expected upgrade message at sync boundary, got: {sync_err}"
    );
    assert!(
        is_canonical_cbor_error(&sync_err),
        "underlying DagError::CanonicalCbor cause MUST be preserved in error chain: {sync_err:?}"
    );

    // 2. Join boundary: fetching future-format `EncryptedInviteBundle` CBOR fails with upgrade message!
    let secret = InviteSecret::generate().unwrap();
    let _ = compute_submit_token_hash(&secret.submit_token());
    let join_err = run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            joiner_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "join",
            &secret.to_token_string(),
            "--handle",
            "bob",
            "--device-name",
            "bob-dev",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect_err("future CBOR InviteBundle on join MUST fail with upgrade message");
    assert!(
        join_err.to_string().contains(NEWER_FORMAT_UPGRADE_MSG),
        "expected upgrade message at join boundary, got: {join_err}"
    );
    assert!(
        join_err.to_string().contains("canonical CBOR"),
        "underlying canonical CBOR cause MUST be preserved (redacted) at join boundary: {join_err:?}"
    );

    server_task.abort();
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn s5_s6_forbidden_display_chars_and_zero_truncation_hostname_proposals() {
    use hogman_dag::DefaultDeviceNameProposal;

    // 1. S5: `sanitize_cli_display` uses shared `hogman_dag::is_forbidden_display_char`,
    //    escaping zero-width chars, BOM, soft hyphen, variation selectors, and Unicode tag chars!
    let sneaky = format!(
        "my{}dev{}name{}x{}y{}z{}v{}t{}",
        '\u{200B}',  // ZWSP
        '\u{200C}',  // ZWNJ
        '\u{200D}',  // ZWJ
        '\u{2060}',  // Word Joiner
        '\u{FEFF}',  // BOM / ZWNBSP
        '\u{00AD}',  // Soft Hyphen
        '\u{FE0F}',  // Variation Selector-16
        '\u{E0001}', // Tag Language
    );
    let sanitized = sanitize_cli_display(&sneaky);
    assert!(
        !sanitized.chars().any(hogman_dag::is_forbidden_display_char),
        "sanitized display string must contain zero forbidden chars, got: {sanitized:?}"
    );
    assert!(sanitized.contains("\\u{200b}"));
    assert!(sanitized.contains("\\u{2060}"));
    assert!(sanitized.contains("\\u{feff}"));
    assert!(sanitized.contains("\\u{ad}"));
    assert!(sanitized.contains("\\u{fe0f}"));
    assert!(sanitized.contains("\\u{e0001}"));

    // 2. S6 (D-56): Hostname > 32 chars yields `TooLong(full_proposal)` with ZERO truncation!
    let long_hostname = "very-long-workstation-hostname-exceeding-limit.local";
    let proposal = hogman_dag::propose_default_device_name_from_hostname(long_hostname);
    let DefaultDeviceNameProposal::TooLong(ref full_slug) = proposal else {
        panic!("expected TooLong proposal, got: {proposal:?}");
    };
    assert_eq!(full_slug, "very-long-workstation-hostname-exceeding-limit");
    assert!(full_slug.len() > 32);

    struct ProposalScriptedIo {
        answers: std::collections::VecDeque<String>,
        prompts: String,
    }
    impl ProposalScriptedIo {
        fn new<I: IntoIterator<Item = &'static str>>(answers: I) -> Self {
            Self {
                answers: answers.into_iter().map(str::to_owned).collect(),
                prompts: String::new(),
            }
        }
    }
    impl ApprovePromptIo for ProposalScriptedIo {
        fn write_prompt(&mut self, text: &str) -> std::io::Result<()> {
            self.prompts.push_str(text);
            Ok(())
        }
        fn read_line(&mut self) -> std::io::Result<Option<String>> {
            Ok(self.answers.pop_front())
        }
        fn write_output(&mut self, text: &str) -> std::io::Result<()> {
            self.prompts.push_str(text);
            Ok(())
        }
    }

    // 2a. Non-TTY `init` fails closed with FULL untruncated proposal and `--device-name` guidance!
    let mut non_tty_io = ProposalScriptedIo::new([]);
    let init_err = resolve_init_prompts_with_proposal_io(
        Some("myfarm"),
        Some("alice"),
        None,
        &proposal,
        false,
        &mut non_tty_io,
    )
    .expect_err("non-TTY init must fail closed on >32-char hostname without truncation");
    let init_err_str = init_err.to_string();
    assert!(
        init_err_str.contains(full_slug) && init_err_str.contains("--device-name"),
        "non-TTY init error must show full proposal and --device-name, got: {init_err_str}"
    );

    // 2b. TTY `init` shows FULL untruncated proposal, refuses empty Enter (does NOT accept overlong default),
    //     and accepts a valid <= 32-char name!
    let mut tty_empty_io = ProposalScriptedIo::new([""]);
    let tty_empty_err = resolve_init_prompts_with_proposal_io(
        Some("myfarm"),
        Some("alice"),
        None,
        &proposal,
        true,
        &mut tty_empty_io,
    )
    .expect_err("TTY init must refuse empty Enter when hostname exceeds 32 chars");
    assert!(
        tty_empty_err.to_string().contains(full_slug),
        "TTY empty-Enter error must display full proposal, got: {tty_empty_err}"
    );
    assert!(
        tty_empty_io.prompts.contains(full_slug),
        "TTY init prompt must display full untruncated hostname proposal, got:\n{}",
        tty_empty_io.prompts
    );

    let mut tty_init_io = ProposalScriptedIo::new(["alice-mac"]);
    let (pen, handle, dev_name) = resolve_init_prompts_with_proposal_io(
        Some("myfarm"),
        Some("alice"),
        None,
        &proposal,
        true,
        &mut tty_init_io,
    )
    .expect("TTY init must accept valid <=32-char override");
    assert_eq!(pen, "myfarm");
    assert_eq!(handle, "alice");
    assert_eq!(dev_name, "alice-mac");
    assert!(
        tty_init_io.prompts.contains(full_slug),
        "TTY init prompt must display full untruncated hostname proposal, got:\n{}",
        tty_init_io.prompts
    );

    // 2c. Non-TTY `join` fails closed on `TooLong` and `Empty`!
    let mut non_tty_join_io = ProposalScriptedIo::new([]);
    let join_long_err = resolve_join_prompts_with_proposal_io(
        false,
        None,
        false,
        Some("bob"),
        None,
        &proposal,
        false,
        &mut non_tty_join_io,
    )
    .expect_err("non-TTY join must fail closed on >32-char hostname");
    assert!(
        join_long_err.to_string().contains(full_slug)
            && join_long_err.to_string().contains("--device-name"),
        "non-TTY join error must show full proposal and --device-name, got: {join_long_err}"
    );
    let join_empty_err = resolve_join_prompts_with_proposal_io(
        false,
        None,
        false,
        Some("bob"),
        None,
        &DefaultDeviceNameProposal::Empty,
        false,
        &mut non_tty_join_io,
    )
    .expect_err("non-TTY join must fail closed on Empty hostname proposal");
    assert!(join_empty_err.to_string().contains("--device-name"));

    // 2d. TTY `join` refuses empty Enter on `TooLong` & `Empty` and accepts valid name!
    let mut tty_join_empty_io = ProposalScriptedIo::new([""]);
    let tty_join_empty_err = resolve_join_prompts_with_proposal_io(
        false,
        None,
        false,
        Some("bob"),
        None,
        &proposal,
        true,
        &mut tty_join_empty_io,
    )
    .expect_err("TTY join must refuse empty Enter when hostname exceeds 32 chars");
    assert!(tty_join_empty_err.to_string().contains(full_slug));

    let mut tty_join_io = ProposalScriptedIo::new(["bob-work"]);
    let (j_handle, j_dev) = resolve_join_prompts_with_proposal_io(
        false,
        None,
        false,
        Some("bob"),
        None,
        &proposal,
        true,
        &mut tty_join_io,
    )
    .expect("TTY join must succeed once valid <=32-char device name is entered");
    assert_eq!(j_handle, "bob");
    assert_eq!(j_dev, "bob-work");
    assert!(tty_join_io.prompts.contains(full_slug));
}

#[tokio::test]
async fn s12_hidden_flags_fail_closed_on_invalid_join_scope_salt_and_authority_log() {
    use crate::state::KeychainStore;
    use url::Url;

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-s12-neg-{}", hex::encode(rnd)));
    let owner_dir = work.join("owner");
    let joiner_dir = work.join("joiner");
    std::fs::create_dir_all(&owner_dir).unwrap();
    std::fs::create_dir_all(&joiner_dir).unwrap();

    // 1. Offline `join`: invalid `--group-id`, invalid/all-zero `--genesis-hash`, invalid `--pk-owner`.
    let valid_token = hogman_dag::InviteSecret::generate()
        .unwrap()
        .to_token_string();
    let valid_gid = "11".repeat(32);
    let valid_hash = "22".repeat(32);
    let valid_pk = hogman_dag::Ed25519SecretKey::generate()
        .unwrap()
        .public_key()
        .to_hex();
    let zero_hash = "00".repeat(32);

    let bad_join_cases: &[(&str, &str, &str, &str, &str)] = &[
        (
            "not-hex-gid",
            &valid_hash,
            &valid_pk,
            "invalid --group-id",
            "GroupId",
        ),
        (
            &valid_gid,
            "zz-bad-hash",
            &valid_pk,
            "invalid --genesis-hash",
            "EntryHash",
        ),
        (
            &valid_gid,
            &zero_hash,
            &valid_pk,
            "all-zero --genesis-hash",
            "--genesis-hash must be a non-zero",
        ),
        (
            &valid_gid,
            &valid_hash,
            "short-pk",
            "invalid --pk-owner",
            "Ed25519PublicKey",
        ),
    ];
    for (gid, gh, pk, label, expected_substr) in bad_join_cases {
        let err = run_cli(
            Cli::try_parse_from([
                "hogman",
                "--json",
                "--state-dir",
                joiner_dir.to_str().unwrap(),
                "join",
                &valid_token,
                "--offline",
                "--group-id",
                gid,
                "--genesis-hash",
                gh,
                "--pk-owner",
                pk,
                "--handle",
                "bob",
                "--device-name",
                "bob-laptop",
                "--no-service",
                "--no-browser-setup",
            ])
            .unwrap(),
        )
        .await
        .expect_err(&format!("S12: offline join with {label} must fail closed"));
        assert!(
            err.to_string().contains(expected_substr),
            "S12: offline join with {label} expected error containing {expected_substr:?}, got: {err}"
        );
    }

    // 2. Hidden `--scope-salt` negative tests:
    // 2a. `subpen` must NOT accept `--scope-salt` at all.
    assert!(
        Cli::try_parse_from([
            "hogman",
            "subpen",
            "add",
            "myfarm/dev",
            "alice",
            "--scope-salt",
            &"aa".repeat(32),
        ])
        .is_err(),
        "S12: subpen must reject misplaced --scope-salt"
    );

    // Initialize an offline pen + offline subpen to test `issue-grant --scope-salt` fail-closed.
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--json",
            "--state-dir",
            owner_dir.to_str().unwrap(),
            "init",
            "--offline",
            "--pen",
            "s12pen",
            "--handle",
            "alice",
            "--device-name",
            "alice-dev",
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .unwrap();
    let mut store = ClientStore::open(owner_dir.clone()).unwrap();
    let kc = crate::state::LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let rec = store.find_by_slug("s12pen").unwrap().clone();
    // Default `hogman init` (without `--client-only`) already marks the owner device as a host.
    {
        let st = store
            .load_pen_authority_log(&rec.group_id)
            .unwrap()
            .unwrap();
        assert!(
            st.active_devices()
                .iter()
                .any(|(pk, d)| *pk == rec.device_pubkey && d.is_host),
            "default hogman init must set is_host = true on founding device"
        );
    }
    let _sp = crate::ops::create_subpen(&mut store, &kc, "s12pen", "dev", None, true, false)
        .await
        .unwrap();

    // 2b. Misplaced `--scope-salt` on Root-Pen `issue-grant` must fail closed.
    let misplaced_salt_err = crate::ops::issue_cert_grant(
        &mut store,
        &kc,
        &crate::ops::PenTarget {
            pen_slug: "s12pen".to_owned(),
            subpen_slug: None,
        },
        &rec.device_pubkey.to_hex(),
        Some("aa".repeat(32)),
        30,
        false,
        true,
        false,
    )
    .await
    .expect_err("S12: misplaced --scope-salt on Root-Pen issue-grant must fail closed");
    assert!(
        misplaced_salt_err.to_string().contains("--scope-salt"),
        "expected --scope-salt error, got: {misplaced_salt_err}"
    );

    // 2c. Invalid hex `--scope-salt` on Sub-Pen `issue-grant` must fail closed.
    let invalid_salt_err = crate::ops::issue_cert_grant(
        &mut store,
        &kc,
        &crate::ops::PenTarget {
            pen_slug: "s12pen".to_owned(),
            subpen_slug: Some("dev".to_owned()),
        },
        &rec.device_pubkey.to_hex(),
        Some("not-valid-64-hex".to_owned()),
        30,
        false,
        true,
        false,
    )
    .await
    .expect_err("S12: invalid --scope-salt hex on Sub-Pen issue-grant must fail closed");
    assert!(
        invalid_salt_err.to_string().contains("ScopeSalt")
            || invalid_salt_err.to_string().contains("invalid hex"),
        "expected ScopeSalt/hex parse error for invalid --scope-salt, got: {invalid_salt_err}"
    );

    // 2d. Mismatched (wrong) `--scope-salt` on Sub-Pen `issue-grant` must fail closed.
    let wrong_salt_err = crate::ops::issue_cert_grant(
        &mut store,
        &kc,
        &crate::ops::PenTarget {
            pen_slug: "s12pen".to_owned(),
            subpen_slug: Some("dev".to_owned()),
        },
        &rec.device_pubkey.to_hex(),
        Some("ff".repeat(32)),
        30,
        false,
        true,
        false,
    )
    .await
    .expect_err("S12: wrong --scope-salt on Sub-Pen issue-grant must fail closed");
    assert!(
        wrong_salt_err.to_string().contains("no active Sub-Pen"),
        "expected unmatched scope_salt error, got: {wrong_salt_err}"
    );

    // 3. Hidden `--authority-log` on `recover`: missing, malformed JSON, and symlinked file MUST fail closed!
    // Create a local pen with a known RecoveryPhrase so `recover_rotate_owner` passes recovery-key
    // verification and reaches `load_authority_state_from_file_with_pin`!
    let rec_dir = work.join("recover-owner");
    std::fs::create_dir_all(&rec_dir).unwrap();
    let mut rec_store = ClientStore::open(rec_dir.clone()).unwrap();
    let rec_kc = crate::state::LocalFileKeychain::open(rec_dir.join("keys")).unwrap();
    let rec_owner_sk = hogman_dag::Ed25519SecretKey::generate().unwrap();
    let (rec_gid, rec_bundle) = hogman_dag::GeneratedRecoveryBundle::generate_for_genesis(
        &rec_owner_sk.public_key(),
        hogman_dag::WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let known_phrase = rec_bundle.phrase.clone();
    rec_kc
        .store_secret(
            &crate::state::KeychainSlot::owner_key(rec_gid),
            crate::state::KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            rec_owner_sk.as_bytes(),
        )
        .unwrap();
    let rec_seed = crate::ops::load_or_init_master_seed(&rec_kc).unwrap();
    let rec_dev_sk = hogman_dag::derive_pen_transport_key(&rec_seed, &rec_gid);
    let rec_dev_pk = rec_dev_sk.public_key();
    let rec_dev_kem = hogman_dag::HybridKemKeyPair::generate().unwrap();
    crate::ops::store_device_hybrid_kem(&rec_kc, rec_gid, &rec_dev_kem).unwrap();
    let rec_dev_ek = rec_dev_kem.public_key().unwrap();
    let rec_dev_pop = hogman_dag::sign_device_pop(&rec_dev_sk, &rec_gid, &rec_dev_ek).unwrap();
    let rec_gmk = hogman_dag::Gmk::generate().unwrap();
    crate::ops::store_pen_gmk(&rec_kc, rec_gid, &rec_gmk).unwrap();
    let rec_dev_wrap =
        hogman_dag::wrap_gmk(&rec_gmk, &rec_dev_ek, &rec_gid, 1, 1, &rec_dev_pk).unwrap();
    let rec_rec_wrap = hogman_dag::wrap_gmk(
        &rec_gmk,
        &rec_bundle.ek_recovery,
        &rec_gid,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let rec_dir_snap = hogman_dag::DirectorySnapshot {
        pen_name: "Rec Test".to_owned(),
        pen_slug: "s12rec".to_owned(),
        ..Default::default()
    };
    let rec_enc_dir = hogman_dag::encrypt_directory(
        &rec_gmk,
        &rec_gid,
        1,
        1,
        1,
        &rec_owner_sk.public_key(),
        &rec_dir_snap,
    )
    .unwrap();
    let rec_genesis = hogman_dag::UnsignedLogEntry {
        protocol_version: hogman_dag::PROTOCOL_VERSION,
        group_id: rec_gid,
        seq: 1,
        prev_hash: hogman_dag::EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: rec_owner_sk.public_key(),
        co_signer: None,
        sig_alg: hogman_dag::SigAlg::Ed25519,
        wrap_alg: Some(hogman_dag::WrapAlg::X25519MlKem768),
        op: hogman_dag::LogOp::Genesis(Box::new(hogman_dag::GenesisOp {
            pk_owner: rec_owner_sk.public_key(),
            owner_key_alg: hogman_dag::SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: hogman_dag::SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery,
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: rec_dev_pk,
            initial_device_key_alg: hogman_dag::SigAlg::Ed25519,
            initial_device_ek: rec_dev_ek,
            initial_device_pop: rec_dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: rec_dev_wrap,
            recovery_wrap: rec_rec_wrap,
            key_commit: hogman_dag::compute_key_commit(&rec_gid, 1, 1, &rec_gmk),
            directory: rec_enc_dir,
            min_sig_alg: hogman_dag::SigAlg::Ed25519,
            min_wrap_alg: hogman_dag::WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                rec_gid,
                crate::ops::unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rec_owner_sk)
    .unwrap();
    let rec_st = hogman_dag::AuthorityState::from_genesis(rec_genesis).unwrap();
    rec_store
        .upsert_pen(crate::state::PenClientRecord::new_active(
            rec_gid,
            rec_st.genesis_hash(),
            "s12rec".to_owned(),
            "pens.example".to_owned(),
            rec_dev_pk,
            rec_owner_sk.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            1,
            rec_st.head_hash(),
            Url::parse("https://registry.hogman.network/").unwrap(),
            vec![Url::parse("https://relay.example.net").unwrap()],
            Some(rec_dir_snap),
        ))
        .unwrap();
    rec_store.save_pen_authority_log(&rec_st).unwrap();

    let missing_log = work.join("does-not-exist-authority.json");
    let missing_err = crate::ops::recover_rotate_owner(
        &mut rec_store,
        &rec_kc,
        "s12rec",
        &known_phrase,
        1,
        std::collections::BTreeSet::new(),
        Some(&missing_log),
        true,
        false,
    )
    .await
    .expect_err("S12: missing --authority-log on recover must fail closed");
    assert!(
        missing_err.to_string().contains("refusing file")
            || missing_err.to_string().contains("No such file"),
        "expected file-open failure for missing --authority-log, got: {missing_err}"
    );

    let bad_json_log = work.join("corrupt-authority.json");
    std::fs::write(&bad_json_log, b"{not valid json").unwrap();
    let corrupt_err = crate::ops::recover_rotate_owner(
        &mut rec_store,
        &rec_kc,
        "s12rec",
        &known_phrase,
        1,
        std::collections::BTreeSet::new(),
        Some(&bad_json_log),
        true,
        false,
    )
    .await
    .expect_err("S12: malformed JSON --authority-log on recover must fail closed");
    assert!(
        corrupt_err.to_string().contains("invalid authority log"),
        "expected invalid authority log error, got: {corrupt_err}"
    );

    #[cfg(unix)]
    {
        let real_log = rec_dir
            .join("authority-logs")
            .join(format!("{}.json", rec_gid.to_hex()));
        let symlink_log = work.join("symlink-authority.json");
        std::os::unix::fs::symlink(&real_log, &symlink_log).unwrap();
        let sym_err = crate::ops::recover_rotate_owner(
            &mut rec_store,
            &rec_kc,
            "s12rec",
            &known_phrase,
            1,
            std::collections::BTreeSet::new(),
            Some(&symlink_log),
            true,
            false,
        )
        .await
        .expect_err("S12: symlinked --authority-log on recover must fail closed via O_NOFOLLOW");
        assert!(
            sym_err.to_string().contains("O_NOFOLLOW") || sym_err.to_string().contains("refusing"),
            "expected O_NOFOLLOW symlink rejection, got: {sym_err}"
        );
    }

    // 3d. Oversized (> 32 MiB) `--authority-log` MUST fail closed via bounded reader!
    let oversize_log = work.join("oversize-authority.json");
    let oversize_f = std::fs::File::create(&oversize_log).unwrap();
    oversize_f.set_len((32 * 1024 * 1024 + 1) as u64).unwrap();
    drop(oversize_f);
    let oversize_err = crate::ops::recover_rotate_owner(
        &mut rec_store,
        &rec_kc,
        "s12rec",
        &known_phrase,
        1,
        std::collections::BTreeSet::new(),
        Some(&oversize_log),
        true,
        false,
    )
    .await
    .expect_err("S12: oversized (> 32 MiB) --authority-log on recover must fail closed");
    assert!(
        oversize_err.to_string().contains("exceeds maximum")
            && oversize_err.to_string().contains("33554432"),
        "expected 32 MiB limit error for oversized --authority-log, got: {oversize_err}"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[cfg(unix)]
#[tokio::test]
async fn low_status_rejects_symlink_and_world_readable_owner_key_file() {
    use std::os::unix::fs::PermissionsExt;

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-status-key-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&work).unwrap();

    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--json",
            "--state-dir",
            work.to_str().unwrap(),
            "init",
            "--offline",
            "--pen",
            "keypen",
            "--handle",
            "alice",
            "--device-name",
            "alice-mac",
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .unwrap();

    let sock_path = work.join("daemon.sock");
    let store = ClientStore::open_readonly(work.clone()).unwrap();
    let gid = store.find_by_slug("keypen").unwrap().group_id;
    let rep_ok = build_status_report(
        &work,
        &crate::config::HogmanConfig::default(),
        &sock_path,
        Some("keypen"),
    )
    .unwrap();
    assert!(
        rep_ok.pens[0].is_owner,
        "valid 0600 owner-sk must report is_owner=true"
    );

    let key_path = work.join("keys").join(format!(
        "{}.key",
        crate::state::KeychainSlot::owner_key(gid).slot_id()
    ));
    assert!(
        key_path.exists(),
        "owner_key file must exist at {}",
        key_path.display()
    );

    // 1. World-readable 0644 owner key file -> fail closed (`is_owner == false`).
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let rep_perm = build_status_report(
        &work,
        &crate::config::HogmanConfig::default(),
        &sock_path,
        Some("keypen"),
    )
    .unwrap();
    assert!(
        !rep_perm.pens[0].is_owner,
        "0644 owner key file must be refused by hardened status reader"
    );

    // 2. Symlink pointing to a valid 0600 key file -> fail closed (`is_owner == false`).
    let real_copy = work.join("real-owner.key");
    std::fs::copy(&key_path, &real_copy).unwrap();
    std::fs::set_permissions(&real_copy, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(&key_path).unwrap();
    std::os::unix::fs::symlink(&real_copy, &key_path).unwrap();
    let rep_sym = build_status_report(
        &work,
        &crate::config::HogmanConfig::default(),
        &sock_path,
        Some("keypen"),
    )
    .unwrap();
    assert!(
        !rep_sym.pens[0].is_owner,
        "symlinked owner key file must be refused by O_NOFOLLOW status reader"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn init_client_only_sets_founding_device_is_host_false() {
    let mut r = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut r)
        .expect("rng");
    let dir = std::env::temp_dir().join(format!("hogman-cli-init-client-only-{}", hex::encode(r)));

    let cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        dir.to_str().unwrap(),
        "--allow-insecure-http",
        "init",
        "--pen",
        "clientpen",
        "--handle",
        "alice",
        "--device-name",
        "alice-laptop",
        "--registry",
        "http://127.0.0.1:8080",
        "--relay",
        "http://127.0.0.1:3340",
        "--client-only",
        "--offline",
    ])
    .unwrap();
    run_cli(cli)
        .await
        .expect("init --client-only offline succeeds");

    let mut store = ClientStore::open(dir.clone()).unwrap();
    let rec = store.find_by_slug("clientpen").expect("pen stored").clone();
    assert!(
        !rec.is_host,
        "hogman init --client-only must set rec.is_host = false"
    );
    let st = store
        .load_pen_authority_log(&rec.group_id)
        .unwrap()
        .expect("genesis log saved");
    assert!(
        st.active_devices()
            .iter()
            .any(|(pk, d)| *pk == rec.device_pubkey && !d.is_host),
        "hogman init --client-only must set is_host = false on founding device in authority log"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
