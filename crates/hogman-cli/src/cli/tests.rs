use clap::Parser;
use hogman_dag::{
    AddDeviceOp, CanonicalCbor, EntryHash, GenesisOp, HybridKemKeyPair, LogOp, MemberProfile,
    PROTOCOL_VERSION, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg,
    derive_pen_transport_key, sign_device_pop, wrap_gmk,
};

use crate::state::ClientStore;

use super::*;

async fn enroll_direct_for_cli_test(
    owner_dir: &std::path::Path,
    member_dir: &std::path::Path,
    slug: &str,
    reg_url: &url::Url,
    handle: &str,
    device_name: &str,
) {
    use crate::ops::{
        load_or_init_master_seed, load_owner_secret_key, load_verified_pen_gmk,
        store_device_hybrid_kem,
    };
    use crate::registry_client::RegistryClient;
    use crate::state::open_device_keychains;

    std::fs::create_dir_all(member_dir).unwrap();
    let mut owner_store = ClientStore::open(owner_dir.to_path_buf()).unwrap();
    let owner_kc = open_device_keychains(owner_dir).unwrap();
    let owner_rec = owner_store.find_by_slug(slug).unwrap().clone();
    let sk_owner = load_owner_secret_key(&owner_kc, owner_rec.group_id).unwrap();
    let mut state = owner_store
        .load_pen_authority_log(&owner_rec.group_id)
        .unwrap()
        .unwrap();
    let gmk = load_verified_pen_gmk(&owner_kc, &state).unwrap();

    let mem_kc = open_device_keychains(member_dir).unwrap();
    let mem_seed = load_or_init_master_seed(&mem_kc).unwrap();
    let mem_sk = derive_pen_transport_key(&mem_seed, &owner_rec.group_id);
    let mem_kem = HybridKemKeyPair::generate().unwrap();
    store_device_hybrid_kem(&mem_kc, owner_rec.group_id, &mem_kem).unwrap();
    let mem_ek = mem_kem.public_key().unwrap();
    let add = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: owner_rec.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: mem_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: mem_ek.clone(),
            device_pop: sign_device_pop(&mem_sk, &owner_rec.group_id, &mem_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(
                &gmk,
                &mem_ek,
                &owner_rec.group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &mem_sk.public_key(),
            )
            .unwrap(),
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(add.clone(), None).unwrap();
    let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();
    reg_client
        .append_entry(&sk_owner, &owner_rec.group_id, &add, None, &[])
        .await
        .unwrap();

    let mut dir = owner_rec.directory.clone().unwrap();
    let member_id = if dir.uses_phase_b_identity() {
        let norm = handle.to_ascii_lowercase();
        let existing = dir.members.values().find_map(|p| {
            (p.handle.eq_ignore_ascii_case(&norm))
                .then_some(p.member_id)
                .flatten()
        });
        Some(match existing {
            Some(mid) => mid,
            None => crate::ops::generate_unique_member_id(&dir).unwrap(),
        })
    } else {
        None
    };
    dir.members.insert(
        mem_sk.public_key(),
        MemberProfile {
            handle: handle.to_owned(),
            device_name: device_name.to_owned(),
            member_id,
        },
    );
    let dir_seq = owner_rec.directory_seq + 1;
    let signed_dir = SignedDirectorySnapshot::sign(
        &sk_owner,
        owner_rec.group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        dir_seq,
        &gmk,
        &dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &owner_rec.group_id,
            &sk_owner,
            &signed_dir.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    owner_store.save_pen_authority_log(&state).unwrap();
    owner_store
        .mutate_pen_atomic(&owner_rec.group_id, |r| {
            r.record_verified_authority_head(&state);
            r.directory = Some(dir);
            r.directory_seq = dir_seq;
            Ok(())
        })
        .unwrap();

    let mut mem_store = ClientStore::open(member_dir.to_path_buf()).unwrap();
    let mut mem_rec = crate::state::PenClientRecord::new_joined_pin(
        owner_rec.group_id,
        owner_rec.genesis_hash,
        sk_owner.public_key(),
        mem_sk.public_key(),
    );
    mem_rec.registry_url = reg_url.clone();
    mem_rec.pen_slug = slug.to_owned();
    mem_rec.pen_apex = owner_rec.pen_apex.clone();
    mem_store.upsert_pen(mem_rec).unwrap();
}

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
        vec!["hogman", "open", "--pen", "myfarm"],
        vec!["hogman", "open", "--show", "--pen", "myfarm"],
        vec!["hogman", "open", "--pen", "myfarm", "--for", "2h"],
        vec![
            "hogman",
            "open",
            "--pen",
            "myfarm",
            "--ttl",
            "24h",
            "--max-drops",
            "10",
        ],
        vec!["hogman", "close"],
        vec!["hogman", "close", "--pen", "myfarm"],
        vec!["hogman", "close", "--all"],
        vec!["hogman", "open", "--own-device", "--pen", "myfarm"],
        vec!["hogman", "approve", "--pen", "myfarm"],
        vec![
            "hogman", "server", "enable", "alice", "macbook", "--pen", "myfarm",
        ],
        vec![
            "hogman", "server", "disable", "alice", "macbook", "--pen", "myfarm",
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
            "knock",
            "hgd1.aaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccccc",
            "--handle",
            "bob",
            "--device-name",
            "nas-box",
            "--server",
            "--registry",
            "https://registry.example.net",
        ],
        vec![
            "hogman",
            "approve",
            "--pen",
            "myfarm",
            "--door-id",
            "00000000000000000000000000000000",
            "--no-auto-renew",
        ],
        vec!["hogman", "msg", "@alice", "hello", "--pen", "myfarm"],
        vec![
            "hogman",
            "msg",
            "alice",
            "--secret-file",
            "/tmp/secret.bin",
            "--pen",
            "myfarm",
        ],
        vec![
            "hogman",
            "shout",
            "maintenance at 5",
            "--pen",
            "myfarm",
            "--pin",
        ],
        vec!["hogman", "inbox", "--pen", "myfarm"],
        vec!["hogman", "events"],
        vec!["hogman", "events", "--json"],
        vec!["hogman", "events", "--pen", "demo", "--json"],
        vec![
            "hogman",
            "inbox",
            "read-secret",
            "00000000000000000000000000000000",
            "--out",
            "/tmp/out.bin",
            "--pen",
            "myfarm",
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
            "myfarm",
            "--server",
            "nas",
            "--auto-renew",
        ],
        vec![
            "hogman",
            "kick",
            "--pen",
            "myfarm",
            "alice",
            "--yes",
        ],
        vec![
            "hogman",
            "kick",
            "--pen",
            "myfarm",
            "alice",
            "--device",
        ],
        vec![
            "hogman",
            "kick",
            "--pen",
            "myfarm",
            "alice",
            "--device",
            "laptop",
            "--yes",
        ],
        vec![
            "hogman",
            "kick",
            "--pen",
            "myfarm",
            "@alice/laptop",
            "--yes",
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
            "movies",
            "http://127.0.0.1:8096",
            "--direct-only",
            "--pen",
            "homelab",
        ],
        vec!["hogman", "sync"],
        vec!["hogman", "hostd", "init-config"],
        vec!["hogman", "hostd", "init-config", "--no-acme"],
        vec!["hogman", "hostd", "publish-shares", "--config", "/tmp/hostd.json"],
        vec![
            "hogman",
            "hostd",
            "publish-shares",
            "--config",
            "/tmp/hostd.json",
            "--pen",
            "homelab",
            "--key-file",
            "/tmp/hostd.key",
            "--shares-file",
            "/tmp/shares.json",
            "--offline",
        ],
        vec![
            "hogman",
            "share",
            "mc",
            "127.0.0.1:25565",
            "--game",
            "tcp",
            "--pen",
            "homelab",
        ],
        vec!["hogman", "unshare", "immich", "--pen", "homelab"],
        vec!["hogman", "listen", "list"],
        vec!["hogman", "listen", "list", "--pen", "homelab", "--json"],
        vec!["hogman", "dial", "list"],
        vec!["hogman", "dial", "list", "--pen", "homelab", "--json"],
        vec!["hogman", "apply"],
        vec!["hogman", "apply", "hogman.toml", "--pen", "homelab", "--dry-run", "--prune"],
        vec!["hogman", "export"],
        vec!["hogman", "export", "--pen", "homelab", "-o", "hogman.toml"],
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
        vec!["hogman", "recover", "--pen", "myfarm"],
        vec![
            "hogman",
            "recover",
            "--pen",
            "myfarm",
            "--keep-device",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ],
        vec![
            "hogman",
            "recover",
            "--pen",
            "myfarm",
            "--keep-all-others",
            "--revoke",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ],
        vec!["hogman", "recover", "--pen", "myfarm", "--dry-run"],
        vec!["hogman", "recover", "--pen", "myfarm", "--yes"],
        vec!["hogman", "recover", "--pen", "myfarm", "-y"],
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
        vec!["hogman", "service", "install", "--hostd"],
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
            "alice",
            "--all",
        ],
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
        // PR 3: ALL 26 removed CLI flags (+ `listen --list`, `dial --list`) MUST fail clap cleanly.
        vec!["hogman", "share", "drop", "/srv/drop", "--download-only"],
        vec!["hogman", "share", "site", "/srv/site", "--trusted-site"],
        vec!["hogman", "share", "app", "http://127.0.0.1:8080", "--identity-headers"],
        vec![
            "hogman",
            "share",
            "app",
            "http://192.168.1.10:8080",
            "--allow-lan-identity-headers",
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
        ],
        vec![
            "hogman",
            "share",
            "app",
            "http://127.0.0.1:8080",
            "--display-name",
            "App",
        ],
        vec![
            "hogman",
            "share",
            "app",
            "http://127.0.0.1:8080",
            "--shares-file",
            "/tmp/shares.json",
        ],
        vec![
            "hogman",
            "share",
            "app",
            "http://127.0.0.1:8080",
            "--pid-file",
            "/tmp/hostd.pid",
        ],
        vec!["hogman", "unshare", "app", "--shares-file", "/tmp/shares.json"],
        vec!["hogman", "unshare", "app", "--pid-file", "/tmp/hostd.pid"],
        vec!["hogman", "listen", "--list"],
        vec![
            "hogman",
            "listen",
            "--persist",
            "svc",
            "127.0.0.1:18080",
            "--allow-peer",
            "@alice/lap",
        ],
        vec!["hogman", "listen", "--remove", "svc"],
        vec![
            "hogman",
            "listen",
            "svc",
            "127.0.0.1:22",
            "--allow-peer",
            "@alice/lap",
            "--allow-sensitive-port",
        ],
        vec![
            "hogman",
            "listen",
            "svc",
            "127.0.0.1:18080",
            "--allow-peer",
            "@alice/lap",
            "--allow-relay",
        ],
        vec![
            "hogman",
            "listen",
            "svc",
            "127.0.0.1:18080",
            "--allow-peer",
            "@alice/lap",
            "--http-identity",
        ],
        vec![
            "hogman",
            "listen",
            "svc",
            "127.0.0.1:18080",
            "--allow-peer",
            "@alice/lap",
            "--allow-loopback-identity-headers",
        ],
        vec![
            "hogman",
            "listen",
            "svc",
            "127.0.0.1:18080",
            "--allow-peer",
            "@alice/lap",
            "--max-body-bytes",
            "4096",
        ],
        vec![
            "hogman",
            "listen",
            "svc",
            "127.0.0.1:18080",
            "--allow-peer",
            "@alice/lap",
            "--max-streams-per-peer",
            "4",
        ],
        vec![
            "hogman",
            "listen",
            "svc",
            "127.0.0.1:18080",
            "--allow-peer",
            "@alice/lap",
            "--max-concurrent-streams",
            "16",
        ],
        vec![
            "hogman",
            "listen",
            "svc",
            "127.0.0.1:18080",
            "--allow-peer",
            "@alice/lap",
            "--response-header-timeout",
            "60",
        ],
        vec![
            "hogman",
            "listen",
            "svc",
            "127.0.0.1:18080",
            "--allow-peer",
            "@alice/lap",
            "--log-requests",
        ],
        vec!["hogman", "dial", "--list"],
        vec![
            "hogman",
            "dial",
            "--persist",
            "svc",
            "--peer",
            "@alice/srv",
            "--bind",
            "127.0.0.1:18080",
        ],
        vec!["hogman", "dial", "--remove", "svc"],
        vec![
            "hogman",
            "dial",
            "svc",
            "--peer",
            "@alice/srv",
            "--bind",
            "127.0.0.1:18080",
            "--name",
            "alias",
        ],
        vec![
            "hogman",
            "dial",
            "svc",
            "--peer",
            "@alice/srv",
            "--bind",
            "127.0.0.1:0",
            "--http",
        ],
        vec![
            "hogman",
            "dial",
            "svc",
            "--peer",
            "@alice/srv",
            "--allow-relay",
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
    #[cfg(not(feature = "dev-client"))]
    assert_eq!(DEFAULT_PEN_APEX, "p.hogpen.network");
    #[cfg(feature = "dev-client")]
    assert_eq!(DEFAULT_PEN_APEX, "p.dev.hogman-test.jp.net");

    let init = Cli::try_parse_from([
        "hogman", "init", "--pen", "myfarm", "--handle", "alice", "--name", "My Farm",
    ])
    .expect("parse init");
    match init.command {
        Commands::Init(args) => {
            assert_eq!(args.apex, None);
            assert_eq!(args.name.as_deref(), Some("My Farm"));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let init_default_name =
        Cli::try_parse_from(["hogman", "init", "--pen", "homelab", "--handle", "alice"])
            .expect("parse init without --name");
    match init_default_name.command {
        Commands::Init(args) => {
            assert_eq!(args.pen.as_deref(), Some("homelab"));
            assert_eq!(args.name, None);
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
        }) => assert_eq!(apex, DEFAULT_PEN_APEX),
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
        }) => assert_eq!(apex, DEFAULT_PEN_APEX),
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn default_state_dir_errors_when_xdg_and_home_unset_without_tmp_fallback() {
    #[cfg(not(feature = "dev-client"))]
    let (want_xdg, want_home) = ("/srv/state/hogman", "/srv/home/.hogman");
    #[cfg(feature = "dev-client")]
    let (want_xdg, want_home) = ("/srv/state/hogman-dev", "/srv/home/.hogman-dev");

    assert_eq!(
        resolve_default_state_dir(
            Some(OsStr::new("/srv/state")),
            Some(OsStr::new("/srv/home"))
        )
        .expect("xdg wins"),
        PathBuf::from(want_xdg)
    );
    assert_eq!(
        resolve_default_state_dir(None, Some(OsStr::new("/srv/home"))).expect("home fallback"),
        PathBuf::from(want_home)
    );
    assert_eq!(
        resolve_default_state_dir(Some(OsStr::new("")), Some(OsStr::new("/srv/home")))
            .expect("empty xdg falls back to home"),
        PathBuf::from(want_home)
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

#[tokio::test]
async fn terminal_raw_mode_guard_fails_closed_non_tty_and_restores_guard_on_cancel() {
    use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // Non-TTY stdin MUST fail closed with caller's fallback hint before touching raw mode.
    let err = super::terminal::ensure_tty_for_secret_prompt(
        false,
        "pass the door key via --stdin instead",
    )
    .expect_err("non-TTY stdin must fail closed");
    assert!(
        err.to_string().contains("--stdin"),
        "expected actionable --stdin error, got: {err}"
    );
    super::terminal::ensure_tty_for_secret_prompt(true, "unused")
        .expect("TTY stdin gate must allow entering raw mode");

    // Verify Ctrl-C / cancellation drops the guard AND signals event-loop cancel BEFORE
    // returning so terminal raw mode and bracketed paste are unconditionally restored.
    struct TrackingCancelGuard {
        cancel: Arc<AtomicBool>,
        restored: Arc<AtomicBool>,
    }
    impl Drop for TrackingCancelGuard {
        fn drop(&mut self) {
            self.cancel.store(true, Ordering::Release);
            self.restored.store(true, Ordering::SeqCst);
        }
    }

    let cancel = Arc::new(AtomicBool::new(false));
    let restored = Arc::new(AtomicBool::new(false));
    let cancel_worker = Arc::clone(&cancel);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let worker = std::thread::spawn(move || {
        let mut sink = Vec::new();
        let res = super::terminal::read_line_from_event_source(
            super::terminal::MAX_SECRET_LINE_BYTES,
            true,
            super::terminal::SecretFeedbackMode::MaskStars,
            &mut sink,
            &cancel_worker,
            || {
                std::thread::sleep(std::time::Duration::from_millis(5));
                Ok(false)
            },
            || {
                Ok(Event::Key(KeyEvent::new_with_kind(
                    KeyCode::Char('x'),
                    KeyModifiers::NONE,
                    KeyEventKind::Press,
                )))
            },
        )
        .and_then(|opt| {
            opt.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Interrupted, "canceled"))
        });
        let _ = tx.send(res);
    });

    let err = super::terminal::read_secret_with_guard_and_cancel(
        TrackingCancelGuard {
            cancel: Arc::clone(&cancel),
            restored: Arc::clone(&restored),
        },
        rx,
        std::future::ready(()),
    )
    .await
    .expect_err("interrupt cancellation must return error");
    assert!(err.to_string().contains("canceled"));
    assert!(
        restored.load(Ordering::SeqCst),
        "raw-mode guard Drop MUST run on Ctrl-C interrupt before returning"
    );
    assert!(
        cancel.load(Ordering::Acquire),
        "cancel flag MUST be set so background event source stops without reading stdin"
    );
    worker.join().expect("event-source worker exits cleanly");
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

        enroll_direct_for_cli_test(&owner_dir, &client_dir, slug, &reg_url, "bob", "bob-dev").await;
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
            DEFAULT_REGISTRY_URL,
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
    assert_eq!(
        cfg_val["acme"]["ns1_url"],
        format!("{}/", crate::ops::DEFAULT_ACME_NS1_URL)
    );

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
    assert!(colored.contains("\x1b[33m"));
    assert!(colored.contains("\x1b[1;39m"));
    assert!(colored.contains("\x1b[0m"));
    assert!(
        !colored.contains("\x1b[1;93m") && !colored.contains("\x1b[1;97m"),
        "recovery phrase callout must not hardcode bright-yellow or bright-white foregrounds (#6029)"
    );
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

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let tmp = std::env::temp_dir().join(format!("hm-share-defaults-{}", hex::encode(rnd)));
    let videos_dir = tmp.join("videos");
    let drop_dir = tmp.join("drop");
    let app_dir = tmp.join("app");
    let some_folder_dir = tmp.join("some-folder");
    for d in [&videos_dir, &drop_dir, &app_dir, &some_folder_dir] {
        std::fs::create_dir_all(d).unwrap();
    }

    // Folder share defaults to `allow_directory_listing: true`, `download_only: false`, `trusted_site: false`.
    let folder = super::share::infer_publish_target(videos_dir.to_str().unwrap(), None)
        .expect("folder target inferred");
    match folder {
        PublishShareTarget::Folder {
            root_dir,
            allow_directory_listing,
            download_only,
            trusted_site,
        } => {
            assert_eq!(root_dir, videos_dir);
            assert!(allow_directory_listing);
            assert!(!download_only);
            assert!(!trusted_site);
        }
        other => panic!("expected Folder target, got {other:?}"),
    }

    // Relative `./some-folder` resolves cleanly against base_dir on all platforms, and `.\some-folder`
    // resolves cleanly on Windows (preserving `FRIC-028` fail-fast even when nonexistent) while
    // `..` parent traversal fails closed on every platform (`#6082`).
    let rel_posix = super::share::infer_publish_target_with_base_dir("./some-folder", None, &tmp)
        .expect("./some-folder resolves cleanly against base_dir");
    assert!(
        matches!(rel_posix, PublishShareTarget::Folder { ref root_dir, .. } if *root_dir == some_folder_dir),
        "expected resolved Folder target for ./some-folder, got {rel_posix:?}"
    );

    #[cfg(not(unix))]
    {
        let win_rel =
            super::share::infer_publish_target_with_base_dir(r".\some-folder", None, &tmp)
                .expect(r".\some-folder must resolve to Folder target on Windows");
        assert!(
            matches!(win_rel, PublishShareTarget::Folder { ref root_dir, .. } if *root_dir == some_folder_dir),
            "expected resolved Folder target for .\\some-folder, got {win_rel:?}"
        );
        let win_missing =
            super::share::infer_publish_target_with_base_dir(r".\does-not-exist", None, &tmp)
                .expect(r".\does-not-exist must still infer Folder on Windows for FRIC-028 fail-fast");
        assert!(matches!(win_missing, PublishShareTarget::Folder { .. }));
    }
    #[cfg(unix)]
    {
        let win_rel_err =
            super::share::infer_publish_target_with_base_dir(r".\some-folder", None, &tmp)
                .expect_err(r"on Unix '\' is literal, so missing .\some-folder reports does not exist");
        assert!(
            win_rel_err.to_string().contains("does not exist"),
            "unexpected error for .\\some-folder on Unix: {win_rel_err}"
        );
    }

    for traversal in ["../other-folder", r"..\other-folder"] {
        let err = super::share::infer_publish_target_with_base_dir(traversal, None, &tmp)
            .expect_err(".. traversal must fail closed");
        assert!(
            err.to_string().contains("must not contain '..'"),
            "expected '..' rejection for {traversal:?}, got: {err}"
        );
    }

    // `--download-only` and `--trusted-site` moved strictly to `hogman.toml` (`hogman apply`).
    assert!(
        Cli::try_parse_from([
            "hogman",
            "share",
            "drop",
            drop_dir.to_str().unwrap(),
            "--download-only",
        ])
        .is_err(),
        "clap must reject removed --download-only flag on `hogman share`"
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "share",
            "site",
            app_dir.to_str().unwrap(),
            "--trusted-site",
        ])
        .is_err(),
        "clap must reject removed --trusted-site flag on `hogman share`"
    );
    let drop_toml = format!(
        "version = 1\n[pens.homelab.shares.drop]\nkind = \"folder\"\npath = {:?}\ndownload_only = true\n",
        drop_dir.display().to_string()
    );
    let parsed_drop = crate::manifest::parse_manifest_bytes(drop_toml.as_bytes()).unwrap();
    assert_eq!(parsed_drop.pens["homelab"].shares["drop"].download_only, Some(true));
    assert_eq!(parsed_drop.pens["homelab"].shares["drop"].trusted_site, None);

    let trusted_toml = format!(
        "version = 1\n[pens.homelab.shares.site]\nkind = \"folder\"\npath = {:?}\ntrusted_site = true\n",
        app_dir.display().to_string()
    );
    let parsed_trusted = crate::manifest::parse_manifest_bytes(trusted_toml.as_bytes()).unwrap();
    assert_eq!(parsed_trusted.pens["homelab"].shares["site"].trusted_site, Some(true));
    assert_eq!(parsed_trusted.pens["homelab"].shares["site"].download_only, None);

    // `LocalShareSpec::to_share_config` still rejects `download_only && trusted_site`.
    let mut conflict_spec = LocalShareSpec::folder("site", app_dir.clone(), true);
    conflict_spec.download_only = true;
    conflict_spec.trusted_site = true;
    assert!(
        conflict_spec
            .to_share_config(
                Some("homelab"),
                "p.hogpen.network",
                &crate::ops::TargetValidationPolicy::default(),
            )
            .is_err(),
        "download_only and trusted_site must still conflict fail-closed"
    );

    let _ = std::fs::remove_dir_all(&tmp);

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
    let live_ports = super::runtime::fetch_live_daemon_proxy_ports(&store, &live_src)
        .await
        .expect("live daemon snapshot should succeed");
    let snap = crate::daemon::build_admin_dashboard_snapshot(&mut store, &live_ports);
    assert_eq!(snap.pens.len(), 1);
    assert_eq!(snap.pens[0].pen_slug, "livepen");
    assert_eq!(snap.pens[0].proxy_port, Some(50913));

    // 2. Unreachable daemon -> returns explicit Err so callers can surface IPC errors when socket looks live.
    let down_src = MockDaemonSource(Err("daemon not running".to_owned()));
    let down_err = super::runtime::fetch_live_daemon_proxy_ports(&store, &down_src)
        .await
        .expect_err("unreachable daemon must return explicit Err");
    assert!(down_err.contains("daemon not running"), "err={down_err}");
    let down_snap = crate::daemon::build_admin_dashboard_snapshot(
        &mut store,
        &std::collections::HashMap::new(),
    );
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
        hostd_json["acme"]["ns1_url"],
        format!("{}/", crate::ops::DEFAULT_ACME_NS1_URL),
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
    use crate::ops::{rename_member, sync_pen_once};
    use crate::state::open_device_keychains;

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
    let owner_kc = open_device_keychains(&owner_dir).unwrap();

    // 2. Enroll bob's FIRST device and SECOND device directly via Layer-0 `AddDevice`.
    enroll_direct_for_cli_test(
        &owner_dir,
        &bob1_dir,
        "renamepen",
        &reg_url,
        "bob",
        "bob-laptop",
    )
    .await;
    let mut bob1_store = ClientStore::open(bob1_dir.clone()).unwrap();
    let bob1_kc = open_device_keychains(&bob1_dir).unwrap();
    sync_pen_once(&mut bob1_store, &bob1_kc, "renamepen", None, false, true)
        .await
        .unwrap();

    enroll_direct_for_cli_test(
        &owner_dir,
        &bob2_dir,
        "renamepen",
        &reg_url,
        "bob",
        "bob-phone",
    )
    .await;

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

    server_task.abort();
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn phase2b_public_help_cleanliness_and_kick_yes_confirm_alias() {
    use clap::CommandFactory;

    let mut root = Cli::command();
    let root_help = root.render_help().to_string();

    // Hidden internal/plumbing commands MUST NOT appear in top-level `--help`.
    for hidden_cmd in ["native-host", "daemon", "issue-grant", "hostd", "pens"] {
        assert!(
            !root_help.contains(&format!("  {hidden_cmd}")),
            "hidden plumbing command {hidden_cmd:?} leaked into root --help:\n{root_help}"
        );
    }
    // Hidden global flags MUST NOT appear in root `--help`.
    for hidden_global in ["--allow-insecure-http", "--state-dir", "--password-file"] {
        assert!(
            !root_help.contains(hidden_global),
            "hidden global flag {hidden_global} leaked into root --help:\n{root_help}"
        );
    }

    // Check hidden subcommands under `pen`, `share`.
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
        pen_help.contains("list"),
        "pen list must be visible:\n{pen_help}"
    );
    assert!(
        pen_help.contains("use"),
        "pen use must be visible:\n{pen_help}"
    );
    assert!(matches!(
        Cli::try_parse_from(["hogman", "pen", "list"]).unwrap().command,
        Commands::Pen { action: PenCommand::List }
    ));
    assert!(matches!(
        Cli::try_parse_from(["hogman", "pen", "ls"]).unwrap().command,
        Commands::Pen { action: PenCommand::List }
    ));
    assert!(matches!(
        Cli::try_parse_from(["hogman", "pens"]).unwrap().command,
        Commands::Pens
    ));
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
    assert!(
        delete_help.contains("--cancel-subscription"),
        "pen delete must expose --cancel-subscription:\n{delete_help}"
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
        let max_flags = match path {
            "hogman msg" => 7,
            "hogman inbox" => 6,
            "hogman knock" => 5,
            "hogman init" => 4,
            _ => 3,
        };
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

    // Verify `hogman member restore` has 3/3 visible flags (`--pen`, `--cancel`, `--yes`)
    // and parses `--cancel` cleanly while conflicting with `--yes`.
    let restore_help = root
        .find_subcommand_mut("member")
        .unwrap()
        .find_subcommand_mut("restore")
        .unwrap()
        .render_help()
        .to_string();
    for flag in ["--pen", "--cancel", "--yes"] {
        assert!(
            restore_help.contains(flag),
            "member restore help must show {flag}:\n{restore_help}"
        );
    }
    match Cli::try_parse_from(["hogman", "member", "restore", "carol", "--cancel"])
        .unwrap()
        .command
    {
        Commands::Member {
            action:
                MemberCommand::Restore {
                    handle,
                    cancel,
                    yes,
                    ..
                },
        } => {
            assert_eq!(handle, "carol");
            assert!(cancel);
            assert!(!yes);
        }
        other => panic!("unexpected member restore --cancel parse: {other:?}"),
    }
    assert!(
        Cli::try_parse_from(["hogman", "member", "restore", "carol", "--cancel", "--yes"]).is_err(),
        "--cancel and --yes must conflict on `hogman member restore`"
    );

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
        kick_help.contains("--device"),
        "kick help must show --device:\n{kick_help}"
    );
    assert!(
        !kick_help.contains("--all"),
        "kick help must not expose retired --all:\n{kick_help}"
    );
    assert!(
        !kick_help.contains("--confirm"),
        "kick help must not expose legacy --confirm:\n{kick_help}"
    );
    match Cli::try_parse_from(["hogman", "kick", "bob", "--yes"])
        .unwrap()
        .command
    {
        Commands::Kick {
            target,
            device,
            yes,
            ..
        } => {
            assert_eq!(target.as_deref(), Some("bob"));
            assert_eq!(device, None);
            assert!(yes);
        }
        other => panic!("unexpected: {other:?}"),
    }
    match Cli::try_parse_from(["hogman", "kick", "bob", "--device"])
        .unwrap()
        .command
    {
        Commands::Kick { target, device, .. } => {
            assert_eq!(target.as_deref(), Some("bob"));
            assert_eq!(device, Some(None));
        }
        other => panic!("unexpected: {other:?}"),
    }
    match Cli::try_parse_from(["hogman", "kick", "bob", "--device", "laptop"])
        .unwrap()
        .command
    {
        Commands::Kick { target, device, .. } => {
            assert_eq!(target.as_deref(), Some("bob"));
            assert_eq!(device, Some(Some("laptop".to_owned())));
        }
        other => panic!("unexpected: {other:?}"),
    }
    match Cli::try_parse_from(["hogman", "kick", "bob", "--device", "--yes"])
        .unwrap()
        .command
    {
        Commands::Kick {
            target,
            device,
            yes,
            ..
        } => {
            assert_eq!(target.as_deref(), Some("bob"));
            assert_eq!(device, Some(None));
            assert!(yes);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(
        Cli::try_parse_from(["hogman", "kick", "bob", "--all"]).is_err(),
        "retired --all must fail clap parsing"
    );
    assert!(
        Cli::try_parse_from(["hogman", "kick", "--all", "bob"]).is_err(),
        "retired --all before target must fail clap parsing"
    );
    match Cli::try_parse_from(["hogman", "kick", "@bob/laptop", "--yes"])
        .unwrap()
        .command
    {
        Commands::Kick {
            target,
            device,
            yes,
            ..
        } => {
            assert_eq!(target.as_deref(), Some("@bob/laptop"));
            assert_eq!(device, None);
            assert!(yes);
        }
        other => panic!("unexpected: {other:?}"),
    }
    match Cli::try_parse_from(["hogman", "kick", "bob", "--device=laptop"])
        .unwrap()
        .command
    {
        Commands::Kick { target, device, .. } => {
            assert_eq!(target.as_deref(), Some("bob"));
            assert_eq!(device, Some(Some("laptop".to_owned())));
        }
        other => panic!("unexpected: {other:?}"),
    }
    match Cli::try_parse_from(["hogman", "kick", "bob", "--device="])
        .unwrap()
        .command
    {
        Commands::Kick { target, device, .. } => {
            assert_eq!(target.as_deref(), Some("bob"));
            assert_eq!(device, Some(Some(String::new())));
        }
        other => panic!("unexpected: {other:?}"),
    }
    match Cli::try_parse_from(["hogman", "kick", "bob", "--device", "--pen", "myfarm"])
        .unwrap()
        .command
    {
        Commands::Kick {
            pen,
            target,
            device,
            ..
        } => {
            assert_eq!(pen.as_deref(), Some("myfarm"));
            assert_eq!(target.as_deref(), Some("bob"));
            assert_eq!(device, Some(None));
        }
        other => panic!("unexpected: {other:?}"),
    }
    let pk_hex = "ab".repeat(32);
    match Cli::try_parse_from(["hogman", "kick", "--pen", "myfarm", "--device", &pk_hex, "--yes"])
        .unwrap()
        .command
    {
        Commands::Kick {
            pen,
            target,
            device,
            yes,
        } => {
            assert_eq!(pen.as_deref(), Some("myfarm"));
            assert_eq!(target, None);
            assert_eq!(device, Some(Some(pk_hex)));
            assert!(yes);
        }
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

    // Verify `recover --help` exposes only `--pen`, `--keep-device`, `--dry-run` (<= 3 visible
    // flags) while keeping advanced/non-interactive flags hidden yet parseable.
    let recover_help = root
        .find_subcommand_mut("recover")
        .unwrap()
        .render_help()
        .to_string();
    for visible_recover in ["--pen", "--keep-device", "--dry-run"] {
        assert!(
            recover_help.contains(visible_recover),
            "recover --help must show {visible_recover}:\n{recover_help}"
        );
    }
    for hidden_recover in [
        "--revoke",
        "--yes",
        "--keep-all-others",
        "--authority-log",
        "--offline",
    ] {
        assert!(
            !recover_help.contains(hidden_recover),
            "hidden recover flag {hidden_recover} leaked into recover --help:\n{recover_help}"
        );
    }
    match Cli::try_parse_from(["hogman", "recover", "--pen", "myfarm", "--dry-run"])
        .unwrap()
        .command
    {
        Commands::Recover(args) => {
            assert!(args.dry_run);
            assert!(!args.yes);
        }
        other => panic!("unexpected: {other:?}"),
    }
    match Cli::try_parse_from(["hogman", "recover", "--pen", "myfarm", "-y"])
        .unwrap()
        .command
    {
        Commands::Recover(args) => {
            assert!(!args.dry_run);
            assert!(args.yes);
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test]
async fn phase2b_canonical_cbor_maps_to_upgrade_message_at_sync_and_join_boundaries() {
    use axum::{
        Json, Router,
        routing::{get, post},
    };

    use crate::ops::{NEWER_FORMAT_UPGRADE_MSG, is_canonical_cbor_error, sync_pen_once};
    use crate::state::open_device_keychains;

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
    let _joiner_dir = work.join("joiner");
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
    let owner_kc = open_device_keychains(&owner_dir).unwrap();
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
}

#[tokio::test]
async fn s12_hidden_flags_fail_closed_on_invalid_join_and_authority_log() {
    use crate::state::KeychainStore;
    use url::Url;

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-s12-neg-{}", hex::encode(rnd)));
    let owner_dir = work.join("owner");
    let joiner_dir = work.join("joiner");
    std::fs::create_dir_all(&owner_dir).unwrap();
    std::fs::create_dir_all(&joiner_dir).unwrap();

    // Initialize an offline pen so we have a valid pen fixture.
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

    // 3. Hidden `--authority-log` on `recover`: missing, malformed JSON, and symlinked file MUST fail closed!
    // Create a local pen with a known RecoveryPhrase so `recover_rotate_owner` passes recovery-key
    // verification and reaches `load_authority_state_from_file_with_pin`!
    let rec_dir = work.join("recover-owner");
    std::fs::create_dir_all(&rec_dir).unwrap();
    let mut rec_store = ClientStore::open(rec_dir.clone()).unwrap();
    let rec_kc = crate::state::open_device_keychains(&rec_dir).unwrap();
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
        crate::ops::RecoveryRevocationPolicy::default(),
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
        crate::ops::RecoveryRevocationPolicy::default(),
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
            crate::ops::RecoveryRevocationPolicy::default(),
            Some(&symlink_log),
            true,
            false,
        )
        .await
        .expect_err("S12: symlinked --authority-log on recover must fail closed via O_NOFOLLOW");
        assert!(
            sym_err.to_string().contains("symlink") || sym_err.to_string().contains("refusing"),
            "expected symlink rejection, got: {sym_err}"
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
        crate::ops::RecoveryRevocationPolicy::default(),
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

#[test]
fn open_show_flag_conflicts_with_ttl_and_max_drops() {
    assert!(Cli::try_parse_from(["hogman", "open", "--show", "--pen", "myfarm"]).is_ok());
    assert!(
        Cli::try_parse_from(["hogman", "open", "--show", "--ttl", "1h", "--pen", "myfarm"])
            .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "open",
            "--show",
            "--max-drops",
            "5",
            "--pen",
            "myfarm"
        ])
        .is_err()
    );
}

#[test]
fn format_cli_error_renders_causes_redacts_tokens_and_colors_on_tty() {
    let single = anyhow::anyhow!("simple failure");
    let plain_single = format_cli_error(&single, false, Some(WRAP_WIDTH));
    assert_eq!(plain_single, "Error: simple failure");
    assert!(!plain_single.contains("Caused by:"));
    assert!(!plain_single.contains('\x1b'));

    let nested = anyhow::anyhow!("inner cause leaked hgd1.secret_door_key_12345")
        .context("outer failure with hoginv_secret_token_999\nSecond line preserved");
    let rendered_plain = format_cli_error(&nested, false, Some(WRAP_WIDTH));
    assert!(rendered_plain.starts_with("Error: outer failure with [REDACTED_INVITE_TOKEN]"));
    assert!(rendered_plain.contains("\n       Second line preserved"));
    assert!(
        rendered_plain.contains("\n  Caused by: inner cause leaked [REDACTED_DOOR_KEY]"),
        "rendered={rendered_plain}"
    );
    assert!(!rendered_plain.contains("secret_door_key"));
    assert!(!rendered_plain.contains("secret_token"));

    let rendered_color = format_cli_error(&nested, true, Some(WRAP_WIDTH));
    assert!(rendered_color.contains("\x1b[31mError:\x1b[0m"));
    assert!(rendered_color.contains("\x1b[2mCaused by:\x1b[0m"));
}

#[tokio::test]
async fn cli_rendered_user_facing_errors_reject_internal_jargon_and_include_hints() {
    use crate::registry_client::RegistryClientError;
    use crate::state::{InMemoryKeychain, PenClientRecord, PenLifecycleStatus};
    use hogman_dag::{
        DefaultDeviceNameProposal, Ed25519SecretKey, GeneratedRecoveryBundle, Gmk, GroupId,
        RecoveryPhrase, normalize_and_validate_device_name, normalize_member_handle,
        validate_pen_slug, validate_share_slug,
    };

    const BANNED_JARGON: &[&str] = &[
        "V2 ",
        "Layer-0",
        "ALPN_",
        "sk_owner",
        "pk_owner",
        "pk_recovery",
        "^[a-z0-9",
        "RotateOwner",
        "IssueCertGrant",
        "CertGrant",
        "O_NOFOLLOW",
        " GMK",
        "GMK ",
    ];

    let assert_clean = |label: &str, err: &anyhow::Error| -> String {
        let rendered_unwrapped = format_cli_error(err, false, None);
        let rendered_wrapped = format_cli_error(err, false, Some(WRAP_WIDTH));
        for (mode, rendered) in [("unwrapped", &rendered_unwrapped), ("wrapped", &rendered_wrapped)]
        {
            for banned in BANNED_JARGON {
                assert!(
                    !rendered.contains(banned),
                    "[{label}] ({mode}) leaked internal jargon {banned:?}:\n{rendered}"
                );
            }
        }
        rendered_unwrapped
    };

    // 1. Slugs, handles, and device names (real validators & non-interactive hostname resolver).
    let slug_len = assert_clean("slug_len", &anyhow::Error::new(validate_pen_slug("ab").unwrap_err()));
    assert!(slug_len.contains("3-20 characters"), "got: {slug_len}");

    let slug_dbl = assert_clean(
        "slug_double_hyphen",
        &anyhow::Error::new(validate_pen_slug("bad--pen").unwrap_err()),
    );
    assert!(slug_dbl.contains("double hyphens"), "got: {slug_dbl}");

    let slug_chars = assert_clean(
        "slug_chars",
        &anyhow::Error::new(validate_pen_slug("-bad").unwrap_err()),
    );
    assert!(
        slug_chars.contains("lowercase letters, digits, or single hyphens"),
        "got: {slug_chars}"
    );

    let share_chars = assert_clean(
        "share_chars",
        &anyhow::Error::new(validate_share_slug("Bad!").unwrap_err()),
    );
    assert!(share_chars.contains("invalid name:"), "got: {share_chars}");

    let handle_start = assert_clean(
        "handle_start",
        &anyhow::Error::new(normalize_member_handle("-alice").unwrap_err()),
    );
    assert!(
        handle_start.contains("must start with a lowercase letter or digit"),
        "got: {handle_start}"
    );

    let handle_chars = assert_clean(
        "handle_chars",
        &anyhow::Error::new(normalize_member_handle("alice!bob").unwrap_err()),
    );
    assert!(
        handle_chars.contains("lowercase letters, digits, underscores"),
        "got: {handle_chars}"
    );

    let dev_start = assert_clean(
        "device_start",
        &anyhow::Error::new(normalize_and_validate_device_name("-laptop").unwrap_err()),
    );
    assert!(
        dev_start.contains("must start with a lowercase letter or digit"),
        "got: {dev_start}"
    );

    let dev_empty = assert_clean(
        "device_empty_hostname",
        &resolve_default_device_name_non_interactive(&DefaultDeviceNameProposal::Empty)
            .unwrap_err(),
    );
    assert!(
        dev_empty.contains("lowercase letters, digits, or hyphens"),
        "got: {dev_empty}"
    );

    let dev_too_long = assert_clean(
        "device_long_hostname",
        &resolve_default_device_name_non_interactive(&DefaultDeviceNameProposal::TooLong(
            "a".repeat(40),
        ))
        .unwrap_err(),
    );
    assert!(
        dev_too_long.contains("lowercase letters, digits, or hyphens"),
        "got: {dev_too_long}"
    );

    // 2. Pending-delete DagError.
    let pending_del = assert_clean(
        "pending_delete",
        &anyhow::Error::new(hogman_dag::DagError::PenPendingDelete { delete_seq: 7 }),
    );
    assert!(
        pending_del.contains("hogman pen cancel-delete") && pending_del.contains("hogman recover"),
        "got: {pending_del}"
    );

    // 3. Missing owner key, missing owner encryption key, and missing pen encryption key.
    let empty_kc = InMemoryKeychain::new();
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let (gid, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();

    let missing_owner = assert_clean(
        "missing_owner_key",
        &crate::ops::load_owner_secret_key(&empty_kc, gid).unwrap_err(),
    );
    assert!(
        missing_owner.contains("owner key") && missing_owner.contains("hogman recover"),
        "got: {missing_owner}"
    );

    let missing_owner_kem = assert_clean(
        "missing_owner_kem",
        &crate::ops::load_owner_kem_keypair(&empty_kc, gid).unwrap_err(),
    );
    assert!(
        missing_owner_kem.contains("owner encryption key")
            && missing_owner_kem.contains("hogman recover"),
        "got: {missing_owner_kem}"
    );

    // 4. Wrong recovery phrase, frozen pen, quarantined pen, and missing local pen state.
    let work = std::env::temp_dir().join(format!(
        "hogman-plain-errors-{}",
        hex::encode(hogman_dag::crypto::random_bytes::<8>().unwrap())
    ));
    let state_dir = work.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let mut store = ClientStore::open(state_dir.clone()).unwrap();

    let reg_url = url::Url::parse("https://registry.example/").unwrap();
    let relay_urls = vec![url::Url::parse("https://relay.example/").unwrap()];

    let make_record = |slug: &str, status: PenLifecycleStatus| {
        let mut r = PenClientRecord::new_active(
            GroupId::generate().unwrap(),
            EntryHash([1u8; 32]),
            slug.to_owned(),
            "pens.example".to_owned(),
            dev_sk.public_key(),
            owner_sk.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            1,
            EntryHash([1u8; 32]),
            reg_url.clone(),
            relay_urls.clone(),
            None,
        );
        r.status = status;
        r
    };

    let active_rec = make_record("alpha", PenLifecycleStatus::Active);
    let frozen_rec = make_record("bravo", PenLifecycleStatus::Frozen { equiv_seq: 2 });
    let quarantined_rec = make_record(
        "charlie",
        PenLifecycleStatus::Quarantined {
            reason: "revoked".to_owned(),
            revoked_at_seq: Some(3),
            webview_cache_purged: true,
        },
    );
    store.upsert_pen(active_rec).unwrap();
    store.upsert_pen(frozen_rec).unwrap();
    store.upsert_pen(quarantined_rec).unwrap();

    let wrong_phrase = RecoveryPhrase::generate().unwrap();
    let wrong_recovery = assert_clean(
        "wrong_recovery_phrase",
        &crate::ops::plan_recover_rotate_owner(
            &store,
            "alpha",
            &wrong_phrase,
            crate::ops::RecoveryRevocationPolicy::default(),
            None,
            true,
            false,
        )
        .await
        .unwrap_err(),
    );
    assert!(
        wrong_recovery.contains("24-word recovery phrase does not match pen 'alpha'"),
        "got: {wrong_recovery}"
    );

    let missing_log = assert_clean(
        "missing_local_pen_state",
        &runtime::verify_pen_game_host(&mut store, "alpha", &dev_sk.public_key()).unwrap_err(),
    );
    assert!(
        missing_log.contains("no local pen state found")
            && missing_log.contains("hogman sync --pen alpha"),
        "got: {missing_log}"
    );

    let frozen_err = assert_clean(
        "frozen_pen",
        &runtime::verify_pen_game_host(&mut store, "bravo", &dev_sk.public_key()).unwrap_err(),
    );
    assert!(
        frozen_err.contains("hogman recover --pen bravo"),
        "got: {frozen_err}"
    );

    let quarantined_err = assert_clean(
        "quarantined_pen",
        &runtime::verify_pen_game_host(&mut store, "charlie", &dev_sk.public_key()).unwrap_err(),
    );
    assert!(
        quarantined_err.contains("hogman recover --pen charlie"),
        "got: {quarantined_err}"
    );

    // 5. Missing GMK check against a real Genesis AuthorityState.
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let dev_pop = sign_device_pop(&dev_sk, &gid, &dev_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let dev_wrap = wrap_gmk(&gmk, &dev_ek, &gid, 1, 1, &dev_sk.public_key()).unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &gid,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let enc_dir = hogman_dag::encrypt_directory(
        &gmk,
        &gid,
        1,
        1,
        1,
        &owner_sk.public_key(),
        &hogman_dag::DirectorySnapshot {
            pen_name: "Alpha".to_owned(),
            pen_slug: "alpha".to_owned(),
            ..Default::default()
        },
    )
    .unwrap();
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
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery,
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: dev_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek,
            initial_device_pop: dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit: hogman_dag::compute_key_commit(&gid, 1, 1, &gmk),
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                gid,
                crate::ops::unix_now_secs() - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    let genesis_state = hogman_dag::AuthorityState::from_genesis(genesis).unwrap();
    let missing_gmk = assert_clean(
        "missing_gmk",
        &crate::ops::load_verified_pen_gmk(&empty_kc, &genesis_state).unwrap_err(),
    );
    assert!(
        missing_gmk.contains("pen encryption key") && missing_gmk.contains("hogman sync"),
        "got: {missing_gmk}"
    );

    // 6. Symlink refusal (Unix).
    #[cfg(unix)]
    {
        let real_claim = work.join("claim.txt");
        std::fs::write(&real_claim, "PIG-AAAA-BBBB\n").unwrap();
        let sym_claim = work.join("claim-link.txt");
        std::os::unix::fs::symlink(&real_claim, &sym_claim).unwrap();
        let sym_err = assert_clean("symlink_claim_file", &read_claim_code_file(&sym_claim).unwrap_err());
        assert!(
            sym_err.contains("symlinks are not allowed"),
            "got: {sym_err}"
        );
    }

    // 7. RegistryClientError centralized actionable Hint: lines.
    let reg_cases: &[(&str, RegistryClientError, &[&str])] = &[
        (
            "reg_transport_offline",
            RegistryClientError::Transport("registry.example: connection refused".to_owned()),
            &["\nHint:", "hogman doctor"],
        ),
        (
            "reg_transport_tls",
            RegistryClientError::Transport("registry.example: TLS certificate error".to_owned()),
            &["\nHint:", "clock", "TLS", "hogman doctor"],
        ),
        (
            "reg_http_401",
            RegistryClientError::HttpStatus {
                status: 401,
                code: None,
                message: "unauthorized".to_owned(),
            },
            &["\nHint:", "hogman sync"],
        ),
        (
            "reg_http_403",
            RegistryClientError::HttpStatus {
                status: 403,
                code: None,
                message: "forbidden".to_owned(),
            },
            &["\nHint:", "hogman sync"],
        ),
        (
            "reg_http_404",
            RegistryClientError::HttpStatus {
                status: 404,
                code: None,
                message: "pen not found".to_owned(),
            },
            &["\nHint:", "hogman pen list", "hogman sync"],
        ),
        (
            "reg_http_429",
            RegistryClientError::HttpStatus {
                status: 429,
                code: None,
                message: "rate limit exceeded".to_owned(),
            },
            &["\nHint:", "try again"],
        ),
        (
            "reg_http_503",
            RegistryClientError::HttpStatus {
                status: 503,
                code: None,
                message: "service unavailable".to_owned(),
            },
            &["\nHint:", "temporarily unavailable", "hogman doctor"],
        ),
    ];

    for (label, reg_err, required_fragments) in reg_cases {
        let wrapped = anyhow::Error::new(match reg_err {
            RegistryClientError::Transport(m) => RegistryClientError::Transport(m.clone()),
            RegistryClientError::HttpStatus {
                status,
                code,
                message,
            } => RegistryClientError::HttpStatus {
                status: *status,
                code: code.clone(),
                message: message.clone(),
            },
            _ => unreachable!(),
        })
        .context("failed talking to registry");
        let rendered = assert_clean(label, &wrapped);
        for frag in *required_fragments {
            assert!(
                rendered.contains(frag),
                "[{label}] expected {frag:?} in:\n{rendered}"
            );
        }
        assert_eq!(
            rendered.matches("Hint:").count(),
            1,
            "[{label}] expected exactly one Hint: line in:\n{rendered}"
        );
    }

    // Do not duplicate Hint: when the error already carries one.
    let pre_hinted = anyhow::Error::new(RegistryClientError::HttpStatus {
        status: 503,
        code: None,
        message: "service unavailable".to_owned(),
    })
    .context("sync failed\nHint: already provided");
    let rendered_pre = assert_clean("pre_hinted_registry_err", &pre_hinted);
    assert_eq!(
        rendered_pre.matches("Hint:").count(),
        1,
        "must not append duplicate Hint: line:\n{rendered_pre}"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn doctor_report_render_summary_alignment_bullets_and_wrapping() {
    use crate::doctor::{CheckStatus, DoctorCheck, DoctorReport};

    let report = DoctorReport {
        checks: vec![
            DoctorCheck {
                name: "client_state".to_owned(),
                status: CheckStatus::Pass,
                detail: "2 pen(s) healthy".to_owned(),
                remediation: None,
            },
            DoctorCheck {
                name: "share_certs".to_owned(),
                status: CheckStatus::Warn,
                detail: "share certificate attention needed: photos--myfarm.p.hogpen.network: rate_limited; docs--myfarm.p.hogpen.network: minting".to_owned(),
                remediation: Some(
                    "Check `hogman share list` and inspect local `hogman-hostd` logs to verify ACME issuance progress and retry timing."
                        .to_owned(),
                ),
            },
            DoctorCheck {
                name: "relay_preflight(https://relay.example)".to_owned(),
                status: CheckStatus::Fail,
                detail: "connection refused".to_owned(),
                remediation: Some("Verify outbound TCP/443 connectivity.".to_owned()),
            },
        ],
    };

    let plain = report.render_plain();
    assert!(!plain.contains('\x1b'));
    assert!(plain.starts_with("Hogman Doctor — 1 passed, 1 warning, 1 failed\n\n"));
    assert!(plain.contains("[OK]   client_state: 2 pen(s) healthy\n"));
    assert!(plain.contains("[WARN] share_certs: share certificate attention needed:\n"));
    assert!(plain.contains("       - photos--myfarm.p.hogpen.network: rate_limited\n"));
    assert!(plain.contains("       - docs--myfarm.p.hogpen.network: minting\n"));
    assert!(plain.contains("       fix: "));
    assert!(
        plain.contains("\n\n[FAIL] relay_preflight(https://relay.example): connection refused\n"),
        "expected blank line after [WARN] block:\n{plain}"
    );

    let colored = report.render_with_color(true);
    assert!(colored.contains("\x1b[32m[OK]\x1b[0m  "));
    assert!(colored.contains("\x1b[33m[WARN]\x1b[0m"));
    assert!(colored.contains("\x1b[31m[FAIL]\x1b[0m"));
}

#[test]
fn cli_share_name_validation_emits_plain_english_hints_for_paths_and_reserved_names() {
    super::share::validate_cli_share_name("photos").unwrap();
    super::share::validate_cli_share_name("my-app-1").unwrap();

    // Slash / path-like first arg explains `<name> <target>` order and `--pen`.
    for bad_path in ["mypen/docs", "uqz9cy4k/shared", "/tmp/site", "./docs", "~/photos"] {
        let err = super::share::validate_cli_share_name(bad_path)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("hogman share <name> /path/to/folder")
                && err.contains("hint: use --pen <pen> instead of <pen>/<name>"),
            "expected folder order + exact --pen hint for {bad_path:?}, got: {err}"
        );
        assert!(
            !err.contains("^[a-z0-9]"),
            "error for {bad_path:?} must not expose raw regex: {err}"
        );
    }

    // Reserved names explain the reserved list cleanly.
    for reserved in ["admin", "home", "nsfiles"] {
        let err = super::share::validate_cli_share_name(reserved)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("reserved") && err.contains("starting with 'ns'"),
            "expected reserved-name hint for {reserved:?}, got: {err}"
        );
    }

    // Generic invalid slugs explain length/charset rules without raw regex.
    for bad_slug in ["ab", "My_App", "foo--bar", "-bad"] {
        let err = super::share::validate_cli_share_name(bad_slug)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("3-20 lowercase letters, digits, or single hyphens")
                && !err.contains("^[a-z0-9]"),
            "expected plain-English rule hint for {bad_slug:?}, got: {err}"
        );
    }
}

#[test]
fn share_list_line_shortens_64hex_host_pubkey() {
    use hogman_dag::HostShareKind;

    let full_pk = format!("a1b2c3d4{}", "ef".repeat(28));
    let line = super::share::format_share_list_line(
        "photos--myfarm",
        "https://photos--myfarm.p.hogpen.network/",
        &full_pk,
        HostShareKind::Web,
        true,
        None,
        1_750_000_000,
        "Family Photos",
    );
    assert!(line.contains("host=A1B2-C3D4"), "line={line}");
    assert!(!line.contains(&full_pk), "must not show raw 64-hex: {line}");
}

#[tokio::test]
async fn fetch_live_daemon_proxy_ports_maps_native_host_errors_cleanly() {
    use crate::native_host::{DaemonSnapshotSource, NativeHostError, SnapshotFuture};

    #[derive(Debug)]
    struct ErrSource(fn() -> NativeHostError);

    impl DaemonSnapshotSource for ErrSource {
        fn fetch_snapshot(&self) -> SnapshotFuture<'_> {
            let err = (self.0)();
            Box::pin(async move { Err(err) })
        }
    }

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("hm-cli-ipc-err-{}", hex::encode(rnd)));
    let store = ClientStore::open(dir.clone()).unwrap();

    let timed_out = super::runtime::fetch_live_daemon_proxy_ports(
        &store,
        &ErrSource(|| {
            NativeHostError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "inner timeout",
            ))
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(timed_out, "timed out");

    let refused = super::runtime::fetch_live_daemon_proxy_ports(
        &store,
        &ErrSource(|| {
            NativeHostError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "refused",
            ))
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(refused, "connection refused (stale socket)");

    let insecure = super::runtime::fetch_live_daemon_proxy_ports(
        &store,
        &ErrSource(|| NativeHostError::InsecureDaemonSocket("socket mode 0666".to_owned())),
    )
    .await
    .unwrap_err();
    assert_eq!(insecure, "socket mode 0666");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn status_render_aligns_rows_dims_metadata_formats_delete_time_and_wraps_notices() {
    let report = StatusReport {
        client_channel: None,
        default_pen: Some("myfarm".to_owned()),
        state_dir: "/tmp/hogman-test".to_owned(),
        hot_key_backend: crate::state::hot_key_backend_name().to_owned(),
        daemon_socket_ready: true,
        daemon_socket_error: None,
        api_socket_ready: false,
        dial_socket_ready: false,
        pens: vec![PenStatusView {
            pen_slug: "myfarm".to_owned(),
            pen_apex: "p.hogpen.network".to_owned(),
            group_id: "11".repeat(32),
            this_peer_id: "aa".repeat(32),
            status: "pending delete".to_owned(),
            delete_seq: Some(7),
            delete_at_unix: Some(1_750_000_000),
            is_owner: true,
            owner_key_custody: None,
            owner_handle: Some("alice".to_owned()),
            owner_peer_id: Some("aa".repeat(32)),
            head_seq: 7,
            owner_epoch: 1,
            gmk_epoch: 2,
            dir_seq: 3,
            directory_etag: "1:2:3".to_owned(),
            member_ids_active: false,
            handles_exhausted: false,
            handles_exhausted_at_unix: None,
            members_can_host: true,
            retired_handles: Vec::new(),
            members: vec![
                MemberStatusView {
                    handle: "alice".to_owned(),
                    member_id: None,
                    devices: vec![DeviceStatusView {
                        device_name: "laptop".to_owned(),
                        fingerprint: "AAAA-BBBB".to_owned(),
                        peer_id: "aa".repeat(32),
                        role: "personal",
                        is_host: false,
                        is_this_device: true,
                        share_count: None,
                        stream_service_count: None,
                    }],
                },
                MemberStatusView {
                    handle: "bob".to_owned(),
                    member_id: None,
                    devices: vec![
                        DeviceStatusView {
                            device_name: "home-server".to_owned(),
                            fingerprint: "CCCC-DDDD".to_owned(),
                            peer_id: "cc".repeat(32),
                            role: "SERVER",
                            is_host: true,
                            is_this_device: false,
                            share_count: Some(1),
                            stream_service_count: None,
                        },
                        DeviceStatusView {
                            device_name: "nas".to_owned(),
                            fingerprint: "EEEE-FFFF".to_owned(),
                            peer_id: "ee".repeat(32),
                            role: "SERVER",
                            is_host: true,
                            is_this_device: false,
                            share_count: Some(3),
                            stream_service_count: None,
                        },
                    ],
                },
            ],
            shares: Vec::new(),
            stream_service_count: None,
            pending_notices: vec![PendingNoticeStatusView {
                kind: "new_member_device",
                handle: Some("alice".to_owned()),
                device_name: Some("phone".to_owned()),
                short_fingerprint: Some("1111-2222".to_owned()),
                overflow_count: None,
            }],
            orphaned_share_slugs: Vec::new(),
            self_revokes_since_gmk_rotation: 2,
            staged_recovery_keys: Vec::new(),
            cert_grant_status: None,
            errors: Vec::new(),
            warnings: Vec::new(),
        }],
    };

    let plain = render_status_plain(&report);
    assert!(!plain.contains('\x1b'));
    assert!(plain.contains("  Owner: @alice\n"), "plain=\n{plain}");
    assert!(plain.contains("2025-06-15 15:06 UTC"), "plain=\n{plain}");
    assert!(!plain.contains("unix 1750000000"), "plain=\n{plain}");
    assert!(plain.contains("1 share"), "plain=\n{plain}");
    assert!(plain.contains("3 shares"), "plain=\n{plain}");
    assert!(plain.contains("← this device"), "plain=\n{plain}");
    assert!(
        plain.contains("self-revocation since the last GMK rotation"),
        "plain=\n{plain}"
    );
    for line in plain.lines() {
        assert!(
            line.chars().count() <= 80,
            "line exceeded expected wrap width: {line:?}"
        );
    }

    let colored = super::status::render_status_with_color(&report, true);
    assert!(colored.contains("\x1b[2m  seq=7, owner_epoch=1, gmk_epoch=2\x1b[0m"));
}

#[test]
fn inbox_display_groups_sections_uses_human_dates_and_hides_dm_msg_id() {
    use crate::state::{AgentResultMeta, InboxEntry, InboxKind, SealedSecretIndexEntry};

    let dm_id = "01".repeat(16);
    let sec_id = "aa".repeat(16);
    let ar_id = "bb".repeat(16);
    let rendered = super::pobox::format_inbox_display(
        "myfarm",
        &[InboxEntry {
            kind: InboxKind::DirectText,
            sender_pubkey_hex: "cc".repeat(32),
            msg_id_hex: dm_id.clone(),
            sent_at_unix: 1_750_000_000,
            received_at_unix: 1_750_000_001,
            shout_seq: None,
            body_text: "hello there".to_owned(),
        }],
        &[SealedSecretIndexEntry {
            sender_pubkey_hex: "cc".repeat(32),
            msg_id_hex: sec_id.clone(),
            expires_at_unix: 1_750_604_800,
        }],
        &[AgentResultMeta {
            sender_pubkey_hex: "cc".repeat(32),
            msg_id_hex: ar_id.clone(),
            sent_at_unix: 1_750_000_010,
            received_at_unix: 1_750_000_011,
            expires_at_unix: 1_750_604_811,
            byte_len: 512,
            app: None,
            content_type: None,
        }],
        None,
    );

    assert!(rendered.starts_with("Inbox — myfarm\n"));
    assert!(rendered.contains("\n\nSealed secrets:\n"));
    assert!(rendered.contains("\n\nAgent results:\n"));
    assert!(rendered.contains("2025-06-15 15:06 UTC"));
    assert!(rendered.contains("2025-06-22 15:06 UTC"));
    assert!(!rendered.contains("ts=1750000000"));
    assert!(!rendered.contains("expires 1750604800"));
    assert!(
        !rendered.contains(&dm_id),
        "normal text DM line must not include raw 32-hex msg_id:\n{rendered}"
    );
    assert!(
        rendered.contains(&format!(
            "\n    hogman inbox read-secret {sec_id} --out <path>"
        )),
        "read-secret command must be on its own indented line:\n{rendered}"
    );
    assert!(rendered.contains(&format!("[agent result {ar_id}")));
}

#[test]
fn share_assign_cli_parses_all_flags_and_omitted_pen() {
    let cli = Cli::try_parse_from([
        "hogman",
        "share",
        "assign",
        "plex",
        "--device",
        "nas-2",
        "--pen",
        "myfarm",
        "--display-name",
        "Plex Media",
        "--offline",
    ])
    .expect("share assign parses with all flags");
    match cli.command {
        Commands::Share(ShareArgs {
            action:
                Some(ShareCommand::Assign {
                    slug,
                    device,
                    pen,
                    display_name,
                    offline,
                }),
            ..
        }) => {
            assert_eq!(slug, "plex");
            assert_eq!(device, "nas-2");
            assert_eq!(pen.as_deref(), Some("myfarm"));
            assert_eq!(display_name.as_deref(), Some("Plex Media"));
            assert!(offline);
        }
        other => panic!("unexpected parsed command: {other:?}"),
    }

    let cli_min = Cli::try_parse_from(["hogman", "share", "assign", "wiki", "--device", "alice"])
        .expect("share assign parses without --pen");
    match cli_min.command {
        Commands::Share(ShareArgs {
            action:
                Some(ShareCommand::Assign {
                    slug,
                    device,
                    pen,
                    display_name,
                    offline,
                }),
            ..
        }) => {
            assert_eq!(slug, "wiki");
            assert_eq!(device, "alice");
            assert_eq!(pen, None);
            assert_eq!(display_name, None);
            assert!(!offline);
        }
        other => panic!("unexpected parsed command: {other:?}"),
    }
}

#[test]
fn status_and_share_list_surface_orphaned_share_slugs_with_assign_hint() {
    let report = StatusReport {
        client_channel: None,
        default_pen: Some("myfarm".to_owned()),
        state_dir: "/tmp/hogman-test".to_owned(),
        hot_key_backend: crate::state::hot_key_backend_name().to_owned(),
        daemon_socket_ready: true,
        daemon_socket_error: None,
        api_socket_ready: false,
        dial_socket_ready: false,
        pens: vec![PenStatusView {
            pen_slug: "myfarm".to_owned(),
            pen_apex: "p.hogpen.network".to_owned(),
            group_id: "22".repeat(32),
            this_peer_id: "bb".repeat(32),
            status: "active".to_owned(),
            delete_seq: None,
            delete_at_unix: None,
            is_owner: true,
            owner_key_custody: None,
            owner_handle: Some("alice".to_owned()),
            owner_peer_id: Some("bb".repeat(32)),
            head_seq: 4,
            owner_epoch: 1,
            gmk_epoch: 2,
            dir_seq: 1,
            directory_etag: "1:2:1".to_owned(),
            member_ids_active: false,
            handles_exhausted: false,
            handles_exhausted_at_unix: None,
            members_can_host: true,
            retired_handles: Vec::new(),
            members: Vec::new(),
            shares: Vec::new(),
            stream_service_count: None,
            pending_notices: Vec::new(),
            orphaned_share_slugs: vec!["plex".to_owned(), "wiki".to_owned()],
            self_revokes_since_gmk_rotation: 0,
            staged_recovery_keys: Vec::new(),
            cert_grant_status: None,
            errors: Vec::new(),
            warnings: Vec::new(),
        }],
    };
    let plain = render_status_plain(&report);
    assert!(plain.contains("! Orphaned shares:"), "plain=\n{plain}");
    assert!(plain.contains("plex, wiki"), "plain=\n{plain}");
    assert!(
        plain.contains("\n    hogman share assign plex --device <host> --pen myfarm\n"),
        "plain=\n{plain}"
    );
    assert!(
        plain.contains("\n    hogman share assign wiki --device <host> --pen myfarm\n"),
        "plain=\n{plain}"
    );
    let json_val = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json_val["pens"][0]["orphaned_share_slugs"],
        serde_json::json!(["plex", "wiki"])
    );

    let line = super::share::format_orphaned_share_line("plex", "myfarm", "p.hogpen.network");
    assert!(line.contains("plex--myfarm"), "line={line}");
    assert!(
        line.contains("[orphaned: pinned host inactive]"),
        "line={line}"
    );
    assert!(
        line.contains("hogman share assign plex --device <host> --pen myfarm"),
        "line={line}"
    );
}

#[test]
fn step2a_knock_no_wait_visible_and_proxy_url_and_share_identity_headers_cli() {
    use clap::CommandFactory;

    let mut root = Cli::command();

    // 1. `hogman knock --no-wait` is visible in `hogman knock --help`.
    let knock_help = root
        .find_subcommand_mut("knock")
        .unwrap()
        .render_help()
        .to_string();
    assert!(
        knock_help.contains("--no-wait"),
        "knock --help must expose --no-wait:\n{knock_help}"
    );

    // 2. `hogman proxy-url` parses default, `--pen`, `--all --json`, and rejects `--pen` + `--all`.
    match Cli::try_parse_from(["hogman", "proxy-url"])
        .unwrap()
        .command
    {
        Commands::ProxyUrl { pen, all } => {
            assert_eq!(pen, None);
            assert!(!all);
        }
        other => panic!("unexpected: {other:?}"),
    }
    let parsed_all = Cli::try_parse_from(["hogman", "proxy-url", "--all", "--json"]).unwrap();
    assert!(parsed_all.json);
    match parsed_all.command {
        Commands::ProxyUrl { pen, all } => {
            assert_eq!(pen, None);
            assert!(all);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(Cli::try_parse_from(["hogman", "proxy-url", "--pen", "farm", "--all"]).is_err());

    // 3. Removed `--identity-headers` and `--allow-lan-identity-headers` CLI flags fail clap parse
    //    (configured strictly via `hogman.toml` + `hogman apply`).
    assert!(
        Cli::try_parse_from([
            "hogman",
            "share",
            "app",
            "http://127.0.0.1:8000",
            "--identity-headers",
        ])
        .is_err(),
        "removed --identity-headers flag must fail clap parse"
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "share",
            "app",
            "http://192.168.1.10:8000",
            "--allow-lan-identity-headers",
        ])
        .is_err(),
        "removed --allow-lan-identity-headers flag must fail clap parse"
    );

    // 4. `validate_identity_headers_for_web_url` enforces fail-closed rules for
    //    allow_lan_identity_headers without identity_headers, LAN without opt-in,
    //    and succeeds on 127.0.0.1 / localhost / [::1] / LAN with opt-in.
    assert!(
        crate::ops::validate_identity_headers_for_web_url(
            &url::Url::parse("http://127.0.0.1:8000").unwrap(),
            false,
            true,
        )
        .is_err(),
        "allow_lan_identity_headers without identity_headers must fail closed"
    );
    for lan_target in ["http://192.168.1.50:8000", "https://10.0.0.5:8443"] {
        let parsed = url::Url::parse(lan_target).unwrap();
        assert!(
            crate::ops::validate_identity_headers_for_web_url(&parsed, true, false).is_err(),
            "LAN target {lan_target} with identity_headers and no allow_lan_identity_headers must fail closed"
        );
        crate::ops::validate_identity_headers_for_web_url(&parsed, true, true).unwrap();
    }
    for loopback_target in [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://[::1]:8000",
    ] {
        let parsed = url::Url::parse(loopback_target).unwrap();
        crate::ops::validate_identity_headers_for_web_url(&parsed, true, false).unwrap();
    }

    // 5. UDS (`unix://` URL and `UpstreamTarget::UnixSocket`) succeeds with identity_headers
    //    without requiring allow_lan_identity_headers; Folder and Game targets fail closed!
    let unix_url = url::Url::parse("unix:///run/hogman-app/app.sock").unwrap();
    crate::ops::validate_identity_headers_for_web_url(&unix_url, true, false).unwrap();
    let uds_target = hogman_hostd::config::UpstreamTarget::UnixSocket {
        path: std::path::PathBuf::from("/run/hogman-app/app.sock"),
        upstream_host: None,
        access_mode: Default::default(),
        peer_cred_policy: Default::default(),
    };
    crate::ops::validate_identity_headers_for_upstream(&uds_target, true, false).unwrap();
    let folder_target = hogman_hostd::config::UpstreamTarget::StaticFolder {
        root_dir: std::path::PathBuf::from("/srv/files"),
        allow_directory_listing: true,
        download_only: false,
        trusted_site: false,
    };
    assert!(
        crate::ops::validate_identity_headers_for_upstream(&folder_target, true, false).is_err()
    );
    let game_target = hogman_hostd::config::UpstreamTarget::Game {
        protocol: hogman_hostd::config::GameProtocol::Udp,
        target: "127.0.0.1:25565".parse().unwrap(),
    };
    assert!(crate::ops::validate_identity_headers_for_upstream(&game_target, true, false).is_err());
}

#[tokio::test]
async fn step2a_publish_host_share_persists_identity_headers_and_rejects_lan_without_flag() {
    use crate::ops::{
        PublishHostShareRequest, PublishShareTarget, load_local_shares_file_optional,
        parse_pen_target, publish_host_share,
    };
    use crate::state::{ClientStore, open_device_keychains};

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let state_dir = std::env::temp_dir().join(format!("hm-share-idhdr-{}", hex::encode(rnd)));

    // Initialize an offline host pen (founding device defaults to is_host=true).
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "init",
            "--offline",
            "--pen",
            "idpen",
            "--handle",
            "alice",
            "--device-name",
            "alice-host",
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .unwrap();

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();

    // 1. LAN target with identity_headers=true and allow_lan_identity_headers=false MUST fail closed!
    let lan_err = publish_host_share(
        &mut store,
        &keychain,
        PublishHostShareRequest {
            pen_target: parse_pen_target("idpen").unwrap(),
            slug: "lanfail".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://192.168.1.50:8000".to_owned(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: true,
                allow_lan_identity_headers: false,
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
    .await
    .expect_err("LAN share with identity_headers without allow_lan_identity_headers must fail");
    assert!(lan_err.to_string().contains("allow_lan_identity_headers"));

    // 2. Loopback target with identity_headers=true persists IdentityHeaderConfig { enabled: true }!
    let loop_out = publish_host_share(
        &mut store,
        &keychain,
        PublishHostShareRequest {
            pen_target: parse_pen_target("idpen").unwrap(),
            slug: "hello".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8000".to_owned(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: true,
                allow_lan_identity_headers: false,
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
    .await
    .unwrap();

    // 3. LAN target with allow_lan_identity_headers=true ALSO succeeds and persists enabled=true!
    let _lan_ok = publish_host_share(
        &mut store,
        &keychain,
        PublishHostShareRequest {
            pen_target: parse_pen_target("idpen").unwrap(),
            slug: "lanok".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://192.168.1.50:8000".to_owned(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: true,
                allow_lan_identity_headers: true,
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
    .await
    .unwrap();

    let shares_file = load_local_shares_file_optional(&loop_out.shares_file)
        .unwrap()
        .expect("shares.json must exist");
    let hello_spec = shares_file
        .shares
        .iter()
        .find(|s| s.slug == "hello")
        .expect("hello share must exist");
    assert!(hello_spec.identity_headers.enabled);
    let lan_spec = shares_file
        .shares
        .iter()
        .find(|s| s.slug == "lanok")
        .expect("lanok share must exist");
    assert!(lan_spec.identity_headers.enabled);

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn run001_listen_dial_dev_flags_visible_and_inbox_standalone_hidden_in_help() {
    use clap::CommandFactory;

    let mut root = Cli::command();

    // PR 3: `share`, `listen`, and `dial` stay strictly within <= 3 visible flags, expose
    // `listen list` / `dial list`, omit all removed flags from `--help`, and display the
    // 1-line `after_help` discoverability pointer to `hogman.toml + hogman apply`.
    let share_help = root
        .find_subcommand_mut("share")
        .unwrap()
        .render_help()
        .to_string();
    for kept_flag in ["--pen", "--game", "--direct-only"] {
        assert!(
            share_help.contains(kept_flag),
            "share --help must expose {kept_flag}:\n{share_help}"
        );
    }
    for removed_flag in [
        "--download-only",
        "--identity-headers",
        "--allow-lan-identity-headers",
        "--trusted-site",
        "--default-port",
        "--display-name",
        "--shares-file",
        "--pid-file",
    ] {
        assert!(
            !share_help.contains(removed_flag),
            "share --help must NOT expose removed flag {removed_flag}:\n{share_help}"
        );
    }
    assert!(
        share_help.contains("For persistent config and advanced options (download-only, identity headers, trusted sites, policies), use hogman.toml + hogman apply"),
        "share --help missing after_help hogman.toml pointer:\n{share_help}"
    );

    let listen_help = root
        .find_subcommand_mut("listen")
        .unwrap()
        .render_help()
        .to_string();
    for kept_item in ["--pen", "--allow-peer", "  list"] {
        assert!(
            listen_help.contains(kept_item),
            "listen --help must expose {kept_item}:\n{listen_help}"
        );
    }
    for removed_flag in [
        "--max-streams-per-peer",
        "--max-concurrent-streams",
        "--max-body-bytes",
        "--allow-loopback-identity-headers",
        "--allow-sensitive-port",
        "--allow-relay",
        "--http-identity",
        "--response-header-timeout",
        "--log-requests",
        "--list",
        "--persist",
        "--remove",
    ] {
        assert!(
            !listen_help.contains(removed_flag),
            "listen --help must NOT expose removed flag {removed_flag}:\n{listen_help}"
        );
    }
    assert!(
        listen_help.contains("is_host=true"),
        "listen --help must explain is_host=true hosting requirement:\n{listen_help}"
    );
    assert!(
        listen_help.contains("For persistent listeners and advanced options (HTTP identity, relay fallback, sensitive ports, limits), use hogman.toml + hogman apply"),
        "listen --help missing after_help hogman.toml pointer:\n{listen_help}"
    );

    let dial_help = root
        .find_subcommand_mut("dial")
        .unwrap()
        .render_help()
        .to_string();
    for kept_item in ["--pen", "--peer", "--bind", "  list"] {
        assert!(
            dial_help.contains(kept_item),
            "dial --help must expose {kept_item}:\n{dial_help}"
        );
    }
    for removed_flag in [
        "--http",
        "--allow-relay",
        "--list",
        "--persist",
        "--remove",
        "--name",
    ] {
        assert!(
            !dial_help.contains(removed_flag),
            "dial --help must NOT expose removed flag {removed_flag}:\n{dial_help}"
        );
    }
    assert!(
        dial_help.contains("is_host=true"),
        "dial --help must explain remote is_host=true requirement:\n{dial_help}"
    );
    assert!(
        dial_help.contains("For persistent dials and advanced options (HTTP mode, relay fallback), use hogman.toml + hogman apply"),
        "dial --help missing after_help hogman.toml pointer:\n{dial_help}"
    );

    // FRIC-017: `msg --content-type` is visible with MIME `<type>/<subtype>` help text.
    let msg_help = root
        .find_subcommand_mut("msg")
        .unwrap()
        .render_help()
        .to_string();
    assert!(
        msg_help.contains("--content-type"),
        "msg --help must expose --content-type:\n{msg_help}"
    );
    assert!(
        msg_help.contains("<type>/<subtype>") && msg_help.contains("application/json"),
        "msg --help --content-type must document MIME <type>/<subtype> and default application/json:\n{msg_help}"
    );

    // `inbox --standalone` stays intentionally hidden; `inbox read-result` is visible;
    // FRIC-013: `--since` documents both `--watch` and `--shouts`.
    let inbox_help = root
        .find_subcommand_mut("inbox")
        .unwrap()
        .render_help()
        .to_string();
    assert!(
        !inbox_help.contains("--standalone"),
        "inbox --help must keep --standalone hidden:\n{inbox_help}"
    );
    assert!(
        inbox_help.contains("read-result"),
        "inbox --help must expose read-result subcommand:\n{inbox_help}"
    );
    assert!(
        inbox_help.contains("both `--watch` and `--shouts`"),
        "inbox --help --since must mention both --watch and --shouts:\n{inbox_help}"
    );
}

#[test]
fn status_plain_displays_sanitized_owner_handle_without_leaking_peer_ids() {
    let owner_peer = "aa".repeat(32);
    let group_id = "11".repeat(32);
    let report = StatusReport {
        client_channel: None,
        default_pen: Some("dev-lab".to_owned()),
        state_dir: "/tmp/hogman-test".to_owned(),
        hot_key_backend: crate::state::hot_key_backend_name().to_owned(),
        daemon_socket_ready: true,
        daemon_socket_error: None,
        api_socket_ready: false,
        dial_socket_ready: false,
        pens: vec![
            PenStatusView {
                pen_slug: "dev-lab".to_owned(),
                pen_apex: "p.hogpen.network".to_owned(),
                group_id: group_id.clone(),
                this_peer_id: "bb".repeat(32),
                status: "active".to_owned(),
                delete_seq: None,
                delete_at_unix: None,
                is_owner: false,
                owner_key_custody: None,
                owner_handle: Some("al\x1b[31mi\u{202E}ce".to_owned()),
                owner_peer_id: Some(owner_peer.clone()),
                head_seq: 3,
                owner_epoch: 1,
                gmk_epoch: 1,
                dir_seq: 2,
                directory_etag: "1:1:2".to_owned(),
                member_ids_active: false,
                handles_exhausted: false,
                handles_exhausted_at_unix: None,
                members_can_host: true,
                retired_handles: Vec::new(),
                members: Vec::new(),
                shares: Vec::new(),
                stream_service_count: None,
                pending_notices: Vec::new(),
                orphaned_share_slugs: Vec::new(),
                self_revokes_since_gmk_rotation: 0,
                staged_recovery_keys: Vec::new(),
                cert_grant_status: None,
                errors: Vec::new(),
                warnings: Vec::new(),
            },
            PenStatusView {
                pen_slug: "unknown-owner".to_owned(),
                pen_apex: "p.hogpen.network".to_owned(),
                group_id: "22".repeat(32),
                this_peer_id: "cc".repeat(32),
                status: "active".to_owned(),
                delete_seq: None,
                delete_at_unix: None,
                is_owner: false,
                owner_key_custody: None,
                owner_handle: None,
                owner_peer_id: None,
                head_seq: 1,
                owner_epoch: 2,
                gmk_epoch: 1,
                dir_seq: 1,
                directory_etag: "2:1:1".to_owned(),
                member_ids_active: false,
                handles_exhausted: false,
                handles_exhausted_at_unix: None,
                members_can_host: true,
                retired_handles: Vec::new(),
                members: Vec::new(),
                shares: Vec::new(),
                stream_service_count: None,
                pending_notices: Vec::new(),
                orphaned_share_slugs: Vec::new(),
                self_revokes_since_gmk_rotation: 0,
                staged_recovery_keys: Vec::new(),
                cert_grant_status: None,
                errors: Vec::new(),
                warnings: Vec::new(),
            },
        ],
    };

    let plain = render_status_plain(&report);
    assert!(
        plain.contains("  Owner: @al\\u{1b}[31mi\\u{202e}ce\n"),
        "plain status must display sanitized Owner: @<handle>:\n{plain}"
    );
    assert!(
        !plain.contains('\x1b') && !plain.contains('\u{202E}'),
        "plain status must never emit raw ANSI/BiDi sequences:\n{plain}"
    );
    assert!(
        !plain.contains(&owner_peer) && !plain.contains(&group_id),
        "plain status must keep fingerprint-only output without full 64-hex IDs:\n{plain}"
    );
    assert_eq!(
        plain.matches("  Owner: @").count(),
        1,
        "pens with unknown owner_handle must omit Owner line:\n{plain}"
    );
}

#[tokio::test]
async fn i160_cli_hostd_publish_shares_invocation_and_secret_free_output() {
    use crate::mock_registry::MockRegistry;
    use crate::ops::{
        PublishHostdSharesRequest, load_master_seed_readonly, load_verified_pen_gmk,
        publish_hostd_shares,
    };
    use crate::state::open_device_keychains;

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-cli-i160-pub-{}", hex::encode(rnd)));
    let state_dir = work.join("state");
    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    // 1. Initialize pen online via CLI (founding device defaults to is_host=true).
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "init",
            "--pen",
            "opspen",
            "--handle",
            "alice",
            "--device-name",
            "ops-box",
            "--registry",
            reg_url.as_str(),
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect("cli init");

    // 2. Generate 0600 hostd.json and hostd.key via `hogman hostd init-config`.
    let cfg_path = state_dir.join("hostd.json");
    let key_path = state_dir.join("hostd.key");
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "hostd",
            "init-config",
            "--pen",
            "opspen",
            "--out",
            cfg_path.to_str().unwrap(),
            "--key-out",
            key_path.to_str().unwrap(),
            "--no-acme",
        ])
        .unwrap(),
    )
    .await
    .expect("cli hostd init-config");

    // Patch hostd.json with a sealed UnixSocket share.
    let sock_path = "/run/hogman-in/fleet-secret-sock.sock";
    let mut hostd_cfg = hogman_hostd::config::HostdConfig::load_from_file(&cfg_path).unwrap();
    let host_sk_hex = hex::encode(hostd_cfg.secret_key_bytes().unwrap());
    hostd_cfg.sealed_sidecar = true;
    hostd_cfg.shares.push(hogman_hostd::config::ShareConfig {
        fqdn: format!("fleet--opspen.{}", hostd_cfg.pen_apex),
        scope: hogman_hostd::config::ShareScope::RootPen,
        target: hogman_hostd::config::UpstreamTarget::UnixSocket {
            path: std::path::PathBuf::from(sock_path),
            upstream_host: None,
            access_mode: hogman_hostd::sidecar::UnixSocketAccessMode::SharedGid { gid: 999 },
            peer_cred_policy: hogman_hostd::sidecar::UnixPeerCredPolicy::shared_gid(
                Some(hogman_hostd::sidecar::SIDECAR_UID),
                999,
            ),
        },
        identity_headers: Default::default(),
        set_cookie_guard: Default::default(),
        direct_only: false,
        forwarded_headers: true,
    });
    hostd_cfg.save_to_file(&cfg_path).unwrap();
    let cfg_bytes_before = std::fs::read(&cfg_path).unwrap();

    // 3. Run `hogman --state-dir ... --allow-insecure-http --json hostd publish-shares --config ...`!
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "--json",
            "hostd",
            "publish-shares",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .unwrap(),
    )
    .await
    .expect("cli hostd publish-shares --json must succeed");

    // Verify hostd.json was not modified and state advanced to shares_seq = 1.
    assert_eq!(std::fs::read(&cfg_path).unwrap(), cfg_bytes_before);
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let kc = open_device_keychains(&state_dir).unwrap();
    let rec = store.find_by_slug("opspen").unwrap().clone();
    assert_eq!(rec.local_host_shares_seq, 1);
    assert_eq!(registry.count_host_shares(rec.group_id), 1);

    // 4. Verify rendered CLI output (--json, plain, --verbose) for both changed and unchanged
    //    contains ONLY expected metadata and NEVER any secret key, master seed, GMK, or socket path.
    let state = store.load_pen_authority_log(&rec.group_id).unwrap().unwrap();
    let gmk = load_verified_pen_gmk(&kc, &state).unwrap();
    let master_seed = load_master_seed_readonly(&kc).unwrap();
    let gmk_hex = hex::encode(gmk.as_bytes());
    let master_seed_hex = hex::encode(master_seed);

    let unchanged_out = publish_hostd_shares(
        &mut store,
        &kc,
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
    .unwrap();
    assert!(!unchanged_out.changed);
    assert_eq!(unchanged_out.shares_seq, 1);

    let mut changed_out = unchanged_out.clone();
    changed_out.changed = true;

    let expected_fqdn = format!("fleet--opspen.{}", rec.pen_apex);
    let short_host = style::short_hex_fingerprint(&rec.device_pubkey.to_hex());

    for (label, out_val) in [("changed", &changed_out), ("unchanged", &unchanged_out)] {
        let json_rendered =
            share::format_publish_hostd_shares_output(out_val, true, false).unwrap();
        let plain_rendered =
            share::format_publish_hostd_shares_output(out_val, false, false).unwrap();
        let verbose_rendered =
            share::format_publish_hostd_shares_output(out_val, false, true).unwrap();

        let parsed_json: serde_json::Value = serde_json::from_str(&json_rendered).unwrap();
        assert_eq!(parsed_json["changed"], out_val.changed);
        assert_eq!(parsed_json["gmk_epoch"], out_val.gmk_epoch);
        assert_eq!(parsed_json["shares_seq"], out_val.shares_seq);
        assert_eq!(parsed_json["host_pubkey"], rec.device_pubkey.to_hex());
        assert_eq!(parsed_json["shares"][0]["fqdn"], expected_fqdn);
        assert_eq!(parsed_json["shares"][0]["kind"], "web");

        assert!(
            plain_rendered.contains(&expected_fqdn)
                && plain_rendered.contains("[web]")
                && plain_rendered.contains(&short_host)
                && plain_rendered.contains("gmk_epoch=1")
                && plain_rendered.contains("shares_seq=1"),
            "plain ({label}) missing expected metadata:\n{plain_rendered}"
        );
        if out_val.changed {
            assert!(plain_rendered.contains("Published"));
        } else {
            assert!(plain_rendered.contains("unchanged"));
        }

        for (mode, rendered) in [
            ("json", &json_rendered),
            ("plain", &plain_rendered),
            ("verbose", &verbose_rendered),
        ] {
            for (secret_name, secret_val) in [
                ("host_secret_key_hex", host_sk_hex.as_str()),
                ("master_seed_hex", master_seed_hex.as_str()),
                ("gmk_hex", gmk_hex.as_str()),
                ("unix_socket_path", sock_path),
            ] {
                assert!(
                    !rendered
                        .to_ascii_lowercase()
                        .contains(&secret_val.to_ascii_lowercase()),
                    "{mode} ({label}) output MUST NEVER contain {secret_name}:\n{rendered}"
                );
            }
        }
    }

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn clap_parses_events_subcommand_and_exposes_visible_help() {
    use clap::CommandFactory;

    let mut root = Cli::command();
    let root_help = root.render_help().to_string();
    assert!(
        root_help.contains("  events"),
        "events must be a visible top-level subcommand in root --help:\n{root_help}"
    );
    let events_help = root
        .find_subcommand_mut("events")
        .expect("events subcommand must exist")
        .render_help()
        .to_string();
    assert!(
        events_help.contains("--pen"),
        "events --help must expose --pen:\n{events_help}"
    );
    assert!(
        events_help.contains("api.sock"),
        "events --help must document streaming without enabling api.sock:\n{events_help}"
    );

    let bare = Cli::try_parse_from(["hogman", "events"]).expect("parse `hogman events`");
    assert!(!bare.json);
    match bare.command {
        Commands::Events { pen } => assert_eq!(pen, None),
        other => panic!("unexpected command: {other:?}"),
    }

    let json_only =
        Cli::try_parse_from(["hogman", "events", "--json"]).expect("parse `hogman events --json`");
    assert!(json_only.json);
    match json_only.command {
        Commands::Events { pen } => assert_eq!(pen, None),
        other => panic!("unexpected command: {other:?}"),
    }

    let scoped = Cli::try_parse_from(["hogman", "events", "--pen", "demo", "--json"])
        .expect("parse `hogman events --pen demo --json`");
    assert!(scoped.json);
    match scoped.command {
        Commands::Events { pen } => assert_eq!(pen.as_deref(), Some("demo")),
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn share_relative_folder_resolution_symlinks_traversal_and_missing_hints() {
    use crate::ops::PublishShareTarget;

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let tmp = std::env::temp_dir().join(format!("hm-share-rel-{}", hex::encode(rnd)));
    let myfolder = tmp.join("myfolder");
    let nested = tmp.join("sub").join("nested");
    std::fs::create_dir_all(&myfolder).unwrap();
    std::fs::create_dir_all(&nested).unwrap();

    // 1. Relative folder paths (`./myfolder`, `myfolder`, `.`, `./sub/./nested`) resolve lexically
    //    to clean absolute PathBufs without calling canonicalize and pass `validate_folder_target` on Unix.
    let cases = [
        ("./myfolder", myfolder.clone()),
        ("myfolder", myfolder.clone()),
        (".", tmp.clone()),
        ("./sub/./nested", nested.clone()),
    ];
    for (raw, expected) in cases {
        let target = super::share::infer_publish_target_with_base_dir(raw, None, &tmp)
            .unwrap_or_else(|err| panic!("expected Folder target for {raw:?}, got: {err}"));
        match target {
            PublishShareTarget::Folder { root_dir, .. } => {
                assert!(root_dir.is_absolute(), "resolved path must be absolute: {root_dir:?}");
                assert_eq!(root_dir, expected, "unexpected resolved path for {raw:?}");
                #[cfg(unix)]
                {
                    let policy = crate::ops::TargetValidationPolicy::default();
                    crate::ops::validate_folder_target(&root_dir, &policy)
                        .unwrap_or_else(|err| panic!("validate_folder_target failed for {raw:?} ({root_dir:?}): {err}"));
                }
            }
            other => panic!("expected Folder target for {raw:?}, got {other:?}"),
        }
    }

    // Folder upstream still rejects `identity_headers` fail-closed.
    assert!(
        crate::ops::validate_identity_headers_for_upstream(
            &hogman_hostd::config::UpstreamTarget::StaticFolder {
                root_dir: myfolder.clone(),
                allow_directory_listing: true,
                download_only: false,
                trusted_site: false,
            },
            true,
            false,
        )
        .is_err(),
        "folder share with identity_headers must fail closed"
    );

    // Interior NUL fails closed.
    assert!(
        super::share::infer_publish_target_with_base_dir("./bad\0dir", None, &tmp).is_err(),
        "interior NUL must fail closed"
    );

    // 2. Parent directory `..` traversal fails closed before joining on all platforms.
    for traversal in ["..", "../sibling", "./a/../b", "/tmp/a/../b", r"..\sibling"] {
        let err = super::share::infer_publish_target_with_base_dir(traversal, None, &tmp)
            .expect_err(".. traversal must fail closed");
        assert!(
            err.to_string().contains("must not contain '..'"),
            "expected '..' rejection for {traversal:?}, got: {err}"
        );
    }

    // 3. Relative symlinks are NOT canonicalized and still fail closed in `validate_folder_target`!
    #[cfg(unix)]
    {
        let link = tmp.join("link-to-dir");
        std::os::unix::fs::symlink(&myfolder, &link).unwrap();
        let policy = crate::ops::TargetValidationPolicy::default();
        for raw_link in ["./link-to-dir", "link-to-dir"] {
            let target = super::share::infer_publish_target_with_base_dir(raw_link, None, &tmp)
                .unwrap_or_else(|err| panic!("symlink {raw_link:?} must reach validate_folder_target, got: {err}"));
            match target {
                PublishShareTarget::Folder { root_dir, .. } => {
                    assert_eq!(
                        root_dir, link,
                        "symlink {raw_link:?} MUST NOT be canonicalized to target directory"
                    );
                    assert!(
                        crate::ops::validate_folder_target(&root_dir, &policy).is_err(),
                        "relative symlink {raw_link:?} MUST fail closed in validate_folder_target"
                    );
                }
                other => panic!("expected Folder target for symlink {raw_link:?}, got {other:?}"),
            }
        }
    }

    // 4. Nonexistent explicit paths report `folder '...' does not exist` on Unix without creating
    //    any directories; on non-Unix they still infer Folder so `run_share` fails fast (`FRIC-028`).
    for missing in ["missing/dir", "./missing", r"a\b"] {
        let res = super::share::infer_publish_target_with_base_dir(missing, None, &tmp);
        #[cfg(unix)]
        {
            let err = res.expect_err("nonexistent explicit path must fail on Unix");
            let expected_msg = format!("folder '{missing}' does not exist");
            assert!(
                err.to_string().contains(&expected_msg),
                "expected {expected_msg:?}, got: {err}"
            );
        }
        #[cfg(not(unix))]
        {
            assert!(
                matches!(res, Ok(PublishShareTarget::Folder { .. })),
                "expected Folder target on non-Unix for FRIC-028 fail-fast ({missing:?}), got: {res:?}"
            );
        }
    }
    assert!(!tmp.join("missing").exists(), "must never auto-create missing/");
    assert!(!tmp.join("a").exists(), "must never auto-create a/");

    // 5. Unsupported URL schemes and nonexistent bare tokens still fail with `could not infer share type`.
    for non_folder in ["ftp://host/path", "ws://127.0.0.1:8080/ws", "unknown-token"] {
        let err = super::share::infer_publish_target_with_base_dir(non_folder, None, &tmp)
            .expect_err("non-HTTP URL / unknown token must fail closed");
        assert!(
            err.to_string().contains("could not infer share type"),
            "expected 'could not infer share type' for {non_folder:?}, got: {err}"
        );
    }

    // 6. `<pen>/<name>` share-name hint emits exact `hint: use --pen <pen> instead of <pen>/<name>`.
    let name_err = super::share::validate_cli_share_name("mypen/docs")
        .expect_err("<pen>/<name> must be rejected")
        .to_string();
    assert!(
        name_err.contains("hint: use --pen <pen> instead of <pen>/<name>"),
        "expected exact --pen hint for mypen/docs, got: {name_err}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn wake_cli_help_disclosure_subcommands_and_forbids_argv_secrets() {
    use clap::CommandFactory;

    let mut root = Cli::command();
    let wake_cmd = root
        .find_subcommand_mut("wake")
        .expect("`hogman wake` subcommand must exist");
    let wake_long_help = wake_cmd.render_long_help().to_string();

    // Verbatim Design v2.1 §5 metadata disclosure in `hogman wake --help`.
    assert!(
        wake_long_help.contains(
            "Waking a bot sends direct HTTPS POST requests from THIS machine to the bot's webhook host. The external webhook provider will see this machine's public egress IP address and wake timestamps (never message content)."
        ),
        "wake --help missing verbatim egress-IP disclosure:\n{wake_long_help}"
    );

    // All 8 leaf subcommands listed in `hogman wake --help`.
    for sub in [
        "publish", "revoke", "set", "list", "trust", "test", "remove", "status",
    ] {
        assert!(
            wake_long_help.contains(&format!("  {sub}")),
            "wake --help missing subcommand {sub:?}:\n{wake_long_help}"
        );
    }

    // Hidden override flags on `wake trust` stay hidden from `--help`.
    let trust_help = wake_cmd
        .find_subcommand_mut("trust")
        .expect("wake trust")
        .render_help()
        .to_string();
    assert!(
        !trust_help.contains("--min-interval") && !trust_help.contains("--max-per-day"),
        "hidden rate-limit flags must not appear in wake trust --help:\n{trust_help}"
    );

    // Strict zero-argv-secret invariant across EVERY wake subcommand.
    let forbidden_flags = [
        "--url",
        "--token",
        "--auth",
        "--authorization",
        "--body",
        "--header",
        "--secret",
        "--accept",
    ];
    for flag in forbidden_flags {
        assert!(
            Cli::try_parse_from([
                "hogman",
                "wake",
                "publish",
                "--to",
                "@waker/box",
                flag,
                "secret-value",
            ])
            .is_err(),
            "wake publish MUST NOT accept argv secret flag {flag}"
        );
        assert!(
            Cli::try_parse_from(["hogman", "wake", "set", "@bot/w1", flag, "secret-value"])
                .is_err(),
            "wake set MUST NOT accept argv secret flag {flag}"
        );
        assert!(
            Cli::try_parse_from(["hogman", "wake", "trust", "@bot/w1", flag, "secret-value"])
                .is_err(),
            "wake trust MUST NOT accept argv secret flag {flag}"
        );
    }

    // Valid parsing & bounds checks.
    assert!(
        Cli::try_parse_from(["hogman", "wake", "publish", "--config-file", "-"]).is_err(),
        "wake publish must require at least one --to"
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "wake",
            "publish",
            "--pen",
            "demo",
            "--to",
            "@w1/box",
            "--to",
            "@w2/box",
            "--config-file",
            "-",
        ])
        .is_ok()
    );
    assert!(Cli::try_parse_from(["hogman", "wake", "revoke"]).is_ok());
    assert!(
        Cli::try_parse_from(["hogman", "wake", "revoke", "--to", "@w1/box"]).is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "wake",
            "set",
            "@bot/w1",
            "--config-file",
            "hook.json",
            "--yes",
        ])
        .is_ok()
    );

    // FRIC-031: `wake publish --help` and `wake set --help` document all 8 JSON keys + example.
    let mut root = Cli::command();
    let wake_cmd = root.find_subcommand_mut("wake").expect("wake subcommand");
    for sub_name in ["publish", "set"] {
        let help = wake_cmd
            .find_subcommand_mut(sub_name)
            .expect(sub_name)
            .render_help()
            .to_string();
        for key in [
            "target_url",
            "authorization",
            "accept",
            "static_body",
            "min_interval_secs",
            "max_per_day",
            "expires_in_days",
            "expires_at_unix",
            "https://hooks.example.com/v1/wake",
        ] {
            assert!(
                help.contains(key),
                "`hogman wake {sub_name} --help` missing {key:?}:\n{help}"
            );
        }
    }
    assert!(
        Cli::try_parse_from([
            "hogman",
            "wake",
            "trust",
            "@bot/w1",
            "--host",
            "hooks.example.com",
            "--yes",
            "--min-interval",
            "120",
            "--max-per-day",
            "50",
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "wake",
            "trust",
            "@bot/w1",
            "--min-interval",
            "29",
        ])
        .is_err(),
        "--min-interval < 30 must be rejected"
    );
    assert!(
        Cli::try_parse_from([
            "hogman",
            "wake",
            "trust",
            "@bot/w1",
            "--max-per-day",
            "501",
        ])
        .is_err(),
        "--max-per-day > 500 must be rejected"
    );
    assert!(
        Cli::try_parse_from(["hogman", "wake", "remove"]).is_err(),
        "wake remove must require <peer> or --all"
    );
    assert!(
        Cli::try_parse_from(["hogman", "wake", "remove", "@bot/w1", "--all"]).is_err(),
        "wake remove <peer> and --all must conflict"
    );
    assert!(Cli::try_parse_from(["hogman", "wake", "remove", "--all"]).is_ok());
    assert!(Cli::try_parse_from(["hogman", "wake", "list", "--pen", "demo"]).is_ok());
    assert!(Cli::try_parse_from(["hogman", "wake", "status", "--pen", "demo"]).is_ok());
    assert!(Cli::try_parse_from(["hogman", "wake", "test", "@bot/w1"]).is_ok());
}

#[test]
fn share_direct_only_cli_parsing_help_and_human_list_badge() {
    use clap::CommandFactory;
    use hogman_dag::HostShareKind;

    // 1. `--direct-only` parses cleanly on `hogman share` and defaults to false.
    let parsed_direct = Cli::try_parse_from([
        "hogman",
        "share",
        "movies",
        "http://127.0.0.1:8096",
        "--direct-only",
        "--pen",
        "homelab",
    ])
    .expect("share --direct-only must parse");
    match parsed_direct.command {
        Commands::Share(args) => {
            assert_eq!(args.name.as_deref(), Some("movies"));
            assert_eq!(args.target.as_deref(), Some("http://127.0.0.1:8096"));
            assert!(args.direct_only);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let parsed_default = Cli::try_parse_from([
        "hogman",
        "share",
        "movies",
        "http://127.0.0.1:8096",
        "--pen",
        "homelab",
    ])
    .expect("share without --direct-only must parse");
    match parsed_default.command {
        Commands::Share(args) => assert!(!args.direct_only),
        other => panic!("unexpected command: {other:?}"),
    }

    // 2. `hogman share --help` exposes `--direct-only` with the accurate IP-visibility privacy note.
    let mut root = Cli::command();
    let share_help = root
        .find_subcommand_mut("share")
        .unwrap()
        .render_long_help()
        .to_string();
    assert!(
        share_help.contains("--direct-only"),
        "share --help must show --direct-only:\n{share_help}"
    );
    assert!(
        share_help.contains("Direct paths reveal each side's public IP and UDP port"),
        "share --help must include accurate direct-path IP-visibility privacy note:\n{share_help}"
    );

    // 3. Human share list formatting appends `[direct-only]` ONLY for local Web/Folder shares
    //    with `local_direct_only == true`, never duplicating it on Game shares.
    let host_hex = "abcd123400000000000000000000000000000000000000000000000000000000";
    let ready = crate::ops::ShareCertStatus::Ready {
        issued_at_unix: 1_700_000_000,
    };
    let line_direct = super::share::format_share_list_line_with_direct_only(
        "movies--homelab",
        "https://movies--homelab.p.hogpen.network/",
        host_hex,
        HostShareKind::Web,
        true,
        Some(&ready),
        1_700_000_000,
        "Media Server",
        true,
    );
    assert!(
        line_direct.contains("[cert=ready]  [direct-only]"),
        "direct-only local web share must show [direct-only] badge: {line_direct}"
    );

    let line_normal = super::share::format_share_list_line_with_direct_only(
        "movies--homelab",
        "https://movies--homelab.p.hogpen.network/",
        host_hex,
        HostShareKind::Web,
        true,
        Some(&ready),
        1_700_000_000,
        "Media Server",
        false,
    );
    assert!(
        !line_normal.contains("[direct-only]"),
        "non-direct-only web share must not show [direct-only] badge: {line_normal}"
    );

    let line_game = super::share::format_share_list_line_with_direct_only(
        "mc--homelab",
        "https://mc--homelab.p.hogpen.network/",
        host_hex,
        HostShareKind::Game,
        true,
        None,
        1_700_000_000,
        "Minecraft",
        true,
    );
    assert!(line_game.contains("[game (direct-only)]"));
    assert!(
        !line_game.contains("[direct-only]"),
        "game share must not duplicate [direct-only] badge: {line_game}"
    );
}

#[tokio::test]
async fn share_direct_only_persists_locally_rejects_game_and_gates_share_list_json_on_local_owned() {
    use hogman_dag::{
        AddDeviceOp, HostShareEntry, HostShareKind, IssueCertGrantOp, MemberProfile,
        sign_acme_root_grant,
    };

    use crate::ops::{
        CertStatusFile, PenTarget, PublishHostShareRequest, PublishShareTarget, ShareCertStatus,
        default_cert_status_path, default_shares_file_path, load_local_shares_file_optional,
        publish_host_share,
    };
    use crate::state::open_device_keychains;

    let tmp = std::env::temp_dir().join(format!(
        "hm-cli-direct-only-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. `hogman share --game --direct-only` fails closed in `run_share` with exact message.
    let cli_game_direct = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        tmp.to_str().unwrap(),
        "share",
        "mcsrv",
        "127.0.0.1:25565",
        "--game",
        "tcp",
        "--direct-only",
        "--offline",
    ])
    .unwrap();
    let game_err = run_cli(cli_game_direct)
        .await
        .expect_err("share --game --direct-only must fail closed");
    assert!(
        game_err
            .to_string()
            .contains("game shares are already direct-only"),
        "unexpected --game --direct-only error: {game_err}"
    );

    // 2. Initialize an offline hosting pen.
    let init_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        tmp.to_str().unwrap(),
        "init",
        "--pen",
        "lab",
        "--handle",
        "alice",
        "--device-name",
        "box1",
        "--server",
        "--offline",
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(init_cli).await.unwrap();

    let mut store = ClientStore::open(tmp.clone()).unwrap();
    let kc = open_device_keychains(&tmp).unwrap();
    let rec = store.find_by_slug("lab").unwrap().clone();
    let gid = rec.group_id;

    // Issue a CertGrant to local host + enroll a remote host peer with a CertGrant so
    // `hogman share list --json` has both `local_owned: true` and `local_owned: false` shares!
    let sk_owner = crate::ops::load_owner_secret_key(&kc, gid).unwrap();
    let mut state = store.load_pen_authority_log(&gid).unwrap().unwrap();
    let gmk = crate::ops::load_verified_pen_gmk(&kc, &state).unwrap();

    let remote_sk = hogman_dag::Ed25519SecretKey::generate().unwrap();
    let remote_pk = remote_sk.public_key();
    let remote_kem = HybridKemKeyPair::generate().unwrap();
    let remote_ek = remote_kem.public_key().unwrap();
    let add_remote = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: remote_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: remote_ek.clone(),
            device_pop: sign_device_pop(&remote_sk, &gid, &remote_ek).unwrap(),
            is_host: true,
            device_wrap: wrap_gmk(
                &gmk,
                &remote_ek,
                &gid,
                state.owner_epoch(),
                state.gmk_epoch(),
                &remote_pk,
            )
            .unwrap(),
        })),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(add_remote, None).unwrap();

    let now_unix = crate::ops::unix_now_secs();
    let expires_at_unix = now_unix + 3600 * 24;
    for host_pk in [rec.device_pubkey, remote_pk] {
        let mut grant_bytes = [0u8; 16];
        grant_bytes[..8].copy_from_slice(&host_pk.as_bytes()[..8]);
        let grant_id = hogman_dag::GrantId(grant_bytes);
        let issue = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_pk,
                expires_at_unix,
                ns1_grant_sig: sign_acme_root_grant(
                    &sk_owner,
                    &gid,
                    state.owner_epoch(),
                    &grant_id,
                    &host_pk,
                    expires_at_unix,
                ),
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(issue, None).unwrap();
    }
    store.save_pen_authority_log(&state).unwrap();

    // Publish two local web shares (one direct_only=true, one direct_only=false) and one local game share.
    let out_direct = publish_host_share(
        &mut store,
        &kc,
        PublishHostShareRequest {
            pen_target: PenTarget {
                pen_slug: "lab".to_owned(),
            },
            slug: "movies".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8096".to_owned(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: false,
                allow_lan_identity_headers: false,
            },
            display_name: Some("Movies".to_owned()),
            direct_only: true,
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .unwrap();
    assert!(out_direct.direct_only);

    let out_normal = publish_host_share(
        &mut store,
        &kc,
        PublishHostShareRequest {
            pen_target: PenTarget {
                pen_slug: "lab".to_owned(),
            },
            slug: "notes".to_owned(),
            target: PublishShareTarget::Web {
                url: "http://127.0.0.1:8097".to_owned(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: false,
                allow_lan_identity_headers: false,
            },
            display_name: None,
            direct_only: false,
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .unwrap();
    assert!(!out_normal.direct_only);

    let _out_game = publish_host_share(
        &mut store,
        &kc,
        PublishHostShareRequest {
            pen_target: PenTarget {
                pen_slug: "lab".to_owned(),
            },
            slug: "mcsrv".to_owned(),
            target: PublishShareTarget::Game {
                proto: hogman_dag::GameProtocol::Tcp,
                backend_addr: "127.0.0.1:25565".to_owned(),
                default_port: Some(25565),
            },
            display_name: None,
            direct_only: false,
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: true,
            allow_insecure_http: true,
        },
    )
    .await
    .unwrap();

    // Verify `shares.json` persisted `direct_only: true` for `movies` and `false` for `notes`.
    let shares_path = default_shares_file_path(&tmp, &gid);
    let local_file = load_local_shares_file_optional(&shares_path)
        .unwrap()
        .expect("shares.json must exist");
    assert!(
        local_file
            .shares
            .iter()
            .find(|s| s.slug == "movies")
            .unwrap()
            .direct_only
    );
    assert!(
        !local_file
            .shares
            .iter()
            .find(|s| s.slug == "notes")
            .unwrap()
            .direct_only
    );

    // Also inject a remote host share AND write a stale local `cert_status.json` entry matching
    // BOTH the local share FQDN and the remote share FQDN to verify `local_owned` gating!
    let remote_fqdn = format!("remapp--lab.{}", rec.pen_apex);
    store
        .mutate_pen_atomic(&gid, |r| {
            r.record_verified_authority_head(&state);
            if let Some(ref mut dir) = r.directory {
                dir.members.insert(
                    remote_pk,
                    MemberProfile {
                        handle: "bob".to_owned(),
                        device_name: "remotebox".to_owned(),
                        member_id: None,
                    },
                );
            }
            r.host_shares_pins
                .insert(remote_pk, (state.gmk_epoch(), 1));
            r.cached_host_shares.insert(
                remote_pk,
                vec![HostShareEntry {
                    slug: "remapp".to_owned(),
                    kind: HostShareKind::Web,
                    display_name: Some("Remote App".to_owned()),
                    game_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                }],
            );
            Ok(())
        })
        .unwrap();

    let cert_status_path = default_cert_status_path(&shares_path);
    let mut cert_file = CertStatusFile::new();
    cert_file.shares.insert(
        out_direct.fqdn.clone(),
        ShareCertStatus::Ready {
            issued_at_unix: now_unix,
        },
    );
    cert_file.shares.insert(
        remote_fqdn.clone(),
        ShareCertStatus::Ready {
            issued_at_unix: now_unix,
        },
    );
    hogman_hostd::config::save_cert_status_file(&cert_file, &cert_status_path).unwrap();

    // Run `hogman share list --json` in a subprocess (or check via helper) — wait: let's run
    // the exact binary or verify `run_share_list` output directly! Since `run_share_list` prints
    // to stdout, let's check via `run_share_list_json_value` or test using `build_share_list_rows`?
    // Even better: call `run_share_list` via `hogman` binary? No, unit test is faster if we
    // check `format_share_list_json` or invoke `run_share_list` — let's check the JSON rows directly!
    let mut store2 = ClientStore::open(tmp.clone()).unwrap();
    let rec2 = store2.find_by_slug("lab").unwrap().clone();
    let rows = super::share::build_share_list_json_for_test(&mut store2, &tmp, &rec2, now_unix)
        .unwrap();
    let shares_arr = rows["shares"].as_array().unwrap();

    let find_row = |slug: &str| {
        shares_arr
            .iter()
            .find(|v| v["share_slug"].as_str() == Some(slug))
            .unwrap_or_else(|| panic!("missing share {slug} in {shares_arr:?}"))
    };

    let movies_row = find_row("movies");
    assert_eq!(movies_row["local_owned"], true);
    assert_eq!(movies_row["direct_only"], true);
    assert_eq!(movies_row["cert_ready"], true);

    let notes_row = find_row("notes");
    assert_eq!(notes_row["local_owned"], true);
    assert_eq!(notes_row["direct_only"], false);

    let game_row = find_row("mcsrv");
    assert_eq!(game_row["local_owned"], true);
    assert_eq!(game_row["direct_only"], true);

    let remote_row = find_row("remapp");
    assert_eq!(remote_row["local_owned"], false);
    assert!(
        remote_row.get("direct_only").is_none(),
        "remote shares MUST omit direct_only completely in share list --json, got: {remote_row}"
    );
    assert_eq!(
        remote_row["cert_ready"], false,
        "stale local cert_status.json MUST NOT attach to remote shares, got: {remote_row}"
    );
    assert!(
        remote_row["cert_status"].is_null(),
        "stale local cert_status.json MUST NOT attach to remote shares, got: {remote_row}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn open_own_device_flag_conflicts_with_show_and_keeps_flag_budget_at_three() {
    use clap::CommandFactory;

    let mut root = Cli::command();
    let open_help = root
        .find_subcommand_mut("open")
        .unwrap()
        .render_help()
        .to_string();
    for expected in ["--pen", "--own-device", "--show"] {
        assert!(
            open_help.contains(expected),
            "open --help must expose {expected}:\n{open_help}"
        );
    }
    for hidden in ["--ttl", "--max-drops"] {
        assert!(
            !open_help.contains(hidden),
            "open --help must keep {hidden} hidden to stay within <= 3 visible flags:\n{open_help}"
        );
    }
    match Cli::try_parse_from(["hogman", "open", "--own-device", "--pen", "myfarm"])
        .unwrap()
        .command
    {
        Commands::Open {
            own_device,
            show,
            pen,
            ..
        } => {
            assert!(own_device);
            assert!(!show);
            assert_eq!(pen.as_deref(), Some("myfarm"));
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(
        Cli::try_parse_from(["hogman", "open", "--own-device", "--show", "--pen", "myfarm"])
            .is_err(),
        "--own-device must conflict with --show"
    );
    assert!(
        Cli::try_parse_from(["hogman", "open", "--own-device", "--ttl", "10m"]).is_ok(),
        "hidden --ttl must still parse with --own-device"
    );

    // Verify `hogman init --handle own-device` fails closed with reserved-handle error.
    let tmp = std::env::temp_dir().join(format!(
        "hm-init-reserved-handle-{}",
        hex::encode(hogman_dag::crypto::random_bytes::<8>().unwrap())
    ));
    let cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        tmp.to_str().unwrap(),
        "--allow-insecure-http",
        "init",
        "--pen",
        "myfarm",
        "--handle",
        "own-device",
        "--device-name",
        "box",
        "--offline",
    ])
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = rt
        .block_on(run_cli(cli))
        .expect_err("init --handle own-device must fail closed");
    assert!(
        err.to_string().contains("reserved"),
        "expected reserved-handle error from init, got: {err}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn device_add_subcommand_is_removed_and_active_help_has_zero_references() {
    use clap::CommandFactory;

    // `hogman device` and `hogman device add` must fail cleanly with clap errors.
    assert!(Cli::try_parse_from(["hogman", "device"]).is_err());
    assert!(Cli::try_parse_from(["hogman", "device", "add"]).is_err());
    assert!(Cli::try_parse_from(["hogman", "device", "add", "--pen", "myfarm"]).is_err());

    // Recursively render `--help` for every visible command and verify zero `"device add"` text remains.
    fn check_no_device_add_in_help(cmd: &mut clap::Command, path: &str) {
        if cmd.is_hide_set() {
            return;
        }
        let help = cmd.render_help().to_string();
        assert!(
            !help.to_ascii_lowercase().contains("device add"),
            "active CLI help for `{path}` still mentions `device add`:\n{help}"
        );
        let sub_names: Vec<String> = cmd
            .get_subcommands()
            .filter(|s| s.get_name() != "help")
            .map(|s| s.get_name().to_owned())
            .collect();
        for name in sub_names {
            if let Some(sub) = cmd.find_subcommand_mut(&name) {
                check_no_device_add_in_help(sub, &format!("{path} {name}"));
            }
        }
    }
    let mut root = Cli::command();
    assert!(
        root.find_subcommand("device").is_none(),
        "`device` top-level command must be removed when `add` was its sole subcommand"
    );
    check_no_device_add_in_help(&mut root, "hogman");
}

#[test]
fn pr3_cli_flag_cleanup_budget_after_help_and_list_subcommands() {
    use clap::CommandFactory;

    let mut root = Cli::command();

    let count_visible_opts = |cmd: &clap::Command| -> Vec<String> {
        cmd.get_arguments()
            .filter(|a| {
                !a.is_hide_set()
                    && !a.is_positional()
                    && !a.is_global_set()
                    && !matches!(a.get_id().as_str(), "help" | "version")
            })
            .map(|a| a.get_id().as_str().to_owned())
            .collect()
    };

    // Exact visible flag counts locked at <= 3 with ZERO carve-outs!
    assert_eq!(
        count_visible_opts(root.find_subcommand("share").unwrap()),
        vec!["pen", "game", "direct_only"]
    );
    assert_eq!(
        count_visible_opts(root.find_subcommand("unshare").unwrap()),
        vec!["pen"]
    );
    assert_eq!(
        count_visible_opts(root.find_subcommand("listen").unwrap()),
        vec!["pen", "allow_peers"]
    );
    assert_eq!(
        count_visible_opts(
            root.find_subcommand("listen")
                .unwrap()
                .find_subcommand("list")
                .unwrap()
        ),
        vec!["pen"]
    );
    assert_eq!(
        count_visible_opts(root.find_subcommand("dial").unwrap()),
        vec!["pen", "peer", "bind"]
    );
    assert_eq!(
        count_visible_opts(
            root.find_subcommand("dial")
                .unwrap()
                .find_subcommand("list")
                .unwrap()
        ),
        vec!["pen"]
    );
    assert_eq!(
        count_visible_opts(root.find_subcommand("apply").unwrap()),
        vec!["pen", "dry_run", "prune"]
    );
    assert_eq!(
        count_visible_opts(root.find_subcommand("export").unwrap()),
        vec!["pen", "out"]
    );
    assert_eq!(
        count_visible_opts(root.find_subcommand("kick").unwrap()),
        vec!["pen", "device", "yes"]
    );

    // Every 1-line `after_help` discoverability pointer renders on `--help`.
    for (sub, expected) in [
        (
            "share",
            "For persistent config and advanced options (download-only, identity headers, trusted sites, policies), use hogman.toml + hogman apply",
        ),
        (
            "listen",
            "For persistent listeners and advanced options (HTTP identity, relay fallback, sensitive ports, limits), use hogman.toml + hogman apply",
        ),
        (
            "dial",
            "For persistent dials and advanced options (HTTP mode, relay fallback), use hogman.toml + hogman apply",
        ),
    ] {
        let help = root
            .find_subcommand_mut(sub)
            .unwrap()
            .render_help()
            .to_string();
        assert!(
            help.contains(expected),
            "`hogman {sub} --help` missing after_help pointer {expected:?}:\n{help}"
        );
    }

    // `hogman listen list` and `hogman dial list` work with optional `--pen` and global `--json`.
    match Cli::try_parse_from(["hogman", "listen", "list", "--pen", "lab", "--json"])
        .unwrap()
        .command
    {
        Commands::Listen(ListenArgs {
            action: Some(ListenCommand::List { pen }),
            ..
        }) => assert_eq!(pen.as_deref(), Some("lab")),
        other => panic!("unexpected listen list parse: {other:?}"),
    }
    match Cli::try_parse_from(["hogman", "dial", "list", "--pen", "lab", "--json"])
        .unwrap()
        .command
    {
        Commands::Dial(DialArgs {
            action: Some(DialCommand::List { pen }),
            ..
        }) => assert_eq!(pen.as_deref(), Some("lab")),
        other => panic!("unexpected dial list parse: {other:?}"),
    }
}
