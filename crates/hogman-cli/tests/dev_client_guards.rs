//! End-to-end and unit guard tests for the compile-time `--features dev-client` (`hogman-dev`)
//! side-by-side build (`D-117`, `#5778`, `#5779`, `#5781`).
//!
//! Under default (prod) features, verifies that production defaults and labels remain 100%
//! unchanged. Under `--features dev-client`, verifies all dev defaults, state-dir isolation,
//! host/URL/apex guards, anti-DNS-alias response-header / metadata / door-payload / signing-key
//! identity guards, distinct service names, and disabled prod self-update fail-closed behavior.

use hogman_cli::CLI_VERSION_DISPLAY;
use hogman_cli::cli::{DEFAULT_PEN_APEX, DEFAULT_REGISTRY_URL, DEFAULT_SIGNUP_URL};
use hogman_cli::ops::DEFAULT_ACME_NS1_URL;
use hogman_cli::service::ServiceKind;
use hogman_cli::service::launchd::launchd_label;
use hogman_cli::service::systemd::systemd_unit_name;
use hogman_cli::service::windows::windows_task_name;

#[test]
fn build_channel_defaults_and_service_labels_match_feature_flag() {
    #[cfg(not(feature = "dev-client"))]
    {
        const { assert!(!hogman_cli::dev_guard::IS_DEV_CLIENT) };
        const { assert!(!hogman_client_core::dev_guard::IS_DEV_CLIENT) };
        assert_eq!(hogman_client_core::dev_guard::BUILD_CHANNEL_TAG, "prod");
        assert_eq!(
            hogman_owner_keys::current_hgo1_env_tag(),
            hogman_client_core::dev_guard::BUILD_CHANNEL_TAG
        );
        assert_eq!(DEFAULT_REGISTRY_URL, "https://registry.hogman.network");
        assert_eq!(DEFAULT_SIGNUP_URL, "https://get.hogman.network");
        assert_eq!(DEFAULT_PEN_APEX, "p.hogpen.network");
        assert_eq!(DEFAULT_ACME_NS1_URL, "https://acme.hogman.network");
        assert_eq!(CLI_VERSION_DISPLAY, hogman_cli::CRATE_VERSION);
        assert_eq!(launchd_label(ServiceKind::Daemon), "network.hogman.daemon");
        assert_eq!(
            systemd_unit_name(ServiceKind::Daemon),
            "hogman-daemon.service"
        );
        assert_eq!(windows_task_name(ServiceKind::Daemon), r"\HogmanDaemon");
        assert_eq!(ServiceKind::Daemon.service_name(), "hogman-daemon");
    }

    #[cfg(feature = "dev-client")]
    {
        const { assert!(hogman_cli::dev_guard::IS_DEV_CLIENT) };
        const { assert!(hogman_client_core::dev_guard::IS_DEV_CLIENT) };
        assert_eq!(hogman_client_core::dev_guard::BUILD_CHANNEL_TAG, "dev");
        assert_eq!(
            hogman_owner_keys::current_hgo1_env_tag(),
            hogman_client_core::dev_guard::BUILD_CHANNEL_TAG
        );
        assert_eq!(
            DEFAULT_REGISTRY_URL,
            "https://registry.dev.hogman-test.jp.net"
        );
        assert_eq!(DEFAULT_SIGNUP_URL, "https://get.dev.hogman-test.jp.net");
        assert_eq!(DEFAULT_PEN_APEX, "p.dev.hogman-test.jp.net");
        assert_eq!(DEFAULT_ACME_NS1_URL, "https://acme.dev.hogman-test.jp.net");
        assert!(CLI_VERSION_DISPLAY.contains("-dev"));
        assert!(CLI_VERSION_DISPLAY.contains("dev-client"));
        assert_eq!(
            launchd_label(ServiceKind::Daemon),
            "network.hogman.dev.daemon"
        );
        assert_eq!(
            systemd_unit_name(ServiceKind::Daemon),
            "hogman-dev-daemon.service"
        );
        assert_eq!(windows_task_name(ServiceKind::Daemon), r"\HogmanDevDaemon");
        assert_eq!(ServiceKind::Daemon.service_name(), "hogman-dev-daemon");
    }
}

#[cfg(feature = "dev-client")]
mod dev_client_only {
    use std::path::PathBuf;
    use std::process::Command;

    use axum::Router;
    use axum::http::header::{HeaderName, HeaderValue};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use hogman_cli::cli::validate_signup_url;
    use hogman_cli::config::{HogmanConfig, load_config};
    use hogman_cli::ops::parse_and_validate_relays;
    use hogman_cli::ops::pobox_door::submit_pobox_knock;
    use hogman_cli::registry_client::RegistryClient;
    use hogman_cli::state::{ClientStore, InMemoryKeychain, validate_control_plane_url};
    use hogman_cli::update::PINNED_ED25519_SPKI_B64;
    use hogman_dag::pobox::{DoorKind, DoorOpenPayload, DoorSecret, POBOX_VERSION};
    use hogman_dag::{CanonicalCbor, Ed25519SecretKey, EntryHash, GroupId, HybridKemKeyPair};
    use tokio::net::TcpListener;
    use url::Url;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let mut rnd = [0u8; 8];
            aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
                .expect("rng");
            let dir =
                std::env::temp_dir().join(format!("hm-dev-client-{label}-{}", hex::encode(rnd)));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn hogman_bin() -> &'static str {
        env!("CARGO_BIN_EXE_hogman")
    }

    fn run_bin(home: &std::path::Path, envs: &[(&str, &str)], args: &[&str]) -> std::process::Output {
        let mut cmd = Command::new(hogman_bin());
        cmd.env_remove("HOGMAN_STATE_DIR")
            .env_remove("XDG_STATE_HOME")
            .env("HOME", home)
            .args(args);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.output().expect("spawn hogman-dev binary")
    }

    #[test]
    fn version_and_default_state_dir_identify_dev_client_and_use_dot_hogman_dev() {
        let tmp = TempDirGuard::new("defaults");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");

        let ver_out = run_bin(&home, &[], &["--version"]);
        assert!(ver_out.status.success(), "--version should succeed");
        let ver_str = String::from_utf8_lossy(&ver_out.stdout);
        assert!(
            ver_str.contains("hogman-dev")
                && ver_str.contains("-dev")
                && ver_str.contains("dev-client, non-prod"),
            "unexpected dev-client --version output: {ver_str}"
        );

        let st_json = run_bin(&home, &[], &["status", "--json"]);
        assert!(
            st_json.status.success(),
            "status --json failed: {}",
            String::from_utf8_lossy(&st_json.stderr)
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&st_json.stdout).expect("parse status JSON");
        assert_eq!(parsed["client_channel"], "dev-client");
        let state_dir_str = parsed["state_dir"].as_str().expect("state_dir string");
        assert!(
            state_dir_str.ends_with("/.hogman-dev") || state_dir_str.ends_with("\\.hogman-dev"),
            "expected default state_dir under ~/.hogman-dev, got {state_dir_str}"
        );

        let st_plain = run_bin(&home, &[], &["status"]);
        assert!(st_plain.status.success());
        let plain_str = String::from_utf8_lossy(&st_plain.stdout);
        assert!(
            plain_str.contains("hogman-dev (dev-client, non-prod)"),
            "expected dev-client banner in plain status output: {plain_str}"
        );
    }

    #[test]
    fn prod_state_dir_overrides_are_rejected_fail_closed_in_cli_and_store() {
        let tmp = TempDirGuard::new("state-guard");
        let home = tmp.path().join("home");
        let prod_dir = home.join(".hogman");
        let prod_sub = prod_dir.join("sub");
        let dev_dir = home.join(".hogman-dev");
        let xdg_dir = tmp.path().join("xdg");
        std::fs::create_dir_all(&prod_dir).expect("mkdir .hogman");
        std::fs::create_dir_all(&dev_dir).expect("mkdir .hogman-dev");
        std::fs::create_dir_all(&xdg_dir).expect("mkdir xdg");

        let prod_str = prod_dir.to_string_lossy().to_string();
        let prod_sub_str = prod_sub.to_string_lossy().to_string();
        let traversal_str = dev_dir.join("..").join(".hogman").to_string_lossy().to_string();
        let xdg_str = xdg_dir.to_string_lossy().to_string();
        let xdg_prod_str = xdg_dir.join("hogman").to_string_lossy().to_string();

        // 1. HOGMAN_STATE_DIR=~/.hogman
        let out = run_bin(&home, &[("HOGMAN_STATE_DIR", &prod_str)], &["status"]);
        assert!(
            !out.status.success(),
            "HOGMAN_STATE_DIR=~/.hogman must fail closed"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("refusing production state directory"),
            "unexpected stderr: {stderr}"
        );

        // 2. --state-dir ~/.hogman/sub
        let out_sub = run_bin(&home, &[], &["--state-dir", &prod_sub_str, "status"]);
        assert!(
            !out_sub.status.success(),
            "--state-dir ~/.hogman/sub must fail closed"
        );

        // 3. --state-dir ~/.hogman-dev/../.hogman
        let out_trav = run_bin(&home, &[], &["--state-dir", &traversal_str, "status"]);
        assert!(
            !out_trav.status.success(),
            "traversal into ~/.hogman must fail closed"
        );

        // 4. XDG_STATE_HOME/hogman
        let out_xdg = run_bin(
            &home,
            &[
                ("XDG_STATE_HOME", &xdg_str),
                ("HOGMAN_STATE_DIR", &xdg_prod_str),
            ],
            &["status"],
        );
        assert!(
            !out_xdg.status.success(),
            "XDG_STATE_HOME/hogman must fail closed"
        );

        // 5. Symlink pointing to ~/.hogman
        #[cfg(unix)]
        {
            let link = tmp.path().join("prod-symlink");
            std::os::unix::fs::symlink(&prod_dir, &link).expect("symlink");
            let link_str = link.to_string_lossy().to_string();
            let out_link = run_bin(&home, &[], &["--state-dir", &link_str, "status"]);
            assert!(
                !out_link.status.success(),
                "symlink to ~/.hogman must fail closed"
            );
        }

        // 6. Explicit ~/.hogman-dev is allowed.
        let dev_str = dev_dir.to_string_lossy().to_string();
        let out_dev = run_bin(&home, &[("HOGMAN_STATE_DIR", &dev_str)], &["status"]);
        assert!(
            out_dev.status.success(),
            "HOGMAN_STATE_DIR=~/.hogman-dev must succeed: {}",
            String::from_utf8_lossy(&out_dev.stderr)
        );
    }

    #[test]
    fn prod_endpoints_apex_and_relays_are_rejected_and_dev_loopback_allowed() {
        for forbidden_url in [
            "https://registry.hogman.network",
            "https://registry.hogman.network.",
            "https://p.hogpen.network",
            "https://RELAY.HOGMAN.NETWORK",
            "https://get.hogman.network",
            "https://acme.hogman.network",
            "https://hogman.network",
            "https://hogpen.network",
        ] {
            let u = Url::parse(forbidden_url).expect("parse url");
            assert!(
                validate_control_plane_url("registry", &u, false).is_err(),
                "validate_control_plane_url must reject {forbidden_url}"
            );
            assert!(
                RegistryClient::new(u.clone(), false).is_err(),
                "RegistryClient::new must reject {forbidden_url}"
            );
            assert!(
                validate_signup_url(&u).is_err(),
                "validate_signup_url must reject {forbidden_url}"
            );
            assert!(
                parse_and_validate_relays(&[forbidden_url.to_owned()], false).is_err(),
                "parse_and_validate_relays must reject {forbidden_url}"
            );
        }

        // HogmanConfig rejects prod registry_url, signup_url, apex, relays, and proxy.
        let bad_cfg_apex = HogmanConfig {
            apex: Some("p.hogpen.network".to_owned()),
            ..HogmanConfig::default()
        };
        assert!(bad_cfg_apex.validate(false).is_err());

        let bad_cfg_reg = HogmanConfig {
            registry_url: Some("https://registry.hogman.network".to_owned()),
            ..HogmanConfig::default()
        };
        assert!(bad_cfg_reg.validate(false).is_err());

        // Allowed dev and loopback endpoints.
        for allowed in [
            ("https://registry.dev.hogman-test.jp.net", false),
            ("https://get.dev.hogman-test.jp.net", false),
            ("https://relay1.dev.hogman-test.jp.net", false),
            ("http://127.0.0.1:8080", true),
            ("http://[::1]:8080", true),
            ("http://localhost:8080", true),
        ] {
            let u = Url::parse(allowed.0).expect("parse allowed url");
            assert!(
                validate_control_plane_url("registry", &u, allowed.1).is_ok(),
                "expected allowed URL {}",
                allowed.0
            );
            assert!(
                RegistryClient::new(u, allowed.1).is_ok(),
                "expected RegistryClient to allow {}",
                allowed.0
            );
        }

        // CLI subcommands reject prod --registry / --apex / --signup-url / --relay overrides.
        let tmp = TempDirGuard::new("cli-prod-url");
        let home = tmp.path().join("home");
        let dev_state = home.join(".hogman-dev");
        std::fs::create_dir_all(&dev_state).expect("mkdir dev_state");
        let state_str = dev_state.to_string_lossy().to_string();

        for args in [
            &[
                "--state-dir",
                state_str.as_str(),
                "init",
                "--offline",
                "--pen",
                "demo",
                "--handle",
                "alice",
                "--device-name",
                "box",
                "--no-service",
                "--no-browser-setup",
                "--registry",
                "https://registry.hogman.network",
            ][..],
            &[
                "--state-dir",
                state_str.as_str(),
                "init",
                "--offline",
                "--pen",
                "demo",
                "--handle",
                "alice",
                "--device-name",
                "box",
                "--no-service",
                "--no-browser-setup",
                "--apex",
                "p.hogpen.network",
            ][..],
            &[
                "--state-dir",
                state_str.as_str(),
                "share",
                "url",
                "--pen",
                "demo",
                "--share",
                "web",
                "--apex",
                "p.hogpen.network",
            ][..],
            &[
                "--state-dir",
                state_str.as_str(),
                "share",
                "pac",
                "--pen",
                "demo",
                "--port",
                "8080",
                "--apex",
                "p.hogpen.network",
            ][..],
        ] {
            let out = run_bin(&home, &[], args);
            assert!(
                !out.status.success(),
                "CLI invocation {args:?} should fail closed on prod endpoint/apex"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("refusing production"),
                "expected prod refusal in stderr for {args:?}, got: {stderr}"
            );
        }

        // Verify ClientStore / load_config succeed on isolated dev_state.
        assert!(ClientStore::open(dev_state.clone()).is_ok());
        assert!(load_config(&dev_state, false).is_ok());
    }

    #[test]
    fn dev_client_update_command_fails_closed_without_network() {
        let tmp = TempDirGuard::new("update-refused");
        let home = tmp.path().join("home");
        let dev_state = home.join(".hogman-dev");
        std::fs::create_dir_all(&dev_state).expect("mkdir dev_state");
        let state_str = dev_state.to_string_lossy().to_string();

        for args in [
            &["--state-dir", state_str.as_str(), "update"][..],
            &["--state-dir", state_str.as_str(), "update", "--check-only"][..],
            &[
                "--state-dir",
                state_str.as_str(),
                "update",
                "--releases-base-url",
                "http://127.0.0.1:9",
            ][..],
        ] {
            let out = run_bin(&home, &[], args);
            assert!(
                !out.status.success(),
                "hogman-dev update ({args:?}) must fail closed"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("install-dev.sh") && stderr.contains("dev-client"),
                "expected install-dev.sh guidance in stderr for {args:?}, got: {stderr}"
            );
        }
    }

    async fn spawn_alias_server(app: Router) -> (Url, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (
            Url::parse(&format!("http://{addr}")).expect("url"),
            handle,
        )
    }

    #[tokio::test]
    async fn dns_alias_returning_prod_headers_relays_signing_key_or_door_apex_fails_closed() {
        hogman_cli::dev_guard::register_prod_release_pins();
        let sk = Ed25519SecretKey::generate().expect("sk");
        let gid = GroupId::generate().expect("gid");
        let gid_hex = gid.to_hex();
        let zero_hash = EntryHash::ZERO.to_hex();

        // Case 1: Alias server returns `X-Hogman-Env: production` header.
        {
            let app = Router::new().route(
                "/v2/pens/{group_id}/entries",
                get(|| async {
                    (
                        [(
                            HeaderName::from_static("x-hogman-env"),
                            HeaderValue::from_static("production"),
                        )],
                        "{}",
                    )
                }),
            );
            let (base, handle) = spawn_alias_server(app).await;
            let client = RegistryClient::new(base, true).expect("loopback client");
            let err = client
                .probe_pen_exists(&sk, &gid)
                .await
                .expect_err("prod env header must fail closed");
            assert!(
                err.to_string().contains("production server identity"),
                "unexpected error: {err}"
            );
            handle.abort();
        }

        // Case 2: Alias server returns compiled-in production signing key pin in header.
        {
            let prod_key_hdr = HeaderValue::from_str(PINNED_ED25519_SPKI_B64[0]).expect("hdr");
            let app = Router::new().route(
                "/v2/pens/{group_id}/entries",
                get(move || {
                    let hdr = prod_key_hdr.clone();
                    async move {
                        (
                            [(HeaderName::from_static("x-hogman-signing-key"), hdr)],
                            "{}",
                        )
                    }
                }),
            );
            let (base, handle) = spawn_alias_server(app).await;
            let client = RegistryClient::new(base, true).expect("loopback client");
            let err = client
                .probe_pen_exists(&sk, &gid)
                .await
                .expect_err("prod signing key header must fail closed");
            assert!(
                err.to_string().contains("production pinned signing key"),
                "unexpected error: {err}"
            );
            handle.abort();
        }

        // Case 3: Alias server returns prod `pinned_relay_url` in registry JSON response.
        {
            let body = serde_json::json!({
                "group_id": gid_hex,
                "head_seq": 1,
                "head_hash": zero_hash,
                "owner_epoch": 1,
                "recovery_epoch": 1,
                "gmk_epoch": 1,
                "frozen": false,
                "plan_tier": "free",
                "pinned_relay_url": "https://relay1.hogman.network",
                "allowed_relay_urls": ["https://relay1.dev.hogman-test.jp.net"],
                "entries": [],
                "has_more": false,
                "next_since_seq": 1
            })
            .to_string();
            let app = Router::new().route(
                "/v2/pens/{group_id}/entries",
                get(move || {
                    let b = body.clone();
                    async move { (axum::http::StatusCode::OK, b).into_response() }
                }),
            );
            let (base, handle) = spawn_alias_server(app).await;
            let client = RegistryClient::new(base, true).expect("loopback client");
            let err = client
                .probe_pen_exists(&sk, &gid)
                .await
                .expect_err("prod pinned_relay_url must fail closed");
            assert!(
                err.to_string().contains("refusing production"),
                "unexpected error: {err}"
            );
            handle.abort();
        }

        // Case 4: Alias server serves a cryptographically valid DoorOpenPayload with prod `pen_apex`.
        {
            let opener_sk = Ed25519SecretKey::generate().expect("opener sk");
            let door_kem = HybridKemKeyPair::generate().expect("door kem");
            let door_id = [0x42u8; 16];
            let door_secret = DoorSecret::from_bytes([0x99u8; 16]);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let mut door = DoorOpenPayload {
                version: POBOX_VERSION,
                door_id,
                group_id: gid,
                genesis_hash: EntryHash([0x11u8; 32]),
                pk_owner: opener_sk.public_key(),
                genesis_pk_owner: None,
                owner_ek_hash: None,
                owner_epoch: 1,
                opener_pubkey: opener_sk.public_key(),
                door_kind: DoorKind::JoinPen,
                pen_slug: "prodpen".to_owned(),
                pen_apex: "p.hogpen.network".to_owned(),
                door_ek: door_kem.public_key().expect("ek"),
                relay_urls: vec!["https://relay1.dev.hogman-test.jp.net".to_owned()],
                opened_at_unix: now - 5,
                expires_at_unix: now + 3600,
                max_drops: 5,
                sig: hogman_dag::Ed25519Signature([0u8; 64]),
            };
            door.sign(&opener_sk).expect("sign door");
            let door_cbor = door.to_canonical_cbor().expect("cbor");
            let door_key = door.format_door_key(&door_secret).expect("door key");

            let app = Router::new().route(
                "/v2/pobox/doors/{door_id}",
                get(move || {
                    let bytes = door_cbor.clone();
                    async move { (axum::http::StatusCode::OK, bytes).into_response() }
                }),
            );
            let (base, handle) = spawn_alias_server(app).await;
            let client = RegistryClient::new(base, true).expect("loopback client");
            let tmp = TempDirGuard::new("door-alias");
            let mut store = ClientStore::open(tmp.path().join("state")).expect("store");
            let keychain = InMemoryKeychain::new();
            let err = submit_pobox_knock(
                &mut store,
                &keychain,
                &client,
                &door_key,
                "bob",
                "laptop",
                false,
                true,
            )
            .await
            .expect_err("prod DoorOpenPayload pen_apex must fail closed");
            assert!(
                err.to_string().contains("refusing production door.pen_apex"),
                "unexpected error: {err}"
            );
            handle.abort();
        }
    }
}
