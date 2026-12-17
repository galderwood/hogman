//! End-to-End Integration Tests for PR 3 (`#4396`, `#4401`, `#4404`):
//! - Real subprocess execution of `<state_dir>/bin/hogman-native-host` symlink (`argv[0]`
//!   multi-call dispatch before `clap`), serving live read-only snapshots from a `0600`
//!   `UnixDaemonSnapshotServer` for official Chrome and Firefox origins.
//! - Fail-closed caller origin enforcement rejecting missing, unknown, wildcard, malformed,
//!   and `.v2` manifest origins BEFORE touching the daemon socket or stdout.
//! - Pure V2 `hogman browser-setup` + `hogman service` post-enrollment auto-setup and
//!   non-fatal fallbacks in isolated `TempDir`s (never touching host `~/Library` or `~/.config`).
//! - `hogman join` hardcoded compiled-in official Chrome Web Store & Firefox Add-ons hints
//!   (personal device only; omitted on `hogman join --server`).

#![forbid(unsafe_code)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use common::mock_registry::MockRegistry;
use hogman_cli::browser_setup::{
    BrowserPlatform, BrowserSetupEnv, BrowserSetupInstallRequest, install_browser_setup,
};
use hogman_cli::cli::run_post_enrollment_setup;
use hogman_cli::native_host::{
    AllowedOrigins, NativeHostSnapshot, NativePenEntry, OFFICIAL_CHROME_EXTENSION_IDS,
    OFFICIAL_CHROME_WEB_STORE_URL, OFFICIAL_FIREFOX_ADDONS_URL, OFFICIAL_FIREFOX_EXTENSION_IDS,
    read_native_frame, write_native_frame,
};
use hogman_cli::service::{CmdOutput, CommandRunner, ServiceEnv, ServicePlatform};

fn hogman_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hogman"))
}

fn make_temp_dir(label: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("hm-pr3-{label}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

/// Copies `CARGO_BIN_EXE_hogman` to an owner-only `0755` path inside a `0700` temp subdir
/// so binary permission verification passes deterministically regardless of runner umask.
fn stage_verified_hogman_copy(base: &Path) -> PathBuf {
    let bin_dir = base.join("verified-bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[cfg(windows)]
    let name = "hogman.exe";
    #[cfg(not(windows))]
    let name = "hogman";
    let dst = bin_dir.join(name);
    std::fs::copy(hogman_bin(), &dst).expect("copy hogman test binary");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    dst
}

#[derive(Default)]
struct RecordingRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl CommandRunner for RecordingRunner {
    fn run(&self, program: &str, args: &[String]) -> std::io::Result<CmdOutput> {
        self.calls
            .lock()
            .unwrap()
            .push((program.to_owned(), args.to_vec()));
        Ok(CmdOutput {
            success: true,
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

#[cfg(unix)]
#[tokio::test]
async fn multicall_hogman_native_host_symlink_enforces_official_origins_and_serves_snapshots() {
    use hogman_cli::native_host::UnixDaemonSnapshotServer;

    let tmp = make_temp_dir("multicall");
    let home = tmp.join("home");
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(
        home.join("Library")
            .join("Application Support")
            .join("Google")
            .join("Chrome"),
    )
    .unwrap();
    std::fs::create_dir_all(
        home.join("Library")
            .join("Application Support")
            .join("Firefox"),
    )
    .unwrap();

    let verified_hogman = stage_verified_hogman_copy(&tmp);
    let browser_env = BrowserSetupEnv {
        platform: BrowserPlatform::MacOs,
        home_dir: Some(home.clone()),
        xdg_config_home: None,
        local_app_data: None,
        app_data: None,
        state_dir: state_dir.clone(),
    };
    let setup = install_browser_setup(
        &browser_env,
        &RecordingRunner::default(),
        &BrowserSetupInstallRequest {
            binary_path: verified_hogman,
            register_all: false,
            allowed_origins: AllowedOrigins::official(),
        },
    )
    .expect("install browser setup in temp dir");
    let launcher = PathBuf::from(&setup.launcher_path);
    assert!(
        std::fs::symlink_metadata(&launcher)
            .unwrap()
            .file_type()
            .is_symlink(),
        "Unix launcher must be a symlink preserving argv[0]=hogman-native-host"
    );

    // Start a real 0600 UnixDaemonSnapshotServer at <state_dir>/daemon.sock.
    let expected_snap = NativeHostSnapshot::v2(vec![
        NativePenEntry::new("homelab", "p.hogpen.network", 54321, true).expect("entry"),
    ]);
    let sock_path = state_dir.join("daemon.sock");
    let server = UnixDaemonSnapshotServer::bind(sock_path.clone(), expected_snap.clone())
        .expect("bind daemon snapshot server");

    // 1. Official Chrome Web Store origin succeeds over the real symlink subprocess!
    let chrome_origin = format!("chrome-extension://{}/", OFFICIAL_CHROME_EXTENSION_IDS[0]);
    let mut child = Command::new(&launcher)
        .arg(&chrome_origin)
        .env("HOGMAN_STATE_DIR", &state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hogman-native-host symlink (Chrome)");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    write_native_frame(&mut stdin, &serde_json::json!({ "op": "list_pens" }))
        .await
        .expect("write list_pens");
    let raw_reply = tokio::time::timeout(Duration::from_secs(5), read_native_frame(&mut stdout))
        .await
        .expect("timeout waiting for native-host Chrome reply")
        .expect("read frame")
        .expect("some frame");
    let decoded: NativeHostSnapshot = serde_json::from_slice(&raw_reply).expect("decode snapshot");
    assert_eq!(decoded, expected_snap);
    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("timeout waiting for child exit")
        .expect("wait");
    assert!(status.success(), "Chrome native-host exited with {status}");

    // 2. Official Firefox AMO origin succeeds over the real symlink subprocess!
    let ff_manifest = home
        .join("Library")
        .join("Application Support")
        .join("Mozilla")
        .join("NativeMessagingHosts")
        .join("network.hogman.browser.json");
    let mut ff_child = Command::new(&launcher)
        .arg(&ff_manifest)
        .arg(OFFICIAL_FIREFOX_EXTENSION_IDS[0])
        .env("HOGMAN_STATE_DIR", &state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hogman-native-host symlink (Firefox)");

    let mut ff_stdin = ff_child.stdin.take().unwrap();
    let mut ff_stdout = ff_child.stdout.take().unwrap();
    write_native_frame(&mut ff_stdin, &serde_json::json!({ "op": "list_pens" }))
        .await
        .expect("write list_pens");
    let ff_reply = tokio::time::timeout(Duration::from_secs(5), read_native_frame(&mut ff_stdout))
        .await
        .expect("timeout waiting for native-host Firefox reply")
        .expect("read frame")
        .expect("some frame");
    let ff_decoded: NativeHostSnapshot = serde_json::from_slice(&ff_reply).expect("decode snapshot");
    assert_eq!(ff_decoded, expected_snap);
    drop(ff_stdin);
    let ff_status = tokio::time::timeout(Duration::from_secs(5), ff_child.wait())
        .await
        .expect("timeout waiting for Firefox child exit")
        .expect("wait");
    assert!(ff_status.success(), "Firefox native-host exited with {ff_status}");

    // 3. Unauthorized origins MUST fail closed immediately with non-zero exit & zero stdout!
    let bad_invocations: Vec<Vec<String>> = vec![
        vec![],
        vec!["chrome-extension://*/".to_owned()],
        vec!["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_owned()],
        vec![format!("chrome-extension://{}", OFFICIAL_CHROME_EXTENSION_IDS[0])],
        vec![format!(
            "chrome-extension://{}/extra",
            OFFICIAL_CHROME_EXTENSION_IDS[0]
        )],
        vec![
            ff_manifest.display().to_string(),
            "rogue@evil.example".to_owned(),
        ],
        vec![
            "/tmp/network.hogman.browser.v2.json".to_owned(),
            OFFICIAL_FIREFOX_EXTENSION_IDS[0].to_owned(),
        ],
    ];
    for args in bad_invocations {
        let out = Command::new(&launcher)
            .args(&args)
            .env("HOGMAN_STATE_DIR", &state_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .expect("run unauthorized hogman-native-host");
        assert!(
            !out.status.success(),
            "unauthorized origin {args:?} MUST exit non-zero"
        );
        assert!(
            out.stdout.is_empty(),
            "unauthorized origin {args:?} MUST NOT emit anything to stdout"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("unauthorized native messaging caller origin"),
            "expected clear origin rejection in stderr for {args:?}, got: {stderr}"
        );
    }

    // 4. Direct `hogman native-host` with no origin also fails closed immediately.
    let direct_no_origin = Command::new(hogman_bin())
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("native-host")
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run hogman native-host without origin");
    assert!(!direct_no_origin.status.success());
    assert!(direct_no_origin.stdout.is_empty());

    // 5. `hogman native-host --print-manifest chrome|firefox` emits pure V2 official manifests.
    for (target, field, expected_entry) in [
        (
            "chrome",
            "allowed_origins",
            format!("chrome-extension://{}/", OFFICIAL_CHROME_EXTENSION_IDS[0]),
        ),
        (
            "firefox",
            "allowed_extensions",
            OFFICIAL_FIREFOX_EXTENSION_IDS[0].to_owned(),
        ),
    ] {
        let out = Command::new(hogman_bin())
            .arg("--state-dir")
            .arg(&state_dir)
            .args(["native-host", "--print-manifest", target])
            .output()
            .await
            .expect("run print-manifest");
        assert!(out.status.success(), "print-manifest {target} failed");
        let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid manifest JSON");
        assert_eq!(parsed["name"], "network.hogman.browser");
        assert_eq!(parsed[field], serde_json::json!([expected_entry]));
    }

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn hogman_join_prints_hardcoded_official_extension_store_urls_for_personal_devices_only() {
    let tmp = make_temp_dir("join-hint");
    let owner_dir = tmp.join("owner");
    let personal_dir = tmp.join("personal");
    let server_dir = tmp.join("server");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    // 1. Owner initializes pen and mints two invites.
    let init_out = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &owner_dir)
        .args([
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "homelab",
            "--handle",
            "alice",
            "--registry",
            &reg_url,
        ])
        .output()
        .await
        .expect("run hogman init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let inv1_out = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &owner_dir)
        .args(["--allow-insecure-http", "--json", "invite", "--pen", "homelab"])
        .output()
        .await
        .expect("run invite 1");
    assert!(inv1_out.status.success());
    let inv1_json: Value = serde_json::from_slice(&inv1_out.stdout).unwrap();
    let tok1 = inv1_json["invite_token_oob"].as_str().unwrap().to_owned();

    let inv2_out = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &owner_dir)
        .args(["--allow-insecure-http", "--json", "invite", "--pen", "homelab"])
        .output()
        .await
        .expect("run invite 2");
    assert!(inv2_out.status.success());
    let inv2_json: Value = serde_json::from_slice(&inv2_out.stdout).unwrap();
    let tok2 = inv2_json["invite_token_oob"].as_str().unwrap().to_owned();

    // 2. Personal `hogman join` prints ONLY hardcoded official Chrome & Firefox store URLs.
    let mut join_personal = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &personal_dir)
        .args([
            "--allow-insecure-http",
            "join",
            "--handle",
            "bob",
            "--stdin",
            "--registry",
            &reg_url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn personal join");
    join_personal
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{tok1}\n").as_bytes())
        .await
        .unwrap();
    let personal_out = join_personal.wait_with_output().await.unwrap();
    assert!(
        personal_out.status.success(),
        "personal join failed: {}",
        String::from_utf8_lossy(&personal_out.stderr)
    );
    let personal_stdout = String::from_utf8_lossy(&personal_out.stdout);
    assert!(
        personal_stdout.contains(OFFICIAL_CHROME_WEB_STORE_URL),
        "personal join must print official Chrome Web Store URL:\n{personal_stdout}"
    );
    assert!(
        personal_stdout.contains(OFFICIAL_FIREFOX_ADDONS_URL),
        "personal join must print official Firefox Add-ons URL:\n{personal_stdout}"
    );

    // 3. Server `hogman join --server` MUST NOT print browser extension install hints.
    let mut join_server = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &server_dir)
        .args([
            "--allow-insecure-http",
            "join",
            "--handle",
            "nas",
            "--server",
            "--stdin",
            "--registry",
            &reg_url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn server join");
    join_server
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{tok2}\n").as_bytes())
        .await
        .unwrap();
    let server_out = join_server.wait_with_output().await.unwrap();
    assert!(
        server_out.status.success(),
        "server join failed: {}",
        String::from_utf8_lossy(&server_out.stderr)
    );
    let server_stdout = String::from_utf8_lossy(&server_out.stdout);
    assert!(
        !server_stdout.contains(OFFICIAL_CHROME_WEB_STORE_URL),
        "server join must not print Chrome extension store URL:\n{server_stdout}"
    );
    assert!(
        !server_stdout.contains(OFFICIAL_FIREFOX_ADDONS_URL),
        "server join must not print Firefox extension store URL:\n{server_stdout}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn post_enrollment_auto_setup_handles_personal_server_and_non_fatal_fallbacks() {
    let tmp = make_temp_dir("auto-setup");
    let home = tmp.join("home");
    let state_dir = tmp.join("state");
    let agents_dir = tmp.join("LaunchAgents");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(
        home.join("Library")
            .join("Application Support")
            .join("Google")
            .join("Chrome"),
    )
    .unwrap();
    let ok_hogman = bin_dir.join("hogman");
    let ok_hostd = bin_dir.join("hogman-hostd");
    std::fs::write(&ok_hogman, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::write(&ok_hostd, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ok_hogman, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&ok_hostd, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let svc_env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(home.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: state_dir.clone(),
        explicit_state_dir: false,
        service_dir_override: Some(agents_dir.clone()),
        uid: Some(501),
    };
    let browser_env = BrowserSetupEnv {
        platform: BrowserPlatform::MacOs,
        home_dir: Some(home),
        xdg_config_home: None,
        local_app_data: None,
        app_data: None,
        state_dir,
    };

    // 1. Personal init/join auto-installs daemon + Chrome manifest with transparent lines.
    let personal = run_post_enrollment_setup(
        &svc_env,
        &browser_env,
        &RecordingRunner::default(),
        true,
        false,
        true,
        &ok_hogman,
        None,
    );
    assert!(personal.warning_lines.is_empty(), "{personal:?}");
    assert!(
        personal
            .info_lines
            .iter()
            .any(|l| l.contains("network.hogman.daemon") && l.contains("hogman service status|stop|uninstall"))
    );
    assert!(
        personal
            .info_lines
            .iter()
            .any(|l| l.contains("Browser Native Messaging registered for: Chrome"))
    );

    // 2. Server join auto-installs hostd when sibling exists (no browser-setup).
    let srv = run_post_enrollment_setup(
        &svc_env,
        &browser_env,
        &RecordingRunner::default(),
        false,
        true,
        false,
        &ok_hogman,
        Some(&ok_hostd),
    );
    assert!(srv.warning_lines.is_empty(), "{srv:?}");
    assert!(
        srv.info_lines
            .iter()
            .any(|l| l.contains("network.hogman.hostd"))
    );

    // 3. Server join prints a clean hint when sibling hogman-hostd is absent.
    let srv_missing = run_post_enrollment_setup(
        &svc_env,
        &browser_env,
        &RecordingRunner::default(),
        false,
        true,
        false,
        &ok_hogman,
        None,
    );
    assert!(
        srv_missing
            .info_lines
            .iter()
            .any(|l| l.contains("hogman service install --hostd"))
    );

    // 4. Non-fatal fallback warns cleanly if binary fails #4401 writable check.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bad_bin = bin_dir.join("hogman-writable");
        std::fs::write(&bad_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&bad_bin, std::fs::Permissions::from_mode(0o775)).unwrap();

        let fallback = run_post_enrollment_setup(
            &svc_env,
            &browser_env,
            &RecordingRunner::default(),
            true,
            false,
            true,
            &bad_bin,
            None,
        );
        assert_eq!(fallback.warning_lines.len(), 2, "{fallback:?}");
        assert!(fallback.warning_lines[0].contains("writable"));
        assert!(fallback.warning_lines[1].contains("writable"));
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
