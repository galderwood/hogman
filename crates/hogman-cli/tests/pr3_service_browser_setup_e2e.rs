//! End-to-End Integration Tests for PR 3 (`#4396`, `#4401`, `#4404`):
//! - Real subprocess execution of `<state_dir>/bin/hogman-native-host` symlink (`argv[0]`
//!   multi-call dispatch before `clap`), serving live read-only snapshots from a `0600`
//!   `UnixDaemonSnapshotServer` for official Chrome and Firefox origins.
//! - Fail-closed caller origin enforcement rejecting missing, unknown, wildcard, malformed,
//!   and `.v2` manifest origins BEFORE touching the daemon socket or stdout.
//! - Pure V2 `hogman browser-setup` + `hogman service` post-enrollment auto-setup and
//!   non-fatal fallbacks in isolated `TempDir`s (never touching host `~/Library` or `~/.config`).

#![forbid(unsafe_code)]

#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Stdio;
use std::sync::Mutex;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use serde_json::Value;
#[cfg(unix)]
use tokio::process::Command;

#[cfg(unix)]
use hogman_cli::browser_setup::{BrowserSetupInstallRequest, install_browser_setup};
use hogman_cli::browser_setup::{BrowserPlatform, BrowserSetupEnv};
use hogman_cli::cli::run_post_enrollment_setup;
#[cfg(unix)]
use hogman_cli::native_host::{
    AllowedOrigins, NativeHostSnapshot, NativePenEntry, OFFICIAL_CHROME_EXTENSION_IDS,
    OFFICIAL_FIREFOX_EXTENSION_IDS, read_native_frame, write_native_frame,
};
use hogman_cli::service::{CmdOutput, CommandRunner, ServiceEnv, ServicePlatform};

#[cfg(unix)]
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
#[cfg(unix)]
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
    // Warm up the freshly copied binary once before timed assertions so macOS first-exec
    // kernel code-signature page assessment does not consume the 5 s native-host reply budget (I-161).
    let warm = std::process::Command::new(&dst)
        .arg("--version")
        .output()
        .expect("warm up staged hogman binary with --version");
    assert!(
        warm.status.success(),
        "staged hogman --version warm-up failed: {}",
        String::from_utf8_lossy(&warm.stderr)
    );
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
    let ff_decoded: NativeHostSnapshot =
        serde_json::from_slice(&ff_reply).expect("decode snapshot");
    assert_eq!(ff_decoded, expected_snap);
    drop(ff_stdin);
    let ff_status = tokio::time::timeout(Duration::from_secs(5), ff_child.wait())
        .await
        .expect("timeout waiting for Firefox child exit")
        .expect("wait");
    assert!(
        ff_status.success(),
        "Firefox native-host exited with {ff_status}"
    );

    // 3. Unauthorized origins MUST fail closed immediately with non-zero exit & zero stdout!
    let bad_invocations: Vec<Vec<String>> = vec![
        vec![],
        vec!["chrome-extension://*/".to_owned()],
        vec!["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_owned()],
        vec![format!(
            "chrome-extension://{}",
            OFFICIAL_CHROME_EXTENSION_IDS[0]
        )],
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
    std::fs::write(&ok_hogman, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ok_hogman, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let svc_env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(home.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: state_dir.clone(),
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

    // 1. Personal init/join auto-installs unified daemon + Chrome manifest with transparent lines.
    let personal = run_post_enrollment_setup(
        &svc_env,
        &browser_env,
        &RecordingRunner::default(),
        true,
        true,
        &ok_hogman,
    );
    assert!(personal.warning_lines.is_empty(), "{personal:?}");
    let daemon_label =
        hogman_cli::service::launchd::launchd_label(hogman_cli::service::ServiceKind::Daemon);
    let hostd_label =
        hogman_cli::service::launchd::launchd_label(hogman_cli::service::ServiceKind::Hostd);
    let hostd_plist_name = format!("{hostd_label}.plist");
    assert!(
        personal
            .info_lines
            .iter()
            .any(|l| l.contains(daemon_label)
                && l.contains("hogman service status|stop|uninstall"))
    );
    assert!(
        personal
            .info_lines
            .iter()
            .any(|l| l.contains("Browser Native Messaging registered for: Chrome"))
    );

    // 2. Unified post-enrollment retires any legacy per-user hostd plist while installing daemon.
    let legacy_hostd_plist = agents_dir.join(&hostd_plist_name);
    std::fs::write(&legacy_hostd_plist, b"<plist/>").unwrap();
    let migrated = run_post_enrollment_setup(
        &svc_env,
        &browser_env,
        &RecordingRunner::default(),
        true,
        false,
        &ok_hogman,
    );
    assert!(migrated.warning_lines.is_empty(), "{migrated:?}");
    assert!(
        !legacy_hostd_plist.exists(),
        "post-enrollment unified setup must retire legacy per-user hostd plist"
    );
    assert!(
        migrated
            .info_lines
            .iter()
            .any(|l| l.contains("Retired legacy per-user hogman-hostd")
                && l.contains(&hostd_plist_name))
    );

    // 3. Non-fatal fallback warns cleanly if binary fails #4401 writable check.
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
            true,
            &bad_bin,
        );
        assert_eq!(fallback.warning_lines.len(), 2, "{fallback:?}");
        assert!(fallback.warning_lines[0].contains("writable"));
        assert!(fallback.warning_lines[1].contains("writable"));
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
