use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::transport::{MAX_DAEMON_IPC_BYTES, decode_daemon_snapshot_bytes};
use super::*;

#[tokio::test]
async fn u32_le_framing_roundtrip_and_oversized_rejection() {
    let snap = NativeHostSnapshot::v2(vec![
        NativePenEntry::new("myfarm", "pens.example", 54321, true).expect("entry"),
    ]);
    let mut wire = Vec::new();
    write_native_frame(&mut wire, &snap)
        .await
        .expect("write frame");

    let expected_len = (wire.len() - 4) as u32;
    assert_eq!(&wire[..4], &expected_len.to_le_bytes());

    let mut cursor = io::Cursor::new(wire);
    let raw = read_native_frame(&mut cursor)
        .await
        .expect("read frame")
        .expect("some frame");
    let decoded: NativeHostSnapshot = serde_json::from_slice(&raw).expect("decode json");
    assert_eq!(decoded, snap);

    // Oversized incoming u32 LE length must be rejected before allocation.
    let mut bogus = io::Cursor::new((MAX_INCOMING_NATIVE_FRAME_BYTES as u32 + 1).to_le_bytes());
    let err = read_native_frame(&mut bogus)
        .await
        .expect_err("must reject oversized frame");
    assert!(matches!(err, NativeHostError::FrameTooLarge { .. }));
}

#[derive(Debug)]
struct StaticSnapshotSource(NativeHostSnapshot);

impl DaemonSnapshotSource for StaticSnapshotSource {
    fn fetch_snapshot(&self) -> SnapshotFuture<'_> {
        let snap = self.0.clone();
        Box::pin(async move { Ok(snap) })
    }
}

#[tokio::test]
async fn watch_notification_during_partial_stdin_frame_causes_zero_corruption() {
    let initial = NativeHostSnapshot::v2(vec![
        NativePenEntry::new("bar", "pens.example", 50001, true).expect("entry"),
    ]);
    let update1 = NativeHostSnapshot::v2(vec![
        NativePenEntry::new("bar", "pens.example", 50002, true).expect("entry"),
    ]);
    let update2 = NativeHostSnapshot::v2(vec![
        NativePenEntry::new("bar", "pens.example", 50003, true).expect("entry"),
    ]);

    let source: Arc<dyn DaemonSnapshotSource> = Arc::new(StaticSnapshotSource(initial.clone()));
    let (watch_tx, watch_rx) = watch::channel(initial.clone());
    let (mut browser_tx, host_rx) = tokio::io::duplex(4096);
    let (host_tx, mut browser_rx) = tokio::io::duplex(4096);
    let cancel = CancellationToken::new();

    let task = tokio::spawn(run_native_host_loop(
        host_rx,
        host_tx,
        source,
        Some(watch_rx),
        cancel,
    ));

    // Subscribe to watch notifications.
    write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "watch" }))
        .await
        .expect("write watch");
    let raw0 = read_native_frame(&mut browser_rx)
        .await
        .expect("read initial")
        .expect("frame");
    assert_eq!(
        serde_json::from_slice::<NativeHostSnapshot>(&raw0).unwrap(),
        initial
    );

    // Prepare a complete wire frame for `list_pens`, then drip-feed it across concurrent watch updates.
    let mut list_wire = Vec::new();
    write_native_frame(&mut list_wire, &serde_json::json!({ "op": "list_pens" }))
        .await
        .expect("encode list_pens");
    assert!(list_wire.len() > 10);

    // Part 1: only 2 bytes of the 4-byte u32 LE length prefix.
    browser_tx.write_all(&list_wire[..2]).await.unwrap();
    browser_tx.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Fire watch update #1 while reader is mid-length-prefix!
    watch_tx.send(update1.clone()).unwrap();
    let raw1 = tokio::time::timeout(Duration::from_secs(1), read_native_frame(&mut browser_rx))
        .await
        .expect("watch update1 timeout")
        .expect("read update1")
        .expect("frame");
    assert_eq!(
        serde_json::from_slice::<NativeHostSnapshot>(&raw1).unwrap(),
        update1
    );

    // Part 2: rest of length prefix + half of JSON payload.
    let mid = 4 + (list_wire.len() - 4) / 2;
    browser_tx.write_all(&list_wire[2..mid]).await.unwrap();
    browser_tx.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Fire watch update #2 while reader is mid-payload!
    watch_tx.send(update2.clone()).unwrap();
    let raw2 = tokio::time::timeout(Duration::from_secs(1), read_native_frame(&mut browser_rx))
        .await
        .expect("watch update2 timeout")
        .expect("read update2")
        .expect("frame");
    assert_eq!(
        serde_json::from_slice::<NativeHostSnapshot>(&raw2).unwrap(),
        update2
    );

    // Part 3: final bytes of the `list_pens` frame.
    browser_tx.write_all(&list_wire[mid..]).await.unwrap();
    browser_tx.flush().await.unwrap();

    let raw_list =
        tokio::time::timeout(Duration::from_secs(1), read_native_frame(&mut browser_rx))
            .await
            .expect("list_pens reply timeout")
            .expect("read list_pens")
            .expect("frame");
    assert_eq!(
        serde_json::from_slice::<NativeHostSnapshot>(&raw_list).unwrap(),
        initial
    );

    drop(browser_tx);
    task.await.expect("join").expect("clean exit");
}

#[tokio::test]
async fn watch_sender_drop_disables_watch_cleanly_without_spinning_or_starving_stdin() {
    let initial = NativeHostSnapshot::v2(vec![
        NativePenEntry::new("bar", "pens.example", 50010, true).expect("entry"),
    ]);
    let source: Arc<dyn DaemonSnapshotSource> = Arc::new(StaticSnapshotSource(initial.clone()));
    let (watch_tx, watch_rx) = watch::channel(initial.clone());
    let (mut browser_tx, host_rx) = tokio::io::duplex(4096);
    let (host_tx, mut browser_rx) = tokio::io::duplex(4096);
    let cancel = CancellationToken::new();

    let task = tokio::spawn(run_native_host_loop(
        host_rx,
        host_tx,
        source,
        Some(watch_rx),
        cancel,
    ));

    write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "watch" }))
        .await
        .expect("write watch");
    let _ = read_native_frame(&mut browser_rx).await.unwrap().unwrap();

    // Drop watch sender -> loop must disable watch_rx instead of spinning on Err(_).
    drop(watch_tx);
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Stdin must remain responsive (no starvation).
    write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "list_pens" }))
        .await
        .expect("write list_pens");
    let raw = tokio::time::timeout(Duration::from_millis(500), read_native_frame(&mut browser_rx))
        .await
        .expect("stdin starved after watch sender drop")
        .expect("read list_pens")
        .expect("frame");
    assert_eq!(
        serde_json::from_slice::<NativeHostSnapshot>(&raw).unwrap(),
        initial
    );

    // Sending `watch` again after sender drop must stay idle and keep stdin responsive.
    write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "watch" }))
        .await
        .expect("write watch again");
    let _ = tokio::time::timeout(Duration::from_millis(500), read_native_frame(&mut browser_rx))
        .await
        .expect("second watch reply timeout")
        .expect("read second watch")
        .expect("frame");

    write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "list_pens" }))
        .await
        .expect("write second list_pens");
    let raw2 =
        tokio::time::timeout(Duration::from_millis(500), read_native_frame(&mut browser_rx))
            .await
            .expect("second list_pens starved")
            .expect("read second list_pens")
            .expect("frame");
    assert_eq!(
        serde_json::from_slice::<NativeHostSnapshot>(&raw2).unwrap(),
        initial
    );

    drop(browser_tx);
    task.await.expect("join").expect("clean exit");
}

#[test]
fn decode_daemon_snapshot_enforces_max_ipc_bytes_and_validates_windows_pipe_names() {
    let valid = NativeHostSnapshot::v2(vec![
        NativePenEntry::new("42farm", "pens.example", 54321, true).expect("entry"),
    ]);
    let valid_bytes = serde_json::to_vec(&valid).unwrap();
    assert_eq!(decode_daemon_snapshot_bytes(&valid_bytes).unwrap(), valid);

    let oversized = vec![b' '; MAX_DAEMON_IPC_BYTES + 1];
    let err = decode_daemon_snapshot_bytes(&oversized)
        .expect_err("must reject oversized daemon IPC payload");
    assert!(matches!(
        err,
        NativeHostError::FrameTooLarge {
            len,
            max: MAX_DAEMON_IPC_BYTES
        } if len == MAX_DAEMON_IPC_BYTES + 1
    ));

    validate_windows_pipe_name(r"\\.\pipe\hogman-v2-daemon").expect("valid local pipe");
    for bad in [
        r"\\attacker\pipe\hogman-v2-daemon",
        r"\\.\pipe\",
        r"\\.\pipe\sub\pipe",
        r"\\.\pipe\sub/pipe",
        r"\\.\pipe\..\other",
        r"\\.\pipe\bad\0name",
        "hogman-v2-daemon",
    ] {
        let err = validate_windows_pipe_name(bad)
            .expect_err(&format!("expected pipe rejection for {bad:?}"));
        assert!(matches!(err, NativeHostError::InsecureDaemonSocket(_)));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_daemon_socket_bind_uses_atomic_staging_and_refuses_non_sockets_or_symlinks() {
    use std::os::unix::fs::PermissionsExt;

    let mut rand_bytes = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_bytes)
        .unwrap();
    let base = std::env::temp_dir().join(format!("hm-st-{}", hex::encode(rand_bytes)));
    std::fs::create_dir_all(&base).unwrap();
    let sock_path = base.join("daemon.sock");
    let snap1 = NativeHostSnapshot::v2(vec![
        NativePenEntry::new("bar", "pens.example", 54321, true).expect("entry"),
    ]);
    let snap2 = NativeHostSnapshot::v2(vec![
        NativePenEntry::new("42farm", "pens.example", 54322, true).expect("entry"),
    ]);

    // 1. Existing regular file at socket path MUST NOT be unlinked or replaced.
    std::fs::write(&sock_path, b"do-not-delete").unwrap();
    let file_err = UnixDaemonSnapshotServer::bind(sock_path.clone(), snap1.clone())
        .expect_err("must refuse regular file at socket path");
    assert!(matches!(file_err, NativeHostError::InsecureDaemonSocket(_)));
    assert_eq!(std::fs::read(&sock_path).unwrap(), b"do-not-delete");
    std::fs::remove_file(&sock_path).unwrap();

    // 2. Existing symlink at socket path MUST be refused.
    let decoy = base.join("decoy");
    std::fs::write(&decoy, b"decoy").unwrap();
    std::os::unix::fs::symlink(&decoy, &sock_path).unwrap();
    let link_err = UnixDaemonSnapshotServer::bind(sock_path.clone(), snap1.clone())
        .expect_err("must refuse symlink at socket path");
    assert!(matches!(link_err, NativeHostError::InsecureDaemonSocket(_)));
    std::fs::remove_file(&sock_path).unwrap();

    // 3. Symlink parent directory MUST be refused.
    let real_dir = base.join("real");
    std::fs::create_dir_all(&real_dir).unwrap();
    let sym_dir = base.join("symdir");
    std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
    let sym_parent_err =
        UnixDaemonSnapshotServer::bind(sym_dir.join("daemon.sock"), snap1.clone())
            .expect_err("must refuse symlink parent dir");
    assert!(matches!(
        sym_parent_err,
        NativeHostError::InsecureDaemonSocket(_)
    ));

    // 4. Normal atomic bind tightens parent to 0o700, socket to 0o600, cleans staging dir.
    std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let real_sock = real_dir.join("daemon.sock");
    let srv1 =
        UnixDaemonSnapshotServer::bind(real_sock.clone(), snap1.clone()).expect("bind srv1");
    assert_eq!(
        std::fs::symlink_metadata(&real_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::symlink_metadata(&real_sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    // No leftover `.s-*` staging directories.
    let leftover: Vec<_> = std::fs::read_dir(&real_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".s-"))
        .collect();
    assert!(leftover.is_empty(), "leftover staging dirs: {leftover:?}");

    let src = UnixSocketSnapshotSource::new(real_sock.clone());
    assert_eq!(src.fetch_snapshot().await.unwrap(), snap1);

    // 5. Re-binding over an existing socket atomically replaces it with zero gap.
    let srv2 =
        UnixDaemonSnapshotServer::bind(real_sock.clone(), snap2.clone()).expect("bind srv2");
    assert_eq!(src.fetch_snapshot().await.unwrap(), snap2);

    srv2.shutdown().await;
    srv1.shutdown().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn official_extension_allowlist_and_caller_origin_verification_fail_closed() {
    use std::ffi::OsStr;
    use std::path::Path;

    let allowed = AllowedOrigins::official();
    assert_eq!(allowed.chrome_ids(), &["mgokdogedagoejnjmjpmbcmicbmhplkk"]);
    assert_eq!(allowed.firefox_ids(), &["hogman-browser@hogman.network"]);

    // Official Chrome origin accepted (macOS/Linux + Windows --parent-window ordering).
    let chrome_ok = verify_browser_caller_origin(
        &["chrome-extension://mgokdogedagoejnjmjpmbcmicbmhplkk/".to_owned()],
        &allowed,
    )
    .expect("official Chrome origin");
    assert_eq!(
        chrome_ok,
        BrowserCallerOrigin::Chrome {
            extension_id: "mgokdogedagoejnjmjpmbcmicbmhplkk".to_owned(),
            parent_window: None,
        }
    );

    let chrome_win = verify_browser_caller_origin(
        &[
            "--parent-window=987654".to_owned(),
            "chrome-extension://mgokdogedagoejnjmjpmbcmicbmhplkk/".to_owned(),
        ],
        &allowed,
    )
    .expect("official Chrome Windows origin with --parent-window");
    assert_eq!(
        chrome_win,
        BrowserCallerOrigin::Chrome {
            extension_id: "mgokdogedagoejnjmjpmbcmicbmhplkk".to_owned(),
            parent_window: Some("987654".to_owned()),
        }
    );

    // Official Firefox origin accepted.
    #[cfg(unix)]
    let ff_manifest = "/usr/local/share/mozilla/native-messaging-hosts/network.hogman.browser.json";
    #[cfg(windows)]
    let ff_manifest = r"C:\ProgramData\hogman\firefox\network.hogman.browser.json";
    let ff_ok = verify_browser_caller_origin(
        &[
            ff_manifest.to_owned(),
            "hogman-browser@hogman.network".to_owned(),
        ],
        &allowed,
    )
    .expect("official Firefox origin");
    assert_eq!(
        ff_ok,
        BrowserCallerOrigin::Firefox {
            manifest_path: ff_manifest.to_owned(),
            extension_id: "hogman-browser@hogman.network".to_owned(),
        }
    );

    // Fail-closed rejections: missing, unknown, wildcard, malformed, extra args, traversal.
    let rejected: Vec<Vec<&str>> = vec![
        vec![],
        vec!["chrome-extension://*/"],
        vec!["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"],
        vec!["chrome-extension://mgokdogedagoejnjmjpmbcmicbmhplkk"], // missing trailing slash
        vec!["chrome-extension://mgokdogedagoejnjmjpmbcmicbmhplkk/popup.html"], // extra path
        vec!["chrome-extension://MGOKDOGEDAGOEJNJMJPMBCMICBMHPLKK/"], // uppercase
        vec!["--parent-window=123"], // missing origin
        vec![
            "chrome-extension://mgokdogedagoejnjmjpmbcmicbmhplkk/",
            "--parent-window=notanumber",
        ],
        vec![
            "chrome-extension://mgokdogedagoejnjmjpmbcmicbmhplkk/",
            "--evil-flag",
        ],
        vec![
            "chrome-extension://mgokdogedagoejnjmjpmbcmicbmhplkk/",
            "--parent-window=1",
            "extra",
        ],
        vec![
            "network.hogman.browser.json", // relative path
            "hogman-browser@hogman.network",
        ],
        vec![
            "/tmp/../etc/network.hogman.browser.json", // traversal
            "hogman-browser@hogman.network",
        ],
        vec![
            "/tmp/other.json", // wrong manifest basename
            "hogman-browser@hogman.network",
        ],
        vec![
            "/tmp/network.hogman.browser.v2.json", // forbidden V2 suffix
            "hogman-browser@hogman.network",
        ],
        vec![ff_manifest, "evil@attacker.example"],
        vec![ff_manifest, "*"],
        vec![ff_manifest, "hogman-browser@hogman.network", "extra"],
        vec!["chrome-extension://mgokdogedagoejnjmjpmbcmicbmhplkk/\n"],
    ];
    for case in rejected {
        let owned: Vec<String> = case.iter().map(|s| (*s).to_owned()).collect();
        let err = verify_browser_caller_origin(&owned, &allowed)
            .expect_err(&format!("must fail closed for {case:?}"));
        assert!(
            matches!(err, NativeHostError::UnauthorizedCallerOrigin(_)),
            "expected UnauthorizedCallerOrigin for {case:?}, got {err:?}"
        );
    }

    // On Unix, backslash is a literal filename char (NOT a path separator), so a crafted path
    // like `/tmp/foo\network.hogman.browser.json` MUST be rejected!
    #[cfg(unix)]
    {
        let err = verify_browser_caller_origin(
            &[
                r"/tmp/foo\network.hogman.browser.json".to_owned(),
                "hogman-browser@hogman.network".to_owned(),
            ],
            &allowed,
        )
        .expect_err("Unix must not split Firefox manifest path on backslash");
        assert!(
            matches!(err, NativeHostError::UnauthorizedCallerOrigin(_)),
            "expected UnauthorizedCallerOrigin, got {err:?}"
        );
    }

    // argv[0] multi-call launcher detection.
    assert!(is_native_host_argv0(OsStr::new("hogman-native-host")));
    assert!(is_native_host_argv0(OsStr::new("/var/lib/hogman/bin/hogman-native-host")));
    assert!(is_native_host_argv0(OsStr::new(r"C:\hogman\bin\hogman-native-host.exe")));
    assert!(is_native_host_argv0(OsStr::new("HOGMAN-NATIVE-HOST.EXE")));
    assert!(!is_native_host_argv0(OsStr::new("hogman")));
    assert!(!is_native_host_argv0(OsStr::new("/usr/local/bin/hogman")));
    assert!(!is_native_host_argv0(OsStr::new("hogman-native-host-v2")));

    // Manifest builders reject wildcards, invalid IDs, empty lists, and relative paths.
    #[cfg(unix)]
    let abs_bin = Path::new("/opt/hogman/bin/hogman-native-host");
    #[cfg(windows)]
    let abs_bin = Path::new(r"C:\hogman\bin\hogman-native-host.exe");

    let chrome_json = chrome_native_manifest_json(abs_bin, OFFICIAL_CHROME_EXTENSION_IDS)
        .expect("official chrome manifest");
    let chrome_val: serde_json::Value = serde_json::from_str(&chrome_json).unwrap();
    assert_eq!(chrome_val["name"], "network.hogman.browser");
    assert_eq!(
        chrome_val["allowed_origins"],
        serde_json::json!(["chrome-extension://mgokdogedagoejnjmjpmbcmicbmhplkk/"])
    );

    let ff_json = firefox_native_manifest_json(abs_bin, OFFICIAL_FIREFOX_EXTENSION_IDS)
        .expect("official firefox manifest");
    let ff_val: serde_json::Value = serde_json::from_str(&ff_json).unwrap();
    assert_eq!(ff_val["name"], "network.hogman.browser");
    assert_eq!(
        ff_val["allowed_extensions"],
        serde_json::json!(["hogman-browser@hogman.network"])
    );

    assert!(chrome_native_manifest_json(abs_bin, &[]).is_err());
    assert!(chrome_native_manifest_json(abs_bin, &["*"]).is_err());
    assert!(chrome_native_manifest_json(Path::new("relative/hogman-native-host"), OFFICIAL_CHROME_EXTENSION_IDS).is_err());
    assert!(firefox_native_manifest_json(abs_bin, &[]).is_err());
    assert!(firefox_native_manifest_json(abs_bin, &["*"]).is_err());
    assert!(firefox_native_manifest_json(Path::new("relative/hogman-native-host"), OFFICIAL_FIREFOX_EXTENSION_IDS).is_err());

    // Windows verbatim prefix `\\?\` is stripped cleanly in Chrome and Firefox manifest `path`.
    let win_verbatim = Path::new(r"\\?\C:\ProgramData\hogman\bin\hogman-native-host.exe");
    let win_chrome: serde_json::Value = serde_json::from_str(
        &chrome_native_manifest_json(win_verbatim, OFFICIAL_CHROME_EXTENSION_IDS).unwrap(),
    )
    .unwrap();
    assert_eq!(
        win_chrome["path"],
        r"C:\ProgramData\hogman\bin\hogman-native-host.exe"
    );
    let win_ff: serde_json::Value = serde_json::from_str(
        &firefox_native_manifest_json(win_verbatim, OFFICIAL_FIREFOX_EXTENSION_IDS).unwrap(),
    )
    .unwrap();
    assert_eq!(
        win_ff["path"],
        r"C:\ProgramData\hogman\bin\hogman-native-host.exe"
    );

    // Debug/test `HOGMAN_DEV_EXT_IDS` parser accepts valid Chrome + Firefox IDs and rejects wildcards.
    let dev_allowed = AllowedOrigins::from_dev_env_str(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, hogman-browser-staging@pens.staging.example",
    )
    .expect("valid dev env IDs parse");
    assert!(
        dev_allowed
            .chrome_ids()
            .contains(&"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned())
    );
    assert!(
        dev_allowed
            .firefox_ids()
            .contains(&"hogman-browser-staging@pens.staging.example".to_owned())
    );
    assert!(AllowedOrigins::from_dev_env_str("*").is_err());
    assert!(AllowedOrigins::from_dev_env_str("not-valid").is_err());
}
