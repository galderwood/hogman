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

    let raw_list = tokio::time::timeout(Duration::from_secs(1), read_native_frame(&mut browser_rx))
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
    let raw = tokio::time::timeout(
        Duration::from_millis(500),
        read_native_frame(&mut browser_rx),
    )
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
    let _ = tokio::time::timeout(
        Duration::from_millis(500),
        read_native_frame(&mut browser_rx),
    )
    .await
    .expect("second watch reply timeout")
    .expect("read second watch")
    .expect("frame");

    write_native_frame(&mut browser_tx, &serde_json::json!({ "op": "list_pens" }))
        .await
        .expect("write second list_pens");
    let raw2 = tokio::time::timeout(
        Duration::from_millis(500),
        read_native_frame(&mut browser_rx),
    )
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
    let sym_parent_err = UnixDaemonSnapshotServer::bind(sym_dir.join("daemon.sock"), snap1.clone())
        .expect_err("must refuse symlink parent dir");
    assert!(matches!(
        sym_parent_err,
        NativeHostError::InsecureDaemonSocket(_)
    ));

    // 4. Normal atomic bind tightens parent to 0o700, socket to 0o600, cleans staging dir.
    std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let real_sock = real_dir.join("daemon.sock");
    let srv1 = UnixDaemonSnapshotServer::bind(real_sock.clone(), snap1.clone()).expect("bind srv1");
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
    let srv2 = UnixDaemonSnapshotServer::bind(real_sock.clone(), snap2.clone()).expect("bind srv2");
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
        vec!["--parent-window=123"],                                 // missing origin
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
    assert!(is_native_host_argv0(OsStr::new(
        "/var/lib/hogman/bin/hogman-native-host"
    )));
    assert!(is_native_host_argv0(OsStr::new(
        r"C:\hogman\bin\hogman-native-host.exe"
    )));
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
    assert!(
        chrome_native_manifest_json(
            Path::new("relative/hogman-native-host"),
            OFFICIAL_CHROME_EXTENSION_IDS
        )
        .is_err()
    );
    assert!(firefox_native_manifest_json(abs_bin, &[]).is_err());
    assert!(firefox_native_manifest_json(abs_bin, &["*"]).is_err());
    assert!(
        firefox_native_manifest_json(
            Path::new("relative/hogman-native-host"),
            OFFICIAL_FIREFOX_EXTENSION_IDS
        )
        .is_err()
    );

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

#[test]
fn native_share_entry_validation_serialization_and_whole_pen_omission() {
    // 1. Valid shares round-trip cleanly and omit empty fields cleanly.
    let mut pen = NativePenEntry::new("myfarm", "p.hogpen.network", 54321, true).unwrap();
    let root_share = NativeShareEntry::new("photos", "Family Photos", "myfarm", "p.hogpen.network")
        .expect("valid share");
    assert_eq!(root_share.url, "https://photos--myfarm.p.hogpen.network/");

    pen.shares = vec![root_share.clone()];
    let snap = NativeHostSnapshot::v2(vec![pen]);
    snap.validate().expect("valid snapshot with shares");

    let json = serde_json::to_string(&snap).unwrap();
    assert!(json.contains("\"shares\""));
    assert!(json.contains("https://photos--myfarm.p.hogpen.network/"));
    let decoded: NativeHostSnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, snap);

    // 2. Legacy JSON without `shares` still deserializes cleanly, and empty `shares` is omitted.
    let legacy_json = r#"{"ok":true,"version":"2","pens":[{"pen":"myfarm","apex":"p.hogpen.network","port":54321,"up":true}]}"#;
    let legacy_snap: NativeHostSnapshot = serde_json::from_str(legacy_json).unwrap();
    assert!(legacy_snap.pens[0].shares.is_empty());
    let reencoded = serde_json::to_string(&legacy_snap).unwrap();
    assert!(!reencoded.contains("\"shares\""));

    // 3. Reject malformed, mismatched, cross-pen, off-apex, non-https, control-char, or BiDi shares.
    let bad_shares = vec![
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "HTTP".to_owned(),
            url: "http://photos--myfarm.p.hogpen.network/".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "JS".to_owned(),
            url: "javascript:alert(1)".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "No Slash".to_owned(),
            url: "https://photos--myfarm.p.hogpen.network".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "Extra Path".to_owned(),
            url: "https://photos--myfarm.p.hogpen.network/admin/".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "Wrong Pen".to_owned(),
            url: "https://photos--otherpen.p.hogpen.network/".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "Wrong Apex".to_owned(),
            url: "https://photos--myfarm.evil.example/".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "Multi Label".to_owned(),
            url: "https://sub.photos--myfarm.p.hogpen.network/".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "Name Mismatch".to_owned(),
            url: "https://other--myfarm.p.hogpen.network/".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "Three Part".to_owned(),
            url: "https://photos--eng--myfarm.p.hogpen.network/".to_owned(),
        },
        NativeShareEntry {
            name: "admin".to_owned(),
            display_name: "Reserved".to_owned(),
            url: "https://admin--myfarm.p.hogpen.network/".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "Newline".to_owned(),
            url: "https://photos--myfarm.p.hogpen.network/\n".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "   ".to_owned(),
            url: "https://photos--myfarm.p.hogpen.network/".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "BiDi\u{202E}Spoof".to_owned(),
            url: "https://photos--myfarm.p.hogpen.network/".to_owned(),
        },
        NativeShareEntry {
            name: "photos".to_owned(),
            display_name: "x".repeat(65),
            url: "https://photos--myfarm.p.hogpen.network/".to_owned(),
        },
    ];

    for bad in bad_shares {
        let mut p = NativePenEntry::new("myfarm", "p.hogpen.network", 54321, true).unwrap();
        p.shares = vec![bad.clone()];
        let err = NativeHostSnapshot::v2(vec![p])
            .validate()
            .expect_err(&format!("expected validation failure for {bad:?}"));
        assert!(matches!(err, NativeHostError::InvalidSnapshot(_)));
    }

    // 4. Duplicate share URLs within one pen must fail validation.
    let mut dup_pen = NativePenEntry::new("myfarm", "p.hogpen.network", 54321, true).unwrap();
    dup_pen.shares = vec![root_share.clone(), root_share];
    assert!(matches!(
        NativeHostSnapshot::v2(vec![dup_pen]).validate(),
        Err(NativeHostError::InvalidSnapshot(_))
    ));

    // 5. Validation enforces D-56 whole-pen omission invariants (never half-truncated).
    let mut partial_omitted =
        NativePenEntry::new("myfarm", "p.hogpen.network", 54321, true).unwrap();
    partial_omitted.shares =
        vec![NativeShareEntry::new("app001", "App 001", "myfarm", "p.hogpen.network").unwrap()];
    partial_omitted.shares_omitted = true;
    partial_omitted.share_count = 65;
    assert!(matches!(
        NativeHostSnapshot::v2(vec![partial_omitted]).validate(),
        Err(NativeHostError::InvalidSnapshot(_))
    ));

    let mut zero_omitted = NativePenEntry::new("myfarm", "p.hogpen.network", 54321, true).unwrap();
    zero_omitted.shares_omitted = true;
    zero_omitted.share_count = 0;
    assert!(matches!(
        NativeHostSnapshot::v2(vec![zero_omitted]).validate(),
        Err(NativeHostError::InvalidSnapshot(_))
    ));

    let mut mismatched_count =
        NativePenEntry::new("myfarm", "p.hogpen.network", 54321, true).unwrap();
    mismatched_count.shares =
        vec![NativeShareEntry::new("app001", "App 001", "myfarm", "p.hogpen.network").unwrap()];
    mismatched_count.shares_omitted = false;
    mismatched_count.share_count = 2;
    assert!(matches!(
        NativeHostSnapshot::v2(vec![mismatched_count]).validate(),
        Err(NativeHostError::InvalidSnapshot(_))
    ));

    // 6. Exceeding MAX_NATIVE_SHARES_PER_PEN fails validation; omit_shares_to_fit omits the
    //    whole pen (zero partial truncation) while recording the exact share_count.
    let mut big_pen = NativePenEntry::new("myfarm", "p.hogpen.network", 54321, true).unwrap();
    for i in 0..=MAX_NATIVE_SHARES_PER_PEN {
        big_pen.shares.push(
            NativeShareEntry::new(
                format!("app{i:03}"),
                format!("App {i:03}"),
                "myfarm",
                "p.hogpen.network",
            )
            .unwrap(),
        );
    }
    let mut big_snap = NativeHostSnapshot::v2(vec![big_pen]);
    assert!(matches!(
        big_snap.validate(),
        Err(NativeHostError::InvalidSnapshot(_))
    ));
    big_snap.omit_shares_to_fit(MAX_DAEMON_IPC_BYTES);
    big_snap.validate().expect("omitted snapshot is valid");
    assert_eq!(big_snap.pens.len(), 1, "pen entry must never be dropped");
    assert!(
        big_snap.pens[0].shares.is_empty(),
        "must never half-truncate >64 shares"
    );
    assert!(big_snap.pens[0].shares_omitted);
    assert_eq!(
        big_snap.pens[0].share_count as usize,
        MAX_NATIVE_SHARES_PER_PEN + 1
    );
    let omitted_json = serde_json::to_string(&big_snap).unwrap();
    assert!(omitted_json.contains("\"shares_omitted\":true"));
    assert!(omitted_json.contains("\"share_count\":65"));
    assert!(!omitted_json.contains("\"shares\":"));
    let omitted_decoded: NativeHostSnapshot = serde_json::from_str(&omitted_json).unwrap();
    assert_eq!(omitted_decoded, big_snap);

    // 7. Oversized multi-pen snapshot (>256 KiB) omits whole pens largest-first until under
    //    MAX_DAEMON_IPC_BYTES without ever partially truncating any pen or dropping pen ports.
    let mut many_pens = Vec::new();
    for p in 0..60usize {
        let slug = format!("pen{p:03}");
        let mut entry =
            NativePenEntry::new(&slug, "p.hogpen.network", 50000 + p as u16, true).unwrap();
        let count = if p < 55 { MAX_NATIVE_SHARES_PER_PEN } else { 4 };
        for s in 0..count {
            entry.shares.push(
                NativeShareEntry::new(
                    format!("app{s:03}"),
                    format!("Service {p:03}-{s:03} Dashboard"),
                    &slug,
                    "p.hogpen.network",
                )
                .unwrap(),
            );
        }
        entry.share_count = count as u32;
        many_pens.push(entry);
    }
    let mut oversized_snap = NativeHostSnapshot::v2(many_pens);
    let raw_size = serde_json::to_vec(&oversized_snap).unwrap().len();
    assert!(
        raw_size > MAX_DAEMON_IPC_BYTES,
        "fixture must exceed 256 KiB (got {raw_size} bytes)"
    );
    oversized_snap.omit_shares_to_fit(MAX_DAEMON_IPC_BYTES);
    oversized_snap
        .validate()
        .expect("fitted multi-pen snapshot is valid");
    let fitted_size = serde_json::to_vec(&oversized_snap).unwrap().len();
    assert!(
        fitted_size <= MAX_DAEMON_IPC_BYTES,
        "fitted snapshot must be <= 256 KiB (got {fitted_size} bytes)"
    );
    assert_eq!(
        oversized_snap.pens.len(),
        60,
        "every pen entry must stay intact"
    );
    assert!(
        oversized_snap.pens.iter().any(|p| p.shares_omitted),
        "at least one large pen must be wholly omitted"
    );
    for (p, entry) in oversized_snap.pens.iter().enumerate() {
        let expected_count = if p < 55 { MAX_NATIVE_SHARES_PER_PEN } else { 4 };
        assert_eq!(entry.share_count as usize, expected_count);
        if entry.shares_omitted {
            assert!(
                entry.shares.is_empty(),
                "omitted pen {} must have empty shares (never partially truncated)",
                entry.pen
            );
        } else {
            assert_eq!(
                entry.shares.len(),
                expected_count,
                "retained pen {} must keep ALL {} shares (never partially truncated)",
                entry.pen,
                expected_count
            );
        }
    }
    // The 5 small (4-share) pens must remain intact since 64-share pens are omitted first.
    for entry in &oversized_snap.pens[55..] {
        assert!(!entry.shares_omitted);
        assert_eq!(entry.shares.len(), 4);
    }
}

#[test]
fn d131_native_exit_entry_validation_serialization_and_omit_shares_preservation() {
    use super::{MAX_NATIVE_EXITS_TOTAL, NativeExitEntry};

    // 1. Valid exits serialize cleanly; empty exits omitted; legacy JSON without exits deserializes.
    let pen = NativePenEntry::new("home-pen", "p.hogpen.network", 54321, true).unwrap();
    let exit_with_provider = NativeExitEntry {
        pen: "home-pen".to_owned(),
        name: "home-exit".to_owned(),
        service: "home-exit".to_owned(),
        provider: Some("@alice/home-mini".to_owned()),
        port: 1080,
        up: true,
    };
    let exit_no_provider = NativeExitEntry {
        pen: "home-pen".to_owned(),
        name: "backup-exit".to_owned(),
        service: "socks5".to_owned(),
        provider: None,
        port: 1081,
        up: false,
    };
    let mut snap = NativeHostSnapshot::v2(vec![pen.clone()]);
    assert!(!serde_json::to_string(&snap).unwrap().contains("\"exits\""));

    snap.exits = vec![exit_with_provider.clone(), exit_no_provider.clone()];
    snap.validate().expect("valid exits snapshot");
    let json = serde_json::to_string(&snap).unwrap();
    assert!(json.contains("\"exits\""));
    assert!(json.contains("\"@alice/home-mini\""));
    let decoded: NativeHostSnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, snap);

    let legacy = r#"{"ok":true,"version":"2","pens":[{"pen":"home-pen","apex":"p.hogpen.network","port":54321,"up":true}]}"#;
    let legacy_decoded: NativeHostSnapshot = serde_json::from_str(legacy).unwrap();
    assert!(legacy_decoded.exits.is_empty());

    // 2. Reject invalid pen/name/service slugs, port < 1024, bad provider strings, duplicates, >64 exits.
    let bad_exits = vec![
        NativeExitEntry {
            pen: "bad--pen".to_owned(),
            ..exit_with_provider.clone()
        },
        NativeExitEntry {
            name: "ab".to_owned(),
            ..exit_with_provider.clone()
        },
        NativeExitEntry {
            service: "BAD".to_owned(),
            ..exit_with_provider.clone()
        },
        NativeExitEntry {
            port: 1023,
            ..exit_with_provider.clone()
        },
        NativeExitEntry {
            port: 0,
            ..exit_with_provider.clone()
        },
        NativeExitEntry {
            provider: Some("   ".to_owned()),
            ..exit_with_provider.clone()
        },
        NativeExitEntry {
            provider: Some("@alice/\u{202E}spoof".to_owned()),
            ..exit_with_provider.clone()
        },
        NativeExitEntry {
            provider: Some("@".to_owned() + &"a".repeat(64)),
            ..exit_with_provider.clone()
        },
    ];
    for bad in bad_exits {
        let mut s = NativeHostSnapshot::v2(vec![pen.clone()]);
        s.exits = vec![bad.clone()];
        assert!(
            matches!(s.validate(), Err(NativeHostError::InvalidSnapshot(_))),
            "expected validation failure for {bad:?}"
        );
    }

    let mut dup_snap = NativeHostSnapshot::v2(vec![pen.clone()]);
    dup_snap.exits = vec![exit_with_provider.clone(), exit_with_provider.clone()];
    assert!(matches!(
        dup_snap.validate(),
        Err(NativeHostError::InvalidSnapshot(_))
    ));

    let mut overcap_snap = NativeHostSnapshot::v2(vec![pen]);
    overcap_snap.exits = (0..=MAX_NATIVE_EXITS_TOTAL)
        .map(|i| NativeExitEntry {
            pen: "home-pen".to_owned(),
            name: format!("exit-{i:02}"),
            service: "home-exit".to_owned(),
            provider: None,
            port: 1080 + i as u16,
            up: true,
        })
        .collect();
    assert!(matches!(
        overcap_snap.validate(),
        Err(NativeHostError::InvalidSnapshot(_))
    ));

    // 3. omit_shares_to_fit MUST preserve all exits intact while omitting whole-pen shares!
    let mut many_pens = Vec::new();
    for p in 0..60usize {
        let slug = format!("pen{p:03}");
        let mut entry =
            NativePenEntry::new(&slug, "p.hogpen.network", 50000 + p as u16, true).unwrap();
        for s in 0..MAX_NATIVE_SHARES_PER_PEN {
            entry.shares.push(
                NativeShareEntry::new(
                    format!("app{s:03}"),
                    format!("Service {p:03}-{s:03} Dashboard"),
                    &slug,
                    "p.hogpen.network",
                )
                .unwrap(),
            );
        }
        entry.share_count = MAX_NATIVE_SHARES_PER_PEN as u32;
        many_pens.push(entry);
    }
    let mut big = NativeHostSnapshot::v2(many_pens);
    big.exits = vec![exit_with_provider.clone(), exit_no_provider.clone()];
    big.omit_shares_to_fit(MAX_DAEMON_IPC_BYTES);
    big.validate().expect("fitted snapshot with exits is valid");
    assert_eq!(
        big.exits,
        vec![exit_with_provider, exit_no_provider],
        "omit_shares_to_fit must never drop or alter exits[]"
    );
}
