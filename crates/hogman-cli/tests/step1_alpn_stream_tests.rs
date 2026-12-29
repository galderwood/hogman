//! End-to-end integration tests for Step 1B (`ALPN_STREAM` in `hogman-cli`):
//! - Zero-share daemon auto-starting `HostdServer` on `StreamListen` (`{ALPN_STREAM, ALPN_REVOCATION_PUSH}`)
//!   and stopping/clearing ALPNs on disconnect and `SIGKILL`.
//! - Duplicate service name fail-closed, self-dial reject, demoted-host reject & teardown,
//!   and unauthorized-peer reject.
//! - Stdio raw splice preserving immediate server banners (`SSH-2.0-TestBanner\r\n`) behind
//!   `{"ok":true,"relayed":false}\n` (both IPC client helper and real `hogman dial` binary).
//! - `--bind 127.0.0.1:0` raw TCP forwarding binary payloads cleanly AND blocking HTTP
//!   `GET `, `POST `, and h2c `PRI ` prefixes BEFORE touching the remote backend.
//! - `--bind 127.0.0.1:0 --http` accepting valid `Host: 127.0.0.1:<port>` (with no
//!   `Origin`/`Sec-Fetch-Site` and with `Sec-Fetch-Site: none`) while returning `403` before
//!   hitting remote on evil `Host`, `Origin`, `Sec-Fetch-Site: cross-site`, `same-site`, and
//!   `same-origin`.
//! - `--bind /path.sock` rejecting non-`0700` parent dir WITHOUT `chmod`ing it, rejecting live
//!   existing sockets without clobbering them, rejecting `<state_dir>`/`DialGuard` paths, and
//!   forwarding cleanly inside a `0700` dir (including `0600` mode and clean unlink).
//! - Real `hogman listen` / `hogman dial` CLI invocations, `@handle/device` resolution,
//!   `--json` output, and `peer_id` exposure in `hogman status --json`.

#![forbid(unsafe_code)]
#![cfg(unix)]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use hogman_cli::daemon::{
    DaemonConfig, DaemonIpcRequest, DaemonRuntime, connect_stream_dial_bind_via_daemon_ipc,
    connect_stream_dial_stdio_via_daemon_ipc, connect_stream_listen_via_daemon_ipc,
    default_ipc_socket_path,
};
use hogman_dag::{ALPN_STREAM, Ed25519PublicKey, GroupId};
use hogman_hostd::acl::ALPN_REVOCATION_PUSH;

use common::mock_registry::MockRegistry;

const TEST_APEX: &str = "p.streamtest.example";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("rng");
        let dir = std::env::temp_dir().join(format!("hm-s1b-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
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

async fn run_hogman(state_dir: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", state_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("spawn hogman binary");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

async fn run_hogman_json(state_dir: &Path, args: &[&str]) -> serde_json::Value {
    let (ok, stdout, stderr) = run_hogman(state_dir, args).await;
    assert!(
        ok,
        "hogman {args:?} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid JSON from hogman {args:?}: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    })
}

async fn run_apply_toml(
    state_dir: &Path,
    manifest_dir: &Path,
    filename: &str,
    toml_body: &str,
    prune: bool,
    allow_unsafe: bool,
) -> (bool, String, String) {
    let path = manifest_dir.join(filename);
    std::fs::write(&path, toml_body).expect("write test hogman.toml");
    let path_str = path.to_str().unwrap().to_owned();
    let mut args = vec!["--allow-insecure-http", "apply", &path_str, "--yes"];
    if prune {
        args.push("--prune");
    }
    if allow_unsafe {
        args.push("--allow-unsafe");
    }
    run_hogman(state_dir, &args).await
}

async fn run_apply_toml_json(
    state_dir: &Path,
    manifest_dir: &Path,
    filename: &str,
    toml_body: &str,
    prune: bool,
    allow_unsafe: bool,
) -> serde_json::Value {
    let path = manifest_dir.join(filename);
    std::fs::write(&path, toml_body).expect("write test hogman.toml");
    let path_str = path.to_str().unwrap().to_owned();
    let mut args = vec!["--allow-insecure-http", "--json", "apply", &path_str, "--yes"];
    if prune {
        args.push("--prune");
    }
    if allow_unsafe {
        args.push("--allow-unsafe");
    }
    let val = run_hogman_json(state_dir, &args).await;
    assert_eq!(val["ok"], true, "hogman apply failed for {filename}: {val}");
    val
}

async fn wait_until<F, Fut>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn bind_non_denied_tcp_listener() -> (TcpListener, SocketAddr) {
    for _ in 0..64 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        if !hogman_net::is_denied_game_port(addr.port()) {
            return (listener, addr);
        }
    }
    panic!("failed to bind non-denied loopback TCP port");
}

/// Spawns a local TCP server that IMMEDIATELY writes `banner` on accept before reading
/// anything, then echoes all client bytes until client EOF and closes cleanly.
async fn spawn_banner_echo_tcp_backend(
    banner: &'static [u8],
) -> (SocketAddr, Arc<AtomicUsize>, CancellationToken) {
    let (listener, addr) = bind_non_denied_tcp_listener().await;
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = cancel_bg.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else {
                break;
            };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let conn_cancel = cancel_bg.clone();
            tokio::spawn(async move {
                if !banner.is_empty() && stream.write_all(banner).await.is_err() {
                    return;
                }
                let mut buf = [0u8; 4096];
                loop {
                    let n = tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => break,
                        res = stream.read(&mut buf) => match res {
                            Ok(n) if n > 0 => n,
                            _ => break,
                        }
                    };
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    (addr, accepts, cancel)
}

/// Spawns a minimal local HTTP/1.1 TCP backend that counts accepted connections, reads the
/// HTTP request head + optional body, and replies `200 OK` echoing the received request line.
async fn spawn_http1_backend() -> (SocketAddr, Arc<AtomicUsize>, CancellationToken) {
    let (listener, addr) = bind_non_denied_tcp_listener().await;
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = cancel_bg.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else {
                break;
            };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let conn_cancel = cancel_bg.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => return,
                        res = stream.read(&mut tmp) => match res {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        }
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let first_line = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                let body = format!("BACKEND_OK:{first_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (addr, accepts, cancel)
}

/// Spawns an HTTP/1.1 TCP backend that reads EVERY byte until upstream EOF (`read_to_end`)
/// BEFORE sending `200 OK`, recording the exact received payloads. Because test clients keep
/// their TCP write half open, `read_to_end` can only complete cleanly when `hogman dial --http`
/// unconditionally half-closes client→remote (`send.finish()`) after the declared request body.
async fn spawn_eof_recording_http1_backend() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    CancellationToken,
) {
    let (listener, addr) = bind_non_denied_tcp_listener().await;
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    let recorded = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let recorded_bg = Arc::clone(&recorded);
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = cancel_bg.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else {
                break;
            };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let conn_cancel = cancel_bg.clone();
            let rec_clone = Arc::clone(&recorded_bg);
            tokio::spawn(async move {
                let mut received = Vec::new();
                let read_res = tokio::select! {
                    biased;
                    _ = conn_cancel.cancelled() => return,
                    res = stream.read_to_end(&mut received) => res,
                };
                if read_res.is_err() {
                    return;
                }
                let idx = {
                    let mut guard = rec_clone.lock().unwrap();
                    guard.push(received.clone());
                    guard.len()
                };
                let body = format!("EOF_RECORDED:{idx}:{}", received.len());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (addr, accepts, recorded, cancel)
}

/// Spawns a local Unix domain socket echo server inside a `0700` directory.
async fn spawn_unix_echo_backend(sock_path: PathBuf) -> (Arc<AtomicUsize>, CancellationToken) {
    let listener = UnixListener::bind(&sock_path).expect("bind unix backend");
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 unix backend");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = cancel_bg.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else {
                break;
            };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let conn_cancel = cancel_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => break,
                        res = stream.read(&mut buf) => match res {
                            Ok(n) if n > 0 => n,
                            _ => break,
                        }
                    };
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    (accepts, cancel)
}

#[tokio::test]
async fn e2e_step1b_zero_share_listen_stdio_banner_duplicate_self_dial_and_demotion() {
    let tmp = TempDirGuard::new("core");
    let host_dir = tmp.path().join("h");
    let cli_dir = tmp.path().join("c");
    let other_dir = tmp.path().join("u");
    for d in [&host_dir, &cli_dir, &other_dir] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    // 1. Owner initializes a ZERO-SHARE pen (`is_host=true`, NO shares.json!), enrolls `bob/laptop`
    //    (allowed client) and `eve/tablet` (not allowlisted), plus a second server `charlie/srv`.
    let init = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "devlab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "gpu-box",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let (bob_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &cli_dir, "devlab", &reg_url, "bob", "laptop", false, false,
    )
    .await;
    let (eve_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &other_dir, "devlab", &reg_url, "eve", "tablet", false, false,
    )
    .await;

    for d in [&host_dir, &cli_dir, &other_dir] {
        let _ = run_hogman_json(
            d,
            &["--allow-insecure-http", "--json", "sync", "--pen", "devlab"],
        )
        .await;
    }

    // Verify `hogman status --json` emits 64-hex `peer_id` for all active devices while
    // human-readable `hogman status` keeps short fingerprints only!
    let status_json = run_hogman_json(&cli_dir, &["--json", "status", "--pen", "devlab"]).await;
    let devices_json: Vec<&serde_json::Value> = status_json["pens"][0]["members"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|m| m["devices"].as_array().unwrap())
        .collect();
    let bob_dev_json = devices_json
        .iter()
        .find(|d| d["is_this_device"] == true)
        .expect("bob device in status --json");
    assert_eq!(
        bob_dev_json["peer_id"].as_str(),
        Some(bob_pk.to_hex().as_str())
    );

    let (status_ok, status_plain, _) = run_hogman(&cli_dir, &["status", "--pen", "devlab"]).await;
    assert!(status_ok);
    assert!(
        !status_plain.contains(&bob_pk.to_hex()),
        "human-readable hogman status must NOT dump 64-hex peer_id:\n{status_plain}"
    );

    // 2. Start host daemon (ZERO shares!) + client daemon + unauthorized peer daemon.
    let host_ipc = default_ipc_socket_path(&host_dir);
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.ipc_socket_path = Some(host_ipc.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let host_daemon = DaemonRuntime::start(host_cfg)
        .await
        .expect("start host daemon");
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);

    // Zero-share host MUST NOT be running HostdServer and MUST have empty ALPNs initially!
    assert!(
        !host_daemon.is_pen_hosting(&gid).await,
        "zero-share host should not start HostdServer before listen"
    );
    assert_eq!(host_daemon.pen_endpoint_alpns(&gid).await, Some(Vec::new()));

    let cli_ipc = default_ipc_socket_path(&cli_dir);
    let mut cli_cfg = DaemonConfig::new(cli_dir.clone());
    cli_cfg.ipc_socket_path = Some(cli_ipc.clone());
    cli_cfg.allow_insecure_http = true;
    cli_cfg.allow_relay_disabled = true;
    cli_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let cli_daemon = DaemonRuntime::start(cli_cfg)
        .await
        .expect("start client daemon");
    cli_daemon
        .set_host_direct_addrs(gid, host_pk, host_ep.direct_addrs.clone())
        .await;

    let other_ipc = default_ipc_socket_path(&other_dir);
    let mut other_cfg = DaemonConfig::new(other_dir.clone());
    other_cfg.ipc_socket_path = Some(other_ipc.clone());
    other_cfg.allow_insecure_http = true;
    other_cfg.allow_relay_disabled = true;
    other_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let other_daemon = DaemonRuntime::start(other_cfg)
        .await
        .expect("start other daemon");
    other_daemon
        .set_host_direct_addrs(gid, host_pk, host_ep.direct_addrs.clone())
        .await;

    // 3. Start local TCP server that IMMEDIATELY sends an SSH-like banner before reading!
    let (banner_addr, banner_accepts, cancel_banner) =
        spawn_banner_echo_tcp_backend(b"SSH-2.0-TestBanner\r\n").await;

    // Register `box-ssh` on zero-share host allowing ONLY `bob_pk`.
    let listen_req = DaemonIpcRequest::StreamListen {
        group_id_hex: gid.to_hex(),
        service: "box-ssh".to_owned(),
        target_tcp: Some(banner_addr),
        target_unix: None,
        allowed_peer_ids_hex: vec![bob_pk.to_hex()],
        allow_sensitive_port: false,
        allow_relay: false,
        http_identity: false,
        allow_loopback_identity_headers: false,
        max_body_bytes: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_BODY_BYTES,
        max_concurrent_streams: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_CONCURRENT,
        max_streams_per_peer: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_PER_PEER,
        upstream_response_header_timeout_secs:
            hogman_hostd::stream_host::DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
        log_requests: false,
    };
    let listen_sess = connect_stream_listen_via_daemon_ipc(&host_ipc, &listen_req)
        .await
        .expect("StreamListen succeeds on zero-share host");

    // Zero-share host MUST have auto-started HostdServer advertising EXACTLY
    // {ALPN_STREAM, ALPN_REVOCATION_PUSH} (NO ALPN_WEB/ALPN_GAME!).
    assert!(
        host_daemon.is_pen_hosting(&gid).await,
        "StreamListen on zero-share host must auto-start embedded HostdServer"
    );
    assert_eq!(
        host_daemon.pen_endpoint_alpns(&gid).await,
        Some(vec![ALPN_STREAM.to_vec(), ALPN_REVOCATION_PUSH.to_vec()])
    );

    // 4. Duplicate (group_id, service) name MUST fail closed!
    let dup_err = connect_stream_listen_via_daemon_ipc(&host_ipc, &listen_req)
        .await
        .expect_err("duplicate service name must fail closed");
    assert!(
        dup_err.to_string().contains("already registered"),
        "unexpected duplicate error: {dup_err:#}"
    );

    // 5. Self-dial MUST fail closed!
    let self_dial_req = DaemonIpcRequest::StreamDial {
        group_id_hex: gid.to_hex(),
        service: "box-ssh".to_owned(),
        target_peer_hex: host_pk.to_hex(),
        bind_tcp: None,
        bind_unix: None,
        http_mode: false,
        allow_relay: false,
    };
    let self_err = connect_stream_dial_stdio_via_daemon_ipc(&host_ipc, &self_dial_req)
        .await
        .expect_err("self-dial must fail closed");
    assert!(
        self_err.to_string().contains("self-dial"),
        "unexpected self-dial error: {self_err:#}"
    );

    // 6. Unauthorized peer (`eve_pk`, not in allowed_peers) MUST fail closed!
    let dial_req = DaemonIpcRequest::StreamDial {
        group_id_hex: gid.to_hex(),
        service: "box-ssh".to_owned(),
        target_peer_hex: host_pk.to_hex(),
        bind_tcp: None,
        bind_unix: None,
        http_mode: false,
        allow_relay: false,
    };
    let unauth_err = connect_stream_dial_stdio_via_daemon_ipc(&other_ipc, &dial_req)
        .await
        .expect_err("non-allowlisted peer must be denied");
    assert!(
        unauth_err.to_string().contains("denied"),
        "unexpected unauthorized error: {unauth_err:#}"
    );
    assert_eq!(banner_accepts.load(Ordering::SeqCst), 0);
    let _ = eve_pk;

    // 7. Stdio raw splice MUST preserve immediate `SSH-2.0-TestBanner\r\n` behind
    //    `{"ok":true,"relayed":false}\n` with ZERO lost banner bytes AND clean echo!
    {
        let stdio_sess = connect_stream_dial_stdio_via_daemon_ipc(&cli_ipc, &dial_req)
            .await
            .expect("allowed peer stdio dial succeeds");
        assert!(!stdio_sess.relayed());

        let (mut fake_stdin_w, fake_stdin_r) = tokio::io::duplex(256);
        let (mut fake_stdout_r, fake_stdout_w) = tokio::io::duplex(256);
        let splice_cancel = CancellationToken::new();
        let splice_task = tokio::spawn(async move {
            stdio_sess
                .splice(fake_stdin_r, fake_stdout_w, splice_cancel)
                .await
        });

        // Read immediate banner BEFORE writing a single byte to stdin!
        let mut banner_buf = [0u8; 20];
        tokio::time::timeout(
            Duration::from_secs(3),
            fake_stdout_r.read_exact(&mut banner_buf),
        )
        .await
        .expect("banner read timeout")
        .expect("banner read");
        assert_eq!(
            &banner_buf, b"SSH-2.0-TestBanner\r\n",
            "immediate server banner behind JSON ack MUST be preserved byte-for-byte!"
        );

        // Now send client payload, close stdin -> must echo cleanly and exit with zero trailing JSON!
        fake_stdin_w.write_all(b"ping-over-stdio").await.unwrap();
        drop(fake_stdin_w);

        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), fake_stdout_r.read_to_end(&mut rest))
            .await
            .expect("echo read timeout")
            .expect("echo read");
        assert_eq!(
            rest, b"ping-over-stdio",
            "stdio splice must echo cleanly with ZERO post-ack JSON notice frames"
        );
        splice_task.await.unwrap().expect("splice clean exit");
    }

    // 8. Also test real `hogman dial box-ssh --peer @alice/gpu-box` binary in stdio mode!
    {
        let mut child = Command::new(hogman_bin())
            .env("HOGMAN_STATE_DIR", &cli_dir)
            .env("HOGMAN_NO_SERVICE", "1")
            .env("NO_COLOR", "1")
            .args([
                "--allow-insecure-http",
                "dial",
                "box-ssh",
                "--pen",
                "devlab",
                "--peer",
                "@alice/gpu-box",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hogman dial stdio");

        let mut child_stdin = child.stdin.take().unwrap();
        let mut child_stdout = child.stdout.take().unwrap();

        let mut banner_buf = [0u8; 20];
        tokio::time::timeout(
            Duration::from_secs(5),
            child_stdout.read_exact(&mut banner_buf),
        )
        .await
        .expect("CLI banner read timeout")
        .expect("CLI banner read");
        assert_eq!(&banner_buf, b"SSH-2.0-TestBanner\r\n");

        child_stdin.write_all(b"cli-stdio-ok").await.unwrap();
        drop(child_stdin);

        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), child_stdout.read_to_end(&mut rest))
            .await
            .expect("CLI echo timeout")
            .expect("CLI echo");
        assert_eq!(rest, b"cli-stdio-ok");

        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("CLI wait timeout")
            .expect("CLI wait");
        assert!(status.success(), "hogman dial stdio exited with {status:?}");
    }

    // 9. Drop `listen_sess` on zero-share host -> HostdServer MUST stop & clear endpoint ALPNs!
    drop(listen_sess);
    assert!(
        wait_until(Duration::from_secs(3), || async {
            !host_daemon.is_pen_hosting(&gid).await
                && host_daemon.pen_endpoint_alpns(&gid).await == Some(Vec::new())
        })
        .await,
        "dropping last StreamListen on zero-share host must stop HostdServer and clear ALPNs"
    );

    // 10. Real `hogman listen` subprocess + `SIGKILL` MUST unregister, stop HostdServer, and clear ALPNs!
    {
        let mut listen_child = Command::new(hogman_bin())
            .env("HOGMAN_STATE_DIR", &host_dir)
            .env("HOGMAN_NO_SERVICE", "1")
            .env("NO_COLOR", "1")
            .args([
                "--allow-insecure-http",
                "listen",
                "--pen",
                "devlab",
                "cli-svc",
                &banner_addr.to_string(),
                "--allow-peer",
                "@bob/laptop",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hogman listen");

        let stderr = listen_child.stderr.take().unwrap();
        let mut lines = BufReader::new(stderr).lines();
        let mut saw_peer_hex = false;
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains(&bob_pk.to_hex()) {
                    saw_peer_hex = true;
                }
                if line.contains("Listening for stream") {
                    break;
                }
            }
        })
        .await
        .expect("timed out waiting for hogman listen ready");
        assert!(
            saw_peer_hex,
            "hogman listen must print resolved 64-hex peer_id to stderr on startup"
        );
        assert!(host_daemon.is_pen_hosting(&gid).await);

        // SIGKILL `hogman listen` -> daemon must detect EOF, unregister, stop HostdServer & clear ALPNs!
        listen_child.kill().await.expect("SIGKILL hogman listen");
        let _ = listen_child.wait().await;
        assert!(
            wait_until(Duration::from_secs(3), || async {
                !host_daemon.is_pen_hosting(&gid).await
                    && host_daemon.pen_endpoint_alpns(&gid).await == Some(Vec::new())
            })
            .await,
            "SIGKILL of hogman listen on zero-share host must stop HostdServer and clear ALPNs"
        );
    }

    // 11. Demoted host rejected fail-closed on `StreamDial`!
    // Enroll a second server `charlie/srv`, demote it, and confirm `StreamDial` fails closed!
    let srv_dir = tmp.path().join("s");
    std::fs::create_dir_all(&srv_dir).unwrap();
    std::fs::set_permissions(&srv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (srv_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &srv_dir, "devlab", &reg_url, "charlie", "srv", true, true,
    )
    .await;
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "server",
            "disable",
            "charlie",
            "srv",
            "--pen",
            "devlab",
        ],
    )
    .await;
    cli_daemon.trigger_sync("devlab").await.unwrap();

    let demoted_dial = DaemonIpcRequest::StreamDial {
        group_id_hex: gid.to_hex(),
        service: "box-ssh".to_owned(),
        target_peer_hex: srv_pk.to_hex(),
        bind_tcp: None,
        bind_unix: None,
        http_mode: false,
        allow_relay: false,
    };
    let demoted_err = connect_stream_dial_stdio_via_daemon_ipc(&cli_ipc, &demoted_dial)
        .await
        .expect_err("demoted host must be rejected on StreamDial");
    assert!(
        demoted_err.to_string().contains("not an active server"),
        "unexpected demoted host error: {demoted_err:#}"
    );

    // CLI flag guards: removed `--http` fails clap cleanly, and `--json` without `--bind` fails closed!
    let (ok_http, _, stderr_http) = run_hogman(
        &cli_dir,
        &[
            "--allow-insecure-http",
            "dial",
            "box-ssh",
            "--pen",
            "devlab",
            "--peer",
            "@alice/gpu-box",
            "--http",
        ],
    )
    .await;
    assert!(
        !ok_http && stderr_http.contains("--http"),
        "unexpected stderr_http: {stderr_http}"
    );

    let (ok_json, _, stderr_json) = run_hogman(
        &cli_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "dial",
            "box-ssh",
            "--pen",
            "devlab",
            "--peer",
            "@alice/gpu-box",
        ],
    )
    .await;
    assert!(!ok_json && stderr_json.contains("--json cannot be used in stdio mode"));

    other_daemon.shutdown().await;
    cli_daemon.shutdown().await;
    host_daemon.shutdown().await;
    cancel_banner.cancel();
    registry.shutdown().await;
}

#[tokio::test]
async fn e2e_step1b_bind_raw_tcp_http_guard_and_explicit_http_mode_and_uds_hardening() {
    let tmp = TempDirGuard::new("bind");
    let host_dir = tmp.path().join("h");
    let cli_dir = tmp.path().join("c");
    for d in [&host_dir, &cli_dir] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "bindlab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "srv",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let (bob_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &cli_dir, "bindlab", &reg_url, "bob", "lap", false, false,
    )
    .await;
    for d in [&host_dir, &cli_dir] {
        let _ = run_hogman_json(
            d,
            &[
                "--allow-insecure-http",
                "--json",
                "sync",
                "--pen",
                "bindlab",
            ],
        )
        .await;
    }

    let host_ipc = default_ipc_socket_path(&host_dir);
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.ipc_socket_path = Some(host_ipc.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let host_daemon = DaemonRuntime::start(host_cfg).await.unwrap();
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);

    let cli_ipc = default_ipc_socket_path(&cli_dir);
    let mut cli_cfg = DaemonConfig::new(cli_dir.clone());
    cli_cfg.ipc_socket_path = Some(cli_ipc.clone());
    cli_cfg.allow_insecure_http = true;
    cli_cfg.allow_relay_disabled = true;
    cli_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let cli_daemon = DaemonRuntime::start(cli_cfg).await.unwrap();
    cli_daemon
        .set_host_direct_addrs(gid, host_pk, host_ep.direct_addrs.clone())
        .await;

    // --- Part 1: Raw TCP `--bind 127.0.0.1:0` binary forwarding + HTTP/h2c prefix block ---
    let (bin_addr, bin_accepts, cancel_bin) = spawn_banner_echo_tcp_backend(b"").await;
    let _listen_bin = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "prod-db".to_owned(),
            target_tcp: Some(bin_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![bob_pk.to_hex()],
            allow_sensitive_port: false,
            allow_relay: false,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_BODY_BYTES,
            max_concurrent_streams: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_CONCURRENT,
            max_streams_per_peer: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_PER_PEER,
            upstream_response_header_timeout_secs:
                hogman_hostd::stream_host::DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
            log_requests: false,
        },
    )
    .await
    .expect("listen prod-db");

    let raw_bind_sess = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &DaemonIpcRequest::StreamDial {
            group_id_hex: gid.to_hex(),
            service: "prod-db".to_owned(),
            target_peer_hex: host_pk.to_hex(),
            bind_tcp: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            bind_unix: None,
            http_mode: false,
            allow_relay: false,
        },
    )
    .await
    .expect("bind raw TCP");
    let local_bin_addr = raw_bind_sess.local_tcp_addr().expect("bound TCP addr");
    assert!(
        cli_daemon
            .dial_guard()
            .is_forbidden_loopback_port(local_bin_addr.port()),
        "bound TCP forwarder port must be registered in DialGuard BEFORE ok:true"
    );

    // Reject HTTP `GET `, `POST `, and h2c `PRI ` BEFORE hitting remote backend!
    for evil in [
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".as_slice(),
        b"POST /drop HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
    ] {
        let mut s = TcpStream::connect(local_bin_addr).await.unwrap();
        let _ = s.write_all(evil).await;
        let _ = s.flush().await;
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp)).await;
        assert!(
            resp.is_empty(),
            "raw TCP mode must close without forwarding HTTP/h2c prefix"
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        bin_accepts.load(Ordering::SeqCst),
        0,
        "HTTP GET / POST / PRI prefixes MUST be rejected BEFORE hitting remote peer!"
    );

    // Binary payload (e.g. Postgres startup bytes) forwards cleanly!
    {
        let payload = [0x00u8, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f, 0xde, 0xad];
        let mut s = TcpStream::connect(local_bin_addr).await.unwrap();
        s.write_all(&payload).await.unwrap();
        let mut echoed = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut echoed))
            .await
            .expect("binary echo timeout")
            .expect("binary echo read");
        assert_eq!(echoed, payload);
    }
    assert_eq!(bin_accepts.load(Ordering::SeqCst), 1);

    drop(raw_bind_sess);
    assert!(
        wait_until(Duration::from_secs(3), || async {
            !cli_daemon
                .dial_guard()
                .is_forbidden_loopback_port(local_bin_addr.port())
        })
        .await,
        "dropping TCP bind tether must release DialGuard forbidden port"
    );

    // --- Part 2: Explicit `--bind 127.0.0.1:0 --http` header guard ---
    let (http_be_addr, http_accepts, cancel_http) = spawn_http1_backend().await;
    let _listen_http = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "ollama".to_owned(),
            target_tcp: Some(http_be_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![bob_pk.to_hex()],
            allow_sensitive_port: false,
            allow_relay: false,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_BODY_BYTES,
            max_concurrent_streams: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_CONCURRENT,
            max_streams_per_peer: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_PER_PEER,
            upstream_response_header_timeout_secs:
                hogman_hostd::stream_host::DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
            log_requests: false,
        },
    )
    .await
    .expect("listen ollama");

    let http_bind_sess = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &DaemonIpcRequest::StreamDial {
            group_id_hex: gid.to_hex(),
            service: "ollama".to_owned(),
            target_peer_hex: host_pk.to_hex(),
            bind_tcp: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            bind_unix: None,
            http_mode: true,
            allow_relay: false,
        },
    )
    .await
    .expect("bind --http TCP");
    let local_http_addr = http_bind_sess.local_tcp_addr().expect("bound HTTP addr");
    let p = local_http_addr.port();

    // All invalid requests MUST return 403 Forbidden BEFORE hitting remote backend!
    let bad_http_requests = [
        format!("GET /evil-host HTTP/1.1\r\nHost: evil.example:{p}\r\n\r\n"),
        "GET /wrong-port HTTP/1.1\r\nHost: 127.0.0.1:9999\r\n\r\n".to_owned(),
        format!(
            "GET /origin HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: http://evil.example\r\n\r\n"
        ),
        format!("GET /cross HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nSec-Fetch-Site: cross-site\r\n\r\n"),
        format!(
            "GET /same-site HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nSec-Fetch-Site: same-site\r\n\r\n"
        ),
        format!(
            "GET /same-origin HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nSec-Fetch-Site: same-origin\r\n\r\n"
        ),
    ];
    for req_str in &bad_http_requests {
        let mut s = TcpStream::connect(local_http_addr).await.unwrap();
        s.write_all(req_str.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .expect("403 read timeout")
            .expect("403 read");
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 Forbidden for {req_str:?}, got {resp_str:?}"
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        http_accepts.load(Ordering::SeqCst),
        0,
        "403-rejected --http requests MUST NOT hit remote peer!"
    );

    // Valid requests (no Origin/Sec-Fetch-Site, AND Sec-Fetch-Site: none) succeed with 200 OK!
    for req_str in [
        format!("GET /api/tags HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n"),
        format!("GET /api/ps HTTP/1.1\r\nHost: localhost:{p}\r\nSec-Fetch-Site: none\r\n\r\n"),
    ] {
        let mut s = TcpStream::connect(local_http_addr).await.unwrap();
        s.write_all(req_str.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .expect("200 read timeout")
            .expect("200 read");
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK\r\n") && resp_str.contains("BACKEND_OK:"),
            "expected 200 OK for {req_str:?}, got {resp_str:?}"
        );
    }
    assert_eq!(http_accepts.load(Ordering::SeqCst), 2);
    drop(http_bind_sess);

    // --- Part 2b: `--http` unconditional client→remote half-close & anti-smuggling (`#5644`) ---
    let (eof_be_addr, eof_accepts, eof_recorded, cancel_eof_http) =
        spawn_eof_recording_http1_backend().await;
    let _listen_eof_http = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "http-smuggle-check".to_owned(),
            target_tcp: Some(eof_be_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![bob_pk.to_hex()],
            allow_sensitive_port: false,
            allow_relay: false,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_BODY_BYTES,
            max_concurrent_streams: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_CONCURRENT,
            max_streams_per_peer: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_PER_PEER,
            upstream_response_header_timeout_secs:
                hogman_hostd::stream_host::DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
            log_requests: false,
        },
    )
    .await
    .expect("listen http-smuggle-check");

    let eof_bind_sess = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &DaemonIpcRequest::StreamDial {
            group_id_hex: gid.to_hex(),
            service: "http-smuggle-check".to_owned(),
            target_peer_hex: host_pk.to_hex(),
            bind_tcp: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            bind_unix: None,
            http_mode: true,
            allow_relay: false,
        },
    )
    .await
    .expect("bind --http eof TCP");
    let eof_local_addr = eof_bind_sess.local_tcp_addr().expect("bound eof HTTP addr");
    let ep = eof_local_addr.port();

    // 2b-i. Ambiguous framing smuggling requests MUST fail closed with 400 BEFORE dialing remote!
    let smuggling_requests = [
        format!(
            "POST /cl-te HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
        ),
        format!(
            "POST /dup-cl HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\nbody"
        ),
        format!(
            "POST /bad-te HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
        ),
    ];
    for bad_req in &smuggling_requests {
        let mut s = TcpStream::connect(eof_local_addr).await.unwrap();
        s.write_all(bad_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .expect("400 read timeout")
            .expect("400 read");
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "expected 400 Bad Request for {bad_req:?}, got {resp_str:?}"
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        eof_accepts.load(Ordering::SeqCst),
        0,
        "400-rejected smuggling requests MUST NOT dial upstream!"
    );

    // 2b-ii. Pipelined 2nd requests on GET, POST Content-Length, and POST chunked MUST be cut off
    // with an immediate client→remote half-close (`send.finish()`) EVEN WHEN the client keeps its
    // TCP write half open, and the client MUST still receive the complete response to request 1!
    let pipelined_cases = [
        (
            "GET + pipelined 2nd request",
            format!(
                "GET /one HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nConnection: keep-alive\r\n\r\n\
                 GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\n\r\n"
            ),
            format!("GET /one HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nConnection: close\r\n\r\n"),
        ),
        (
            "POST Content-Length + pipelined 2nd request",
            format!(
                "POST /cl HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nContent-Length: 9\r\n\r\nPAYLOAD_1\
                 GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\n\r\n"
            ),
            format!(
                "POST /cl HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nContent-Length: 9\r\nConnection: close\r\n\r\nPAYLOAD_1"
            ),
        ),
        (
            "POST Transfer-Encoding: chunked + pipelined 2nd request",
            format!(
                "POST /chunked HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nTransfer-Encoding: chunked\r\n\r\n\
                 5\r\nhello\r\n0\r\n\r\n\
                 GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\n\r\n"
            ),
            format!(
                "POST /chunked HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                 5\r\nhello\r\n0\r\n\r\n"
            ),
        ),
    ];

    for (idx, (label, wire_req, expected_upstream)) in pipelined_cases.iter().enumerate() {
        let mut s = TcpStream::connect(eof_local_addr).await.unwrap();
        // Deliberately do NOT call `s.shutdown()` — keep TCP write half open!
        s.write_all(wire_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .unwrap_or_else(|_| panic!("{label}: timed out waiting for response (missing half-close?)"))
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        let expected_tag = format!("EOF_RECORDED:{}:{}", idx + 1, expected_upstream.len());
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK\r\n") && resp_str.contains(&expected_tag),
            "{label}: expected 200 OK with {expected_tag:?}, got {resp_str:?}"
        );
        let got_upstream = {
            let guard = eof_recorded.lock().unwrap();
            String::from_utf8(guard[idx].clone()).unwrap()
        };
        assert_eq!(
            got_upstream, *expected_upstream,
            "{label}: upstream MUST receive ONLY request 1 + EOF (zero bytes of /evil)"
        );
        assert!(!got_upstream.contains("/evil"));
    }
    assert_eq!(eof_accepts.load(Ordering::SeqCst), 3);
    drop(eof_bind_sess);
    drop(_listen_eof_http);
    cancel_eof_http.cancel();

    // --- Part 3: Hardened `--bind /path.sock` + UDS listener target ---
    // 3a. Non-0700 parent dir MUST be rejected WITHOUT calling chmod on it!
    let loose_dir = tmp.path().join("loose");
    std::fs::create_dir_all(&loose_dir).unwrap();
    std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let loose_err = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &DaemonIpcRequest::StreamDial {
            group_id_hex: gid.to_hex(),
            service: "prod-db".to_owned(),
            target_peer_hex: host_pk.to_hex(),
            bind_tcp: None,
            bind_unix: Some(loose_dir.join("bad.sock")),
            http_mode: false,
            allow_relay: false,
        },
    )
    .await
    .expect_err("non-0700 parent dir must be rejected");
    assert!(
        loose_err.to_string().contains("0700") || loose_err.to_string().contains("permissions"),
        "unexpected loose-dir error: {loose_err:#}"
    );
    assert_eq!(
        std::fs::symlink_metadata(&loose_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "--bind /path.sock MUST NEVER mutate parent dir permissions!"
    );

    // 3b. `<state_dir>` / DialGuard-blocked path rejected fail-closed!
    assert!(
        connect_stream_dial_bind_via_daemon_ipc(
            &cli_ipc,
            &DaemonIpcRequest::StreamDial {
                group_id_hex: gid.to_hex(),
                service: "prod-db".to_owned(),
                target_peer_hex: host_pk.to_hex(),
                bind_tcp: None,
                bind_unix: Some(cli_dir.join("evil.sock")),
                http_mode: false,
                allow_relay: false,
            },
        )
        .await
        .is_err()
    );

    // 3c. Existing LIVE Unix socket inside a 0700 dir MUST fail closed without clobbering it!
    let priv_dir = tmp.path().join("priv");
    std::fs::create_dir_all(&priv_dir).unwrap();
    std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let live_sock = priv_dir.join("live.sock");
    let live_listener = UnixListener::bind(&live_sock).unwrap();
    let live_err = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &DaemonIpcRequest::StreamDial {
            group_id_hex: gid.to_hex(),
            service: "prod-db".to_owned(),
            target_peer_hex: host_pk.to_hex(),
            bind_tcp: None,
            bind_unix: Some(live_sock.clone()),
            http_mode: false,
            allow_relay: false,
        },
    )
    .await
    .expect_err("existing live socket must fail closed");
    assert!(live_err.to_string().contains("live Unix socket"));
    assert!(
        UnixStream::connect(&live_sock).await.is_ok(),
        "live socket must remain untouched and accepting"
    );
    drop(live_listener);

    // 3d. Host exposes a real Unix socket target inside a 0700 dir, and client forwards via
    //     `hogman dial --bind <path> --json` inside a 0700 dir!
    let host_uds_dir = tmp.path().join("huds");
    std::fs::create_dir_all(&host_uds_dir).unwrap();
    std::fs::set_permissions(&host_uds_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let backend_sock = host_uds_dir.join("svc.sock");
    let (uds_accepts, cancel_uds) = spawn_unix_echo_backend(backend_sock.clone()).await;

    let _listen_uds = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "uds-echo".to_owned(),
            target_tcp: None,
            target_unix: Some(backend_sock),
            allowed_peer_ids_hex: vec![bob_pk.to_hex()],
            allow_sensitive_port: false,
            allow_relay: false,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_BODY_BYTES,
            max_concurrent_streams: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_CONCURRENT,
            max_streams_per_peer: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_PER_PEER,
            upstream_response_header_timeout_secs:
                hogman_hostd::stream_host::DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
            log_requests: false,
        },
    )
    .await
    .expect("listen uds-echo");

    let dial_sock = priv_dir.join("dial.sock");
    let mut dial_child = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &cli_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "--allow-insecure-http",
            "--json",
            "dial",
            "uds-echo",
            "--pen",
            "bindlab",
            "--peer",
            "@alice/srv",
            "--bind",
            dial_sock.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hogman dial --bind /path.sock --json");

    let mut stdout_lines = BufReader::new(dial_child.stdout.take().unwrap()).lines();
    let json_line = tokio::time::timeout(Duration::from_secs(5), stdout_lines.next_line())
        .await
        .expect("dial --json stdout timeout")
        .expect("dial --json read")
        .expect("dial --json line");
    let bound_json: serde_json::Value = serde_json::from_str(&json_line).unwrap();
    assert_eq!(
        bound_json["addr"].as_str(),
        Some(dial_sock.to_str().unwrap())
    );
    assert_eq!(bound_json["relayed"].as_bool(), Some(false));

    let dial_mode = std::fs::symlink_metadata(&dial_sock)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dial_mode, 0o600, "bound UDS forwarder must be mode 0600");

    // Round-trip over the bound Unix socket -> ALPN_STREAM -> remote Unix socket backend!
    {
        let mut s = UnixStream::connect(&dial_sock).await.unwrap();
        s.write_all(b"unix-to-unix-ok").await.unwrap();
        let mut reply = [0u8; 15];
        tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut reply))
            .await
            .expect("uds echo timeout")
            .expect("uds echo read");
        assert_eq!(&reply, b"unix-to-unix-ok");
    }
    assert_eq!(uds_accepts.load(Ordering::SeqCst), 1);

    // SIGKILL `hogman dial --bind /path.sock` -> daemon unlinks `dial_sock` cleanly!
    dial_child.kill().await.unwrap();
    let _ = dial_child.wait().await;
    assert!(
        wait_until(Duration::from_secs(3), || async { !dial_sock.exists() }).await,
        "stopping hogman dial --bind /path.sock must unlink the Unix socket cleanly"
    );

    cli_daemon.shutdown().await;
    host_daemon.shutdown().await;
    cancel_uds.cancel();
    cancel_http.cancel();
    cancel_bin.cancel();
    registry.shutdown().await;
}

#[tokio::test]
async fn e2e_step1b_relative_uds_bind_ambiguity_and_standalone_listen_lock_exclusion() {
    use hogman_cli::daemon::is_daemon_lock_held;

    let tmp = TempDirGuard::new("misc");
    let host_dir = tmp.path().join("h");
    let cli_dir = tmp.path().join("c");
    let dup_dir = tmp.path().join("d");
    for d in [&host_dir, &cli_dir, &dup_dir] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "misclab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "srv",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    // Enroll TWO active devices under `@bob/lap` to verify ambiguity fail-closed on CLI!
    let (bob1_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &cli_dir, "misclab", &reg_url, "bob", "lap", false, false,
    )
    .await;
    let (bob2_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &dup_dir, "misclab", &reg_url, "bob", "lap", false, false,
    )
    .await;
    for d in [&host_dir, &cli_dir] {
        let _ = run_hogman_json(
            d,
            &[
                "--allow-insecure-http",
                "--json",
                "sync",
                "--pen",
                "misclab",
            ],
        )
        .await;
    }

    let (be_addr, _be_accepts, cancel_be) = spawn_banner_echo_tcp_backend(b"").await;

    // 1. Ambiguous `@bob/lap` on `hogman listen --allow-peer` MUST fail closed listing BOTH
    //    64-hex peer_ids and short fingerprints!
    let (ok_ambig, _, stderr_ambig) = run_hogman(
        &host_dir,
        &[
            "--allow-insecure-http",
            "listen",
            "--pen",
            "misclab",
            "ambig-svc",
            &be_addr.to_string(),
            "--allow-peer",
            "@bob/lap",
        ],
    )
    .await;
    assert!(!ok_ambig, "ambiguous @bob/lap must fail closed");
    assert!(
        stderr_ambig.contains("ambiguous")
            && stderr_ambig.contains(&bob1_pk.to_hex())
            && stderr_ambig.contains(&bob2_pk.to_hex()),
        "ambiguity error must list both 64-hex peer_ids:\n{stderr_ambig}"
    );

    // 2. Standalone `hogman listen` acquires `daemon.lock` (no daemon running!), rejects a
    //    second standalone `hogman listen` when `daemon.lock` is held without `ipc.sock`, and
    //    releases `daemon.lock` cleanly on SIGINT!
    assert!(!is_daemon_lock_held(&host_dir));
    let mut standalone = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &host_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "--allow-insecure-http",
            "listen",
            "--pen",
            "misclab",
            "solo-svc",
            &be_addr.to_string(),
            "--allow-peer",
            &bob1_pk.to_hex(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn standalone hogman listen");

    let mut st_lines = BufReader::new(standalone.stderr.take().unwrap()).lines();
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(line)) = st_lines.next_line().await {
            if line.contains("standalone mode") {
                break;
            }
        }
    })
    .await
    .expect("timed out waiting for standalone hogman listen startup");
    assert!(
        is_daemon_lock_held(&host_dir),
        "standalone hogman listen must hold daemon.lock"
    );

    // Second `hogman listen` while `daemon.lock` is held without `ipc.sock` MUST fail closed!
    let (ok_second, _, stderr_second) = run_hogman(
        &host_dir,
        &[
            "--allow-insecure-http",
            "listen",
            "--pen",
            "misclab",
            "second-svc",
            &be_addr.to_string(),
            "--allow-peer",
            &bob1_pk.to_hex(),
        ],
    )
    .await;
    assert!(!ok_second);
    assert!(
        stderr_second.contains("ipc.sock") && stderr_second.contains("refusing to bind"),
        "expected fail-closed refusal when daemon.lock held without ipc.sock:\n{stderr_second}"
    );

    let pid = standalone.id().unwrap();
    let _ = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .await;
    let st_exit = tokio::time::timeout(Duration::from_secs(5), standalone.wait())
        .await
        .expect("standalone listen exit timeout")
        .expect("standalone listen wait");
    assert!(
        st_exit.success(),
        "standalone listen should exit cleanly on SIGINT"
    );
    assert!(
        !is_daemon_lock_held(&host_dir),
        "daemon.lock must be released after standalone listen exits"
    );

    // 3. Relative `--bind ./rel.sock` on real `hogman dial` absolutizes against cwd and works!
    let host_ipc = default_ipc_socket_path(&host_dir);
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.ipc_socket_path = Some(host_ipc.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let host_daemon = DaemonRuntime::start(host_cfg).await.unwrap();
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);

    let cli_ipc = default_ipc_socket_path(&cli_dir);
    let mut cli_cfg = DaemonConfig::new(cli_dir.clone());
    cli_cfg.ipc_socket_path = Some(cli_ipc.clone());
    cli_cfg.allow_insecure_http = true;
    cli_cfg.allow_relay_disabled = true;
    cli_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let cli_daemon = DaemonRuntime::start(cli_cfg).await.unwrap();
    cli_daemon
        .set_host_direct_addrs(gid, host_pk, host_ep.direct_addrs.clone())
        .await;

    let _listen_rel = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "rel-echo".to_owned(),
            target_tcp: Some(be_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![bob1_pk.to_hex()],
            allow_sensitive_port: false,
            allow_relay: false,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_BODY_BYTES,
            max_concurrent_streams: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_CONCURRENT,
            max_streams_per_peer: hogman_hostd::stream_host::DEFAULT_STREAM_MAX_PER_PEER,
            upstream_response_header_timeout_secs:
                hogman_hostd::stream_host::DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
            log_requests: false,
        },
    )
    .await
    .expect("listen rel-echo");

    let cwd_priv = tmp.path().join("cw");
    std::fs::create_dir_all(&cwd_priv).unwrap();
    std::fs::set_permissions(&cwd_priv, std::fs::Permissions::from_mode(0o700)).unwrap();
    let expected_abs = cwd_priv.join("r.sock");

    let mut rel_dial = Command::new(hogman_bin())
        .current_dir(&cwd_priv)
        .env("HOGMAN_STATE_DIR", &cli_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "--allow-insecure-http",
            "dial",
            "rel-echo",
            "--pen",
            "misclab",
            "--peer",
            "alice/srv",
            "--bind",
            "./r.sock",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn relative --bind dial");

    let mut out_lines = BufReader::new(rel_dial.stdout.take().unwrap()).lines();
    let printed_addr = match tokio::time::timeout(Duration::from_secs(5), out_lines.next_line())
        .await
        .expect("relative bind stdout timeout")
        .expect("relative bind stdout read")
    {
        Some(line) => line,
        None => {
            let out = rel_dial.wait_with_output().await.unwrap();
            panic!(
                "relative bind dial exited without stdout (status={:?})\nstderr:\n{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    };
    assert_eq!(
        PathBuf::from(printed_addr.trim()).file_name(),
        expected_abs.file_name()
    );
    assert!(expected_abs.exists());

    let mut s = UnixStream::connect(&expected_abs).await.unwrap();
    s.write_all(b"rel-ok").await.unwrap();
    let mut buf = [0u8; 6];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"rel-ok");

    rel_dial.kill().await.unwrap();
    let _ = rel_dial.wait().await;
    assert!(wait_until(Duration::from_secs(3), || async { !expected_abs.exists() }).await);

    cli_daemon.shutdown().await;
    host_daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}

/// Spawns a local HTTP/1.1 test backend on a `0700` Unix domain socket (supporting `/inspect`,
/// `/chunked`, `/sse`, `/101`) that records received raw requests for `--http-identity` e2e tests.
async fn spawn_http_identity_uds_backend(
    sock_path: PathBuf,
) -> (Arc<AtomicUsize>, CancellationToken) {
    let listener = UnixListener::bind(&sock_path).expect("bind identity uds backend");
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 identity uds backend");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = cancel_bg.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else {
                break;
            };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let conn_cancel = cancel_bg.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let head_end = loop {
                    let n = tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => return,
                        res = stream.read(&mut tmp) => match res {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        }
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };

                let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let path = head_str
                    .lines()
                    .next()
                    .and_then(|l| l.split(' ').nth(1))
                    .unwrap_or("/");

                if path == "/chunked" {
                    while !buf[head_end..].windows(5).any(|w| w == b"0\r\n\r\n") {
                        let n = tokio::select! {
                            biased;
                            _ = conn_cancel.cancelled() => return,
                            res = stream.read(&mut tmp) => match res {
                                Ok(0) | Err(_) => return,
                                Ok(n) => n,
                            }
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let full = String::from_utf8_lossy(&buf).into_owned();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        full.len(),
                        full
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                    return;
                }

                if path == "/101" {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                        )
                        .await;
                    let _ = stream.flush().await;
                    let _ = tokio::time::timeout(Duration::from_secs(5), conn_cancel.cancelled()).await;
                    return;
                }

                if path == "/sse" {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n\
                              e\r\ndata: live-1\n\n\r\n",
                        )
                        .await;
                    let _ = stream.flush().await;
                    let _ = tokio::time::timeout(Duration::from_secs(30), conn_cancel.cancelled()).await;
                    return;
                }

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    head_str.len(),
                    head_str
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });

    (accepts, cancel)
}

#[tokio::test]
async fn e2e_stream_http_identity_uds_and_dial_http_end_to_end() {
    let tmp = TempDirGuard::new("httpid");
    let host_dir = tmp.path().join("h");
    let cli_dir = tmp.path().join("c");
    let uds_backend_dir = tmp.path().join("be");
    let dial_uds_dir = tmp.path().join("du");
    for d in [&host_dir, &cli_dir, &uds_backend_dir, &dial_uds_dir] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "idlab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "srv",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let (bob_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &cli_dir, "idlab", &reg_url, "bob", "lap", false, false,
    )
    .await;
    for d in [&host_dir, &cli_dir] {
        let _ = run_hogman_json(
            d,
            &["--allow-insecure-http", "--json", "sync", "--pen", "idlab"],
        )
        .await;
    }

    let host_ipc = default_ipc_socket_path(&host_dir);
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.ipc_socket_path = Some(host_ipc.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let host_daemon = DaemonRuntime::start(host_cfg).await.unwrap();
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);

    let cli_ipc = default_ipc_socket_path(&cli_dir);
    let mut cli_cfg = DaemonConfig::new(cli_dir.clone());
    cli_cfg.ipc_socket_path = Some(cli_ipc.clone());
    cli_cfg.allow_insecure_http = true;
    cli_cfg.allow_relay_disabled = true;
    cli_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let cli_daemon = DaemonRuntime::start(cli_cfg).await.unwrap();
    cli_daemon
        .set_host_direct_addrs(gid, host_pk, host_ep.direct_addrs.clone())
        .await;

    // 1. Declarative fail-closed: `http_identity = true` on loopback TCP WITHOUT
    //    `allow_loopback_identity_headers = true` fails in `hogman apply`!
    let (tcp_be_addr, _tcp_accepts, cancel_tcp_be) = spawn_http1_backend().await;
    let bad_lb_toml = format!(
        "version = 1\n\n[pens.idlab.listeners.bad-lb]\ntarget = \"{tcp_be_addr}\"\nallow_peers = [\"@bob/lap\"]\nhttp_identity = true\n"
    );
    let (ok_no_opt, _, stderr_no_opt) =
        run_apply_toml(&host_dir, tmp.path(), "bad-lb.toml", &bad_lb_toml, false, false).await;
    assert!(!ok_no_opt, "http_identity on loopback TCP must fail closed");
    assert!(
        stderr_no_opt.contains("allow_loopback_identity_headers"),
        "stderr={stderr_no_opt}"
    );

    // `http_identity = true` + `allow_loopback_identity_headers = true` on loopback TCP triggers
    // the widened security elevation gate (fails closed in non-TTY without `--allow-unsafe` and
    // prints an explicit elevation warning in `--dry-run`)!
    let lb_id_toml = format!(
        "version = 1\n\n[pens.idlab.listeners.lb-id]\ntarget = \"{tcp_be_addr}\"\nallow_peers = [\"@bob/lap\"]\nhttp_identity = true\nallow_loopback_identity_headers = true\n"
    );
    let (ok_no_unsafe, _, stderr_no_unsafe) =
        run_apply_toml(&host_dir, tmp.path(), "lb-id.toml", &lb_id_toml, false, false).await;
    assert!(
        !ok_no_unsafe && stderr_no_unsafe.contains("allow-unsafe"),
        "loopback http_identity elevation must require --allow-unsafe non-interactively: {stderr_no_unsafe}"
    );
    let lb_dry_path = tmp.path().join("lb-id.toml");
    let (ok_dry, stdout_dry, stderr_dry) = run_hogman(
        &host_dir,
        &[
            "--allow-insecure-http",
            "apply",
            lb_dry_path.to_str().unwrap(),
            "--dry-run",
        ],
    )
    .await;
    assert!(ok_dry, "dry-run failed:\n{stdout_dry}\n{stderr_dry}");
    assert!(
        stdout_dry.contains("allow_loopback_identity_headers"),
        "dry-run plan must surface allow_loopback_identity_headers elevation:\n{stdout_dry}"
    );

    // 2. Start real UDS HTTP/1.1 backend + configure persistent `id-api` via `hogman apply`!
    let backend_sock = uds_backend_dir.join("id.sock");
    let (uds_accepts, cancel_uds_be) = spawn_http_identity_uds_backend(backend_sock.clone()).await;

    let id_api_toml = format!(
        "version = 1\n\n[pens.idlab.listeners.id-api]\ntarget_unix = {:?}\nallow_peers = [\"@bob/lap\"]\nhttp_identity = true\nmax_body_bytes = 1024\nmax_streams_per_peer = 4\nmax_concurrent_streams = 8\n",
        backend_sock.display().to_string()
    );
    let _ = run_apply_toml_json(&host_dir, tmp.path(), "id-api.toml", &id_api_toml, false, false)
        .await;

    // Verify `hogman listen list --json` shows `id-api` live in the daemon!
    let id_list = run_hogman_json(&host_dir, &["--json", "listen", "list", "--pen", "idlab"]).await;
    let id_svcs = id_list["services"].as_array().unwrap();
    assert!(
        id_svcs.iter().any(|s| {
            s["service"] == "id-api"
                && s["http_identity"] == true
                && s["max_concurrent_streams"] == 8
                && s["max_streams_per_peer"] == 4
        }),
        "id-api must be live in `hogman listen list`: {id_svcs:?}"
    );

    // 3. Start BOTH `hogman dial --bind <uds>` AND `hogman dial --bind 127.0.0.1:0 --http`!
    let dial_sock = dial_uds_dir.join("client.sock");
    let dial_uds_sess = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &DaemonIpcRequest::StreamDial {
            group_id_hex: gid.to_hex(),
            service: "id-api".to_owned(),
            target_peer_hex: host_pk.to_hex(),
            bind_tcp: None,
            bind_unix: Some(dial_sock.clone()),
            http_mode: false,
            allow_relay: false,
        },
    )
    .await
    .expect("dial --bind <uds>");

    let dial_http_sess = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &DaemonIpcRequest::StreamDial {
            group_id_hex: gid.to_hex(),
            service: "id-api".to_owned(),
            target_peer_hex: host_pk.to_hex(),
            bind_tcp: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            bind_unix: None,
            http_mode: true,
            allow_relay: false,
        },
    )
    .await
    .expect("dial --bind 127.0.0.1:0 --http");
    let http_addr = dial_http_sess.local_tcp_addr().unwrap();

    // Helper asserting verified GMK-free identity headers & stripped spoofed headers.
    let assert_verified_headers = |body: &str, mode: &str| {
        let lower = body.to_ascii_lowercase();
        assert!(lower.contains("host: localhost\r\n"), "{mode}: {body}");
        assert!(lower.contains("connection: close\r\n"), "{mode}: {body}");
        assert!(
            lower.contains(&format!("x-hogman-peer-id: {}\r\n", bob_pk.to_hex())),
            "{mode}: {body}"
        );
        assert!(
            lower.contains(&format!("x-hogman-group-id: {}\r\n", gid.to_hex())),
            "{mode}: {body}"
        );
        assert!(lower.contains("x-hogman-service: id-api\r\n"), "{mode}: {body}");
        assert!(lower.contains("x-hogman-scope: root\r\n"), "{mode}: {body}");
        for forbidden in [
            "spoofed-peer",
            "x-hogman-handle",
            "idlab",
            "x-forwarded-for",
            "remote-user",
        ] {
            assert!(
                !lower.contains(forbidden),
                "{mode}: forbidden {forbidden:?} leaked:\n{body}"
            );
        }
    };

    // 3a. GET + spoofed headers over BOTH `--bind <uds>` AND `--bind 127.0.0.1:0 --http`!
    {
        let mut s = UnixStream::connect(&dial_sock).await.unwrap();
        s.write_all(
            b"GET /inspect HTTP/1.1\r\nHost: fake.example\r\nX-Hogman-Peer-Id: spoofed-peer\r\nX-Hogman-Handle: bob\r\nX-Forwarded-For: 9.9.9.9\r\nRemote-User: root\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"), "uds resp={resp_str}");
        let (_, body) = resp_str.split_once("\r\n\r\n").unwrap();
        assert_verified_headers(body, "dial --bind <uds>");
    }
    {
        let mut s = TcpStream::connect(http_addr).await.unwrap();
        let req = format!(
            "GET /inspect HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Hogman-Peer-Id: spoofed-peer\r\nX-Hogman-Handle: bob\r\nX-Forwarded-For: 9.9.9.9\r\nRemote-User: root\r\n\r\n",
            http_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"), "http resp={resp_str}");
        let (_, body) = resp_str.split_once("\r\n\r\n").unwrap();
        assert_verified_headers(body, "dial --bind 127.0.0.1:0 --http");
    }

    // 3b. Chunked POST + inbound chunked trailer (`X-Hogman-Peer-Id` in trailer) dropped over BOTH!
    {
        let mut s = UnixStream::connect(&dial_sock).await.unwrap();
        s.write_all(
            b"POST /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTrailer: X-Hogman-Peer-Id\r\n\r\n5\r\nhello\r\n0\r\nX-Hogman-Peer-Id: spoofed-trailer\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"), "uds chunked={resp_str}");
        assert!(resp_str.contains("hello") && !resp_str.contains("spoofed-trailer"));
    }
    {
        let mut s = TcpStream::connect(http_addr).await.unwrap();
        let req = format!(
            "POST /chunked HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\nTrailer: X-Hogman-Peer-Id\r\n\r\n5\r\nworld\r\n0\r\nX-Hogman-Peer-Id: spoofed-trailer\r\n\r\n",
            http_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"), "http chunked={resp_str}");
        assert!(resp_str.contains("world") && !resp_str.contains("spoofed-trailer"));
    }

    // 3c. Upstream `101 Switching Protocols` rejected as `502 Bad Gateway` over `--http`!
    {
        let mut s = TcpStream::connect(http_addr).await.unwrap();
        let req = format!("GET /101 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", http_addr.port());
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "expected 502 for upstream 101, got {resp_str:?}"
        );
    }

    // 3d. Declared `Content-Length > 1024` -> `413 Payload Too Large` without dialing upstream!
    let accepts_before_413 = uds_accepts.load(Ordering::SeqCst);
    {
        let mut s = TcpStream::connect(http_addr).await.unwrap();
        let mut req = format!(
            "POST /inspect HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 1500\r\n\r\n",
            http_addr.port()
        )
        .into_bytes();
        req.extend(std::iter::repeat_n(b'X', 1500));
        s.write_all(&req).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
            "expected 413 Payload Too Large, got {resp_str:?}"
        );
    }
    assert_eq!(uds_accepts.load(Ordering::SeqCst), accepts_before_413);

    // 3e. Streaming SSE over `--bind <uds>` + stopping listener (`service_cancel`) tears down < 1s!
    {
        let stop_listen = connect_stream_listen_via_daemon_ipc(
            &host_ipc,
            &DaemonIpcRequest::StreamListen {
                group_id_hex: gid.to_hex(),
                service: "id-sse-stop".to_owned(),
                target_tcp: None,
                target_unix: Some(backend_sock.clone()),
                allowed_peer_ids_hex: vec![bob_pk.to_hex()],
                allow_sensitive_port: false,
                allow_relay: false,
                http_identity: true,
                allow_loopback_identity_headers: false,
                max_body_bytes: 64 * 1024 * 1024,
                max_concurrent_streams: 32,
                max_streams_per_peer: 8,
                upstream_response_header_timeout_secs: 30,
                log_requests: false,
            },
        )
        .await
        .expect("register id-sse-stop via daemon IPC");

        let stop_dial_sock = dial_uds_dir.join("sse-stop.sock");
        let _stop_dial = connect_stream_dial_bind_via_daemon_ipc(
            &cli_ipc,
            &DaemonIpcRequest::StreamDial {
                group_id_hex: gid.to_hex(),
                service: "id-sse-stop".to_owned(),
                target_peer_hex: host_pk.to_hex(),
                bind_tcp: None,
                bind_unix: Some(stop_dial_sock.clone()),
                http_mode: false,
                allow_relay: false,
            },
        )
        .await
        .expect("dial id-sse-stop");

        let mut sse_uds = UnixStream::connect(&stop_dial_sock).await.unwrap();
        sse_uds
            .write_all(b"GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(3), async {
            while !String::from_utf8_lossy(&buf).contains("data: live-1") {
                let n = sse_uds.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF before initial UDS SSE event");
                buf.extend_from_slice(&tmp[..n]);
            }
        })
        .await
        .expect("initial UDS SSE event timeout");

        drop(stop_listen);
        let stop_started = tokio::time::Instant::now();

        let end_res = tokio::time::timeout(Duration::from_secs(1), sse_uds.read(&mut tmp))
            .await
            .expect("stopping listener MUST tear down idle SSE stream within < 1s");
        assert!(
            matches!(end_res, Ok(0) | Err(_)),
            "expected SSE EOF/reset on service stop, got {end_res:?}"
        );
        assert!(stop_started.elapsed() < Duration::from_secs(1));
    }

    // 3f. Streaming SSE over `--bind 127.0.0.1:0 --http` + mid-stream `hogman kick` tears down < 1s!
    {
        let mut sse_stream = TcpStream::connect(http_addr).await.unwrap();
        let req = format!("GET /sse HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", http_addr.port());
        sse_stream.write_all(req.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(3), async {
            while !String::from_utf8_lossy(&buf).contains("data: live-1") {
                let n = sse_stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF before initial SSE event");
                buf.extend_from_slice(&tmp[..n]);
            }
        })
        .await
        .expect("timed out waiting for initial SSE event");

        // Owner kicks `bob` and triggers host daemon sync -> SSE stream MUST abort in < 1s!
        let _ = run_hogman_json(
            &host_dir,
            &[
                "--allow-insecure-http",
                "--json",
                "kick",
                "--pen",
                "idlab",
                "bob",
                "--yes",
            ],
        )
        .await;
        host_daemon.trigger_sync("idlab").await.unwrap();
        let kick_applied = tokio::time::Instant::now();

        let end_res = tokio::time::timeout(Duration::from_secs(1), sse_stream.read(&mut tmp))
            .await
            .expect("hogman kick MUST tear down idle SSE stream within < 1s");
        assert!(
            matches!(end_res, Ok(0) | Err(_)),
            "expected SSE EOF/reset after kick, got {end_res:?}"
        );
        assert!(kick_applied.elapsed() < Duration::from_secs(1));
    }

    drop(dial_http_sess);
    drop(dial_uds_sess);
    cli_daemon.shutdown().await;
    host_daemon.shutdown().await;
    cancel_uds_be.cancel();
    cancel_tcp_be.cancel();
    registry.shutdown().await;
}

#[tokio::test]
async fn e2e_stage1_dx_dial_errors_non_owner_listen_and_observability() {
    let tmp = TempDirGuard::new("dx-obs");
    let host_dir = tmp.path().join("h");
    let bob_dir = tmp.path().join("b");
    let carol_dir = tmp.path().join("c");
    for d in [&host_dir, &bob_dir, &carol_dir] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "dxlab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "srv",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let alice_pk_hex = init["device_pubkey"].as_str().unwrap().to_owned();

    let (bob_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &bob_dir, "dxlab", &reg_url, "bob", "worker", false, false,
    )
    .await;
    let (carol_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &carol_dir, "dxlab", &reg_url, "carol", "guest", false, false,
    )
    .await;
    for d in [&host_dir, &bob_dir, &carol_dir] {
        let _ = run_hogman_json(
            d,
            &["--allow-insecure-http", "--json", "sync", "--pen", "dxlab"],
        )
        .await;
    }

    // --- FRIC-012: status --json exposes owner_handle, owner_peer_id, and explicit is_host ---
    let bob_status = run_hogman_json(&bob_dir, &["--json", "status", "--pen", "dxlab"]).await;
    let pen_view = &bob_status["pens"][0];
    assert_eq!(pen_view["is_owner"], false);
    assert_eq!(pen_view["owner_handle"], "alice");
    assert_eq!(pen_view["owner_peer_id"], alice_pk_hex);
    let members = pen_view["members"].as_array().unwrap();
    let alice_dev = members
        .iter()
        .find(|m| m["handle"] == "alice")
        .unwrap()["devices"][0]
        .clone();
    assert_eq!(alice_dev["role"], "SERVER");
    assert_eq!(alice_dev["is_host"], true);
    let bob_dev = members
        .iter()
        .find(|m| m["handle"] == "bob")
        .unwrap()["devices"][0]
        .clone();
    assert_eq!(bob_dev["role"], "personal");
    assert_eq!(bob_dev["is_host"], false);

    // --- FRIC-012: non-owner non-host `hogman listen` error explains owner-only `is_host=true` ---
    let (non_host_ok, _, non_host_err) = run_hogman(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "listen",
            "--pen",
            "dxlab",
            "my-svc",
            "127.0.0.1:18080",
            "--allow-peer",
            "@alice/srv",
        ],
    )
    .await;
    assert!(!non_host_ok, "non-host listen must fail closed");
    assert!(
        non_host_err.contains("is_host=true")
            && non_host_err.contains("only the pen owner can enable hosting")
            && non_host_err.contains("@alice")
            && non_host_err.contains("hogman server enable bob worker --pen dxlab"),
        "expected crystal-clear non-owner listen error:\n{non_host_err}"
    );

    // --- FRIC-014: `hogman listen list --json` with no daemon running returns daemon_running=false ---
    let no_daemon_list =
        run_hogman_json(&host_dir, &["--json", "listen", "list", "--pen", "dxlab"]).await;
    assert_eq!(no_daemon_list["daemon_running"], false);
    assert_eq!(no_daemon_list["services"].as_array().unwrap().len(), 0);

    // Start host, bob, and carol daemons.
    let host_ipc = default_ipc_socket_path(&host_dir);
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.ipc_socket_path = Some(host_ipc.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let host_daemon = DaemonRuntime::start(host_cfg).await.unwrap();
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);

    let bob_ipc = default_ipc_socket_path(&bob_dir);
    let mut bob_cfg = DaemonConfig::new(bob_dir.clone());
    bob_cfg.ipc_socket_path = Some(bob_ipc.clone());
    bob_cfg.allow_insecure_http = true;
    bob_cfg.allow_relay_disabled = true;
    bob_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let bob_daemon = DaemonRuntime::start(bob_cfg).await.unwrap();

    let carol_ipc = default_ipc_socket_path(&carol_dir);
    let mut carol_cfg = DaemonConfig::new(carol_dir.clone());
    carol_cfg.ipc_socket_path = Some(carol_ipc.clone());
    carol_cfg.allow_insecure_http = true;
    carol_cfg.allow_relay_disabled = true;
    carol_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let carol_daemon = DaemonRuntime::start(carol_cfg).await.unwrap();

    // --- FRIC-010 + FRIC-024: remote dial timeout via running daemon NEVER blames state lock or game bytes! ---
    // Point bob at an unused local UDP port so the pre-QNT QUIC/relay handshake times out cleanly
    // with `HandshakeTimeout` (distinct from a post-handshake QNT direct-path barrier timeout).
    let unused_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = unused_udp.local_addr().unwrap();
    drop(unused_udp);
    bob_daemon
        .set_host_direct_addrs(gid, host_pk, vec![dead_addr])
        .await;
    let (timeout_ok, _, timeout_err) = run_hogman(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "dial",
            "--pen",
            "dxlab",
            "missing-svc",
            "--peer",
            "@alice/srv",
        ],
    )
    .await;
    assert!(!timeout_ok, "dial to unreachable peer must fail");
    assert!(
        timeout_err.contains("stream dial to peer")
            && timeout_err.contains("service 'missing-svc' failed:")
            && timeout_err.contains("handshake timed out"),
        "expected accurate remote stream dial handshake timeout error:\n{timeout_err}"
    );
    assert!(
        !timeout_err.contains("state lock") && !timeout_err.contains("game bytes"),
        "remote dial error must NEVER blame state lock or game bytes:\n{timeout_err}"
    );

    // Now wire direct hints for bob & carol -> host.
    bob_daemon
        .set_host_direct_addrs(gid, host_pk, host_ep.direct_addrs.clone())
        .await;
    carol_daemon
        .set_host_direct_addrs(gid, host_pk, host_ep.direct_addrs.clone())
        .await;

    // --- FRIC-014: `listen list --json` while daemon running with 0 listeners ---
    let empty_list =
        run_hogman_json(&host_dir, &["--json", "listen", "list", "--pen", "dxlab"]).await;
    assert_eq!(empty_list["daemon_running"], true);
    assert_eq!(empty_list["services"].as_array().unwrap().len(), 0);

    // Start local HTTP/1.1 backend and register `obs-api` (`http_identity`, `log_requests`) via
    // daemon IPC to verify both `hogman listen list --json` metadata and privacy-safe request logs.
    let (be_addr, _be_hits, cancel_be) = spawn_http1_backend().await;
    let mut listen_sess = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "obs-api".to_owned(),
            target_tcp: Some(be_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![bob_pk.to_hex()],
            allow_sensitive_port: false,
            allow_relay: false,
            http_identity: true,
            allow_loopback_identity_headers: true,
            max_body_bytes: 64 * 1024 * 1024,
            max_concurrent_streams: 32,
            max_streams_per_peer: 8,
            upstream_response_header_timeout_secs: 30,
            log_requests: true,
        },
    )
    .await
    .expect("register obs-api with log_requests via daemon IPC");

    // --- FRIC-014: `hogman listen list --json` shows registered listener metadata ---
    let active_list =
        run_hogman_json(&host_dir, &["--json", "listen", "list", "--pen", "dxlab"]).await;
    assert_eq!(active_list["daemon_running"], true);
    let services = active_list["services"].as_array().unwrap();
    assert_eq!(services.len(), 1);
    assert_eq!(services[0]["service"], "obs-api");
    assert_eq!(services[0]["target"], be_addr.to_string());
    assert_eq!(services[0]["http_identity"], true);
    assert_eq!(services[0]["allow_relay"], false);
    assert_eq!(services[0]["log_requests"], true);
    assert_eq!(services[0]["allowed_peers_count"], 1);
    assert_eq!(services[0]["active_streams"], 0);
    assert_eq!(services[0]["max_concurrent_streams"], 32);
    assert_eq!(services[0]["max_streams_per_peer"], 8);

    // Authorized bob makes an HTTP request with sensitive header/query/body canaries!
    let dial_sess = connect_stream_dial_bind_via_daemon_ipc(
        &bob_ipc,
        &DaemonIpcRequest::StreamDial {
            group_id_hex: gid.to_hex(),
            service: "obs-api".to_owned(),
            target_peer_hex: host_pk.to_hex(),
            bind_tcp: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            bind_unix: None,
            http_mode: true,
            allow_relay: false,
        },
    )
    .await
    .expect("bob dial obs-api");
    let local_http = dial_sess.local_tcp_addr().unwrap();
    {
        let mut s = TcpStream::connect(local_http).await.unwrap();
        let body = b"BODY_SECRET_CANARY_XYZ";
        let req = format!(
            "POST /private?key=QUERY_SECRET_CANARY_XYZ HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             Authorization: Bearer HEADER_SECRET_CANARY_XYZ\r\n\
             Content-Length: {}\r\n\r\n",
            local_http.port(),
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        s.write_all(body).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
    }

    // Unauthorized carol dials obs-api -> denied_allowlist (and FRIC-010: no state lock / game bytes)!
    let (carol_ok, _, carol_err) = run_hogman(
        &carol_dir,
        &[
            "--allow-insecure-http",
            "dial",
            "--pen",
            "dxlab",
            "obs-api",
            "--peer",
            "@alice/srv",
        ],
    )
    .await;
    assert!(!carol_ok, "non-allowlisted carol dial must fail");
    assert!(
        carol_err.contains("stream dial to peer")
            && carol_err.contains("service 'obs-api' failed:")
            && !carol_err.contains("state lock")
            && !carol_err.contains("game bytes"),
        "expected clean remote denial without state lock / game bytes:\n{carol_err}"
    );

    // Collect the two `request_log` IPC notices from the daemon listener session!
    let bob_prefix = &bob_pk.to_hex()[..12];
    let carol_prefix = &carol_pk.to_hex()[..12];
    let mut logged_lines = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while logged_lines.len() < 2 {
            if let Some(notice) = listen_sess.next_notice().await
                && notice.event == "request_log"
            {
                let svc = notice.service.as_deref().unwrap_or("");
                let peer = notice.peer_prefix.as_deref().unwrap_or("");
                let outcome = notice.outcome.as_deref().unwrap_or("");
                let line = match notice.status {
                    Some(code) => format!("[stream] service={svc} peer={peer} outcome={outcome} status={code}"),
                    None => format!("[stream] service={svc} peer={peer} outcome={outcome}"),
                };
                logged_lines.push(line);
            }
        }
    })
    .await
    .expect("timed out waiting for request_log IPC notices");

    let joined = logged_lines.join("\n");
    assert!(
        joined.contains(&format!(
            "[stream] service=obs-api peer={bob_prefix} outcome=http_response status=200"
        )),
        "missing 200 log line:\n{joined}"
    );
    assert!(
        joined.contains(&format!(
            "[stream] service=obs-api peer={carol_prefix} outcome=denied_allowlist"
        )),
        "missing denied_allowlist log line:\n{joined}"
    );
    for canary in [
        "HEADER_SECRET_CANARY_XYZ",
        "QUERY_SECRET_CANARY_XYZ",
        "BODY_SECRET_CANARY_XYZ",
        "/private",
    ] {
        assert!(
            !joined.contains(canary),
            "log_requests must NEVER log headers/query/body ({canary}):\n{joined}"
        );
    }

    // Stop listener -> `listen list --json` returns empty again.
    drop(dial_sess);
    drop(listen_sess);
    assert!(
        wait_until(Duration::from_secs(3), || {
            let host_dir = host_dir.clone();
            async move {
                let res =
                    run_hogman_json(&host_dir, &["--json", "listen", "list", "--pen", "dxlab"])
                        .await;
                res["services"].as_array().is_some_and(|a| a.is_empty())
            }
        })
        .await,
        "stopping listener must remove it from `hogman listen list`"
    );

    carol_daemon.shutdown().await;
    bob_daemon.shutdown().await;
    host_daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}

/// Picks a free non-denied loopback TCP port `>= 1024` for persistent dial E2E tests.
fn pick_free_persistent_tcp_port() -> SocketAddr {
    for _ in 0..64 {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        if addr.port() >= 1024 && !hogman_net::is_denied_game_port(addr.port()) {
            return addr;
        }
    }
    panic!("failed to pick free non-denied loopback TCP port >= 1024");
}

/// Comprehensive live-daemon PR 2 E2E test covering:
/// - Zero-share persistent `hogman listen --persist` (`streams.json` starts embedded
///   `HostdServer` with `{ALPN_STREAM, ALPN_REVOCATION_PUSH}` and NO `ALPN_WEB`/ACME)
/// - Ephemeral vs persistent listener slug collision fail-closed (both directions)
/// - Persistent TCP & UDS `hogman dial --persist` (`dials.json` -> lazy `DialSupervisor`
///   bound permanently in `"idle"`, opening cached QUIC on first traffic -> `"connected"`)
/// - Dynamic `DialGuard` UDS + TCP loop rejection (`RT-5`)
/// - `hogman dial --list --json` and `hogman listen --list --json` showing BOTH persistent
///   (`persistent: true`) and live ephemeral (`persistent: false`) entries (`RT-8`)
/// - Live `streams.json` allowlist removal tearing down active streams immediately, returning
///   uniform `Denied` (`last_error_reason = "stream_denied"`), and recovering cleanly once
///   re-added (`RT-2`)
/// - Host listener stop + restart (transport drop) -> client `DialSupervisor` stays bound at
///   exact same port/UDS path and transparently reconnects on next request (`RT-6`)
/// - `hogman server disable` removing local `streams.json` cleanly (`RT-7`), client
///   transitioning to `"denied"` (`peer_not_host`), waking back to `"idle"` on `server enable`
///   without reviving forgotten `streams.json`, and `hogman kick` transitioning client to
///   `"denied"` (`peer_revoked`) with immediate active-stream cancellation!
#[tokio::test]
async fn pr2_persistent_listen_dial_lazy_reconnect_allowlist_revocation_and_list_e2e() {
    use hogman_cli::daemon::{
        DaemonEvent, EventsConsumer, LocalDialsFile, default_dials_file_path,
        subscribe_events_via_daemon_ipc,
    };
    use hogman_cli::ops::default_streams_file_path;

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let work = TempDirGuard::new("pr2-e2e");
    let host_dir = work.path().join("host");
    let bob_dir = work.path().join("bob");
    let carol_dir = work.path().join("carol");
    let uds_dir = work.path().join("uds");
    std::fs::create_dir_all(&uds_dir).unwrap();
    std::fs::set_permissions(&uds_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let init = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "perslab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "srv",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let (bob_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &bob_dir, "perslab", &reg_url, "bob", "worker", false, false,
    )
    .await;
    let (carol_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &carol_dir, "perslab", &reg_url, "carol", "other", false, false,
    )
    .await;
    // Enroll a second server device on alice (srv2) so alice can also kick srv later if needed,
    // or we kick bob / test host revocation cleanly using alice's owner key.
    for d in [&host_dir, &bob_dir, &carol_dir] {
        let _ = run_hogman_json(
            d,
            &["--allow-insecure-http", "--json", "sync", "--pen", "perslab"],
        )
        .await;
    }

    // Start local raw echo backend (no initial banner so raw TCP prefix guard receives client bytes first).
    let (be_addr, _be_hits, cancel_be) = spawn_banner_echo_tcp_backend(b"").await;

    // Start host and bob daemons (host has 0 shares.json!).
    let host_ipc = default_ipc_socket_path(&host_dir);
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.ipc_socket_path = Some(host_ipc.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    host_cfg.shares_watch_interval = Duration::from_millis(50);
    let host_daemon = DaemonRuntime::start(host_cfg).await.unwrap();
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);
    assert!(
        !host_daemon.is_pen_hosting(&gid).await,
        "zero-share host with no streams.json must not start HostdServer yet"
    );

    let bob_ipc = default_ipc_socket_path(&bob_dir);
    let mut bob_cfg = DaemonConfig::new(bob_dir.clone());
    bob_cfg.ipc_socket_path = Some(bob_ipc.clone());
    bob_cfg.allow_insecure_http = true;
    bob_cfg.allow_relay_disabled = true;
    bob_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    bob_cfg.shares_watch_interval = Duration::from_millis(50);
    let bob_daemon = DaemonRuntime::start(bob_cfg).await.unwrap();
    bob_daemon
        .set_host_direct_addrs(gid, host_pk, host_ep.direct_addrs.clone())
        .await;

    // Subscribe to Bob's host-only `ipc.sock` events to verify `DialStateChanged` emissions.
    let mut bob_events = subscribe_events_via_daemon_ipc(
        &bob_ipc,
        Some(gid.to_hex()),
        EventsConsumer::EventsCli,
    )
    .await
    .expect("subscribe bob ipc events");

    // 1. Persist listener on Host (`streams.json` via `hogman apply`) with 0 `shares.json` ->
    //    embedded `HostdServer` starts with {ALPN_STREAM, ALPN_REVOCATION_PUSH} (zero ALPN_WEB / ACME!).
    let host_tickets_toml = format!(
        "version = 1\n\n[pens.perslab.listeners.tickets]\ntarget = \"{be_addr}\"\nallow_peers = [\"@bob/worker\"]\n"
    );
    let _ = run_apply_toml_json(
        &host_dir,
        work.path(),
        "host-tickets.toml",
        &host_tickets_toml,
        false,
        false,
    )
    .await;
    assert!(host_daemon.is_pen_hosting(&gid).await);
    let alpns = host_daemon.pen_endpoint_alpns(&gid).await.unwrap();
    assert!(alpns.contains(&ALPN_STREAM.to_vec()));
    assert!(alpns.contains(&ALPN_REVOCATION_PUSH.to_vec()));
    assert!(
        !alpns.contains(&hogman_dag::ALPN_WEB.to_vec()),
        "stream-only host must NOT advertise ALPN_WEB: {alpns:?}"
    );

    // 2. Ephemeral vs persistent slug collision fails closed in BOTH directions!
    let eph_collide = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "tickets".to_owned(),
            target_tcp: Some(be_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![bob_pk.to_hex()],
            allow_sensitive_port: false,
            allow_relay: false,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: 64 * 1024 * 1024,
            max_concurrent_streams: 32,
            max_streams_per_peer: 8,
            upstream_response_header_timeout_secs: 30,
            log_requests: false,
        },
    )
    .await;
    assert!(
        eph_collide.is_err(),
        "ephemeral listen colliding with persistent service must fail closed"
    );

    let eph_other = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "eph-only".to_owned(),
            target_tcp: Some(be_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![bob_pk.to_hex()],
            allow_sensitive_port: false,
            allow_relay: false,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: 64 * 1024 * 1024,
            max_concurrent_streams: 32,
            max_streams_per_peer: 8,
            upstream_response_header_timeout_secs: 30,
            log_requests: false,
        },
    )
    .await
    .expect("ephemeral listener on distinct slug succeeds");

    let collide_toml = format!(
        "version = 1\n\n[pens.perslab.listeners.eph-only]\ntarget = \"{be_addr}\"\nallow_peers = [\"@bob/worker\"]\n"
    );
    let (pers_collide_ok, _, pers_collide_err) = run_apply_toml(
        &host_dir,
        work.path(),
        "host-eph-collide.toml",
        &collide_toml,
        false,
        false,
    )
    .await;
    assert!(
        !pers_collide_ok && pers_collide_err.contains("ephemeral"),
        "persistent listen colliding with live ephemeral must fail closed: {pers_collide_err}"
    );

    // Verify `hogman listen list --json` shows BOTH persistent (`true`) and ephemeral (`false`)!
    let host_list =
        run_hogman_json(&host_dir, &["--json", "listen", "list", "--pen", "perslab"]).await;
    let svcs = host_list["services"].as_array().unwrap();
    assert_eq!(svcs.len(), 2);
    assert_eq!(
        svcs.iter().find(|s| s["service"] == "tickets").unwrap()["persistent"],
        true
    );
    assert_eq!(
        svcs.iter().find(|s| s["service"] == "eph-only").unwrap()["persistent"],
        false
    );

    // 3. Persist BOTH a TCP dial and a UDS dial on Bob (`dials.json`) in one `hogman apply`!
    let tcp_dial_addr = pick_free_persistent_tcp_port();
    let uds_dial_path = uds_dir.join("tickets.sock");
    let bob_dials_toml = format!(
        "version = 1\n\n[pens.perslab.dials.tickets-tcp]\nservice = \"tickets\"\npeer = \"@alice/srv\"\nbind = \"{tcp_dial_addr}\"\n\n[pens.perslab.dials.tickets-uds]\nservice = \"tickets\"\npeer = \"@alice/srv\"\nbind_unix = {:?}\n",
        uds_dial_path.display().to_string()
    );
    let _ = run_apply_toml_json(
        &bob_dir,
        work.path(),
        "bob-dials.toml",
        &bob_dials_toml,
        false,
        false,
    )
    .await;

    // RT-5: Both bound TCP port and UDS path are dynamically registered in Bob's live DialGuard!
    assert!(bob_daemon.dial_guard().is_forbidden_loopback_port(tcp_dial_addr.port()));
    assert!(bob_daemon.dial_guard().is_forbidden_unix_path(&uds_dial_path));
    assert!(bob_daemon.dial_guard().check_unix_socket_path(&uds_dial_path).is_err());

    // Initial state is `"idle"` (lazy connect — zero idle background QUIC connection!).
    let dials_idle =
        run_hogman_json(&bob_dir, &["--json", "dial", "list", "--pen", "perslab"]).await;
    assert_eq!(dials_idle["daemon_running"], true);
    let dial_arr = dials_idle["dials"].as_array().unwrap();
    assert_eq!(dial_arr.len(), 2);
    for d in dial_arr {
        assert_eq!(d["persistent"], true);
        assert_eq!(d["state"], "idle");
        assert_eq!(d["peer_id"], host_pk.to_hex());
    }

    // 4. Open a live ephemeral dial alongside the persistent dials -> `dial list --json` shows BOTH!
    let eph_dial = connect_stream_dial_bind_via_daemon_ipc(
        &bob_ipc,
        &DaemonIpcRequest::StreamDial {
            group_id_hex: gid.to_hex(),
            service: "eph-only".to_owned(),
            target_peer_hex: host_pk.to_hex(),
            bind_tcp: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            bind_unix: None,
            http_mode: false,
            allow_relay: false,
        },
    )
    .await
    .expect("ephemeral dial succeeds");

    let mixed_dials =
        run_hogman_json(&bob_dir, &["--json", "dial", "list", "--pen", "perslab"]).await;
    let mixed_arr = mixed_dials["dials"].as_array().unwrap();
    assert_eq!(mixed_arr.len(), 3);
    assert!(mixed_arr.iter().any(|d| d["name"] == "tickets-tcp" && d["persistent"] == true));
    assert!(mixed_arr.iter().any(|d| d["name"] == "tickets-uds" && d["persistent"] == true));
    assert!(
        mixed_arr
            .iter()
            .any(|d| d["service"] == "eph-only" && d["persistent"] == false && d["state"] == "connected"),
        "live ephemeral dial must appear in dial list: {mixed_arr:?}"
    );
    drop(eph_dial);
    drop(eph_other);

    // 5. Traffic through BOTH persistent TCP and persistent UDS dials triggers lazy connect -> `"connected"`!
    {
        let mut s = TcpStream::connect(tcp_dial_addr).await.expect("connect tcp dial");
        s.write_all(b"PING-TCP-1").await.unwrap();
        let mut buf = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"PING-TCP-1");
    }
    {
        let mut s = UnixStream::connect(&uds_dial_path)
            .await
            .expect("connect uds dial");
        s.write_all(b"PING-UDS-1").await.unwrap();
        let mut buf = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"PING-UDS-1");
    }

    let dials_conn =
        run_hogman_json(&bob_dir, &["--json", "dial", "list", "--pen", "perslab"]).await;
    for d in dials_conn["dials"].as_array().unwrap() {
        assert_eq!(d["state"], "connected", "dial={d:?}");
        assert!(d.get("last_error_reason").is_none() || d["last_error_reason"].is_null());
    }

    // 6. Modify `streams.json` via `hogman apply` removing Bob from `allowed_peers` while a stream is open:
    //    - Active stream is torn down immediately!
    //    - Next connect gets uniform `Denied` (`last_error_reason == "stream_denied"`), dial stays bound!
    //    - Re-adding Bob recovers cleanly!
    let mut held_stream = UnixStream::connect(&uds_dial_path).await.unwrap();
    held_stream.write_all(b"ALIVE").await.unwrap();
    let mut alive_buf = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(3), held_stream.read_exact(&mut alive_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&alive_buf, b"ALIVE");

    let host_carol_only_toml = format!(
        "version = 1\n\n[pens.perslab.listeners.tickets]\ntarget = \"{be_addr}\"\nallow_peers = [\"{}\"]\n",
        carol_pk.to_hex()
    );
    let _ = run_apply_toml_json(
        &host_dir,
        work.path(),
        "host-carol-only.toml",
        &host_carol_only_toml,
        false,
        false,
    )
    .await;

    // Active stream MUST close promptly!
    let mut eof_buf = [0u8; 8];
    let read_after_remove =
        tokio::time::timeout(Duration::from_secs(3), held_stream.read(&mut eof_buf))
            .await
            .expect("active stream must be torn down promptly on allowed_peers removal");
    assert!(
        matches!(read_after_remove, Ok(0) | Err(_)),
        "expected EOF or reset after allowlist removal, got {read_after_remove:?}"
    );

    // Next connect gets uniform Denied (`stream_denied`) without breaking local bind!
    {
        let mut denied_stream = UnixStream::connect(&uds_dial_path).await.unwrap();
        let mut tmp = [0u8; 8];
        let res = tokio::time::timeout(Duration::from_secs(3), denied_stream.read(&mut tmp))
            .await
            .expect("denied stream must close promptly");
        assert!(matches!(res, Ok(0) | Err(_)));
    }
    assert!(
        wait_until(Duration::from_secs(3), || {
            let bob_dir = bob_dir.clone();
            async move {
                let v =
                    run_hogman_json(&bob_dir, &["--json", "dial", "list", "--pen", "perslab"])
                        .await;
                v["dials"]
                    .as_array()
                    .and_then(|arr| arr.iter().find(|d| d["name"] == "tickets-uds"))
                    .is_some_and(|d| d["last_error_reason"] == "stream_denied")
            }
        })
        .await,
        "uniform Denied must set last_error_reason = stream_denied"
    );

    // Re-add Bob -> exact same persisted UDS dial recovers cleanly!
    let host_bob_hex_toml = format!(
        "version = 1\n\n[pens.perslab.listeners.tickets]\ntarget = \"{be_addr}\"\nallow_peers = [\"{}\"]\n",
        bob_pk.to_hex()
    );
    let _ = run_apply_toml_json(
        &host_dir,
        work.path(),
        "host-bob-readd.toml",
        &host_bob_hex_toml,
        false,
        false,
    )
    .await;
    {
        let mut recovered = UnixStream::connect(&uds_dial_path).await.unwrap();
        recovered.write_all(b"RECOVERED!").await.unwrap();
        let mut buf = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), recovered.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"RECOVERED!");
    }

    // 7. Stop & restart Host's persistent listener (`apply --prune` stops embedded HostdServer and
    //    closes the QUIC connection, then `apply` restarts HostdServer!) -> Bob's persisted
    //    TCP & UDS dials stay bound at exact same port/path and transparently reconnect!
    let _ = run_apply_toml_json(
        &host_dir,
        work.path(),
        "host-empty.toml",
        "version = 1\n\n[pens.perslab]\n",
        true,
        false,
    )
    .await;
    assert!(
        wait_until(Duration::from_secs(3), || async {
            !host_daemon.is_pen_hosting(&gid).await
        })
        .await,
        "removing last persistent stream with 0 shares must stop HostdServer"
    );

    let _ = run_apply_toml_json(
        &host_dir,
        work.path(),
        "host-bob-readd.toml",
        &host_bob_hex_toml,
        false,
        false,
    )
    .await;
    assert!(host_daemon.is_pen_hosting(&gid).await);

    // Transparent reconnect on the exact same TCP port and UDS path!
    {
        let mut s = TcpStream::connect(tcp_dial_addr).await.unwrap();
        s.write_all(b"AFTER-DROP").await.unwrap();
        let mut buf = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"AFTER-DROP");
    }

    // 8. `hogman server disable` on Host removes local `streams.json` cleanly (`RT-7`), and
    //    syncing Bob immediately cancels active streams, drops QUIC conn, and transitions to
    //    `denied` (`peer_not_host`)!
    let streams_path = default_streams_file_path(&host_dir, &gid);
    assert!(streams_path.exists());
    let mut held_before_disable = UnixStream::connect(&uds_dial_path).await.unwrap();
    held_before_disable.write_all(b"PRE-DIS").await.unwrap();
    let mut pre_buf = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(3), held_before_disable.read_exact(&mut pre_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&pre_buf, b"PRE-DIS");

    let (dis_ok, dis_out, dis_err) = run_hogman(
        &host_dir,
        &[
            "--allow-insecure-http",
            "server",
            "disable",
            "alice",
            "srv",
            "--pen",
            "perslab",
        ],
    )
    .await;
    assert!(dis_ok, "server disable failed:\n{dis_out}\n{dis_err}");
    assert!(
        !streams_path.exists(),
        "RT-7: hogman server disable on this host MUST remove local streams.json"
    );

    bob_daemon.trigger_sync("perslab").await.expect("bob sync");
    let mut after_dis_buf = [0u8; 8];
    let after_dis = tokio::time::timeout(Duration::from_secs(3), held_before_disable.read(&mut after_dis_buf))
        .await
        .expect("active dial stream must cancel immediately on host demotion");
    assert!(matches!(after_dis, Ok(0) | Err(_)));

    assert!(
        wait_until(Duration::from_secs(3), || {
            let bob_dir = bob_dir.clone();
            async move {
                let v =
                    run_hogman_json(&bob_dir, &["--json", "dial", "list", "--pen", "perslab"])
                        .await;
                v["dials"].as_array().is_some_and(|arr| {
                    arr.iter().all(|d| {
                        d["state"] == "denied" && d["last_error_reason"] == "peer_not_host"
                    })
                })
            }
        })
        .await,
        "host demotion must transition persistent dials to denied (peer_not_host)"
    );

    // Verify `DialStateChanged` with `state="denied", reason=Some("peer_not_host")` arrived on `ipc.sock`!
    let mut saw_denied_event = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), bob_events.next_event()).await {
            Ok(Ok(Some(DaemonEvent::DialStateChanged {
                state,
                reason,
                ..
            }))) if state == "denied" && reason.as_deref() == Some("peer_not_host") => {
                saw_denied_event = true;
                break;
            }
            Ok(Ok(Some(_))) => continue,
            _ => break,
        }
    }
    assert!(
        saw_denied_event,
        "must emit DialStateChanged(denied, peer_not_host) on ipc.sock"
    );

    // 9. Re-enable hosting on Host -> `streams.json` was NOT revived, and Bob's dials wake
    //    automatically from `"denied"` -> `"idle"` once `is_host_active` returns!
    let (en_ok, en_out, en_err) = run_hogman(
        &host_dir,
        &[
            "--allow-insecure-http",
            "server",
            "enable",
            "alice",
            "srv",
            "--pen",
            "perslab",
        ],
    )
    .await;
    assert!(en_ok, "server enable failed:\n{en_out}\n{en_err}");
    assert!(!streams_path.exists(), "re-enabling server must not revive cleared streams.json");

    bob_daemon.trigger_sync("perslab").await.expect("bob sync");
    assert!(
        wait_until(Duration::from_secs(3), || {
            let bob_dir = bob_dir.clone();
            async move {
                let v =
                    run_hogman_json(&bob_dir, &["--json", "dial", "list", "--pen", "perslab"])
                        .await;
                v["dials"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().all(|d| d["state"] == "idle"))
            }
        })
        .await,
        "re-enabling host must wake persistent dials back to idle"
    );

    // 10. Test `peer_revoked` by enrolling Carol as a server, persisting a dial to Carol, then
    //     kicking Carol (`hogman kick`) -> Bob's dial to Carol transitions to `denied` (`peer_revoked`)!
    let (en_carol_ok, _, en_carol_err) = run_hogman(
        &host_dir,
        &[
            "--allow-insecure-http",
            "server",
            "enable",
            "carol",
            "other",
            "--pen",
            "perslab",
        ],
    )
    .await;
    assert!(en_carol_ok, "enable carol server failed: {en_carol_err}");
    bob_daemon.trigger_sync("perslab").await.expect("bob sync");

    let carol_dial_addr = pick_free_persistent_tcp_port();
    let bob_carol_toml = format!(
        "version = 1\n\n[pens.perslab.dials.carol-svc]\nservice = \"carol-svc\"\npeer = \"{}\"\nbind = \"{carol_dial_addr}\"\n",
        carol_pk.to_hex()
    );
    let _ = run_apply_toml_json(
        &bob_dir,
        work.path(),
        "bob-carol-dial.toml",
        &bob_carol_toml,
        false,
        false,
    )
    .await;

    let (kick_ok, kick_out, kick_err) = run_hogman(
        &host_dir,
        &[
            "--allow-insecure-http",
            "kick",
            "carol",
            "--pen",
            "perslab",
            "--yes",
        ],
    )
    .await;
    assert!(kick_ok, "kick carol failed:\n{kick_out}\n{kick_err}");

    bob_daemon.trigger_sync("perslab").await.expect("bob sync");
    assert!(
        wait_until(Duration::from_secs(3), || {
            let bob_dir = bob_dir.clone();
            async move {
                let v =
                    run_hogman_json(&bob_dir, &["--json", "dial", "list", "--pen", "perslab"])
                        .await;
                v["dials"]
                    .as_array()
                    .and_then(|arr| arr.iter().find(|d| d["name"] == "carol-svc"))
                    .is_some_and(|d| {
                        d["state"] == "denied" && d["last_error_reason"] == "peer_revoked"
                    })
            }
        })
        .await,
        "kicking host peer must transition persistent dial to denied (peer_revoked)"
    );

    // Verify `hogman apply --prune` removes `tickets-uds` cleanly and updates daemon + dials.json!
    let bob_pruned_toml = format!(
        "version = 1\n\n[pens.perslab.dials.tickets-tcp]\nservice = \"tickets\"\npeer = \"@alice/srv\"\nbind = \"{tcp_dial_addr}\"\n"
    );
    let _ = run_apply_toml_json(
        &bob_dir,
        work.path(),
        "bob-prune-uds.toml",
        &bob_pruned_toml,
        true,
        false,
    )
    .await;
    assert!(!uds_dial_path.exists(), "removed UDS dial must unlink socket cleanly");
    assert!(
        !bob_daemon.dial_guard().is_forbidden_unix_path(&uds_dial_path),
        "removed UDS dial must release DialGuard path"
    );

    // Stop Bob's daemon -> verify offline `hogman dial list --json` reads dials.json!
    drop(bob_events);
    bob_daemon.shutdown().await;
    let offline_dials =
        run_hogman_json(&bob_dir, &["--json", "dial", "list", "--pen", "perslab"]).await;
    assert_eq!(offline_dials["daemon_running"], false);
    let dials_file = LocalDialsFile::load_from_file(&default_dials_file_path(&bob_dir, &gid)).unwrap();
    assert_eq!(offline_dials["dials"].as_array().unwrap().len(), dials_file.dials.len());
    for d in offline_dials["dials"].as_array().unwrap() {
        assert_eq!(d["persistent"], true);
        assert_eq!(d["state"], "stopped");
    }

    host_daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}

/// PR 2 resilience & hardening E2E test covering:
/// - Pre-`503` HTTP CSRF / Host / framing validation while persistent `--http` dial is denied (`RT-7`):
///   evil `Origin` / evil `Host` -> `403`, ambiguous CL+TE -> `400`, valid loopback -> `503`!
/// - `bind_error` isolation (`RT-7`): one dial pointing at nonexistent parent dir enters
///   `"bind_error"` while sibling valid dial stays `"idle"` and transfers traffic cleanly, AND
///   the `bind_error` dial's UDS path stays blocked in `DialGuard` (`RT-5`)!
/// - Cross-pen duplicate bind target rejection (`RT-5`): both at CLI `--persist` time and in
///   `DialSupervisor` if written directly to another pen's `dials.json`.
#[tokio::test]
async fn pr2_persistent_dial_http_pre_503_csrf_bind_error_isolation_and_cross_pen_collision_e2e() {
    use hogman_cli::daemon::{LocalDialSpec, LocalDialsFile, default_dials_file_path};

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let work = TempDirGuard::new("pr2-hard");
    let host_dir = work.path().join("host");
    let bob_dir = work.path().join("bob");

    // Pen 1 (`penone`)
    let init1 = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "penone",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "srv",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid1 = GroupId::from_hex(init1["group_id"].as_str().unwrap()).unwrap();
    let (bob_pk1, _) = common::enroll_direct_for_e2e(
        &host_dir, &bob_dir, "penone", &reg_url, "bob", "worker", false, false,
    )
    .await;

    // Pen 2 (`pentwo`) on the exact same devices to test cross-pen bind target collision!
    let init2 = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "pentwo",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "srv",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid2 = GroupId::from_hex(init2["group_id"].as_str().unwrap()).unwrap();
    let (_bob_pk2, _) = common::enroll_direct_for_e2e(
        &host_dir, &bob_dir, "pentwo", &reg_url, "bob", "worker", false, false,
    )
    .await;
    for d in [&host_dir, &bob_dir] {
        for p in ["penone", "pentwo"] {
            let _ = run_hogman_json(
                d,
                &["--allow-insecure-http", "--json", "sync", "--pen", p],
            )
            .await;
        }
    }

    let (be_addr, _be_hits, cancel_be) = spawn_banner_echo_tcp_backend(b"").await;

    // Start host daemon and persist a listener on penone.
    let host_ipc = default_ipc_socket_path(&host_dir);
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.ipc_socket_path = Some(host_ipc.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    host_cfg.shares_watch_interval = Duration::from_millis(50);
    let host_daemon = DaemonRuntime::start(host_cfg).await.unwrap();
    let host_ep1 = host_daemon.pen_local_addr(&gid1).await.unwrap();
    let host_pk1 = Ed25519PublicKey(host_ep1.peer_id);
    let host_ep2 = host_daemon.pen_local_addr(&gid2).await.unwrap();
    let host_pk2 = Ed25519PublicKey(host_ep2.peer_id);

    let host_penone_toml = format!(
        "version = 1\n\n[pens.penone.listeners.echo-svc]\ntarget = \"{be_addr}\"\nallow_peers = [\"{}\"]\n",
        bob_pk1.to_hex()
    );
    let _ = run_apply_toml_json(
        &host_dir,
        work.path(),
        "host-penone.toml",
        &host_penone_toml,
        false,
        false,
    )
    .await;

    // Pre-populate Bob's `penone/dials.json` BEFORE starting Bob's daemon with:
    //  1. `broken-uds`: nonexistent parent directory -> MUST isolate into `bind_error`!
    //  2. `healthy-tcp`: valid loopback TCP -> MUST stay healthy `"idle"` and transfer data!
    //  3. `http-denied`: valid `--http` loopback TCP pointing at a non-host peer (or host
    //     whose service isn't listening / peer demoted) -> MUST enforce 403/400 BEFORE 503!
    let missing_uds_path = work.path().join("nonexistent-tmpfs-dir").join("broken.sock");
    let healthy_tcp_addr = pick_free_persistent_tcp_port();
    let http_dial_addr = pick_free_persistent_tcp_port();
    // Use a valid Ed25519 pubkey that is NOT a member/host in penone so `http-denied` is
    // immediately in `state = "denied"` (`peer_revoked`) with zero network dialing!
    let unknown_peer_hex = hogman_dag::Ed25519SecretKey::generate()
        .unwrap()
        .public_key()
        .to_hex();

    let mut http_spec = LocalDialSpec::tcp(
        "http-denied",
        "web-api",
        unknown_peer_hex,
        http_dial_addr,
    );
    http_spec.http_mode = true;

    let dials1 = LocalDialsFile::new(vec![
        LocalDialSpec::unix(
            "broken-uds",
            "echo-svc",
            host_pk1.to_hex(),
            missing_uds_path.display().to_string(),
        ),
        LocalDialSpec::tcp("healthy-tcp", "echo-svc", host_pk1.to_hex(), healthy_tcp_addr),
        http_spec,
    ]);
    dials1
        .save_to_file(&default_dials_file_path(&bob_dir, &gid1))
        .unwrap();

    // Start Bob's daemon.
    let bob_ipc = default_ipc_socket_path(&bob_dir);
    let mut bob_cfg = DaemonConfig::new(bob_dir.clone());
    bob_cfg.ipc_socket_path = Some(bob_ipc.clone());
    bob_cfg.allow_insecure_http = true;
    bob_cfg.allow_relay_disabled = true;
    bob_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    bob_cfg.shares_watch_interval = Duration::from_millis(50);
    let bob_daemon = DaemonRuntime::start(bob_cfg).await.unwrap();
    bob_daemon
        .set_host_direct_addrs(gid1, host_pk1, host_ep1.direct_addrs.clone())
        .await;

    // 1. Verify `bind_error` isolation AND `DialGuard` protection for `broken-uds`!
    let list = run_hogman_json(&bob_dir, &["--json", "dial", "list", "--pen", "penone"]).await;
    let arr = list["dials"].as_array().unwrap();
    let broken = arr.iter().find(|d| d["name"] == "broken-uds").unwrap();
    let healthy = arr.iter().find(|d| d["name"] == "healthy-tcp").unwrap();
    let http_d = arr.iter().find(|d| d["name"] == "http-denied").unwrap();
    assert_eq!(broken["state"], "bind_error");
    assert_eq!(broken["last_error_reason"], "bind_error");
    assert_eq!(healthy["state"], "idle");
    assert_eq!(http_d["state"], "denied");
    assert_eq!(http_d["last_error_reason"], "peer_revoked");
    assert!(
        bob_daemon.dial_guard().is_forbidden_unix_path(&missing_uds_path),
        "RT-5: even a bind_error dial's UDS path must stay registered in DialGuard"
    );

    // Sibling valid dial (`healthy-tcp`) works completely unaffected!
    {
        let mut s = TcpStream::connect(healthy_tcp_addr).await.unwrap();
        s.write_all(b"SIBLING-OK").await.unwrap();
        let mut buf = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"SIBLING-OK");
    }

    // 2. Pre-503 HTTP CSRF / Host / framing validation while `http-denied` is denied (`RT-7`)!
    let send_raw_http = |addr: SocketAddr, req: String| async move {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    };

    let p = http_dial_addr.port();
    // Cross-origin `Origin` MUST get 403 Forbidden (NOT 503!).
    let resp_origin = send_raw_http(
        http_dial_addr,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: https://evil.example\r\n\r\n"),
    )
    .await;
    assert!(
        resp_origin.starts_with("HTTP/1.1 403 Forbidden"),
        "Origin CSRF must get 403 even while peer is denied, got: {resp_origin:?}"
    );

    // Evil `Host` MUST get 403 Forbidden (NOT 503!).
    let resp_host = send_raw_http(
        http_dial_addr,
        format!("GET / HTTP/1.1\r\nHost: evil.example:{p}\r\n\r\n"),
    )
    .await;
    assert!(
        resp_host.starts_with("HTTP/1.1 403 Forbidden"),
        "evil Host must get 403 even while peer is denied, got: {resp_host:?}"
    );

    // Ambiguous Content-Length + Transfer-Encoding MUST get 400 Bad Request (NOT 503!).
    let resp_smuggle = send_raw_http(
        http_dial_addr,
        format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ),
    )
    .await;
    assert!(
        resp_smuggle.starts_with("HTTP/1.1 400 Bad Request"),
        "ambiguous CL+TE must get 400 even while peer is denied, got: {resp_smuggle:?}"
    );

    // Valid loopback request with no Origin / clean Host gets 503 Service Unavailable!
    let resp_valid = send_raw_http(
        http_dial_addr,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n"),
    )
    .await;
    assert!(
        resp_valid.starts_with("HTTP/1.1 503 Service Unavailable"),
        "valid loopback HTTP request while denied must get 503, got: {resp_valid:?}"
    );

    // 3. Cross-pen duplicate bind target rejection (`RT-5`):
    //    `hogman apply` on `pentwo` trying to claim `healthy_tcp_addr` MUST fail closed!
    let dup_pentwo_toml = format!(
        "version = 1\n\n[pens.pentwo.dials.echo-svc]\nservice = \"echo-svc\"\npeer = \"{}\"\nbind = \"{healthy_tcp_addr}\"\n",
        host_pk2.to_hex()
    );
    let (dup_cli_ok, _, dup_cli_err) = run_apply_toml(
        &bob_dir,
        work.path(),
        "bob-pentwo-dup.toml",
        &dup_pentwo_toml,
        false,
        false,
    )
    .await;
    assert!(
        !dup_cli_ok && dup_cli_err.contains("already claimed"),
        "cross-pen duplicate bind target must fail closed in hogman apply: {dup_cli_err}"
    );

    // Even if someone edits `pentwo/dials.json` directly out-of-band, `DialSupervisor` isolates
    // the colliding pen-2 dial into `bind_error` WITHOUT affecting pen-1's `healthy-tcp`!
    let dials2 = LocalDialsFile::new(vec![LocalDialSpec::tcp(
        "collide-pen2",
        "echo-svc",
        host_pk2.to_hex(),
        healthy_tcp_addr,
    )]);
    dials2
        .save_to_file(&default_dials_file_path(&bob_dir, &gid2))
        .unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || {
            let bob_dir = bob_dir.clone();
            async move {
                let v =
                    run_hogman_json(&bob_dir, &["--json", "dial", "list", "--pen", "pentwo"])
                        .await;
                v["dials"]
                    .as_array()
                    .and_then(|arr| arr.iter().find(|d| d["name"] == "collide-pen2"))
                    .is_some_and(|d| d["state"] == "bind_error")
            }
        })
        .await,
        "out-of-band cross-pen duplicate bind target must fail into bind_error"
    );
    // Pen 1's `healthy-tcp` still works cleanly!
    {
        let mut s = TcpStream::connect(healthy_tcp_addr).await.unwrap();
        s.write_all(b"STILL-GOOD").await.unwrap();
        let mut buf = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"STILL-GOOD");
    }

    bob_daemon.shutdown().await;
    host_daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}

/// Live PR 3 E2E test covering:
/// - Declarative persistent listener (`hogman apply`) on a stream-only host (ZERO `CertGrant`,
///   ZERO `shares.json`) automatically publishing `HostShareKind::Stream = 4` into
///   `SignedHostShares` with display-only `stream_http_identity` and `stream_allow_relay` hints (`RT-3` v3).
/// - `hogman share list --json` & plain text exposing `stream_services[]` / `[STR]` (NO `https://`!)
///   while keeping `shares[]` strictly `Web | Folder | Game` (`RT-4`).
/// - `hogman status --json` keeping `share_count == 0` while reporting `stream_service_count == 1`.
/// - Fail-closed optional `--peer` on `hogman dial <service>` and display-only hints (`RT-9`):
///   - 0 matches -> fails closed
///   - 1 unique remote match -> resolves Host A cleanly and NEVER auto-enables `http_mode` or
///     `allow_relay` even when both hints are `true` (`RT-9`)!
///   - 2 competing remote hosts -> fails closed on ambiguity listing BOTH hosts, and explicit
///     `peer` in `hogman.toml` succeeds!
#[tokio::test]
async fn pr3_stream_discovery_auto_publish_fail_closed_dial_without_peer_and_display_only_hints_e2e()
{
    use hogman_cli::daemon::{LocalDialsFile, default_dials_file_path};

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let work = TempDirGuard::new("pr3");
    let owner_dir = work.path().join("o");
    let host_a_dir = work.path().join("a");
    let host_b_dir = work.path().join("b");
    let bob_dir = work.path().join("c");

    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "disclab",
            "--apex",
            TEST_APEX,
            "--handle",
            "owner",
            "--device-name",
            "ctrl",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    // Enroll Host A and Host B with `is_host = true` and `auto_grant = false` (ZERO CertGrants!),
    // plus Bob as a normal personal device (`is_host = false`).
    let (host_a_pk, _) = common::enroll_direct_for_e2e(
        &owner_dir, &host_a_dir, "disclab", &reg_url, "alice", "srv-a", true, false,
    )
    .await;
    let (host_b_pk, _) = common::enroll_direct_for_e2e(
        &owner_dir, &host_b_dir, "disclab", &reg_url, "dave", "srv-b", true, false,
    )
    .await;
    let (bob_pk, _) = common::enroll_direct_for_e2e(
        &owner_dir, &bob_dir, "disclab", &reg_url, "bob", "worker", false, false,
    )
    .await;

    for d in [&owner_dir, &host_a_dir, &host_b_dir, &bob_dir] {
        let _ = run_hogman_json(
            d,
            &["--allow-insecure-http", "--json", "sync", "--pen", "disclab"],
        )
        .await;
    }

    let (be_addr, _be_hits, cancel_be) = spawn_banner_echo_tcp_backend(b"").await;

    // 1. 0 matches: Bob omitting `--peer` on `hogman dial` fails closed cleanly.
    let (ok0, _, err0) = run_hogman(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "dial",
            "--pen",
            "disclab",
            "tickets",
            "--bind",
            "127.0.0.1:0",
        ],
    )
    .await;
    assert!(
        !ok0 && err0.contains("no active host advertises stream 'tickets'") && err0.contains("--peer"),
        "0-match dial without --peer must fail closed: {err0}"
    );

    // 2. Host A persists `tickets` via `hogman apply` with BOTH `http_identity` and `allow_relay`
    //    hints true (and ZERO CertGrant / ZERO shares.json!).
    let host_a_toml = format!(
        "version = 1\n\n[pens.disclab.listeners.tickets]\ntarget = \"{be_addr}\"\nallow_peers = [\"{}\"]\nhttp_identity = true\nallow_loopback_identity_headers = true\nallow_relay = true\n",
        bob_pk.to_hex()
    );
    let pub_a =
        run_apply_toml_json(&host_a_dir, work.path(), "host-a.toml", &host_a_toml, false, true)
            .await;
    assert_eq!(pub_a["pens"][0]["published_seq"], 1);

    // Sync Bob -> verify `hogman share list --json`, plain `hogman share list`, and `hogman status --json`.
    let _ = run_hogman_json(
        &bob_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "disclab"],
    )
    .await;

    let share_list_json = run_hogman_json(
        &bob_dir,
        &["--json", "share", "list", "--pen", "disclab"],
    )
    .await;
    assert_eq!(
        share_list_json["shares"].as_array().unwrap().len(),
        0,
        "RT-4: shares[] must remain strictly Web|Folder|Game"
    );
    let stream_svcs = share_list_json["stream_services"].as_array().unwrap();
    assert_eq!(stream_svcs.len(), 1);
    assert_eq!(stream_svcs[0]["slug"], "tickets");
    assert_eq!(stream_svcs[0]["host_peer_id"], host_a_pk.to_hex());
    assert_eq!(stream_svcs[0]["host_handle"], "alice");
    assert_eq!(stream_svcs[0]["host_device_name"], "srv-a");
    assert_eq!(stream_svcs[0]["http_identity"], true);
    assert_eq!(stream_svcs[0]["allow_relay"], true);
    assert_eq!(stream_svcs[0]["local_owned"], false);

    let (plain_ok, plain_out, plain_err) =
        run_hogman(&bob_dir, &["share", "list", "--pen", "disclab"]).await;
    assert!(plain_ok, "share list plain failed: {plain_err}");
    assert!(plain_out.contains("[STR] tickets"), "plain=\n{plain_out}");
    assert!(
        !plain_out.contains("https://tickets"),
        "stream service must NEVER emit https:// URL:\n{plain_out}"
    );

    let status_json =
        run_hogman_json(&bob_dir, &["--json", "status", "--pen", "disclab"]).await;
    assert_eq!(status_json["pens"][0]["stream_service_count"], 1);
    let alice_dev = status_json["pens"][0]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["handle"] == "alice")
        .unwrap()["devices"][0]
        .clone();
    assert_eq!(alice_dev["share_count"], 0);
    assert_eq!(alice_dev["stream_service_count"], 1);

    // 3. 1 unique remote match:
    //    - Declarative `hogman.toml` with explicit `peer = "@alice/srv-a"` (and omitting `http` /
    //      `allow_relay`) MUST keep `http_mode: false` and `allow_relay: false` (`RT-9`: hints never
    //      auto-enable HTTP or relay!).
    //    - Ephemeral `hogman dial tickets --bind 127.0.0.1:0` omitting `--peer` resolves Host A
    //      automatically, emits the stderr notice, and connects direct-only (`relayed: false`)!
    let dial_port_1 = pick_free_persistent_tcp_port();
    let bob_decl_toml = format!(
        "version = 1\n\n[pens.disclab.dials.tickets]\nservice = \"tickets\"\npeer = \"@alice/srv-a\"\nbind = \"{dial_port_1}\"\n"
    );
    let _ = run_apply_toml_json(
        &bob_dir,
        work.path(),
        "bob-decl-dial.toml",
        &bob_decl_toml,
        false,
        false,
    )
    .await;

    let dials_file =
        LocalDialsFile::load_from_file(&default_dials_file_path(&bob_dir, &gid)).unwrap();
    assert_eq!(dials_file.dials.len(), 1);
    assert_eq!(dials_file.dials[0].peer_id, host_a_pk.to_hex());
    assert!(
        !dials_file.dials[0].http_mode,
        "RT-9: MUST NEVER auto-enable http_mode from stream_http_identity hint"
    );
    assert!(
        !dials_file.dials[0].allow_relay,
        "RT-9: MUST NEVER auto-enable allow_relay from stream_allow_relay hint"
    );

    // Start Host A + Bob daemons so ephemeral `hogman dial tickets --bind 127.0.0.1:0` (no `--peer`)
    // connects live to Host A and emits the auto-resolution stderr notice with `relayed: false`!
    let host_a_ipc = default_ipc_socket_path(&host_a_dir);
    let mut host_a_cfg = DaemonConfig::new(host_a_dir.clone());
    host_a_cfg.ipc_socket_path = Some(host_a_ipc);
    host_a_cfg.allow_insecure_http = true;
    host_a_cfg.allow_relay_disabled = true;
    host_a_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let host_a_daemon = DaemonRuntime::start(host_a_cfg).await.unwrap();
    let host_a_ep = host_a_daemon.pen_local_addr(&gid).await.unwrap();

    let bob_ipc = default_ipc_socket_path(&bob_dir);
    let mut bob_cfg = DaemonConfig::new(bob_dir.clone());
    bob_cfg.ipc_socket_path = Some(bob_ipc);
    bob_cfg.allow_insecure_http = true;
    bob_cfg.allow_relay_disabled = true;
    bob_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let bob_daemon = DaemonRuntime::start(bob_cfg).await.unwrap();
    bob_daemon
        .set_host_direct_addrs(gid, host_a_pk, host_a_ep.direct_addrs.clone())
        .await;

    let mut auto_dial = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &bob_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "--allow-insecure-http",
            "--json",
            "dial",
            "--pen",
            "disclab",
            "tickets",
            "--bind",
            "127.0.0.1:0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ephemeral dial without --peer");
    let mut auto_stdout = BufReader::new(auto_dial.stdout.take().unwrap()).lines();
    let mut auto_stderr = BufReader::new(auto_dial.stderr.take().unwrap()).lines();
    let bound_line = tokio::time::timeout(Duration::from_secs(10), auto_stdout.next_line())
        .await
        .expect("ephemeral auto-dial stdout timeout")
        .expect("read stdout")
        .expect("stdout json line");
    let bound_json: serde_json::Value = serde_json::from_str(&bound_line).unwrap();
    assert_eq!(bound_json["relayed"], false, "RT-9: auto-dial must never auto-enable relay");
    let mut stderr_lines = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Ok(Some(line)) = auto_stderr.next_line().await {
            let found = line.contains("@alice/srv-a") && line.contains("pin --peer");
            stderr_lines.push(line);
            if found {
                break;
            }
        }
    })
    .await
    .expect("ephemeral auto-dial stderr notice timeout");
    let stderr_joined = stderr_lines.join("\n");
    assert!(
        stderr_joined.contains("@alice/srv-a") && stderr_joined.contains("pin --peer"),
        "expected auto-resolved stderr notice, got:\n{stderr_joined}"
    );
    auto_dial.kill().await.unwrap();
    let _ = auto_dial.wait().await;

    bob_daemon.shutdown().await;
    host_a_daemon.shutdown().await;

    // 4. Host B ALSO advertises `tickets` -> Bob syncs -> omitting `--peer` fails closed on
    //    ambiguity listing BOTH hosts, while explicit `peer = "@dave/srv-b"` in `hogman.toml` succeeds!
    let host_b_toml = format!(
        "version = 1\n\n[pens.disclab.listeners.tickets]\ntarget = \"{be_addr}\"\nallow_peers = [\"{}\"]\n",
        bob_pk.to_hex()
    );
    let _ = run_apply_toml_json(
        &host_b_dir,
        work.path(),
        "host-b.toml",
        &host_b_toml,
        false,
        false,
    )
    .await;
    let _ = run_hogman_json(
        &bob_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "disclab"],
    )
    .await;

    let (ambig_ok, _, ambig_err) = run_hogman(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "dial",
            "--pen",
            "disclab",
            "tickets",
            "--bind",
            "127.0.0.1:0",
        ],
    )
    .await;
    assert!(
        !ambig_ok
            && ambig_err.contains("@alice/srv-a")
            && ambig_err.contains(&host_a_pk.to_hex()[..12])
            && ambig_err.contains("@dave/srv-b")
            && ambig_err.contains(&host_b_pk.to_hex()[..12])
            && ambig_err.contains("--peer"),
        "2-host ambiguity must fail closed listing both hosts: {ambig_err}"
    );

    let dial_port_2 = pick_free_persistent_tcp_port();
    let bob_disambig_toml = format!(
        "version = 1\n\n[pens.disclab.dials.tickets-b]\nservice = \"tickets\"\npeer = \"@dave/srv-b\"\nbind = \"{dial_port_2}\"\n"
    );
    let _ = run_apply_toml_json(
        &bob_dir,
        work.path(),
        "bob-disambig.toml",
        &bob_disambig_toml,
        false,
        false,
    )
    .await;
    let dials_file_2 =
        LocalDialsFile::load_from_file(&default_dials_file_path(&bob_dir, &gid)).unwrap();
    let tickets_b = dials_file_2
        .dials
        .iter()
        .find(|d| d.name == "tickets-b")
        .expect("tickets-b persisted");
    assert_eq!(tickets_b.peer_id, host_b_pk.to_hex());

    cancel_be.cancel();
    registry.shutdown().await;
}
