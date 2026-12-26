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
                if line.contains("Listening for ALPN_STREAM") {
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

    // CLI flag guards: `--http` without TCP `--bind` and `--json` without `--bind` fail closed!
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
    assert!(!ok_http && stderr_http.contains("--http requires a loopback TCP --bind"));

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

    // 1. CLI fail-closed: `--http-identity` on loopback TCP WITHOUT `--allow-loopback-identity-headers` fails!
    let (tcp_be_addr, _tcp_accepts, cancel_tcp_be) = spawn_http1_backend().await;
    let (ok_no_opt, _, stderr_no_opt) = run_hogman(
        &host_dir,
        &[
            "--allow-insecure-http",
            "listen",
            "--pen",
            "idlab",
            "bad-lb",
            &tcp_be_addr.to_string(),
            "--allow-peer",
            "@bob/lap",
            "--http-identity",
        ],
    )
    .await;
    assert!(!ok_no_opt, "--http-identity on loopback TCP must fail closed");
    assert!(
        stderr_no_opt.contains("--allow-loopback-identity-headers"),
        "stderr={stderr_no_opt}"
    );

    // `--http-identity --allow-loopback-identity-headers` on loopback TCP emits clear spoofing warning!
    let mut lb_listen_child = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &host_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "--allow-insecure-http",
            "listen",
            "--pen",
            "idlab",
            "lb-id",
            &tcp_be_addr.to_string(),
            "--allow-peer",
            "@bob/lap",
            "--http-identity",
            "--allow-loopback-identity-headers",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loopback http-identity listen");
    let mut lb_stderr_lines = BufReader::new(lb_listen_child.stderr.take().unwrap()).lines();
    let mut saw_loopback_warn = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(Some(line)) = lb_stderr_lines.next_line().await {
            if line.contains("WARNING:") && line.contains("spoof") {
                saw_loopback_warn = true;
            }
            if line.contains("Listening for ALPN_STREAM") {
                break;
            }
        }
    })
    .await
    .expect("loopback http-identity listen startup timeout");
    assert!(
        saw_loopback_warn,
        "loopback --http-identity --allow-loopback-identity-headers must warn about same-host spoofing"
    );
    lb_listen_child.kill().await.unwrap();
    let _ = lb_listen_child.wait().await;

    // 2. Start real UDS HTTP/1.1 backend + real `hogman listen --http-identity` subprocess!
    let backend_sock = uds_backend_dir.join("id.sock");
    let (uds_accepts, cancel_uds_be) = spawn_http_identity_uds_backend(backend_sock.clone()).await;

    let mut listen_child = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &host_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "--allow-insecure-http",
            "listen",
            "--pen",
            "idlab",
            "id-api",
            backend_sock.to_str().unwrap(),
            "--allow-peer",
            "@bob/lap",
            "--http-identity",
            "--max-body-bytes",
            "1024",
            "--max-streams-per-peer",
            "4",
            "--max-concurrent-streams",
            "8",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hogman listen --http-identity");

    let mut listen_stderr = BufReader::new(listen_child.stderr.take().unwrap()).lines();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(Some(line)) = listen_stderr.next_line().await {
            if line.contains("Listening for ALPN_STREAM") {
                break;
            }
        }
    })
    .await
    .expect("hogman listen --http-identity startup timeout");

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

    // 3e. Streaming SSE over `--bind <uds>` + stopping `hogman listen` (`service_cancel`) tears down < 1s!
    {
        let mut stop_listen = Command::new(hogman_bin())
            .env("HOGMAN_STATE_DIR", &host_dir)
            .env("HOGMAN_NO_SERVICE", "1")
            .env("NO_COLOR", "1")
            .args([
                "--allow-insecure-http",
                "listen",
                "--pen",
                "idlab",
                "id-sse-stop",
                backend_sock.to_str().unwrap(),
                "--allow-peer",
                "@bob/lap",
                "--http-identity",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn id-sse-stop listen");
        let mut stop_stderr = BufReader::new(stop_listen.stderr.take().unwrap()).lines();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Ok(Some(line)) = stop_stderr.next_line().await {
                if line.contains("Listening for ALPN_STREAM") {
                    break;
                }
            }
        })
        .await
        .expect("id-sse-stop startup timeout");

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

        stop_listen.kill().await.unwrap();
        let _ = stop_listen.wait().await;
        let stop_started = tokio::time::Instant::now();

        let end_res = tokio::time::timeout(Duration::from_secs(1), sse_uds.read(&mut tmp))
            .await
            .expect("stopping hogman listen MUST tear down idle SSE stream within < 1s");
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
    listen_child.kill().await.unwrap();
    let _ = listen_child.wait().await;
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

    // --- FRIC-014: `hogman listen --list --json` with no daemon running returns daemon_running=false ---
    let no_daemon_list =
        run_hogman_json(&host_dir, &["--json", "listen", "--list", "--pen", "dxlab"]).await;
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

    // --- FRIC-010: remote dial timeout via running daemon NEVER blames state lock or game bytes! ---
    // Point bob at an unused local UDP port so the direct-only barrier actually times out!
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
            && timeout_err.contains("zero stream bytes relayed"),
        "expected accurate remote stream dial error:\n{timeout_err}"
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

    // --- FRIC-014: `listen --list --json` while daemon running with 0 listeners ---
    let empty_list =
        run_hogman_json(&host_dir, &["--json", "listen", "--list", "--pen", "dxlab"]).await;
    assert_eq!(empty_list["daemon_running"], true);
    assert_eq!(empty_list["services"].as_array().unwrap().len(), 0);

    // Start local HTTP/1.1 backend and spawn `hogman listen --http-identity --log-requests`.
    let (be_addr, _be_hits, cancel_be) = spawn_http1_backend().await;
    let mut listen_child = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &host_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "--allow-insecure-http",
            "listen",
            "--pen",
            "dxlab",
            "obs-api",
            &be_addr.to_string(),
            "--allow-peer",
            "@bob/worker",
            "--http-identity",
            "--allow-loopback-identity-headers",
            "--log-requests",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hogman listen --log-requests");

    let mut listen_stderr = BufReader::new(listen_child.stderr.take().unwrap()).lines();
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(line)) = listen_stderr.next_line().await {
            if line.contains("Listening for ALPN_STREAM service 'obs-api'") {
                break;
            }
        }
    })
    .await
    .expect("timed out waiting for obs-api listener startup");

    // --- FRIC-014: `hogman listen --list --json` shows registered listener metadata ---
    let active_list =
        run_hogman_json(&host_dir, &["--json", "listen", "--list", "--pen", "dxlab"]).await;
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

    // Collect the two `--log-requests` stderr lines from `hogman listen`!
    let bob_prefix = &bob_pk.to_hex()[..12];
    let carol_prefix = &carol_pk.to_hex()[..12];
    let mut logged_lines = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while logged_lines.len() < 2 {
            if let Ok(Some(line)) = listen_stderr.next_line().await
                && line.starts_with("[stream] ")
            {
                logged_lines.push(line);
            }
        }
    })
    .await
    .expect("timed out waiting for --log-requests stderr lines");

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
            "--log-requests must NEVER log headers/query/body ({canary}):\n{joined}"
        );
    }

    // Stop `hogman listen` -> `listen --list --json` returns empty again.
    drop(dial_sess);
    listen_child.kill().await.unwrap();
    let _ = listen_child.wait().await;
    assert!(
        wait_until(Duration::from_secs(3), || {
            let host_dir = host_dir.clone();
            async move {
                let res =
                    run_hogman_json(&host_dir, &["--json", "listen", "--list", "--pen", "dxlab"])
                        .await;
                res["services"].as_array().is_some_and(|a| a.is_empty())
            }
        })
        .await,
        "stopping listener must remove it from `hogman listen --list`"
    );

    carol_daemon.shutdown().await;
    bob_daemon.shutdown().await;
    host_daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}
