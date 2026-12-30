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

use crate::common::{self, CliHarness, CliOutput, hogman_bin, wait_until};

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
use hogman_dag::test_support::TempStateDir;
use hogman_dag::{ALPN_STREAM, Ed25519PublicKey, GroupId, StreamProto};
use hogman_hostd::acl::ALPN_REVOCATION_PUSH;

use common::mock_registry::MockRegistry;

const TEST_APEX: &str = "p.streamtest.example";

fn mkdir_0700(dir: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).expect("create dir");
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 0700 dir");
    dir.to_path_buf()
}

fn cli(state_dir: &Path) -> CliHarness {
    CliHarness::new(state_dir)
        .with_env("HOGMAN_NO_SERVICE", "1")
        .with_env("NO_COLOR", "1")
}

fn cli_tokio_cmd(state_dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(hogman_bin());
    cmd.env("HOGMAN_STATE_DIR", state_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

async fn init_pen(
    state_dir: &Path,
    pen: &str,
    handle: &str,
    device_name: &str,
    reg_url: &str,
) -> (GroupId, serde_json::Value) {
    let init = cli(state_dir)
        .run_json(&[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            pen,
            "--apex",
            TEST_APEX,
            "--handle",
            handle,
            "--device-name",
            device_name,
            "--registry",
            reg_url,
            "--no-service",
            "--no-browser-setup",
        ])
        .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    (gid, init)
}

async fn sync_pens(dirs: &[&Path], pen: &str) {
    for d in dirs {
        let _ = cli(d)
            .run_json(&["--allow-insecure-http", "--json", "sync", "--pen", pen])
            .await;
    }
}

async fn start_daemon(state_dir: &Path, shares_watch: Option<Duration>) -> (DaemonRuntime, PathBuf) {
    let ipc = default_ipc_socket_path(state_dir);
    let mut cfg = DaemonConfig::new(state_dir.to_path_buf());
    cfg.ipc_socket_path = Some(ipc.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    if let Some(iv) = shares_watch {
        cfg.shares_watch_interval = iv;
    }
    let daemon = DaemonRuntime::start(cfg).await.expect("start test daemon");
    (daemon, ipc)
}

async fn start_linked_peer(
    state_dir: &Path,
    shares_watch: Option<Duration>,
    gid: GroupId,
    host_pk: Ed25519PublicKey,
    host_addrs: &[SocketAddr],
) -> (DaemonRuntime, PathBuf) {
    let (daemon, ipc) = start_daemon(state_dir, shares_watch).await;
    daemon
        .set_host_direct_addrs(gid, host_pk, host_addrs.to_vec())
        .await;
    (daemon, ipc)
}

async fn run_apply_toml(
    state_dir: &Path,
    manifest_dir: &Path,
    filename: &str,
    toml_body: &str,
    prune: bool,
    allow_unsafe: bool,
) -> CliOutput {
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
    cli(state_dir).run(&args).await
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
    let val = cli(state_dir).run_json(&args).await;
    assert_eq!(val["ok"], true, "hogman apply failed for {filename}: {val}");
    val
}

fn listen_tcp_req(
    gid: GroupId,
    service: &str,
    target_addr: SocketAddr,
    allowed_peer: Ed25519PublicKey,
    http_identity: bool,
) -> DaemonIpcRequest {
    DaemonIpcRequest::StreamListen {
        group_id_hex: gid.to_hex(),
        service: service.to_owned(),
        target_addr: Some(target_addr),
        target_unix: None,
        proto: StreamProto::Tcp,
        allow_all: false,
        allowed_peer_ids_hex: vec![allowed_peer.to_hex()],
        direct_only: true,
        http_identity,
    }
}

fn listen_unix_req(
    gid: GroupId,
    service: &str,
    target_unix: PathBuf,
    allowed_peer: Ed25519PublicKey,
    http_identity: bool,
) -> DaemonIpcRequest {
    DaemonIpcRequest::StreamListen {
        group_id_hex: gid.to_hex(),
        service: service.to_owned(),
        target_addr: None,
        target_unix: Some(target_unix),
        proto: StreamProto::Tcp,
        allow_all: false,
        allowed_peer_ids_hex: vec![allowed_peer.to_hex()],
        direct_only: true,
        http_identity,
    }
}

fn dial_stdio_req(gid: GroupId, service: &str, target_peer: Ed25519PublicKey) -> DaemonIpcRequest {
    DaemonIpcRequest::StreamDial {
        group_id_hex: gid.to_hex(),
        service: service.to_owned(),
        target_peer_hex: target_peer.to_hex(),
        proto: StreamProto::Tcp,
        bind_tcp: None,
        bind_unix: None,
        advisory_default_port: None,
        http_mode: false,
        allow_relay: false,
        auto_reconnect: false,
    }
}

fn dial_tcp_req(
    gid: GroupId,
    service: &str,
    target_peer: Ed25519PublicKey,
    http_mode: bool,
) -> DaemonIpcRequest {
    DaemonIpcRequest::StreamDial {
        group_id_hex: gid.to_hex(),
        service: service.to_owned(),
        target_peer_hex: target_peer.to_hex(),
        proto: StreamProto::Tcp,
        bind_tcp: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        bind_unix: None,
        advisory_default_port: None,
        http_mode,
        allow_relay: false,
        auto_reconnect: false,
    }
}

fn dial_unix_req(
    gid: GroupId,
    service: &str,
    target_peer: Ed25519PublicKey,
    sock: PathBuf,
) -> DaemonIpcRequest {
    DaemonIpcRequest::StreamDial {
        group_id_hex: gid.to_hex(),
        service: service.to_owned(),
        target_peer_hex: target_peer.to_hex(),
        proto: StreamProto::Tcp,
        bind_tcp: None,
        bind_unix: Some(sock),
        advisory_default_port: None,
        http_mode: false,
        allow_relay: false,
        auto_reconnect: false,
    }
}

async fn assert_echo<S: AsyncReadExt + AsyncWriteExt + Unpin>(mut s: S, payload: &[u8]) {
    s.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
        .await
        .expect("echo read timeout")
        .expect("echo read");
    assert_eq!(buf, payload);
}

async fn send_http<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    mut s: S,
    req: &[u8],
    timeout: Duration,
) -> String {
    s.write_all(req).await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(timeout, s.read_to_end(&mut resp))
        .await
        .expect("HTTP response timeout")
        .expect("HTTP response read");
    String::from_utf8_lossy(&resp).into_owned()
}

async fn wait_sse_event<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    req: &[u8],
    needle: &str,
) {
    stream.write_all(req).await.unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(3), async {
        while !String::from_utf8_lossy(&buf).contains(needle) {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF before SSE event {needle:?}");
            buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("timed out waiting for initial SSE event");
}

async fn assert_stream_closes_within<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    limit: Duration,
    msg: &str,
) {
    let mut tmp = [0u8; 16];
    let res = tokio::time::timeout(limit, stream.read(&mut tmp))
        .await
        .expect(msg);
    assert!(
        matches!(res, Ok(0) | Err(_)),
        "{msg}: expected EOF/reset, got {res:?}"
    );
}

async fn echo_conn<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    mut stream: S,
    banner: &'static [u8],
    cancel: CancellationToken,
) {
    if !banner.is_empty() && stream.write_all(banner).await.is_err() {
        return;
    }
    let mut buf = [0u8; 4096];
    loop {
        let n = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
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
            let Ok((stream, _)) = accepted else { break };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(echo_conn(stream, banner, cancel_bg.clone()));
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
            let Ok((mut stream, _)) = accepted else { break };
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
            let Ok((mut stream, _)) = accepted else { break };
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
            let Ok((stream, _)) = accepted else { break };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(echo_conn(stream, b"", cancel_bg.clone()));
        }
    });

    (accepts, cancel)
}

#[tokio::test]
async fn e2e_step1b_zero_share_listen_stdio_banner_duplicate_self_dial_and_demotion() {
    let tmp = TempStateDir::new("s1b-core");
    let host_dir = mkdir_0700(&tmp.child("h"));
    let cli_dir = mkdir_0700(&tmp.child("c"));
    let other_dir = mkdir_0700(&tmp.child("u"));

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    // 1. Owner initializes a ZERO-SHARE pen (`is_host=true`, NO shares.json!), enrolls `bob/laptop`
    //    (allowed client) and `eve/tablet` (not allowlisted).
    let (gid, _) = init_pen(&host_dir, "devlab", "alice", "gpu-box", &reg_url).await;
    let (bob_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &cli_dir, "devlab", &reg_url, "bob", "laptop", false, false,
    )
    .await;
    let (eve_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &other_dir, "devlab", &reg_url, "eve", "tablet", false, false,
    )
    .await;
    sync_pens(&[&host_dir, &cli_dir, &other_dir], "devlab").await;

    // Verify `hogman status --json` emits 64-hex `peer_id` for all active devices while
    // human-readable `hogman status` keeps short fingerprints only!
    let status_json = cli(&cli_dir)
        .run_json(&["--json", "status", "--pen", "devlab"])
        .await;
    let bob_dev_json = status_json["pens"][0]["members"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|m| m["devices"].as_array().unwrap())
        .find(|d| d["is_this_device"] == true)
        .expect("bob device in status --json");
    assert_eq!(bob_dev_json["peer_id"].as_str(), Some(bob_pk.to_hex().as_str()));

    let status_plain = cli(&cli_dir).run(&["status", "--pen", "devlab"]).await;
    assert!(status_plain.success());
    assert!(
        !status_plain.stdout.contains(&bob_pk.to_hex()),
        "human-readable hogman status must NOT dump 64-hex peer_id:\n{}",
        status_plain.stdout
    );

    // 2. Start host daemon (ZERO shares!) + client daemon + unauthorized peer daemon.
    let (host_daemon, host_ipc) = start_daemon(&host_dir, None).await;
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);

    // Zero-share host MUST NOT be running HostdServer and MUST have empty ALPNs initially!
    assert!(
        !host_daemon.is_pen_hosting(&gid).await,
        "zero-share host should not start HostdServer before listen"
    );
    assert_eq!(host_daemon.pen_endpoint_alpns(&gid).await, Some(Vec::new()));

    let (cli_daemon, cli_ipc) =
        start_linked_peer(&cli_dir, None, gid, host_pk, &host_ep.direct_addrs).await;
    let (other_daemon, other_ipc) =
        start_linked_peer(&other_dir, None, gid, host_pk, &host_ep.direct_addrs).await;

    // 3. Start local TCP server that IMMEDIATELY sends an SSH-like banner before reading!
    let (banner_addr, banner_accepts, cancel_banner) =
        spawn_banner_echo_tcp_backend(b"SSH-2.0-TestBanner\r\n").await;

    let listen_req = listen_tcp_req(gid, "box-ssh", banner_addr, bob_pk, false);
    let listen_sess = connect_stream_listen_via_daemon_ipc(&host_ipc, &listen_req)
        .await
        .expect("StreamListen succeeds on zero-share host");

    // Zero-share host MUST have auto-started HostdServer advertising EXACTLY
    // {ALPN_STREAM, ALPN_REVOCATION_PUSH} (NO ALPN_WEB!).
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
    assert!(dup_err.to_string().contains("already registered"), "unexpected: {dup_err:#}");

    // 5. Self-dial MUST fail closed!
    let dial_req = dial_stdio_req(gid, "box-ssh", host_pk);
    let self_err = connect_stream_dial_stdio_via_daemon_ipc(&host_ipc, &dial_req)
        .await
        .expect_err("self-dial must fail closed");
    assert!(self_err.to_string().contains("self-dial"), "unexpected: {self_err:#}");

    // 6. Unauthorized peer (`eve_pk`, not in allowed_peers) MUST fail closed!
    let unauth_err = connect_stream_dial_stdio_via_daemon_ipc(&other_ipc, &dial_req)
        .await
        .expect_err("non-allowlisted peer must be denied");
    assert!(unauth_err.to_string().contains("denied"), "unexpected: {unauth_err:#}");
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
        let splice_task = tokio::spawn(async move {
            stdio_sess
                .splice(fake_stdin_r, fake_stdout_w, CancellationToken::new())
                .await
        });

        let mut banner_buf = [0u8; 20];
        tokio::time::timeout(Duration::from_secs(3), fake_stdout_r.read_exact(&mut banner_buf))
            .await
            .expect("banner read timeout")
            .expect("banner read");
        assert_eq!(
            &banner_buf, b"SSH-2.0-TestBanner\r\n",
            "immediate server banner behind JSON ack MUST be preserved byte-for-byte!"
        );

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

    // 8. Also test real `hogman connect box-ssh --stdio --peer @alice/gpu-box` binary in stdio mode!
    {
        let mut child = cli_tokio_cmd(
            &cli_dir,
            &[
                "--allow-insecure-http",
                "connect",
                "box-ssh",
                "--pen",
                "devlab",
                "--stdio",
                "--peer",
                "@alice/gpu-box",
            ],
        )
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn hogman connect --stdio");

        let mut child_stdin = child.stdin.take().unwrap();
        let mut child_stdout = child.stdout.take().unwrap();

        let mut banner_buf = [0u8; 20];
        tokio::time::timeout(Duration::from_secs(5), child_stdout.read_exact(&mut banner_buf))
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
        assert!(status.success(), "hogman connect --stdio exited with {status:?}");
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

    // 10. Real `hogman listen --temp` subprocess + `SIGKILL` MUST unregister, stop HostdServer, and clear ALPNs!
    {
        let mut listen_child = cli_tokio_cmd(
            &host_dir,
            &[
                "--allow-insecure-http",
                "listen",
                "--pen",
                "devlab",
                "--temp",
                "cli-svc",
                &banner_addr.to_string(),
                "--allow",
                "@bob/laptop",
            ],
        )
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn hogman listen --temp");

        let mut lines = BufReader::new(listen_child.stderr.take().unwrap()).lines();
        let mut saw_peer_hex = false;
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains(&bob_pk.to_hex()) {
                    saw_peer_hex = true;
                }
                if line.contains("Listening (temporary)") {
                    break;
                }
            }
        })
        .await
        .expect("timed out waiting for hogman listen --temp ready");
        assert!(
            saw_peer_hex,
            "hogman listen --temp must print resolved 64-hex peer_id to stderr on startup"
        );
        assert!(host_daemon.is_pen_hosting(&gid).await);

        listen_child.kill().await.expect("SIGKILL hogman listen");
        let _ = listen_child.wait().await;
        assert!(
            wait_until(Duration::from_secs(3), || async {
                !host_daemon.is_pen_hosting(&gid).await
                    && host_daemon.pen_endpoint_alpns(&gid).await == Some(Vec::new())
            })
            .await,
            "SIGKILL of hogman listen --temp on zero-share host must stop HostdServer and clear ALPNs"
        );
    }

    // 11. Demoted host rejected fail-closed on `StreamDial`!
    let srv_dir = mkdir_0700(&tmp.child("s"));
    let (srv_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &srv_dir, "devlab", &reg_url, "charlie", "srv", true, true,
    )
    .await;
    let _ = cli(&host_dir)
        .run_json(&[
            "--allow-insecure-http",
            "--json",
            "server",
            "disable",
            "charlie",
            "srv",
            "--pen",
            "devlab",
        ])
        .await;
    cli_daemon.trigger_sync("devlab").await.unwrap();

    let demoted_err =
        connect_stream_dial_stdio_via_daemon_ipc(&cli_ipc, &dial_stdio_req(gid, "box-ssh", srv_pk))
            .await
            .expect_err("demoted host must be rejected on StreamDial");
    assert!(
        demoted_err.to_string().contains("not an active server"),
        "unexpected demoted host error: {demoted_err:#}"
    );

    // CLI flag guards: removed `--http` fails clap cleanly, and `--json` with `--stdio` fails closed!
    let out_http = cli(&cli_dir)
        .run(&[
            "--allow-insecure-http",
            "connect",
            "box-ssh",
            "--pen",
            "devlab",
            "--peer",
            "@alice/gpu-box",
            "--http",
        ])
        .await;
    assert!(
        !out_http.success() && out_http.stderr.contains("--http"),
        "unexpected stderr_http: {}",
        out_http.stderr
    );

    let out_json = cli(&cli_dir)
        .run(&[
            "--allow-insecure-http",
            "--json",
            "connect",
            "box-ssh",
            "--pen",
            "devlab",
            "--stdio",
            "--peer",
            "@alice/gpu-box",
        ])
        .await;
    assert!(
        !out_json.success()
            && out_json.stderr.contains("--json cannot be used in --stdio mode")
    );

    other_daemon.shutdown().await;
    cli_daemon.shutdown().await;
    host_daemon.shutdown().await;
    cancel_banner.cancel();
    registry.shutdown().await;
}

#[tokio::test]
async fn e2e_step1b_bind_raw_tcp_http_guard_and_explicit_http_mode_and_uds_hardening() {
    let tmp = TempStateDir::new("s1b-bind");
    let host_dir = mkdir_0700(&tmp.child("h"));
    let cli_dir = mkdir_0700(&tmp.child("c"));

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let (gid, _) = init_pen(&host_dir, "bindlab", "alice", "srv", &reg_url).await;
    let (bob_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &cli_dir, "bindlab", &reg_url, "bob", "lap", false, false,
    )
    .await;
    sync_pens(&[&host_dir, &cli_dir], "bindlab").await;

    let (host_daemon, host_ipc) = start_daemon(&host_dir, None).await;
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);
    let (cli_daemon, cli_ipc) =
        start_linked_peer(&cli_dir, None, gid, host_pk, &host_ep.direct_addrs).await;

    // --- Part 1: Raw TCP `--bind 127.0.0.1:0` binary forwarding + HTTP/h2c prefix block ---
    let (bin_addr, bin_accepts, cancel_bin) = spawn_banner_echo_tcp_backend(b"").await;
    let _listen_bin = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &listen_tcp_req(gid, "prod-db", bin_addr, bob_pk, false),
    )
    .await
    .expect("listen prod-db");

    let raw_bind_sess = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &dial_tcp_req(gid, "prod-db", host_pk, false),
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
    let payload = [0x00u8, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f, 0xde, 0xad];
    assert_echo(TcpStream::connect(local_bin_addr).await.unwrap(), &payload).await;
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
        &listen_tcp_req(gid, "ollama", http_be_addr, bob_pk, false),
    )
    .await
    .expect("listen ollama");

    let http_bind_sess = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &dial_tcp_req(gid, "ollama", host_pk, true),
    )
    .await
    .expect("bind --http TCP");
    let local_http_addr = http_bind_sess.local_tcp_addr().expect("bound HTTP addr");
    let p = local_http_addr.port();

    // All invalid requests MUST return 403 Forbidden BEFORE hitting remote backend!
    for req_str in [
        format!("GET /evil-host HTTP/1.1\r\nHost: evil.example:{p}\r\n\r\n"),
        "GET /wrong-port HTTP/1.1\r\nHost: 127.0.0.1:9999\r\n\r\n".to_owned(),
        format!("GET /origin HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: http://evil.example\r\n\r\n"),
        format!("GET /cross HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nSec-Fetch-Site: cross-site\r\n\r\n"),
        format!("GET /same-site HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nSec-Fetch-Site: same-site\r\n\r\n"),
        format!("GET /same-origin HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nSec-Fetch-Site: same-origin\r\n\r\n"),
    ] {
        let resp_str = send_http(
            TcpStream::connect(local_http_addr).await.unwrap(),
            req_str.as_bytes(),
            Duration::from_secs(2),
        )
        .await;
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
        let resp_str = send_http(
            TcpStream::connect(local_http_addr).await.unwrap(),
            req_str.as_bytes(),
            Duration::from_secs(3),
        )
        .await;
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
        &listen_tcp_req(gid, "http-smuggle-check", eof_be_addr, bob_pk, false),
    )
    .await
    .expect("listen http-smuggle-check");

    let eof_bind_sess = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &dial_tcp_req(gid, "http-smuggle-check", host_pk, true),
    )
    .await
    .expect("bind --http eof TCP");
    let eof_local_addr = eof_bind_sess.local_tcp_addr().expect("bound eof HTTP addr");
    let ep = eof_local_addr.port();

    // 2b-i. Ambiguous framing smuggling requests MUST fail closed with 400 BEFORE dialing remote!
    for bad_req in [
        format!(
            "POST /cl-te HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
        ),
        format!(
            "POST /dup-cl HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\nbody"
        ),
        format!(
            "POST /bad-te HTTP/1.1\r\nHost: 127.0.0.1:{ep}\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
        ),
    ] {
        let resp_str = send_http(
            TcpStream::connect(eof_local_addr).await.unwrap(),
            bad_req.as_bytes(),
            Duration::from_secs(2),
        )
        .await;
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
        let got_upstream =
            String::from_utf8(eof_recorded.lock().unwrap()[idx].clone()).unwrap();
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
    let loose_dir = tmp.child("loose");
    std::fs::create_dir_all(&loose_dir).unwrap();
    std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let loose_err = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &dial_unix_req(gid, "prod-db", host_pk, loose_dir.join("bad.sock")),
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
            &dial_unix_req(gid, "prod-db", host_pk, cli_dir.join("evil.sock")),
        )
        .await
        .is_err()
    );

    // 3c. Existing LIVE Unix socket inside a 0700 dir MUST fail closed without clobbering it!
    let priv_dir = mkdir_0700(&tmp.child("priv"));
    let live_sock = priv_dir.join("live.sock");
    let live_listener = UnixListener::bind(&live_sock).unwrap();
    let live_err = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &dial_unix_req(gid, "prod-db", host_pk, live_sock.clone()),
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
    //     daemon IPC UDS bind inside a 0700 dir!
    let host_uds_dir = mkdir_0700(&tmp.child("huds"));
    let backend_sock = host_uds_dir.join("svc.sock");
    let (uds_accepts, cancel_uds) = spawn_unix_echo_backend(backend_sock.clone()).await;

    let _listen_uds = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &listen_unix_req(gid, "uds-echo", backend_sock, bob_pk, false),
    )
    .await
    .expect("listen uds-echo");

    let dial_sock = priv_dir.join("dial.sock");
    let uds_dial_sess = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &dial_unix_req(gid, "uds-echo", host_pk, dial_sock.clone()),
    )
    .await
    .expect("bind UDS dial via daemon IPC");
    assert!(!uds_dial_sess.relayed());
    assert_eq!(uds_dial_sess.local_unix_path(), Some(dial_sock.as_path()));
    assert_eq!(
        std::fs::symlink_metadata(&dial_sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "bound UDS forwarder must be mode 0600"
    );

    assert_echo(UnixStream::connect(&dial_sock).await.unwrap(), b"unix-to-unix-ok").await;
    assert_eq!(uds_accepts.load(Ordering::SeqCst), 1);

    drop(uds_dial_sess);
    assert!(
        wait_until(Duration::from_secs(3), || async { !dial_sock.exists() }).await,
        "stopping UDS bind session must unlink the Unix socket cleanly"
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

    let tmp = TempStateDir::new("s1b-misc");
    let host_dir = mkdir_0700(&tmp.child("h"));
    let cli_dir = mkdir_0700(&tmp.child("c"));
    let dup_dir = mkdir_0700(&tmp.child("d"));

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let (gid, _) = init_pen(&host_dir, "misclab", "alice", "srv", &reg_url).await;

    // Enroll TWO active devices under `@bob/lap` to verify ambiguity fail-closed on CLI!
    let (bob1_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &cli_dir, "misclab", &reg_url, "bob", "lap", false, false,
    )
    .await;
    let (bob2_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &dup_dir, "misclab", &reg_url, "bob", "lap", false, false,
    )
    .await;
    sync_pens(&[&host_dir, &cli_dir], "misclab").await;

    let (be_addr, _be_accepts, cancel_be) = spawn_banner_echo_tcp_backend(b"").await;

    // 1. Ambiguous `@bob/lap` on `hogman listen --allow` MUST fail closed listing BOTH
    //    64-hex peer_ids and short fingerprints!
    let out_ambig = cli(&host_dir)
        .run(&[
            "--allow-insecure-http",
            "listen",
            "--pen",
            "misclab",
            "--temp",
            "ambig-svc",
            &be_addr.to_string(),
            "--allow",
            "@bob/lap",
        ])
        .await;
    assert!(!out_ambig.success(), "ambiguous @bob/lap must fail closed");
    assert!(
        out_ambig.stderr.contains("ambiguous")
            && out_ambig.stderr.contains(&bob1_pk.to_hex())
            && out_ambig.stderr.contains(&bob2_pk.to_hex()),
        "ambiguity error must list both 64-hex peer_ids:\n{}",
        out_ambig.stderr
    );

    // 2. Standalone `hogman listen --temp` acquires `daemon.lock` (no daemon running!), rejects a
    //    second standalone `hogman listen --temp` when `daemon.lock` is held without `ipc.sock`, and
    //    releases `daemon.lock` cleanly on SIGINT!
    assert!(!is_daemon_lock_held(&host_dir));
    let mut standalone = cli_tokio_cmd(
        &host_dir,
        &[
            "--allow-insecure-http",
            "listen",
            "--pen",
            "misclab",
            "--temp",
            "solo-svc",
            &be_addr.to_string(),
            "--allow",
            &bob1_pk.to_hex(),
        ],
    )
    .stdin(Stdio::null())
    .spawn()
    .expect("spawn standalone hogman listen --temp");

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

    let out_second = cli(&host_dir)
        .run(&[
            "--allow-insecure-http",
            "listen",
            "--pen",
            "misclab",
            "--temp",
            "second-svc",
            &be_addr.to_string(),
            "--allow",
            &bob1_pk.to_hex(),
        ])
        .await;
    assert!(!out_second.success());
    assert!(
        out_second.stderr.contains("ipc.sock") && out_second.stderr.contains("refusing to bind"),
        "expected fail-closed refusal when daemon.lock held without ipc.sock:\n{}",
        out_second.stderr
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
    assert!(st_exit.success(), "standalone listen should exit cleanly on SIGINT");
    assert!(
        !is_daemon_lock_held(&host_dir),
        "daemon.lock must be released after standalone listen exits"
    );

    // 3. Ephemeral TCP `hogman --json connect` with explicit `--peer` binds loopback TCP and works!
    let (host_daemon, host_ipc) = start_daemon(&host_dir, None).await;
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);
    let (cli_daemon, _) =
        start_linked_peer(&cli_dir, None, gid, host_pk, &host_ep.direct_addrs).await;

    let _listen_rel = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &listen_tcp_req(gid, "rel-echo", be_addr, bob1_pk, false),
    )
    .await
    .expect("listen rel-echo");

    let mut rel_connect = cli_tokio_cmd(
        &cli_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "connect",
            "rel-echo",
            "--pen",
            "misclab",
            "--peer",
            "alice/srv",
        ],
    )
    .stdin(Stdio::null())
    .spawn()
    .expect("spawn hogman connect --json");

    let mut out_lines = BufReader::new(rel_connect.stdout.take().unwrap()).lines();
    let json_line = match tokio::time::timeout(Duration::from_secs(5), out_lines.next_line())
        .await
        .expect("connect stdout timeout")
        .expect("connect stdout read")
    {
        Some(line) => line,
        None => {
            let out = rel_connect.wait_with_output().await.unwrap();
            panic!(
                "connect exited without stdout (status={:?})\nstderr:\n{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    };
    let bound_val: serde_json::Value = serde_json::from_str(json_line.trim()).unwrap();
    let bound_addr: SocketAddr = bound_val["addr"].as_str().unwrap().parse().unwrap();

    assert_echo(TcpStream::connect(bound_addr).await.unwrap(), b"rel-ok").await;

    rel_connect.kill().await.unwrap();
    let _ = rel_connect.wait().await;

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
            let Ok((mut stream, _)) = accepted else { break };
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
    let tmp = TempStateDir::new("s1b-httpid");
    let host_dir = mkdir_0700(&tmp.child("h"));
    let cli_dir = mkdir_0700(&tmp.child("c"));
    let uds_backend_dir = mkdir_0700(&tmp.child("be"));
    let dial_uds_dir = mkdir_0700(&tmp.child("du"));

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let (gid, _) = init_pen(&host_dir, "idlab", "alice", "srv", &reg_url).await;
    let (bob_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &cli_dir, "idlab", &reg_url, "bob", "lap", false, false,
    )
    .await;
    sync_pens(&[&host_dir, &cli_dir], "idlab").await;

    let (host_daemon, host_ipc) = start_daemon(&host_dir, None).await;
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);
    let (cli_daemon, cli_ipc) =
        start_linked_peer(&cli_dir, None, gid, host_pk, &host_ep.direct_addrs).await;

    // 1. Declarative E2 elevation: `http_identity = true` on loopback TCP triggers the
    //    `LoopbackHttpIdentity` elevation gate (fails closed in non-TTY without `--allow-unsafe`
    //    and prints an explicit elevation warning in `--dry-run`)!
    let (tcp_be_addr, _tcp_accepts, cancel_tcp_be) = spawn_http1_backend().await;
    let lb_id_toml = format!(
        "version = 1\n\n[pens.idlab.listeners.lb-id]\ntarget = \"{tcp_be_addr}\"\nallow = [\"@bob/lap\"]\nhttp_identity = true\n"
    );
    let out_no_unsafe =
        run_apply_toml(&host_dir, tmp.path(), "lb-id.toml", &lb_id_toml, false, false).await;
    assert!(
        !out_no_unsafe.success() && out_no_unsafe.stderr.contains("allow-unsafe"),
        "loopback http_identity elevation must require --allow-unsafe non-interactively: {}",
        out_no_unsafe.stderr
    );
    let lb_dry_path = tmp.child("lb-id.toml");
    let out_dry = cli(&host_dir)
        .run(&[
            "--allow-insecure-http",
            "apply",
            lb_dry_path.to_str().unwrap(),
            "--dry-run",
        ])
        .await;
    assert!(
        out_dry.success() && out_dry.stdout.contains("http_identity"),
        "dry-run plan must surface loopback http_identity elevation:\n{}\n{}",
        out_dry.stdout,
        out_dry.stderr
    );

    // 2. Start real UDS HTTP/1.1 backend + configure persistent `id-api` via 11-field `hogman.toml`!
    let backend_sock = uds_backend_dir.join("id.sock");
    let (uds_accepts, cancel_uds_be) = spawn_http_identity_uds_backend(backend_sock.clone()).await;

    let id_api_toml = format!(
        "version = 1\n\n[pens.idlab.listeners.id-api]\ntarget = {:?}\nallow = [\"@bob/lap\"]\nhttp_identity = true\n",
        backend_sock.display().to_string()
    );
    let _ = run_apply_toml_json(&host_dir, tmp.path(), "id-api.toml", &id_api_toml, false, false)
        .await;

    let id_list = cli(&host_dir)
        .run_json(&["--json", "listen", "list", "--pen", "idlab"])
        .await;
    let id_svcs = id_list["services"].as_array().unwrap();
    assert!(
        id_svcs.iter().any(|s| {
            s["service"] == "id-api"
                && s["http_identity"] == true
                && s["direct_only"] == true
                && s["proto"] == "tcp"
        }),
        "id-api must be live in `hogman listen list`: {id_svcs:?}"
    );

    // 3. Start BOTH `hogman dial --bind <uds>` AND `hogman dial --bind 127.0.0.1:0 --http`!
    let dial_sock = dial_uds_dir.join("client.sock");
    let dial_uds_sess = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &dial_unix_req(gid, "id-api", host_pk, dial_sock.clone()),
    )
    .await
    .expect("dial --bind <uds>");

    let dial_http_sess = connect_stream_dial_bind_via_daemon_ipc(
        &cli_ipc,
        &dial_tcp_req(gid, "id-api", host_pk, true),
    )
    .await
    .expect("dial --bind 127.0.0.1:0 --http");
    let http_addr = dial_http_sess.local_tcp_addr().unwrap();

    // Helper asserting verified GMK-free identity headers & stripped spoofed headers.
    let assert_verified_headers = |body: &str, mode: &str| {
        let lower = body.to_ascii_lowercase();
        for required in [
            "host: localhost\r\n".to_owned(),
            "connection: close\r\n".to_owned(),
            format!("x-hogman-peer-id: {}\r\n", bob_pk.to_hex()),
            format!("x-hogman-group-id: {}\r\n", gid.to_hex()),
            "x-hogman-service: id-api\r\n".to_owned(),
            "x-hogman-scope: root\r\n".to_owned(),
        ] {
            assert!(lower.contains(&required), "{mode}: missing {required:?} in:\n{body}");
        }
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
    let uds_resp = send_http(
        UnixStream::connect(&dial_sock).await.unwrap(),
        b"GET /inspect HTTP/1.1\r\nHost: fake.example\r\nX-Hogman-Peer-Id: spoofed-peer\r\nX-Hogman-Handle: bob\r\nX-Forwarded-For: 9.9.9.9\r\nRemote-User: root\r\n\r\n",
        Duration::from_secs(3),
    )
    .await;
    assert!(uds_resp.starts_with("HTTP/1.1 200 OK\r\n"), "uds resp={uds_resp}");
    assert_verified_headers(uds_resp.split_once("\r\n\r\n").unwrap().1, "dial --bind <uds>");

    let http_resp = send_http(
        TcpStream::connect(http_addr).await.unwrap(),
        format!(
            "GET /inspect HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Hogman-Peer-Id: spoofed-peer\r\nX-Hogman-Handle: bob\r\nX-Forwarded-For: 9.9.9.9\r\nRemote-User: root\r\n\r\n",
            http_addr.port()
        )
        .as_bytes(),
        Duration::from_secs(3),
    )
    .await;
    assert!(http_resp.starts_with("HTTP/1.1 200 OK\r\n"), "http resp={http_resp}");
    assert_verified_headers(
        http_resp.split_once("\r\n\r\n").unwrap().1,
        "dial --bind 127.0.0.1:0 --http",
    );

    // 3b. Chunked POST + inbound chunked trailer (`X-Hogman-Peer-Id` in trailer) dropped over BOTH!
    let uds_chunked = send_http(
        UnixStream::connect(&dial_sock).await.unwrap(),
        b"POST /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTrailer: X-Hogman-Peer-Id\r\n\r\n5\r\nhello\r\n0\r\nX-Hogman-Peer-Id: spoofed-trailer\r\n\r\n",
        Duration::from_secs(3),
    )
    .await;
    assert!(
        uds_chunked.starts_with("HTTP/1.1 200 OK\r\n")
            && uds_chunked.contains("hello")
            && !uds_chunked.contains("spoofed-trailer"),
        "uds chunked={uds_chunked}"
    );

    let http_chunked = send_http(
        TcpStream::connect(http_addr).await.unwrap(),
        format!(
            "POST /chunked HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\nTrailer: X-Hogman-Peer-Id\r\n\r\n5\r\nworld\r\n0\r\nX-Hogman-Peer-Id: spoofed-trailer\r\n\r\n",
            http_addr.port()
        )
        .as_bytes(),
        Duration::from_secs(3),
    )
    .await;
    assert!(
        http_chunked.starts_with("HTTP/1.1 200 OK\r\n")
            && http_chunked.contains("world")
            && !http_chunked.contains("spoofed-trailer"),
        "http chunked={http_chunked}"
    );

    // 3c. Upstream `101 Switching Protocols` rejected as `502 Bad Gateway` over `--http`!
    let resp_101 = send_http(
        TcpStream::connect(http_addr).await.unwrap(),
        format!("GET /101 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", http_addr.port()).as_bytes(),
        Duration::from_secs(3),
    )
    .await;
    assert!(
        resp_101.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "expected 502 for upstream 101, got {resp_101:?}"
    );

    // 3d. Declared `Content-Length > 64 MiB` (hardcoded cap) -> `413 Payload Too Large` without dialing upstream!
    let accepts_before_413 = uds_accepts.load(Ordering::SeqCst);
    let over_cap = hogman_hostd::stream_host::DEFAULT_STREAM_MAX_BODY_BYTES + 1;
    let resp_413 = send_http(
        TcpStream::connect(http_addr).await.unwrap(),
        format!(
            "POST /inspect HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {over_cap}\r\n\r\n",
            http_addr.port()
        )
        .as_bytes(),
        Duration::from_secs(3),
    )
    .await;
    assert!(
        resp_413.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "expected 413 Payload Too Large, got {resp_413:?}"
    );
    assert_eq!(uds_accepts.load(Ordering::SeqCst), accepts_before_413);

    // 3e. Streaming SSE over `--bind <uds>` + stopping listener (`service_cancel`) tears down < 1s!
    {
        let stop_listen = connect_stream_listen_via_daemon_ipc(
            &host_ipc,
            &listen_unix_req(gid, "id-sse-stop", backend_sock.clone(), bob_pk, true),
        )
        .await
        .expect("register id-sse-stop via daemon IPC");

        let stop_dial_sock = dial_uds_dir.join("sse-stop.sock");
        let _stop_dial = connect_stream_dial_bind_via_daemon_ipc(
            &cli_ipc,
            &dial_unix_req(gid, "id-sse-stop", host_pk, stop_dial_sock.clone()),
        )
        .await
        .expect("dial id-sse-stop");

        let mut sse_uds = UnixStream::connect(&stop_dial_sock).await.unwrap();
        wait_sse_event(
            &mut sse_uds,
            b"GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "data: live-1",
        )
        .await;

        drop(stop_listen);
        let stop_started = tokio::time::Instant::now();
        assert_stream_closes_within(
            &mut sse_uds,
            Duration::from_secs(1),
            "stopping listener MUST tear down idle SSE stream within < 1s",
        )
        .await;
        assert!(stop_started.elapsed() < Duration::from_secs(1));
    }

    // 3f. Streaming SSE over `--bind 127.0.0.1:0 --http` + mid-stream `hogman kick` tears down < 1s!
    {
        let mut sse_stream = TcpStream::connect(http_addr).await.unwrap();
        let req = format!("GET /sse HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", http_addr.port());
        wait_sse_event(&mut sse_stream, req.as_bytes(), "data: live-1").await;

        let _ = cli(&host_dir)
            .run_json(&["--allow-insecure-http", "--json", "kick", "--pen", "idlab", "bob", "--yes"])
            .await;
        host_daemon.trigger_sync("idlab").await.unwrap();
        let kick_applied = tokio::time::Instant::now();
        assert_stream_closes_within(
            &mut sse_stream,
            Duration::from_secs(1),
            "hogman kick MUST tear down idle SSE stream within < 1s",
        )
        .await;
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
    let tmp = TempStateDir::new("s1b-dx-obs");
    let host_dir = mkdir_0700(&tmp.child("h"));
    let bob_dir = mkdir_0700(&tmp.child("b"));
    let carol_dir = mkdir_0700(&tmp.child("c"));

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let (gid, init) = init_pen(&host_dir, "dxlab", "alice", "srv", &reg_url).await;
    let alice_pk_hex = init["device_pubkey"].as_str().unwrap().to_owned();

    let (bob_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &bob_dir, "dxlab", &reg_url, "bob", "worker", false, false,
    )
    .await;
    let (carol_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &carol_dir, "dxlab", &reg_url, "carol", "guest", false, false,
    )
    .await;
    sync_pens(&[&host_dir, &bob_dir, &carol_dir], "dxlab").await;

    // --- FRIC-012: status --json exposes owner_handle, owner_peer_id, and explicit is_host ---
    let bob_status = cli(&bob_dir)
        .run_json(&["--json", "status", "--pen", "dxlab"])
        .await;
    let pen_view = &bob_status["pens"][0];
    assert_eq!(pen_view["is_owner"], false);
    assert_eq!(pen_view["owner_handle"], "alice");
    assert_eq!(pen_view["owner_peer_id"], alice_pk_hex);
    let members = pen_view["members"].as_array().unwrap();
    let alice_dev = &members.iter().find(|m| m["handle"] == "alice").unwrap()["devices"][0];
    assert_eq!(alice_dev["role"], "SERVER");
    assert_eq!(alice_dev["is_host"], true);
    let bob_dev = &members.iter().find(|m| m["handle"] == "bob").unwrap()["devices"][0];
    assert_eq!(bob_dev["role"], "personal");
    assert_eq!(bob_dev["is_host"], false);

    // --- FRIC-012: non-owner non-host `hogman listen` error explains owner-only `is_host=true` ---
    let non_host = cli(&bob_dir)
        .run(&[
            "--allow-insecure-http",
            "listen",
            "--pen",
            "dxlab",
            "--temp",
            "my-svc",
            "127.0.0.1:18080",
            "--allow",
            "@alice/srv",
        ])
        .await;
    assert!(!non_host.success(), "non-host listen must fail closed");
    assert!(
        non_host.stderr.contains("is_host=true")
            && non_host.stderr.contains("only the pen owner can enable hosting")
            && non_host.stderr.contains("@alice")
            && non_host
                .stderr
                .contains("hogman server enable bob worker --pen dxlab"),
        "expected crystal-clear non-owner listen error:\n{}",
        non_host.stderr
    );

    // --- FRIC-014: `hogman listen list --json` with no daemon running returns daemon_running=false ---
    let no_daemon_list = cli(&host_dir)
        .run_json(&["--json", "listen", "list", "--pen", "dxlab"])
        .await;
    assert_eq!(no_daemon_list["daemon_running"], false);
    assert_eq!(no_daemon_list["services"].as_array().unwrap().len(), 0);

    let (host_daemon, host_ipc) = start_daemon(&host_dir, None).await;
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);
    let (bob_daemon, bob_ipc) = start_daemon(&bob_dir, None).await;
    let (carol_daemon, _) =
        start_linked_peer(&carol_dir, None, gid, host_pk, &host_ep.direct_addrs).await;

    // --- FRIC-010 + FRIC-024: remote dial timeout via running daemon NEVER blames state lock or game bytes! ---
    let unused_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = unused_udp.local_addr().unwrap();
    drop(unused_udp);
    bob_daemon
        .set_host_direct_addrs(gid, host_pk, vec![dead_addr])
        .await;
    let timeout_out = cli(&bob_dir)
        .run(&[
            "--allow-insecure-http",
            "connect",
            "--pen",
            "dxlab",
            "missing-svc",
            "--stdio",
            "--peer",
            "@alice/srv",
        ])
        .await;
    assert!(!timeout_out.success(), "connect to unreachable peer must fail");
    assert!(
        timeout_out.stderr.contains("connect to peer")
            && timeout_out.stderr.contains("service 'missing-svc' failed:")
            && timeout_out.stderr.contains("handshake timed out"),
        "expected accurate remote connect handshake timeout error:\n{}",
        timeout_out.stderr
    );
    assert!(
        !timeout_out.stderr.contains("state lock") && !timeout_out.stderr.contains("game bytes"),
        "remote connect error must NEVER blame state lock or game bytes:\n{}",
        timeout_out.stderr
    );

    bob_daemon
        .set_host_direct_addrs(gid, host_pk, host_ep.direct_addrs.clone())
        .await;

    // --- FRIC-014: `listen list --json` while daemon running with 0 listeners ---
    let empty_list = cli(&host_dir)
        .run_json(&["--json", "listen", "list", "--pen", "dxlab"])
        .await;
    assert_eq!(empty_list["daemon_running"], true);
    assert_eq!(empty_list["services"].as_array().unwrap().len(), 0);

    let (be_addr, _be_hits, cancel_be) = spawn_http1_backend().await;
    let listen_sess = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &listen_tcp_req(gid, "obs-api", be_addr, bob_pk, true),
    )
    .await
    .expect("register obs-api via daemon IPC");

    // --- FRIC-014: `hogman listen list --json` shows registered listener metadata ---
    let active_list = cli(&host_dir)
        .run_json(&["--json", "listen", "list", "--pen", "dxlab"])
        .await;
    assert_eq!(active_list["daemon_running"], true);
    let services = active_list["services"].as_array().unwrap();
    assert_eq!(services.len(), 1);
    assert_eq!(services[0]["service"], "obs-api");
    assert_eq!(services[0]["target"], be_addr.to_string());
    assert_eq!(services[0]["proto"], "tcp");
    assert_eq!(services[0]["http_identity"], true);
    assert_eq!(services[0]["direct_only"], true);
    assert_eq!(services[0]["allow_all"], false);
    assert_eq!(services[0]["allowed_peers_count"], 1);
    assert_eq!(services[0]["active_streams"], 0);

    // Authorized bob makes an HTTP request with sensitive header/query/body canaries!
    let dial_sess = connect_stream_dial_bind_via_daemon_ipc(
        &bob_ipc,
        &dial_tcp_req(gid, "obs-api", host_pk, true),
    )
    .await
    .expect("bob dial obs-api");
    let local_http = dial_sess.local_tcp_addr().unwrap();
    let body = "BODY_SECRET_CANARY_XYZ";
    let resp = send_http(
        TcpStream::connect(local_http).await.unwrap(),
        format!(
            "POST /private?key=QUERY_SECRET_CANARY_XYZ HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             Authorization: Bearer HEADER_SECRET_CANARY_XYZ\r\n\
             Content-Length: {}\r\n\r\n{body}",
            local_http.port(),
            body.len()
        )
        .as_bytes(),
        Duration::from_secs(3),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"));

    // Unauthorized carol connects to obs-api -> denied_allowlist (no state lock / game bytes)!
    let _ = carol_pk;
    let carol_out = cli(&carol_dir)
        .run(&[
            "--allow-insecure-http",
            "connect",
            "--pen",
            "dxlab",
            "obs-api",
            "--stdio",
            "--peer",
            "@alice/srv",
        ])
        .await;
    assert!(!carol_out.success(), "non-allowlisted carol connect must fail");
    assert!(
        carol_out
            .stderr
            .contains("peer @alice/srv has no active listener for 'obs-api'")
            && carol_out.stderr.contains("or did not allow this device")
            && !carol_out.stderr.contains("state lock")
            && !carol_out.stderr.contains("game bytes"),
        "expected clean remote denial without state lock / game bytes:\n{}",
        carol_out.stderr
    );

    // Stop listener -> `listen list --json` returns empty again.
    drop(dial_sess);
    drop(listen_sess);
    assert!(
        wait_until(Duration::from_secs(3), || {
            let host_dir = host_dir.clone();
            async move {
                let res = cli(&host_dir)
                    .run_json(&["--json", "listen", "list", "--pen", "dxlab"])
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
        DaemonEvent, EventsConsumer, LocalConnectsFile, default_connects_file_path,
        subscribe_events_via_daemon_ipc,
    };
    use hogman_cli::ops::default_streams_file_path;

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let work = TempStateDir::new("s1b-pr2-e2e");
    let host_dir = work.child("host");
    let bob_dir = work.child("bob");
    let carol_dir = work.child("carol");
    let uds_dir = mkdir_0700(&work.child("uds"));

    let (gid, _) = init_pen(&host_dir, "perslab", "alice", "srv", &reg_url).await;
    let (bob_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &bob_dir, "perslab", &reg_url, "bob", "worker", false, false,
    )
    .await;
    let (carol_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &carol_dir, "perslab", &reg_url, "carol", "other", false, false,
    )
    .await;
    sync_pens(&[&host_dir, &bob_dir, &carol_dir], "perslab").await;

    let (be_addr, _be_hits, cancel_be) = spawn_banner_echo_tcp_backend(b"").await;

    // Start host and bob daemons (host has 0 shares.json!).
    let watch = Some(Duration::from_millis(50));
    let (host_daemon, host_ipc) = start_daemon(&host_dir, watch).await;
    let host_ep = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = Ed25519PublicKey(host_ep.peer_id);
    assert!(
        !host_daemon.is_pen_hosting(&gid).await,
        "zero-share host with no streams.json must not start HostdServer yet"
    );

    let (bob_daemon, bob_ipc) =
        start_linked_peer(&bob_dir, watch, gid, host_pk, &host_ep.direct_addrs).await;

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
        "version = 1\n\n[pens.perslab.listeners.tickets]\ntarget = \"{be_addr}\"\nallow = [\"@bob/worker\"]\n"
    );
    let _ = run_apply_toml_json(&host_dir, work.path(), "host-tickets.toml", &host_tickets_toml, false, false).await;
    assert!(host_daemon.is_pen_hosting(&gid).await);
    let alpns = host_daemon.pen_endpoint_alpns(&gid).await.unwrap();
    assert!(alpns.contains(&ALPN_STREAM.to_vec()));
    assert!(alpns.contains(&ALPN_REVOCATION_PUSH.to_vec()));
    assert!(
        !alpns.contains(&hogman_dag::ALPN_WEB.to_vec()),
        "stream-only host must NOT advertise ALPN_WEB: {alpns:?}"
    );

    // 2. Ephemeral vs persistent slug collision fails closed in BOTH directions!
    assert!(
        connect_stream_listen_via_daemon_ipc(
            &host_ipc,
            &listen_tcp_req(gid, "tickets", be_addr, bob_pk, false),
        )
        .await
        .is_err(),
        "ephemeral listen colliding with persistent service must fail closed"
    );

    let eph_other = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &listen_tcp_req(gid, "eph-only", be_addr, bob_pk, false),
    )
    .await
    .expect("ephemeral listener on distinct slug succeeds");

    let collide_toml = format!(
        "version = 1\n\n[pens.perslab.listeners.eph-only]\ntarget = \"{be_addr}\"\nallow = [\"@bob/worker\"]\n"
    );
    let pers_collide =
        run_apply_toml(&host_dir, work.path(), "host-eph-collide.toml", &collide_toml, false, false)
            .await;
    assert!(
        !pers_collide.success() && pers_collide.stderr.contains("ephemeral"),
        "persistent listen colliding with live ephemeral must fail closed: {}",
        pers_collide.stderr
    );

    // Verify `hogman listen list --json` shows BOTH persistent (`true`) and ephemeral (`false`)!
    let host_list = cli(&host_dir)
        .run_json(&["--json", "listen", "list", "--pen", "perslab"])
        .await;
    let svcs = host_list["services"].as_array().unwrap();
    assert_eq!(svcs.len(), 2);
    assert_eq!(svcs.iter().find(|s| s["service"] == "tickets").unwrap()["persistent"], true);
    assert_eq!(svcs.iter().find(|s| s["service"] == "eph-only").unwrap()["persistent"], false);

    // 3. Persist BOTH a TCP connect and a UDS connect on Bob (`connects.json`) in one `hogman apply`!
    let tcp_dial_addr = pick_free_persistent_tcp_port();
    let uds_dial_path = uds_dir.join("tickets.sock");
    let bob_connects_toml = format!(
        "version = 1\n\n[pens.perslab.connects.tickets-tcp]\nservice = \"tickets\"\npeer = \"@alice/srv\"\nbind = \"{tcp_dial_addr}\"\n\n[pens.perslab.connects.tickets-uds]\nservice = \"tickets\"\npeer = \"@alice/srv\"\nbind = {:?}\n",
        uds_dial_path.display().to_string()
    );
    let _ = run_apply_toml_json(&bob_dir, work.path(), "bob-connects.toml", &bob_connects_toml, false, false).await;

    // RT-5: Both bound TCP port and UDS path are dynamically registered in Bob's live DialGuard!
    assert!(bob_daemon.dial_guard().is_forbidden_loopback_port(tcp_dial_addr.port()));
    assert!(bob_daemon.dial_guard().is_forbidden_unix_path(&uds_dial_path));
    assert!(bob_daemon.dial_guard().check_unix_socket_path(&uds_dial_path).is_err());

    // Initial state is `"idle"` (lazy connect — zero idle background QUIC connection!).
    let dials_idle = cli(&bob_dir)
        .run_json(&["--json", "connect", "list", "--pen", "perslab"])
        .await;
    assert_eq!(dials_idle["daemon_running"], true);
    let dial_arr = dials_idle["connects"].as_array().unwrap();
    assert_eq!(dial_arr.len(), 2);
    for d in dial_arr {
        assert_eq!(d["persistent"], true);
        assert_eq!(d["state"], "idle");
        assert_eq!(d["peer_id"], host_pk.to_hex());
    }

    // 4. Open a live ephemeral connect alongside persistent connects -> `connect list --json` shows BOTH!
    let eph_dial = connect_stream_dial_bind_via_daemon_ipc(
        &bob_ipc,
        &dial_tcp_req(gid, "eph-only", host_pk, false),
    )
    .await
    .expect("ephemeral connect succeeds");

    let mixed_dials = cli(&bob_dir)
        .run_json(&["--json", "connect", "list", "--pen", "perslab"])
        .await;
    let mixed_arr = mixed_dials["connects"].as_array().unwrap();
    assert_eq!(mixed_arr.len(), 3);
    assert!(mixed_arr.iter().any(|d| d["name"] == "tickets-tcp" && d["persistent"] == true));
    assert!(mixed_arr.iter().any(|d| d["name"] == "tickets-uds" && d["persistent"] == true));
    assert!(
        mixed_arr
            .iter()
            .any(|d| d["service"] == "eph-only" && d["persistent"] == false && d["state"] == "connected"),
        "live ephemeral connect must appear in connect list: {mixed_arr:?}"
    );
    drop(eph_dial);
    drop(eph_other);

    // 5. Traffic through BOTH persistent TCP and persistent UDS connects triggers lazy connect -> `"connected"`!
    assert_echo(TcpStream::connect(tcp_dial_addr).await.expect("connect tcp dial"), b"PING-TCP-1").await;
    assert_echo(UnixStream::connect(&uds_dial_path).await.expect("connect uds dial"), b"PING-UDS-1").await;

    let dials_conn = cli(&bob_dir)
        .run_json(&["--json", "connect", "list", "--pen", "perslab"])
        .await;
    for d in dials_conn["connects"].as_array().unwrap() {
        assert_eq!(d["state"], "connected", "connect={d:?}");
        assert!(d.get("last_error_reason").is_none() || d["last_error_reason"].is_null());
    }

    // 6. Modify `streams.json` via `hogman apply` removing Bob from `allow` while a stream is open:
    //    - Active stream is torn down immediately!
    //    - Next connect gets uniform `Denied` (`last_error_reason == "stream_denied"`), connect stays bound!
    //    - Re-adding Bob recovers cleanly!
    let mut held_stream = UnixStream::connect(&uds_dial_path).await.unwrap();
    assert_echo(&mut held_stream, b"ALIVE").await;

    let host_carol_only_toml = format!(
        "version = 1\n\n[pens.perslab.listeners.tickets]\ntarget = \"{be_addr}\"\nallow = [\"{}\"]\n",
        carol_pk.to_hex()
    );
    let _ = run_apply_toml_json(&host_dir, work.path(), "host-carol-only.toml", &host_carol_only_toml, false, false).await;

    assert_stream_closes_within(
        &mut held_stream,
        Duration::from_secs(3),
        "active stream must be torn down promptly on allow removal",
    )
    .await;

    let mut denied_stream = UnixStream::connect(&uds_dial_path).await.unwrap();
    assert_stream_closes_within(
        &mut denied_stream,
        Duration::from_secs(3),
        "denied stream must close promptly",
    )
    .await;
    assert!(
        wait_until(Duration::from_secs(3), || {
            let bob_dir = bob_dir.clone();
            async move {
                let v = cli(&bob_dir)
                    .run_json(&["--json", "connect", "list", "--pen", "perslab"])
                    .await;
                v["connects"]
                    .as_array()
                    .and_then(|arr| arr.iter().find(|d| d["name"] == "tickets-uds"))
                    .is_some_and(|d| d["last_error_reason"] == "stream_denied")
            }
        })
        .await,
        "uniform Denied must set last_error_reason = stream_denied"
    );

    let host_bob_hex_toml = format!(
        "version = 1\n\n[pens.perslab.listeners.tickets]\ntarget = \"{be_addr}\"\nallow = [\"{}\"]\n",
        bob_pk.to_hex()
    );
    let _ = run_apply_toml_json(&host_dir, work.path(), "host-bob-readd.toml", &host_bob_hex_toml, false, false).await;
    assert_echo(UnixStream::connect(&uds_dial_path).await.unwrap(), b"RECOVERED!").await;

    // 7. Stop & restart Host's persistent listener -> Bob's persisted TCP & UDS connects stay bound
    //    at exact same port/path and transparently reconnect!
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

    let _ = run_apply_toml_json(&host_dir, work.path(), "host-bob-readd.toml", &host_bob_hex_toml, false, false).await;
    assert!(host_daemon.is_pen_hosting(&gid).await);
    assert_echo(TcpStream::connect(tcp_dial_addr).await.unwrap(), b"AFTER-DROP").await;

    // 8. `hogman server disable` on Host removes local `streams.json` cleanly (`RT-7`), and
    //    syncing Bob immediately cancels active streams, drops QUIC conn, and transitions to
    //    `denied` (`peer_not_host`)!
    let streams_path = default_streams_file_path(&host_dir, &gid);
    assert!(streams_path.exists());
    let mut held_before_disable = UnixStream::connect(&uds_dial_path).await.unwrap();
    assert_echo(&mut held_before_disable, b"PRE-DIS").await;

    let dis_out = cli(&host_dir)
        .run(&[
            "--allow-insecure-http",
            "server",
            "disable",
            "alice",
            "srv",
            "--pen",
            "perslab",
        ])
        .await;
    assert!(dis_out.success(), "server disable failed:\n{}\n{}", dis_out.stdout, dis_out.stderr);
    assert!(
        !streams_path.exists(),
        "RT-7: hogman server disable on this host MUST remove local streams.json"
    );

    bob_daemon.trigger_sync("perslab").await.expect("bob sync");
    assert_stream_closes_within(
        &mut held_before_disable,
        Duration::from_secs(3),
        "active connect stream must cancel immediately on host demotion",
    )
    .await;

    assert!(
        wait_until(Duration::from_secs(3), || {
            let bob_dir = bob_dir.clone();
            async move {
                let v = cli(&bob_dir)
                    .run_json(&["--json", "connect", "list", "--pen", "perslab"])
                    .await;
                v["connects"].as_array().is_some_and(|arr| {
                    arr.iter().all(|d| {
                        d["state"] == "denied" && d["last_error_reason"] == "peer_not_host"
                    })
                })
            }
        })
        .await,
        "host demotion must transition persistent connects to denied (peer_not_host)"
    );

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

    // 9. Re-enable hosting on Host -> `streams.json` was NOT revived, and Bob's connects wake
    //    automatically from `"denied"` -> `"idle"` once `is_host_active` returns!
    let en_out = cli(&host_dir)
        .run(&[
            "--allow-insecure-http",
            "server",
            "enable",
            "alice",
            "srv",
            "--pen",
            "perslab",
        ])
        .await;
    assert!(en_out.success(), "server enable failed:\n{}\n{}", en_out.stdout, en_out.stderr);
    assert!(!streams_path.exists(), "re-enabling server must not revive cleared streams.json");

    bob_daemon.trigger_sync("perslab").await.expect("bob sync");
    assert!(
        wait_until(Duration::from_secs(3), || {
            let bob_dir = bob_dir.clone();
            async move {
                let v = cli(&bob_dir)
                    .run_json(&["--json", "connect", "list", "--pen", "perslab"])
                    .await;
                v["connects"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().all(|d| d["state"] == "idle"))
            }
        })
        .await,
        "re-enabling host must wake persistent connects back to idle"
    );

    // 10. Test `peer_revoked` by enrolling Carol as a server, persisting a connect to Carol, then
    //     kicking Carol (`hogman kick`) -> Bob's connect to Carol transitions to `denied` (`peer_revoked`)!
    let en_carol = cli(&host_dir)
        .run(&[
            "--allow-insecure-http",
            "server",
            "enable",
            "carol",
            "other",
            "--pen",
            "perslab",
        ])
        .await;
    assert!(en_carol.success(), "enable carol server failed: {}", en_carol.stderr);
    bob_daemon.trigger_sync("perslab").await.expect("bob sync");

    let carol_dial_addr = pick_free_persistent_tcp_port();
    let bob_carol_toml = format!(
        "version = 1\n\n[pens.perslab.connects.carol-svc]\nservice = \"carol-svc\"\npeer = \"{}\"\nbind = \"{carol_dial_addr}\"\n",
        carol_pk.to_hex()
    );
    let _ = run_apply_toml_json(&bob_dir, work.path(), "bob-carol-connect.toml", &bob_carol_toml, false, false).await;

    let kick_out = cli(&host_dir)
        .run(&["--allow-insecure-http", "kick", "carol", "--pen", "perslab", "--yes"])
        .await;
    assert!(kick_out.success(), "kick carol failed:\n{}\n{}", kick_out.stdout, kick_out.stderr);

    bob_daemon.trigger_sync("perslab").await.expect("bob sync");
    assert!(
        wait_until(Duration::from_secs(3), || {
            let bob_dir = bob_dir.clone();
            async move {
                let v = cli(&bob_dir)
                    .run_json(&["--json", "connect", "list", "--pen", "perslab"])
                    .await;
                v["connects"]
                    .as_array()
                    .and_then(|arr| arr.iter().find(|d| d["name"] == "carol-svc"))
                    .is_some_and(|d| {
                        d["state"] == "denied" && d["last_error_reason"] == "peer_revoked"
                    })
            }
        })
        .await,
        "kicking host peer must transition persistent connect to denied (peer_revoked)"
    );

    // Verify `hogman apply --prune` removes `tickets-uds` cleanly and updates daemon + connects.json!
    let bob_pruned_toml = format!(
        "version = 1\n\n[pens.perslab.connects.tickets-tcp]\nservice = \"tickets\"\npeer = \"@alice/srv\"\nbind = \"{tcp_dial_addr}\"\n"
    );
    let _ = run_apply_toml_json(&bob_dir, work.path(), "bob-prune-uds.toml", &bob_pruned_toml, true, false).await;
    assert!(!uds_dial_path.exists(), "removed UDS connect must unlink socket cleanly");
    assert!(
        !bob_daemon.dial_guard().is_forbidden_unix_path(&uds_dial_path),
        "removed UDS connect must release DialGuard path"
    );

    // Stop Bob's daemon -> verify offline `hogman connect list --json` reads connects.json!
    drop(bob_events);
    bob_daemon.shutdown().await;
    let offline_dials = cli(&bob_dir)
        .run_json(&["--json", "connect", "list", "--pen", "perslab"])
        .await;
    assert_eq!(offline_dials["daemon_running"], false);
    let connects_file =
        LocalConnectsFile::load_from_file(&default_connects_file_path(&bob_dir, &gid)).unwrap();
    assert_eq!(
        offline_dials["connects"].as_array().unwrap().len(),
        connects_file.connects.len()
    );
    for d in offline_dials["connects"].as_array().unwrap() {
        assert_eq!(d["persistent"], true);
        assert_eq!(d["state"], "stopped");
    }

    host_daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}

#[tokio::test]
async fn pr2_persistent_dial_http_pre_503_csrf_bind_error_isolation_and_cross_pen_collision_e2e() {
    use hogman_cli::daemon::{LocalConnectSpec, LocalConnectsFile, default_connects_file_path};

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let work = TempStateDir::new("s1b-pr2-hard");
    let host_dir = work.child("host");
    let bob_dir = work.child("bob");

    // Pen 1 (`penone`) + Pen 2 (`pentwo`) on the exact same devices for cross-pen bind collision!
    let (gid1, _) = init_pen(&host_dir, "penone", "alice", "srv", &reg_url).await;
    let (bob_pk1, _) = common::enroll_direct_for_e2e(
        &host_dir, &bob_dir, "penone", &reg_url, "bob", "worker", false, false,
    )
    .await;
    let (gid2, _) = init_pen(&host_dir, "pentwo", "alice", "srv", &reg_url).await;
    let (_bob_pk2, _) = common::enroll_direct_for_e2e(
        &host_dir, &bob_dir, "pentwo", &reg_url, "bob", "worker", false, false,
    )
    .await;
    for pen in ["penone", "pentwo"] {
        sync_pens(&[&host_dir, &bob_dir], pen).await;
    }

    let (be_addr, _be_hits, cancel_be) = spawn_banner_echo_tcp_backend(b"").await;

    let watch = Some(Duration::from_millis(50));
    let (host_daemon, _) = start_daemon(&host_dir, watch).await;
    let host_ep1 = host_daemon.pen_local_addr(&gid1).await.unwrap();
    let host_pk1 = Ed25519PublicKey(host_ep1.peer_id);
    let host_pk2 = Ed25519PublicKey(host_daemon.pen_local_addr(&gid2).await.unwrap().peer_id);

    let host_penone_toml = format!(
        "version = 1\n\n[pens.penone.listeners.echo-svc]\ntarget = \"{be_addr}\"\nallow = [\"{}\"]\n\n[pens.penone.listeners.web-api]\ntarget = \"{be_addr}\"\nallow = [\"{}\"]\nhttp_identity = true\n",
        bob_pk1.to_hex(),
        bob_pk1.to_hex(),
    );
    let _ = run_apply_toml_json(&host_dir, work.path(), "host-penone.toml", &host_penone_toml, false, true).await;
    sync_pens(&[&bob_dir], "penone").await;

    let missing_uds_path = work.child("nonexistent-tmpfs-dir").join("broken.sock");
    let healthy_tcp_addr = pick_free_persistent_tcp_port();
    let http_dial_addr = pick_free_persistent_tcp_port();
    let revoked_peer_addr = pick_free_persistent_tcp_port();
    let unknown_peer_hex = hogman_dag::Ed25519SecretKey::generate()
        .unwrap()
        .public_key()
        .to_hex();

    LocalConnectsFile::new(vec![
        LocalConnectSpec::unix(
            "broken-uds",
            "echo-svc",
            Some(host_pk1.to_hex()),
            missing_uds_path.display().to_string(),
        ),
        LocalConnectSpec::tcp("healthy-tcp", "echo-svc", Some(host_pk1.to_hex()), healthy_tcp_addr),
        LocalConnectSpec::tcp("http-api", "web-api", Some(host_pk1.to_hex()), http_dial_addr),
        LocalConnectSpec::tcp("revoked-peer", "echo-svc", Some(unknown_peer_hex), revoked_peer_addr),
    ])
    .save_to_file(&default_connects_file_path(&bob_dir, &gid1))
    .unwrap();

    let (bob_daemon, _) =
        start_linked_peer(&bob_dir, watch, gid1, host_pk1, &host_ep1.direct_addrs).await;

    // 1. Verify `bind_error` isolation AND `DialGuard` protection for `broken-uds`!
    let list = cli(&bob_dir)
        .run_json(&["--json", "connect", "list", "--pen", "penone"])
        .await;
    let arr = list["connects"].as_array().unwrap();
    let broken = arr.iter().find(|d| d["name"] == "broken-uds").unwrap();
    let healthy = arr.iter().find(|d| d["name"] == "healthy-tcp").unwrap();
    let revoked_d = arr.iter().find(|d| d["name"] == "revoked-peer").unwrap();
    assert_eq!(broken["state"], "bind_error");
    assert_eq!(broken["last_error_reason"], "bind_error");
    assert_eq!(healthy["state"], "idle");
    assert_eq!(revoked_d["state"], "denied");
    assert_eq!(revoked_d["last_error_reason"], "peer_revoked");
    assert!(
        bob_daemon.dial_guard().is_forbidden_unix_path(&missing_uds_path),
        "RT-5: even a bind_error connect's UDS path must stay registered in DialGuard"
    );

    // Sibling valid connect (`healthy-tcp`) works completely unaffected!
    assert_echo(TcpStream::connect(healthy_tcp_addr).await.unwrap(), b"SIBLING-OK").await;

    // 2. Auto-detected HTTP CSRF / Host / framing validation on `http-api` (`RT-7`)!
    let p = http_dial_addr.port();
    for (req, expected_prefix, label) in [
        (
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: https://evil.example\r\n\r\n"),
            "HTTP/1.1 403 Forbidden",
            "Origin CSRF",
        ),
        (
            format!("GET / HTTP/1.1\r\nHost: evil.example:{p}\r\n\r\n"),
            "HTTP/1.1 403 Forbidden",
            "evil Host",
        ),
        (
            format!("POST / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
            "ambiguous CL+TE",
        ),
    ] {
        let resp = send_http(
            TcpStream::connect(http_dial_addr).await.unwrap(),
            req.as_bytes(),
            Duration::from_secs(3),
        )
        .await;
        assert!(
            resp.starts_with(expected_prefix),
            "{label} must get {expected_prefix}, got: {resp:?}"
        );
    }

    // 3. Cross-pen duplicate bind target rejection (`RT-5`)!
    let dup_pentwo_toml = format!(
        "version = 1\n\n[pens.pentwo.connects.echo-svc]\nservice = \"echo-svc\"\npeer = \"{}\"\nbind = \"{healthy_tcp_addr}\"\n",
        host_pk2.to_hex()
    );
    let dup_cli = run_apply_toml(&bob_dir, work.path(), "bob-pentwo-dup.toml", &dup_pentwo_toml, false, false).await;
    assert!(
        !dup_cli.success() && dup_cli.stderr.contains("already claimed"),
        "cross-pen duplicate bind target must fail closed in hogman apply: {}",
        dup_cli.stderr
    );

    LocalConnectsFile::new(vec![LocalConnectSpec::tcp(
        "collide-pen2",
        "echo-svc",
        Some(host_pk2.to_hex()),
        healthy_tcp_addr,
    )])
    .save_to_file(&default_connects_file_path(&bob_dir, &gid2))
    .unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || {
            let bob_dir = bob_dir.clone();
            async move {
                let v = cli(&bob_dir)
                    .run_json(&["--json", "connect", "list", "--pen", "pentwo"])
                    .await;
                v["connects"]
                    .as_array()
                    .and_then(|arr| arr.iter().find(|d| d["name"] == "collide-pen2"))
                    .is_some_and(|d| d["state"] == "bind_error")
            }
        })
        .await,
        "out-of-band cross-pen duplicate bind target must fail into bind_error"
    );
    assert_echo(TcpStream::connect(healthy_tcp_addr).await.unwrap(), b"STILL-GOOD").await;

    bob_daemon.shutdown().await;
    host_daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}

#[tokio::test]
async fn pr3_stream_discovery_auto_publish_fail_closed_dial_without_peer_and_display_only_hints_e2e()
{
    use hogman_cli::daemon::{LocalConnectsFile, default_connects_file_path};

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let work = TempStateDir::new("s1b-pr3");
    let owner_dir = work.child("o");
    let host_a_dir = work.child("a");
    let host_b_dir = work.child("b");
    let bob_dir = work.child("c");

    let (gid, _) = init_pen(&owner_dir, "disclab", "owner", "ctrl", &reg_url).await;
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
    sync_pens(&[&owner_dir, &host_a_dir, &host_b_dir, &bob_dir], "disclab").await;

    let (be_addr, _be_hits, cancel_be) = spawn_banner_echo_tcp_backend(b"").await;

    // 1. 0 matches: Bob omitting `--peer` on `hogman connect` fails closed cleanly.
    let out0 = cli(&bob_dir)
        .run(&["--allow-insecure-http", "connect", "--pen", "disclab", "tickets"])
        .await;
    assert!(
        !out0.success()
            && out0
                .stderr
                .contains("no remote host is currently advertising listener 'tickets'")
            && out0.stderr.contains("--peer"),
        "0-match connect without --peer must fail closed: {}",
        out0.stderr
    );

    // 2. Host A persists `tickets` via 11-field `hogman.toml` with `http_identity = true` and
    //    `direct_only = false` (and ZERO CertGrant / ZERO shares.json!).
    let host_a_toml = format!(
        "version = 1\n\n[pens.disclab.listeners.tickets]\ntarget = \"{be_addr}\"\nallow = [\"{}\"]\nhttp_identity = true\ndirect_only = false\n",
        bob_pk.to_hex()
    );
    let pub_a =
        run_apply_toml_json(&host_a_dir, work.path(), "host-a.toml", &host_a_toml, false, true)
            .await;
    assert_eq!(pub_a["pens"][0]["published_seq"], 1);

    sync_pens(&[&bob_dir], "disclab").await;

    let share_list_json = cli(&bob_dir)
        .run_json(&["--json", "share", "list", "--pen", "disclab"])
        .await;
    assert_eq!(
        share_list_json["shares"].as_array().unwrap().len(),
        0,
        "RT-4: shares[] must remain strictly Web|Folder"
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

    let plain = cli(&bob_dir).run(&["share", "list", "--pen", "disclab"]).await;
    assert!(plain.success(), "share list plain failed: {}", plain.stderr);
    assert!(plain.stdout.contains("[STR] tickets"), "plain=\n{}", plain.stdout);
    assert!(
        !plain.stdout.contains("https://tickets"),
        "listener must NEVER emit https:// URL:\n{}",
        plain.stdout
    );

    let status_json = cli(&bob_dir)
        .run_json(&["--json", "status", "--pen", "disclab"])
        .await;
    assert_eq!(status_json["pens"][0]["stream_service_count"], 1);
    let alice_dev = &status_json["pens"][0]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["handle"] == "alice")
        .unwrap()["devices"][0];
    assert_eq!(alice_dev["share_count"], 0);
    assert_eq!(alice_dev["stream_service_count"], 1);

    // 3. 1 unique remote match: declarative `hogman.toml` + foreground `connect` TOFU pin!
    let dial_port_1 = pick_free_persistent_tcp_port();
    let bob_decl_toml = format!(
        "version = 1\n\n[pens.disclab.connects.tickets]\nservice = \"tickets\"\npeer = \"@alice/srv-a\"\nbind = \"{dial_port_1}\"\n"
    );
    let _ = run_apply_toml_json(&bob_dir, work.path(), "bob-decl-connect.toml", &bob_decl_toml, false, false).await;

    let connects_file =
        LocalConnectsFile::load_from_file(&default_connects_file_path(&bob_dir, &gid)).unwrap();
    assert_eq!(connects_file.connects.len(), 1);
    assert_eq!(connects_file.connects[0].peer_id.as_deref(), Some(host_a_pk.to_hex().as_str()));

    let (host_a_daemon, _) = start_daemon(&host_a_dir, None).await;
    let host_a_ep = host_a_daemon.pen_local_addr(&gid).await.unwrap();
    let (bob_daemon, _) =
        start_linked_peer(&bob_dir, None, gid, host_a_pk, &host_a_ep.direct_addrs).await;

    let mut auto_dial = cli_tokio_cmd(
        &bob_dir,
        &["--allow-insecure-http", "--json", "connect", "--pen", "disclab", "tickets"],
    )
    .stdin(Stdio::null())
    .spawn()
    .expect("spawn foreground connect without --peer");
    let mut auto_stdout = BufReader::new(auto_dial.stdout.take().unwrap()).lines();
    let mut auto_stderr = BufReader::new(auto_dial.stderr.take().unwrap()).lines();
    let bound_line = tokio::time::timeout(Duration::from_secs(10), auto_stdout.next_line())
        .await
        .expect("foreground connect stdout timeout")
        .expect("read stdout")
        .expect("stdout json line");
    let bound_json: serde_json::Value = serde_json::from_str(&bound_line).unwrap();
    assert_eq!(bound_json["relayed"], false);
    let mut stderr_lines = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Ok(Some(line)) = auto_stderr.next_line().await {
            let found = line.contains("Pinned 'tickets'") && line.contains("@alice/srv-a");
            stderr_lines.push(line);
            if found {
                break;
            }
        }
    })
    .await
    .expect("TOFU first-connect stderr notice timeout");
    let stderr_joined = stderr_lines.join("\n");
    assert!(
        stderr_joined.contains("Pinned 'tickets'") && stderr_joined.contains("@alice/srv-a"),
        "expected TOFU pin stderr notice, got:\n{stderr_joined}"
    );
    auto_dial.kill().await.unwrap();
    let _ = auto_dial.wait().await;

    bob_daemon.shutdown().await;
    host_a_daemon.shutdown().await;

    // 4. Host A stops advertising `tickets` and Host B starts -> TOFU anti-hijack MUST fail closed!
    let _ = run_apply_toml_json(
        &host_a_dir,
        work.path(),
        "host-a-empty.toml",
        "version = 1\n\n[pens.disclab]\n",
        true,
        false,
    )
    .await;
    let host_b_toml = format!(
        "version = 1\n\n[pens.disclab.listeners.tickets]\ntarget = \"{be_addr}\"\nallow = [\"{}\"]\n",
        bob_pk.to_hex()
    );
    let _ = run_apply_toml_json(&host_b_dir, work.path(), "host-b.toml", &host_b_toml, false, false).await;
    sync_pens(&[&bob_dir], "disclab").await;

    let hijack = cli(&bob_dir)
        .run(&["--allow-insecure-http", "connect", "--pen", "disclab", "tickets"])
        .await;
    assert!(
        !hijack.success()
            && hijack.stderr.contains("HOST CHANGED")
            && hijack.stderr.contains("hogman connect trust"),
        "TOFU host change MUST fail closed with HOST CHANGED + connect trust hint:\n{}",
        hijack.stderr
    );

    // Explicit `hogman connect trust tickets --peer <host_b> --yes` transfers the pin!
    let trust_out = cli(&bob_dir)
        .run_json(&[
            "--allow-insecure-http",
            "--json",
            "connect",
            "trust",
            "tickets",
            "--peer",
            &host_b_pk.to_hex(),
            "--pen",
            "disclab",
            "--yes",
        ])
        .await;
    assert_eq!(trust_out["peer_id"], host_b_pk.to_hex());
    assert_eq!(trust_out["previous_peer_id"], host_a_pk.to_hex());

    let dial_port_2 = pick_free_persistent_tcp_port();
    let bob_disambig_toml = format!(
        "version = 1\n\n[pens.disclab.connects.tickets-b]\nservice = \"tickets\"\npeer = \"@dave/srv-b\"\nbind = \"{dial_port_2}\"\n"
    );
    let _ = run_apply_toml_json(&bob_dir, work.path(), "bob-disambig.toml", &bob_disambig_toml, false, false).await;
    let connects_file_2 =
        LocalConnectsFile::load_from_file(&default_connects_file_path(&bob_dir, &gid)).unwrap();
    let tickets_b = connects_file_2
        .connects
        .iter()
        .find(|d| d.name == "tickets-b")
        .expect("tickets-b persisted");
    assert_eq!(tickets_b.peer_id.as_deref(), Some(host_b_pk.to_hex().as_str()));

    cancel_be.cancel();
    registry.shutdown().await;
}
