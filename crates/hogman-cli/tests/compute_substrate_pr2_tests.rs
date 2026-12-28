//! End-to-end integration tests for Core PR 2 (Programmatic Stream Dial Primitive —
//! `<state_dir>/api/dial.sock`, Compute Substrate v4 §4 & §7):
//! - Fail-closed `DeveloperApiConfig.{allowed_dial_services, allow_dial_relay}`, startup unlink
//!   of stale `api.sock` / `dial.sock` (strict owner-UID + socket-only, never following symlinks),
//!   `GET /v1/status` `dial_socket_available`, `hogman status --json` `api_socket_ready` /
//!   `dial_socket_ready`, `DialGuard` exclusion, and `DialStateChanged` hidden from `api.sock`.
//! - `Sec P1-2` slug-collision fail-closed (`409 Conflict` / `"conflict"` + omitted from
//!   `GET /v1/pens`) on BOTH `api.sock` and `dial.sock`, even when addressed by 64-hex `group_id`.
//! - Real pooled `ALPN_STREAM` dialing through `dial.sock`: server-first banner coalescing,
//!   raw echo, `--http-identity` header verification, `(peer_id, service, allow_relay)` pool
//!   isolation against `hostd`'s `ConnectionPolicyState`, uniform remote `denied` anti-oracle,
//!   self-dial / pre-ack pipelining / unknown-field rejection, and `timeout_ms` clamping/timeout.
//! - Mid-stream AND mid-connect peer demotion/revocation tearing down `dial.sock` immediately,
//!   plus `is_host` demotion/promotion emitting `directory_updated` on `/v1/events` even for
//!   unpublished workers with zero shares.

#![forbid(unsafe_code)]
#![cfg(unix)]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use hogman_cli::daemon::{
    API_DIAL_PRE_ACK_PIPELINING_MESSAGE, API_DIAL_UNIFORM_DENIED_MESSAGE, DaemonConfig,
    DaemonEvent, DaemonIpcRequest, DaemonRuntime, connect_stream_listen_via_daemon_ipc,
    default_api_dial_socket_path, default_api_socket_dir, default_api_socket_path,
    default_ipc_socket_path, developer_api_config_path,
};
use hogman_dag::{Ed25519PublicKey, GroupId};

use common::mock_registry::MockRegistry;

const TEST_APEX: &str = "p.pr2test.example";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut rnd = [0u8; 4];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("rng");
        let dir = std::env::temp_dir().join(format!("hm-{label}-{}", hex::encode(rnd)));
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

fn write_private_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

async fn unix_http_request(
    sock_path: &Path,
    method: Method,
    uri: &str,
    body: Bytes,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Bytes) {
    let stream = UnixStream::connect(sock_path)
        .await
        .unwrap_or_else(|e| panic!("connect {}: {e}", sock_path.display()));
    let io = TokioIo::new(stream);
    let (mut client, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("http1 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "localhost");
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(body)).unwrap();
    let resp = client.send_request(req).await.expect("send request");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    conn_task.abort();
    (status, bytes)
}

async fn dial_sock_raw_request(
    dial_sock: &Path,
    req_json: &serde_json::Value,
) -> (
    serde_json::Value,
    BufReader<tokio::net::unix::OwnedReadHalf>,
    tokio::net::unix::OwnedWriteHalf,
) {
    let stream = UnixStream::connect(dial_sock)
        .await
        .unwrap_or_else(|e| panic!("connect {}: {e}", dial_sock.display()));
    let (read_half, mut write_half) = stream.into_split();
    let wire = format!("{req_json}\n");
    write_half
        .write_all(wire.as_bytes())
        .await
        .expect("write dial req");
    write_half.flush().await.expect("flush dial req");
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
        .await
        .expect("timed out reading dial response")
        .expect("read dial response");
    assert!(
        line.ends_with('\n'),
        "expected newline-terminated JSON response, got {line:?}"
    );
    let resp: serde_json::Value = serde_json::from_str(line.trim_end())
        .unwrap_or_else(|e| panic!("invalid JSON response {line:?}: {e}"));
    (resp, reader, write_half)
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

async fn spawn_banner_echo_tcp_backend(
    banner: &'static [u8],
) -> (SocketAddr, CancellationToken) {
    let (listener, addr) = bind_non_denied_tcp_listener().await;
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
    (addr, cancel)
}

async fn spawn_http_identity_echo_backend() -> (SocketAddr, CancellationToken) {
    let (listener, addr) = bind_non_denied_tcp_listener().await;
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
                let head = String::from_utf8_lossy(&buf);
                let mut peer_hdr = String::new();
                let mut svc_hdr = String::new();
                for line in head.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("x-hogman-peer-id") {
                            peer_hdr = v.trim().to_owned();
                        } else if k.eq_ignore_ascii_case("x-hogman-service") {
                            svc_hdr = v.trim().to_owned();
                        }
                    }
                }
                let body = format!("peer={peer_hdr};service={svc_hdr}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, cancel)
}

#[tokio::test]
async fn pr2_startup_stale_socket_cleanup_config_gates_status_readiness_and_event_hiding() {
    hogman_net::ensure_crypto_provider();
    let reg = MockRegistry::start_with_relays(Vec::new()).await;
    let tmp = TempDirGuard::new("st");
    let state_dir = tmp.path().join("s");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let init = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "lab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "box",
            "--registry",
            &reg.url_str(),
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let api_dir = default_api_socket_dir(&state_dir);
    let api_sock = default_api_socket_path(&state_dir);
    let dial_sock = default_api_dial_socket_path(&state_dir);
    std::fs::create_dir_all(&api_dir).unwrap();
    std::fs::set_permissions(&api_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // 1. Seed stale owned Unix sockets for BOTH api.sock and dial.sock with NO developer_api.json.
    {
        let _l1 = UnixListener::bind(&api_sock).unwrap();
        std::fs::set_permissions(&api_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _l2 = UnixListener::bind(&dial_sock).unwrap();
        std::fs::set_permissions(&dial_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(api_sock.exists() && dial_sock.exists());

    let mut cfg = DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let daemon1 = DaemonRuntime::start(cfg.clone()).await.unwrap();
    assert!(!daemon1.is_api_server_running().await);
    assert!(!daemon1.is_api_dial_server_running().await);
    assert!(
        !api_sock.exists(),
        "stale api.sock MUST be unlinked on startup when developer_api.json is disabled"
    );
    assert!(
        !dial_sock.exists(),
        "stale dial.sock MUST be unlinked on startup when dial.sock is disabled"
    );

    let st1 = run_hogman_json(&state_dir, &["--json", "status"]).await;
    assert_eq!(st1["api_socket_ready"], false);
    assert_eq!(st1["dial_socket_ready"], false);
    daemon1.shutdown().await;

    // 1b. Verify startup unlink NEVER follows or removes a symlink at dial.sock!
    let victim = tmp.path().join("victim.txt");
    std::fs::write(&victim, b"precious").unwrap();
    std::os::unix::fs::symlink(&victim, &dial_sock).unwrap();
    let daemon1b = DaemonRuntime::start(cfg.clone()).await.unwrap();
    assert!(
        std::fs::symlink_metadata(&dial_sock)
            .unwrap()
            .file_type()
            .is_symlink(),
        "startup cleanup MUST NOT remove symlink at dial.sock"
    );
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");
    daemon1b.shutdown().await;
    std::fs::remove_file(&dial_sock).unwrap();

    // 2. Enable api.sock ONLY (empty allowed_dial_services) + stale dial.sock -> api.sock runs,
    //    stale dial.sock unlinked, GET /v1/status reports dial_socket_available=false,
    //    status --json reports api_socket_ready=true & dial_socket_ready=false.
    {
        let _l = UnixListener::bind(&dial_sock).unwrap();
        std::fs::set_permissions(&dial_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    write_private_file(
        &developer_api_config_path(&state_dir),
        br#"{"enabled": true, "allowed_pens": ["lab"]}"#,
    );
    let daemon2 = DaemonRuntime::start(cfg.clone()).await.unwrap();
    assert!(daemon2.is_api_server_running().await);
    assert!(!daemon2.is_api_dial_server_running().await);
    assert!(
        !dial_sock.exists(),
        "stale dial.sock MUST be unlinked when allowed_dial_services is empty"
    );
    let (status_code, status_bytes) =
        unix_http_request(&api_sock, Method::GET, "/v1/status", Bytes::new(), &[]).await;
    assert_eq!(status_code, StatusCode::OK);
    let status_val: serde_json::Value = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status_val["dial_socket_available"], false);

    let st2 = run_hogman_json(&state_dir, &["--json", "status"]).await;
    assert_eq!(st2["api_socket_ready"], true);
    assert_eq!(st2["dial_socket_ready"], false);
    daemon2.shutdown().await;

    // 3. Enable BOTH api.sock and dial.sock -> both run, 0700 dir / 0600 sockets,
    //    DialGuard forbids dial.sock, GET /v1/status reports dial_socket_available=true,
    //    status --json reports both ready, and DialStateChanged remains hidden from api.sock!
    write_private_file(
        &developer_api_config_path(&state_dir),
        br#"{"enabled": true, "allowed_pens": ["lab"], "allowed_dial_services": ["ollama"], "allow_dial_relay": false}"#,
    );
    let daemon3 = DaemonRuntime::start(cfg.clone()).await.unwrap();
    assert!(daemon3.is_api_server_running().await);
    assert!(daemon3.is_api_dial_server_running().await);
    assert_eq!(
        std::fs::symlink_metadata(&dial_sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(
        daemon3
            .dial_guard()
            .check_unix_socket_path(&dial_sock)
            .is_err(),
        "DialGuard MUST forbid <state_dir>/api/dial.sock"
    );

    let (status_code, status_bytes) =
        unix_http_request(&api_sock, Method::GET, "/v1/status", Bytes::new(), &[]).await;
    assert_eq!(status_code, StatusCode::OK);
    let status_val: serde_json::Value = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status_val["dial_socket_available"], true);

    let st3 = run_hogman_json(&state_dir, &["--json", "status"]).await;
    assert_eq!(st3["api_socket_ready"], true);
    assert_eq!(st3["dial_socket_ready"], true);

    // With allow_dial_relay=false, allow_relay=true MUST be rejected with forbidden.
    let dummy_peer = hogman_dag::Ed25519SecretKey::generate()
        .unwrap()
        .public_key();
    let (relay_forb, _, _) = dial_sock_raw_request(
        &dial_sock,
        &serde_json::json!({
            "pen": "lab",
            "peer_id": dummy_peer.to_hex(),
            "service": "ollama",
            "allow_relay": true
        }),
    )
    .await;
    assert_eq!(relay_forb["ok"], false);
    assert_eq!(relay_forb["code"], "forbidden");

    // Verify DialStateChanged is strictly hidden from api.sock /v1/events while ShoutReceived passes.
    let ev_stream = UnixStream::connect(&api_sock).await.unwrap();
    let io = TokioIo::new(ev_stream);
    let (mut ev_client, ev_conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    let ev_conn_task = tokio::spawn(async move {
        let _ = ev_conn.await;
    });
    let ev_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/events")
        .header(header::HOST, "localhost")
        .header(header::ACCEPT, "application/x-ndjson")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ev_resp = ev_client.send_request(ev_req).await.unwrap();
    assert_eq!(ev_resp.status(), StatusCode::OK);
    let mut ev_body = ev_resp.into_body();

    daemon3.event_bus().publish(DaemonEvent::DialStateChanged {
        pen: "lab".to_owned(),
        group_id: gid.to_hex(),
        name: "ollama".to_owned(),
        service: "ollama".to_owned(),
        peer_id: "11".repeat(32),
        state: "connected".to_owned(),
        reason: None,
    });
    daemon3.event_bus().publish(DaemonEvent::ShoutReceived {
        pen: "lab".to_owned(),
        group_id: gid.to_hex(),
        msg_id: "22".repeat(16),
        sender_peer_id: "33".repeat(32),
        received_at_unix: 1_750_000_000,
    });

    let frame = tokio::time::timeout(Duration::from_secs(3), ev_body.frame())
        .await
        .expect("expected visible event")
        .expect("stream open")
        .expect("frame ok");
    let line = String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap();
    let ev_val: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(
        ev_val["type"], "shout_received",
        "DialStateChanged MUST NEVER leak onto api.sock /v1/events: {ev_val}"
    );
    ev_conn_task.abort();

    daemon3.shutdown().await;
    assert!(!dial_sock.exists(), "dial.sock unlinked cleanly on shutdown");
    reg.shutdown().await;
}

#[tokio::test]
async fn pr2_sec_p1_2_slug_collision_fails_closed_on_both_api_and_dial_sock_even_by_group_id() {
    hogman_net::ensure_crypto_provider();
    let reg = MockRegistry::start_with_relays(Vec::new()).await;
    let tmp = TempDirGuard::new("sc");
    let state_dir = tmp.path().join("s");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let reg_url = reg.url_str();
    let init1 = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "dup-lab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "box1",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid1 = GroupId::from_hex(init1["group_id"].as_str().unwrap()).unwrap();

    // Create second active pen with the EXACT same slug "dup-lab".
    let init2 = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "dup-lab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "box2",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid2 = GroupId::from_hex(init2["group_id"].as_str().unwrap()).unwrap();
    assert_ne!(gid1, gid2);

    let dummy_peer = hogman_dag::Ed25519SecretKey::generate()
        .unwrap()
        .public_key();
    let api_sock = default_api_socket_path(&state_dir);
    let dial_sock = default_api_dial_socket_path(&state_dir);

    let mut cfg = DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    // Case A: slug-only allowlist `["dup-lab"]` -> BOTH pens MUST fail closed (omitted from
    // GET /v1/pens and 409 Conflict / "conflict" even when addressed by 64-hex group_id!).
    write_private_file(
        &developer_api_config_path(&state_dir),
        br#"{"enabled": true, "allowed_pens": ["dup-lab"], "allowed_dial_services": ["ollama"]}"#,
    );
    let daemon_a = DaemonRuntime::start(cfg.clone()).await.unwrap();
    assert!(daemon_a.is_api_server_running().await);
    assert!(daemon_a.is_api_dial_server_running().await);

    let (st, body) = unix_http_request(&api_sock, Method::GET, "/v1/pens", Bytes::new(), &[]).await;
    assert_eq!(st, StatusCode::OK);
    let pens_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        pens_val["pens"].as_array().unwrap().is_empty(),
        "GET /v1/pens MUST omit BOTH colliding slug-only pens: {pens_val}"
    );

    for target in ["dup-lab", &gid1.to_hex(), &gid2.to_hex()] {
        let (st, _) = unix_http_request(
            &api_sock,
            Method::GET,
            &format!("/v1/pens/{target}/members"),
            Bytes::new(),
            &[],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::CONFLICT,
            "api.sock MUST return 409 Conflict for slug-only colliding pen selector {target}"
        );

        let (resp, _, _) = dial_sock_raw_request(
            &dial_sock,
            &serde_json::json!({
                "pen": target,
                "peer_id": dummy_peer.to_hex(),
                "service": "ollama"
            }),
        )
        .await;
        assert_eq!(resp["ok"], false);
        assert_eq!(
            resp["code"], "conflict",
            "dial.sock MUST return code='conflict' for slug-only colliding pen selector {target}: {resp}"
        );
    }
    daemon_a.shutdown().await;

    // Case B: pin gid1 explicitly alongside slug `["dup-lab", gid1]` -> gid1 allowed by group_id,
    // gid2 still fails closed with 409 / "conflict"!
    let pinned_cfg = serde_json::json!({
        "enabled": true,
        "allowed_pens": ["dup-lab", gid1.to_hex()],
        "allowed_dial_services": ["ollama"]
    });
    write_private_file(
        &developer_api_config_path(&state_dir),
        &serde_json::to_vec(&pinned_cfg).unwrap(),
    );
    let daemon_b = DaemonRuntime::start(cfg).await.unwrap();

    let (st, body) = unix_http_request(&api_sock, Method::GET, "/v1/pens", Bytes::new(), &[]).await;
    assert_eq!(st, StatusCode::OK);
    let pens_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let listed = pens_val["pens"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "only pinned gid1 should appear: {pens_val}");
    assert_eq!(listed[0]["group_id"], gid1.to_hex());

    let (st1, _) = unix_http_request(
        &api_sock,
        Method::GET,
        &format!("/v1/pens/{}/members", gid1.to_hex()),
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let (st2, _) = unix_http_request(
        &api_sock,
        Method::GET,
        &format!("/v1/pens/{}/members", gid2.to_hex()),
        Bytes::new(),
        &[],
    )
    .await;
    assert_eq!(st2, StatusCode::CONFLICT);

    let (d1, _, _) = dial_sock_raw_request(
        &dial_sock,
        &serde_json::json!({
            "pen": gid1.to_hex(),
            "peer_id": dummy_peer.to_hex(),
            "service": "ollama"
        }),
    )
    .await;
    assert_eq!(
        d1["code"], "denied",
        "pinned gid1 passes pen auth and fails at peer check: {d1}"
    );
    let (d2, _, _) = dial_sock_raw_request(
        &dial_sock,
        &serde_json::json!({
            "pen": gid2.to_hex(),
            "peer_id": dummy_peer.to_hex(),
            "service": "ollama"
        }),
    )
    .await;
    assert_eq!(
        d2["code"], "conflict",
        "unpinned colliding gid2 MUST fail with conflict: {d2}"
    );

    daemon_b.shutdown().await;
    reg.shutdown().await;
}

#[tokio::test]
async fn pr2_e2e_dial_sock_pooled_streams_http_identity_banner_anti_oracle_and_pool_isolation() {
    hogman_net::ensure_crypto_provider();
    let tmp = TempDirGuard::new("ed");
    let host_dir = tmp.path().join("h");
    let cli_dir = tmp.path().join("c");
    let other_dir = tmp.path().join("o");
    for d in [&host_dir, &cli_dir, &other_dir] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let reg = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = reg.url_str();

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
        &host_dir, &cli_dir, "devlab", &reg_url, "bob", "router", false, false,
    )
    .await;
    let (eve_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &other_dir, "devlab", &reg_url, "eve", "other", true, false,
    )
    .await;
    for d in [&host_dir, &cli_dir, &other_dir] {
        let _ = run_hogman_json(
            d,
            &["--allow-insecure-http", "--json", "sync", "--pen", "devlab"],
        )
        .await;
    }

    // Start host daemon.
    let host_ipc = default_ipc_socket_path(&host_dir);
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.ipc_socket_path = Some(host_ipc.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let host_daemon = DaemonRuntime::start(host_cfg).await.unwrap();
    let host_pk = Ed25519PublicKey(host_daemon.pen_local_addr(&gid).await.unwrap().peer_id);

    // Start backends and register 4 distinct stream listeners on host:
    //  1. `echo-direct` (direct-only, banner + echo, allows bob)
    //  2. `http-svc` (`--http-identity`, direct-only, allows bob)
    //  3. `relay-svc` (`allow_relay=true`, echo, allows bob) — tests `(peer, service, allow_relay)` pool isolation!
    //  4. `private-svc` (direct-only, allows ONLY eve — tests uniform `denied` anti-oracle vs unknown service!)
    let (banner_addr, banner_cancel) =
        spawn_banner_echo_tcp_backend(b"SSH-2.0-HogmanBanner\r\n").await;
    let (http_addr, http_cancel) = spawn_http_identity_echo_backend().await;
    let (relay_addr, relay_cancel) = spawn_banner_echo_tcp_backend(b"").await;

    let _listen_echo = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "echo-direct".to_owned(),
            target_tcp: Some(banner_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![bob_pk.to_hex()],
            allow_sensitive_port: true,
            allow_relay: false,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: 64 * 1024 * 1024,
            max_concurrent_streams: 32,
            max_streams_per_peer: 16,
            upstream_response_header_timeout_secs: 30,
            log_requests: false,
        },
    )
    .await
    .expect("listen echo-direct");

    let _listen_http = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "http-svc".to_owned(),
            target_tcp: Some(http_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![bob_pk.to_hex()],
            allow_sensitive_port: true,
            allow_relay: false,
            http_identity: true,
            allow_loopback_identity_headers: true,
            max_body_bytes: 64 * 1024 * 1024,
            max_concurrent_streams: 32,
            max_streams_per_peer: 16,
            upstream_response_header_timeout_secs: 30,
            log_requests: false,
        },
    )
    .await
    .expect("listen http-svc");

    let _listen_relay = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "relay-svc".to_owned(),
            target_tcp: Some(relay_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![bob_pk.to_hex()],
            allow_sensitive_port: true,
            allow_relay: true,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: 64 * 1024 * 1024,
            max_concurrent_streams: 32,
            max_streams_per_peer: 16,
            upstream_response_header_timeout_secs: 30,
            log_requests: false,
        },
    )
    .await
    .expect("listen relay-svc");

    let _listen_private = connect_stream_listen_via_daemon_ipc(
        &host_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "private-svc".to_owned(),
            target_tcp: Some(relay_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![eve_pk.to_hex()],
            allow_sensitive_port: true,
            allow_relay: false,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: 64 * 1024 * 1024,
            max_concurrent_streams: 32,
            max_streams_per_peer: 16,
            upstream_response_header_timeout_secs: 30,
            log_requests: false,
        },
    )
    .await
    .expect("listen private-svc");

    // Start Bob's client daemon with dial.sock enabled (allow_dial_relay=true for pool isolation test).
    write_private_file(
        &developer_api_config_path(&cli_dir),
        br#"{
            "enabled": true,
            "allowed_pens": ["devlab"],
            "allowed_dial_services": ["echo-direct", "http-svc", "relay-svc", "private-svc", "unknown-svc"],
            "allow_dial_relay": true
        }"#,
    );
    let mut cli_cfg = DaemonConfig::new(cli_dir.clone());
    cli_cfg.allow_insecure_http = true;
    cli_cfg.allow_relay_disabled = true;
    cli_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let cli_daemon = DaemonRuntime::start(cli_cfg).await.unwrap();
    cli_daemon
        .set_host_direct_addrs(gid, host_pk, host_daemon.pen_bound_sockets(&gid).await.unwrap())
        .await;
    // Also point eve_pk (offline host) to a dead unroutable local address for timeout test.
    cli_daemon
        .set_host_direct_addrs(gid, eve_pk, vec!["127.0.0.1:1".parse().unwrap()])
        .await;

    let dial_sock = default_api_dial_socket_path(&cli_dir);
    assert!(cli_daemon.is_api_dial_server_running().await);

    // 1. Server-first banner coalescing + raw echo + pooled second stream!
    for round in 1..=2 {
        let (resp, mut reader, mut writer) = dial_sock_raw_request(
            &dial_sock,
            &serde_json::json!({
                "pen": "devlab",
                "peer_id": host_pk.to_hex(),
                "service": "echo-direct"
            }),
        )
        .await;
        assert_eq!(resp["ok"], true, "round {round} dial failed: {resp}");
        assert_eq!(resp["pen"], "devlab");
        assert_eq!(resp["group_id"], gid.to_hex());
        assert_eq!(resp["peer_id"], host_pk.to_hex());
        assert_eq!(resp["service"], "echo-direct");
        assert_eq!(resp["relayed"], false);

        // Read immediate server-first banner (even if coalesced behind the JSON ack line!).
        let mut banner_line = String::new();
        tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut banner_line))
            .await
            .expect("banner timeout")
            .expect("read banner");
        assert_eq!(banner_line, "SSH-2.0-HogmanBanner\r\n");

        let msg = format!("hello-round-{round}");
        writer.write_all(msg.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
        writer.shutdown().await.unwrap();

        let mut echoed = Vec::new();
        reader.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, msg.as_bytes());
    }

    // 2. `--http-identity` end-to-end: spoofed X-Hogman-Peer-Id stripped & Bob's real peer_id injected!
    {
        let (resp, mut reader, mut writer) = dial_sock_raw_request(
            &dial_sock,
            &serde_json::json!({
                "pen": gid.to_hex(),
                "peer_id": host_pk.to_hex(),
                "service": "http-svc"
            }),
        )
        .await;
        assert_eq!(resp["ok"], true, "http-svc dial failed: {resp}");
        writer
            .write_all(
                b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\nX-Hogman-Peer-Id: 0000000000000000000000000000000000000000000000000000000000000000\r\n\r\n",
            )
            .await
            .unwrap();
        writer.flush().await.unwrap();
        let mut raw_http = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), reader.read_to_end(&mut raw_http))
            .await
            .expect("http resp timeout")
            .expect("read http resp");
        let text = String::from_utf8_lossy(&raw_http);
        assert!(
            text.contains(&format!("peer={};service=http-svc", bob_pk.to_hex())),
            "expected verified X-Hogman-Peer-Id & X-Hogman-Service in response:\n{text}"
        );
    }

    // 3. `(peer_id, service, allow_relay)` pool isolation (`Sec P0-2`):
    //    `relay-svc` (`allow_relay: true`) and `echo-direct` (`allow_relay: false`) on the SAME
    //    host MUST use distinct pooled connections so hostd's ConnectionPolicyState never rejects
    //    either service!
    {
        let (r_relay, mut reader, mut writer) = dial_sock_raw_request(
            &dial_sock,
            &serde_json::json!({
                "pen": "devlab",
                "peer_id": host_pk.to_hex(),
                "service": "relay-svc",
                "allow_relay": true
            }),
        )
        .await;
        assert_eq!(r_relay["ok"], true, "relay-svc dial failed: {r_relay}");
        writer.write_all(b"isolated-relay").await.unwrap();
        writer.shutdown().await.unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"isolated-relay");

        // Immediately dial `echo-direct` (`allow_relay: false`) on the same host — MUST still succeed!
        let (r_direct, mut reader2, mut writer2) = dial_sock_raw_request(
            &dial_sock,
            &serde_json::json!({
                "pen": "devlab",
                "peer_id": host_pk.to_hex(),
                "service": "echo-direct",
                "allow_relay": false
            }),
        )
        .await;
        assert_eq!(
            r_direct["ok"], true,
            "echo-direct MUST NOT be poisoned by relay-svc on same host: {r_direct}"
        );
        let mut b = String::new();
        reader2.read_line(&mut b).await.unwrap();
        assert_eq!(b, "SSH-2.0-HogmanBanner\r\n");
        writer2.write_all(b"still-direct").await.unwrap();
        writer2.shutdown().await.unwrap();
        let mut out2 = Vec::new();
        reader2.read_to_end(&mut out2).await.unwrap();
        assert_eq!(out2, b"still-direct");
    }

    // 4. Uniform `denied` anti-oracle: unknown service vs unauthorized peer MUST return the exact
    //    same code and message!
    let (resp_unknown, _, _) = dial_sock_raw_request(
        &dial_sock,
        &serde_json::json!({
            "pen": "devlab",
            "peer_id": host_pk.to_hex(),
            "service": "unknown-svc"
        }),
    )
    .await;
    let (resp_private, _, _) = dial_sock_raw_request(
        &dial_sock,
        &serde_json::json!({
            "pen": "devlab",
            "peer_id": host_pk.to_hex(),
            "service": "private-svc"
        }),
    )
    .await;
    assert_eq!(resp_unknown, resp_private, "anti-oracle mismatch");
    assert_eq!(resp_unknown["ok"], false);
    assert_eq!(resp_unknown["code"], "denied");
    assert_eq!(resp_unknown["error"], API_DIAL_UNIFORM_DENIED_MESSAGE);

    // 5. Self-dial rejected fail-closed.
    let (resp_self, _, _) = dial_sock_raw_request(
        &dial_sock,
        &serde_json::json!({
            "pen": "devlab",
            "peer_id": bob_pk.to_hex(),
            "service": "echo-direct"
        }),
    )
    .await;
    assert_eq!(resp_self["ok"], false);
    assert_eq!(resp_self["code"], "bad_request");

    // 6. Unlisted service rejected with forbidden.
    let (resp_forb, _, _) = dial_sock_raw_request(
        &dial_sock,
        &serde_json::json!({
            "pen": "devlab",
            "peer_id": host_pk.to_hex(),
            "service": "not-in-allowlist"
        }),
    )
    .await;
    assert_eq!(resp_forb["ok"], false);
    assert_eq!(resp_forb["code"], "forbidden");

    // 7. Pre-ack pipelining rejected deterministically.
    {
        let mut stream = UnixStream::connect(&dial_sock).await.unwrap();
        let req = serde_json::json!({
            "pen": "devlab",
            "peer_id": host_pk.to_hex(),
            "service": "echo-direct"
        });
        let piped = format!("{req}\nEARLY_PAYLOAD");
        stream.write_all(piped.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let resp: serde_json::Value =
            serde_json::from_str(std::str::from_utf8(&buf).unwrap().trim()).unwrap();
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["code"], "bad_request");
        assert_eq!(resp["error"], API_DIAL_PRE_ACK_PIPELINING_MESSAGE);
    }

    // 8. `timeout_ms` clamping & prompt timeout against unreachable active host (`eve_pk`).
    {
        let started = std::time::Instant::now();
        let (resp_to, _, _) = dial_sock_raw_request(
            &dial_sock,
            &serde_json::json!({
                "pen": "devlab",
                "peer_id": eve_pk.to_hex(),
                "service": "echo-direct",
                "timeout_ms": 100
            }),
        )
        .await;
        let elapsed = started.elapsed();
        assert_eq!(resp_to["ok"], false);
        assert_eq!(
            resp_to["code"], "timeout",
            "expected clamped 500ms timeout, got: {resp_to}"
        );
        assert!(
            elapsed >= Duration::from_millis(450) && elapsed < Duration::from_secs(3),
            "clamped 500ms timeout took unexpected duration: {elapsed:?}"
        );
    }

    banner_cancel.cancel();
    http_cancel.cancel();
    relay_cancel.cancel();
    cli_daemon.shutdown().await;
    host_daemon.shutdown().await;
    reg.shutdown().await;
}

#[tokio::test]
async fn pr2_e2e_mid_stream_and_mid_connect_revocation_teardown_and_is_host_event() {
    hogman_net::ensure_crypto_provider();
    let tmp = TempDirGuard::new("rv");
    let owner_dir = tmp.path().join("a");
    let worker_dir = tmp.path().join("w1");
    let worker2_dir = tmp.path().join("w2");
    let router_dir = tmp.path().join("r");
    for d in [&owner_dir, &worker_dir, &worker2_dir, &router_dir] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let reg = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = reg.url_str();

    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "gpulab",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "admin",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    // Enroll two server workers (ZERO published shares!) and one router client.
    let (worker_pk, _) = common::enroll_direct_for_e2e(
        &owner_dir, &worker_dir, "gpulab", &reg_url, "gpu", "node1", true, false,
    )
    .await;
    let (worker2_pk, _) = common::enroll_direct_for_e2e(
        &owner_dir, &worker2_dir, "gpulab", &reg_url, "gpu", "node2", true, false,
    )
    .await;
    let (router_pk, _) = common::enroll_direct_for_e2e(
        &owner_dir, &router_dir, "gpulab", &reg_url, "router", "ctrl", false, false,
    )
    .await;
    for d in [&owner_dir, &worker_dir, &worker2_dir, &router_dir] {
        let _ = run_hogman_json(
            d,
            &["--allow-insecure-http", "--json", "sync", "--pen", "gpulab"],
        )
        .await;
    }

    // Start worker1 daemon and expose `ollama` echo service.
    let worker_ipc = default_ipc_socket_path(&worker_dir);
    let mut worker_cfg = DaemonConfig::new(worker_dir.clone());
    worker_cfg.ipc_socket_path = Some(worker_ipc.clone());
    worker_cfg.allow_insecure_http = true;
    worker_cfg.allow_relay_disabled = true;
    worker_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let worker_daemon = DaemonRuntime::start(worker_cfg).await.unwrap();

    let (echo_addr, echo_cancel) = spawn_banner_echo_tcp_backend(b"").await;
    let _listen = connect_stream_listen_via_daemon_ipc(
        &worker_ipc,
        &DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "ollama".to_owned(),
            target_tcp: Some(echo_addr),
            target_unix: None,
            allowed_peer_ids_hex: vec![router_pk.to_hex()],
            allow_sensitive_port: true,
            allow_relay: false,
            http_identity: false,
            allow_loopback_identity_headers: false,
            max_body_bytes: 64 * 1024 * 1024,
            max_concurrent_streams: 32,
            max_streams_per_peer: 16,
            upstream_response_header_timeout_secs: 30,
            log_requests: false,
        },
    )
    .await
    .expect("worker listen ollama");

    // Start router daemon with BOTH api.sock and dial.sock enabled.
    write_private_file(
        &developer_api_config_path(&router_dir),
        br#"{"enabled": true, "allowed_pens": ["gpulab"], "allowed_dial_services": ["ollama"]}"#,
    );
    let mut router_cfg = DaemonConfig::new(router_dir.clone());
    router_cfg.allow_insecure_http = true;
    router_cfg.allow_relay_disabled = true;
    router_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let router_daemon = DaemonRuntime::start(router_cfg).await.unwrap();
    router_daemon
        .set_host_direct_addrs(
            gid,
            worker_pk,
            worker_daemon.pen_bound_sockets(&gid).await.unwrap(),
        )
        .await;
    // Point worker2_pk to an unroutable local port so in-flight connect stays pending until revoked!
    router_daemon
        .set_host_direct_addrs(gid, worker2_pk, vec!["127.0.0.1:1".parse().unwrap()])
        .await;

    let api_sock = default_api_socket_path(&router_dir);
    let dial_sock = default_api_dial_socket_path(&router_dir);

    // Subscribe to router's `/v1/events` (NDJSON) BEFORE demoting worker1!
    let ev_stream = UnixStream::connect(&api_sock).await.unwrap();
    let io = TokioIo::new(ev_stream);
    let (mut ev_client, ev_conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    let ev_conn_task = tokio::spawn(async move {
        let _ = ev_conn.await;
    });
    let ev_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/events?pen=gpulab")
        .header(header::HOST, "localhost")
        .header(header::ACCEPT, "application/x-ndjson")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ev_resp = ev_client.send_request(ev_req).await.unwrap();
    assert_eq!(ev_resp.status(), StatusCode::OK);
    let mut ev_body = ev_resp.into_body();

    // 1. Open active dial.sock stream to worker1 and verify live traffic flows.
    let (resp, mut reader, mut writer) = dial_sock_raw_request(
        &dial_sock,
        &serde_json::json!({
            "pen": "gpulab",
            "peer_id": worker_pk.to_hex(),
            "service": "ollama"
        }),
    )
    .await;
    assert_eq!(resp["ok"], true, "initial dial to worker1 failed: {resp}");
    writer.write_all(b"alive").await.unwrap();
    writer.flush().await.unwrap();
    let mut alive_buf = [0u8; 5];
    reader.read_exact(&mut alive_buf).await.unwrap();
    assert_eq!(&alive_buf, b"alive");

    // 2. Owner demotes worker1 (`hogman server disable`, ZERO published shares, unchanged dir_seq).
    let (ok, stdout, stderr) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "server",
            "disable",
            "gpu",
            "node1",
            "--pen",
            "gpulab",
        ],
    )
    .await;
    assert!(ok, "server disable failed:\n{stdout}\n{stderr}");

    // Trigger sync on router so routes + PenEventSnapshot update.
    router_daemon.trigger_sync("gpulab").await.unwrap();

    // 2a. Active mid-stream dial.sock stream MUST terminate immediately!
    let mut eof_buf = [0u8; 16];
    let read_after_demote =
        tokio::time::timeout(Duration::from_secs(3), reader.read(&mut eof_buf))
            .await
            .expect("active dial.sock stream MUST tear down immediately on host demotion");
    assert!(
        matches!(read_after_demote, Ok(0) | Err(_)),
        "expected EOF/reset after demotion, got {read_after_demote:?}"
    );

    // 2b. Subsequent dial.sock request to demoted worker1 MUST fail closed with `denied`.
    let (resp_after, _, _) = dial_sock_raw_request(
        &dial_sock,
        &serde_json::json!({
            "pen": "gpulab",
            "peer_id": worker_pk.to_hex(),
            "service": "ollama"
        }),
    )
    .await;
    assert_eq!(resp_after["ok"], false);
    assert_eq!(resp_after["code"], "denied");

    // 2c. `/v1/events` MUST have emitted `directory_updated` even for an unpublished worker!
    let ev_frame = tokio::time::timeout(Duration::from_secs(3), ev_body.frame())
        .await
        .expect("is_host demotion MUST emit directory_updated event")
        .expect("stream open")
        .expect("frame ok");
    let ev_text = String::from_utf8(ev_frame.into_data().unwrap().to_vec()).unwrap();
    let ev_json: serde_json::Value = serde_json::from_str(ev_text.trim()).unwrap();
    assert_eq!(
        ev_json["type"], "directory_updated",
        "expected directory_updated on is_host demotion: {ev_json}"
    );

    // 3. Mid-connect revocation teardown (`Sec P0-3`):
    //    Start a `dial.sock` connect to non-listening `worker2` with `timeout_ms: 10000`,
    //    then kick/disable `worker2` 150ms later -> in-flight connect MUST abort with `denied`
    //    well before the 10-second timeout!
    let dial_sock_bg = dial_sock.clone();
    let worker2_hex = worker2_pk.to_hex();
    let in_flight_started = std::time::Instant::now();
    let dial_task = tokio::spawn(async move {
        let (r, _, _) = dial_sock_raw_request(
            &dial_sock_bg,
            &serde_json::json!({
                "pen": "gpulab",
                "peer_id": worker2_hex,
                "service": "ollama",
                "timeout_ms": 10000
            }),
        )
        .await;
        r
    });

    tokio::time::sleep(Duration::from_millis(150)).await;
    let (ok2, out2, err2) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "server",
            "disable",
            "gpu",
            "node2",
            "--pen",
            "gpulab",
        ],
    )
    .await;
    assert!(ok2, "server disable worker2 failed:\n{out2}\n{err2}");
    router_daemon.trigger_sync("gpulab").await.unwrap();

    let mid_connect_resp = tokio::time::timeout(Duration::from_secs(3), dial_task)
        .await
        .expect("mid-connect revocation MUST abort in-flight dial well before 10s timeout")
        .expect("dial task joined");
    let elapsed = in_flight_started.elapsed();
    assert_eq!(mid_connect_resp["ok"], false);
    assert_eq!(
        mid_connect_resp["code"], "denied",
        "mid-connect demotion MUST return denied: {mid_connect_resp}"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "mid-connect revocation should abort promptly, took {elapsed:?}"
    );

    ev_conn_task.abort();
    echo_cancel.cancel();
    router_daemon.shutdown().await;
    worker_daemon.shutdown().await;
    reg.shutdown().await;
}
