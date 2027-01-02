//! Real subprocess end-to-end tests for `RUN-038b`:
//! `hogman connect --stdio` detached `stdin` + bounded Tokio runtime shutdown.
//!
//! Spawns the real compiled `hogman` binary against a minimal local `ClientStore` fixture and an
//! owner-authenticated mock daemon IPC endpoint (`<state_dir>/ipc.sock` on Unix;
//! `\\.\pipe\hogman-ipc-<32-hex>` with `win_stdio_v1` framing on Windows):
//! 1. Remote backend closes -> daemon IPC closes while parent keeps `child.stdin` open and never
//!    writes a byte -> `hogman` exits with status `0` within `< 1 s`, flushes exact stdout banner
//!    and stderr target line.
//! 2. (`#[cfg(unix)]`) `SIGTERM` arrives mid-stream while both `child.stdin` AND `ipc.sock` stay
//!    open -> `hogman` catches `SIGTERM`, unwinds `splice`, flushes, and exits cleanly within
//!    `< 1 s`.
//! 3. Large 128 KiB piped upload through `DetachedStdin` backpressure channel round-trips
//!    byte-for-byte over real subprocess stdio + IPC (raw Unix / `win_stdio_v1` Windows).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use hogman_cli::daemon::{
    DaemonIpcOk, DaemonIpcRequest, DaemonIpcResponse, default_ipc_socket_path,
};
use hogman_cli::state::{ClientStore, PenClientRecord};
use hogman_dag::{
    AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, HostShareEntry, HostShareKind, HybridKemKeyPair,
    LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg,
    compute_key_commit, encrypt_directory, sign_device_pop, sign_genesis_freshness_attestation,
    wrap_gmk,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

const TEST_PEN_SLUG: &str = "streampen";
const TEST_SERVICE_SLUG: &str = "box-ssh";

/// Resolves the compiled `hogman` binary, honoring a runtime `CARGO_BIN_EXE_hogman` override so
/// cross-compiled test executables copied to a Windows test VM can locate the staged `hogman.exe`.
fn hogman_bin() -> PathBuf {
    if let Some(override_path) = std::env::var_os("CARGO_BIN_EXE_hogman")
        && !override_path.is_empty()
    {
        return PathBuf::from(override_path);
    }
    PathBuf::from(env!("CARGO_BIN_EXE_hogman"))
}

/// Warms up the compiled `hogman` binary once before timed assertions so first-exec OS code
/// signature / antivirus inspection does not skew sub-second exit latency checks (`I-161`).
fn warm_up_hogman_bin() -> PathBuf {
    static WARMED: OnceLock<PathBuf> = OnceLock::new();
    WARMED
        .get_or_init(|| {
            let bin = hogman_bin();
            let out = std::process::Command::new(&bin)
                .arg("--version")
                .stdin(Stdio::null())
                .output()
                .unwrap_or_else(|err| {
                    panic!("failed warming up hogman binary '{}': {err}", bin.display())
                });
            assert!(
                out.status.success(),
                "hogman --version warm-up failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            bin
        })
        .clone()
}

struct TempStateDir {
    path: PathBuf,
}

impl TempStateDir {
    fn new(label: &str) -> Self {
        let mut rnd = [0u8; 4];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("random bytes");
        // Keep path short so `<dir>/ipc.sock` stays well under macOS 104-byte SUN_LEN.
        let path = std::env::temp_dir().join(format!("hm38-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create temp state dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 state dir");
        }
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempStateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Seeds a minimal valid local `ClientStore` with a signed 2-device pen (`@alice/ssh-host`
/// advertising raw TCP listener `box-ssh`, and local client device `@bob/laptop`).
fn seed_stdio_connect_fixture(state_dir: &Path) {
    let sk_owner = Ed25519SecretKey::generate().expect("owner key");
    let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .expect("recovery bundle");
    let gmk = Gmk::generate().expect("gmk");
    let now = hogman_cli::ops::unix_now_secs();

    let host_sk = Ed25519SecretKey::generate().expect("host key");
    let host_kem = HybridKemKeyPair::generate().expect("host kem");
    let host_ek = host_kem.public_key().expect("host ek");

    let client_sk = Ed25519SecretKey::generate().expect("client key");
    let client_kem = HybridKemKeyPair::generate().expect("client kem");
    let client_ek = client_kem.public_key().expect("client ek");

    let mut dir = DirectorySnapshot {
        pen_name: "Stream Pen".to_owned(),
        pen_slug: TEST_PEN_SLUG.to_owned(),
        ..Default::default()
    };
    dir.members.insert(
        host_sk.public_key(),
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "ssh-host".to_owned(),
            member_id: None,
        },
    );
    dir.members.insert(
        client_sk.public_key(),
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "laptop".to_owned(),
            member_id: None,
        },
    );

    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: sk_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rb.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rb.ek_recovery.clone(),
            enc_dk_recovery: rb.enc_dk_recovery.clone(),
            initial_device_pubkey: host_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek.clone(),
            initial_device_pop: sign_device_pop(&host_sk, &gid, &host_ek).expect("host pop"),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(
                &gmk,
                &host_ek,
                &gid,
                1,
                1,
                &host_sk.public_key(),
            )
            .expect("host wrap"),
            recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                .expect("recovery wrap"),
            key_commit: compute_key_commit(&gid, 1, 1, &gmk),
            directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
                .expect("encrypt genesis dir"),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: sign_genesis_freshness_attestation(
                &rb.sk_recovery,
                gid,
                now - 10,
            )
            .expect("freshness"),
            owner_ek_hash: None,
        })),
    }
    .sign(&sk_owner)
    .expect("sign genesis");

    let mut state = AuthorityState::from_genesis(genesis).expect("state from genesis");

    let add_client = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 2,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: client_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: client_ek.clone(),
            device_pop: sign_device_pop(&client_sk, &gid, &client_ek).expect("client pop"),
            is_host: false,
            device_wrap: wrap_gmk(&gmk, &client_ek, &gid, 1, 1, &client_sk.public_key())
                .expect("client wrap"),
        })),
    }
    .sign(&sk_owner)
    .expect("sign add client");
    state
        .apply_entry(add_client, None)
        .expect("apply add client");

    let mut rec = PenClientRecord::new_active(
        state.group_id(),
        state.genesis_hash(),
        TEST_PEN_SLUG.to_owned(),
        "pens.example".to_owned(),
        client_sk.public_key(),
        state.pk_owner(),
        state.pk_recovery(),
        state.owner_epoch(),
        state.recovery_epoch(),
        state.gmk_epoch(),
        state.head_seq(),
        state.head_hash(),
        url::Url::parse("https://registry.example").expect("registry url"),
        vec![],
        Some(dir),
    );
    rec.host_shares_pins
        .insert(host_sk.public_key(), (state.gmk_epoch(), 1));
    rec.cached_host_shares.insert(
        host_sk.public_key(),
        vec![HostShareEntry {
            slug: TEST_SERVICE_SLUG.to_owned(),
            kind: HostShareKind::Stream,
            display_name: None,
            stream_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        }],
    );

    let mut store = ClientStore::open(state_dir.to_path_buf()).expect("open client store");
    store.upsert_pen(rec).expect("upsert pen");
    store
        .save_pen_authority_log(&state)
        .expect("save authority log");
}

#[cfg(unix)]
struct MockIpcListener {
    listener: tokio::net::UnixListener,
}

#[cfg(windows)]
struct MockIpcListener {
    listener: hogman_win_proc::WindowsNamedPipeListener,
}

#[cfg(unix)]
type MockIpcStream = tokio::net::UnixStream;

#[cfg(windows)]
type MockIpcStream = hogman_win_proc::AuthenticatedNamedPipeServer;

impl MockIpcListener {
    fn bind(state_dir: &Path) -> Self {
        let ipc_path = default_ipc_socket_path(state_dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::remove_file(&ipc_path);
            let listener =
                tokio::net::UnixListener::bind(&ipc_path).expect("bind mock Unix ipc.sock");
            std::fs::set_permissions(&ipc_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600 mock ipc.sock");
            Self { listener }
        }
        #[cfg(windows)]
        {
            let pipe_name = ipc_path.to_str().expect("UTF-8 Windows IPC pipe name");
            let listener = hogman_win_proc::WindowsNamedPipeListener::bind(pipe_name)
                .expect("bind mock Windows IPC named pipe");
            Self { listener }
        }
    }

    /// Accepts connections, ignoring zero-byte liveness probes (e.g. Windows
    /// `probe_windows_pipe_security`), until a `DaemonIpcRequest::StreamDial` stdio request
    /// arrives; replies with the tagged JSON ack and returns the upgraded stream.
    async fn accept_stdio_stream_dial(&mut self) -> MockIpcStream {
        loop {
            #[cfg(unix)]
            let stream = self
                .listener
                .accept()
                .await
                .expect("accept mock Unix IPC")
                .0;
            #[cfg(windows)]
            let stream = self
                .listener
                .accept()
                .await
                .expect("accept mock Windows IPC");

            let mut reader = BufReader::new(stream);
            let mut req_line = String::new();
            let n = match reader.read_line(&mut req_line).await {
                Ok(n) => n,
                Err(_) => continue,
            };
            if n == 0 {
                continue;
            }
            let req: DaemonIpcRequest =
                serde_json::from_str(req_line.trim()).expect("parse DaemonIpcRequest");
            match req {
                DaemonIpcRequest::StreamDial {
                    service,
                    bind_tcp,
                    bind_unix,
                    ..
                } => {
                    assert_eq!(service, TEST_SERVICE_SLUG);
                    assert!(bind_tcp.is_none(), "expected stdio bind_tcp=None");
                    assert!(bind_unix.is_none(), "expected stdio bind_unix=None");
                }
                other => panic!("unexpected IPC request: {other:?}"),
            }

            let mut stream = reader.into_inner();
            let mut ack = serde_json::to_vec(&DaemonIpcResponse::ok(DaemonIpcOk::StreamDial {
                local_tcp_addr: None,
                local_udp_addr: None,
                local_unix_path: None,
                relayed: false,
            }))
            .expect("serialize StreamDial ack");
            ack.push(b'\n');
            stream.write_all(&ack).await.expect("write StreamDial ack");
            stream.flush().await.expect("flush StreamDial ack");
            return stream;
        }
    }
}

/// Writes an outbound stream data chunk using raw bytes on Unix and `win_stdio_v1` `DATA` framing
/// on Windows, without closing the stream yet.
async fn write_remote_data(stream: &mut MockIpcStream, payload: &[u8]) {
    #[cfg(unix)]
    {
        stream.write_all(payload).await.expect("write Unix payload");
        stream.flush().await.expect("flush Unix payload");
    }
    #[cfg(windows)]
    {
        hogman_desktop_platform::win_pipe_frame::write_data_frame(stream, payload)
            .await
            .expect("write win_stdio_v1 DATA frame");
        stream.flush().await.expect("flush Windows pipe DATA frame");
    }
}

/// Writes an outbound remote EOF frame on Windows (`win_stdio_v1` `WRITE_EOF`) and flushes;
/// on Unix closing/dropping the socket delivers EOF.
async fn write_remote_eof(stream: &mut MockIpcStream) {
    #[cfg(unix)]
    {
        let _ = stream;
    }
    #[cfg(windows)]
    {
        hogman_desktop_platform::win_pipe_frame::write_eof_frame(stream)
            .await
            .expect("write win_stdio_v1 WRITE_EOF frame");
        stream.flush().await.expect("flush Windows pipe WRITE_EOF");
    }
}

/// Writes an outbound stream payload + remote EOF using raw bytes on Unix and `win_stdio_v1`
/// frames on Windows.
async fn write_remote_payload_and_eof(stream: &mut MockIpcStream, payload: &[u8]) {
    write_remote_data(stream, payload).await;
    write_remote_eof(stream).await;
}

/// Case 1 (Unix `ipc.sock` AND Windows `win_stdio_v1` Named Pipe):
/// Remote server sends a banner while `hogman` is actively inside `splice` (so `stdin` reader is
/// blocked in `read(0)`), then closes -> daemon closes IPC -> `hogman connect --stdio` MUST exit
/// with code 0 in `< 1 s` even while the parent holds `child.stdin` OPEN and never writes a byte.
#[tokio::test]
async fn run038b_connect_stdio_exits_promptly_on_remote_close_while_stdin_stays_open() {
    let bin = warm_up_hogman_bin();
    let state_dir = TempStateDir::new("eof");
    seed_stdio_connect_fixture(state_dir.path());

    let mut mock_ipc = MockIpcListener::bind(state_dir.path());
    let (close_now_tx, close_now_rx) = tokio::sync::oneshot::channel::<()>();
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<Instant>();

    let server_task = tokio::spawn(async move {
        let mut stream = mock_ipc.accept_stdio_stream_dial().await;
        // Send banner first and hold the IPC open until the parent observes the banner on stdout
        // (proving `hogman` is actively inside `session.splice` with stdin read in flight!).
        write_remote_data(&mut stream, b"SSH-REJECT-BANNER\n").await;
        if close_now_rx.await.is_ok() {
            write_remote_eof(&mut stream).await;
            // Close the IPC socket/pipe immediately, mirroring hostd STOP_SENDING(0) full teardown.
            drop(stream);
            let _ = closed_tx.send(Instant::now());
        }
    });

    let spawn_started = Instant::now();
    let mut child = Command::new(&bin)
        .arg("--state-dir")
        .arg(state_dir.path())
        .arg("connect")
        .arg("--pen")
        .arg(TEST_PEN_SLUG)
        .arg("--stdio")
        .arg(TEST_SERVICE_SLUG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn hogman connect --stdio");

    // CRITICAL: Keep `child.stdin` OPEN for the entire lifetime of the child and NEVER write!
    let held_stdin = child.stdin.take().expect("piped stdin");
    let mut child_stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut child_stderr = child.stderr.take().expect("piped stderr");

    let stderr_task = tokio::spawn(async move {
        let mut err = Vec::new();
        child_stderr.read_to_end(&mut err).await.expect("read stderr");
        err
    });

    // Wait for `"SSH-REJECT-BANNER\n"` on stdout so we know `hogman` entered `session.splice`
    // and polled both halves (`sock_to_stdout` and `stdin_to_sock`).
    let mut banner_line = String::new();
    let banner_n = tokio::time::timeout(Duration::from_secs(3), child_stdout.read_line(&mut banner_line))
        .await
        .expect("timed out waiting for SSH-REJECT-BANNER on stdout")
        .expect("read banner line");
    if banner_n == 0 || banner_line != "SSH-REJECT-BANNER\n" {
        let _ = child.kill().await;
        let _ = child.wait().await;
        server_task.abort();
        let stderr = String::from_utf8_lossy(&stderr_task.await.expect("stderr drain")).into_owned();
        panic!(
            "expected SSH-REJECT-BANNER\\n on stdout, got {banner_line:?}; stderr:\n{stderr}"
        );
    }

    // Give the stdin reader a brief settle so any blocking `read(0)` is definitely in flight
    // before the remote backend closes the IPC socket/pipe.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = close_now_tx.send(());

    let stdout_rest_task = tokio::spawn(async move {
        let mut rest = Vec::new();
        child_stdout.read_to_end(&mut rest).await.expect("read remaining stdout");
        rest
    });

    let status = match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
        Ok(res) => res.expect("wait for hogman child"),
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            panic!(
                "RUN-038b regression: hogman connect --stdio hung > 2 s after remote IPC close while stdin stayed open!"
            );
        }
    };
    let exited_at = Instant::now();
    let total_elapsed = exited_at.duration_since(spawn_started);

    // Only release the held stdin pipe AFTER the subprocess has already exited!
    drop(held_stdin);

    let stdout_rest = stdout_rest_task.await.expect("stdout drain");
    let stderr = String::from_utf8_lossy(&stderr_task.await.expect("stderr drain")).into_owned();

    if !status.success() {
        server_task.abort();
        panic!("expected exit code 0, got {status}; stderr:\n{stderr}");
    }
    tokio::time::timeout(Duration::from_secs(2), server_task)
        .await
        .expect("mock IPC server task timed out")
        .expect("mock IPC server task");
    let closed_at = closed_rx.await.expect("mock IPC close timestamp");
    let post_close_elapsed = exited_at.saturating_duration_since(closed_at);
    eprintln!(
        "[run038b Case 1] post_close_exit={post_close_elapsed:?} total_elapsed={total_elapsed:?}"
    );

    assert!(
        post_close_elapsed < Duration::from_secs(1),
        "expected subprocess exit < 1 s after remote IPC close, took {post_close_elapsed:?} (total {total_elapsed:?})"
    );
    assert!(
        total_elapsed < Duration::from_secs(2),
        "expected warm subprocess total runtime < 2 s, took {total_elapsed:?}"
    );
    assert!(
        stdout_rest.is_empty(),
        "unexpected trailing stdout bytes after banner: {stdout_rest:?}; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("hogman: connected box-ssh -> @alice/ssh-host"),
        "stderr must contain connect target banner, got:\n{stderr}"
    );
}

/// Case 2 (Unix): `SIGTERM` mid-stream while BOTH `child.stdin` AND `ipc.sock` stay open.
/// `hogman connect --stdio` MUST catch `SIGTERM`, cancel `splice`, flush, and terminate cleanly
/// within `< 1 s`.
#[cfg(unix)]
#[tokio::test]
async fn run038b_connect_stdio_exits_promptly_on_sigterm_while_stdin_and_ipc_remain_open() {
    let bin = warm_up_hogman_bin();
    let state_dir = TempStateDir::new("term");
    seed_stdio_connect_fixture(state_dir.path());

    let mut mock_ipc = MockIpcListener::bind(state_dir.path());
    let (release_ipc_tx, release_ipc_rx) = tokio::sync::oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let mut stream = mock_ipc.accept_stdio_stream_dial().await;
        stream.write_all(b"READY\n").await.expect("write READY");
        stream.flush().await.expect("flush READY");
        // Hold `ipc.sock` OPEN until after the test confirms the subprocess exited on SIGTERM!
        let _ = release_ipc_rx.await;
        drop(stream);
    });

    let mut child = Command::new(&bin)
        .arg("--state-dir")
        .arg(state_dir.path())
        .arg("connect")
        .arg("--pen")
        .arg(TEST_PEN_SLUG)
        .arg("--stdio")
        .arg(TEST_SERVICE_SLUG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn hogman connect --stdio");

    let pid = child.id().expect("child pid");
    let held_stdin = child.stdin.take().expect("piped stdin");
    let mut child_stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut child_stderr = child.stderr.take().expect("piped stderr");

    let stderr_task = tokio::spawn(async move {
        let mut err = Vec::new();
        child_stderr.read_to_end(&mut err).await.expect("read stderr");
        err
    });

    // Wait for `"READY\n"` confirming `hogman` installed SIGTERM and entered `session.splice`.
    let mut ready_line = String::new();
    let read_n = tokio::time::timeout(Duration::from_secs(3), child_stdout.read_line(&mut ready_line))
        .await
        .expect("timed out waiting for READY line from hogman stdout")
        .expect("read READY line");
    if read_n == 0 || ready_line != "READY\n" {
        let _ = child.kill().await;
        let _ = child.wait().await;
        server_task.abort();
        let stderr = String::from_utf8_lossy(&stderr_task.await.expect("stderr drain")).into_owned();
        panic!("expected READY\\n from hogman stdout, got {ready_line:?}; stderr:\n{stderr}");
    }

    // Send SIGTERM without unsafe code while BOTH `held_stdin` AND `ipc.sock` remain open.
    let sigterm_sent = Instant::now();
    let kill_status = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("invoke kill -TERM");
    assert!(kill_status.success(), "kill -TERM {pid} failed: {kill_status}");

    let status = match tokio::time::timeout(Duration::from_secs(1), child.wait()).await {
        Ok(res) => res.expect("wait after SIGTERM"),
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            panic!(
                "RUN-038b regression: hogman connect --stdio ignored SIGTERM and hung > 1 s while stdin stayed open!"
            );
        }
    };
    let sigterm_elapsed = sigterm_sent.elapsed();
    eprintln!("[run038b Case 2] sigterm_exit={sigterm_elapsed:?}");

    // Release held resources only AFTER verifying subprocess exited cleanly!
    drop(held_stdin);
    let _ = release_ipc_tx.send(());
    server_task.await.expect("mock IPC server task");
    let stderr = String::from_utf8_lossy(&stderr_task.await.expect("stderr drain")).into_owned();

    assert!(
        status.success(),
        "expected clean exit code 0 on SIGTERM, got {status} (took {sigterm_elapsed:?}); stderr:\n{stderr}"
    );
    assert!(
        sigterm_elapsed < Duration::from_secs(1),
        "expected SIGTERM exit < 1 s, took {sigterm_elapsed:?}"
    );
}

/// Case 3 (Unix + Windows): Large 128 KiB piped upload through real subprocess `DetachedStdin`
/// exercises bounded channel backpressure (4 x 32 KiB) and verifies exact byte-for-byte delivery
/// plus clean EOF exit.
#[tokio::test]
async fn run038b_connect_stdio_streams_large_piped_upload_without_loss_or_hang() {
    let bin = warm_up_hogman_bin();
    let state_dir = TempStateDir::new("upl");
    seed_stdio_connect_fixture(state_dir.path());

    let expected_upload: Vec<u8> = (0..(128 * 1024usize + 37))
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xFF) as u8)
        .collect();
    let expected_for_server = expected_upload.clone();

    let mut mock_ipc = MockIpcListener::bind(state_dir.path());
    let server_task = tokio::spawn(async move {
        let mut stream = mock_ipc.accept_stdio_stream_dial().await;
        #[cfg(unix)]
        let received = {
            let mut buf = Vec::with_capacity(expected_for_server.len());
            stream.read_to_end(&mut buf).await.expect("read Unix upload");
            buf
        };
        #[cfg(windows)]
        let received = {
            use hogman_desktop_platform::win_pipe_frame::{WinStdioFrame, WinStdioFrameDecoder};
            let mut dec = WinStdioFrameDecoder::new();
            let mut buf = Vec::with_capacity(expected_for_server.len());
            while let Some(WinStdioFrame::Data(chunk)) = dec
                .read_next(&mut stream)
                .await
                .expect("decode win_stdio_v1 upload frame")
            {
                buf.extend_from_slice(&chunk);
            }
            buf
        };
        assert_eq!(received.len(), expected_for_server.len());
        assert_eq!(received, expected_for_server);
        write_remote_payload_and_eof(&mut stream, b"UPLOAD-OK\n").await;
        drop(stream);
    });

    let mut child = Command::new(&bin)
        .arg("--state-dir")
        .arg(state_dir.path())
        .arg("connect")
        .arg("--pen")
        .arg(TEST_PEN_SLUG)
        .arg("--stdio")
        .arg(TEST_SERVICE_SLUG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn hogman connect --stdio upload");

    let mut child_stdin = child.stdin.take().expect("piped stdin");
    let mut child_stdout = child.stdout.take().expect("piped stdout");
    let mut child_stderr = child.stderr.take().expect("piped stderr");

    let write_task = tokio::spawn(async move {
        let _ = child_stdin.write_all(&expected_upload).await;
        let _ = child_stdin.shutdown().await;
        drop(child_stdin);
    });
    let stdout_task = tokio::spawn(async move {
        let mut out = Vec::new();
        child_stdout.read_to_end(&mut out).await.expect("read stdout");
        out
    });
    let stderr_task = tokio::spawn(async move {
        let mut err = Vec::new();
        child_stderr.read_to_end(&mut err).await.expect("read stderr");
        err
    });

    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("upload subprocess timed out")
        .expect("wait upload subprocess");
    let _ = write_task.await;
    let stdout = stdout_task.await.expect("stdout drain");
    let stderr = String::from_utf8_lossy(&stderr_task.await.expect("stderr drain")).into_owned();
    if !status.success() {
        server_task.abort();
        panic!("upload subprocess failed with {status}; stderr:\n{stderr}");
    }
    tokio::time::timeout(Duration::from_secs(2), server_task)
        .await
        .expect("mock IPC upload server timed out")
        .expect("mock IPC upload server");
    assert_eq!(stdout, b"UPLOAD-OK\n");
}
