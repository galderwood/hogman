//! Comprehensive end-to-end integration tests for D-112 PR 2A:
//! - G1 / G2 / G3 / G6 / G7 / G8: Unified `DaemonRuntime` multi-pen embedded `HostdServer`
//!   hosting (1 `ManagedPenEndpoint` per pen), in-process `tokio::io::duplex` self-dial through
//!   full single-SAN TLS 1.3 + Triple-Lock + ACL + `Set-Cookie` strip + `X-Hogman-*` strip,
//!   `#4665 §3` opt-in gate, debounced `pens/*/shares.json` watcher, and G2 demotion isolation.
//! - `@swinherd` `#5425` Conditions 2 & 3 + Nit 2: live `DialGuard` dynamic self-port bans,
//!   `<state_dir>` Unix/Folder share refusal, and disabled-ALPN drop in `dispatch_connection`.
//! - G9 / S6: cross-process `daemon.lock` exclusion, legacy `<state_dir>/acme` -> `pens/<gid>/acme`
//!   migration, and post-cutover `hostd.key` + `hostd.json` zeroization/removal.
//! - S1 / S2 / S3 / S7: top-of-`main()` sealed `hogman hostd` subprocess isolation (`HOME` unset
//!   and `HOME=/nonexistent/unwritable`), `hogman hostd update` rejection, `--version`, hidden
//!   top-level `hostd` help, and `hogman service {install,start,restart} --hostd` rejection.

#![forbid(unsafe_code)]

mod common;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http::header::{self, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use common::mock_registry::MockRegistry;
use hogman_acme::{AcmeProvider, AcmeStorage, CertMetadata, StoredCertificate};
use hogman_cli::daemon::{DaemonConfig, DaemonRuntime, is_daemon_lock_held};
use hogman_cli::ops::{
    InitHostdConfigRequest, LocalIdentityHeaderConfig, LocalSetCookieGuardMode, LocalShareKind,
    LocalShareSpec, LocalSharesFile, default_shares_file_path, init_hostd_config,
    save_local_shares_file,
};
use hogman_cli::state::{ClientStore, HotKeySlot, HotKeychainStore, open_device_keychains, open_hot_keychain_readonly};
use hogman_dag::{ALPN_GAME, ALPN_WEB, GroupId};
use hogman_hostd::acl::ALPN_REVOCATION_PUSH;
use hogman_hostd::config::{
    HostdConfig, SetCookieGuardMode, ShareConfig, ShareScope, UpstreamTarget,
};
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::sidecar::{CaBundleConfig, UnixPeerCredPolicy, UnixSocketAccessMode};
use hogman_hostd::ssrf::{IdentityHeaderConfig, UpstreamPolicy};
use hogman_hostd::{EmbeddedHostdOptions, HostdError, HostdServer};
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::transport::PenTransport;

const TEST_APEX: &str = "p.hogman-test.jp.net";

fn hogman_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hogman")
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        hogman_net::ensure_crypto_provider();
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("rng");
        let dir = std::env::temp_dir().join(format!("hm-u2a-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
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

const DEFAULT_SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CAPTURED_SUBPROCESS_BYTES: usize = 4 * 1024 * 1024;
const MAX_CAPTURED_CHILD_BYTES: usize = 256 * 1024;

struct CommandOutput {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

fn append_bounded_bytes(buf: &std::sync::Mutex<Vec<u8>>, chunk: &[u8], cap: usize) {
    let mut guard = buf.lock().unwrap_or_else(|e| e.into_inner());
    let remaining = cap.saturating_sub(guard.len());
    if remaining > 0 {
        let take = chunk.len().min(remaining);
        guard.extend_from_slice(&chunk[..take]);
    }
}

fn spawn_pipe_drain_thread<R: std::io::Read + Send + 'static>(
    mut reader: R,
    buf: Arc<std::sync::Mutex<Vec<u8>>>,
    cap: usize,
) -> std::sync::mpsc::Receiver<()> {
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => append_bounded_bytes(&buf, &chunk[..n], cap),
            }
        }
        let _ = done_tx.send(());
    });
    done_rx
}

/// Runs a `std::process::Command` inside `tokio::task::spawn_blocking` using bounded
/// `try_wait()` polling and dedicated pipe-draining OS threads — immune to Tokio's
/// process-wide Unix `SIGCHLD` socketpair races across parallel `#[tokio::test]` runtimes
/// (`I-158`). Kills + reaps the child and panics with partial stdout/stderr on timeout.
async fn run_std_command_timeout(
    phase: &str,
    mut cmd: std::process::Command,
    timeout: Duration,
) -> CommandOutput {
    let phase_owned = phase.to_owned();
    tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        let deadline = started + timeout;
        let cmd_desc = format!("{cmd:?}");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .unwrap_or_else(|err| panic!("phase '{phase_owned}': failed spawning {cmd_desc}: {err}"));
        let pid = child.id();

        let stdout_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let stderr_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let stdout_done = child.stdout.take().map(|out| {
            spawn_pipe_drain_thread(out, Arc::clone(&stdout_buf), MAX_CAPTURED_SUBPROCESS_BYTES)
        });
        let stderr_done = child.stderr.take().map(|err| {
            spawn_pipe_drain_thread(err, Arc::clone(&stderr_buf), MAX_CAPTURED_SUBPROCESS_BYTES)
        });

        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!(
                        "phase '{phase_owned}': try_wait failed for pid={pid} ({cmd_desc}): {err}"
                    );
                }
            }
        };

        let Some(status) = status else {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(rx) = stdout_done {
                let _ = rx.recv_timeout(Duration::from_millis(500));
            }
            if let Some(rx) = stderr_done {
                let _ = rx.recv_timeout(Duration::from_millis(500));
            }
            let partial_stdout = String::from_utf8_lossy(
                &stdout_buf.lock().unwrap_or_else(|e| e.into_inner()),
            )
            .into_owned();
            let partial_stderr = String::from_utf8_lossy(
                &stderr_buf.lock().unwrap_or_else(|e| e.into_inner()),
            )
            .into_owned();
            panic!(
                "phase '{phase_owned}': subprocess pid={pid} timed out after {:?} (limit {:?})\ncmd: {cmd_desc}\npartial stdout:\n{partial_stdout}\npartial stderr:\n{partial_stderr}",
                started.elapsed(),
                timeout
            );
        };

        if let Some(rx) = stdout_done {
            let _ = rx.recv_timeout(Duration::from_secs(2));
        }
        if let Some(rx) = stderr_done {
            let _ = rx.recv_timeout(Duration::from_secs(2));
        }
        let stdout = String::from_utf8_lossy(
            &stdout_buf.lock().unwrap_or_else(|e| e.into_inner()),
        )
        .into_owned();
        let stderr = String::from_utf8_lossy(
            &stderr_buf.lock().unwrap_or_else(|e| e.into_inner()),
        )
        .into_owned();
        CommandOutput {
            status,
            stdout,
            stderr,
        }
    })
    .await
    .unwrap_or_else(|err| panic!("phase '{phase}': subprocess blocking task panicked: {err}"))
}

#[allow(dead_code)]
async fn step_timeout<T, F>(phase: &str, timeout: Duration, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    tokio::time::timeout(timeout, fut)
        .await
        .unwrap_or_else(|_| panic!("phase '{phase}' timed out after {timeout:?}"))
}

/// RAII child process guard backed strictly by `std::process::Child` (never `tokio::process`).
/// Continuously drains stdout/stderr on OS threads and unconditionally sends `SIGKILL` + `wait()`
/// on `Drop` if still running so a panic or timeout never leaks orphaned child processes (`I-158`).
struct TestChildGuard {
    label: String,
    pid: u32,
    child: Arc<std::sync::Mutex<Option<std::process::Child>>>,
    stdout_buf: Arc<std::sync::Mutex<Vec<u8>>>,
    stderr_buf: Arc<std::sync::Mutex<Vec<u8>>>,
    stdout_lines_rx: tokio::sync::mpsc::UnboundedReceiver<String>,
}

#[allow(dead_code)]
impl TestChildGuard {
    fn spawn(label: impl Into<String>, mut cmd: std::process::Command) -> Self {
        let label = label.into();
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .unwrap_or_else(|err| panic!("failed spawning child '{label}': {err}"));
        let pid = child.id();

        let stdout_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let stderr_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let (line_tx, line_rx) = tokio::sync::mpsc::unbounded_channel();

        if let Some(stdout) = child.stdout.take() {
            let stdout_buf_clone = Arc::clone(&stdout_buf);
            std::thread::spawn(move || {
                use std::io::BufRead;
                let mut reader = std::io::BufReader::new(stdout);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            append_bounded_bytes(
                                &stdout_buf_clone,
                                line.as_bytes(),
                                MAX_CAPTURED_CHILD_BYTES,
                            );
                            let trimmed = line
                                .trim_end_matches('\n')
                                .trim_end_matches('\r')
                                .to_owned();
                            let _ = line_tx.send(trimmed);
                        }
                    }
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let _ = spawn_pipe_drain_thread(stderr, Arc::clone(&stderr_buf), MAX_CAPTURED_CHILD_BYTES);
        }

        Self {
            label,
            pid,
            child: Arc::new(std::sync::Mutex::new(Some(child))),
            stdout_buf,
            stderr_buf,
            stdout_lines_rx: line_rx,
        }
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn try_status(&self) -> Option<std::process::ExitStatus> {
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        let child = guard.as_mut()?;
        match child.try_wait() {
            Ok(Some(st)) => {
                *guard = None;
                Some(st)
            }
            _ => None,
        }
    }

    fn captured_stdout(&self) -> String {
        String::from_utf8_lossy(&self.stdout_buf.lock().unwrap_or_else(|e| e.into_inner()))
            .into_owned()
    }

    fn captured_stderr(&self) -> String {
        String::from_utf8_lossy(&self.stderr_buf.lock().unwrap_or_else(|e| e.into_inner()))
            .into_owned()
    }

    async fn read_stdout_until<F>(
        &mut self,
        phase: &str,
        timeout: Duration,
        mut on_line: F,
    ) -> Result<bool, String>
    where
        F: FnMut(&str) -> bool,
    {
        let started = std::time::Instant::now();
        let res = tokio::time::timeout(timeout, async {
            while let Some(line) = self.stdout_lines_rx.recv().await {
                if on_line(&line) {
                    return true;
                }
            }
            false
        })
        .await;
        match res {
            Ok(matched) => Ok(matched),
            Err(_) => Err(format!(
                "phase '{phase}': timed out after {:?} (limit {:?}) waiting for stdout from '{}' (pid={})\nstdout:\n{}\nstderr:\n{}",
                started.elapsed(),
                timeout,
                self.label,
                self.pid,
                self.captured_stdout(),
                self.captured_stderr()
            )),
        }
    }

    #[cfg(unix)]
    async fn send_sigint(&self, phase: &str, timeout: Duration) {
        let mut cmd = std::process::Command::new("kill");
        cmd.args(["-INT", &self.pid.to_string()]);
        let out = run_std_command_timeout(phase, cmd, timeout).await;
        assert!(
            out.status.success(),
            "phase '{phase}': kill -INT {} for '{}' failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
            self.pid,
            self.label,
            out.status,
            out.stdout,
            out.stderr
        );
    }

    async fn wait_for_exit_timeout(
        &mut self,
        phase: &str,
        timeout: Duration,
    ) -> Result<std::process::ExitStatus, String> {
        let child_arc = Arc::clone(&self.child);
        let label = self.label.clone();
        let pid = self.pid;
        let phase_owned = phase.to_owned();
        let stdout_buf = Arc::clone(&self.stdout_buf);
        let stderr_buf = Arc::clone(&self.stderr_buf);

        tokio::task::spawn_blocking(move || {
            let started = std::time::Instant::now();
            let deadline = started + timeout;
            loop {
                {
                    let mut guard = child_arc.lock().unwrap_or_else(|e| e.into_inner());
                    let Some(child) = guard.as_mut() else {
                        return Err(format!(
                            "phase '{phase_owned}': child '{label}' (pid={pid}) was already reaped"
                        ));
                    };
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            *guard = None;
                            return Ok(status);
                        }
                        Ok(None) => {}
                        Err(err) => {
                            return Err(format!(
                                "phase '{phase_owned}': try_wait failed for '{label}' (pid={pid}): {err}"
                            ));
                        }
                    }
                }
                if std::time::Instant::now() >= deadline {
                    let stdout = String::from_utf8_lossy(
                        &stdout_buf.lock().unwrap_or_else(|e| e.into_inner()),
                    )
                    .into_owned();
                    let stderr = String::from_utf8_lossy(
                        &stderr_buf.lock().unwrap_or_else(|e| e.into_inner()),
                    )
                    .into_owned();
                    return Err(format!(
                        "phase '{phase_owned}': child '{label}' (pid={pid}) did not exit within {:?} (elapsed {:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
                        timeout,
                        started.elapsed()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })
        .await
        .unwrap_or_else(|err| {
            Err(format!(
                "phase '{phase}': wait_for_exit_timeout task panicked for '{}' (pid={}): {err}",
                self.label, self.pid
            ))
        })
    }

    async fn kill_and_wait(&mut self, phase: &str, timeout: Duration) {
        let child_arc = Arc::clone(&self.child);
        let label = self.label.clone();
        let pid = self.pid;
        let phase_owned = phase.to_owned();
        let res = tokio::task::spawn_blocking(move || {
            let taken = {
                let mut guard = child_arc.lock().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            let Some(mut child) = taken else {
                return Ok(());
            };
            if matches!(child.try_wait(), Ok(Some(_))) {
                return Ok(());
            }
            let _ = child.kill();
            let deadline = std::time::Instant::now() + timeout;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => return Ok(()),
                    Ok(None) => {
                        if std::time::Instant::now() >= deadline {
                            let _ = child.wait();
                            return Err(format!(
                                "phase '{phase_owned}': child '{label}' (pid={pid}) did not reap within {timeout:?} after SIGKILL"
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(err) => {
                        return Err(format!(
                            "phase '{phase_owned}': try_wait after kill failed for '{label}' (pid={pid}): {err}"
                        ));
                    }
                }
            }
        })
        .await;
        if let Ok(Err(msg)) = res {
            panic!("{msg}");
        }
    }
}

impl Drop for TestChildGuard {
    fn drop(&mut self) {
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut child) = guard.take()
            && !matches!(child.try_wait(), Ok(Some(_)))
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

async fn run_hogman_timeout(
    state_dir: &Path,
    args: &[&str],
    timeout: Duration,
) -> (bool, String, String) {
    let mut cmd = std::process::Command::new(hogman_bin());
    cmd.env("HOGMAN_STATE_DIR", state_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("HOGMAN_CERT_WAIT_TIMEOUT_MS", "200")
        .env("NO_COLOR", "1")
        .args(args);
    let phase = format!("hogman {}", args.join(" "));
    let out = run_std_command_timeout(&phase, cmd, timeout).await;
    (out.status.success(), out.stdout, out.stderr)
}

async fn run_hogman(state_dir: &Path, args: &[&str]) -> (bool, String, String) {
    run_hogman_timeout(state_dir, args, DEFAULT_SUBPROCESS_TIMEOUT).await
}

#[allow(dead_code)]
async fn run_hogman_json_timeout(state_dir: &Path, args: &[&str], timeout: Duration) -> Value {
    let (ok, stdout, stderr) = run_hogman_timeout(state_dir, args, timeout).await;
    assert!(
        ok,
        "hogman {args:?} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON from hogman {args:?}: {e}\nstdout:\n{stdout}"))
}

async fn run_hogman_json(state_dir: &Path, args: &[&str]) -> Value {
    run_hogman_json_timeout(state_dir, args, DEFAULT_SUBPROCESS_TIMEOUT).await
}

fn store_self_signed_cert_in_pen_acme(acme_dir: &Path, fqdn: &str) -> CertificateDer<'static> {
    let cert_key = rcgen::generate_simple_self_signed(vec![fqdn.to_owned()]).unwrap();
    let cert_pem = cert_key.cert.pem();
    let key_pem = cert_key.signing_key.serialize_pem();
    let cert_der = cert_key.cert.der().clone();
    let storage = AcmeStorage::open(acme_dir).expect("open per-pen AcmeStorage");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    storage
        .save_cert(&StoredCertificate {
            cert_pem,
            key_pem,
            meta: CertMetadata {
                fqdn: fqdn.to_owned(),
                provider: AcmeProvider::LetsEncrypt,
                ca_directory_url: "https://acme.example/directory".to_owned(),
                account_id: "acct-test".to_owned(),
                ari_cert_id: None,
                not_before_unix: now - 60,
                not_after_unix: now + 86_400 * 60,
                issued_at_unix: now - 60,
                ari_next_check_unix: None,
                ari_window_start_unix: None,
                ari_window_end_unix: None,
                ari_selected_renew_unix: None,
                ari_explanation_url: None,
            },
        })
        .expect("save single-SAN cert");
    cert_der
}

async fn spawn_test_http_backend(
    body_text: &'static str,
    hits: Arc<AtomicUsize>,
) -> (SocketAddr, CancellationToken) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = task_cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((tcp, _)) = accepted else { break };
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::AcqRel);
                        let mut resp = Response::builder()
                            .status(StatusCode::OK)
                            .header(
                                header::SET_COOKIE,
                                format!("wide=secret; Domain=.{TEST_APEX}; Path=/"),
                            )
                            .header(header::SET_COOKIE, "local=ok; Path=/")
                            .header(
                                header::STRICT_TRANSPORT_SECURITY,
                                "max-age=31536000; includeSubDomains; preload",
                            );
                        if let Some(spoofed) = req.headers().get("x-hogman-peer-id") {
                            resp = resp.header("x-echo-hogman", spoofed.clone());
                        }
                        Ok::<_, std::convert::Infallible>(
                            resp.body(Full::new(bytes::Bytes::from_static(body_text.as_bytes())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    (addr, cancel)
}

async fn connect_via_blind_proxy_tls_http1(
    proxy_addr: SocketAddr,
    connect_fqdn: &str,
    host_header: &str,
    cert_der: CertificateDer<'static>,
    spoof_hogman_hdr: bool,
) -> Result<(StatusCode, http::HeaderMap, String), String> {
    let mut tcp = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| format!("tcp connect {proxy_addr}: {e}"))?;
    let connect_req =
        format!("CONNECT {connect_fqdn}:443 HTTP/1.1\r\nHost: {connect_fqdn}:443\r\n\r\n");
    tcp.write_all(connect_req.as_bytes())
        .await
        .map_err(|e| format!("write CONNECT: {e}"))?;
    tcp.flush()
        .await
        .map_err(|e| format!("flush CONNECT: {e}"))?;

    let mut resp_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !resp_buf.ends_with(b"\r\n\r\n") {
        let n = tcp
            .read(&mut byte)
            .await
            .map_err(|e| format!("read CONNECT response: {e}"))?;
        if n == 0 {
            return Err("EOF reading CONNECT response".to_owned());
        }
        resp_buf.push(byte[0]);
        if resp_buf.len() > 4096 {
            return Err("CONNECT response too large".to_owned());
        }
    }
    let head = String::from_utf8_lossy(&resp_buf);
    if !head.starts_with("HTTP/1.1 200") {
        return Err(format!("CONNECT rejected: {}", head.trim()));
    }

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = ServerName::try_from(connect_fqdn.to_owned()).unwrap();
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("tls connect {connect_fqdn}: {e}"))?;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| format!("h1 handshake: {e}"))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req_b = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .header(header::HOST, host_header);
    if spoof_hogman_hdr {
        req_b = req_b.header(
            HeaderName::from_static("x-hogman-peer-id"),
            HeaderValue::from_static("spoofed-peer-id"),
        );
    }
    let req = req_b.body(Empty::<bytes::Bytes>::new()).unwrap();
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("send_request: {e}"))?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("read body: {e}"))?
        .to_bytes();
    conn_task.abort();
    Ok((status, headers, String::from_utf8_lossy(&body).into_owned()))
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

// ============================================================================
// 1. Multi-pen embedded hosting + G1 self-dial + remote peer + Triple-Lock +
//    header/Set-Cookie hardening + G6 live ACL kick
// ============================================================================

#[tokio::test]
async fn e2e_multi_pen_embedded_hosting_remote_peer_and_g1_self_dial() {
    let tmp = TempDirGuard::new("multi-pen");
    let host_dir = tmp.path().join("host");
    let peer_dir = tmp.path().join("peer");
    std::fs::create_dir_all(&host_dir).unwrap();
    std::fs::create_dir_all(&peer_dir).unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    // Init two pens on the SAME device (both default hosting enabled with 90-day RootPen CertGrant).
    let init_a = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "penalpha",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "hostbox",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let init_b = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "penbeta",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "hostbox",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid_a = GroupId::from_hex(init_a["group_id"].as_str().unwrap()).unwrap();
    let gid_b = GroupId::from_hex(init_b["group_id"].as_str().unwrap()).unwrap();
    assert!(
        !host_dir.join("hostd.json").exists() && !host_dir.join("hostd.key").exists(),
        "embedded multi-pen hosting must NEVER create plaintext hostd.json or hostd.key"
    );

    // Enroll remote peer into BOTH pens and sync.
    let (peer_pk_a, _) = common::enroll_direct_for_e2e(
        &host_dir, &peer_dir, "penalpha", &reg_url, "bob", "bob-lap", false, false,
    )
    .await;
    let (_peer_pk_b, _) = common::enroll_direct_for_e2e(
        &host_dir, &peer_dir, "penbeta", &reg_url, "bob", "bob-lap", false, false,
    )
    .await;
    let _ = run_hogman_json(
        &peer_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "penalpha",
        ],
    )
    .await;
    let _ = run_hogman_json(
        &peer_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "penbeta",
        ],
    )
    .await;

    // Spin up two distinct loopback HTTP backends.
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let (addr_a, cancel_a) = spawn_test_http_backend("hello-pen-a", Arc::clone(&hits_a)).await;
    let (addr_b, cancel_b) = spawn_test_http_backend("hello-pen-b", Arc::clone(&hits_b)).await;

    let fqdn_a = format!("app--penalpha.{TEST_APEX}");
    let fqdn_b = format!("app--penbeta.{TEST_APEX}");

    // Store single-SAN certs inside each pen's isolated pens/<gid>/acme directory (G3).
    let cert_der_a = store_self_signed_cert_in_pen_acme(
        &host_dir.join("pens").join(gid_a.to_hex()).join("acme"),
        &fqdn_a,
    );
    let cert_der_b = store_self_signed_cert_in_pen_acme(
        &host_dir.join("pens").join(gid_b.to_hex()).join("acme"),
        &fqdn_b,
    );

    // Publish web shares on BOTH pens via `hogman share`!
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "app",
            &format!("http://{addr_a}"),
            "--pen",
            "penalpha",
            "--no-wait",
        ],
    )
    .await;
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "app",
            &format!("http://{addr_b}"),
            "--pen",
            "penbeta",
            "--no-wait",
        ],
    )
    .await;
    assert!(!host_dir.join("hostd.json").exists());
    assert!(!host_dir.join("hostd.key").exists());

    // Start ONE unified DaemonRuntime on host_dir hosting BOTH pens simultaneously!
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    host_cfg.shares_watch_interval = Duration::from_millis(50);
    let host_daemon = DaemonRuntime::start(host_cfg)
        .await
        .expect("host DaemonRuntime starts");

    assert!(host_daemon.is_pen_hosting(&gid_a).await);
    assert!(host_daemon.is_pen_hosting(&gid_b).await);
    for gid in [gid_a, gid_b] {
        let alpns = host_daemon.pen_endpoint_alpns(&gid).await.unwrap();
        assert!(alpns.contains(&ALPN_WEB.to_vec()));
        assert!(alpns.contains(&ALPN_GAME.to_vec()));
        assert!(alpns.contains(&ALPN_REVOCATION_PUSH.to_vec()));
    }

    // 1. G1 Self-Dial through host_daemon's own BlindConnectProxy on BOTH pens!
    let host_proxy_a = host_daemon.pen_proxy_addr(&gid_a).await.unwrap();
    let host_proxy_b = host_daemon.pen_proxy_addr(&gid_b).await.unwrap();

    let (st_a, hdrs_a, body_a) =
        connect_via_blind_proxy_tls_http1(host_proxy_a, &fqdn_a, &fqdn_a, cert_der_a.clone(), true)
            .await
            .expect("G1 self-dial on penalpha must succeed");
    assert_eq!(st_a, StatusCode::OK);
    assert_eq!(body_a, "hello-pen-a");
    assert!(
        hdrs_a.get("x-echo-hogman").is_none(),
        "spoofed X-Hogman-* header MUST be stripped on self-dial"
    );
    assert_eq!(
        hdrs_a
            .get("origin-agent-cluster")
            .and_then(|v| v.to_str().ok()),
        Some("?1"),
        "Origin-Agent-Cluster: ?1 MUST be injected on self-dial"
    );
    let hsts_a = hdrs_a
        .get(header::STRICT_TRANSPORT_SECURITY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        hsts_a, "max-age=31536000",
        "HSTS includeSubDomains/preload MUST be stripped on self-dial, got {hsts_a:?}"
    );
    let cookies_a: Vec<&str> = hdrs_a
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert!(
        cookies_a.iter().all(|c| !c.contains("wide=secret")),
        "wider-domain Set-Cookie MUST be stripped on self-dial, got {cookies_a:?}"
    );
    assert!(
        cookies_a.iter().any(|c| c.contains("local=ok")),
        "host-only Set-Cookie must be preserved, got {cookies_a:?}"
    );

    let (st_b, _hdrs_b, body_b) =
        connect_via_blind_proxy_tls_http1(host_proxy_b, &fqdn_b, &fqdn_b, cert_der_b.clone(), true)
            .await
            .expect("G1 self-dial on penbeta must succeed");
    assert_eq!(st_b, StatusCode::OK);
    assert_eq!(body_b, "hello-pen-b");

    // 2. Triple-Lock enforcement on G1 Self-Dial (mismatched Host header -> 421 Misdirected Request).
    let (st_triple, _, _) = connect_via_blind_proxy_tls_http1(
        host_proxy_a,
        &fqdn_a,
        &format!("other--penalpha.{TEST_APEX}"),
        cert_der_a.clone(),
        false,
    )
    .await
    .expect("Triple-Lock check returns structured 421");
    assert_eq!(st_triple, StatusCode::MISDIRECTED_REQUEST);

    // 3. Remote peer DaemonRuntime reaches BOTH pens over real iroh QUIC ALPN_WEB!
    let host_addr_a = host_daemon.pen_local_addr(&gid_a).await.unwrap();
    let host_addr_b = host_daemon.pen_local_addr(&gid_b).await.unwrap();
    let host_pk_a = hogman_dag::Ed25519PublicKey(host_addr_a.peer_id);
    let host_pk_b = hogman_dag::Ed25519PublicKey(host_addr_b.peer_id);

    let mut direct_addrs = HashMap::new();
    direct_addrs.insert(
        gid_a,
        HashMap::from([(host_pk_a, host_addr_a.direct_addrs.clone())]),
    );
    direct_addrs.insert(
        gid_b,
        HashMap::from([(host_pk_b, host_addr_b.direct_addrs.clone())]),
    );
    let mut peer_cfg = DaemonConfig::new(peer_dir.clone());
    peer_cfg.allow_insecure_http = true;
    peer_cfg.allow_relay_disabled = true;
    peer_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    peer_cfg.direct_addrs = direct_addrs;
    let peer_daemon = DaemonRuntime::start(peer_cfg)
        .await
        .expect("peer DaemonRuntime starts");

    let peer_proxy_a = peer_daemon.pen_proxy_addr(&gid_a).await.unwrap();
    let peer_proxy_b = peer_daemon.pen_proxy_addr(&gid_b).await.unwrap();

    let (rst_a, _, rbody_a) =
        connect_via_blind_proxy_tls_http1(peer_proxy_a, &fqdn_a, &fqdn_a, cert_der_a.clone(), true)
            .await
            .expect("remote peer request on penalpha must succeed");
    assert_eq!(rst_a, StatusCode::OK);
    assert_eq!(rbody_a, "hello-pen-a");

    let (rst_b, _, rbody_b) =
        connect_via_blind_proxy_tls_http1(peer_proxy_b, &fqdn_b, &fqdn_b, cert_der_b.clone(), true)
            .await
            .expect("remote peer request on penbeta must succeed");
    assert_eq!(rst_b, StatusCode::OK);
    assert_eq!(rbody_b, "hello-pen-b");

    // 4. Live ACL kick (G6): kick remote peer from penalpha -> host_daemon.trigger_sync pushes
    //    updated AuthorityState to embedded HostdServer; peer is rejected on penalpha while
    //    penbeta & host self-dial on penalpha continue working!
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "penalpha",
            &peer_pk_a.to_hex(),
            "--yes",
        ],
    )
    .await;
    host_daemon
        .trigger_sync("penalpha")
        .await
        .expect("host sync after kick");

    let kicked_res = connect_via_blind_proxy_tls_http1(
        peer_proxy_a,
        &fqdn_a,
        &fqdn_a,
        cert_der_a.clone(),
        false,
    )
    .await;
    assert!(
        kicked_res.is_err() || matches!(kicked_res, Ok((StatusCode::FORBIDDEN, _, _))),
        "kicked peer must be rejected on penalpha, got {kicked_res:?}"
    );
    let (still_b, _, still_body_b) =
        connect_via_blind_proxy_tls_http1(peer_proxy_b, &fqdn_b, &fqdn_b, cert_der_b, false)
            .await
            .expect("penbeta must remain completely unaffected by penalpha kick");
    assert_eq!(still_b, StatusCode::OK);
    assert_eq!(still_body_b, "hello-pen-b");

    let (self_still_a, _, self_still_body_a) =
        connect_via_blind_proxy_tls_http1(host_proxy_a, &fqdn_a, &fqdn_a, cert_der_a, false)
            .await
            .expect("host self-dial on penalpha must keep working after kicking remote peer");
    assert_eq!(self_still_a, StatusCode::OK);
    assert_eq!(self_still_body_a, "hello-pen-a");

    peer_daemon.shutdown().await;
    host_daemon.shutdown().await;
    cancel_a.cancel();
    cancel_b.cancel();
    registry.shutdown().await;
}

// ============================================================================
// 2. #4665 §3 Opt-In Gate, G8 Debounced shares.json Watcher, G2 Demotion Isolation
// ============================================================================

#[tokio::test]
async fn e2e_opt_in_gate_debounced_shares_watcher_and_g2_demotion_isolation() {
    let tmp = TempDirGuard::new("opt-in-g2");
    let owner_dir = tmp.path().join("owner");
    let host_dir = tmp.path().join("host");
    std::fs::create_dir_all(&owner_dir).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    // Owner creates pen (also hosts `ownershare` so host_dir can verify outbound proxy stays alive).
    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "optpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "owner",
            "--device-name",
            "owner-box",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    // Enroll host_dir with is_host=true + 90-day CertGrant, and sync (ZERO shares.json yet!).
    let (_host_pk, _) = common::enroll_direct_for_e2e(
        &owner_dir,
        &host_dir,
        "optpen",
        &reg_url,
        "alice",
        "alice-host",
        true,
        false,
    )
    .await;
    let _ = run_hogman_json(
        &host_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "optpen"],
    )
    .await;

    // Spin up backends for owner and host_dir.
    let owner_hits = Arc::new(AtomicUsize::new(0));
    let host_hits = Arc::new(AtomicUsize::new(0));
    let (owner_backend, cancel_owner_be) =
        spawn_test_http_backend("from-owner-host", Arc::clone(&owner_hits)).await;
    let (host_backend, cancel_host_be) =
        spawn_test_http_backend("from-alice-host", Arc::clone(&host_hits)).await;

    let owner_fqdn = format!("ownershare--optpen.{TEST_APEX}");
    let local_fqdn = format!("localshare--optpen.{TEST_APEX}");
    let owner_cert_der = store_self_signed_cert_in_pen_acme(
        &owner_dir.join("pens").join(gid.to_hex()).join("acme"),
        &owner_fqdn,
    );
    let local_cert_der = store_self_signed_cert_in_pen_acme(
        &host_dir.join("pens").join(gid.to_hex()).join("acme"),
        &local_fqdn,
    );

    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "ownershare",
            &format!("http://{owner_backend}"),
            "--pen",
            "optpen",
            "--no-wait",
        ],
    )
    .await;

    let mut owner_cfg = DaemonConfig::new(owner_dir.clone());
    owner_cfg.allow_insecure_http = true;
    owner_cfg.allow_relay_disabled = true;
    owner_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    owner_cfg.shares_watch_interval = Duration::from_millis(50);
    let owner_daemon = DaemonRuntime::start(owner_cfg)
        .await
        .expect("owner daemon starts");
    assert!(owner_daemon.is_pen_hosting(&gid).await);

    let owner_ep_addr = owner_daemon.pen_local_addr(&gid).await.unwrap();
    let owner_pk = hogman_dag::Ed25519PublicKey(owner_ep_addr.peer_id);
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    host_cfg.shares_watch_interval = Duration::from_millis(50);
    host_cfg.direct_addrs = HashMap::from([(
        gid,
        HashMap::from([(owner_pk, owner_ep_addr.direct_addrs.clone())]),
    )]);
    let host_daemon = DaemonRuntime::start(host_cfg)
        .await
        .expect("host daemon starts");

    // 1. #4665 §3 Opt-In Gate: is_host=true WITHOUT shares.json MUST stay alpns=[] and NOT host!
    assert!(
        !host_daemon.is_pen_hosting(&gid).await,
        "pen with is_host=true and no shares.json MUST NOT start embedded HostdServer"
    );
    assert_eq!(
        host_daemon.pen_endpoint_alpns(&gid).await,
        Some(Vec::new()),
        "pen with no local opt-in shares MUST keep alpns=[]"
    );

    // Outbound proxy works immediately to owner_daemon!
    let host_proxy = host_daemon.pen_proxy_addr(&gid).await.unwrap();
    let (st_out, _, body_out) = connect_via_blind_proxy_tls_http1(
        host_proxy,
        &owner_fqdn,
        &owner_fqdn,
        owner_cert_der.clone(),
        false,
    )
    .await
    .expect("outbound proxy works before opt-in hosting");
    assert_eq!(st_out, StatusCode::OK);
    assert_eq!(body_out, "from-owner-host");

    // 2. Writing shares.json (via `hogman share`) triggers debounced watcher to start embedded hosting!
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "localshare",
            &format!("http://{host_backend}"),
            "--pen",
            "optpen",
            "--no-wait",
        ],
    )
    .await;

    assert!(
        wait_until(Duration::from_secs(5), || async {
            host_daemon.is_pen_hosting(&gid).await
        })
        .await,
        "debounced shares.json watcher must start embedded HostdServer automatically"
    );
    assert!(
        host_daemon
            .pen_endpoint_alpns(&gid)
            .await
            .unwrap()
            .contains(&ALPN_WEB.to_vec())
    );

    let (st_self, _, body_self) = connect_via_blind_proxy_tls_http1(
        host_proxy,
        &local_fqdn,
        &local_fqdn,
        local_cert_der.clone(),
        false,
    )
    .await
    .expect("self-dial must succeed after debounced watcher activates hosting");
    assert_eq!(st_self, StatusCode::OK);
    assert_eq!(body_self, "from-alice-host");

    // 3. Removing all shares via `hogman unshare` stops embedded hosting and resets alpns=[]
    //    while keeping outbound BlindConnectProxy alive!
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "unshare",
            "localshare",
            "--pen",
            "optpen",
        ],
    )
    .await;

    assert!(
        wait_until(Duration::from_secs(5), || async {
            !host_daemon.is_pen_hosting(&gid).await
                && host_daemon.pen_endpoint_alpns(&gid).await == Some(Vec::new())
        })
        .await,
        "emptying shares.json must stop embedded hosting and reset alpns=[]"
    );
    let (st_out2, _, body_out2) = connect_via_blind_proxy_tls_http1(
        host_proxy,
        &owner_fqdn,
        &owner_fqdn,
        owner_cert_der.clone(),
        false,
    )
    .await
    .expect("outbound proxy MUST stay working after unshare stops embedded hosting");
    assert_eq!(st_out2, StatusCode::OK);
    assert_eq!(body_out2, "from-owner-host");

    // 4. Re-publish share, confirm hosting resumes, THEN demote host via SetDeviceHost(false) (G2)!
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "localshare",
            &format!("http://{host_backend}"),
            "--pen",
            "optpen",
            "--no-wait",
        ],
    )
    .await;
    assert!(
        wait_until(Duration::from_secs(5), || async {
            host_daemon.is_pen_hosting(&gid).await
        })
        .await,
        "re-sharing must re-activate embedded hosting"
    );

    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "server",
            "disable",
            "alice",
            "alice-host",
            "--pen",
            "optpen",
        ],
    )
    .await;
    host_daemon
        .trigger_sync("optpen")
        .await
        .expect("host sync after demotion");

    assert!(
        !host_daemon.is_pen_hosting(&gid).await,
        "SetDeviceHost(false) must stop embedded HostdServer immediately"
    );
    assert_eq!(
        host_daemon.pen_endpoint_alpns(&gid).await,
        Some(Vec::new()),
        "SetDeviceHost(false) must reset endpoint ALPNs to []"
    );
    assert!(
        connect_via_blind_proxy_tls_http1(
            host_proxy,
            &local_fqdn,
            &local_fqdn,
            local_cert_der,
            false
        )
        .await
        .is_err(),
        "self-dial to demoted host must fail closed"
    );
    let (st_out3, _, body_out3) = connect_via_blind_proxy_tls_http1(
        host_proxy,
        &owner_fqdn,
        &owner_fqdn,
        owner_cert_der,
        false,
    )
    .await
    .expect("G2: outbound BlindConnectProxy MUST keep working after host demotion");
    assert_eq!(st_out3, StatusCode::OK);
    assert_eq!(body_out3, "from-owner-host");

    host_daemon.shutdown().await;
    owner_daemon.shutdown().await;
    cancel_host_be.cancel();
    cancel_owner_be.cancel();
    registry.shutdown().await;
}

// ============================================================================
// 3. @swinherd #5425 Condition 2 & Condition 3: Live DialGuard Self-Port & State-Dir Isolation
// ============================================================================

#[tokio::test]
async fn e2e_swinherd_5425_condition2_and_condition3_dial_guard_blocks_new_ports_and_state_dir() {
    let tmp = TempDirGuard::new("cond23");
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let init_a = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "guardpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "devbox",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid_a = GroupId::from_hex(init_a["group_id"].as_str().unwrap()).unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let (backend_addr, cancel_be) =
        spawn_test_http_backend("pivot-target", Arc::clone(&hits)).await;
    let fqdn = format!("app--guardpen.{TEST_APEX}");
    let cert_der = store_self_signed_cert_in_pen_acme(
        &state_dir.join("pens").join(gid_a.to_hex()).join("acme"),
        &fqdn,
    );

    let _ = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "app",
            &format!("http://{backend_addr}"),
            "--pen",
            "guardpen",
            "--no-wait",
        ],
    )
    .await;

    let mut cfg = DaemonConfig::new(state_dir.clone());
    #[cfg(unix)]
    {
        cfg.socket_path = Some(state_dir.join("daemon.sock"));
    }
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    cfg.shares_watch_interval = Duration::from_millis(50);
    let daemon = DaemonRuntime::start(cfg).await.expect("daemon starts");
    assert!(daemon.is_pen_hosting(&gid_a).await);

    // Condition 2A: Existing registered share works BEFORE backend_addr.port() enters DialGuard.
    let proxy_a = daemon.pen_proxy_addr(&gid_a).await.unwrap();
    let (ok_st, _, ok_body) =
        connect_via_blind_proxy_tls_http1(proxy_a, &fqdn, &fqdn, cert_der.clone(), false)
            .await
            .expect("initial share request succeeds");
    assert_eq!(ok_st, StatusCode::OK);
    assert_eq!(ok_body, "pivot-target");
    assert_eq!(hits.load(Ordering::Acquire), 1);

    // Condition 2B: Dynamically bind a NEW pen (`penb`) AFTER the share is registered ->
    // its new BlindConnectProxy port AND endpoint port are automatically added to live DialGuard!
    let init_b = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "laterpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "devbox",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid_b = GroupId::from_hex(init_b["group_id"].as_str().unwrap()).unwrap();
    daemon
        .refresh_from_store()
        .await
        .expect("refresh adds penb");
    let proxy_b = daemon
        .pen_proxy_addr(&gid_b)
        .await
        .expect("laterpen proxy bound");
    let ep_b_addr = daemon
        .pen_local_addr(&gid_b)
        .await
        .expect("laterpen endpoint bound");
    assert!(
        daemon
            .dial_guard()
            .is_forbidden_loopback_port(proxy_b.port()),
        "Condition 2: newly bound BlindConnectProxy port MUST enter live DialGuard"
    );
    for addr in &ep_b_addr.direct_addrs {
        assert!(
            daemon.dial_guard().is_forbidden_loopback_port(addr.port()),
            "Condition 2: newly bound endpoint UDP port MUST enter live DialGuard"
        );
    }

    // Condition 2C: Adding a port to live DialGuard AFTER share registration immediately causes
    // dialing that port to be refused with 403 SSRF without reaching the backend!
    daemon.dial_guard().add_forbidden_port(backend_addr.port());
    let (ssrf_st, _, ssrf_body) =
        connect_via_blind_proxy_tls_http1(proxy_a, &fqdn, &fqdn, cert_der, false)
            .await
            .expect("live DialGuard returns structured 403 SSRF");
    assert_eq!(ssrf_st, StatusCode::FORBIDDEN);
    assert!(
        ssrf_body.contains("SSRF"),
        "expected SSRF refusal body, got {ssrf_body:?}"
    );
    assert_eq!(
        hits.load(Ordering::Acquire),
        1,
        "newly forbidden port MUST never be dialed"
    );

    // Condition 3A: DialGuard rejects UnixSocket targets inside <state_dir>, <state_dir>/daemon.sock,
    // and <state_dir>/keys/ (both raw and canonicalized).
    for forbidden in [
        state_dir.join("daemon.sock"),
        state_dir.join("keys").join("master.seed.key"),
        state_dir.clone(),
    ] {
        assert!(
            matches!(
                daemon.dial_guard().check_unix_socket_path(&forbidden),
                Err(HostdError::Ssrf(_))
            ),
            "Condition 3: DialGuard must reject UnixSocket path {}",
            forbidden.display()
        );
    }

    // Condition 3B: Embedded hosting refuses Folder shares targeting <state_dir> or <state_dir>/keys!
    let bad_shares_path = default_shares_file_path(&state_dir, &gid_b);
    let mut bad_folder_file = LocalSharesFile::empty(Some("laterpen".to_owned()));
    bad_folder_file.upsert_share(LocalShareSpec {
        slug: "leak".to_owned(),
        fqdn: None,
        kind: LocalShareKind::Folder,
        upstream_url: None,
        upstream_host: None,
        upstream_ca_pem: None,
        upstream_cert_sha256: None,
        upstream_server_name: None,
        root_dir: Some(state_dir.join("keys")),
        allow_directory_listing: true,
        download_only: true,
        trusted_site: false,
        game_proto: None,
        backend_addr: None,
        identity_headers: LocalIdentityHeaderConfig::default(),
        set_cookie_guard: LocalSetCookieGuardMode::default(),
        direct_only: false,
        forwarded_headers: None,
    });
    save_local_shares_file(&bad_shares_path, &bad_folder_file).unwrap();
    daemon
        .refresh_from_store()
        .await
        .expect("refresh handles bad folder share fail-closed");
    assert!(
        !daemon.is_pen_hosting(&gid_b).await,
        "Condition 3: embedded hosting MUST refuse Folder share targeting <state_dir>/keys"
    );
    assert_eq!(daemon.pen_endpoint_alpns(&gid_b).await, Some(Vec::new()));

    // Condition 3C: Embedded HostdServer with daemon's DialGuard also refuses inline UnixSocket
    // share targeting <state_dir>/daemon.sock!
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let rec_b = store.get_pen(&gid_b).unwrap().clone();
    let state_b = store.load_pen_authority_log(&gid_b).unwrap().unwrap();
    let kc = open_device_keychains(&state_dir).unwrap();
    let master_seed = hogman_cli::ops::load_or_init_master_seed(&kc).unwrap();
    let sk_b = hogman_dag::derive_pen_transport_key(&master_seed, &gid_b);
    let mut ep_cfg = PenEndpointConfig::new(*gid_b.as_bytes(), *sk_b.as_bytes(), Vec::new());
    ep_cfg.allow_relay_disabled = true;
    ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let test_ep = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();
    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&test_ep));
    opts.dial_guard = daemon.dial_guard().clone();
    opts.host_secret_key = Some(sk_b);
    let unix_cfg = HostdConfig {
        group_id: gid_b,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: String::new(),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(rec_b.genesis_hash),
        pinned_pk_owner: Some(rec_b.genesis_pk_owner),
        min_owner_epoch: rec_b.min_owner_epoch,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: vec![ShareConfig {
            fqdn: format!("sock--laterpen.{TEST_APEX}"),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::UnixSocket {
                path: state_dir.join("daemon.sock"),
                upstream_host: None,
                access_mode: UnixSocketAccessMode::PrivateOwnerOnly,
                peer_cred_policy: UnixPeerCredPolicy::sealed_default(),
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }],
        config_path: None,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 5_000,
    };
    let unix_err = HostdServer::start_embedded(unix_cfg, state_b, ShareCertResolver::new(), opts)
        .await
        .expect_err("Condition 3: UnixSocket targeting <state_dir>/daemon.sock must be refused");
    assert!(
        matches!(unix_err, HostdError::Ssrf(_)),
        "expected HostdError::Ssrf, got {unix_err:?}"
    );
    test_ep.shutdown().await;

    daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}

// ============================================================================
// 4. @swinherd #5425 Nit 2: Inbound connection with disabled ALPN is dropped
// ============================================================================

#[tokio::test]
async fn e2e_swinherd_5425_nit2_disabled_alpn_rejected_on_embedded_endpoint() {
    let tmp = TempDirGuard::new("nit2-alpn");
    let host_dir = tmp.path().join("host");
    let peer_dir = tmp.path().join("peer");
    std::fs::create_dir_all(&host_dir).unwrap();
    std::fs::create_dir_all(&peer_dir).unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "alpnpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "hostbox",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let _ = common::enroll_direct_for_e2e(
        &host_dir, &peer_dir, "alpnpen", &reg_url, "bob", "bob-lap", false, false,
    )
    .await;
    let _ = run_hogman_json(
        &peer_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "alpnpen",
        ],
    )
    .await;

    let mut host_store = ClientStore::open(host_dir.clone()).unwrap();
    let rec = host_store.get_pen(&gid).unwrap().clone();
    let state = host_store.load_pen_authority_log(&gid).unwrap().unwrap();
    let host_kc = open_device_keychains(&host_dir).unwrap();
    let host_seed = hogman_cli::ops::load_or_init_master_seed(&host_kc).unwrap();
    let host_sk = hogman_dag::derive_pen_transport_key(&host_seed, &gid);

    let mut srv_ep_cfg = PenEndpointConfig::new(*gid.as_bytes(), *host_sk.as_bytes(), Vec::new());
    srv_ep_cfg.allow_relay_disabled = true;
    srv_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let srv_ep = ManagedPenEndpoint::bind(srv_ep_cfg).await.unwrap();

    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&srv_ep));
    opts.host_secret_key = Some(host_sk);
    let hostd_cfg = HostdConfig {
        group_id: gid,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: String::new(),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(rec.genesis_hash),
        pinned_pk_owner: Some(rec.genesis_pk_owner),
        min_owner_epoch: rec.min_owner_epoch,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        config_path: None,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 5_000,
    };
    let hostd = HostdServer::start_embedded(hostd_cfg, state, ShareCertResolver::new(), opts)
        .await
        .expect("start_embedded");
    let cancel = CancellationToken::new();
    let run_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    // Disable ALPN_WEB on the shared endpoint while keeping ALPN_REVOCATION_PUSH active.
    srv_ep
        .set_alpns(vec![ALPN_REVOCATION_PUSH.to_vec()])
        .expect("disable ALPN_WEB");

    let peer_kc = open_device_keychains(&peer_dir).unwrap();
    let peer_seed = hogman_cli::ops::load_or_init_master_seed(&peer_kc).unwrap();
    let peer_sk = hogman_dag::derive_pen_transport_key(&peer_seed, &gid);
    let mut cli_ep_cfg = PenEndpointConfig::new(*gid.as_bytes(), *peer_sk.as_bytes(), Vec::new());
    cli_ep_cfg.allow_relay_disabled = true;
    cli_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let cli_ep = ManagedPenEndpoint::bind(cli_ep_cfg).await.unwrap();

    // Dialing disabled ALPN_WEB must fail cleanly (rejected at ALPN negotiation or dropped).
    let connect_res = tokio::time::timeout(
        Duration::from_secs(3),
        cli_ep.connect(srv_ep.local_addr(), ALPN_WEB),
    )
    .await
    .expect("ALPN_WEB dial must not hang");
    assert!(
        connect_res.is_err(),
        "disabled ALPN_WEB must be rejected, got {connect_res:?}"
    );

    cancel.cancel();
    let _ = run_task.await;
    cli_ep.shutdown().await;
    srv_ep.shutdown().await;
    registry.shutdown().await;
}

// ============================================================================
// 5. G9: Cross-process daemon.lock + live DaemonRuntime legacy acme/key cutover
// ============================================================================

#[tokio::test]
async fn e2e_g9_daemon_lock_and_live_legacy_hostd_cutover_migration() {
    let tmp = TempDirGuard::new("g9-live");
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "cutpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "macmini",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let (backend_addr, cancel_be) = spawn_test_http_backend("cutover-ok", Arc::clone(&hits)).await;
    let fqdn = format!("app--cutpen.{TEST_APEX}");

    let _ = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "app",
            &format!("http://{backend_addr}"),
            "--pen",
            "cutpen",
            "--no-wait",
        ],
    )
    .await;

    // Seed legacy workstation layout: <state_dir>/hostd.json, <state_dir>/hostd.key, and
    // <state_dir>/acme/ containing the cached single-SAN cert!
    let legacy_hostd_json = state_dir.join("hostd.json");
    let legacy_hostd_key = state_dir.join("hostd.key");
    let legacy_acme = state_dir.join("acme");
    let cert_der = store_self_signed_cert_in_pen_acme(&legacy_acme, &fqdn);
    std::fs::write(
        &legacy_hostd_json,
        serde_json::json!({ "group_id": gid.to_hex() }).to_string(),
    )
    .unwrap();
    std::fs::write(
        &legacy_hostd_key,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    )
    .unwrap();

    // Start DaemonRuntime: must migrate <state_dir>/acme -> pens/<gid>/acme, start embedded
    // HostdServer using the migrated cert, and zeroize+unlink hostd.key & hostd.json!
    let mut cfg = DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let daemon = DaemonRuntime::start(cfg.clone())
        .await
        .expect("first DaemonRuntime starts and completes legacy cutover");

    assert!(is_daemon_lock_held(&state_dir));
    assert!(
        !legacy_acme.exists(),
        "legacy <state_dir>/acme must be moved"
    );
    assert!(
        state_dir
            .join("pens")
            .join(gid.to_hex())
            .join("acme")
            .is_dir(),
        "migrated per-pen acme directory must exist"
    );
    assert!(
        !legacy_hostd_key.exists(),
        "legacy hostd.key must be zeroized & unlinked after cutover"
    );
    assert!(
        !legacy_hostd_json.exists(),
        "legacy hostd.json must be unlinked after cutover"
    );

    // Migrated cert works immediately on G1 self-dial!
    let proxy_addr = daemon.pen_proxy_addr(&gid).await.unwrap();
    let (st, _, body) =
        connect_via_blind_proxy_tls_http1(proxy_addr, &fqdn, &fqdn, cert_der, false)
            .await
            .expect("self-dial must succeed using migrated per-pen ACME cert");
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "cutover-ok");

    // Second DaemonRuntime::start on the SAME state_dir MUST fail closed on daemon.lock!
    let dup_err = DaemonRuntime::start(cfg)
        .await
        .expect_err("second DaemonRuntime on same state_dir MUST fail closed");
    assert!(
        dup_err
            .to_string()
            .contains("another hogman daemon is already running"),
        "unexpected duplicate daemon error: {dup_err}"
    );

    daemon.shutdown().await;
    assert!(
        !is_daemon_lock_held(&state_dir),
        "daemon.lock must be released after shutdown"
    );

    cancel_be.cancel();
    registry.shutdown().await;
}

// ============================================================================
// 6. S1 / S2 / S3 / S7: Sealed top-of-main() `hogman hostd` binary subprocess tests
// ============================================================================

#[tokio::test]
async fn e2e_s1_s2_s3_s7_sealed_hogman_hostd_subprocess_isolation() {
    let tmp = TempDirGuard::new("sealed-bin");

    // S7: Top-level `hogman --help` hides `hostd` from casual pen sharing help.
    let mut help_cmd = std::process::Command::new(hogman_bin());
    help_cmd.arg("--help").env("NO_COLOR", "1");
    let help_out = run_std_command_timeout(
        "s7 hogman --help",
        help_cmd,
        DEFAULT_SUBPROCESS_TIMEOUT,
    )
    .await;
    assert!(help_out.status.success());
    let help_text = &help_out.stdout;
    assert!(
        !help_text
            .lines()
            .any(|l| l.trim_start().starts_with("hostd")),
        "S7: top-level `hogman --help` must hide `hostd`:\n{help_text}"
    );

    // S3: `hogman hostd update` exits non-zero without touching client/updater code.
    let mut update_cmd = std::process::Command::new(hogman_bin());
    update_cmd.args(["hostd", "update"]).env_clear();
    let update_out = run_std_command_timeout(
        "s3 hogman hostd update",
        update_cmd,
        DEFAULT_SUBPROCESS_TIMEOUT,
    )
    .await;
    assert!(
        !update_out.status.success(),
        "S3: `hogman hostd update` must exit non-zero"
    );

    // `hogman hostd --version` exits 0 with crate version (with env cleared!).
    let mut ver_cmd = std::process::Command::new(hogman_bin());
    ver_cmd.args(["hostd", "--version"]).env_clear();
    let ver_out = run_std_command_timeout(
        "hogman hostd --version",
        ver_cmd,
        DEFAULT_SUBPROCESS_TIMEOUT,
    )
    .await;
    assert!(ver_out.status.success());
    let ver_text = &ver_out.stdout;
    assert!(
        ver_text.contains(env!("CARGO_PKG_VERSION")),
        "expected crate version in `hogman hostd --version`, got: {ver_text}"
    );

    // `hogman service {install,start,restart} --hostd` fail clearly explaining unification.
    let svc_state = tmp.path().join("svc-state");
    for subcmd in ["install", "start", "restart"] {
        let (ok, _stdout, stderr) = run_hogman(&svc_state, &["service", subcmd, "--hostd"]).await;
        assert!(!ok, "`hogman service {subcmd} --hostd` must exit non-zero");
        assert!(
            stderr.contains("unified into `hogman daemon`")
                && stderr.contains("hogman hostd serve"),
            "unexpected error for `hogman service {subcmd} --hostd`: {stderr}"
        );
    }

    // S1 / S2: Generate a valid standalone hostd.json + hostd.key, then run
    // `hogman hostd serve --config ...` with:
    //   (a) HOME, XDG_STATE_HOME, XDG_CONFIG_HOME, HOGMAN_STATE_DIR completely unset
    //   (b) HOME=/nonexistent/unwritable
    // verifying it boots cleanly, writes hostd.pid, and creates ZERO client state files!
    let setup_dir = tmp.path().join("setup");
    std::fs::create_dir_all(&setup_dir).unwrap();
    let init = run_hogman_json(
        &setup_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "sealedpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "ops",
            "--device-name",
            "sealed-srv",
            "--offline",
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let sealed_dir = tmp.path().join("sealed-run");
    std::fs::create_dir_all(&sealed_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sealed_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let hostd_cfg_path = sealed_dir.join("hostd.json");
    let hostd_key_path = sealed_dir.join("hostd.key");
    let pid_path = sealed_dir.join("hostd.pid");
    let log_copy_path = sealed_dir.join("authority.json");
    std::fs::copy(
        setup_dir
            .join("logs")
            .join(format!("{}.json", gid.to_hex())),
        &log_copy_path,
    )
    .unwrap();

    let mut store = ClientStore::open(setup_dir.clone()).unwrap();
    let kc = open_device_keychains(&setup_dir).unwrap();
    init_hostd_config(
        &mut store,
        &kc,
        InitHostdConfigRequest {
            pen: gid.to_hex(),
            out_path: hostd_cfg_path.clone(),
            key_out_path: hostd_key_path.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            allow_insecure_http: true,
            force: false,
        },
    )
    .expect("init_hostd_config for sealed test");

    // Patch config to point strictly inside sealed_dir (no reference to setup_dir or client state).
    let mut cfg_doc: Value =
        serde_json::from_slice(&std::fs::read(&hostd_cfg_path).unwrap()).unwrap();
    cfg_doc["authority_log_path"] = Value::String(log_copy_path.display().to_string());
    cfg_doc["shares_file"] = Value::Null;
    cfg_doc["pid_file"] = Value::String(pid_path.display().to_string());
    cfg_doc["registry_watch"] = Value::Null;
    cfg_doc["allowed_relay_urls"] = Value::Array(Vec::new());
    cfg_doc["allow_relay_disabled"] = Value::Bool(true);
    std::fs::write(
        &hostd_cfg_path,
        serde_json::to_vec_pretty(&cfg_doc).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hostd_cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    for (label, home_val) in [
        ("unset-env", None),
        (
            "unwritable-home",
            Some("/nonexistent/unwritable-hogman-home"),
        ),
    ] {
        let _ = std::fs::remove_file(&pid_path);
        let mut cmd = std::process::Command::new(hogman_bin());
        cmd.env_clear().args([
            "hostd",
            "serve",
            "--config",
            hostd_cfg_path.to_str().unwrap(),
            "--allow-insecure-http",
        ]);
        if let Some(h) = home_val {
            cmd.env("HOME", h);
        }
        let mut child = TestChildGuard::spawn(format!("sealed-hostd-{label}"), cmd);

        let started = wait_until(Duration::from_secs(12), || async { pid_path.is_file() }).await;
        if !started {
            child
                .kill_and_wait(
                    &format!("kill sealed hostd after startup timeout ({label})"),
                    Duration::from_secs(10),
                )
                .await;
            panic!(
                "S1/S2 ({label}): sealed `hogman hostd serve` failed to write pid_file:\nstdout:\n{}\nstderr:\n{}",
                child.captured_stdout(),
                child.captured_stderr(),
            );
        }

        child
            .kill_and_wait(
                &format!("stop sealed hostd ({label})"),
                Duration::from_secs(10),
            )
            .await;

        // Verify ZERO client state artifacts were created in sealed_dir!
        for forbidden in [
            "client_state.json",
            "daemon.lock",
            "daemon.log",
            "keys",
            "config.json",
        ] {
            assert!(
                !sealed_dir.join(forbidden).exists(),
                "S2 ({label}): sealed `hogman hostd serve` must NEVER create client file {forbidden}"
            );
        }
    }
}

// ============================================================================
// 7. Adversarial Red-Team Regression Tests (P1-1, P1-2, P1-3, P2-2, P2-3, P2-4)
// ============================================================================

#[tokio::test]
async fn e2e_p1_1_empty_bind_addrs_bound_sockets_immediately_forbidden_ipv4_and_ipv6() {
    use std::net::Ipv6Addr;

    let tmp = TempDirGuard::new("p1-1-bound-sockets");
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let init = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "bindpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "box1",
            "--offline",
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    // Start DaemonRuntime with EMPTY bind_addrs (default OS wildcard IPv4 + IPv6 bind).
    let mut cfg = DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = Vec::new();
    let daemon = DaemonRuntime::start(cfg)
        .await
        .expect("daemon start with default empty bind_addrs");

    let bound_sockets = daemon
        .pen_bound_sockets(&gid)
        .await
        .expect("active pen bound_sockets");
    assert!(
        !bound_sockets.is_empty(),
        "endpoint.bound_sockets() must report actual OS-bound sockets synchronously"
    );

    let forbidden = daemon.dial_guard().snapshot_forbidden_ports();
    for addr in &bound_sockets {
        let port = addr.port();
        assert_ne!(port, 0, "OS-bound socket port must be non-zero");
        assert!(
            forbidden.contains(&port),
            "bound socket {addr} port {port} must be immediately present in DialGuard forbidden ports: {forbidden:?}"
        );
        // Must be blocked on BOTH IPv4 loopback and IPv6 loopback!
        let v4_err = daemon.dial_guard().validate_dial_addrs(
            "127.0.0.1",
            vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))],
            &UpstreamPolicy::default(),
            Some(port),
        );
        assert!(
            matches!(v4_err, Err(HostdError::Ssrf(_))),
            "bound socket port {port} must be blocked on 127.0.0.1, got {v4_err:?}"
        );
        let v6_err = daemon.dial_guard().validate_dial_addrs(
            "::1",
            vec![SocketAddr::from((Ipv6Addr::LOCALHOST, port))],
            &UpstreamPolicy::default(),
            Some(port),
        );
        assert!(
            matches!(v6_err, Err(HostdError::Ssrf(_))),
            "bound socket port {port} must be blocked on [::1], got {v6_err:?}"
        );
    }

    daemon.shutdown().await;

    // Also verify standalone HostdServer::start with empty bind_addrs registers all bound_sockets().
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let rec = store.get_pen(&gid).unwrap().clone();
    let state = store.load_pen_authority_log(&gid).unwrap().unwrap();
    let kc = open_device_keychains(&state_dir).unwrap();
    let seed = hogman_cli::ops::load_or_init_master_seed(&kc).unwrap();
    let sk = hogman_dag::derive_pen_transport_key(&seed, &gid);

    let standalone_cfg = HostdConfig {
        group_id: gid,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: hex::encode(sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(rec.genesis_hash),
        pinned_pk_owner: Some(rec.genesis_pk_owner),
        min_owner_epoch: rec.min_owner_epoch.max(1),
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: Vec::new(),
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        config_path: None,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 5_000,
    };
    let hostd = HostdServer::start(standalone_cfg, state, ShareCertResolver::new())
        .await
        .expect("standalone HostdServer::start with empty bind_addrs");
    let hostd_bound = hostd.endpoint().bound_sockets();
    assert!(!hostd_bound.is_empty());
    let hostd_forbidden = hostd.dial_guard().snapshot_forbidden_ports();
    let policy_forbidden = hostd.forbidden_self_ports();
    for addr in &hostd_bound {
        let port = addr.port();
        assert!(hostd_forbidden.contains(&port));
        assert!(policy_forbidden.contains(&port));
        assert!(matches!(
            hostd.dial_guard().validate_dial_addrs(
                "::1",
                vec![SocketAddr::from((Ipv6Addr::LOCALHOST, port))],
                &UpstreamPolicy::default(),
                Some(port),
            ),
            Err(HostdError::Ssrf(_))
        ));
    }
    hostd.endpoint().shutdown().await;
}

#[tokio::test]
async fn e2e_p1_2_self_dial_drop_guard_cancels_hung_backend_and_releases_permits() {
    use hogman_cli::blind_proxy::{IrohPenTunnelDialer, PenTunnelDialer, ShareHostResolver};
    use hogman_dag::names::ShareLabel;
    use hogman_net::transport::PeerEndpointAddr;
    use tokio::sync::Notify;

    let tmp = TempDirGuard::new("p1-2-drop-guard");
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let init = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "hungpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "box1",
            "--offline",
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    // Spawn a local HTTP backend where `/hang` holds the response open indefinitely
    // and `/fast` responds immediately with 200 OK.
    let hang_reached = Arc::new(Notify::new());
    let hang_release = Arc::new(Notify::new());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let backend_addr = listener.local_addr().unwrap();
    let backend_cancel = CancellationToken::new();
    {
        let hang_reached = Arc::clone(&hang_reached);
        let hang_release = Arc::clone(&hang_release);
        let cancel = backend_cancel.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((tcp, _)) = accepted else { break };
                let hang_reached = Arc::clone(&hang_reached);
                let hang_release = Arc::clone(&hang_release);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hang_reached = Arc::clone(&hang_reached);
                        let hang_release = Arc::clone(&hang_release);
                        async move {
                            if req.uri().path() == "/hang" {
                                hang_reached.notify_one();
                                hang_release.notified().await;
                            }
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(bytes::Bytes::from_static(b"fast-ok")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });
    }

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let rec = store.get_pen(&gid).unwrap().clone();
    let state = store.load_pen_authority_log(&gid).unwrap().unwrap();
    let kc = open_device_keychains(&state_dir).unwrap();
    let seed = hogman_cli::ops::load_or_init_master_seed(&kc).unwrap();
    let sk = hogman_dag::derive_pen_transport_key(&seed, &gid);

    let mut ep_cfg = PenEndpointConfig::new(*gid.as_bytes(), *sk.as_bytes(), Vec::new());
    ep_cfg.allow_relay_disabled = true;
    ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let endpoint = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();

    let fqdn = format!("slow--hungpen.{TEST_APEX}");
    let cert_key = rcgen::generate_simple_self_signed(vec![fqdn.clone()]).unwrap();
    let cert_der = cert_key.cert.der().clone();
    let certified = hogman_acme::build_certified_key(
        &cert_key.cert.pem(),
        &cert_key.signing_key.serialize_pem(),
    )
    .unwrap();
    let cert_resolver = ShareCertResolver::new();
    cert_resolver.insert_cert(&fqdn, certified);

    // Configure strict caps: max_streams_per_peer = 1, max_requests_per_share = 1!
    // Any leaked permit would immediately self-DoS the next request!
    let mut opts = EmbeddedHostdOptions::new(Arc::clone(&endpoint));
    opts.host_secret_key = Some(hogman_dag::Ed25519SecretKey::from_bytes(*sk.as_bytes()));
    let hostd_cfg = HostdConfig {
        group_id: gid,
        pen_apex: TEST_APEX.to_owned(),
        host_secret_key_hex: String::new(),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(rec.genesis_hash),
        pinned_pk_owner: Some(rec.genesis_pk_owner),
        min_owner_epoch: rec.min_owner_epoch.max(1),
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: None,
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        config_path: None,
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 1,
        max_requests_per_share: 1,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 5_000,
    };
    let hostd = HostdServer::start_embedded(hostd_cfg, state, cert_resolver, opts)
        .await
        .expect("start_embedded");
    hostd
        .set_shares_from_configs(vec![ShareConfig {
            fqdn: fqdn.clone(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: url::Url::parse(&format!("http://{backend_addr}")).unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }])
        .unwrap();

    #[derive(Debug)]
    struct StaticSelfResolver(PeerEndpointAddr);
    impl ShareHostResolver for StaticSelfResolver {
        fn resolve_host(&self, _label: &ShareLabel) -> Option<PeerEndpointAddr> {
            Some(self.0.clone())
        }
    }

    let host_cancel = CancellationToken::new();
    let captured_tokens = Arc::new(std::sync::Mutex::new(Vec::<CancellationToken>::new()));
    let opener_tokens = Arc::clone(&captured_tokens);
    let opener_hostd = Arc::clone(&hostd);
    let opener_cancel = host_cancel.clone();
    let dialer = IrohPenTunnelDialer::new(
        Arc::clone(&endpoint),
        Arc::new(StaticSelfResolver(endpoint.local_addr())),
    )
    .with_self_dial_opener(Arc::new(move |server_stream| {
        let child = opener_cancel.child_token();
        opener_tokens.lock().unwrap().push(child.clone());
        drop(opener_hostd.handle_self_dial_web_stream(server_stream, child.clone()));
        Ok(child)
    }));

    let label = ShareLabel::parse_fqdn(&fqdn, TEST_APEX).unwrap();
    let build_tls_connector = |cert: CertificateDer<'static>| {
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(tls_cfg))
    };

    // 1. Open self-dial stream to `/hang`, wait until backend holds response open, then drop
    //    the client stream -> `stream_cancel` MUST fire immediately and release BOTH share
    //    and per-peer permits!
    {
        let client_stream = dialer
            .dial_share(label.clone(), fqdn.clone())
            .await
            .expect("dial self-dial stream");
        let tls = build_tls_connector(cert_der.clone())
            .connect(ServerName::try_from(fqdn.clone()).unwrap(), client_stream)
            .await
            .expect("TLS connect over self-dial");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .expect("h1 handshake");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .version(Version::HTTP_11)
            .uri("/hang")
            .header(header::HOST, &fqdn)
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let in_flight = tokio::spawn(async move { sender.send_request(req).await });

        tokio::time::timeout(Duration::from_secs(3), hang_reached.notified())
            .await
            .expect("hung backend must receive request");
        assert_eq!(
            hostd.http_proxy().tracked_peer_semaphore_count(),
            1,
            "peer permit must be held while request is in-flight"
        );

        let token_1 = captured_tokens.lock().unwrap()[0].clone();
        assert!(
            !token_1.is_cancelled(),
            "stream_cancel must not fire while stream is still open"
        );

        // Drop the client connection (aborts conn_task which drops SelfDialClientStream).
        in_flight.abort();
        conn_task.abort();
        let _ = conn_task.await;
        let _ = in_flight.await;

        assert!(
            token_1.is_cancelled(),
            "dropping SelfDialClientStream MUST cancel stream_cancel immediately"
        );
    }

    // Both per-peer and per-share permits must be released promptly!
    let permits_released = wait_until(Duration::from_secs(2), || async {
        hostd.http_proxy().tracked_peer_semaphore_count() == 0
    })
    .await;
    assert!(
        permits_released,
        "per-peer stream permit must be released promptly after SelfDialClientStream drop"
    );

    // 2. With max_streams_per_peer = 1 and max_requests_per_share = 1, a fresh self-dial
    //    request to `/fast` MUST succeed with 200 OK (zero leaked share or peer permits!).
    {
        let client_stream = dialer
            .dial_share(label.clone(), fqdn.clone())
            .await
            .expect("second self-dial stream must succeed");
        let tls = build_tls_connector(cert_der)
            .connect(ServerName::try_from(fqdn.clone()).unwrap(), client_stream)
            .await
            .expect("second TLS handshake");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .expect("second h1 handshake");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .version(Version::HTTP_11)
            .uri("/fast")
            .header(header::HOST, &fqdn)
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(3), sender.send_request(req))
            .await
            .expect("second request must not time out")
            .expect("second request must succeed");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "second request must get 200 OK (not 503 share busy or 403 peer cap)"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"fast-ok");
        conn_task.abort();
    }

    // 3. Also verify that if `preamble.write_to` fails immediately (server drops stream),
    //    `SelfDialClientStream` drop-guard STILL cancels `stream_cancel` immediately!
    let fail_token = CancellationToken::new();
    let fail_token_check = fail_token.clone();
    let failing_dialer = IrohPenTunnelDialer::new(
        Arc::clone(&endpoint),
        Arc::new(StaticSelfResolver(endpoint.local_addr())),
    )
    .with_self_dial_opener(Arc::new(move |server_stream| {
        drop(server_stream); // Force preamble.write_to(&mut client_stream) to fail with BrokenPipe!
        Ok(fail_token.clone())
    }));
    let err = failing_dialer.dial_share(label, fqdn).await;
    assert!(
        err.is_err(),
        "preamble write to closed server half must fail"
    );
    assert!(
        fail_token_check.is_cancelled(),
        "stream_cancel MUST be cancelled when preamble.write_to fails"
    );

    hang_release.notify_waiters();
    backend_cancel.cancel();
    host_cancel.cancel();
    endpoint.shutdown().await;
}

#[tokio::test]
async fn e2e_p1_3_acme_disk_certs_deleted_on_demotion_live_and_offline_and_self_revoke() {
    let tmp = TempDirGuard::new("p1-3-acme-cleanup");
    let owner_dir = tmp.path().join("owner");
    let member_dir = tmp.path().join("member");
    std::fs::create_dir_all(&owner_dir).unwrap();
    std::fs::create_dir_all(&member_dir).unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    // Owner initializes pen.
    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "certpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "ownerbox",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    // Enroll member as a host (`is_host=true`) and sync.
    let (member_pk, _) = common::enroll_direct_for_e2e(
        &owner_dir,
        &member_dir,
        "certpen",
        &reg_url,
        "bob",
        "bobhost",
        true,
        false,
    )
    .await;
    let _ = run_hogman_json(
        &member_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "certpen",
        ],
    )
    .await;

    let hits = Arc::new(AtomicUsize::new(0));
    let (backend_addr, cancel_be) = spawn_test_http_backend("cert-ok", Arc::clone(&hits)).await;
    let fqdn = format!("app--certpen.{TEST_APEX}");
    let member_acme_dir = member_dir.join("pens").join(gid.to_hex()).join("acme");

    // Configure local share + cached cert on member_dir so embedded HostdServer starts live.
    let _ = run_hogman_json(
        &member_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "app",
            &format!("http://{backend_addr}"),
            "--pen",
            "certpen",
            "--no-wait",
        ],
    )
    .await;
    let _ = store_self_signed_cert_in_pen_acme(&member_acme_dir, &fqdn);
    assert!(
        AcmeStorage::open(&member_acme_dir)
            .unwrap()
            .load_cert(&fqdn)
            .unwrap()
            .is_some(),
        "cached cert must exist before demotion"
    );

    let mut member_cfg = DaemonConfig::new(member_dir.clone());
    member_cfg.allow_insecure_http = true;
    member_cfg.allow_relay_disabled = true;
    member_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let member_daemon = DaemonRuntime::start(member_cfg.clone())
        .await
        .expect("start member daemon");
    assert!(
        member_daemon.is_pen_hosting(&gid).await,
        "member daemon must be hosting live before demotion"
    );

    // Case 1: Live embedded host demotion (`SetDeviceHost(false)`).
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "server",
            "disable",
            "bob",
            "bobhost",
            "--pen",
            "certpen",
        ],
    )
    .await;
    member_daemon
        .trigger_sync("certpen")
        .await
        .expect("member daemon syncs SetDeviceHost(false)");
    assert!(
        !member_daemon.is_pen_hosting(&gid).await,
        "embedded host must stop after SetDeviceHost(false)"
    );
    assert!(
        member_daemon.pen_proxy_addr(&gid).await.is_some(),
        "G2: outbound proxy must stay alive after demotion"
    );
    assert!(
        AcmeStorage::open(&member_acme_dir)
            .unwrap()
            .load_cert(&fqdn)
            .unwrap()
            .is_none(),
        "P1-3: cached ACME cert/key files MUST be deleted on live SetDeviceHost(false)"
    );

    // Case 2: Offline demotion (`existing_server == None` when reconciling SetDeviceHost(false)).
    let _ = store_self_signed_cert_in_pen_acme(&member_acme_dir, &fqdn);
    assert!(
        AcmeStorage::open(&member_acme_dir)
            .unwrap()
            .load_cert(&fqdn)
            .unwrap()
            .is_some()
    );
    member_daemon
        .refresh_from_store()
        .await
        .expect("reconcile demoted pen with existing_server == None");
    assert!(
        AcmeStorage::open(&member_acme_dir)
            .unwrap()
            .load_cert(&fqdn)
            .unwrap()
            .is_none(),
        "P1-3: cached ACME cert/key files MUST be deleted on offline SetDeviceHost(false) reconcile"
    );

    // Case 3: Confirmed `RevokeDevice(self)` deletes cached ACME cert/key files on teardown.
    // Re-promote member briefly so it has a live cert, then revoke it (`hogman kick`).
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "server",
            "enable",
            "bob",
            "bobhost",
            "--pen",
            "certpen",
        ],
    )
    .await;
    let _ = store_self_signed_cert_in_pen_acme(&member_acme_dir, &fqdn);
    member_daemon
        .trigger_sync("certpen")
        .await
        .expect("member syncs re-promotion");
    assert!(member_daemon.is_pen_hosting(&gid).await);
    assert!(
        AcmeStorage::open(&member_acme_dir)
            .unwrap()
            .load_cert(&fqdn)
            .unwrap()
            .is_some()
    );

    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "certpen",
            &member_pk.to_hex(),
            "--yes",
        ],
    )
    .await;
    // Deliver the verified owner-signed Layer-0 entries (including RevokeDevice(member_pk))
    // so member confirms self-revocation cryptographically (zero unsigned-403 cloud kill-switch).
    let owner_entries = {
        let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
        let owner_state = owner_store
            .load_pen_authority_log(&gid)
            .unwrap()
            .expect("owner authority log");
        (1..=owner_state.head_seq())
            .map(|seq| (owner_state.entry(seq).unwrap().clone(), None))
            .collect::<Vec<_>>()
    };
    let rev_out = member_daemon
        .ingest_verified_layer0_entries(&gid, owner_entries)
        .await
        .expect("member daemon ingests verified RevokeDevice(self)");
    assert!(rev_out.revoked && rev_out.layer0_revocation_confirmed);
    assert!(member_daemon.pen_proxy_addr(&gid).await.is_none());
    assert!(
        AcmeStorage::open(&member_acme_dir)
            .unwrap()
            .load_cert(&fqdn)
            .unwrap()
            .is_none(),
        "P1-3: cached ACME cert/key files MUST be deleted on confirmed RevokeDevice(self)"
    );

    member_daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}

#[tokio::test]
async fn e2e_p2_2_failed_embedded_host_startup_preserves_legacy_hostd_files_for_rollback() {
    let tmp = TempDirGuard::new("p2-2-rollback-safe");
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let init = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "rollpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "box1",
            "--offline",
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    // Write a corrupt `pens/<gid>/shares.json` (mode 0600) so embedded HostdServer fails to start.
    let shares_path = default_shares_file_path(&state_dir, &gid);
    std::fs::create_dir_all(shares_path.parent().unwrap()).unwrap();
    std::fs::write(&shares_path, b"{ this is not valid json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&shares_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Seed legacy hostd.json and hostd.key for this pen.
    let legacy_json_path = state_dir.join("hostd.json");
    let legacy_key_path = state_dir.join("hostd.key");
    let legacy_json_body = serde_json::json!({ "group_id": gid.to_hex() }).to_string();
    let legacy_key_body = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n";
    std::fs::write(&legacy_json_path, &legacy_json_body).unwrap();
    std::fs::write(&legacy_key_path, legacy_key_body).unwrap();

    let mut cfg = DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let daemon = DaemonRuntime::start(cfg)
        .await
        .expect("daemon starts even when embedded hosting fails for corrupt shares.json");

    assert!(
        daemon.pen_proxy_addr(&gid).await.is_some(),
        "outbound pen proxy should still be running"
    );
    assert!(
        !daemon.is_pen_hosting(&gid).await,
        "embedded HostdServer must NOT have started with corrupt shares.json"
    );
    assert!(
        legacy_key_path.is_file(),
        "P2-2: legacy hostd.key MUST remain intact for rollback when embedded host fails to start"
    );
    assert!(
        legacy_json_path.is_file(),
        "P2-2: legacy hostd.json MUST remain intact for rollback when embedded host fails to start"
    );
    assert_eq!(
        std::fs::read_to_string(&legacy_key_path).unwrap(),
        legacy_key_body
    );
    assert_eq!(
        std::fs::read_to_string(&legacy_json_path).unwrap(),
        legacy_json_body
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn e2e_p2_3_equivocation_push_to_embedded_host_freezes_daemon_and_tears_down_pen() {
    use hogman_cli::state::{KeychainSlot, KeychainStore, PenLifecycleStatus};
    use hogman_dag::{LogOp, PROTOCOL_VERSION, SetDeviceHostOp, SigAlg, UnsignedLogEntry};
    use hogman_hostd::acl::{LogPushItem, send_direct_log_push};
    use hogman_net::transport::PeerConnection;

    let tmp = TempDirGuard::new("p2-3-equiv-push");
    let host_dir = tmp.path().join("host");
    let peer_dir = tmp.path().join("peer");
    std::fs::create_dir_all(&host_dir).unwrap();
    std::fs::create_dir_all(&peer_dir).unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "equivpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "hostbox",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    // Enroll a remote peer (creating seq 2 authored by pk_owner in owner_epoch 1).
    let (peer_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &peer_dir, "equivpen", &reg_url, "bob", "bobbox", false, false,
    )
    .await;
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "equivpen",
        ],
    )
    .await;

    // Configure a local share on host_dir so embedded HostdServer starts listening on
    // ALPN_REVOCATION_PUSH!
    let hits = Arc::new(AtomicUsize::new(0));
    let (backend_addr, cancel_be) = spawn_test_http_backend("equiv-ok", Arc::clone(&hits)).await;
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "app",
            &format!("http://{backend_addr}"),
            "--pen",
            "equivpen",
            "--no-wait",
        ],
    )
    .await;

    let mut cfg = DaemonConfig::new(host_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let daemon = DaemonRuntime::start(cfg)
        .await
        .expect("start host daemon with embedded hostd");
    assert!(daemon.is_pen_hosting(&gid).await);
    let host_addr = daemon.pen_local_addr(&gid).await.expect("host local addr");

    // Forge an active-epoch conflicting owner-signed entry at seq 2 (different op than
    // committed AddDevice(peer_pk), same prev_hash = genesis_hash, same owner_epoch = 1).
    let conflicting_seq2 = {
        let mut store = ClientStore::open(host_dir.clone()).unwrap();
        let state = store.load_pen_authority_log(&gid).unwrap().unwrap();
        assert!(state.head_seq() >= 2);
        let genesis_hash = state.genesis_hash();
        let host_kc = open_device_keychains(&host_dir).unwrap();
        let owner_sk = hogman_cli::ops::load_owner_secret_key(&host_kc, gid).unwrap();
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: genesis_hash,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: peer_pk,
                is_host: true,
            }),
        }
        .sign(&owner_sk)
        .unwrap()
    };

    // Connect as the authorized peer over live ALPN_REVOCATION_PUSH and push the conflicting entry!
    let peer_kc = open_device_keychains(&peer_dir).unwrap();
    let peer_seed = hogman_cli::ops::load_or_init_master_seed(&peer_kc).unwrap();
    let peer_sk = hogman_dag::derive_pen_transport_key(&peer_seed, &gid);
    let mut cli_ep_cfg = PenEndpointConfig::new(*gid.as_bytes(), *peer_sk.as_bytes(), Vec::new());
    cli_ep_cfg.allow_relay_disabled = true;
    cli_ep_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let cli_ep = ManagedPenEndpoint::bind(cli_ep_cfg).await.unwrap();

    let conn = cli_ep
        .connect(host_addr, ALPN_REVOCATION_PUSH)
        .await
        .expect("peer connects to embedded host ALPN_REVOCATION_PUSH");
    let (send, recv) = conn.open_bi().await.expect("open push bi-stream");
    let bi = hogman_cli::blind_proxy::JoinedBiStream::new(send, recv);
    let item = LogPushItem::from_entry(&conflicting_seq2, None).unwrap();
    let push_start = std::time::Instant::now();
    // Host rejects the push with Equivocation after freezing AND forwards the proof to the daemon!
    let push_res = send_direct_log_push(bi, vec![item]).await;
    let push_res_diag = format!("{push_res:?}");
    drop(conn);

    // Wait for daemon to tear down the pen's proxy + endpoint AND finish persisting
    // PenLifecycleStatus::Frozen, frozen authority log, and wiped GMK (avoids racing
    // in-memory teardown vs on-disk persistence under parallel load).
    let daemon_ref = &daemon;
    let torn_down = wait_until(Duration::from_secs(15), || {
        let host_dir = host_dir.clone();
        async move {
            if daemon_ref.pen_proxy_addr(&gid).await.is_some()
                || daemon_ref.pen_local_addr(&gid).await.is_some()
            {
                return false;
            }
            let Ok(post_store) = ClientStore::open_readonly(host_dir.clone()) else {
                return false;
            };
            let is_frozen = post_store
                .get_pen(&gid)
                .is_some_and(|r| r.status == PenLifecycleStatus::Frozen { equiv_seq: 2 });
            if !is_frozen {
                return false;
            }
            let log_frozen = post_store
                .load_pen_authority_log_readonly(&gid)
                .ok()
                .flatten()
                .is_some_and(|st| st.is_frozen() && st.equiv_seq() == Some(2));
            if !log_frozen {
                return false;
            }
            let post_kc = open_hot_keychain_readonly(&host_dir);
            post_kc
                .load_hot_secret(&HotKeySlot::PenGmk(gid))
                .ok()
                .is_some_and(|s| s.is_none())
        }
    })
    .await;
    if !torn_down {
        let elapsed = push_start.elapsed();
        let proxy_addr = daemon.pen_proxy_addr(&gid).await;
        let local_addr = daemon.pen_local_addr(&gid).await;
        let (is_frozen, store_status_diag, log_frozen, log_diag) =
            match ClientStore::open_readonly(host_dir.clone()) {
                Ok(post_store) => {
                    let status = post_store.get_pen(&gid).map(|r| r.status.clone());
                    let is_frozen = status
                        .as_ref()
                        .is_some_and(|s| *s == PenLifecycleStatus::Frozen { equiv_seq: 2 });
                    let log_res = post_store.load_pen_authority_log_readonly(&gid);
                    let log_frozen = log_res
                        .as_ref()
                        .ok()
                        .and_then(|opt| opt.as_ref())
                        .is_some_and(|st| st.is_frozen() && st.equiv_seq() == Some(2));
                    let log_diag = match log_res {
                        Ok(Some(st)) => format!(
                            "Some(is_frozen={}, equiv_seq={:?}, head_seq={})",
                            st.is_frozen(),
                            st.equiv_seq(),
                            st.head_seq()
                        ),
                        Ok(None) => "None".to_owned(),
                        Err(err) => format!("Err({err})"),
                    };
                    (is_frozen, format!("{status:?}"), log_frozen, log_diag)
                }
                Err(err) => (
                    false,
                    format!("ClientStore::open_readonly Err({err})"),
                    false,
                    "unavailable".to_owned(),
                ),
            };
        let post_kc = open_hot_keychain_readonly(&host_dir);
        let gmk_present = match post_kc.load_hot_secret(&HotKeySlot::PenGmk(gid)) {
            Ok(Some(_)) => "true".to_owned(),
            Ok(None) => "false".to_owned(),
            Err(err) => format!("Err({err})"),
        };
        panic!(
            "P2-3: equivocation push to embedded host MUST tear down pen proxy + endpoint, persist Frozen, and wipe GMK\n  elapsed={elapsed:?}\n  push_res={push_res_diag}\n  proxy_addr={proxy_addr:?}\n  local_addr={local_addr:?}\n  is_frozen={is_frozen} (status={store_status_diag})\n  log_frozen={log_frozen} (log={log_diag})\n  gmk_present={gmk_present}"
        );
    }
    assert!(
        push_res.is_err(),
        "P2-3: embedded host must reject conflicting equivocation push (got {push_res_diag})"
    );

    // Verify ClientStore persisted PenLifecycleStatus::Frozen AND frozen authority log + wiped GMK!
    let mut post_store = ClientStore::open(host_dir.clone()).unwrap();
    let post_rec = post_store.get_pen(&gid).expect("pen record exists");
    assert_eq!(
        post_rec.status,
        PenLifecycleStatus::Frozen { equiv_seq: 2 },
        "ClientStore must persist Frozen {{ equiv_seq: 2 }}"
    );
    let reloaded_state = post_store
        .load_pen_authority_log(&gid)
        .unwrap()
        .expect("persisted authority log");
    assert!(
        reloaded_state.is_frozen() && reloaded_state.equiv_seq() == Some(2),
        "reloaded logs/<gid>.json must retain cryptographic equivocation freeze proof"
    );
    let post_kc = open_device_keychains(&host_dir).unwrap();
    assert!(
        post_kc
            .load_secret(&KeychainSlot::pen_gmk(gid))
            .unwrap()
            .is_none(),
        "pen GMK must be wiped on equivocation freeze"
    );

    let snap = daemon.current_native_snapshot().await;
    let pen_snap = snap.pens.iter().find(|p| p.pen == "equivpen").unwrap();
    assert_eq!(pen_snap.port, 0);
    assert!(!pen_snap.up);

    cli_ep.shutdown().await;
    daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_p2_4_shares_watcher_reloads_after_chmod_0600_fixes_0644_file() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDirGuard::new("p2-4-chmod-reload");
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &state_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "chmodpen",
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
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let (backend_addr, cancel_be) = spawn_test_http_backend("chmod-ok", Arc::clone(&hits)).await;
    let fqdn = format!("app--chmodpen.{TEST_APEX}");
    let cert_der = store_self_signed_cert_in_pen_acme(
        &state_dir.join("pens").join(gid.to_hex()).join("acme"),
        &fqdn,
    );

    let mut cfg = DaemonConfig::new(state_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    cfg.shares_watch_interval = Duration::from_millis(30);
    let daemon = DaemonRuntime::start(cfg)
        .await
        .expect("start daemon with fast shares watcher");
    assert!(!daemon.is_pen_hosting(&gid).await);

    // Write valid shares.json with UNSAFE mode 0644 -> watcher must reject it fail-closed.
    let shares_path = default_shares_file_path(&state_dir, &gid);
    let shares_file = LocalSharesFile {
        version: 1,
        pen_slug: Some("chmodpen".to_owned()),
        shares: vec![LocalShareSpec {
            slug: "app".to_owned(),
            fqdn: Some(fqdn.clone()),
            kind: LocalShareKind::Web,
            upstream_url: Some(format!("http://{backend_addr}")),
            upstream_host: None,
            upstream_ca_pem: None,
            upstream_cert_sha256: None,
            upstream_server_name: None,
            root_dir: None,
            allow_directory_listing: true,
            download_only: true,
            trusted_site: false,
            game_proto: None,
            backend_addr: None,
            identity_headers: LocalIdentityHeaderConfig::default(),
            set_cookie_guard: LocalSetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: None,
        }],
    };
    let pen_dir = shares_path.parent().unwrap();
    std::fs::create_dir_all(pen_dir).unwrap();
    std::fs::set_permissions(pen_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let staging_path = pen_dir.join("shares.json.tmp");
    let json_bytes = serde_json::to_vec_pretty(&shares_file).unwrap();
    std::fs::write(&staging_path, &json_bytes).unwrap();
    std::fs::set_permissions(&staging_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::rename(&staging_path, &shares_path).unwrap();

    // Give watcher multiple poll intervals to observe and reject the 0644 file.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !daemon.is_pen_hosting(&gid).await,
        "0644 shares.json must be rejected fail-closed"
    );

    // Fix ONLY permissions (`chmod 0600`) without touching contents or mtime!
    std::fs::set_permissions(&shares_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let started = wait_until(Duration::from_secs(3), || async {
        daemon.is_pen_hosting(&gid).await
    })
    .await;
    assert!(
        started,
        "P2-4: chmod 0600 on previously rejected 0644 shares.json MUST change SharesFileStamp and start embedded HostdServer"
    );

    let proxy_addr = daemon.pen_proxy_addr(&gid).await.unwrap();
    let (status, _, body) =
        connect_via_blind_proxy_tls_http1(proxy_addr, &fqdn, &fqdn, cert_der, false)
            .await
            .expect("self-dial must succeed once chmod 0600 reloaded shares.json");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "chmod-ok");

    daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}

// ============================================================================
// B1 (S6/I-151): DaemonRuntime::start refuses to activate pen endpoints when
// legacy hostd.json's pid_file names a live standalone hogman-hostd process.
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn e2e_b1_daemon_refuses_to_activate_endpoints_when_legacy_hostd_pid_file_is_live() {
    let tmp = TempDirGuard::new("b1-live-legacy-hostd-pid");
    let owner_dir = tmp.path().join("owner");
    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "b1pen",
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
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    // Seed legacy <state_dir>/acme, hostd.key, and hostd.json referencing a pid_file.
    let legacy_acme = owner_dir.join("acme");
    std::fs::create_dir_all(&legacy_acme).unwrap();
    std::fs::write(legacy_acme.join("sentinel.txt"), b"untouched").unwrap();
    let hostd_key = owner_dir.join("hostd.key");
    std::fs::write(&hostd_key, b"0".repeat(64)).unwrap();
    let pid_path = owner_dir.join("hostd.pid");
    let hostd_json = owner_dir.join("hostd.json");
    std::fs::write(
        &hostd_json,
        serde_json::json!({
            "group_id": gid.to_hex(),
            "pid_file": pid_path,
        })
        .to_string(),
    )
    .unwrap();

    let mut cfg = DaemonConfig::new(owner_dir.clone());
    cfg.allow_insecure_http = true;
    cfg.allow_relay_disabled = true;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    // Case 0: World/group-readable 0644 hostd.pid -> DaemonRuntime::start MUST fail closed
    // before migrating ACME or activating ANY endpoints!
    let mut sleep_cmd = std::process::Command::new("/bin/sleep");
    sleep_cmd.arg("30");
    let mut child = TestChildGuard::spawn("b1-legacy-sleep", sleep_cmd);
    let child_pid = child.pid();
    std::fs::write(&pid_path, format!("{child_pid}\n")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let mode_err = match DaemonRuntime::start(cfg.clone()).await {
        Ok(_) => panic!("DaemonRuntime::start must refuse unsafe 0644 legacy hostd.pid"),
        Err(err) => err,
    };
    assert!(
        mode_err.to_string().contains("unsafe permissions")
            && mode_err.to_string().contains("0644"),
        "expected unsafe permissions refusal for 0644 hostd.pid, got: {mode_err:#}"
    );
    assert!(
        legacy_acme.join("sentinel.txt").is_file(),
        "ACME directory must NOT be migrated on unsafe-mode hostd.pid refusal"
    );
    assert!(
        hostd_json.is_file() && hostd_key.is_file(),
        "legacy hostd.json and hostd.key must remain untouched on unsafe-mode refusal"
    );

    // Case 1: 0600 live hand-started process PID in hostd.pid (NO .lock file) ->
    // DaemonRuntime::start MUST refuse before migrating ACME or activating ANY endpoints!
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let err = match DaemonRuntime::start(cfg.clone()).await {
        Ok(_) => {
            panic!("DaemonRuntime::start must refuse while legacy hostd.pid names a live process")
        }
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains("refusing to activate pen endpoints")
            && err.to_string().contains(&child_pid.to_string()),
        "unexpected error: {err:#}"
    );
    assert!(
        legacy_acme.join("sentinel.txt").is_file(),
        "ACME directory must NOT be migrated while legacy hostd is live"
    );
    assert!(
        hostd_json.is_file() && hostd_key.is_file(),
        "legacy hostd.json and hostd.key must remain untouched on startup refusal"
    );

    // Stop the hand-started child process.
    child
        .kill_and_wait("b1 stop legacy sleep child", Duration::from_secs(10))
        .await;

    // Case 2: Active `hogman_hostd::config::write_pid_file` guard holding `<pid>.lock` ->
    // DaemonRuntime::start MUST also refuse!
    let _ = std::fs::remove_file(&pid_path);
    let pid_guard = hogman_hostd::config::write_pid_file(&pid_path).expect("write_pid_file");
    let lock_err = match DaemonRuntime::start(cfg.clone()).await {
        Ok(_) => panic!("DaemonRuntime::start must refuse while hostd.pid.lock is held"),
        Err(err) => err,
    };
    assert!(
        lock_err.to_string().contains("active lock"),
        "unexpected flock refusal error: {lock_err:#}"
    );
    drop(pid_guard);

    // Case 3: Once legacy hostd exits, DaemonRuntime::start succeeds, activates the pen endpoint,
    // migrates legacy ACME storage, and finalizes hostd.key/hostd.json cleanup!
    let daemon = DaemonRuntime::start(cfg)
        .await
        .expect("DaemonRuntime::start must succeed once legacy hostd exited");
    assert!(daemon.pen_proxy_addr(&gid).await.is_some());
    assert!(
        owner_dir
            .join("pens")
            .join(gid.to_hex())
            .join("acme")
            .join("sentinel.txt")
            .is_file(),
        "legacy ACME storage should migrate once legacy hostd is stopped"
    );
    assert!(!hostd_key.exists() && !hostd_json.exists());

    daemon.shutdown().await;
    registry.shutdown().await;
}

// ============================================================================
// D-112 / I-151 PR 3: `hogman game connect` daemon endpoint coordination over
// dedicated `0600` same-UID `ipc.sock` + `@swinherd` #5448 refcounted
// `forbidden_self_ports` (`DialGuard`) + revocation & fail-closed security.
// ============================================================================

#[cfg(unix)]
async fn bind_free_tcp_udp_same_non_denied_port() -> (TcpListener, tokio::net::UdpSocket, u16) {
    for _ in 0..64 {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        if hogman_net::is_denied_game_port(port) {
            continue;
        }
        if let Ok(udp) = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
            return (tcp, udp, port);
        }
    }
    panic!("failed to bind matching free loopback TCP+UDP non-denied port");
}

#[cfg(unix)]
async fn spawn_tcp_udp_game_echo_backend() -> (u16, CancellationToken) {
    let (tcp_listener, udp_socket, port) = bind_free_tcp_udp_same_non_denied_port().await;
    let cancel = CancellationToken::new();

    let tcp_cancel = cancel.clone();
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = tcp_cancel.cancelled() => break,
                res = tcp_listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else { break };
            let conn_cancel = tcp_cancel.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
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
            });
        }
    });

    let udp_cancel = cancel.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let recv = tokio::select! {
                biased;
                _ = udp_cancel.cancelled() => break,
                res = udp_socket.recv_from(&mut buf) => res,
            };
            let Ok((n, src)) = recv else { break };
            let _ = udp_socket.send_to(&buf[..n], src).await;
        }
    });

    (port, cancel)
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_d112_pr3_game_connect_daemon_coordination_tcp_udp_and_dial_guard_refcount() {
    use std::os::unix::fs::PermissionsExt;

    use hogman_cli::daemon::{
        DaemonIpcRequest, GameProtocolIpc, connect_game_via_daemon_ipc, default_ipc_socket_path,
    };

    let tmp = TempDirGuard::new("g3a");
    let host_dir = tmp.path().join("h");
    let client_dir = tmp.path().join("c");
    std::fs::create_dir_all(&host_dir).unwrap();
    std::fs::create_dir_all(&client_dir).unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    // 1. Initialize game pen on host (default hosting enabled) and enroll client peer.
    let init_game = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "gamepen",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "gamehost",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let game_gid = GroupId::from_hex(init_game["group_id"].as_str().unwrap()).unwrap();

    let (_client_pk, _) = common::enroll_direct_for_e2e(
        &host_dir,
        &client_dir,
        "gamepen",
        &reg_url,
        "bob",
        "bob-pc",
        false,
        false,
    )
    .await;

    // 2. Host publishes a real TCP+UDP Direct-Only game share on a local echo backend.
    let (game_be_port, cancel_game_be) = spawn_tcp_udp_game_echo_backend().await;
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "valheim",
            &format!("127.0.0.1:{game_be_port}"),
            "--game",
            "tcp_udp",
            "--pen",
            "gamepen",
            "--no-wait",
        ],
    )
    .await;
    let game_fqdn = format!("valheim--gamepen.{TEST_APEX}");

    // Sync client so it has verified Layer-0 authority state + SignedHostShares.
    let _ = run_hogman_json(
        &client_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "gamepen",
        ],
    )
    .await;

    // 3. Also give client_dir its own hosted pen (`pivotpen`) with an HTTP share pointing to a
    //    reserved loopback port (`shared_game_port`) so we can prove live embedded HTTP SSRF
    //    rejection (`403 SSRF`) once the game tunnel binds `shared_game_port` on BOTH TCP & UDP!
    let (probe_tcp, probe_udp, shared_game_port) = bind_free_tcp_udp_same_non_denied_port().await;
    drop(probe_tcp);
    drop(probe_udp);

    let init_pivot = run_hogman_json(
        &client_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "pivotpen",
            "--apex",
            TEST_APEX,
            "--handle",
            "bob",
            "--device-name",
            "bob-pc",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let pivot_gid = GroupId::from_hex(init_pivot["group_id"].as_str().unwrap()).unwrap();
    let pivot_fqdn = format!("pivot--pivotpen.{TEST_APEX}");
    let pivot_cert_der = store_self_signed_cert_in_pen_acme(
        &client_dir
            .join("pens")
            .join(pivot_gid.to_hex())
            .join("acme"),
        &pivot_fqdn,
    );
    let _ = run_hogman_json(
        &client_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "pivot",
            &format!("http://127.0.0.1:{shared_game_port}"),
            "--pen",
            "pivotpen",
            "--no-wait",
        ],
    )
    .await;

    // 4. Start host daemon (embedded HostdServer hosting `valheim--gamepen`) and client daemon
    //    (with both `daemon.sock` and `ipc.sock`).
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let host_daemon = DaemonRuntime::start(host_cfg)
        .await
        .expect("start host daemon");
    assert!(
        host_daemon.is_pen_hosting(&game_gid).await,
        "host daemon must run embedded HostdServer for game share"
    );
    let host_ep_addr = host_daemon
        .pen_local_addr(&game_gid)
        .await
        .expect("host local addr");
    let host_pk = hogman_dag::Ed25519PublicKey(host_ep_addr.peer_id);

    let client_ipc_sock = default_ipc_socket_path(&client_dir);
    let mut client_cfg = DaemonConfig::new(client_dir.clone());
    client_cfg.socket_path = Some(client_dir.join("daemon.sock"));
    client_cfg.ipc_socket_path = Some(client_ipc_sock.clone());
    client_cfg.allow_insecure_http = true;
    client_cfg.allow_relay_disabled = true;
    client_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let client_daemon = DaemonRuntime::start(client_cfg)
        .await
        .expect("start client daemon with ipc.sock");
    assert!(client_daemon.is_pen_hosting(&pivot_gid).await);

    // Verify `ipc.sock` has strict 0600 permissions and is blocked by DialGuard Unix prefixes.
    let sock_mode = std::fs::symlink_metadata(&client_ipc_sock)
        .expect("stat ipc.sock")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600, "ipc.sock must be strictly 0600");
    assert!(
        matches!(
            client_daemon
                .dial_guard()
                .check_unix_socket_path(&client_ipc_sock),
            Err(HostdError::Ssrf(_))
        ),
        "DialGuard must block ipc.sock as a UnixSocket upstream target"
    );

    // Register host's direct_addrs on client_daemon's live route table to verify daemon-side
    // merging of live route direct_addrs even when request passes `direct_addrs: []`.
    client_daemon
        .set_host_direct_addrs(game_gid, host_pk, host_ep_addr.direct_addrs.clone())
        .await;

    let ep_addr_before = client_daemon
        .pen_local_addr(&game_gid)
        .await
        .expect("client pen endpoint local addr");
    let bound_sockets_before = client_daemon
        .pen_bound_sockets(&game_gid)
        .await
        .expect("client pen bound sockets");

    // 5. Phase A: Connect TCP+UDP over `ipc.sock` with ephemeral ports.
    let req_ephemeral = DaemonIpcRequest::GameConnect {
        group_id_hex: game_gid.to_hex(),
        share_fqdn: game_fqdn.clone(),
        host_pubkey_hex: host_pk.to_hex(),
        direct_addrs: Vec::new(),
        protocol: GameProtocolIpc::TcpAndUdp,
        local_tcp_port: 0,
        local_udp_port: 0,
        advisory_default_port: None,
        client_addr: None,
    };
    let session = connect_game_via_daemon_ipc(&client_ipc_sock, &req_ephemeral)
        .await
        .expect("connect_game_via_daemon_ipc succeeds");

    // Verify ZERO second ManagedPenEndpoint was opened!
    assert_eq!(
        client_daemon.pen_local_addr(&game_gid).await,
        Some(ep_addr_before.clone()),
        "game connect must reuse daemon's single pen ManagedPenEndpoint (same local_addr)"
    );
    assert_eq!(
        client_daemon.pen_bound_sockets(&game_gid).await,
        Some(bound_sockets_before.clone()),
        "game connect must reuse daemon's single pen ManagedPenEndpoint (same bound_sockets)"
    );

    let tcp_addr = session.local_tcp_addr().expect("bound local TCP addr");
    let udp_addr = session.local_udp_addr().expect("bound local UDP addr");
    assert!(tcp_addr.ip().is_loopback());
    assert!(udp_addr.ip().is_loopback());

    // @swinherd #5448 Nit: BOTH bound TCP and UDP ports MUST be registered in live DialGuard
    // BEFORE `ok: true` was returned!
    assert!(
        client_daemon
            .dial_guard()
            .is_forbidden_loopback_port(tcp_addr.port()),
        "#5448: bound game TCP port must be in DialGuard forbidden_self_ports"
    );
    assert!(
        client_daemon
            .dial_guard()
            .is_forbidden_loopback_port(udp_addr.port()),
        "#5448: bound game UDP port must be in DialGuard forbidden_self_ports"
    );
    assert!(
        matches!(
            client_daemon.dial_guard().validate_dial_addrs(
                "127.0.0.1",
                vec![tcp_addr],
                &UpstreamPolicy::default(),
                Some(tcp_addr.port()),
            ),
            Err(HostdError::Ssrf(_))
        ),
        "#5448: DialGuard must reject loopback dial to bound game TCP port with Ssrf"
    );
    assert!(
        matches!(
            client_daemon.dial_guard().validate_dial_addrs(
                "127.0.0.1",
                vec![udp_addr],
                &UpstreamPolicy::default(),
                Some(udp_addr.port()),
            ),
            Err(HostdError::Ssrf(_))
        ),
        "#5448: DialGuard must reject loopback dial to bound game UDP port with Ssrf"
    );

    // Real TCP game round-trip echo over the daemon-coordinated tunnel.
    {
        let mut s = TcpStream::connect(tcp_addr)
            .await
            .expect("connect to local game TCP port");
        s.write_all(b"tcp-game-ping").await.unwrap();
        let mut reply = [0u8; 13];
        tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut reply))
            .await
            .expect("tcp echo timeout")
            .expect("tcp echo read");
        assert_eq!(&reply, b"tcp-game-ping");
    }

    // Real UDP game round-trip echo over the daemon-coordinated tunnel.
    {
        let client_udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        client_udp
            .send_to(b"udp-game-ping", udp_addr)
            .await
            .unwrap();
        let mut reply = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), client_udp.recv_from(&mut reply))
            .await
            .expect("udp echo timeout")
            .expect("udp echo recv");
        assert_eq!(&reply[..n], b"udp-game-ping");
    }

    // Drop the `ipc.sock` client stream (simulating Ctrl-C / SIGKILL crash) -> daemon must
    // tear down the tunnel promptly AND unregister both ports from DialGuard!
    drop(session);
    assert!(
        wait_until(Duration::from_secs(3), || async {
            !client_daemon
                .dial_guard()
                .is_forbidden_loopback_port(tcp_addr.port())
                && !client_daemon
                    .dial_guard()
                    .is_forbidden_loopback_port(udp_addr.port())
        })
        .await,
        "dropping ipc.sock tether must immediately remove both TCP and UDP ports from DialGuard"
    );
    assert!(
        TcpStream::connect(tcp_addr).await.is_err(),
        "local game TCP listener must be closed after tether drop"
    );

    // 6. Phase B: Bind BOTH TCP and UDP to the EXACT SAME port `shared_game_port` (refcount = 2)
    //    and verify live embedded HTTP HostdServer rejects dialing that port as 403 SSRF, then
    //    verify dropping the tether decrements BOTH refcounts cleanly (2 -> 1 -> 0)!
    assert!(
        !client_daemon
            .dial_guard()
            .is_forbidden_loopback_port(shared_game_port),
        "shared_game_port should not be forbidden before game tunnel binds it"
    );
    let req_shared_port = DaemonIpcRequest::GameConnect {
        group_id_hex: game_gid.to_hex(),
        share_fqdn: game_fqdn,
        host_pubkey_hex: host_pk.to_hex(),
        direct_addrs: host_ep_addr.direct_addrs.clone(),
        protocol: GameProtocolIpc::TcpAndUdp,
        local_tcp_port: shared_game_port,
        local_udp_port: shared_game_port,
        advisory_default_port: None,
        client_addr: None,
    };
    let session2 = connect_game_via_daemon_ipc(&client_ipc_sock, &req_shared_port)
        .await
        .expect("connect_game_via_daemon_ipc on shared TCP+UDP port");
    assert_eq!(
        session2.local_tcp_addr(),
        Some(SocketAddr::from((Ipv4Addr::LOCALHOST, shared_game_port)))
    );
    assert_eq!(
        session2.local_udp_addr(),
        Some(SocketAddr::from((Ipv4Addr::LOCALHOST, shared_game_port)))
    );
    assert!(
        client_daemon
            .dial_guard()
            .is_forbidden_loopback_port(shared_game_port)
    );

    // Embedded HTTP HostdServer on client_daemon attempting to dial `127.0.0.1:<shared_game_port>`
    // MUST fail closed with 403 SSRF!
    let pivot_proxy = client_daemon.pen_proxy_addr(&pivot_gid).await.unwrap();
    let (ssrf_st, _, ssrf_body) = connect_via_blind_proxy_tls_http1(
        pivot_proxy,
        &pivot_fqdn,
        &pivot_fqdn,
        pivot_cert_der,
        false,
    )
    .await
    .expect("embedded hostd returns 403 SSRF for forbidden game port");
    assert_eq!(ssrf_st, StatusCode::FORBIDDEN);
    assert!(
        ssrf_body.contains("SSRF"),
        "expected SSRF refusal body when dialing active game tunnel port, got {ssrf_body:?}"
    );

    drop(session2);
    assert!(
        wait_until(Duration::from_secs(3), || async {
            !client_daemon
                .dial_guard()
                .is_forbidden_loopback_port(shared_game_port)
        })
        .await,
        "dropping shared-port TCP+UDP game tunnel must decrement refcount 2 -> 0 and clear DialGuard"
    );

    // 7. Phase C: Real `hogman game connect` subprocess + `SIGKILL` crash-proof tether teardown!
    {
        let mut cmd = std::process::Command::new(hogman_bin());
        cmd.env("HOGMAN_STATE_DIR", &client_dir)
            .env("HOGMAN_NO_SERVICE", "1")
            .env("NO_COLOR", "1")
            .args([
                "--allow-insecure-http",
                "game",
                "connect",
                "valheim",
                "--pen",
                "gamepen",
            ]);
        let mut child = TestChildGuard::spawn("game-connect-valheim", cmd);

        let mut cli_tcp: Option<SocketAddr> = None;
        let mut cli_udp: Option<SocketAddr> = None;
        let matched = child
            .read_stdout_until("phase-c valheim startup", Duration::from_secs(15), |line| {
                if let Some(addr_str) = line.strip_prefix("Direct-Only Game TCP listening on ") {
                    cli_tcp = Some(addr_str.trim().parse().expect("parse CLI TCP addr"));
                } else if let Some(addr_str) =
                    line.strip_prefix("Direct-Only Game UDP listening on ")
                {
                    cli_udp = Some(addr_str.trim().parse().expect("parse CLI UDP addr"));
                } else if line.contains("Press Ctrl-C") {
                    return true;
                }
                false
            })
            .await
            .unwrap_or_else(|err| panic!("{err}"));
        assert!(
            matched,
            "valheim `hogman game connect` exited before reporting startup\nstdout:\n{}\nstderr:\n{}",
            child.captured_stdout(),
            child.captured_stderr()
        );

        let cli_tcp = cli_tcp.expect("CLI reported bound TCP addr");
        let cli_udp = cli_udp.expect("CLI reported bound UDP addr");

        // Single daemon endpoint remained untouched, ports registered in DialGuard, and echo works.
        assert_eq!(
            client_daemon.pen_local_addr(&game_gid).await,
            Some(ep_addr_before.clone())
        );
        assert!(
            client_daemon
                .dial_guard()
                .is_forbidden_loopback_port(cli_tcp.port())
        );
        assert!(
            client_daemon
                .dial_guard()
                .is_forbidden_loopback_port(cli_udp.port())
        );
        {
            let mut s = TcpStream::connect(cli_tcp)
                .await
                .expect("connect CLI game TCP");
            s.write_all(b"cli-sigkill").await.unwrap();
            let mut reply = [0u8; 11];
            tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut reply))
                .await
                .expect("cli tcp echo timeout")
                .expect("cli tcp echo read");
            assert_eq!(&reply, b"cli-sigkill");
        }

        // SIGKILL the child process -> daemon must detect EOF on ipc.sock immediately and clean up!
        child
            .kill_and_wait("phase-c SIGKILL hogman game connect", Duration::from_secs(15))
            .await;
        assert!(
            wait_until(Duration::from_secs(5), || async {
                !client_daemon
                    .dial_guard()
                    .is_forbidden_loopback_port(cli_tcp.port())
                    && !client_daemon
                        .dial_guard()
                        .is_forbidden_loopback_port(cli_udp.port())
            })
            .await,
            "SIGKILL of hogman game connect must immediately release DialGuard ports"
        );
        assert!(TcpStream::connect(cli_tcp).await.is_err());
    }

    // 8. Phase D: Daemon shutdown while a game tunnel is active cancels the task, sends a close
    //    notice, releases DialGuard ports, and unlinks `ipc.sock`.
    let mut session3 = connect_game_via_daemon_ipc(&client_ipc_sock, &req_ephemeral)
        .await
        .expect("connect_game_via_daemon_ipc before daemon shutdown");
    let s3_tcp = session3.local_tcp_addr().unwrap();
    let s3_udp = session3.local_udp_addr().unwrap();
    let dial_guard_handle = client_daemon.dial_guard().clone();
    assert!(dial_guard_handle.is_forbidden_loopback_port(s3_tcp.port()));
    assert!(dial_guard_handle.is_forbidden_loopback_port(s3_udp.port()));

    client_daemon.shutdown().await;
    let shutdown_notice = tokio::time::timeout(Duration::from_secs(3), session3.wait_closed())
        .await
        .expect("ipc.sock client must receive close notice on daemon shutdown");
    assert!(
        shutdown_notice.is_some(),
        "expected structured close notice on daemon shutdown"
    );
    assert!(!dial_guard_handle.is_forbidden_loopback_port(s3_tcp.port()));
    assert!(!dial_guard_handle.is_forbidden_loopback_port(s3_udp.port()));
    assert!(
        !client_ipc_sock.exists(),
        "daemon shutdown must unlink ipc.sock cleanly"
    );
    host_daemon.shutdown().await;
    cancel_game_be.cancel();
    registry.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_d112_pr3_game_connect_teardown_on_host_demotion_and_pen_revocation() {
    use hogman_cli::daemon::{
        DaemonIpcRequest, GameProtocolIpc, connect_game_via_daemon_ipc, default_ipc_socket_path,
    };

    let tmp = TempDirGuard::new("g3b");
    let owner_dir = tmp.path().join("o");
    let server_dir = tmp.path().join("s");
    let client_dir = tmp.path().join("c");
    std::fs::create_dir_all(&owner_dir).unwrap();
    std::fs::create_dir_all(&server_dir).unwrap();
    std::fs::create_dir_all(&client_dir).unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    // Owner initializes pen (is_host=true), enrolls a second server (is_host=true) and a client.
    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "revgame",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "ownerbox",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let (_srv_pk, _) = common::enroll_direct_for_e2e(
        &owner_dir,
        &server_dir,
        "revgame",
        &reg_url,
        "charlie",
        "gamebox",
        true,
        true,
    )
    .await;
    let (_cli_pk, _) = common::enroll_direct_for_e2e(
        &owner_dir,
        &client_dir,
        "revgame",
        &reg_url,
        "bob",
        "bob-lap",
        false,
        false,
    )
    .await;

    // Sync `server_dir` so it unwraps the pen GMK before publishing SignedHostShares.
    let _ = run_hogman_json(
        &server_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "revgame",
        ],
    )
    .await;

    // Publish one game share on `server_dir` and one on `owner_dir`.
    let (be_srv_port, cancel_be_srv) = spawn_tcp_udp_game_echo_backend().await;
    let (be_owner_port, cancel_be_owner) = spawn_tcp_udp_game_echo_backend().await;
    let _ = run_hogman_json(
        &server_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "arena",
            &format!("127.0.0.1:{be_srv_port}"),
            "--game",
            "tcp_udp",
            "--pen",
            "revgame",
            "--no-wait",
        ],
    )
    .await;
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "lobby",
            &format!("127.0.0.1:{be_owner_port}"),
            "--game",
            "tcp_udp",
            "--pen",
            "revgame",
            "--no-wait",
        ],
    )
    .await;

    for dir in [&owner_dir, &server_dir, &client_dir] {
        let _ = run_hogman_json(
            dir,
            &[
                "--allow-insecure-http",
                "--json",
                "sync",
                "--pen",
                "revgame",
            ],
        )
        .await;
    }

    let mut owner_cfg = DaemonConfig::new(owner_dir.clone());
    owner_cfg.allow_insecure_http = true;
    owner_cfg.allow_relay_disabled = true;
    owner_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let owner_daemon = DaemonRuntime::start(owner_cfg).await.unwrap();
    assert!(owner_daemon.is_pen_hosting(&gid).await);
    let owner_ep_addr = owner_daemon.pen_local_addr(&gid).await.unwrap();
    let owner_pk = hogman_dag::Ed25519PublicKey(owner_ep_addr.peer_id);

    let mut srv_cfg = DaemonConfig::new(server_dir.clone());
    srv_cfg.allow_insecure_http = true;
    srv_cfg.allow_relay_disabled = true;
    srv_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let srv_daemon = DaemonRuntime::start(srv_cfg).await.unwrap();
    assert!(srv_daemon.is_pen_hosting(&gid).await);
    let srv_ep_addr = srv_daemon.pen_local_addr(&gid).await.unwrap();
    let srv_pk = hogman_dag::Ed25519PublicKey(srv_ep_addr.peer_id);

    let client_ipc_sock = default_ipc_socket_path(&client_dir);
    let mut cli_cfg = DaemonConfig::new(client_dir.clone());
    cli_cfg.ipc_socket_path = Some(client_ipc_sock.clone());
    cli_cfg.allow_insecure_http = true;
    cli_cfg.allow_relay_disabled = true;
    cli_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let client_daemon = DaemonRuntime::start(cli_cfg).await.unwrap();

    // --- Subcase A: Remote host demotion (`SetDeviceHost(false)`) ---
    let req_srv = DaemonIpcRequest::GameConnect {
        group_id_hex: gid.to_hex(),
        share_fqdn: format!("arena--revgame.{TEST_APEX}"),
        host_pubkey_hex: srv_pk.to_hex(),
        direct_addrs: srv_ep_addr.direct_addrs.clone(),
        protocol: GameProtocolIpc::TcpAndUdp,
        local_tcp_port: 0,
        local_udp_port: 0,
        advisory_default_port: None,
        client_addr: None,
    };
    let mut sess_srv = connect_game_via_daemon_ipc(&client_ipc_sock, &req_srv)
        .await
        .expect("connect to remote server game share");
    let srv_tcp = sess_srv.local_tcp_addr().unwrap();
    let srv_udp = sess_srv.local_udp_addr().unwrap();
    assert!(
        client_daemon
            .dial_guard()
            .is_forbidden_loopback_port(srv_tcp.port())
    );
    assert!(
        client_daemon
            .dial_guard()
            .is_forbidden_loopback_port(srv_udp.port())
    );

    // Confirm traffic works before demotion.
    {
        let mut s = TcpStream::connect(srv_tcp).await.unwrap();
        s.write_all(b"live").await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"live");
    }

    // Owner demotes `charlie/gamebox` (`SetDeviceHost(false)`) and client syncs Layer-0!
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "server",
            "disable",
            "charlie",
            "gamebox",
            "--pen",
            "revgame",
        ],
    )
    .await;
    client_daemon
        .trigger_sync("revgame")
        .await
        .expect("client syncs host demotion");

    let close_reason = tokio::time::timeout(Duration::from_secs(3), sess_srv.wait_closed())
        .await
        .expect("ipc.sock client must see close event promptly after host demotion");
    assert!(
        close_reason.is_some(),
        "expected structured close notice on host demotion"
    );
    assert!(
        wait_until(Duration::from_secs(3), || async {
            !client_daemon
                .dial_guard()
                .is_forbidden_loopback_port(srv_tcp.port())
                && !client_daemon
                    .dial_guard()
                    .is_forbidden_loopback_port(srv_udp.port())
        })
        .await,
        "host demotion teardown must clean up forbidden_self_ports"
    );
    assert!(TcpStream::connect(srv_tcp).await.is_err());

    // Subsequent dial to the demoted host MUST fail closed!
    let redial_err = connect_game_via_daemon_ipc(&client_ipc_sock, &req_srv)
        .await
        .expect_err("demoted host must fail closed on ipc.sock");
    assert!(
        redial_err.to_string().contains("not an active server"),
        "unexpected redial error: {redial_err:#}"
    );

    // --- Subcase B: Pen teardown via RevokeDevice (`hogman kick`) ---
    let req_owner = DaemonIpcRequest::GameConnect {
        group_id_hex: gid.to_hex(),
        share_fqdn: format!("lobby--revgame.{TEST_APEX}"),
        host_pubkey_hex: owner_pk.to_hex(),
        direct_addrs: owner_ep_addr.direct_addrs.clone(),
        protocol: GameProtocolIpc::TcpAndUdp,
        local_tcp_port: 0,
        local_udp_port: 0,
        advisory_default_port: None,
        client_addr: None,
    };
    let mut sess_owner = connect_game_via_daemon_ipc(&client_ipc_sock, &req_owner)
        .await
        .expect("connect to owner game share");
    let own_tcp = sess_owner.local_tcp_addr().unwrap();
    let own_udp = sess_owner.local_udp_addr().unwrap();
    assert!(
        client_daemon
            .dial_guard()
            .is_forbidden_loopback_port(own_tcp.port())
    );
    assert!(
        client_daemon
            .dial_guard()
            .is_forbidden_loopback_port(own_udp.port())
    );

    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "bob",
            "--pen",
            "revgame",
            "--yes",
        ],
    )
    .await;
    // Deliver verified owner-signed Layer-0 entries (including RevokeDevice(bob)) so
    // client_daemon cryptographically confirms revocation and tears down the pen.
    let owner_entries = {
        let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
        let owner_state = owner_store
            .load_pen_authority_log(&gid)
            .unwrap()
            .expect("owner authority log");
        (1..=owner_state.head_seq())
            .map(|seq| (owner_state.entry(seq).unwrap().clone(), None))
            .collect::<Vec<_>>()
    };
    let outcome = client_daemon
        .ingest_verified_layer0_entries(&gid, owner_entries)
        .await
        .expect("client ingests verified RevokeDevice(self)");
    assert!(outcome.revoked && outcome.layer0_revocation_confirmed);

    let pen_close_reason = tokio::time::timeout(Duration::from_secs(3), sess_owner.wait_closed())
        .await
        .expect("ipc.sock client must see close event promptly on pen teardown");
    assert!(
        pen_close_reason.is_some(),
        "expected structured close notice on pen revocation/teardown"
    );
    assert!(
        wait_until(Duration::from_secs(3), || async {
            !client_daemon
                .dial_guard()
                .is_forbidden_loopback_port(own_tcp.port())
                && !client_daemon
                    .dial_guard()
                    .is_forbidden_loopback_port(own_udp.port())
        })
        .await,
        "pen teardown must clean up forbidden_self_ports"
    );
    assert!(TcpStream::connect(own_tcp).await.is_err());

    client_daemon.shutdown().await;
    srv_daemon.shutdown().await;
    owner_daemon.shutdown().await;
    cancel_be_srv.cancel();
    cancel_be_owner.cancel();
    registry.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_d112_pr3_game_connect_fail_closed_security_invariants() {
    use hogman_cli::daemon::{
        DaemonIpcRequest, DaemonIpcResponse, GameProtocolIpc,
        MAX_CONCURRENT_DAEMON_STREAM_LISTENERS, MAX_IPC_REQUEST_BYTES,
        connect_game_via_daemon_ipc, connect_stream_listen_via_daemon_ipc, default_ipc_socket_path,
    };
    use hogman_cli::native_host::NativeHostSnapshot;

    let tmp = TempDirGuard::new("g3c");
    let host_dir = tmp.path().join("h");
    let peer_dir = tmp.path().join("p");
    let custom_sock_dir = tmp.path().join("x");
    std::fs::create_dir_all(&host_dir).unwrap();
    std::fs::create_dir_all(&peer_dir).unwrap();
    std::fs::create_dir_all(&custom_sock_dir).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&custom_sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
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
            "secgame",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "hostbox",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let (peer_pk, _) = common::enroll_direct_for_e2e(
        &host_dir, &peer_dir, "secgame", &reg_url, "bob", "bob-dev", false, false,
    )
    .await;

    let (be_port, cancel_be) = spawn_tcp_udp_game_echo_backend().await;
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "craft",
            &format!("127.0.0.1:{be_port}"),
            "--game",
            "tcp_udp",
            "--pen",
            "secgame",
            "--no-wait",
        ],
    )
    .await;
    let _ = run_hogman_json(
        &peer_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "secgame",
        ],
    )
    .await;
    let mc_fqdn = format!("craft--secgame.{TEST_APEX}");

    // 1. Start host daemon with BOTH `daemon.sock` AND a custom `ipc_socket_path` outside
    //    `host_dir` so we can verify custom `ipc_socket_path` enters DialGuard AND test all
    //    server-side fail-closed checks + read-only `daemon.sock` (`G8`).
    let host_daemon_sock = host_dir.join("daemon.sock");
    let custom_ipc_sock = custom_sock_dir.join("ipc.sock");
    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.socket_path = Some(host_daemon_sock.clone());
    host_cfg.ipc_socket_path = Some(custom_ipc_sock.clone());
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let host_daemon = DaemonRuntime::start(host_cfg)
        .await
        .expect("start host daemon with custom ipc.sock");
    let host_ep_addr = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_pk = hogman_dag::Ed25519PublicKey(host_ep_addr.peer_id);

    // Custom `ipc_socket_path` outside `state_dir` MUST be in DialGuard's forbidden prefixes!
    assert!(
        matches!(
            host_daemon
                .dial_guard()
                .check_unix_socket_path(&custom_ipc_sock),
            Err(HostdError::Ssrf(_))
        ),
        "custom ipc_socket_path outside state_dir must be added to DialGuard forbidden_unix_prefixes"
    );

    // 1a. Self-dial rejected fail-closed!
    let self_dial_req = DaemonIpcRequest::GameConnect {
        group_id_hex: gid.to_hex(),
        share_fqdn: mc_fqdn.clone(),
        host_pubkey_hex: host_pk.to_hex(),
        direct_addrs: host_ep_addr.direct_addrs.clone(),
        protocol: GameProtocolIpc::Tcp,
        local_tcp_port: 0,
        local_udp_port: 0,
        advisory_default_port: None,
        client_addr: None,
    };
    let self_err = connect_game_via_daemon_ipc(&custom_ipc_sock, &self_dial_req)
        .await
        .expect_err("self-dial must be rejected on ipc.sock");
    assert!(
        self_err.to_string().contains("hosted locally"),
        "unexpected self-dial error: {self_err:#}"
    );

    // 1b. Non-loopback client_addr rejected fail-closed!
    let non_loopback_req = DaemonIpcRequest::GameConnect {
        group_id_hex: gid.to_hex(),
        share_fqdn: mc_fqdn.clone(),
        host_pubkey_hex: peer_pk.to_hex(),
        direct_addrs: Vec::new(),
        protocol: GameProtocolIpc::Udp,
        local_tcp_port: 0,
        local_udp_port: 0,
        advisory_default_port: None,
        client_addr: Some("10.0.0.9:55555".parse().unwrap()),
    };
    let nl_err = connect_game_via_daemon_ipc(&custom_ipc_sock, &non_loopback_req)
        .await
        .expect_err("non-loopback client_addr must be rejected");
    assert!(
        nl_err.to_string().contains("non-loopback"),
        "unexpected non-loopback error: {nl_err:#}"
    );

    // 1c. Inactive personal device (`is_host=false`) AND unknown host rejected fail-closed!
    let inactive_host_req = DaemonIpcRequest::GameConnect {
        group_id_hex: gid.to_hex(),
        share_fqdn: mc_fqdn.clone(),
        host_pubkey_hex: peer_pk.to_hex(),
        direct_addrs: Vec::new(),
        protocol: GameProtocolIpc::Tcp,
        local_tcp_port: 0,
        local_udp_port: 0,
        advisory_default_port: None,
        client_addr: None,
    };
    let inactive_err = connect_game_via_daemon_ipc(&custom_ipc_sock, &inactive_host_req)
        .await
        .expect_err("is_host=false device must be rejected on ipc.sock");
    assert!(
        inactive_err.to_string().contains("not an active server"),
        "unexpected inactive host error: {inactive_err:#}"
    );

    let unknown_pk = hogman_dag::Ed25519SecretKey::generate()
        .unwrap()
        .public_key();
    let unknown_host_req = DaemonIpcRequest::GameConnect {
        group_id_hex: gid.to_hex(),
        share_fqdn: mc_fqdn.clone(),
        host_pubkey_hex: unknown_pk.to_hex(),
        direct_addrs: Vec::new(),
        protocol: GameProtocolIpc::Tcp,
        local_tcp_port: 0,
        local_udp_port: 0,
        advisory_default_port: None,
        client_addr: None,
    };
    assert!(
        connect_game_via_daemon_ipc(&custom_ipc_sock, &unknown_host_req)
            .await
            .is_err(),
        "unknown host pubkey must be rejected on ipc.sock"
    );

    // 1d. Oversize (> MAX_IPC_REQUEST_BYTES) request rejected fail-closed!
    {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut raw = tokio::net::UnixStream::connect(&custom_ipc_sock)
            .await
            .expect("connect raw ipc.sock");
        let mut huge = vec![b'x'; MAX_IPC_REQUEST_BYTES + 256];
        huge.push(b'\n');
        let _ = raw.write_all(&huge).await;
        let _ = raw.flush().await;
        let _ = raw.shutdown().await;
        let mut reader = BufReader::new(raw);
        let mut resp_line = String::new();
        tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut resp_line))
            .await
            .expect("oversize read timeout")
            .expect("oversize read");
        let resp: DaemonIpcResponse = serde_json::from_str(&resp_line)
            .unwrap_or_else(|e| panic!("invalid JSON response {resp_line:?}: {e}"));
        assert!(!resp.ok);
        assert!(
            resp.error
                .as_deref()
                .is_some_and(|m| m.contains(&MAX_IPC_REQUEST_BYTES.to_string())),
            "unexpected oversize error: {:?}",
            resp.error
        );
    }

    // 1e. Partitioned concurrency pools: saturating `stream_listen` (16 permits) rejects the
    //     17th `stream_listen` while NEVER starving `game_connect`!
    {
        let mut held_listeners = Vec::with_capacity(MAX_CONCURRENT_DAEMON_STREAM_LISTENERS);
        for i in 0..MAX_CONCURRENT_DAEMON_STREAM_LISTENERS {
            let req = DaemonIpcRequest::StreamListen {
                group_id_hex: gid.to_hex(),
                service: format!("svc-{i:02}"),
                target_tcp: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, be_port))),
                target_unix: None,
                allowed_peer_ids_hex: vec![peer_pk.to_hex()],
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
            let sess = connect_stream_listen_via_daemon_ipc(&custom_ipc_sock, &req)
                .await
                .unwrap_or_else(|e| panic!("stream_listen slot {i} should succeed: {e:#}"));
            held_listeners.push(sess);
        }

        // 17th `stream_listen` MUST fail closed due to `stream_listen` pool saturation (16).
        let overflow_req = DaemonIpcRequest::StreamListen {
            group_id_hex: gid.to_hex(),
            service: "svc-overflow".to_owned(),
            target_tcp: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, be_port))),
            target_unix: None,
            allowed_peer_ids_hex: vec![peer_pk.to_hex()],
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
        let overflow_err = connect_stream_listen_via_daemon_ipc(&custom_ipc_sock, &overflow_req)
            .await
            .expect_err("17th stream_listen must be rejected when pool is saturated");
        assert_eq!(
            overflow_err.to_string(),
            "maximum concurrent daemon stream listeners reached (16)"
        );

        // Meanwhile `game_connect` pool is partitioned and NOT starved by saturated `stream_listen`!
        let game_err = connect_game_via_daemon_ipc(&custom_ipc_sock, &self_dial_req)
            .await
            .expect_err("self-dial should be processed normally, not saturated");
        assert!(
            game_err.to_string().contains("hosted locally"),
            "saturated stream_listen pool must not starve game_connect (got: {game_err:#})"
        );

        // Release all 16 listeners -> `stream_listen` pool recovers cleanly!
        drop(held_listeners);
        assert!(
            wait_until(Duration::from_secs(3), || async {
                connect_stream_listen_via_daemon_ipc(&custom_ipc_sock, &overflow_req)
                    .await
                    .is_ok()
            })
            .await,
            "after dropping all 16 listeners, stream_listen pool must accept again"
        );
    }

    // 1f. `daemon.sock` remains 100% read-only (`G8`): sending a DaemonIpcRequest to
    //     `daemon.sock` returns ONLY the read-only NativeHostSnapshot and mutates nothing!
    {
        let mut ds = tokio::net::UnixStream::connect(&host_daemon_sock)
            .await
            .expect("connect daemon.sock");
        let mut line = serde_json::to_vec(&self_dial_req).unwrap();
        line.push(b'\n');
        let _ = ds.write_all(&line).await;
        let _ = ds.shutdown().await;
        let mut snap_bytes = Vec::new();
        match tokio::time::timeout(Duration::from_secs(2), ds.read_to_end(&mut snap_bytes))
            .await
            .expect("daemon.sock read timeout")
        {
            Ok(_) => {}
            // On Linux, a write-only Unix server closing with unsolicited unread bytes in its
            // receive queue may deliver ECONNRESET after the complete snapshot payload is read.
            Err(err)
                if err.kind() == std::io::ErrorKind::ConnectionReset && !snap_bytes.is_empty() => {}
            Err(err) => panic!("daemon.sock read failed: {err:?}"),
        }
        let snap: NativeHostSnapshot =
            serde_json::from_slice(&snap_bytes).expect("daemon.sock emits read-only snapshot");
        assert!(snap.ok);
        assert_eq!(snap.version, "2");
    }

    // 2. Peer daemon running WITH `daemon.lock` held (`is_daemon_lock_held == true`) and NO
    //    `ipc.sock`: running the real `hogman game connect` CLI MUST fail closed WITHOUT
    //    opening a second ManagedPenEndpoint!
    let mut peer_cfg = DaemonConfig::new(peer_dir.clone());
    peer_cfg.socket_path = Some(peer_dir.join("daemon.sock"));
    peer_cfg.ipc_socket_path = None;
    peer_cfg.allow_insecure_http = true;
    peer_cfg.allow_relay_disabled = true;
    peer_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let peer_daemon = DaemonRuntime::start(peer_cfg)
        .await
        .expect("start peer daemon without ipc.sock");
    assert!(is_daemon_lock_held(&peer_dir));
    assert!(!default_ipc_socket_path(&peer_dir).exists());

    let peer_ep_before = peer_daemon.pen_local_addr(&gid).await.unwrap();
    let peer_sockets_before = peer_daemon.pen_bound_sockets(&gid).await.unwrap();

    let host_direct_arg = host_ep_addr.direct_addrs[0].to_string();
    let (ok, _stdout, stderr) = run_hogman(
        &peer_dir,
        &[
            "--allow-insecure-http",
            "game",
            "connect",
            "craft",
            "--pen",
            "secgame",
            "--addr",
            &host_direct_arg,
        ],
    )
    .await;
    assert!(
        !ok,
        "hogman game connect MUST fail closed when daemon.lock is held and ipc.sock is missing"
    );
    assert!(
        stderr.contains("ipc.sock") && stderr.contains("refusing to bind a conflicting second"),
        "expected fail-closed ipc.sock refusal, got stderr:\n{stderr}"
    );
    assert_eq!(
        peer_daemon.pen_local_addr(&gid).await,
        Some(peer_ep_before),
        "peer daemon endpoint must stay untouched on fail-closed game connect"
    );
    assert_eq!(
        peer_daemon.pen_bound_sockets(&gid).await,
        Some(peer_sockets_before)
    );

    // 3. Symlink `ipc.sock` refused by BOTH DaemonRuntime::start and client helper!
    let sym_dir = tmp.path().join("sy");
    std::fs::create_dir_all(&sym_dir).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sym_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let victim = sym_dir.join("victim.txt");
    std::fs::write(&victim, b"do-not-touch").unwrap();
    let sym_ipc_sock = sym_dir.join("ipc.sock");
    std::os::unix::fs::symlink(&victim, &sym_ipc_sock).unwrap();

    let mut sym_cfg = DaemonConfig::new(sym_dir.clone());
    sym_cfg.ipc_socket_path = Some(sym_ipc_sock.clone());
    let sym_start_err = DaemonRuntime::start(sym_cfg)
        .await
        .expect_err("DaemonRuntime::start must refuse symlink ipc.sock");
    assert!(
        sym_start_err.to_string().contains("symlink"),
        "unexpected symlink daemon start error: {sym_start_err:#}"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"do-not-touch");

    let sym_cli_err = connect_game_via_daemon_ipc(&sym_ipc_sock, &self_dial_req)
        .await
        .expect_err("connect_game_via_daemon_ipc must refuse symlink ipc.sock");
    assert!(sym_cli_err.to_string().contains("symlink"));

    peer_daemon.shutdown().await;
    host_daemon.shutdown().await;
    cancel_be.cancel();
    registry.shutdown().await;
}

/// Regression test for B1 (reverse race -> `I-151`): verifies mutual exclusion on `daemon.lock`
/// in BOTH startup orders:
/// 1. Standalone `hogman game connect` starts FIRST (holding `daemon.lock`) -> subsequent
///    `DaemonRuntime::start` fails closed naming the standalone game session (and a second
///    standalone `hogman game connect` also fails closed), while the active standalone tunnel
///    stays intact; after standalone exits, `DaemonRuntime::start` succeeds cleanly.
/// 2. `DaemonRuntime::start` starts FIRST (holding `daemon.lock` + `ipc.sock`) -> subsequent
///    `hogman game connect` observes the held lock and coordinates cleanly over `ipc.sock`
///    reusing the daemon's single `ManagedPenEndpoint` and registering `DialGuard` ports.
#[cfg(unix)]
#[tokio::test]
async fn e2e_d112_pr3_game_connect_daemon_lock_mutual_exclusion_both_orders() {
    use hogman_cli::daemon::default_ipc_socket_path;

    let tmp = TempDirGuard::new("g3d");
    let host_dir = tmp.path().join("h");
    let peer_dir = tmp.path().join("p");
    std::fs::create_dir_all(&host_dir).unwrap();
    std::fs::create_dir_all(&peer_dir).unwrap();

    let registry = step_timeout(
        "mutual-exclusion start mock registry",
        Duration::from_secs(15),
        MockRegistry::start_with_relays(Vec::new()),
    )
    .await;
    let reg_url = registry.url_str();

    let init = run_hogman_json_timeout(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "lockgame",
            "--apex",
            TEST_APEX,
            "--handle",
            "alice",
            "--device-name",
            "hostbox",
            "--registry",
            &reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
        Duration::from_secs(20),
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let _ = step_timeout(
        "mutual-exclusion enroll peer",
        Duration::from_secs(15),
        common::enroll_direct_for_e2e(
            &host_dir, &peer_dir, "lockgame", &reg_url, "bob", "bob-dev", false, false,
        ),
    )
    .await;

    let (be_port, cancel_be) = step_timeout(
        "mutual-exclusion start game backend",
        Duration::from_secs(15),
        spawn_tcp_udp_game_echo_backend(),
    )
    .await;
    let _ = run_hogman_json_timeout(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "craft",
            &format!("127.0.0.1:{be_port}"),
            "--game",
            "tcp_udp",
            "--pen",
            "lockgame",
            "--no-wait",
        ],
        Duration::from_secs(20),
    )
    .await;
    let _ = run_hogman_json_timeout(
        &peer_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "lockgame",
        ],
        Duration::from_secs(20),
    )
    .await;

    let mut host_cfg = DaemonConfig::new(host_dir.clone());
    host_cfg.socket_path = None;
    host_cfg.ipc_socket_path = None;
    host_cfg.allow_insecure_http = true;
    host_cfg.allow_relay_disabled = true;
    host_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let host_daemon = step_timeout(
        "mutual-exclusion start host_daemon",
        Duration::from_secs(20),
        DaemonRuntime::start(host_cfg),
    )
    .await
    .expect("start host daemon");
    let host_ep_addr = host_daemon.pen_local_addr(&gid).await.unwrap();
    let host_direct_arg = host_ep_addr.direct_addrs[0].to_string();

    // --- Order 1: Standalone `hogman game connect` FIRST, then `DaemonRuntime::start` ---
    assert!(!is_daemon_lock_held(&peer_dir));
    assert!(!default_ipc_socket_path(&peer_dir).exists());

    let mut standalone_cmd = std::process::Command::new(hogman_bin());
    standalone_cmd
        .env("HOGMAN_STATE_DIR", &peer_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "--allow-insecure-http",
            "game",
            "connect",
            "craft",
            "--pen",
            "lockgame",
            "--addr",
            &host_direct_arg,
        ]);
    let mut standalone_child =
        TestChildGuard::spawn("standalone-game-connect", standalone_cmd);

    let mut standalone_tcp: Option<SocketAddr> = None;
    let standalone_ready = standalone_child
        .read_stdout_until(
            "order1 standalone game connect startup",
            Duration::from_secs(15),
            |line| {
                if let Some(addr_str) = line.strip_prefix("Direct-Only Game TCP listening on ") {
                    standalone_tcp = Some(addr_str.trim().parse().expect("parse standalone TCP addr"));
                } else if line.contains("Press Ctrl-C") {
                    return true;
                }
                false
            },
        )
        .await
        .unwrap_or_else(|err| panic!("{err}"));
    let standalone_tcp = standalone_tcp.unwrap_or_else(|| {
        panic!(
            "order1 standalone TCP addr not reported (ready={standalone_ready})\nstdout:\n{}\nstderr:\n{}",
            standalone_child.captured_stdout(),
            standalone_child.captured_stderr()
        )
    });

    assert!(
        is_daemon_lock_held(&peer_dir),
        "standalone hogman game connect must hold daemon.lock for the entire session"
    );

    // Mid-session `hogman daemon` start MUST fail closed naming the standalone game session!
    let mut blocked_peer_cfg = DaemonConfig::new(peer_dir.clone());
    blocked_peer_cfg.socket_path = Some(peer_dir.join("daemon.sock"));
    blocked_peer_cfg.ipc_socket_path = Some(default_ipc_socket_path(&peer_dir));
    blocked_peer_cfg.allow_insecure_http = true;
    blocked_peer_cfg.allow_relay_disabled = true;
    blocked_peer_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let daemon_err = match step_timeout(
        "order1 blocked DaemonRuntime::start",
        Duration::from_secs(15),
        DaemonRuntime::start(blocked_peer_cfg),
    )
    .await
    {
        Ok(d) => {
            d.shutdown().await;
            panic!("DaemonRuntime::start must fail closed while standalone game connect runs");
        }
        Err(err) => err,
    };
    let daemon_err_msg = daemon_err.to_string();
    assert!(
        daemon_err_msg.contains("standalone `hogman game connect` session"),
        "daemon startup error must name the standalone game session, got: {daemon_err_msg}"
    );

    // A second standalone `hogman game connect` MUST also fail closed (no second endpoint)!
    let mut second_cmd = std::process::Command::new(hogman_bin());
    second_cmd
        .env("HOGMAN_STATE_DIR", &peer_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("HOGMAN_CERT_WAIT_TIMEOUT_MS", "200")
        .env("NO_COLOR", "1")
        .args([
            "--allow-insecure-http",
            "game",
            "connect",
            "craft",
            "--pen",
            "lockgame",
            "--addr",
            &host_direct_arg,
        ]);
    let mut second_child = TestChildGuard::spawn("second-standalone-game-connect", second_cmd);
    let second_status = match second_child
        .wait_for_exit_timeout("order1 second standalone fail-closed", Duration::from_secs(15))
        .await
    {
        Ok(st) => st,
        Err(err) => {
            let standalone_exit = standalone_child.try_status();
            let lock_held = is_daemon_lock_held(&peer_dir);
            let host_hosting = host_daemon.is_pen_hosting(&gid).await;
            let host_addr_now = host_daemon.pen_local_addr(&gid).await;
            let lock_contents = std::fs::read_to_string(peer_dir.join("daemon.lock")).ok();
            panic!(
                "order1 second standalone `hogman game connect` failed to exit fail-closed: {err}\n--- DIAGNOSTICS ---\nstandalone_child pid={} exited={standalone_exit:?}\nstandalone_stdout:\n{}\nstandalone_stderr:\n{}\nis_daemon_lock_held={lock_held} daemon.lock={lock_contents:?}\nhost_hosting={host_hosting} host_local_addr={host_addr_now:?}",
                standalone_child.pid(),
                standalone_child.captured_stdout(),
                standalone_child.captured_stderr()
            );
        }
    };
    let ok_second = second_status.success();
    let stderr2 = second_child.captured_stderr();
    assert!(
        !ok_second,
        "second standalone hogman game connect must fail closed while first holds daemon.lock"
    );
    assert!(
        stderr2.contains("ipc.sock") && stderr2.contains("refusing to bind a conflicting second"),
        "expected fail-closed refusal for second standalone session, got stderr:\n{stderr2}"
    );

    // Original standalone tunnel still works cleanly over its single endpoint!
    {
        let mut s = step_timeout(
            "order1 standalone tcp connect",
            Duration::from_secs(15),
            TcpStream::connect(standalone_tcp),
        )
        .await
        .expect("connect standalone TCP after blocked daemon start");
        step_timeout(
            "order1 standalone tcp write",
            Duration::from_secs(15),
            s.write_all(b"standalone-ok"),
        )
        .await
        .unwrap();
        let mut reply = [0u8; 13];
        step_timeout(
            "order1 standalone tcp echo read",
            Duration::from_secs(15),
            s.read_exact(&mut reply),
        )
        .await
        .expect("standalone tcp echo read");
        assert_eq!(&reply, b"standalone-ok");
    }

    // Gracefully stop standalone session (SIGINT / Ctrl-C) -> verifies `endpoint.shutdown().await`
    // runs BEFORE releasing `daemon.lock` -> `DaemonRuntime::start` now succeeds cleanly!
    standalone_child
        .send_sigint("order1 standalone SIGINT", Duration::from_secs(15))
        .await;
    let exit_status = standalone_child
        .wait_for_exit_timeout("order1 standalone wait exit", Duration::from_secs(15))
        .await
        .unwrap_or_else(|err| panic!("standalone game connect must exit promptly on SIGINT: {err}"));
    assert!(
        exit_status.success(),
        "standalone game connect should exit cleanly on SIGINT (got {exit_status:?})\nstdout:\n{}\nstderr:\n{}",
        standalone_child.captured_stdout(),
        standalone_child.captured_stderr()
    );
    assert!(
        !is_daemon_lock_held(&peer_dir),
        "daemon.lock must be released once standalone game connect exits"
    );

    // --- Order 2: `DaemonRuntime::start` FIRST, then `hogman game connect` coordinates via ipc.sock ---
    let mut peer_cfg = DaemonConfig::new(peer_dir.clone());
    peer_cfg.socket_path = Some(peer_dir.join("daemon.sock"));
    peer_cfg.ipc_socket_path = Some(default_ipc_socket_path(&peer_dir));
    peer_cfg.allow_insecure_http = true;
    peer_cfg.allow_relay_disabled = true;
    peer_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let peer_daemon = step_timeout(
        "order2 start peer_daemon",
        Duration::from_secs(20),
        DaemonRuntime::start(peer_cfg),
    )
    .await
    .expect("start peer daemon after standalone game connect exited");
    assert!(is_daemon_lock_held(&peer_dir));
    let ep_before = peer_daemon.pen_local_addr(&gid).await.unwrap();
    let sockets_before = peer_daemon.pen_bound_sockets(&gid).await.unwrap();

    let mut coord_cmd = std::process::Command::new(hogman_bin());
    coord_cmd
        .env("HOGMAN_STATE_DIR", &peer_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("NO_COLOR", "1")
        .args([
            "--allow-insecure-http",
            "game",
            "connect",
            "craft",
            "--pen",
            "lockgame",
            "--addr",
            &host_direct_arg,
        ]);
    let mut coord_child = TestChildGuard::spawn("coord-game-connect", coord_cmd);

    let mut coord_tcp: Option<SocketAddr> = None;
    let coord_ready = coord_child
        .read_stdout_until(
            "order2 coord game connect startup",
            Duration::from_secs(15),
            |line| {
                if let Some(addr_str) = line.strip_prefix("Direct-Only Game TCP listening on ") {
                    coord_tcp = Some(addr_str.trim().parse().expect("parse coordinated TCP addr"));
                } else if line.contains("Press Ctrl-C") {
                    return true;
                }
                false
            },
        )
        .await
        .unwrap_or_else(|err| panic!("{err}"));
    let coord_tcp = match coord_tcp {
        Some(addr) => addr,
        None => {
            let status = coord_child
                .wait_for_exit_timeout("order2 coord premature exit wait", Duration::from_secs(5))
                .await;
            panic!(
                "coordinated TCP addr not reported (ready={coord_ready}, status={status:?})\nstdout:\n{}\nstderr:\n{}",
                coord_child.captured_stdout(),
                coord_child.captured_stderr()
            );
        }
    };

    // Daemon endpoint untouched, port tracked in DialGuard, and live TCP echo succeeds!
    assert_eq!(peer_daemon.pen_local_addr(&gid).await, Some(ep_before));
    assert_eq!(
        peer_daemon.pen_bound_sockets(&gid).await,
        Some(sockets_before)
    );
    assert!(
        peer_daemon
            .dial_guard()
            .is_forbidden_loopback_port(coord_tcp.port()),
        "coordinated game connect must register its TCP port in daemon DialGuard"
    );
    {
        let mut s = step_timeout(
            "order2 coord tcp connect",
            Duration::from_secs(15),
            TcpStream::connect(coord_tcp),
        )
        .await
        .expect("connect coordinated TCP");
        step_timeout(
            "order2 coord tcp write",
            Duration::from_secs(15),
            s.write_all(b"coord-ok"),
        )
        .await
        .unwrap();
        let mut reply = [0u8; 8];
        step_timeout(
            "order2 coord tcp echo read",
            Duration::from_secs(15),
            s.read_exact(&mut reply),
        )
        .await
        .expect("coord tcp echo read");
        assert_eq!(&reply, b"coord-ok");
    }

    coord_child
        .kill_and_wait("order2 stop coord game connect", Duration::from_secs(15))
        .await;
    assert!(
        wait_until(Duration::from_secs(15), || async {
            !peer_daemon
                .dial_guard()
                .is_forbidden_loopback_port(coord_tcp.port())
        })
        .await,
        "stopping coordinated game connect must clean up DialGuard port"
    );

    step_timeout(
        "mutual-exclusion peer_daemon.shutdown",
        Duration::from_secs(20),
        peer_daemon.shutdown(),
    )
    .await;
    step_timeout(
        "mutual-exclusion host_daemon.shutdown",
        Duration::from_secs(20),
        host_daemon.shutdown(),
    )
    .await;
    cancel_be.cancel();
    step_timeout(
        "mutual-exclusion registry.shutdown",
        Duration::from_secs(15),
        registry.shutdown(),
    )
    .await;
}
