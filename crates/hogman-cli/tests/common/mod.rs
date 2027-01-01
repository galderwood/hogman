pub use hogman_test_support::mock_registry;

use std::ffi::OsString;
use std::fmt;
use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use hogman_cli::ops::{
    AUTO_SERVER_CERT_GRANT_TTL_DAYS, ServerTargetResolution, load_or_init_master_seed,
    load_owner_secret_key, load_verified_pen_gmk, prepare_server_target_candidates, server_disable,
    server_enable, store_device_hybrid_kem,
};
use hogman_cli::registry_client::RegistryClient;
use hogman_cli::state::{
    ClientStore, PenClientRecord, open_hot_keychain, open_owner_vault,
};
use hogman_dag::{
    AddDeviceOp, CanonicalCbor, Ed25519PublicKey, GrantId, HybridKemKeyPair, IssueCertGrantOp,
    LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry,
    WrapAlg, derive_pen_transport_key, sign_acme_root_grant, sign_device_pop, wrap_gmk,
};
use serde_json::Value;
use url::Url;

const DEFAULT_CLI_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CAPTURED_SUBPROCESS_BYTES: usize = 4 * 1024 * 1024;
const MAX_CAPTURED_CHILD_BYTES: usize = 256 * 1024;

/// Returns the compile-time path to the `hogman` binary under test.
#[allow(dead_code)]
pub fn hogman_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hogman")
}

/// Polls `pred` every 25 ms until it returns `true` or `timeout` elapses.
#[allow(dead_code)]
pub async fn wait_until<F, Fut>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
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

/// Captured exit status, stdout, and stderr from a [`CliHarness`] subprocess run.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct CliOutput {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

#[allow(dead_code)]
impl CliOutput {
    /// Returns `true` iff the child exited with status code 0.
    pub fn success(&self) -> bool {
        self.status.success()
    }
}

fn append_bounded_bytes(buf: &Mutex<Vec<u8>>, chunk: &[u8], cap: usize) {
    let mut guard = buf.lock().unwrap_or_else(|e| e.into_inner());
    let remaining = cap.saturating_sub(guard.len());
    if remaining > 0 {
        let take = chunk.len().min(remaining);
        guard.extend_from_slice(&chunk[..take]);
    }
}

fn spawn_pipe_drain_thread<R: Read + Send + 'static>(
    mut reader: R,
    buf: Arc<Mutex<Vec<u8>>>,
    cap: usize,
) -> mpsc::Receiver<()> {
    let (done_tx, done_rx) = mpsc::sync_channel(1);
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

/// RAII child-process guard backed strictly by `std::process::Child` (avoiding Tokio Unix
/// `SIGCHLD` races across parallel `#[tokio::test]` runtimes). Drains stdout/stderr on OS threads
/// and unconditionally kills + reaps the process on [`Drop`].
#[allow(dead_code)]
pub struct TestChildGuard {
    label: String,
    pid: u32,
    child: Arc<Mutex<Option<std::process::Child>>>,
    stdout_buf: Arc<Mutex<Vec<u8>>>,
    stderr_buf: Arc<Mutex<Vec<u8>>>,
    stdout_lines_rx: tokio::sync::mpsc::UnboundedReceiver<String>,
}

impl fmt::Debug for TestChildGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestChildGuard")
            .field("label", &self.label)
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

#[allow(dead_code)]
impl TestChildGuard {
    /// Spawns `cmd` with piped stdout/stderr and null stdin under a kill+reap [`Drop`] guard.
    pub fn spawn(label: impl Into<String>, mut cmd: Command) -> Self {
        let label = label.into();
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .unwrap_or_else(|err| panic!("failed spawning child '{label}': {err}"));
        let pid = child.id();

        let stdout_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let (line_tx, line_rx) = tokio::sync::mpsc::unbounded_channel();

        if let Some(stdout) = child.stdout.take() {
            let stdout_buf_clone = Arc::clone(&stdout_buf);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stdout);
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
            let _ = spawn_pipe_drain_thread(
                stderr,
                Arc::clone(&stderr_buf),
                MAX_CAPTURED_CHILD_BYTES,
            );
        }

        Self {
            label,
            pid,
            child: Arc::new(Mutex::new(Some(child))),
            stdout_buf,
            stderr_buf,
            stdout_lines_rx: line_rx,
        }
    }

    /// Returns the OS process ID of the spawned child.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Non-blocking exit check; reaps and returns `Some(status)` once exited.
    pub fn try_status(&self) -> Option<ExitStatus> {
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

    /// Returns captured stdout bytes decoded lossily as UTF-8.
    pub fn captured_stdout(&self) -> String {
        String::from_utf8_lossy(&self.stdout_buf.lock().unwrap_or_else(|e| e.into_inner()))
            .into_owned()
    }

    /// Returns captured stderr bytes decoded lossily as UTF-8.
    pub fn captured_stderr(&self) -> String {
        String::from_utf8_lossy(&self.stderr_buf.lock().unwrap_or_else(|e| e.into_inner()))
            .into_owned()
    }

    /// Reads stdout lines until `on_line` returns `true`, EOF, or `timeout`.
    pub async fn read_stdout_until<F>(
        &mut self,
        phase: &str,
        timeout: Duration,
        mut on_line: F,
    ) -> Result<bool, String>
    where
        F: FnMut(&str) -> bool,
    {
        let started = Instant::now();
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

    /// Waits up to `timeout` for the child to exit cleanly, returning its [`ExitStatus`].
    pub async fn wait_for_exit_timeout(
        &mut self,
        phase: &str,
        timeout: Duration,
    ) -> Result<ExitStatus, String> {
        let child_arc = Arc::clone(&self.child);
        let label = self.label.clone();
        let pid = self.pid;
        let phase_owned = phase.to_owned();
        let stdout_buf = Arc::clone(&self.stdout_buf);
        let stderr_buf = Arc::clone(&self.stderr_buf);

        tokio::task::spawn_blocking(move || {
            let started = Instant::now();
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
                if Instant::now() >= deadline {
                    let stdout = String::from_utf8_lossy(
                        &stdout_buf.lock().unwrap_or_else(|e| e.into_inner()),
                    )
                    .into_owned();
                    let stderr = String::from_utf8_lossy(
                        &stderr_buf.lock().unwrap_or_else(|e| e.into_inner()),
                    )
                    .into_owned();
                    return Err(format!(
                        "phase '{phase_owned}': timed out after {:?} waiting for '{label}' (pid={pid}) to exit\nstdout:\n{stdout}\nstderr:\n{stderr}",
                        started.elapsed()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })
        .await
        .unwrap_or_else(|err| panic!("phase '{phase}': wait_for_exit_timeout task panicked: {err}"))
    }

    /// Immediately kills and reaps the child if it is still running.
    pub fn kill_and_wait(&self) {
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Sends `SIGINT` to the child process on Unix platforms.
    #[cfg(unix)]
    pub async fn send_sigint(&self, phase: &str, timeout: Duration) {
        let mut cmd = Command::new("kill");
        cmd.args(["-INT", &self.pid.to_string()]);
        let out = run_std_command(cmd, None, timeout).await;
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
}

impl Drop for TestChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

async fn run_std_command(
    mut cmd: Command,
    stdin_data: Option<String>,
    timeout: Duration,
) -> CliOutput {
    tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let deadline = started + timeout;
        let cmd_desc = format!("{cmd:?}");
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd
            .spawn()
            .unwrap_or_else(|err| panic!("failed spawning {cmd_desc}: {err}"));
        let pid = child.id();

        let stdin_writer = if let Some(input) = stdin_data {
            let mut stdin = child.stdin.take().expect("piped stdin");
            Some(std::thread::spawn(move || {
                let _ = stdin.write_all(input.as_bytes());
                let _ = stdin.flush();
                drop(stdin);
            }))
        } else {
            None
        };

        let stdout_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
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
                    if Instant::now() >= deadline {
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("try_wait failed for pid={pid} ({cmd_desc}): {err}");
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
                "subprocess pid={pid} timed out after {:?} (limit {:?})\ncmd: {cmd_desc}\npartial stdout:\n{partial_stdout}\npartial stderr:\n{partial_stderr}",
                started.elapsed(),
                timeout
            );
        };

        if let Some(handle) = stdin_writer {
            let _ = handle.join();
        }
        if let Some(rx) = stdout_done {
            let _ = rx.recv_timeout(Duration::from_secs(2));
        }
        if let Some(rx) = stderr_done {
            let _ = rx.recv_timeout(Duration::from_secs(2));
        }
        let stdout =
            String::from_utf8_lossy(&stdout_buf.lock().unwrap_or_else(|e| e.into_inner()))
                .into_owned();
        let stderr =
            String::from_utf8_lossy(&stderr_buf.lock().unwrap_or_else(|e| e.into_inner()))
                .into_owned();
        CliOutput {
            status,
            stdout,
            stderr,
        }
    })
    .await
    .unwrap_or_else(|err| panic!("CLI subprocess blocking task panicked: {err}"))
}

/// Reusable subprocess harness for running the compiled `hogman` CLI binary against a dedicated
/// state directory with bounded timeouts, custom environment overrides, and safe child guards.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct CliHarness {
    state_dir: PathBuf,
    envs: Vec<(OsString, OsString)>,
    removed_envs: Vec<OsString>,
    timeout: Duration,
}

#[allow(dead_code)]
impl CliHarness {
    /// Creates a new harness targeting `state_dir` (via `HOGMAN_STATE_DIR`) with a 30s default
    /// timeout.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            envs: Vec::new(),
            removed_envs: Vec::new(),
            timeout: DEFAULT_CLI_TIMEOUT,
        }
    }

    /// Returns the configured state directory path.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Appends an environment variable override for every invocation built by this harness.
    pub fn with_env(mut self, key: impl Into<OsString>, val: impl Into<OsString>) -> Self {
        self.envs.push((key.into(), val.into()));
        self
    }

    /// Removes an environment variable for every invocation built by this harness.
    pub fn without_env(mut self, key: impl Into<OsString>) -> Self {
        self.removed_envs.push(key.into());
        self
    }

    /// Overrides the per-command timeout for [`Self::run`] / [`Self::run_with_stdin`] /
    /// [`Self::run_json`] / [`Self::run_json_with_stdin`].
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn build_command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(hogman_bin());
        cmd.env("HOGMAN_STATE_DIR", &self.state_dir);
        for key in &self.removed_envs {
            cmd.env_remove(key);
        }
        for (key, val) in &self.envs {
            cmd.env(key, val);
        }
        cmd.args(args);
        cmd
    }

    /// Executes `hogman <args...>` with null stdin and returns its [`CliOutput`].
    pub async fn run(&self, args: &[&str]) -> CliOutput {
        run_std_command(self.build_command(args), None, self.timeout).await
    }

    /// Executes `hogman <args...>` feeding `stdin_data` to stdin and returns its [`CliOutput`].
    pub async fn run_with_stdin(&self, args: &[&str], stdin_data: &str) -> CliOutput {
        run_std_command(
            self.build_command(args),
            Some(stdin_data.to_owned()),
            self.timeout,
        )
        .await
    }

    /// Executes `hogman <args...>`, asserts exit status 0, and parses stdout as JSON.
    pub async fn run_json(&self, args: &[&str]) -> Value {
        let out = self.run(args).await;
        assert!(
            out.success(),
            "hogman {args:?} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
            out.status,
            out.stdout,
            out.stderr
        );
        serde_json::from_str(&out.stdout).unwrap_or_else(|err| {
            panic!(
                "invalid JSON from hogman {args:?}: {err}\nstdout:\n{}\nstderr:\n{}",
                out.stdout, out.stderr
            )
        })
    }

    /// Executes `hogman <args...>` with `stdin_data`, asserts exit status 0, and parses stdout as
    /// JSON.
    pub async fn run_json_with_stdin(&self, args: &[&str], stdin_data: &str) -> Value {
        let out = self.run_with_stdin(args, stdin_data).await;
        assert!(
            out.success(),
            "hogman {args:?} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
            out.status,
            out.stdout,
            out.stderr
        );
        serde_json::from_str(&out.stdout).unwrap_or_else(|err| {
            panic!(
                "invalid JSON from hogman {args:?}: {err}\nstdout:\n{}\nstderr:\n{}",
                out.stdout, out.stderr
            )
        })
    }

    /// Spawns a long-running `hogman <args...>` child wrapped in a [`TestChildGuard`] that kills
    /// and reaps the child automatically on [`Drop`].
    pub fn spawn_child(&self, label: impl Into<String>, args: &[&str]) -> TestChildGuard {
        TestChildGuard::spawn(label, self.build_command(args))
    }
}

/// Computes the Phase-B `member_id` for a test directory insertion:
/// - Pre-Phase-B snapshots (`!dir.uses_phase_b_identity()`) keep `None`.
/// - Phase-B snapshots inherit the existing `member_id` when the normalized handle already exists
///   in `dir.members`, and otherwise mint a fresh unique non-zero 16-byte `member_id`.
#[allow(dead_code)]
pub fn member_id_for_test_directory(
    dir: &hogman_dag::DirectorySnapshot,
    handle: &str,
) -> Option<[u8; hogman_dag::MEMBER_ID_LEN]> {
    if !dir.uses_phase_b_identity() {
        return None;
    }
    let norm = hogman_dag::normalize_member_handle(handle).ok();
    if let Some(ref norm_h) = norm
        && let Some(existing_mid) = dir.members.values().find_map(|p| {
            (hogman_dag::normalize_member_handle(&p.handle).ok().as_deref() == Some(norm_h.as_str()))
                .then_some(p.member_id)
                .flatten()
        })
    {
        return Some(existing_mid);
    }
    Some(hogman_cli::ops::generate_unique_member_id(dir).expect("generate unique test member_id"))
}

/// Directly enrolls `member_dir` into `pen` owned by `owner_dir` via signed Layer-0 `AddDeviceOp`
/// (+ optional 90-day Root-Pen `IssueCertGrantOp` when `is_server == true`) and updates the
/// owner-signed encrypted directory + local pins. Returns `(approved_device_pubkey, optional_grant_id)`.
#[allow(dead_code, clippy::too_many_arguments)]
pub async fn enroll_direct_for_e2e(
    owner_dir: &Path,
    member_dir: &Path,
    pen: &str,
    reg_url: &str,
    handle: &str,
    device_name: &str,
    is_server: bool,
    _unused_no_auto_renew: bool,
) -> (Ed25519PublicKey, Option<GrantId>) {
    std::fs::create_dir_all(member_dir).expect("create member_dir");
    let mut owner_store = ClientStore::open(owner_dir.to_path_buf()).expect("open owner store");
    let owner_hot = open_hot_keychain(owner_dir).expect("open owner hot keychain");
    let owner_vault = open_owner_vault(owner_dir).expect("open owner vault");
    let owner_rec = owner_store
        .find_by_slug(pen)
        .expect("find owner pen")
        .clone();
    let sk_owner = load_owner_secret_key(&owner_vault, owner_rec.group_id).expect("load sk_owner");
    let mut state = owner_store
        .load_pen_authority_log(&owner_rec.group_id)
        .expect("load owner log")
        .expect("owner log present");
    let gmk = load_verified_pen_gmk(&owner_hot, &state).expect("load gmk");

    let mem_hot = open_hot_keychain(member_dir).expect("open member hot keychain");
    let mem_seed = load_or_init_master_seed(&mem_hot).expect("load member seed");
    let mem_sk = derive_pen_transport_key(&mem_seed, &owner_rec.group_id);
    let mem_pk = mem_sk.public_key();
    let mem_kem = HybridKemKeyPair::generate().expect("generate member kem");
    store_device_hybrid_kem(&mem_hot, owner_rec.group_id, &mem_kem).expect("store member kem");
    let mem_ek = mem_kem.public_key().expect("member ek");

    let reg = RegistryClient::new(Url::parse(reg_url).expect("parse reg url"), true)
        .expect("build registry client");
    let add = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: owner_rec.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: mem_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: mem_ek.clone(),
            device_pop: sign_device_pop(&mem_sk, &owner_rec.group_id, &mem_ek).expect("device pop"),
            is_host: is_server,
            device_wrap: wrap_gmk(
                &gmk,
                &mem_ek,
                &owner_rec.group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &mem_pk,
            )
            .expect("wrap gmk"),
        })),
    }
    .sign(&sk_owner)
    .expect("sign add device");
    state.apply_entry(add.clone(), None).expect("apply add");
    reg.append_entry(&sk_owner, &owner_rec.group_id, &add, None, &[])
        .await
        .expect("append add device");

    let mut grant_id_opt = None;
    if is_server {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let grant_id = GrantId::generate().expect("grant id");
        let expires_at_unix =
            now_unix.saturating_add(AUTO_SERVER_CERT_GRANT_TTL_DAYS.saturating_mul(86_400));
        let ns1_grant_sig = sign_acme_root_grant(
            &sk_owner,
            &owner_rec.group_id,
            state.owner_epoch(),
            &grant_id,
            &mem_pk,
            expires_at_unix,
        );
        let grant = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: owner_rec.group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: mem_pk,
                expires_at_unix,
                ns1_grant_sig,
            }),
        }
        .sign(&sk_owner)
        .expect("sign grant");
        state.apply_entry(grant.clone(), None).expect("apply grant");
        reg.append_entry(&sk_owner, &owner_rec.group_id, &grant, None, &[])
            .await
            .expect("append grant");
        grant_id_opt = Some(grant_id);
    }

    let mut dir = owner_rec.directory.clone().expect("owner directory");
    let member_id = member_id_for_test_directory(&dir, handle);
    dir.members.insert(
        mem_pk,
        MemberProfile {
            handle: handle.to_owned(),
            device_name: device_name.to_owned(),
            member_id,
        },
    );
    let dir_seq = owner_rec.directory_seq + 1;
    let signed_dir = SignedDirectorySnapshot::sign(
        &sk_owner,
        owner_rec.group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        dir_seq,
        &gmk,
        &dir,
    )
    .expect("sign dir");
    reg.put_directory(
        &owner_rec.group_id,
        &sk_owner,
        &signed_dir.to_canonical_cbor().expect("dir cbor"),
    )
    .await
    .expect("put dir");

    owner_store
        .save_pen_authority_log(&state)
        .expect("save owner log");
    owner_store
        .mutate_pen_atomic(&owner_rec.group_id, |r| {
            r.record_verified_authority_head(&state);
            r.directory = Some(dir);
            r.directory_seq = dir_seq;
            Ok(())
        })
        .expect("update owner pen");

    let mut mem_store = ClientStore::open(member_dir.to_path_buf()).expect("open member store");
    let mut mem_rec = PenClientRecord::new_joined_pin(
        owner_rec.group_id,
        owner_rec.genesis_hash,
        sk_owner.public_key(),
        mem_pk,
    );
    mem_rec.registry_url = Url::parse(reg_url).expect("parse reg url");
    mem_rec.pen_slug = pen.to_owned();
    mem_rec.pen_apex = owner_rec.pen_apex.clone();
    mem_store.upsert_pen(mem_rec).expect("upsert member pen");

    (mem_pk, grant_id_opt)
}

/// Direct `hogman-client-ops` helper replacing the removed `hogman server enable|disable` CLI
/// subcommand in e2e tests (`D-133` Option A). Preserves exact Layer-0 `SetDeviceHost`, cert-grant
/// issuance/revocation, and local `streams.json` cleanup (`RT-7`).
#[allow(dead_code)]
pub async fn server_toggle_for_e2e(
    owner_dir: &Path,
    pen: &str,
    enable: bool,
    handle_or_pk: &str,
    device_opt: Option<&str>,
) -> serde_json::Value {
    let mut store = ClientStore::open(owner_dir.to_path_buf()).expect("open owner store");
    let hot = open_hot_keychain(owner_dir).expect("open owner hot keychain");
    let owner = open_owner_vault(owner_dir).expect("open owner vault");
    let resolved = prepare_server_target_candidates(
        &mut store,
        &hot,
        &owner,
        pen,
        handle_or_pk,
        device_opt,
        true,
    )
    .await
    .expect("resolve server target candidate");
    let target_pk = match resolved {
        ServerTargetResolution::Single(cand) => cand.device_pubkey,
        ServerTargetResolution::Multiple { candidates, .. } => {
            panic!(
                "ambiguous server target '{handle_or_pk}' ({:?}) in e2e helper: {} candidates",
                device_opt,
                candidates.len()
            );
        }
    };
    if enable {
        let out = server_enable(&mut store, &hot, &owner, pen, target_pk, true)
            .await
            .expect("server_enable");
        serde_json::to_value(out).expect("serialize ServerEnableOutcome")
    } else {
        let out = server_disable(&mut store, &hot, &owner, pen, target_pk, true)
            .await
            .expect("server_disable");
        serde_json::to_value(out).expect("serialize ServerDisableOutcome")
    }
}
