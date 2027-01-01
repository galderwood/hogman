//! Long-running client runtime and diagnostics command handlers:
//! `daemon`, `native-host`, and `doctor`.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::browser_setup::{
    BrowserSetupEnv, BrowserSetupInstallOutcome, BrowserSetupInstallRequest, install_browser_setup,
};
use crate::daemon::{
    DaemonConfig, DaemonLockGuard, DaemonRuntime, RotatingDaemonLog, default_ipc_socket_path,
    is_daemon_lock_held,
};
use crate::doctor::{
    DoctorConfig, OwnedPenKeyInfo, backup_and_reset_state_dir, discover_local_owned_pens,
    plan_state_dir_backup, run_doctor,
};
pub(crate) use crate::native_host::{fetch_live_daemon_proxy_ports, spawn_native_snapshot_watcher};
use crate::native_host::{
    AllowedOrigins, chrome_native_manifest_json, firefox_native_manifest_json,
    run_native_host_loop, verify_browser_caller_origin,
};
use crate::service::{
    CommandRunner, ServiceEnv, ServiceKind, SystemCommandRunner, service_status,
};

use super::knock::{ApprovePromptIo, PromptOutcome, StdApproveIo, prompt_exact_token};
use super::terminal::sanitize_cli_display;
use super::{BrowserTarget, CliContext};

/// Polling interval used by `hogman native-host` to push live snapshot updates to Chrome/Firefox.
const NATIVE_HOST_WATCH_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Chunk size read per blocking `std::io::Read::read` call on the detached stdin OS thread.
const DETACHED_STDIN_CHUNK_BYTES: usize = 32 * 1024;

/// Bounded channel capacity (in 32 KiB chunks -> <= 128 KiB in flight) providing backpressure
/// on large piped uploads while keeping RAM bounded.
const DETACHED_STDIN_CHANNEL_CAPACITY: usize = 4;

/// Non-blocking `tokio::io::AsyncRead` wrapper backed by a dedicated detached `std::thread`
/// outside Tokio's blocking thread pool.
///
/// Unlike `tokio::io::stdin()`, an in-flight blocking `read(0)` on a still-open pipe or console
/// never occupies a Tokio blocking worker thread and therefore never blocks `Runtime::drop()` or
/// `Runtime::shutdown_timeout()` when the remote peer closes or a shutdown signal cancels the
/// splice (`RUN-038b`).
pub(crate) struct DetachedStdin {
    rx: tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    pending: Vec<u8>,
    offset: usize,
    eof: bool,
}

impl std::fmt::Debug for DetachedStdin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetachedStdin")
            .field("pending_remaining", &self.pending.len().saturating_sub(self.offset))
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

impl DetachedStdin {
    /// Spawns a dedicated `hogman-stdin` OS thread reading `std::io::stdin()` into a bounded
    /// channel.
    pub(crate) fn new() -> Self {
        Self::from_reader(std::io::stdin())
    }

    /// Spawns a dedicated `hogman-stdin` OS thread reading an arbitrary blocking `Read` source
    /// into a bounded channel.
    pub(crate) fn from_reader<R>(mut reader: R) -> Self
    where
        R: std::io::Read + Send + 'static,
    {
        let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(
            DETACHED_STDIN_CHANNEL_CAPACITY,
        );
        let thread_tx = tx.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("hogman-stdin".to_owned())
            .spawn(move || {
                let mut buf = vec![0u8; DETACHED_STDIN_CHUNK_BYTES];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if thread_tx.blocking_send(Ok(buf[..n].to_vec())).is_err() {
                                break;
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(err) => {
                            let _ = thread_tx.blocking_send(Err(err));
                            break;
                        }
                    }
                }
            })
        {
            let _ = tx.try_send(Err(err));
        }
        Self {
            rx,
            pending: Vec::new(),
            offset: 0,
            eof: false,
        }
    }
}

impl tokio::io::AsyncRead for DetachedStdin {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 || this.eof {
            return std::task::Poll::Ready(Ok(()));
        }
        if this.offset < this.pending.len() {
            let available = &this.pending[this.offset..];
            let to_copy = available.len().min(buf.remaining());
            buf.put_slice(&available[..to_copy]);
            this.offset += to_copy;
            if this.offset == this.pending.len() {
                this.pending = Vec::new();
                this.offset = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }

        loop {
            match this.rx.poll_recv(cx) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(None) => {
                    this.eof = true;
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(Some(Err(err))) => {
                    this.eof = true;
                    return std::task::Poll::Ready(Err(err));
                }
                std::task::Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let to_copy = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..to_copy]);
                    if to_copy < chunk.len() {
                        this.pending = chunk;
                        this.offset = to_copy;
                    }
                    return std::task::Poll::Ready(Ok(()));
                }
            }
        }
    }
}

/// Returns `true` when `socket_path` has a live accepting daemon listener (or fails closed when
/// the socket exists and its liveness cannot be proven dead). A nonexistent socket or a stale
/// Unix socket returning `ConnectionRefused` returns `false`.
fn is_daemon_socket_live(socket_path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        match std::fs::symlink_metadata(socket_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return true;
                }
                let Ok(my_uid) = crate::peer_uid::current_uid() else {
                    return true;
                };
                if meta.uid() != my_uid {
                    return true;
                }
                match std::os::unix::net::UnixStream::connect(socket_path) {
                    Ok(_) => true,
                    Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => false,
                    Err(_) => true,
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let Some(pipe_name) = socket_path.to_str() else {
            return true;
        };
        match hogman_win_proc::probe_windows_pipe_security(pipe_name) {
            Ok(true) => true,
            Ok(false) => false,
            // Fail closed: an existing pipe that failed verification or stayed busy is still
            // treated as live/occupied so callers never assume the daemon is dead.
            Err(_) => true,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        socket_path.exists()
    }
}

fn format_owned_pens_list(owned_pens: &[OwnedPenKeyInfo]) -> String {
    let mut out = String::new();
    for pen in owned_pens {
        match pen.pen_slug.as_deref() {
            Some(slug) => out.push_str(&format!(
                "  - {} (group_id={})\n",
                sanitize_cli_display(slug),
                pen.group_id_hex
            )),
            None => out.push_str(&format!(
                "  - group_id={} (pen slug unreadable from client_state.json)\n",
                pen.group_id_hex
            )),
        }
    }
    out
}

/// Interactive confirmed backup-and-reset workflow for `hogman doctor --reset-state`.
/// Refuses while `hogman daemon` is running, never deletes existing files, atomically moves
/// `state_dir` to a timestamped `0700` sibling backup directory, and initializes a clean `0700`
/// state directory only after exact `RESET` input.
pub(crate) fn run_doctor_reset_state_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    socket_path: &Path,
    daemon_service_running: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    if !interactive {
        bail!(
            "refusing `hogman doctor --reset-state` without an interactive terminal; run interactively to confirm typing RESET"
        );
    }
    if daemon_service_running
        || is_daemon_socket_live(socket_path)
        || is_daemon_lock_held(state_dir)
    {
        bail!(
            "refusing `hogman doctor --reset-state` while `hogman daemon` is running (active daemon lock or socket at '{}'); stop it first with `hogman service stop` (or stop the running daemon process) and retry",
            sanitize_cli_display(&socket_path.display().to_string())
        );
    }
    let plan = plan_state_dir_backup(state_dir)?;
    let owned_pens = discover_local_owned_pens(&plan.state_dir);
    let safe_state = sanitize_cli_display(&plan.state_dir.display().to_string());
    let safe_backup = sanitize_cli_display(&plan.backup_dir.display().to_string());
    let owned_list = format_owned_pens_list(&owned_pens);

    let mut summary = String::new();
    summary
        .push_str("\nBackup-and-reset plan (existing files are preserved; nothing is deleted):\n");
    summary.push_str(&format!("  Current state dir: {safe_state}\n"));
    summary.push_str(&format!("  Backup directory:  {safe_backup}\n"));
    summary.push_str(&format!("  Fresh state dir:   {safe_state} (0700)\n\n"));

    if owned_pens.is_empty() {
        summary.push_str("Owned pens on this machine: (none detected in keys/)\n\n");
    } else {
        summary.push_str("Owned pens on this machine (local owner keys in keys/):\n");
        summary.push_str(&owned_list);
        summary.push('\n');
    }

    let warning = super::style::wrap_indented(
        "The backup holds your owner keys (keys/); do NOT delete it. For a sole-device owner, deleting the backup permanently loses ownership of those pens.",
        super::style::WRAP_WIDTH,
        "IMPORTANT: ",
        "  ",
    );
    summary.push_str(&format!("{warning}\n\n"));

    summary.push_str("To restore from backup later:\n");
    summary.push_str(&format!(
        "  Stop hogman services, remove '{safe_state}', and run:\n  mv '{safe_backup}' '{safe_state}'\n\n"
    ));
    io.write_prompt(&summary)?;

    match prompt_exact_token(
        io,
        "Type RESET to back up and reset local state (anything else cancels): ",
        "RESET",
    )? {
        PromptOutcome::Matched(_) => {}
        PromptOutcome::Mismatch => bail!("confirmation mismatch; local state unchanged"),
        PromptOutcome::Eof => bail!("canceled (EOF); local state unchanged"),
    }

    backup_and_reset_state_dir(&plan)?;
    let mut done = format!(
        "\nBacked up previous state to: {safe_backup}\nInitialized clean state dir: {safe_state}\n"
    );
    if !owned_pens.is_empty() {
        done.push_str("\nOwned pens saved in backup (keys/):\n");
        done.push_str(&owned_list);
    }
    done.push_str(&format!(
        "\nKeep this backup: the backup holds your owner keys (keys/) — do NOT delete it.\nRestore: mv '{safe_backup}' '{safe_state}'\n\nNext: run `hogman init` to create a new pen, or `hogman knock` to join an existing pen.\n"
    ));
    io.write_output(&done)?;
    Ok(())
}

/// Runs browser Native Messaging repair for `hogman doctor --fix` without ever touching
/// `OwnerKeyVault` or `sk_owner`.
pub(crate) fn run_doctor_fix_browser_setup(
    browser_env: &BrowserSetupEnv,
    runner: &dyn CommandRunner,
    binary_path: &Path,
) -> anyhow::Result<BrowserSetupInstallOutcome> {
    install_browser_setup(
        browser_env,
        runner,
        &BrowserSetupInstallRequest {
            binary_path: binary_path.to_path_buf(),
            register_all: false,
            allowed_origins: AllowedOrigins::official(),
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_doctor_cmd(
    ctx: &CliContext,
    default_sock: PathBuf,
    relays: Vec<Url>,
    proxy: Option<Url>,
    socket: Option<PathBuf>,
    fix: bool,
    reset_state: bool,
) -> anyhow::Result<()> {
    if reset_state && ctx.json {
        bail!("`hogman doctor --reset-state` is interactive and cannot be combined with --json");
    }
    let sock_path = socket.unwrap_or(default_sock);
    let (service_env, browser_setup_env) = if ctx.using_default_state_dir {
        (
            Some(ServiceEnv::from_system(ctx.state_dir.clone())),
            Some(BrowserSetupEnv::from_system(ctx.state_dir.clone())),
        )
    } else if fix {
        (
            None,
            Some(BrowserSetupEnv::from_system(ctx.state_dir.clone())),
        )
    } else {
        (None, None)
    };

    if fix && let Some(ref b_env) = browser_setup_env {
        let runner = SystemCommandRunner::new();
        let binary_path = std::env::current_exe().map_err(|err| {
            anyhow::anyhow!("cannot determine current hogman executable path for --fix: {err}")
        })?;
        match run_doctor_fix_browser_setup(b_env, &runner, &binary_path) {
            Ok(outcome) => {
                if !ctx.json {
                    println!(
                        "Repaired browser Native Messaging launcher: {}",
                        sanitize_cli_display(&outcome.launcher_path)
                    );
                    if outcome.registered.is_empty() {
                        println!(
                            "  No supported browser profiles were detected (open Chrome/Firefox once and re-run `hogman doctor --fix`)."
                        );
                    } else {
                        for entry in &outcome.registered {
                            println!(
                                "  Registered {}: {}",
                                sanitize_cli_display(&entry.display_name),
                                sanitize_cli_display(&entry.manifest_path)
                            );
                        }
                    }
                    println!();
                }
            }
            Err(err) => {
                eprintln!(
                    "Warning: browser Native Messaging repair failed: {}",
                    sanitize_cli_display(&err.to_string())
                );
            }
        }
    }

    let report = run_doctor(&DoctorConfig {
        relay_urls: relays,
        proxy_url: proxy,
        daemon_socket_path: Some(sock_path.clone()),
        state_dir: Some(ctx.state_dir.clone()),
        service_env: service_env.clone(),
        browser_setup_env,
        allow_insecure_http: ctx.allow_insecure_http,
        ..DoctorConfig::default()
    })
    .await;

    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!(
            "{}",
            report.render_with_color(super::style::stdout_color(ctx.json))
        );
    }

    if reset_state {
        let daemon_service_running = service_env.as_ref().is_some_and(|env| {
            service_status(env, &SystemCommandRunner::new(), ServiceKind::Daemon)
                .map(|st| st.running)
                .unwrap_or(false)
        });
        let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        let mut io = StdApproveIo;
        run_doctor_reset_state_with_io(
            &ctx.state_dir,
            &sock_path,
            daemon_service_running,
            interactive,
            &mut io,
        )?;
        return Ok(());
    }

    if !report.is_healthy() {
        bail!("hogman doctor detected one or more failures");
    }
    Ok(())
}

pub(super) struct NativeHostCommandArgs {
    pub default_sock: PathBuf,
    pub socket: Option<PathBuf>,
    pub print_manifest: Option<BrowserTarget>,
    pub parent_window: Option<String>,
    #[cfg(any(test, debug_assertions))]
    pub extension_ids: Vec<String>,
    #[cfg(any(test, debug_assertions))]
    pub insecure_allow_no_origin: bool,
    pub origin_args: Vec<String>,
}

async fn run_native_host_stdio_loop(sock_path: PathBuf) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let source = crate::native_host::daemon_snapshot_source(sock_path);

    let (watch_rx, watcher_task) = spawn_native_snapshot_watcher(
        Arc::clone(&source),
        NATIVE_HOST_WATCH_POLL_INTERVAL,
        cancel.clone(),
    )
    .await;

    let res = run_native_host_loop(
        DetachedStdin::new(),
        tokio::io::stdout(),
        source,
        Some(watch_rx),
        cancel.clone(),
    )
    .await;

    cancel.cancel();
    let _ = watcher_task.await;
    res?;
    Ok(())
}

/// Resolves the daemon socket path for the multi-call Native Messaging entrypoint by loading
/// `<state_dir>/config.json` read-only (defaulting cleanly when absent) and honoring
/// `config.socket`.
pub(crate) fn resolve_native_host_multicall_socket_path(
    state_dir: &std::path::Path,
) -> anyhow::Result<PathBuf> {
    Ok(crate::config::resolve_daemon_socket_path_from_config(state_dir)?)
}

/// Multi-call entry point invoked when `argv[0]` names `hogman-native-host` (or `.exe`).
///
/// Enforces compiled-in official browser caller origin verification BEFORE touching the
/// state directory, daemon socket, stdin, or stdout (`#4401`).
pub async fn run_native_host_multicall(raw_args: &[OsString]) -> anyhow::Result<()> {
    let mut parsed_args = Vec::with_capacity(raw_args.len());
    for arg in raw_args {
        let s = arg.to_str().ok_or_else(|| {
            anyhow::anyhow!("unauthorized native messaging caller origin: non-UTF-8 argument")
        })?;
        parsed_args.push(s.to_owned());
    }

    let allowed = AllowedOrigins::for_runtime()?;
    let _verified_origin = verify_browser_caller_origin(&parsed_args, &allowed)?;

    let state_dir = match std::env::var_os("HOGMAN_STATE_DIR").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => super::default_state_dir()?,
    };
    crate::dev_guard::ensure_not_prod_state_dir(&state_dir)?;
    let sock_path = resolve_native_host_multicall_socket_path(&state_dir)?;
    run_native_host_stdio_loop(sock_path).await
}

pub(super) async fn run_native_host(
    ctx: &CliContext,
    args: NativeHostCommandArgs,
) -> anyhow::Result<()> {
    if let Some(browser) = args.print_manifest {
        let launcher_path = BrowserSetupEnv::from_system(ctx.state_dir.clone()).launcher_path()?;
        let allowed = AllowedOrigins::official();
        let manifest = match browser {
            BrowserTarget::Chrome => {
                #[cfg(any(test, debug_assertions))]
                let ids_owned: Vec<String> = if args.extension_ids.is_empty() {
                    allowed.chrome_ids().to_vec()
                } else {
                    args.extension_ids
                };
                #[cfg(not(any(test, debug_assertions)))]
                let ids_owned: Vec<String> = allowed.chrome_ids().to_vec();
                let ids: Vec<&str> = ids_owned.iter().map(String::as_str).collect();
                chrome_native_manifest_json(&launcher_path, &ids)?
            }
            BrowserTarget::Firefox => {
                #[cfg(any(test, debug_assertions))]
                let ids_owned: Vec<String> = if args.extension_ids.is_empty() {
                    allowed.firefox_ids().to_vec()
                } else {
                    args.extension_ids
                };
                #[cfg(not(any(test, debug_assertions)))]
                let ids_owned: Vec<String> = allowed.firefox_ids().to_vec();
                let ids: Vec<&str> = ids_owned.iter().map(String::as_str).collect();
                firefox_native_manifest_json(&launcher_path, &ids)?
            }
        };
        print!("{manifest}");
        return Ok(());
    }

    let mut raw_origin_args = args.origin_args;
    if let Some(pw) = args.parent_window {
        raw_origin_args.push(format!("--parent-window={pw}"));
    }

    #[cfg(any(test, debug_assertions))]
    let skip_origin_check = args.insecure_allow_no_origin;
    #[cfg(not(any(test, debug_assertions)))]
    let skip_origin_check = false;

    if !skip_origin_check {
        let allowed = AllowedOrigins::for_runtime()?;
        let _verified_origin = verify_browser_caller_origin(&raw_origin_args, &allowed)?;
    }

    let sock_path = args.socket.unwrap_or(args.default_sock);
    run_native_host_stdio_loop(sock_path).await
}

struct DaemonLogSinkGuard;

impl Drop for DaemonLogSinkGuard {
    fn drop(&mut self) {
        crate::tui::tracing_sink::deactivate_daemon_log_sink();
    }
}

fn format_daemon_running_message(state_dir: &Path, sock_path: &Path) -> String {
    #[cfg(unix)]
    {
        let _ = state_dir;
        format!(
            "Hogman daemon running (socket: {}). Press Ctrl-C to stop.",
            sock_path.display()
        )
    }
    #[cfg(windows)]
    {
        let _ = state_dir;
        format!(
            "Hogman daemon running (pipe: {}). Press Ctrl-C to stop.",
            sock_path.display()
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = sock_path;
        format!(
            "Hogman daemon running (state: {}). Press Ctrl-C to stop.",
            state_dir.display()
        )
    }
}

pub(super) async fn run_daemon(
    ctx: &CliContext,
    default_sock: PathBuf,
    socket: Option<PathBuf>,
) -> anyhow::Result<()> {
    // Acquire the exclusive daemon lock BEFORE opening or activating `RotatingDaemonLog`
    // so a contending second daemon can never write to or rotate `daemon.log` under a live daemon.
    let state_dir_for_lock = ctx.state_dir.clone();
    let daemon_lock = tokio::task::spawn_blocking(move || DaemonLockGuard::acquire(&state_dir_for_lock))
        .await
        .map_err(|err| anyhow::anyhow!("daemon lock acquisition task panicked: {err}"))??;
    let daemon_log = Arc::new(RotatingDaemonLog::open(&ctx.state_dir)?);
    crate::tui::tracing_sink::activate_daemon_log_sink(daemon_log);
    let _log_guard = DaemonLogSinkGuard;

    let sock_path = socket.unwrap_or(default_sock);
    let running_msg = format_daemon_running_message(&ctx.state_dir, &sock_path);
    let mut cfg = DaemonConfig::new(ctx.state_dir.clone());
    cfg.socket_path = Some(sock_path);
    cfg.ipc_socket_path = Some(default_ipc_socket_path(&ctx.state_dir));
    cfg.allow_insecure_http = ctx.allow_insecure_http;

    let daemon = Arc::new(DaemonRuntime::start_with_lock(cfg, daemon_lock).await?);

    let initial_snap = daemon.current_admin_snapshot().await;
    for pen in &initial_snap.pens {
        match pen.proxy_port {
            Some(port) => println!(
                "Pen '{}' ({}.{}) proxy listening on 127.0.0.1:{port}",
                pen.pen_slug, pen.pen_slug, pen.pen_apex
            ),
            None => println!(
                "Pen '{}' ({}.{}) status: {} (proxy not running)",
                pen.pen_slug, pen.pen_slug, pen.pen_apex, pen.status
            ),
        }
    }

    println!("{running_msg}");
    wait_for_shutdown_signal().await;

    daemon.shutdown_shared().await;
    Ok(())
}

/// Pre-installed shutdown signal waiter (`SIGINT` + Unix `SIGTERM`).
///
/// Installing before spawning the signal watcher task guarantees the Unix `SIGTERM` handler is
/// registered before stdio splice writes any ready/banner output to the caller.
pub(super) struct ShutdownSignal {
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
}

impl ShutdownSignal {
    pub(super) fn install() -> Self {
        #[cfg(unix)]
        {
            let sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            Self { sigterm }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    pub(super) async fn wait(self) {
        #[cfg(unix)]
        {
            match self.sigterm {
                Some(mut sigterm) => {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = sigterm.recv() => {}
                    }
                }
                None => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

pub(super) async fn wait_for_shutdown_signal() {
    ShutdownSignal::install().wait().await;
}

#[cfg(test)]
mod detached_stdin_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn assert_async_read_send_unpin<T: tokio::io::AsyncRead + Send + Unpin>() {}

    #[tokio::test]
    async fn detached_stdin_small_buf_reads_preserve_100kib_payload_and_clean_eof() {
        assert_async_read_send_unpin::<DetachedStdin>();

        let expected: Vec<u8> = (0..(100 * 1024usize))
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
            .collect();
        let mut reader = DetachedStdin::from_reader(std::io::Cursor::new(expected.clone()));

        let mut received = Vec::with_capacity(expected.len());
        let mut small = [0u8; 7];
        loop {
            let n = reader.read(&mut small).await.expect("read chunk");
            if n == 0 {
                break;
            }
            received.extend_from_slice(&small[..n]);
        }
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        // Repeated reads after EOF continue returning 0 immediately.
        assert_eq!(reader.read(&mut small).await.expect("post-eof read"), 0);
    }

    #[tokio::test]
    async fn detached_stdin_retries_eintr_and_propagates_fatal_io_error() {
        struct EintrThenDataThenErr {
            step: u8,
        }

        impl std::io::Read for EintrThenDataThenErr {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.step += 1;
                match self.step {
                    1 => Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "simulated EINTR",
                    )),
                    2 => {
                        let data = b"after-eintr";
                        let n = data.len().min(buf.len());
                        buf[..n].copy_from_slice(&data[..n]);
                        Ok(n)
                    }
                    _ => Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "simulated read error",
                    )),
                }
            }
        }

        let mut reader = DetachedStdin::from_reader(EintrThenDataThenErr { step: 0 });
        let mut first = [0u8; 16];
        let n = reader.read(&mut first).await.expect("data after EINTR");
        assert_eq!(&first[..n], b"after-eintr");

        let err = reader
            .read(&mut first)
            .await
            .expect_err("fatal read error must propagate");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn detached_stdin_drop_while_blocked_does_not_block_tokio_runtime_shutdown() {
        struct BlockingReader {
            started_tx: Option<std::sync::mpsc::SyncSender<()>>,
            release_rx: std::sync::mpsc::Receiver<()>,
        }

        impl std::io::Read for BlockingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                if let Some(tx) = self.started_tx.take() {
                    let _ = tx.send(());
                }
                let _ = self.release_rx.recv();
                Ok(0)
            }
        }

        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build test runtime");

        rt.block_on(async move {
            let mut stdin = DetachedStdin::from_reader(BlockingReader {
                started_tx: Some(started_tx),
                release_rx,
            });
            started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("detached reader thread entered blocking read()");

            let cancel = CancellationToken::new();
            let cancel_fire = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                cancel_fire.cancel();
            });

            let mut buf = [0u8; 64];
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = stdin.read(&mut buf) => panic!("blocking reader unexpectedly returned early"),
            }
            drop(stdin);
        });

        // Prove Tokio runtime drops IMMEDIATELY (well under 200 ms) even though the detached
        // `hogman-stdin` OS thread is STILL blocked inside `read()`!
        let drop_started = std::time::Instant::now();
        drop(rt);
        assert!(
            drop_started.elapsed() < Duration::from_millis(200),
            "Runtime::drop() must not wait on DetachedStdin OS thread (took {:?})",
            drop_started.elapsed()
        );

        // Cleanly release the test's blocking reader thread before returning.
        let _ = release_tx.send(());
    }
}

#[cfg(test)]
mod daemon_startup_msg_tests {
    use super::*;

    #[test]
    fn fric033_daemon_running_message_matches_platform() {
        let state_dir = Path::new("hogman-state");
        #[cfg(unix)]
        let sock_path = state_dir.join("daemon.sock");
        #[cfg(windows)]
        let sock_path = crate::config::default_daemon_socket_path(state_dir);
        #[cfg(not(any(unix, windows)))]
        let sock_path = state_dir.join("daemon.sock");
        let msg = format_daemon_running_message(state_dir, &sock_path);
        #[cfg(unix)]
        {
            assert!(
                msg.contains("(socket: ") && msg.contains("daemon.sock"),
                "Unix daemon startup message must report socket path: {msg}"
            );
        }
        #[cfg(windows)]
        {
            assert!(
                msg.contains("(pipe: ") && msg.contains(r"\\.\pipe\hogman-daemon-"),
                "Windows daemon startup message must report named-pipe path: {msg}"
            );
        }
        #[cfg(not(any(unix, windows)))]
        {
            assert!(
                msg.contains("(state: ") && !msg.contains("daemon.sock"),
                "non-Unix/Windows daemon startup message must report state_dir: {msg}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn doctor_fix_repairs_browser_setup_in_tempdir_without_touching_owner_keys() {
        use std::os::unix::fs::PermissionsExt;

        use crate::browser_setup::{BrowserPlatform, BrowserSetupEnv, inspect_browser_setup};
        use crate::service::{CmdOutput, CommandRunner};

        struct NoopRunner;
        impl CommandRunner for NoopRunner {
            fn run(&self, _program: &str, _args: &[String]) -> std::io::Result<CmdOutput> {
                Ok(CmdOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let tmp = std::env::temp_dir().join(format!("hm-doc-fix-{}", hex::encode(rnd)));
        let home_dir = tmp.join("home");
        let state_dir = tmp.join("state");
        std::fs::create_dir_all(&home_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let fake_bin = tmp.join("hogman");
        std::fs::write(&fake_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Create a detected Chrome NativeMessagingHosts parent directory inside tempdir home.
        let chrome_parent = home_dir.join("Library/Application Support/Google/Chrome");
        std::fs::create_dir_all(&chrome_parent).unwrap();

        let browser_env = BrowserSetupEnv {
            platform: BrowserPlatform::MacOs,
            home_dir: Some(home_dir),
            xdg_config_home: None,
            local_app_data: None,
            app_data: None,
            state_dir: state_dir.clone(),
        };
        let outcome =
            run_doctor_fix_browser_setup(&browser_env, &NoopRunner, &fake_bin).expect("doctor --fix");
        assert!(
            !outcome.launcher_path.is_empty(),
            "doctor --fix must install Native Messaging launcher"
        );
        let inspected =
            inspect_browser_setup(&browser_env, &NoopRunner).expect("inspect after fix");
        assert!(inspected.launcher_present);
        assert!(
            inspected.browsers.iter().any(|b| b.registered),
            "doctor --fix must register detected browser manifest"
        );
        assert!(
            !state_dir.join("keys").exists(),
            "doctor --fix must never create or access owner key files"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
