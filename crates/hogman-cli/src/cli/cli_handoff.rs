//! RFC 8252 loopback `/cli` handoff listener for `hogman init` (`D-98`, `#4782` §1).
//!
//! Security properties:
//! - Binds strictly `127.0.0.1:0` (never `localhost`, never `0.0.0.0`)
//! - Sends a fresh 128-bit CSPRNG `state` (32 lowercase hex chars) to `GET <signup>/cli?port=&state=`
//! - Accepts exactly ONE `POST /callback` request and closes immediately
//! - Requires exact `Host: 127.0.0.1:<port>` (DNS-rebinding defense)
//! - Caps body strictly at 4096 bytes (rejects oversize with HTTP 413; never truncates)
//! - Compares `state` in constant time (`subtle::ConstantTimeEq`)
//! - Strictly validates `code` against `^PIG-[A-Z0-9]{4}-[A-Z0-9]{4}$` (and optional `pen_slug`)
//! - Returns a static "return to your terminal" HTML page with zero scripts and zero redirects
//! - Times out after 10 minutes and returns [`CliHandoffOutcome::TimedOut`] so `hogman init`
//!   falls back cleanly to manual code paste

use std::ffi::OsStr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::post;
use hogman_dag::crypto::random_bytes;
use hogman_dag::names::validate_pen_slug;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, oneshot};
use url::Url;
use zeroize::Zeroizing;

use super::admission::{
    MAX_CLAIM_CODE_FILE_BYTES, read_claim_code_stdin_or_prompt, validate_pig_claim_code,
};
#[cfg(not(unix))]
use super::terminal::read_secret_line_from_event_source;
use super::terminal::{MAX_SECRET_LINE_BYTES, NoEchoGuard, read_bounded_secret_line};

/// Maximum accepted `POST /callback` body size in bytes (rejects oversize with HTTP 413).
pub const CLI_CALLBACK_MAX_BODY_BYTES: usize = 4096;

/// Default timeout waiting for the browser to deliver the single-use sign-up code (`10` minutes).
pub const CLI_HANDOFF_DEFAULT_TIMEOUT: Duration = Duration::from_secs(10 * 60);

const STATIC_DONE_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Hogman sign-up received</title></head>\
<body style=\"font-family:system-ui,sans-serif;max-width:34rem;margin:4rem auto;padding:0 1rem;line-height:1.5\">\
<h1>Sign-up code received</h1>\
<p>You can close this browser tab and return to your terminal.</p>\
</body></html>";

/// Result of a `/cli` loopback handoff attempt.
#[derive(Debug)]
pub enum CliHandoffOutcome {
    Received {
        code: Zeroizing<String>,
        pen_slug: Option<String>,
    },
    TimedOut,
}

type HandoffResult = (Zeroizing<String>, Option<String>);

#[derive(Clone)]
struct HandoffState {
    expected_host: String,
    expected_state: Zeroizing<String>,
    tx: Arc<Mutex<Option<oneshot::Sender<HandoffResult>>>>,
}

fn static_html_response(status: StatusCode, body: &'static str) -> Response {
    let mut resp = (status, Html(body)).into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn static_text_response(status: StatusCode, msg: &'static str) -> Response {
    let mut resp = (status, msg).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

async fn handle_callback(
    State(st): State<HandoffState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(host_val) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return static_text_response(StatusCode::FORBIDDEN, "missing Host header");
    };
    if !host_val.eq_ignore_ascii_case(&st.expected_host) {
        return static_text_response(StatusCode::FORBIDDEN, "invalid Host header");
    }
    if body.len() > CLI_CALLBACK_MAX_BODY_BYTES {
        return static_text_response(StatusCode::PAYLOAD_TOO_LARGE, "callback payload too large");
    }

    let mut raw_code: Option<Zeroizing<String>> = None;
    let mut raw_state: Option<Zeroizing<String>> = None;
    let mut raw_pen: Option<String> = None;

    for (k, v) in url::form_urlencoded::parse(&body) {
        match k.as_ref() {
            "code" => raw_code = Some(Zeroizing::new(v.into_owned())),
            "state" => raw_state = Some(Zeroizing::new(v.into_owned())),
            "pen_slug" => {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    raw_pen = Some(trimmed.to_owned());
                }
            }
            _ => {}
        }
    }

    let Some(state_in) = raw_state else {
        return static_text_response(StatusCode::FORBIDDEN, "missing state");
    };
    if !bool::from(state_in.as_bytes().ct_eq(st.expected_state.as_bytes())) {
        return static_text_response(StatusCode::FORBIDDEN, "invalid state");
    }

    let Some(code_in) = raw_code else {
        return static_text_response(StatusCode::BAD_REQUEST, "missing code");
    };
    let Ok(code) = validate_pig_claim_code(code_in.trim()) else {
        return static_text_response(StatusCode::BAD_REQUEST, "invalid sign-up code format");
    };

    if let Some(ref pen) = raw_pen
        && validate_pen_slug(pen).is_err()
    {
        return static_text_response(StatusCode::BAD_REQUEST, "invalid pen_slug format");
    }

    let sender = st.tx.lock().await.take();
    let Some(tx) = sender else {
        return static_text_response(StatusCode::GONE, "callback already consumed");
    };
    let _ = tx.send((code, raw_pen));
    static_html_response(StatusCode::OK, STATIC_DONE_HTML)
}

fn build_handoff_router(state: HandoffState) -> Router {
    Router::new()
        .route("/callback", post(handle_callback))
        .layer(DefaultBodyLimit::max(CLI_CALLBACK_MAX_BODY_BYTES))
        .with_state(state)
}

/// Returns `true` when the CLI should try launching a browser automatically for `/cli` handoff.
pub(crate) fn should_open_cli_browser(
    open_browser: bool,
    ssh_connection: Option<&OsStr>,
    ssh_tty: Option<&OsStr>,
) -> bool {
    if !open_browser {
        return false;
    }
    let in_ssh =
        ssh_connection.is_some_and(|v| !v.is_empty()) || ssh_tty.is_some_and(|v| !v.is_empty());
    !in_ssh
}

/// Returns the program and argument list used to open `url` in the default macOS browser
/// (`open -- <url>` prevents leading-dash option injection).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn macos_browser_open_command(url: &str) -> (&'static str, [&str; 2]) {
    ("open", ["--", url])
}

/// Returns the program and argument list used to open `url` in the default Linux browser.
#[cfg_attr(not(any(all(unix, not(target_os = "macos")), test)), allow(dead_code))]
pub(crate) fn linux_browser_open_command(url: &str) -> (&'static str, [&str; 1]) {
    ("xdg-open", [url])
}

/// Returns the program and argument list used to open `url` in the default Windows browser
/// without invoking `cmd.exe` (so `&state=` query parameters are never split by the shell).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn windows_browser_open_command(url: &str) -> (&'static str, [&str; 2]) {
    ("rundll32", ["url.dll,FileProtocolHandler", url])
}

fn validate_browser_open_url(url: &str) -> std::io::Result<()> {
    if !(url.starts_with("https://") || url.starts_with("http://"))
        || url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to launch browser for non-HTTP(S) or malformed URL",
        ));
    }
    crate::dev_guard::reject_prod_url_str_in_dev_client("browser", url)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err.to_string()))?;
    Ok(())
}

#[cfg(any(target_os = "macos", windows, test))]
fn check_browser_launcher_status(status: std::process::ExitStatus) -> std::io::Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "OS browser launcher exited with status {status}"
        )))
    }
}

/// Launches the OS default browser for an `http://` or `https://` URL without blocking the
/// caller, spawning and reaping the child process on a background thread across macOS
/// (`open -- <url>`), Linux (`xdg-open <url>`), and Windows
/// (`rundll32 url.dll,FileProtocolHandler <url>`).
pub(crate) fn open_url_in_browser_nonblocking(url: &str) -> std::io::Result<()> {
    validate_browser_open_url(url)?;

    let mut cmd = {
        #[cfg(target_os = "macos")]
        {
            let (program, args) = macos_browser_open_command(url);
            let mut c = std::process::Command::new(program);
            c.args(args);
            c
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let (program, args) = linux_browser_open_command(url);
            let mut c = std::process::Command::new(program);
            c.args(args);
            c
        }
        #[cfg(windows)]
        {
            let (program, args) = windows_browser_open_command(url);
            let mut c = std::process::Command::new(program);
            c.args(args);
            c
        }
        #[cfg(not(any(unix, windows)))]
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "automatic browser launch is unsupported on this platform",
            ));
        }
    };

    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;

    let _ = std::thread::Builder::new()
        .name("hogman-browser-reap".to_owned())
        .spawn(move || {
            let _ = child.wait();
        });

    Ok(())
}

/// Launches the OS default browser for the CLI `/cli` sign-up handoff.
///
/// On macOS (`open -- <url>`) and Windows (`rundll32 url.dll,FileProtocolHandler <url>`),
/// waits for the launcher's exit status so a non-zero exit immediately falls back to the
/// manual paste prompt instead of waiting out the loopback timeout. On Linux/other Unix,
/// spawns `xdg-open <url>` non-blocking with a background reaper because `xdg-open` may stay
/// alive for the lifetime of the browser process.
fn open_url_in_browser(url: &str) -> std::io::Result<()> {
    validate_browser_open_url(url)?;

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        open_url_in_browser_nonblocking(url)
    }

    #[cfg(any(target_os = "macos", windows))]
    {
        let mut cmd = {
            #[cfg(target_os = "macos")]
            {
                let (program, args) = macos_browser_open_command(url);
                let mut c = std::process::Command::new(program);
                c.args(args);
                c
            }
            #[cfg(windows)]
            {
                let (program, args) = windows_browser_open_command(url);
                let mut c = std::process::Command::new(program);
                c.args(args);
                c
            }
        };

        let status = cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;

        check_browser_launcher_status(status)
    }

    #[cfg(not(any(unix, windows)))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "automatic browser launch is unsupported on this platform",
        ))
    }
}

/// Builds the `GET <signup_url>/cli?port=<u16>&state=<hex32>` URL strictly bound to `127.0.0.1:<port>`.
pub fn build_cli_handoff_url(signup_url: &Url, port: u16, state_hex: &str) -> anyhow::Result<Url> {
    crate::dev_guard::reject_prod_url_in_dev_client("signup", signup_url)?;
    if port < 1024 {
        bail!("invalid loopback port {port} (must be 1024..=65535)");
    }
    if state_hex.len() != 32
        || !state_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("invalid CLI handoff state (must be 32 lowercase hex characters)");
    }
    let mut u = signup_url.clone();
    u.set_path("/cli");
    u.set_query(None);
    u.set_fragment(None);
    u.query_pairs_mut()
        .append_pair("port", &port.to_string())
        .append_pair("state", state_hex);
    Ok(u)
}

fn validate_pasted_claim_code(raw: &str) -> anyhow::Result<Zeroizing<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("claim code must not be empty");
    }
    if (trimmed.len() as u64) > MAX_CLAIM_CODE_FILE_BYTES {
        bail!("claim code exceeds {MAX_CLAIM_CODE_FILE_BYTES}-byte limit");
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("claim code must be a single token without whitespace or control characters");
    }
    validate_pig_claim_code(trimmed)
}

/// Waits until a duplicated non-regular Unix fd becomes readable.
///
/// Immediately returns `Ok(false)` for regular files (`S_ISREG`) to avoid kqueue/epoll hangs on
/// empty regular files on macOS, and for fds that `pipe::Receiver` cannot register.
#[cfg(unix)]
async fn wait_readable_non_regular_fd(dup_fd: std::os::fd::OwnedFd) -> std::io::Result<bool> {
    use tokio::net::unix::pipe::Receiver;

    let file = std::fs::File::from(dup_fd);
    if file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Ok(false);
    }
    let dup_fd: std::os::fd::OwnedFd = file.into();
    let Ok(pipe_rx) = Receiver::from_owned_fd_unchecked(dup_fd) else {
        return Ok(false);
    };
    pipe_rx.readable().await?;
    Ok(true)
}

/// Waits for pasted claim-code input without spawning a detached blocking stdin reader thread
/// while the browser callback race is still active.
///
/// On Unix, duplicates stdin's fd, checks for regular files (`S_ISREG`, avoiding macOS kqueue
/// hangs on empty regular files), and registers non-regular fds with
/// `tokio::net::unix::pipe::Receiver::from_owned_fd_unchecked` (pure safe Rust; compatible with
/// `#![forbid(unsafe_code)]`, does not call `is_pipe` or toggle `O_NONBLOCK`). Dropping the
/// `Receiver` closes only the duplicated fd, leaving fd 0 open, blocking, and unconsumed so
/// subsequent prompts (`prompt_pen_name_with_io`) receive the user's first line.
#[cfg(unix)]
async fn wait_for_claim_code_paste() -> anyhow::Result<Zeroizing<String>> {
    use std::io::{IsTerminal, Write};
    use std::os::fd::{AsFd, OwnedFd};
    use tokio::net::unix::pipe::Receiver;

    let is_tty = std::io::stdin().is_terminal();
    let dup_fd = match std::io::stdin().as_fd().try_clone_to_owned() {
        Ok(fd) => fd,
        Err(_) => return read_claim_code_stdin_or_prompt().await,
    };
    let file = std::fs::File::from(dup_fd);
    if file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        drop(file);
        return read_claim_code_stdin_or_prompt().await;
    }
    let dup_fd: OwnedFd = file.into();

    if is_tty {
        let pipe_rx = match Receiver::from_owned_fd_unchecked(dup_fd) {
            Ok(rx) => rx,
            Err(_) => {
                // Non-pollable fd (e.g. `/dev/null` on some platforms); fall back to direct read.
                return read_claim_code_stdin_or_prompt().await;
            }
        };
        // Hold NoEchoGuard while waiting on the TTY so pasted codes are never echoed,
        // and restore echo immediately on Ctrl-C or when the browser callback drops this future.
        let guard = NoEchoGuard::disable_echo()?;
        {
            let mut stderr = std::io::stderr().lock();
            write!(stderr, "Enter sign-up code (PIG-XXXX-XXXX): ")?;
            stderr.flush()?;
        }
        let read_res = tokio::select! {
            biased;
            _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("canceled by interrupt")),
            ready = pipe_rx.readable() => {
                ready?;
                drop(pipe_rx);
                let line = tokio::task::spawn_blocking(|| {
                    read_bounded_secret_line(std::io::stdin().lock(), MAX_SECRET_LINE_BYTES)
                })
                .await
                .map_err(|err| anyhow::anyhow!("stdin reader task failed: {err}"))??;
                Ok(line)
            }
        };
        drop(guard);
        let _ = writeln!(std::io::stderr());
        let entered = read_res?;
        validate_pasted_claim_code(&entered)
    } else {
        let _ = wait_readable_non_regular_fd(dup_fd).await?;
        read_claim_code_stdin_or_prompt().await
    }
}

#[cfg(not(unix))]
async fn wait_for_claim_code_paste() -> anyhow::Result<Zeroizing<String>> {
    use std::io::{IsTerminal, Write};
    use std::sync::atomic::{AtomicBool, Ordering};

    if !std::io::stdin().is_terminal() {
        let line = tokio::task::spawn_blocking(|| {
            read_bounded_secret_line(std::io::stdin().lock(), MAX_SECRET_LINE_BYTES)
        })
        .await
        .map_err(|err| anyhow::anyhow!("stdin reader task failed: {err}"))??;
        return validate_pasted_claim_code(&line);
    }

    // Hold the cancel flag and NoEchoGuard together so when `tokio::select!`'s browser callback
    // arm wins (or Ctrl-C fires), `cancel` is set first and raw mode is disabled immediately
    // before returning, ensuring the polling task never consumes keystrokes meant for `Pen name:`.
    struct CancelAndRestoreGuard {
        cancel: Arc<AtomicBool>,
        _no_echo: NoEchoGuard,
    }

    impl Drop for CancelAndRestoreGuard {
        fn drop(&mut self) {
            self.cancel.store(true, Ordering::Release);
        }
    }

    let no_echo = NoEchoGuard::disable_echo()?;
    {
        let mut stderr = std::io::stderr().lock();
        write!(stderr, "Enter sign-up code (PIG-XXXX-XXXX): ")?;
        stderr.flush()?;
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let guard = CancelAndRestoreGuard {
        cancel: Arc::clone(&cancel),
        _no_echo: no_echo,
    };

    let reader_handle = tokio::task::spawn_blocking(move || {
        read_secret_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            &cancel,
            || crossterm::event::poll(Duration::from_millis(50)),
            crossterm::event::read,
        )
    });

    let read_res: anyhow::Result<Zeroizing<String>> = tokio::select! {
        biased;
        _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("canceled by interrupt")),
        res = reader_handle => match res {
            Ok(Ok(Some(line))) => Ok(line),
            Ok(Ok(None)) => Err(anyhow::anyhow!("canceled by interrupt")),
            Ok(Err(err)) => Err(err.into()),
            Err(err) => Err(anyhow::anyhow!("stdin reader task failed: {err}")),
        },
    };
    drop(guard);
    let _ = writeln!(std::io::stderr());
    let entered = read_res?;
    validate_pasted_claim_code(&entered)
}

/// Starts a single-use RFC 8252 loopback listener on `127.0.0.1:0`, optionally opens the browser
/// at `<signup_url>/cli?port=<port>&state=<hex32>`, and waits up to `timeout` for a single valid
/// `POST /callback`.
pub async fn run_cli_loopback_handoff(
    signup_url: &Url,
    open_browser: bool,
    timeout: Duration,
) -> anyhow::Result<CliHandoffOutcome> {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let port = listener.local_addr()?.port();
    let state_bytes: [u8; 16] = random_bytes()?;
    let state_hex = Zeroizing::new(hex::encode(state_bytes));
    let handoff_url = build_cli_handoff_url(signup_url, port, &state_hex)?;

    let (tx, rx) = oneshot::channel::<(Zeroizing<String>, Option<String>)>();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let app = build_handoff_router(HandoffState {
        expected_host: format!("127.0.0.1:{port}"),
        expected_state: state_hex,
        tx: Arc::new(Mutex::new(Some(tx))),
    });

    let mut server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let should_open = should_open_cli_browser(
        open_browser,
        std::env::var_os("SSH_CONNECTION").as_deref(),
        std::env::var_os("SSH_TTY").as_deref(),
    );
    let use_color = super::style::stderr_color(false);
    let display_url = super::style::url(handoff_url.as_str(), use_color);
    let mut browser_launched = false;
    if should_open {
        eprintln!("Opening sign-up page in your browser:\n");
        eprintln!("  {display_url}\n");
        match open_url_in_browser(handoff_url.as_str()) {
            Ok(()) => {
                browser_launched = true;
            }
            Err(err) => {
                eprintln!(
                    "Could not open browser automatically ({err}); open the link above in a browser and paste your PIG-XXXX-XXXX code below.\n"
                );
            }
        }
    } else {
        eprintln!("Open this sign-up page in a browser:\n");
        eprintln!("  {display_url}\n");
    }

    if !browser_launched {
        // SSH, --no-browser-open, or failed browser launch: shut down the unused listener and
        // prompt immediately instead of waiting 10 minutes.
        let _ = shutdown_tx.send(());
        if tokio::time::timeout(Duration::from_secs(2), &mut server)
            .await
            .is_err()
        {
            server.abort();
        }
        eprintln!("Paste your PIG-XXXX-XXXX sign-up code below:");
        let code = read_claim_code_stdin_or_prompt().await?;
        return Ok(CliHandoffOutcome::Received {
            code,
            pen_slug: None,
        });
    }

    eprintln!("Waiting for browser hand-off (or paste your PIG-XXXX-XXXX code below):");
    let outcome = tokio::select! {
        res = tokio::time::timeout(timeout, rx) => match res {
            Ok(Ok((code, pen_slug))) => {
                eprintln!();
                CliHandoffOutcome::Received { code, pen_slug }
            }
            Ok(Err(_)) | Err(_) => CliHandoffOutcome::TimedOut,
        },
        paste_res = wait_for_claim_code_paste() => {
            let code = paste_res?;
            CliHandoffOutcome::Received {
                code,
                pen_slug: None,
            }
        }
    };
    let _ = shutdown_tx.send(());
    if tokio::time::timeout(Duration::from_secs(2), &mut server)
        .await
        .is_err()
    {
        server.abort();
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_test_handoff() -> (
        SocketAddr,
        String,
        oneshot::Receiver<(Zeroizing<String>, Option<String>)>,
        oneshot::Sender<()>,
    ) {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let state = "0123456789abcdef0123456789abcdef".to_owned();
        let (tx, rx) = oneshot::channel();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let app = build_handoff_router(HandoffState {
            expected_host: format!("127.0.0.1:{}", addr.port()),
            expected_state: Zeroizing::new(state.clone()),
            tx: Arc::new(Mutex::new(Some(tx))),
        });
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
        (addr, state, rx, shutdown_tx)
    }

    fn client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn handoff_accepts_single_valid_post_and_rejects_abuse() {
        let (addr, state, rx, shutdown_tx) = spawn_test_handoff().await;
        let url = format!("http://127.0.0.1:{}/callback", addr.port());
        let c = client();

        // GET rejected (405)
        let r = c.get(&url).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);

        // Wrong Host header rejected (403 DNS rebinding defense)
        let r = c
            .post(&url)
            .header(header::HOST, "evil.example:80")
            .body(format!("code=PIG-ABCD-EFGH&state={state}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        // Wrong state rejected (403)
        let r = c
            .post(&url)
            .body("code=PIG-ABCD-EFGH&state=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        // Oversize body rejected (413, never truncated)
        let huge = "a".repeat(CLI_CALLBACK_MAX_BODY_BYTES + 16);
        let r = c.post(&url).body(huge).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Malformed code rejected (400)
        let r = c
            .post(&url)
            .body(format!("code=NOTACODE&state={state}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        // Invalid pen_slug rejected (400)
        let r = c
            .post(&url)
            .body(format!(
                "code=PIG-ABCD-EFGH&state={state}&pen_slug=BAD--PEN"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        // Valid POST accepted (200 static HTML, no redirects)
        let r = c
            .post(&url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!("code=PIG-ABCD-EFGH&state={state}&pen_slug=homelab"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            r.headers()
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        let (code, pen) = rx.await.unwrap();
        assert_eq!(code.as_str(), "PIG-ABCD-EFGH");
        assert_eq!(pen.as_deref(), Some("homelab"));

        // Replay rejected (410 single-use)
        let r = c
            .post(&url)
            .body(format!("code=PIG-ABCD-EFGH&state={state}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::GONE);

        let _ = shutdown_tx.send(());
    }

    #[test]
    fn browser_open_commands_use_expected_non_shell_argv_across_platforms() {
        let url =
            "https://get.hogman.network/cli?port=12345&state=0123456789abcdef0123456789abcdef";

        let (mac_prog, mac_args) = macos_browser_open_command(url);
        assert_eq!(mac_prog, "open");
        assert_eq!(mac_args, ["--", url]);

        let (linux_prog, linux_args) = linux_browser_open_command(url);
        assert_eq!(linux_prog, "xdg-open");
        assert_eq!(linux_args, [url]);

        let (win_prog, win_args) = windows_browser_open_command(url);
        assert_eq!(win_prog, "rundll32");
        assert!(!win_prog.eq_ignore_ascii_case("cmd") && !win_prog.eq_ignore_ascii_case("cmd.exe"));
        assert_eq!(win_args, ["url.dll,FileProtocolHandler", url]);
        assert!(win_args[1].contains("?port=12345&state="));
    }

    #[test]
    fn open_url_in_browser_nonblocking_rejects_non_http_and_malformed_urls() {
        for bad in [
            "-a Calculator",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://app--pen.p.example.net\nfoo",
            "https://app--pen.p.example.net extra",
        ] {
            let err = open_url_in_browser_nonblocking(bad)
                .expect_err("must reject non-http or malformed url");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

            let blocking_err =
                open_url_in_browser(bad).expect_err("blocking launcher must also reject bad url");
            assert_eq!(blocking_err.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    #[cfg(unix)]
    #[test]
    fn check_browser_launcher_status_surfaces_nonzero_exit() {
        let ok_status = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .status()
            .expect("spawn sh exit 0");
        assert!(check_browser_launcher_status(ok_status).is_ok());

        let fail_status = std::process::Command::new("sh")
            .args(["-c", "exit 1"])
            .status()
            .expect("spawn sh exit 1");
        let err = check_browser_launcher_status(fail_status)
            .expect_err("non-zero launcher exit must fail closed so handoff prompts immediately");
        assert!(
            err.to_string().contains("exited with status"),
            "unexpected status error: {err}"
        );
    }

    #[test]
    fn should_open_cli_browser_respects_flag_and_ssh_env() {
        assert!(should_open_cli_browser(true, None, None));
        assert!(!should_open_cli_browser(false, None, None));
        assert!(!should_open_cli_browser(
            true,
            Some(OsStr::new("192.0.2.1 22 192.0.2.2 22")),
            None
        ));
        assert!(!should_open_cli_browser(
            true,
            None,
            Some(OsStr::new("/dev/pts/0"))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pipe_receiver_callback_win_does_not_steal_subsequent_line() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::fd::AsFd;
        use tokio::net::unix::pipe::Receiver;

        let (read_end, mut write_end) = std::io::pipe().expect("pipe");
        let dup_fd = read_end.as_fd().try_clone_to_owned().expect("dup read_end");
        let pipe_rx = Receiver::from_owned_fd_unchecked(dup_fd).expect("pipe Receiver");

        let (tx, rx) = oneshot::channel::<&'static str>();
        let _ = tx.send("callback-won");

        let winner = tokio::select! {
            res = rx => res.unwrap(),
            ready = pipe_rx.readable() => {
                ready.unwrap();
                "stdin-won"
            }
        };
        assert_eq!(winner, "callback-won");

        drop(pipe_rx);
        write_end.write_all(b"my-vanity-pen\n").unwrap();
        drop(write_end);

        let mut line = String::new();
        BufReader::new(read_end).read_line(&mut line).unwrap();
        assert_eq!(line, "my-vanity-pen\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pipe_receiver_wakes_on_pasted_claim_code() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::fd::AsFd;
        use tokio::net::unix::pipe::Receiver;

        let (read_end, mut write_end) = std::io::pipe().expect("pipe");
        let dup_fd = read_end.as_fd().try_clone_to_owned().expect("dup read_end");
        let pipe_rx = Receiver::from_owned_fd_unchecked(dup_fd).expect("pipe Receiver");
        let (_tx, rx) = oneshot::channel::<&'static str>();

        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            write_end.write_all(b"PIG-ABCD-EFGH\n").unwrap();
        });

        let winner = tokio::select! {
            res = rx => res.unwrap(),
            ready = pipe_rx.readable() => {
                ready.unwrap();
                "stdin-won"
            }
        };
        writer.await.unwrap();
        assert_eq!(winner, "stdin-won");

        drop(pipe_rx);
        let mut line = String::new();
        BufReader::new(read_end).read_line(&mut line).unwrap();
        let code = validate_pasted_claim_code(&line).unwrap();
        assert_eq!(code.as_str(), "PIG-ABCD-EFGH");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wait_readable_non_regular_fd_skips_empty_regular_file_without_hanging() {
        use std::os::fd::OwnedFd;

        let path = std::env::temp_dir().join(format!(
            "hm-empty-regular-fd-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<8>().unwrap())
        ));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .expect("create temp file");
        let fd: OwnedFd = file.into();
        let ready =
            tokio::time::timeout(Duration::from_millis(500), wait_readable_non_regular_fd(fd))
                .await
                .expect("empty regular file must return immediately instead of hanging")
                .expect("wait_readable_non_regular_fd should succeed");
        let _ = std::fs::remove_file(&path);
        assert!(!ready, "empty regular file must report false (fallback)");
    }

    #[tokio::test]
    async fn cancellable_event_paste_callback_win_preserves_subsequent_prompt_input() {
        use super::super::terminal::read_secret_line_from_event_source;
        use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
        use std::collections::VecDeque;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct CancelOnDrop(Arc<AtomicBool>);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let cancel = Arc::new(AtomicBool::new(false));
        let remaining = Arc::new(std::sync::Mutex::new(VecDeque::from([Event::Key(
            KeyEvent::new_with_kind(KeyCode::Char('m'), KeyModifiers::NONE, KeyEventKind::Press),
        )])));

        let (tx, rx) = oneshot::channel::<&'static str>();
        let _ = tx.send("callback-won");

        let cancel_worker = Arc::clone(&cancel);
        let remaining_worker = Arc::clone(&remaining);
        let winner = {
            let cancel_guard = CancelOnDrop(Arc::clone(&cancel));
            let mut reader = tokio::task::spawn_blocking(move || {
                read_secret_line_from_event_source(
                    MAX_SECRET_LINE_BYTES,
                    &cancel_worker,
                    || {
                        std::thread::sleep(Duration::from_millis(20));
                        Ok(false)
                    },
                    || Ok(remaining_worker.lock().unwrap().pop_front().expect("event")),
                )
            });
            let w = tokio::select! {
                res = rx => res.unwrap(),
                _ = &mut reader => "stdin-won",
            };
            drop(cancel_guard);
            let _ = reader.await;
            w
        };
        assert_eq!(winner, "callback-won");
        assert!(cancel.load(Ordering::Acquire));
        assert_eq!(
            remaining.lock().unwrap().len(),
            1,
            "subsequent prompt keystroke must remain unconsumed after callback win"
        );
    }
}
