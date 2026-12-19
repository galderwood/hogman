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

use super::admission::validate_pig_claim_code;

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

fn open_url_in_browser(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;

    #[cfg(all(unix, not(target_os = "macos")))]
    let status = std::process::Command::new("xdg-open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;

    #[cfg(windows)]
    let status = std::process::Command::new("cmd")
        .args(["/C", "start", ""])
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;

    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "OS browser launcher exited with status {status}"
        )))
    }
}

/// Builds the `GET <signup_url>/cli?port=<u16>&state=<hex32>` URL strictly bound to `127.0.0.1:<port>`.
pub fn build_cli_handoff_url(signup_url: &Url, port: u16, state_hex: &str) -> anyhow::Result<Url> {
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

    let server = tokio::spawn(async move {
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
    eprintln!("Opening sign-up page in your browser:");
    eprintln!("  {handoff_url}");
    eprintln!(
        "(If your browser blocks the automatic hand-off, copy the PIG-XXXX-XXXX code shown on the page and press Ctrl-C or wait to paste it here.)"
    );
    if should_open && let Err(err) = open_url_in_browser(handoff_url.as_str()) {
        eprintln!("Could not open browser automatically ({err}); open the link above manually.");
    }

    let outcome = match tokio::time::timeout(timeout, rx).await {
        Ok(Ok((code, pen_slug))) => CliHandoffOutcome::Received { code, pen_slug },
        Ok(Err(_)) | Err(_) => CliHandoffOutcome::TimedOut,
    };
    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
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
}
