//! SSRF-hardened, pinned-IP, content-blind HTTPS POST wake executor (Design v2.1 §8 & §9.2).
//!
//! Security invariants:
//! - Strictly builds the outbound request URL from `ParsedWakeUrl` (`url_host` +
//!   `normalized_path_and_query`) — NEVER from raw `target_url` (prevents trailing-dot
//!   DNS-override bypasses).
//! - Resolves DNS ONCE bounded by [`WAKE_CONNECT_TIMEOUT`], validates EVERY returned IP
//!   against `hogman_net::validate_resolved_public_webhook_addrs`, and binds the `reqwest`
//!   client with BOTH `.resolve_to_addrs(...)` AND a custom fail-closed `PinnedOnlyResolver`
//!   that rejects any unexpected host without consulting OS DNS.
//! - Uses `.no_proxy()`, `.https_only(true)`, `.tls_version_min(TLS_1_2)`,
//!   `.redirect(Policy::none())`, `.pool_max_idle_per_host(0)`, fixed `User-Agent: hogman-wake/1`,
//!   fixed `Content-Type: application/json`, optional sensitive `Authorization`, optional `Accept`,
//!   and static JSON object bytes only.
//! - Treats `3xx` responses as [`WakeErrorClass::RedirectBlocked`], parses digits-only ASCII
//!   `Retry-After` on `429` clamped to `60..=3600` (default `120`), and immediately drops the
//!   response without reading a single response body byte.
//! - NEVER formats or logs raw URLs, hosts, paths, queries, headers, bodies, or `reqwest::Error`
//!   strings (`D-56`).

use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use hogman_dag::pobox::{
    validate_wake_accept, validate_wake_authorization, validate_wake_static_body,
};
use hogman_dag::{AuthorityState, Ed25519PublicKey, GroupId};
use hogman_net::{validate_resolved_public_webhook_addrs, validate_webhook_url};

use crate::state::{
    WakeHookSecrets, WakeSlotMode, WakeSlotReservation, record_wake_result_atomic,
    reserve_wake_slot_with_authority_atomic,
};

/// Fixed non-configurable `User-Agent` sent on all wake webhook POSTs.
pub const WAKE_USER_AGENT: &str = "hogman-wake/1";

/// Maximum DNS resolution + TCP/TLS connect timeout for wake POSTs (`5 s`).
pub const WAKE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum total end-to-end request timeout for wake POSTs (`10 s`).
pub const WAKE_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Minimum clamped `Retry-After` backoff on HTTP `429` (`60 s`).
pub const WAKE_RETRY_AFTER_MIN_SECS: u64 = 60;

/// Maximum clamped `Retry-After` backoff on HTTP `429` (`3600 s`).
pub const WAKE_RETRY_AFTER_MAX_SECS: u64 = 3_600;

/// Default `Retry-After` backoff when HTTP `429` omits or uses a non-integer header (`120 s`).
pub const WAKE_RETRY_AFTER_DEFAULT_SECS: u64 = 120;

/// Maximum `StdError::source()` hops inspected when classifying a `reqwest::Error`.
const MAX_ERROR_SOURCE_HOPS: usize = 16;

/// Closed, secret-free error taxonomy for outbound wake POSTs (`D-56`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeErrorClass {
    DnsBlocked,
    DnsFailed,
    ConnectTimeout,
    TlsError,
    RequestTimeout,
    RedirectBlocked,
    TransportError,
}

impl WakeErrorClass {
    /// Returns the stable `snake_case` telemetry/status string for this error class.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsBlocked => "dns_blocked",
            Self::DnsFailed => "dns_failed",
            Self::ConnectTimeout => "connect_timeout",
            Self::TlsError => "tls_error",
            Self::RequestTimeout => "request_timeout",
            Self::RedirectBlocked => "redirect_blocked",
            Self::TransportError => "transport_error",
        }
    }
}

/// Secret-free outcome of a single outbound wake HTTPS POST.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WakeHttpOutcome {
    HttpStatus {
        status: u16,
        retry_after_secs: Option<u64>,
        latency_ms: u64,
    },
    Error {
        class: WakeErrorClass,
        latency_ms: u64,
    },
}

impl WakeHttpOutcome {
    /// Returns elapsed execution time in milliseconds.
    pub const fn latency_ms(&self) -> u64 {
        match *self {
            Self::HttpStatus { latency_ms, .. } | Self::Error { latency_ms, .. } => latency_ms,
        }
    }

    /// Returns `true` strictly for HTTP `2xx` responses.
    pub const fn is_success(&self) -> bool {
        matches!(*self, Self::HttpStatus { status, .. } if status >= 200 && status <= 299)
    }
}

#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct WakeHttpTestOverride {
    pub pinned_addr: SocketAddr,
    pub ca_cert_der: Vec<u8>,
    pub connect_timeout: Option<Duration>,
    pub total_timeout: Option<Duration>,
}

/// Fail-closed DNS resolver that returns ONLY pre-validated pinned addresses for the single
/// expected wake hostname and rejects any unexpected host without calling OS DNS.
struct PinnedOnlyResolver {
    expected_host: String,
    pinned_addrs: Vec<SocketAddr>,
}

#[derive(Debug)]
struct PinnedHostMismatchError;

impl fmt::Display for PinnedHostMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DNS resolution rejected for unexpected wake host")
    }
}

impl StdError for PinnedHostMismatchError {}

impl reqwest::dns::Resolve for PinnedOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        if name.as_str().eq_ignore_ascii_case(&self.expected_host) {
            let addrs: reqwest::dns::Addrs = Box::new(self.pinned_addrs.clone().into_iter());
            Box::pin(std::future::ready(Ok(addrs)))
        } else {
            Box::pin(std::future::ready(Err(
                Box::new(PinnedHostMismatchError) as Box<dyn StdError + Send + Sync>
            )))
        }
    }
}

/// Parses an HTTP `429` `Retry-After` header strictly as digits-only ASCII delta-seconds
/// clamped to `60..=3600`, defaulting to `120` when absent or non-integer.
pub(crate) fn parse_retry_after_secs(headers: &HeaderMap) -> u64 {
    let Some(raw) = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
    else {
        return WAKE_RETRY_AFTER_DEFAULT_SECS;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return WAKE_RETRY_AFTER_DEFAULT_SECS;
    }
    let parsed = trimmed.parse::<u64>().unwrap_or(WAKE_RETRY_AFTER_MAX_SECS);
    parsed.clamp(WAKE_RETRY_AFTER_MIN_SECS, WAKE_RETRY_AFTER_MAX_SECS)
}

/// Classifies a `reqwest::Error` strictly via typed predicates and `StdError::source()`
/// downcasting WITHOUT EVER formatting `err` or any inner error into a string (`D-56`).
fn classify_reqwest_error(err: &reqwest::Error) -> WakeErrorClass {
    let mut saw_pinned_mismatch = false;
    let mut saw_tls = false;
    let mut saw_io_timeout = false;

    let mut current: Option<&(dyn StdError + 'static)> = StdError::source(err);
    for _ in 0..MAX_ERROR_SOURCE_HOPS {
        let Some(node) = current else {
            break;
        };

        if node.downcast_ref::<PinnedHostMismatchError>().is_some() {
            saw_pinned_mismatch = true;
        }
        if node.downcast_ref::<rustls::Error>().is_some() {
            saw_tls = true;
        }
        if let Some(io_err) = node.downcast_ref::<io::Error>()
            && io_err.kind() == io::ErrorKind::TimedOut
        {
            saw_io_timeout = true;
        }

        // `std::io::Error::source` delegates past its directly wrapped custom payload
        // (`get_ref`). Inspect `get_ref()` first so typed `rustls::Error` / custom resolver
        // errors wrapped inside `io::Error` are always seen.
        current = node
            .downcast_ref::<io::Error>()
            .and_then(|io_err| {
                io_err
                    .get_ref()
                    .map(|inner| inner as &(dyn StdError + 'static))
            })
            .or_else(|| node.source());
    }

    if err.is_redirect() {
        WakeErrorClass::RedirectBlocked
    } else if saw_pinned_mismatch {
        WakeErrorClass::DnsBlocked
    } else if saw_tls {
        WakeErrorClass::TlsError
    } else if err.is_dns() {
        WakeErrorClass::DnsFailed
    } else if err.is_timeout() || saw_io_timeout {
        if err.is_connect() {
            WakeErrorClass::ConnectTimeout
        } else {
            WakeErrorClass::RequestTimeout
        }
    } else {
        WakeErrorClass::TransportError
    }
}

fn log_wake_outcome(pen_slug: &str, bot_prefix: &str, outcome: &WakeHttpOutcome) {
    match *outcome {
        WakeHttpOutcome::HttpStatus {
            status, latency_ms, ..
        } => {
            if (200..=299).contains(&status) {
                tracing::info!(
                    pen_slug,
                    bot_prefix,
                    http_status = status,
                    latency_ms,
                    "wake webhook POST completed"
                );
            } else {
                tracing::warn!(
                    pen_slug,
                    bot_prefix,
                    http_status = status,
                    latency_ms,
                    "wake webhook POST returned non-2xx status"
                );
            }
        }
        WakeHttpOutcome::Error { class, latency_ms } => {
            tracing::warn!(
                pen_slug,
                bot_prefix,
                error_class = class.as_str(),
                latency_ms,
                "wake webhook POST failed"
            );
        }
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Boxed future returned by [`WakeHttpExecutor::execute_wake`].
pub type WakeHttpBoxFuture<'a> = Pin<Box<dyn Future<Output = WakeHttpOutcome> + Send + 'a>>;

/// Injectable outbound wake HTTP execution seam shared by `WakeDispatcher` and standalone
/// inline wake dispatch (enabling deterministic mock-executor tests with zero network I/O).
pub trait WakeHttpExecutor: Send + Sync {
    fn execute_wake<'a>(
        &'a self,
        pen_slug: &'a str,
        bot_device_pubkey: &'a Ed25519PublicKey,
        secrets: &'a WakeHookSecrets,
    ) -> WakeHttpBoxFuture<'a>;
}

/// Production [`WakeHttpExecutor`] delegating directly to [`execute_wake_post`].
#[derive(Debug, Default, Clone, Copy)]
pub struct LiveWakeHttpExecutor;

impl WakeHttpExecutor for LiveWakeHttpExecutor {
    fn execute_wake<'a>(
        &'a self,
        pen_slug: &'a str,
        bot_device_pubkey: &'a Ed25519PublicKey,
        secrets: &'a WakeHookSecrets,
    ) -> WakeHttpBoxFuture<'a> {
        Box::pin(execute_wake_post(pen_slug, bot_device_pubkey, secrets))
    }
}

/// Secret-free diagnostic notice returned for failed standalone inline wakes (intended strictly
/// for `stderr` warnings; never carries URLs, hosts, paths, headers, tokens, or bodies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineWakeNotice {
    pub bot_prefix: String,
    pub http_status: Option<u16>,
    pub error_class: Option<WakeErrorClass>,
    pub circuit_breaker_tripped: bool,
}

impl InlineWakeNotice {
    /// Formats a secret-free single-line warning for CLI `stderr`.
    pub fn format_warning(&self) -> String {
        let detail = match (self.http_status, self.error_class) {
            (Some(status), _) => format!("HTTP {status}"),
            (None, Some(class)) => class.as_str().to_owned(),
            (None, None) => "unknown_error".to_owned(),
        };
        if self.circuit_breaker_tripped {
            format!(
                "Warning: wake ping for bot [{}] failed ({detail}); wake circuit breaker paused (run `hogman wake status` / `hogman wake test`).",
                self.bot_prefix
            )
        } else {
            format!(
                "Warning: wake ping for bot [{}] failed ({detail}).",
                self.bot_prefix
            )
        }
    }
}

/// Executes inline best-effort wake POSTs inside a standalone CLI process (`hogman msg` when
/// daemon IPC is unavailable, Design v2.1 §7.1 / `#6060` Q4):
/// - Deduplicates `accepted_devices` preserving order.
/// - Verifies Layer-0 `authority`, pen `Active` status, trust/pin/expiry/cooldown/daily-cap
///   via [`reserve_wake_slot_with_authority_atomic`] (`WakeSlotMode::Standalone`).
/// - Executes `0` retries and spawns ZERO background tasks (`tokio::spawn`).
/// - Drops each [`crate::state::WakeReservation`] immediately after the HTTP POST to zeroize
///   secrets before recording the result.
/// - Never fails the already-succeeded PO Box message send; returns secret-free notices for
///   non-2xx or transport errors.
pub async fn dispatch_inline_wakes_best_effort(
    root_dir: &Path,
    group_id: &GroupId,
    authority: &AuthorityState,
    accepted_devices: &[Ed25519PublicKey],
) -> Vec<InlineWakeNotice> {
    dispatch_inline_wakes_best_effort_with_executor(
        root_dir,
        group_id,
        authority,
        accepted_devices,
        &LiveWakeHttpExecutor,
        crate::ops::unix_now_secs(),
    )
    .await
}

/// Testable core of [`dispatch_inline_wakes_best_effort`] accepting an explicit
/// [`WakeHttpExecutor`] and `now_unix` timestamp.
pub async fn dispatch_inline_wakes_best_effort_with_executor(
    root_dir: &Path,
    group_id: &GroupId,
    authority: &AuthorityState,
    accepted_devices: &[Ed25519PublicKey],
    executor: &dyn WakeHttpExecutor,
    now_unix: i64,
) -> Vec<InlineWakeNotice> {
    let mut notices = Vec::new();
    let mut seen = BTreeSet::new();

    for &bot_pk in accepted_devices {
        if !seen.insert(bot_pk) {
            continue;
        }
        let bot_hex = bot_pk.to_hex();
        let bot_prefix = bot_hex[..12].to_owned();

        let reservation = match reserve_wake_slot_with_authority_atomic(
            root_dir,
            group_id,
            authority,
            &bot_pk,
            now_unix,
            WakeSlotMode::Standalone,
        ) {
            Ok(WakeSlotReservation::Reserved(res)) => res,
            Ok(WakeSlotReservation::Rejected(_)) => continue,
            Err(_) => {
                tracing::warn!(
                    group_id = %group_id.to_hex(),
                    bot_prefix = %bot_prefix,
                    "standalone inline wake slot reservation failed; skipping wake"
                );
                continue;
            }
        };

        let outcome = executor
            .execute_wake(
                &reservation.pen_slug,
                &reservation.bot_device_pubkey,
                &reservation.secrets,
            )
            .await;
        // Drop reservation immediately to zeroize webhook secrets before touching disk.
        drop(reservation);

        let recorded = match record_wake_result_atomic(root_dir, group_id, &bot_pk, &outcome, now_unix)
        {
            Ok(rec) => rec,
            Err(_) => {
                tracing::warn!(
                    group_id = %group_id.to_hex(),
                    bot_prefix = %bot_prefix,
                    "standalone inline wake result persistence failed"
                );
                None
            }
        };

        if !outcome.is_success() {
            let (http_status, error_class) = match outcome {
                WakeHttpOutcome::HttpStatus { status, .. } => (Some(status), None),
                WakeHttpOutcome::Error { class, .. } => (None, Some(class)),
            };
            notices.push(InlineWakeNotice {
                bot_prefix,
                http_status,
                error_class,
                circuit_breaker_tripped: recorded
                    .as_ref()
                    .is_some_and(|r| r.circuit_breaker_tripped),
            });
        }
    }

    notices
}

/// Executes a single SSRF-hardened, pinned-IP, content-blind HTTPS POST wake ping.
///
/// Never returns raw `reqwest::Error` strings or logs URLs, hosts, paths, queries, headers,
/// or body bytes.
pub async fn execute_wake_post(
    pen_slug: &str,
    bot_device_pubkey: &Ed25519PublicKey,
    secrets: &WakeHookSecrets,
) -> WakeHttpOutcome {
    execute_wake_post_inner(
        pen_slug,
        bot_device_pubkey,
        secrets,
        #[cfg(test)]
        None,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn execute_wake_post_with_test_override(
    pen_slug: &str,
    bot_device_pubkey: &Ed25519PublicKey,
    secrets: &WakeHookSecrets,
    test_override: WakeHttpTestOverride,
) -> WakeHttpOutcome {
    execute_wake_post_inner(pen_slug, bot_device_pubkey, secrets, Some(test_override)).await
}

async fn execute_wake_post_inner(
    pen_slug: &str,
    bot_device_pubkey: &Ed25519PublicKey,
    secrets: &WakeHookSecrets,
    #[cfg(test)] test_override: Option<WakeHttpTestOverride>,
) -> WakeHttpOutcome {
    let started = Instant::now();
    let bot_hex = bot_device_pubkey.to_hex();
    let bot_prefix = &bot_hex[..12];

    let outcome = execute_wake_post_core(
        secrets,
        started,
        #[cfg(test)]
        test_override,
    )
    .await;

    log_wake_outcome(pen_slug, bot_prefix, &outcome);
    outcome
}

async fn execute_wake_post_core(
    secrets: &WakeHookSecrets,
    started: Instant,
    #[cfg(test)] test_override: Option<WakeHttpTestOverride>,
) -> WakeHttpOutcome {
    // 1. Validate URL fail-closed.
    let Ok(parsed) = validate_webhook_url(&secrets.target_url) else {
        return WakeHttpOutcome::Error {
            class: WakeErrorClass::DnsBlocked,
            latency_ms: elapsed_ms(started),
        };
    };

    // 2. Build request URL strictly from ParsedWakeUrl (NEVER raw target_url, preventing
    //    trailing-dot DNS-override bypasses).
    let canonical_url = Zeroizing::new(format!(
        "https://{}{}",
        parsed.url_host, parsed.normalized_path_and_query
    ));

    // 3. Re-validate optional headers and static JSON body.
    if let Some(ref auth) = secrets.authorization
        && validate_wake_authorization(auth).is_err()
    {
        return WakeHttpOutcome::Error {
            class: WakeErrorClass::TransportError,
            latency_ms: elapsed_ms(started),
        };
    }
    if let Some(ref acc) = secrets.accept
        && validate_wake_accept(acc).is_err()
    {
        return WakeHttpOutcome::Error {
            class: WakeErrorClass::TransportError,
            latency_ms: elapsed_ms(started),
        };
    }
    if validate_wake_static_body(&secrets.static_body).is_err() {
        return WakeHttpOutcome::Error {
            class: WakeErrorClass::TransportError,
            latency_ms: elapsed_ms(started),
        };
    }

    #[cfg(test)]
    let (connect_timeout, total_timeout) = match &test_override {
        Some(ov) => (
            ov.connect_timeout.unwrap_or(WAKE_CONNECT_TIMEOUT),
            ov.total_timeout.unwrap_or(WAKE_TOTAL_TIMEOUT),
        ),
        None => (WAKE_CONNECT_TIMEOUT, WAKE_TOTAL_TIMEOUT),
    };
    #[cfg(not(test))]
    let (connect_timeout, total_timeout) = (WAKE_CONNECT_TIMEOUT, WAKE_TOTAL_TIMEOUT);

    // 4. Resolve DNS ONCE and validate EVERY returned IP (fail closed on any forbidden IP).
    #[cfg(test)]
    let pinned_addrs: Vec<SocketAddr> = if let Some(ref ov) = test_override {
        vec![ov.pinned_addr]
    } else {
        match resolve_and_validate_pinned_addrs(&parsed.url_host, connect_timeout).await {
            Ok(addrs) => addrs,
            Err(class) => {
                return WakeHttpOutcome::Error {
                    class,
                    latency_ms: elapsed_ms(started),
                };
            }
        }
    };
    #[cfg(not(test))]
    let pinned_addrs: Vec<SocketAddr> =
        match resolve_and_validate_pinned_addrs(&parsed.url_host, connect_timeout).await {
            Ok(addrs) => addrs,
            Err(class) => {
                return WakeHttpOutcome::Error {
                    class,
                    latency_ms: elapsed_ms(started),
                };
            }
        };

    // 5. Build single-use SSRF-hardened reqwest::Client pinned to `pinned_addrs`.
    hogman_net::ensure_crypto_provider();
    let resolver = Arc::new(PinnedOnlyResolver {
        expected_host: parsed.url_host.clone(),
        pinned_addrs: pinned_addrs.clone(),
    });
    let builder = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .tls_version_min(reqwest::tls::Version::TLS_1_2)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .timeout(total_timeout)
        .pool_max_idle_per_host(0)
        .resolve_to_addrs(&parsed.url_host, &pinned_addrs)
        .dns_resolver(resolver);

    #[cfg(test)]
    let builder = if let Some(ov) = test_override {
        let Ok(ca_cert) = reqwest::Certificate::from_der(&ov.ca_cert_der) else {
            return WakeHttpOutcome::Error {
                class: WakeErrorClass::TlsError,
                latency_ms: elapsed_ms(started),
            };
        };
        builder.tls_certs_only([ca_cert])
    } else {
        builder
    };

    let Ok(client) = builder.build() else {
        return WakeHttpOutcome::Error {
            class: WakeErrorClass::TransportError,
            latency_ms: elapsed_ms(started),
        };
    };

    // 6. Build POST request with strict allowlisted headers and verbatim static JSON body.
    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static(WAKE_USER_AGENT));
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Some(ref auth) = secrets.authorization {
        let Ok(mut val) = HeaderValue::from_str(auth) else {
            return WakeHttpOutcome::Error {
                class: WakeErrorClass::TransportError,
                latency_ms: elapsed_ms(started),
            };
        };
        val.set_sensitive(true);
        headers.insert(AUTHORIZATION, val);
    }
    if let Some(ref acc) = secrets.accept {
        let Ok(val) = HeaderValue::from_str(acc) else {
            return WakeHttpOutcome::Error {
                class: WakeErrorClass::TransportError,
                latency_ms: elapsed_ms(started),
            };
        };
        headers.insert(ACCEPT, val);
    }

    let req = client
        .post(canonical_url.as_str())
        .headers(headers)
        .body(secrets.static_body.clone());

    // 7 & 8. Execute, classify status/error without reading body or formatting reqwest::Error.
    match req.send().await {
        Ok(resp) => {
            let status = resp.status();
            let latency_ms = elapsed_ms(started);
            if status.is_redirection() {
                drop(resp);
                return WakeHttpOutcome::Error {
                    class: WakeErrorClass::RedirectBlocked,
                    latency_ms,
                };
            }
            let retry_after_secs = if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                Some(parse_retry_after_secs(resp.headers()))
            } else {
                None
            };
            // Immediately drop response WITHOUT reading a single response body byte.
            drop(resp);
            WakeHttpOutcome::HttpStatus {
                status: status.as_u16(),
                retry_after_secs,
                latency_ms,
            }
        }
        Err(err) => {
            let class = classify_reqwest_error(&err);
            let latency_ms = elapsed_ms(started);
            // Explicitly drop `reqwest::Error` without ever formatting it.
            drop(err);
            WakeHttpOutcome::Error { class, latency_ms }
        }
    }
}

async fn resolve_and_validate_pinned_addrs(
    url_host: &str,
    connect_timeout: Duration,
) -> std::result::Result<Vec<SocketAddr>, WakeErrorClass> {
    let lookup_res = tokio::time::timeout(
        connect_timeout,
        tokio::net::lookup_host((url_host, 443u16)),
    )
    .await;

    let addrs = match lookup_res {
        Ok(Ok(iter)) => iter,
        Ok(Err(_)) => return Err(WakeErrorClass::DnsFailed),
        Err(_) => return Err(WakeErrorClass::ConnectTimeout),
    };

    validate_resolved_public_webhook_addrs(url_host, addrs).map_err(|_| WakeErrorClass::DnsBlocked)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Request, Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::fmt::MakeWriter;

    use hogman_dag::Ed25519SecretKey;

    #[derive(Debug, Default, Clone)]
    struct CapturedRequest {
        method: String,
        uri: String,
        user_agent: Option<String>,
        content_type: Option<String>,
        authorization: Option<String>,
        accept: Option<String>,
        header_names: Vec<String>,
        body: Vec<u8>,
    }

    #[derive(Clone)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    struct BufWriter(Arc<Mutex<Vec<u8>>>);
    impl io::Write for BufWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for SharedBuf {
        type Writer = BufWriter;
        fn make_writer(&'a self) -> Self::Writer {
            BufWriter(Arc::clone(&self.0))
        }
    }

    struct TestTlsPki {
        ca_der: Vec<u8>,
        server_cert_der: Vec<u8>,
        server_key_der: Vec<u8>,
    }

    fn generate_test_pki(server_dns_name: &str) -> TestTlsPki {
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        let mut leaf_params =
            rcgen::CertificateParams::new(vec![server_dns_name.to_owned()]).unwrap();
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

        TestTlsPki {
            ca_der: ca_cert.der().to_vec(),
            server_cert_der: leaf_cert.der().to_vec(),
            server_key_der: leaf_key.serialize_der(),
        }
    }

    async fn spawn_https_webhook_server<F>(
        pki: &TestTlsPki,
        handler: F,
    ) -> (
        SocketAddr,
        Arc<Mutex<Vec<CapturedRequest>>>,
        tokio::task::JoinHandle<()>,
    )
    where
        F: Fn(
                &CapturedRequest,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response<Full<Bytes>>> + Send>>
            + Send
            + Sync
            + 'static,
    {
        hogman_net::ensure_crypto_provider();
        let cert_chain = vec![rustls_pki_types::CertificateDer::from(
            pki.server_cert_der.clone(),
        )];
        let key = rustls_pki_types::PrivateKeyDer::try_from(pki.server_key_der.clone()).unwrap();
        let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = Arc::clone(&captured);
        let handler = Arc::new(handler);

        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let captured = Arc::clone(&captured_srv);
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let captured = Arc::clone(&captured);
                        let handler = Arc::clone(&handler);
                        async move {
                            let method = req.method().as_str().to_owned();
                            let uri = req.uri().to_string();
                            let headers = req.headers().clone();
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes().to_vec())
                                .unwrap_or_default();
                            let mut header_names: Vec<String> = headers
                                .keys()
                                .map(|k| k.as_str().to_ascii_lowercase())
                                .collect();
                            header_names.sort();
                            header_names.dedup();
                            let rec = CapturedRequest {
                                method,
                                uri,
                                user_agent: headers
                                    .get(USER_AGENT)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned),
                                content_type: headers
                                    .get(CONTENT_TYPE)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned),
                                authorization: headers
                                    .get(AUTHORIZATION)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned),
                                accept: headers
                                    .get(ACCEPT)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned),
                                header_names,
                                body: body_bytes,
                            };
                            let resp = handler(&rec).await;
                            captured.lock().unwrap().push(rec);
                            Ok::<_, hyper::Error>(resp)
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, service).await;
                });
            }
        });

        (addr, captured, handle)
    }

    #[tokio::test]
    async fn https_post_sends_canonical_url_strict_headers_discards_body_and_redacts_logs() {
        let pki = generate_test_pki("hooks.wake-test.example");
        let bot_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let body_canary_resp = "response-body-secret-canary-should-never-be-read";

        let (addr, captured, srv) = spawn_https_webhook_server(&pki, move |_req| {
            Box::pin(async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(body_canary_resp.as_bytes())))
                    .unwrap()
            })
        })
        .await;

        let url_canary =
            "https://Hooks.Wake-Test.Example.:443/v1/trigger/path-canary-11?tok=query-canary-22";
        let auth_canary = "Bearer wake-test-canary-token-01";
        let accept_canary = "application/vnd.github+json";
        let body_canary = r#"{"event_type":"wake-body-canary-33"}"#;

        let secrets = WakeHookSecrets {
            target_url: url_canary.to_owned(),
            authorization: Some(auth_canary.to_owned()),
            accept: Some(accept_canary.to_owned()),
            static_body: body_canary.as_bytes().to_vec(),
        };

        let log_buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(SharedBuf(Arc::clone(&log_buf)))
            .finish();

        let outcome = execute_wake_post_with_test_override(
            "demo-pen",
            &bot_pk,
            &secrets,
            WakeHttpTestOverride {
                pinned_addr: addr,
                ca_cert_der: pki.ca_der.clone(),
                connect_timeout: None,
                total_timeout: None,
            },
        )
        .with_subscriber(subscriber)
        .await;

        assert!(matches!(
            outcome,
            WakeHttpOutcome::HttpStatus {
                status: 200,
                retry_after_secs: None,
                ..
            }
        ));
        assert!(outcome.is_success());

        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].uri, "/v1/trigger/path-canary-11?tok=query-canary-22");
        assert_eq!(reqs[0].user_agent.as_deref(), Some(WAKE_USER_AGENT));
        assert_eq!(reqs[0].content_type.as_deref(), Some("application/json"));
        assert_eq!(reqs[0].authorization.as_deref(), Some(auth_canary));
        assert_eq!(reqs[0].accept.as_deref(), Some(accept_canary));
        assert_eq!(
            reqs[0].header_names,
            vec![
                "accept",
                "authorization",
                "content-length",
                "content-type",
                "host",
                "user-agent",
            ]
        );
        assert_eq!(reqs[0].body, body_canary.as_bytes());

        // Captured logs must contain pen_slug, 12-hex bot_prefix, http_status, latency_ms,
        // and ZERO secret or host canaries.
        let logs = String::from_utf8(log_buf.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("demo-pen"), "missing pen_slug in log: {logs}");
        assert!(
            logs.contains(&bot_pk.to_hex()[..12]),
            "missing bot_prefix in log: {logs}"
        );
        assert!(logs.contains("200"), "missing http_status in log: {logs}");
        for canary in [
            url_canary,
            "hooks.wake-test.example",
            "Hooks.Wake-Test.Example",
            "path-canary-11",
            "query-canary-22",
            auth_canary,
            "wake-test-canary-token-01",
            accept_canary,
            body_canary,
            "wake-body-canary-33",
            body_canary_resp,
        ] {
            assert!(
                !logs.contains(canary),
                "wake_http logs leaked canary {canary:?}: {logs}"
            );
        }

        srv.abort();
    }

    #[tokio::test]
    async fn https_302_is_classified_as_redirect_blocked_without_following() {
        let pki = generate_test_pki("hooks.wake-test.example");
        let bot_pk = Ed25519SecretKey::generate().unwrap().public_key();

        let (addr, captured, srv) = spawn_https_webhook_server(&pki, |_req| {
            Box::pin(async {
                Response::builder()
                    .status(StatusCode::FOUND)
                    .header("location", "https://evil.example/steal-token")
                    .body(Full::new(Bytes::from_static(b"redirecting")))
                    .unwrap()
            })
        })
        .await;

        let secrets = WakeHookSecrets {
            target_url: "https://hooks.wake-test.example/v1/hook".to_owned(),
            authorization: Some("Bearer wake-test-canary-token-02".to_owned()),
            accept: None,
            static_body: br#"{"wake":true}"#.to_vec(),
        };

        let outcome = execute_wake_post_with_test_override(
            "demo-pen",
            &bot_pk,
            &secrets,
            WakeHttpTestOverride {
                pinned_addr: addr,
                ca_cert_der: pki.ca_der.clone(),
                connect_timeout: None,
                total_timeout: None,
            },
        )
        .await;

        assert!(matches!(
            outcome,
            WakeHttpOutcome::Error {
                class: WakeErrorClass::RedirectBlocked,
                ..
            }
        ));
        assert_eq!(captured.lock().unwrap().len(), 1);
        srv.abort();
    }

    #[tokio::test]
    async fn https_429_clamps_retry_after_and_defaults_on_missing_or_non_integer() {
        let pki = generate_test_pki("hooks.wake-test.example");
        let bot_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let next_header: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let next_header_srv = Arc::clone(&next_header);

        let (addr, _captured, srv) = spawn_https_webhook_server(&pki, move |_req| {
            let hdr = next_header_srv.lock().unwrap().clone();
            Box::pin(async move {
                let mut builder = Response::builder().status(StatusCode::TOO_MANY_REQUESTS);
                if let Some(val) = hdr {
                    builder = builder.header("retry-after", val);
                }
                builder.body(Full::new(Bytes::new())).unwrap()
            })
        })
        .await;

        let secrets = WakeHookSecrets {
            target_url: "https://hooks.wake-test.example/v1/hook".to_owned(),
            authorization: None,
            accept: None,
            static_body: br#"{}"#.to_vec(),
        };

        let cases: &[(Option<&str>, u64)] = &[
            (Some("5"), WAKE_RETRY_AFTER_MIN_SECS),
            (Some("9999"), WAKE_RETRY_AFTER_MAX_SECS),
            (Some("300"), 300),
            (None, WAKE_RETRY_AFTER_DEFAULT_SECS),
            (
                Some("Wed, 21 Oct 2026 07:28:00 GMT"),
                WAKE_RETRY_AFTER_DEFAULT_SECS,
            ),
            (Some("-10"), WAKE_RETRY_AFTER_DEFAULT_SECS),
            (
                Some("999999999999999999999999999999"),
                WAKE_RETRY_AFTER_MAX_SECS,
            ),
        ];

        for &(hdr, expected) in cases {
            *next_header.lock().unwrap() = hdr.map(str::to_owned);
            let outcome = execute_wake_post_with_test_override(
                "demo-pen",
                &bot_pk,
                &secrets,
                WakeHttpTestOverride {
                    pinned_addr: addr,
                    ca_cert_der: pki.ca_der.clone(),
                    connect_timeout: None,
                    total_timeout: None,
                },
            )
            .await;
            assert!(
                matches!(
                    outcome,
                    WakeHttpOutcome::HttpStatus {
                        status: 429,
                        retry_after_secs: Some(actual),
                        ..
                    } if actual == expected
                ),
                "for Retry-After={hdr:?} expected {expected}s, got {outcome:?}"
            );
        }

        srv.abort();
    }

    #[tokio::test]
    async fn untrusted_tls_cert_returns_tls_error_without_leaking_url() {
        let server_pki = generate_test_pki("hooks.wake-test.example");
        let wrong_ca_pki = generate_test_pki("other.wake-test.example");
        let bot_pk = Ed25519SecretKey::generate().unwrap().public_key();

        let (addr, _captured, srv) = spawn_https_webhook_server(&server_pki, |_req| {
            Box::pin(async {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            })
        })
        .await;

        let url_canary = "https://hooks.wake-test.example/tls-secret-path-canary";
        let secrets = WakeHookSecrets {
            target_url: url_canary.to_owned(),
            authorization: Some("Bearer wake-test-canary-token-03".to_owned()),
            accept: None,
            static_body: br#"{}"#.to_vec(),
        };

        let log_buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(SharedBuf(Arc::clone(&log_buf)))
            .finish();

        let outcome = execute_wake_post_with_test_override(
            "demo-pen",
            &bot_pk,
            &secrets,
            WakeHttpTestOverride {
                pinned_addr: addr,
                ca_cert_der: wrong_ca_pki.ca_der.clone(),
                connect_timeout: None,
                total_timeout: None,
            },
        )
        .with_subscriber(subscriber)
        .await;

        assert!(matches!(
            outcome,
            WakeHttpOutcome::Error {
                class: WakeErrorClass::TlsError,
                ..
            }
        ));
        let logs = String::from_utf8(log_buf.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("tls_error"), "expected tls_error in {logs}");
        assert!(!logs.contains("tls-secret-path-canary"));
        assert!(!logs.contains("hooks.wake-test.example"));
        assert!(!logs.contains("wake-test-canary-token-03"));
        srv.abort();
    }

    #[tokio::test]
    async fn slow_server_returns_request_timeout() {
        let pki = generate_test_pki("hooks.wake-test.example");
        let bot_pk = Ed25519SecretKey::generate().unwrap().public_key();

        let (addr, _captured, srv) = spawn_https_webhook_server(&pki, |_req| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(600)).await;
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            })
        })
        .await;

        let secrets = WakeHookSecrets {
            target_url: "https://hooks.wake-test.example/slow".to_owned(),
            authorization: None,
            accept: None,
            static_body: br#"{}"#.to_vec(),
        };

        let outcome = execute_wake_post_with_test_override(
            "demo-pen",
            &bot_pk,
            &secrets,
            WakeHttpTestOverride {
                pinned_addr: addr,
                ca_cert_der: pki.ca_der.clone(),
                connect_timeout: Some(Duration::from_millis(150)),
                total_timeout: Some(Duration::from_millis(150)),
            },
        )
        .await;

        assert!(matches!(
            outcome,
            WakeHttpOutcome::Error {
                class: WakeErrorClass::RequestTimeout,
                ..
            }
        ));
        srv.abort();
    }

    #[tokio::test]
    async fn invalid_or_blocked_url_returns_dns_blocked_immediately() {
        let bot_pk = Ed25519SecretKey::generate().unwrap().public_key();
        for bad_url in [
            "http://hooks.wake-test.example/hook",
            "https://localhost/hook",
            "https://127.0.0.1/hook",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://hooks.wake-test.example:8443/hook",
        ] {
            let secrets = WakeHookSecrets {
                target_url: bad_url.to_owned(),
                authorization: Some("Bearer wake-test-canary-token-04".to_owned()),
                accept: None,
                static_body: br#"{}"#.to_vec(),
            };
            let outcome = execute_wake_post("demo-pen", &bot_pk, &secrets).await;
            assert!(
                matches!(
                    outcome,
                    WakeHttpOutcome::Error {
                        class: WakeErrorClass::DnsBlocked,
                        ..
                    }
                ),
                "bad URL {bad_url} should return DnsBlocked, got {outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn pinned_only_resolver_rejects_unexpected_host() {
        let resolver = PinnedOnlyResolver {
            expected_host: "hooks.wake-test.example".to_owned(),
            pinned_addrs: vec![SocketAddr::from(([1, 1, 1, 1], 443))],
        };
        let ok_name: reqwest::dns::Name = "hooks.wake-test.example".parse().unwrap();
        let addrs: Vec<SocketAddr> = reqwest::dns::Resolve::resolve(&resolver, ok_name)
            .await
            .unwrap()
            .collect();
        assert_eq!(addrs, vec![SocketAddr::from(([1, 1, 1, 1], 443))]);

        let bad_name: reqwest::dns::Name = "attacker.example".parse().unwrap();
        let err = reqwest::dns::Resolve::resolve(&resolver, bad_name)
            .await
            .err()
            .expect("unexpected host must fail closed");
        assert!(err.downcast_ref::<PinnedHostMismatchError>().is_some());
    }

    #[tokio::test]
    async fn response_headers_return_immediately_without_reading_stalled_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let pki = generate_test_pki("hooks.wake-test.example");
        let bot_pk = Ed25519SecretKey::generate().unwrap().public_key();
        hogman_net::ensure_crypto_provider();

        let cert_chain = vec![rustls_pki_types::CertificateDer::from(
            pki.server_cert_der.clone(),
        )];
        let key = rustls_pki_types::PrivateKeyDer::try_from(pki.server_key_der.clone()).unwrap();
        let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut tls) = acceptor.accept(stream).await
            {
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf).await;
                // Send 200 OK headers promising a 1 MiB body, then NEVER send body bytes.
                let _ = tls
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n")
                    .await;
                let _ = tls.flush().await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let secrets = WakeHookSecrets {
            target_url: "https://hooks.wake-test.example/stalled-body".to_owned(),
            authorization: None,
            accept: None,
            static_body: br#"{}"#.to_vec(),
        };

        let outcome = execute_wake_post_with_test_override(
            "demo-pen",
            &bot_pk,
            &secrets,
            WakeHttpTestOverride {
                pinned_addr: addr,
                ca_cert_der: pki.ca_der.clone(),
                connect_timeout: Some(Duration::from_secs(2)),
                total_timeout: Some(Duration::from_secs(2)),
            },
        )
        .await;

        assert!(
            matches!(
                outcome,
                WakeHttpOutcome::HttpStatus {
                    status: 200,
                    retry_after_secs: None,
                    ..
                }
            ),
            "must return 200 immediately without reading response body, got {outcome:?}"
        );
        assert!(
            outcome.latency_ms() < 1_500,
            "returning 200 took {}ms; response body should not be awaited",
            outcome.latency_ms()
        );
        srv.abort();
    }

    #[tokio::test]
    async fn inline_best_effort_zero_network_calls_across_every_non_dispatchable_state_6105() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use hogman_dag::pobox::{
            POBOX_ID_LEN, SignedWakeConfig, WAKE_CONFIG_VERSION, WakeAction, WakeUpsertConfig,
        };
        use hogman_dag::{
            AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519Signature, EntryHash,
            GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile,
            PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg,
            compute_key_commit, encrypt_directory, sign_device_pop,
            sign_genesis_freshness_attestation, wrap_gmk,
        };

        use crate::state::{
            ClientStore, LocalManualWakeInput, PenClientRecord, PenLifecycleStatus,
            WakeBindingState, ingest_signed_wake_config_atomic, load_pen_wakes_readonly,
            pen_wakes_file_path, set_local_manual_wake_atomic, trust_wake_binding_atomic,
        };

        struct CountingMockExecutor {
            calls: AtomicUsize,
            next_outcome: Mutex<WakeHttpOutcome>,
        }

        impl CountingMockExecutor {
            fn new(outcome: WakeHttpOutcome) -> Self {
                Self {
                    calls: AtomicUsize::new(0),
                    next_outcome: Mutex::new(outcome),
                }
            }

            fn count(&self) -> usize {
                self.calls.load(Ordering::SeqCst)
            }

            fn set_outcome(&self, outcome: WakeHttpOutcome) {
                *self.next_outcome.lock().unwrap() = outcome;
            }
        }

        impl WakeHttpExecutor for CountingMockExecutor {
            fn execute_wake<'a>(
                &'a self,
                _pen_slug: &'a str,
                _bot_device_pubkey: &'a Ed25519PublicKey,
                _secrets: &'a WakeHookSecrets,
            ) -> WakeHttpBoxFuture<'a> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let out = *self.next_outcome.lock().unwrap();
                Box::pin(async move { out })
            }
        }

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let root = std::env::temp_dir().join(format!("hm-inline-6105-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let now = 1_760_000_000i64;
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (gid, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let waker_sk = Ed25519SecretKey::generate().unwrap();
        let bot_sk = Ed25519SecretKey::generate().unwrap();
        let revoked_bot_sk = Ed25519SecretKey::generate().unwrap();
        let waker_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let bot_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let revoked_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let gmk1 = Gmk::from_bytes([0x31; 32]);
        let mut dir = DirectorySnapshot {
            pen_name: "Inline Proof".to_owned(),
            pen_slug: "inline-proof".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            waker_sk.public_key(),
            MemberProfile {
                handle: "waker".to_owned(),
                device_name: "cli".to_owned(),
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
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: waker_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: waker_ek.clone(),
                initial_device_pop: sign_device_pop(&waker_sk, &gid, &waker_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &waker_ek,
                    &gid,
                    1,
                    1,
                    &waker_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk1),
                directory: encrypt_directory(&gmk1, &gid, 1, 1, 1, &owner_sk.public_key(), &dir)
                    .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    now - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();
        for (sk, ek) in [(&bot_sk, &bot_ek), (&revoked_bot_sk, &revoked_ek)] {
            let add = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek.clone(),
                    device_pop: sign_device_pop(sk, &gid, ek).unwrap(),
                    is_host: false,
                    device_wrap: wrap_gmk(&gmk1, ek, &gid, 1, 1, &sk.public_key()).unwrap(),
                })),
            }
            .sign(&owner_sk)
            .unwrap();
            state.apply_entry(add, None).unwrap();
        }
        let gmk2 = Gmk::from_bytes([0x32; 32]);
        let revoke = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: revoked_bot_sk.public_key(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&gid, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rec_bundle.ek_recovery,
                    &gid,
                    1,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(&gmk2, &gid, 1, 2, 2, &owner_sk.public_key(), &dir)
                    .unwrap(),
                additional_device_pubkeys: BTreeSet::new(),
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        state.apply_entry(revoke, None).unwrap();

        let mut store = ClientStore::open(root.clone()).unwrap();
        let mut pen_rec = PenClientRecord::new_active(
            gid,
            state.genesis_hash(),
            "inline-proof".to_owned(),
            "hogman.example".to_owned(),
            waker_sk.public_key(),
            owner_sk.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            2,
            2,
            state.head_hash(),
            url::Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        pen_rec.record_verified_authority_head(&state);
        let base_pen_rec = pen_rec.clone();
        store.upsert_pen(pen_rec).unwrap();

        let mock = CountingMockExecutor::new(WakeHttpOutcome::HttpStatus {
            status: 200,
            retry_after_secs: None,
            latency_ms: 4,
        });
        let bot_pk = bot_sk.public_key();
        let revoked_pk = revoked_bot_sk.public_key();

        let set_pen_status = |st: PenLifecycleStatus| {
            let mut s = ClientStore::open(root.clone()).unwrap();
            let _ = s.remove_pen(&gid).unwrap();
            let mut r = base_pen_rec.clone();
            r.status = st;
            s.upsert_pen(r).unwrap();
        };
        let mutate_binding = |f: &dyn Fn(&mut crate::state::WakeBindingRecord)| {
            let mut file = load_pen_wakes_readonly(&root, &gid).unwrap();
            f(file.bindings.get_mut(&bot_pk.to_hex()).unwrap());
            let bytes = serde_json::to_vec_pretty(&file).unwrap();
            let path = pen_wakes_file_path(&root, &gid);
            std::fs::write(&path, bytes).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        };

        // 1. Rejected upload (empty accepted_devices) -> 0 calls.
        let n = dispatch_inline_wakes_best_effort_with_executor(&root, &gid, &state, &[], &mock, now)
            .await;
        assert!(n.is_empty());
        assert_eq!(mock.count(), 0);

        // 2. NotFound (no binding stored) -> 0 calls.
        dispatch_inline_wakes_best_effort_with_executor(&root, &gid, &state, &[bot_pk], &mock, now)
            .await;
        assert_eq!(mock.count(), 0);

        // 3. PendingConsent -> 0 calls.
        let mut cfg = SignedWakeConfig {
            version: WAKE_CONFIG_VERSION,
            group_id: gid,
            bot_device_pubkey: bot_pk,
            waker_device_pubkey: waker_sk.public_key(),
            config_seq: 1,
            action: WakeAction::Upsert(WakeUpsertConfig {
                target_url: "https://hooks.inline-proof.example/v1/secret-path-99".to_owned(),
                authorization: Some("Bearer wake-test-canary-token-77".to_owned()),
                accept: None,
                static_body: br#"{"wake":true}"#.to_vec(),
                min_interval_secs: 60,
                max_per_day: 2,
                expires_at_unix: Some(now + 3600),
            }),
            sig: Ed25519Signature([0u8; 64]),
        };
        cfg.sign(&bot_sk).unwrap();
        ingest_signed_wake_config_atomic(
            &root,
            &gid,
            *bot_pk.as_bytes(),
            [1u8; POBOX_ID_LEN],
            now,
            now,
            &cfg,
        )
        .unwrap();
        dispatch_inline_wakes_best_effort_with_executor(&root, &gid, &state, &[bot_pk], &mock, now)
            .await;
        assert_eq!(mock.count(), 0, "PendingConsent must make 0 HTTP calls");

        // Trust binding so we can test every remaining non-dispatchable state.
        trust_wake_binding_atomic(
            &root,
            &gid,
            &bot_pk,
            "hooks.inline-proof.example",
            Some(60),
            Some(2),
            now,
        )
        .unwrap();

        // 4. ReconsentRequired, PausedCircuitBreaker, Cleared -> 0 calls each.
        for blocked_state in [
            WakeBindingState::ReconsentRequired,
            WakeBindingState::PausedCircuitBreaker,
            WakeBindingState::Cleared,
        ] {
            mutate_binding(&|r| {
                r.state = blocked_state;
                if blocked_state == WakeBindingState::Cleared {
                    r.secrets = None;
                }
            });
            dispatch_inline_wakes_best_effort_with_executor(
                &root,
                &gid,
                &state,
                &[bot_pk],
                &mock,
                now,
            )
            .await;
            assert_eq!(mock.count(), 0, "{blocked_state:?} must make 0 HTTP calls");
            // Restore secrets + Trusted for next test case.
            mutate_binding(&|r| {
                r.state = WakeBindingState::Trusted;
                r.pinned_url_host = Some("hooks.inline-proof.example".to_owned());
                r.current_url_host = Some("hooks.inline-proof.example".to_owned());
                r.secrets = Some(WakeHookSecrets {
                    target_url: "https://hooks.inline-proof.example/v1/secret-path-99".to_owned(),
                    authorization: Some("Bearer wake-test-canary-token-77".to_owned()),
                    accept: None,
                    static_body: br#"{"wake":true}"#.to_vec(),
                });
                r.expires_at_unix = Some(now + 3600);
            });
        }

        // 5. Expired -> 0 calls.
        dispatch_inline_wakes_best_effort_with_executor(
            &root,
            &gid,
            &state,
            &[bot_pk],
            &mock,
            now + 3600,
        )
        .await;
        assert_eq!(mock.count(), 0, "Expired must make 0 HTTP calls");

        // 6. HalfOpenProbe in-flight & consumed -> 0 calls.
        mutate_binding(&|r| {
            r.state = WakeBindingState::HalfOpenProbe;
            r.half_open_in_flight = true;
            r.half_open_consumed = false;
        });
        dispatch_inline_wakes_best_effort_with_executor(&root, &gid, &state, &[bot_pk], &mock, now)
            .await;
        assert_eq!(mock.count(), 0, "HalfOpenBusy must make 0 HTTP calls");

        mutate_binding(&|r| {
            r.state = WakeBindingState::HalfOpenProbe;
            r.half_open_in_flight = false;
            r.half_open_consumed = true;
        });
        dispatch_inline_wakes_best_effort_with_executor(&root, &gid, &state, &[bot_pk], &mock, now)
            .await;
        assert_eq!(mock.count(), 0, "HalfOpenConsumed must make 0 HTTP calls");

        // Restore Trusted.
        mutate_binding(&|r| {
            r.state = WakeBindingState::Trusted;
            r.half_open_in_flight = false;
            r.half_open_consumed = false;
        });

        // 7. Pen Frozen / Quarantined / PendingDelete -> 0 calls.
        for inactive_status in [
            PenLifecycleStatus::Frozen { equiv_seq: 5 },
            PenLifecycleStatus::Quarantined {
                reason: "revoked".to_owned(),
                revoked_at_seq: Some(5),
                webview_cache_purged: true,
            },
            PenLifecycleStatus::PendingDelete {
                delete_seq: 5,
                requested_at_unix: now as u64,
                delete_at_unix: Some(now + 86_400),
            },
        ] {
            set_pen_status(inactive_status);
            dispatch_inline_wakes_best_effort_with_executor(
                &root,
                &gid,
                &state,
                &[bot_pk],
                &mock,
                now,
            )
            .await;
            assert_eq!(mock.count(), 0, "inactive pen must make 0 HTTP calls");
        }
        set_pen_status(PenLifecycleStatus::Active);

        // 8. BotNotActive (revoked bot even if binding existed) -> 0 calls.
        set_local_manual_wake_atomic(
            &root,
            &gid,
            &revoked_pk,
            LocalManualWakeInput {
                secrets: WakeHookSecrets {
                    target_url: "https://hooks.revoked.example/v1/hook".to_owned(),
                    authorization: None,
                    accept: None,
                    static_body: br#"{}"#.to_vec(),
                },
                min_interval_secs: 60,
                max_per_day: 10,
                expires_at_unix: Some(now + 3600),
            },
            now,
        )
        .unwrap();
        dispatch_inline_wakes_best_effort_with_executor(
            &root,
            &gid,
            &state,
            &[revoked_pk],
            &mock,
            now,
        )
        .await;
        assert_eq!(mock.count(), 0, "BotNotActive must make 0 HTTP calls");

        // 9. DailyCapReached -> 0 calls.
        mutate_binding(&|r| {
            r.daily_utc_day = now.div_euclid(86_400);
            r.daily_count = 2;
        });
        dispatch_inline_wakes_best_effort_with_executor(&root, &gid, &state, &[bot_pk], &mock, now)
            .await;
        assert_eq!(mock.count(), 0, "DailyCapReached must make 0 HTTP calls");

        // 10. PinnedHostMismatch -> 0 calls.
        mutate_binding(&|r| {
            r.daily_count = 0;
            r.secrets.as_mut().unwrap().target_url =
                "https://hooks.mismatched.example/v1/hook".to_owned();
        });
        dispatch_inline_wakes_best_effort_with_executor(&root, &gid, &state, &[bot_pk], &mock, now)
            .await;
        assert_eq!(mock.count(), 0, "PinnedHostMismatch must make 0 HTTP calls");

        // Restore valid target_url.
        mutate_binding(&|r| {
            r.secrets.as_mut().unwrap().target_url =
                "https://hooks.inline-proof.example/v1/secret-path-99".to_owned();
        });

        // 11. Positive proof: Trusted executes exactly 1 call (even with duplicate pubkey in slice).
        let notices_ok = dispatch_inline_wakes_best_effort_with_executor(
            &root,
            &gid,
            &state,
            &[bot_pk, bot_pk],
            &mock,
            now,
        )
        .await;
        assert!(notices_ok.is_empty());
        assert_eq!(mock.count(), 1, "Trusted must make exactly 1 HTTP call");

        // 12. Positive proof: single-shot HalfOpenProbe failing with 503 -> 0 retries (calls == 2 total),
        //     returns secret-free InlineWakeNotice, trips PausedCircuitBreaker, and subsequent send makes 0 calls!
        mutate_binding(&|r| {
            r.state = WakeBindingState::HalfOpenProbe;
            r.half_open_in_flight = false;
            r.half_open_consumed = false;
            r.next_allowed_at_unix = 0;
        });
        mock.set_outcome(WakeHttpOutcome::HttpStatus {
            status: 503,
            retry_after_secs: None,
            latency_ms: 12,
        });
        let notices_fail = dispatch_inline_wakes_best_effort_with_executor(
            &root,
            &gid,
            &state,
            &[bot_pk],
            &mock,
            now + 100,
        )
        .await;
        assert_eq!(mock.count(), 2, "HalfOpenProbe must fire once with 0 retries");
        assert_eq!(notices_fail.len(), 1);
        assert_eq!(notices_fail[0].http_status, Some(503));
        assert_eq!(notices_fail[0].error_class, None);
        assert!(notices_fail[0].circuit_breaker_tripped);
        let warn_line = notices_fail[0].format_warning();
        assert!(warn_line.contains("HTTP 503"));
        assert!(warn_line.contains(&bot_pk.to_hex()[..12]));
        for secret in [
            "hooks.inline-proof.example",
            "secret-path-99",
            "wake-test-canary-token-77",
        ] {
            assert!(
                !warn_line.contains(secret),
                "InlineWakeNotice leaked {secret:?}: {warn_line}"
            );
        }

        // Subsequent send after HalfOpenProbe failure -> 0 calls!
        dispatch_inline_wakes_best_effort_with_executor(
            &root,
            &gid,
            &state,
            &[bot_pk],
            &mock,
            now + 200,
        )
        .await;
        assert_eq!(
            mock.count(),
            2,
            "consumed/paused HalfOpenProbe must make 0 further HTTP calls"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
