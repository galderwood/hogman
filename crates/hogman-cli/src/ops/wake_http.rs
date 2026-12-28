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

use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use hogman_dag::Ed25519PublicKey;
use hogman_dag::pobox::{
    validate_wake_accept, validate_wake_authorization, validate_wake_static_body,
};
use hogman_net::{validate_resolved_public_webhook_addrs, validate_webhook_url};

use crate::state::WakeHookSecrets;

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
}
