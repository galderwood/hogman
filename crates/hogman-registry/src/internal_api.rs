//! Role-scoped pinned TLS 1.3 mTLS internal HTTP JSON server for `hogman-registry`:
//! - Strictly TLS 1.3 only, session resumption disabled, WebPKI CA chain + constant-time
//!   SHA-256 client certificate leaf pinning (`aws-lc-rs`, zero `ring`)
//! - Strict role separation:
//!   - `InternalRole::Ns1` -> `POST /internal/v2/verify-acme-grant` ONLY
//!   - `InternalRole::Billing` -> `POST /internal/v2/set-plan-tier` ONLY
//! - Strict `#[serde(deny_unknown_fields)]`, trailing-JSON rejection, and `Cache-Control: no-store`.

use std::fmt;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error as TlsError, RootCertStore, SignatureScheme,
};
use serde::de::DeserializeOwned;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::api::ClockFn;
use crate::billing::{BillingProofVerifier, SetPlanTierRequest};
use crate::relay_sync::RelaySyncService;
use crate::store::{RegistryStore, VerifyAcmeGrantRequest, WritePriority};
use crate::{
    RegistryError, Result, decode_lower_hex_fixed, ensure_crypto_provider, sha256_bytes,
    unix_now_secs,
};

/// Maximum JSON request body accepted on internal mTLS endpoints (64 KiB).
const MAX_INTERNAL_BODY_BYTES: usize = 64 * 1024;

/// Maximum concurrent internal mTLS connections (matches Go `defaultMTLSMaxConns`).
pub const MAX_INTERNAL_CONNS: usize = 64;

/// Default maximum duration allowed for a single internal mTLS TLS handshake (`#4322 #10`).
pub const DEFAULT_INTERNAL_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum duration allowed to read a 64 KiB JSON request body on an internal mTLS connection.
const INTERNAL_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Distinct internal mTLS peer roles enforced at both handshake and HTTP route level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InternalRole {
    /// `ns1` DNS-01 authority role: authorized ONLY for `POST /internal/v2/verify-acme-grant`.
    Ns1,
    /// `signup-web` / `hogman-ctl` billing role: authorized ONLY for `POST /internal/v2/set-plan-tier`.
    Billing,
}

/// Disjoint constant-time SHA-256 client certificate pin map separating `ns1` vs `billing`.
#[derive(Debug, Clone)]
pub struct RolePinRegistry {
    ns1_pins: Vec<[u8; 32]>,
    billing_pins: Vec<[u8; 32]>,
}

impl RolePinRegistry {
    /// Constructs a validated [`RolePinRegistry`].
    ///
    /// Fails closed if both pin lists are empty or if any SHA-256 fingerprint appears in
    /// BOTH `ns1_pins` and `billing_pins` (a certificate may never hold both roles).
    pub fn new(ns1_pins: Vec<[u8; 32]>, billing_pins: Vec<[u8; 32]>) -> Result<Self> {
        if ns1_pins.is_empty() && billing_pins.is_empty() {
            return Err(RegistryError::Tls(
                "at least one ns1 or billing client certificate SHA-256 pin is required".to_owned(),
            ));
        }
        for n in &ns1_pins {
            for b in &billing_pins {
                if bool::from(n.ct_eq(b)) {
                    return Err(RegistryError::Tls(
                        "ns1 and billing client certificate SHA-256 pins must be strictly disjoint"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(Self {
            ns1_pins,
            billing_pins,
        })
    }

    /// Resolves the role of a verified client leaf certificate in constant time.
    pub fn resolve_cert_role(&self, cert_der: &[u8]) -> Option<InternalRole> {
        let fp = sha256_bytes(cert_der);
        let mut is_ns1 = 0u8;
        for pin in &self.ns1_pins {
            is_ns1 |= fp.ct_eq(pin).unwrap_u8();
        }
        let mut is_billing = 0u8;
        for pin in &self.billing_pins {
            is_billing |= fp.ct_eq(pin).unwrap_u8();
        }
        match (is_ns1 == 1, is_billing == 1) {
            (true, false) => Some(InternalRole::Ns1),
            (false, true) => Some(InternalRole::Billing),
            _ => None,
        }
    }
}

/// Parses a comma-separated list of 64-char lowercase hex SHA-256 fingerprints.
pub fn parse_sha256_pin_list(raw: &str, field: &str) -> Result<Vec<[u8; 32]>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        out.push(decode_lower_hex_fixed::<32>(&lower, field)?);
    }
    Ok(out)
}

/// Loads one or more PEM-encoded X.509 certificates from `path`.
pub fn load_certs_pem(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(File::open(path)?);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<_, _>>()
        .map_err(|err| RegistryError::Tls(format!("parse PEM certs {}: {err}", path.display())))?;
    if certs.is_empty() {
        return Err(RegistryError::Tls(format!(
            "no certificates found in {}",
            path.display()
        )));
    }
    Ok(certs)
}

/// Loads a single PEM-encoded private key from `path`.
pub fn load_private_key_pem(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(File::open(path)?);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|err| RegistryError::Tls(format!("parse PEM key {}: {err}", path.display())))?
        .ok_or_else(|| RegistryError::Tls(format!("no private key found in {}", path.display())))
}

/// Custom `rustls` client certificate verifier enforcing BOTH internal CA WebPKI chain
/// verification AND exact constant-time SHA-256 leaf fingerprint role pinning.
struct RoleScopedClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    pins: Arc<RolePinRegistry>,
}

impl fmt::Debug for RoleScopedClientCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoleScopedClientCertVerifier")
            .field("pins", &self.pins)
            .finish()
    }
}

impl ClientCertVerifier for RoleScopedClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        let verified = self.inner.verify_client_cert(end_entity, intermediates, now)?;
        if self.pins.resolve_cert_role(end_entity.as_ref()).is_none() {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "client certificate SHA-256 fingerprint is not pinned to any internal role",
                    ),
                ))),
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

/// Builds a strict **TLS 1.3 only**, resumption-disabled, role-scoped pinned mTLS
/// `rustls::ServerConfig` (`aws-lc-rs`, zero `ring`).
pub fn build_internal_mtls_server_config(
    server_certs: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    client_ca_certs: Vec<CertificateDer<'static>>,
    pins: Arc<RolePinRegistry>,
) -> Result<Arc<rustls::ServerConfig>> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(client_ca_certs);
    if added == 0 {
        return Err(RegistryError::Tls(
            "no valid client CA certificates provided for internal mTLS server".to_owned(),
        ));
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let webpki = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|err| RegistryError::Tls(format!("build WebPKI client verifier: {err}")))?;
    let verifier = Arc::new(RoleScopedClientCertVerifier {
        inner: webpki,
        pins,
    });

    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| RegistryError::Tls(format!("configure TLS 1.3 server versions: {err}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_certs, server_key)
        .map_err(|err| RegistryError::Tls(format!("configure server mTLS cert/key: {err}")))?;

    // Disable TLS 1.3 session tickets & session storage so pinned client certs are verified every handshake.
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Shared handlers context for the internal pinned TLS 1.3 mTLS server.
#[derive(Clone)]
pub struct InternalApiState {
    pub store: Arc<RegistryStore>,
    pub billing_verifier: Arc<BillingProofVerifier>,
    pub relay_sync: Arc<RelaySyncService>,
    pub pins: Arc<RolePinRegistry>,
    clock: ClockFn,
}

impl fmt::Debug for InternalApiState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InternalApiState")
            .field("store", &self.store)
            .field("billing_verifier", &self.billing_verifier)
            .field("pins", &self.pins)
            .finish()
    }
}

impl InternalApiState {
    /// Creates an [`InternalApiState`] backed by the system Unix clock.
    pub fn new(
        store: Arc<RegistryStore>,
        billing_verifier: Arc<BillingProofVerifier>,
        relay_sync: Arc<RelaySyncService>,
        pins: Arc<RolePinRegistry>,
    ) -> Self {
        Self::with_clock(
            store,
            billing_verifier,
            relay_sync,
            pins,
            Arc::new(unix_now_secs),
        )
    }

    /// Creates an [`InternalApiState`] with a custom clock (for deterministic time tests).
    pub fn with_clock(
        store: Arc<RegistryStore>,
        billing_verifier: Arc<BillingProofVerifier>,
        relay_sync: Arc<RelaySyncService>,
        pins: Arc<RolePinRegistry>,
        clock: ClockFn,
    ) -> Self {
        Self {
            store,
            billing_verifier,
            relay_sync,
            pins,
            clock,
        }
    }

    fn now_unix(&self) -> i64 {
        (self.clock)()
    }
}

/// Running role-scoped pinned TLS 1.3 mTLS internal HTTP server.
pub struct InternalMtlsServer {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for InternalMtlsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InternalMtlsServer")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

impl Drop for InternalMtlsServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl InternalMtlsServer {
    /// Spawns the pinned TLS 1.3 mTLS internal server on `bind_addr` with default limits
    /// (`64` concurrent connections, `5s` TLS handshake timeout).
    pub async fn spawn(
        bind_addr: SocketAddr,
        tls_config: Arc<rustls::ServerConfig>,
        state: InternalApiState,
    ) -> Result<Self> {
        Self::spawn_with_limits(
            bind_addr,
            tls_config,
            state,
            MAX_INTERNAL_CONNS,
            DEFAULT_INTERNAL_TLS_HANDSHAKE_TIMEOUT,
        )
        .await
    }

    /// Spawns the pinned TLS 1.3 mTLS internal server with explicit concurrency and TLS
    /// handshake timeout bounds (`#4322 #10`).
    pub async fn spawn_with_limits(
        bind_addr: SocketAddr,
        tls_config: Arc<rustls::ServerConfig>,
        state: InternalApiState,
        max_conns: usize,
        tls_handshake_timeout: Duration,
    ) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let acceptor = TlsAcceptor::from(tls_config);
        let conn_sem = Arc::new(Semaphore::new(max_conns.max(1)));
        let handshake_timeout = if tls_handshake_timeout.is_zero() {
            DEFAULT_INTERNAL_TLS_HANDSHAKE_TIMEOUT
        } else {
            tls_handshake_timeout
        };

        info!(%local_addr, "hogman-registry internal pinned TLS 1.3 mTLS API listening");

        let task = tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    biased;
                    _ = loop_cancel.cancelled() => break,
                    p = conn_sem.clone().acquire_owned() => match p {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };

                let accepted = tokio::select! {
                    biased;
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((tcp, peer_addr)) = accepted else {
                    drop(permit);
                    continue;
                };

                let acc = acceptor.clone();
                let st = state.clone();
                let c = loop_cancel.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let tls = match tokio::time::timeout(handshake_timeout, acc.accept(tcp)).await {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => {
                            debug!(%peer_addr, %err, "internal mTLS handshake rejected");
                            return;
                        }
                        Err(_) => {
                            debug!(%peer_addr, "internal mTLS handshake timed out");
                            return;
                        }
                    };

                    // Extract verified leaf certificate and enforce TLS 1.3 + role pin lookup.
                    let (_, server_conn) = tls.get_ref();
                    if server_conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
                        warn!(%peer_addr, "rejected non-TLS-1.3 internal connection");
                        return;
                    }
                    let role = server_conn
                        .peer_certificates()
                        .and_then(|certs| certs.first())
                        .and_then(|leaf| st.pins.resolve_cert_role(leaf.as_ref()));
                    let Some(caller_role) = role else {
                        warn!(%peer_addr, "rejected internal connection without pinned role");
                        return;
                    };

                    let svc = service_fn(move |req: Request<Incoming>| {
                        let st = st.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_internal_request(req, caller_role, st).await,
                            )
                        }
                    });

                    let mut builder = auto::Builder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10));
                    builder.http2().timer(TokioTimer::new());

                    let conn = builder.serve_connection(TokioIo::new(tls), svc);
                    tokio::select! {
                        biased;
                        _ = c.cancelled() => {}
                        _ = conn => {}
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            cancel,
            task: Some(task),
        })
    }

    /// Returns the bound local socket address.
    #[inline]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully stops the listener task.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

/// Dispatches an authenticated internal mTLS HTTP request enforcing strict role scoping.
pub async fn handle_internal_request(
    req: Request<Incoming>,
    caller_role: InternalRole,
    state: InternalApiState,
) -> Response<Full<Bytes>> {
    match (req.method(), req.uri().path()) {
        (&Method::POST, "/internal/v2/verify-acme-grant") => {
            if caller_role != InternalRole::Ns1 {
                return json_no_store(
                    StatusCode::FORBIDDEN,
                    serde_json::json!({ "error": "endpoint restricted strictly to ns1 mTLS role" }),
                );
            }
            let parsed: VerifyAcmeGrantRequest = match read_strict_json(req).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match state
                .store
                .verify_acme_grant_live_at(&parsed, state.now_unix())
            {
                Ok(out) => json_no_store(StatusCode::OK, out),
                Err(RegistryError::BadRequest(msg)) => json_no_store(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": msg }),
                ),
                Err(err) => {
                    error!(error = %err, "internal verify-acme-grant server error");
                    json_no_store(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({ "error": "internal server error" }),
                    )
                }
            }
        }
        (&Method::POST, "/internal/v2/set-plan-tier") => {
            if caller_role != InternalRole::Billing {
                return json_no_store(
                    StatusCode::FORBIDDEN,
                    serde_json::json!({ "error": "endpoint restricted strictly to billing mTLS role" }),
                );
            }
            let parsed: SetPlanTierRequest = match read_strict_json(req).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let now = state.now_unix();
            let verified = match state.billing_verifier.verify_request(&parsed, now) {
                Ok(v) => v,
                Err(RegistryError::Forbidden(msg)) => {
                    return json_no_store(StatusCode::FORBIDDEN, serde_json::json!({ "error": msg }));
                }
                Err(err) => {
                    return json_no_store(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": err.to_string() }),
                    );
                }
            };

            if !state.store.pen_exists(verified.group_id) {
                return json_no_store(
                    StatusCode::NOT_FOUND,
                    serde_json::json!({ "error": "unknown group_id" }),
                );
            }

            let _lane = match state
                .store
                .acquire_write_lane(verified.group_id, WritePriority::OwnerOrRecovery)
                .await
            {
                Ok(g) => g,
                Err(err) => {
                    warn!(error = %err, "internal set-plan-tier write lane unavailable");
                    return json_no_store(
                        StatusCode::SERVICE_UNAVAILABLE,
                        serde_json::json!({ "error": "service temporarily unavailable" }),
                    );
                }
            };

            match state.store.apply_verified_billing_proof(&verified, now) {
                Ok(outcome) => {
                    if let Some(ref delta) = outcome.relay_delta {
                        state.relay_sync.push_delta(delta).await;
                    }
                    json_no_store(StatusCode::OK, outcome.response)
                }
                Err(RegistryError::PenNotFound) => json_no_store(
                    StatusCode::NOT_FOUND,
                    serde_json::json!({ "error": "unknown group_id" }),
                ),
                Err(RegistryError::Conflict(msg)) => json_no_store(
                    StatusCode::CONFLICT,
                    serde_json::json!({ "error": msg }),
                ),
                Err(err) => {
                    error!(error = %err, "internal set-plan-tier server error");
                    json_no_store(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({ "error": "internal server error" }),
                    )
                }
            }
        }
        _ => json_no_store(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "not found" }),
        ),
    }
}

async fn read_strict_json<T: DeserializeOwned>(
    req: Request<Incoming>,
) -> std::result::Result<T, Response<Full<Bytes>>> {
    let collected = match tokio::time::timeout(
        INTERNAL_BODY_READ_TIMEOUT,
        Limited::new(req.into_body(), MAX_INTERNAL_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => {
            return Err(json_no_store(
                StatusCode::REQUEST_TIMEOUT,
                serde_json::json!({ "error": "request body read timed out" }),
            ));
        }
    };
    let bytes = match collected {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return Err(json_no_store(
                StatusCode::PAYLOAD_TOO_LARGE,
                serde_json::json!({ "error": "request body exceeds 64 KiB limit" }),
            ));
        }
    };

    let mut de = serde_json::Deserializer::from_slice(&bytes);
    let val = match T::deserialize(&mut de) {
        Ok(v) => v,
        Err(err) => {
            return Err(json_no_store(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("invalid JSON: {err}") }),
            ));
        }
    };
    if de.end().is_err() {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "unexpected trailing JSON data" }),
        ));
    }
    Ok(val)
}

fn json_no_store<T: serde::Serialize>(status: StatusCode, value: T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(body)))
        .expect("valid JSON response")
}
