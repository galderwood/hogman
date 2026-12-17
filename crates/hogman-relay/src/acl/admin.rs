//! Internal admin ACL push authentication (Bearer + pinned mTLS), HTTP request handler,
//! and systemd `READY=1` notification.

use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use subtle::ConstantTimeEq;
use tracing::debug;

use super::{AclStore, AclUpdate, ApplyOutcome, decode_hex_32};
use crate::metrics::RelayMetrics;
use crate::{RelayError, Result};

/// Maximum body size accepted on `POST /internal/acl` (16 MiB).
const MAX_ACL_PUSH_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Optional mTLS client certificate hook for internal ACL push authorization.
pub trait MtlsAuthorizer: fmt::Debug + Send + Sync + 'static {
    /// Returns `true` if the presented peer DER certificate chain is authorized to push ACLs.
    fn authorize_peer_certs(&self, cert_chain_der: &[Vec<u8>]) -> bool;
}

/// Constant-time SHA-256 leaf-certificate fingerprint authorizer for internal mTLS admin pushes.
#[derive(Clone)]
pub struct PinnedClientCertAuthorizer {
    allowed_pins: Vec<[u8; 32]>,
}

impl fmt::Debug for PinnedClientCertAuthorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedClientCertAuthorizer")
            .field("pin_count", &self.allowed_pins.len())
            .finish()
    }
}

impl PinnedClientCertAuthorizer {
    /// Constructs a pin authorizer from one or more 32-byte SHA-256 leaf certificate fingerprints.
    pub fn new(allowed_pins: Vec<[u8; 32]>) -> Result<Self> {
        if allowed_pins.is_empty() {
            return Err(RelayError::Tls(
                "at least one admin client certificate SHA-256 pin is required".to_owned(),
            ));
        }
        Ok(Self { allowed_pins })
    }

    /// Parses one or more 64-character hex SHA-256 leaf fingerprints (optional `sha256:` prefix).
    pub fn from_hex_pins(pins_hex: &[String]) -> Result<Self> {
        let mut parsed = Vec::new();
        for raw in pins_hex {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let stripped = trimmed
                    .strip_prefix("sha256:")
                    .or_else(|| trimmed.strip_prefix("SHA256:"))
                    .unwrap_or(trimmed);
                let pin = decode_hex_32(stripped, "admin_client_pin")?;
                parsed.push(pin);
            }
        }
        Self::new(parsed)
    }

    /// Computes the SHA-256 fingerprint of a DER-encoded X.509 certificate.
    pub fn cert_sha256(cert_der: &[u8]) -> [u8; 32] {
        let digest = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .expect("TLS13_AES_128_GCM_SHA256 is TLS 1.3")
            .common
            .hash_provider
            .hash(cert_der);
        digest
            .as_ref()
            .try_into()
            .expect("SHA-256 digest is always 32 bytes")
    }
}

impl MtlsAuthorizer for PinnedClientCertAuthorizer {
    fn authorize_peer_certs(&self, cert_chain_der: &[Vec<u8>]) -> bool {
        let Some(leaf) = cert_chain_der.first() else {
            return false;
        };
        let fp = Self::cert_sha256(leaf);
        let mut matched = 0u8;
        for pin in &self.allowed_pins {
            matched |= fp.ct_eq(pin).unwrap_u8();
        }
        matched == 1
    }
}

/// Authentication configuration for the internal ACL push HTTP API.
#[derive(Clone)]
pub struct AclPushAuth {
    bearer_token: Option<String>,
    mtls_authorizer: Option<Arc<dyn MtlsAuthorizer>>,
}

impl fmt::Debug for AclPushAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AclPushAuth")
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("mtls_enabled", &self.mtls_authorizer.is_some())
            .finish()
    }
}

impl AclPushAuth {
    /// Authenticates pushes via a constant-time Bearer token.
    pub fn bearer(token: impl Into<String>) -> Self {
        Self {
            bearer_token: Some(token.into()),
            mtls_authorizer: None,
        }
    }

    /// Authenticates pushes via an mTLS peer-cert authorizer hook (optionally combined with Bearer).
    pub fn with_mtls(mut self, authorizer: Arc<dyn MtlsAuthorizer>) -> Self {
        self.mtls_authorizer = Some(authorizer);
        self
    }

    /// Creates an mTLS-only push auth configuration.
    pub fn mtls_only(authorizer: Arc<dyn MtlsAuthorizer>) -> Self {
        Self {
            bearer_token: None,
            mtls_authorizer: Some(authorizer),
        }
    }

    /// Verifies incoming push credentials (constant-time Bearer and/or mTLS peer cert chain).
    pub fn verify(
        &self,
        auth_header: Option<&str>,
        peer_certs_der: Option<&[Vec<u8>]>,
    ) -> bool {
        if let Some(expected) = &self.bearer_token {
            let ok = auth_header.is_some_and(|hdr| {
                let mut parts = hdr.split_ascii_whitespace();
                match (parts.next(), parts.next(), parts.next()) {
                    (Some(scheme), Some(tok), None) if scheme.eq_ignore_ascii_case("bearer") => {
                        bool::from(tok.as_bytes().ct_eq(expected.as_bytes()))
                    }
                    _ => false,
                }
            });
            if !ok {
                return false;
            }
        }
        if let Some(mtls) = &self.mtls_authorizer {
            let Some(certs) = peer_certs_der else {
                return false;
            };
            if !mtls.authorize_peer_certs(certs) {
                return false;
            }
        }
        self.bearer_token.is_some() || self.mtls_authorizer.is_some()
    }
}

/// Handles `POST /internal/acl`, `GET /internal/acl/status`, and `GET /metrics`
/// on the internal admin HTTP listener.
pub async fn handle_admin_request(
    req: Request<Incoming>,
    acl_store: Arc<AclStore>,
    auth: Arc<AclPushAuth>,
    metrics: Arc<RelayMetrics>,
    peer_certs_der: Option<Vec<Vec<u8>>>,
) -> Response<Full<Bytes>> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/metrics") => {
            let body = metrics.render_prometheus();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
                .body(Full::new(Bytes::from(body)))
                .expect("valid metrics response")
        }
        (&Method::GET, "/ping") => Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .expect("valid ping response"),
        (&Method::GET, "/internal/acl/status") => {
            let hdr = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if !auth.verify(hdr, peer_certs_der.as_deref()) {
                return json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
            }
            let snap = acl_store.snapshot();
            let body = serde_json::json!({
                "ready": acl_store.is_ready(),
                "applied_seq": snap.seq,
                "active_peers": snap.active_count(),
            })
            .to_string();
            json_response(StatusCode::OK, body)
        }
        (&Method::POST, "/internal/acl") => {
            let hdr = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if !auth.verify(hdr, peer_certs_der.as_deref()) {
                return json_response(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
            }

            let limited = Limited::new(req.into_body(), MAX_ACL_PUSH_BODY_BYTES);
            let collected = match limited.collect().await {
                Ok(c) => c.to_bytes(),
                Err(err) => {
                    debug!(%err, "failed reading ACL push body");
                    return json_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        r#"{"error":"body too large or read error"}"#,
                    );
                }
            };

            let update: AclUpdate = match serde_json::from_slice(&collected) {
                Ok(u) => u,
                Err(err) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": format!("invalid ACL JSON: {err}")})
                            .to_string(),
                    );
                }
            };

            match acl_store.apply_update(update) {
                Ok(ApplyOutcome::Applied {
                    applied_seq,
                    revoked_peers,
                }) => json_response(
                    StatusCode::OK,
                    serde_json::json!({
                        "status": "applied",
                        "applied_seq": applied_seq,
                        "revoked_count": revoked_peers.len(),
                    })
                    .to_string(),
                ),
                Ok(ApplyOutcome::IgnoredStale {
                    applied_seq,
                    received_seq,
                }) => json_response(
                    StatusCode::OK,
                    serde_json::json!({
                        "status": "ignored_stale",
                        "applied_seq": applied_seq,
                        "received_seq": received_seq,
                    })
                    .to_string(),
                ),
                Ok(ApplyOutcome::ResyncRequired {
                    applied_seq,
                    expected_seq,
                    received_seq,
                }) => json_response(
                    StatusCode::CONFLICT,
                    serde_json::json!({
                        "status": "resync_required",
                        "resync_required": true,
                        "applied_seq": applied_seq,
                        "expected_seq": expected_seq,
                        "received_seq": received_seq,
                    })
                    .to_string(),
                ),
                Err(err) => json_response(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": err.to_string()}).to_string(),
                ),
            }
        }
        _ => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from_static(b"not found")))
            .expect("valid 404 response"),
    }
}

fn json_response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(body.into()))
        .expect("valid JSON response")
}

/// Sends `READY=1` to systemd via `NOTIFY_SOCKET` when running under `Type=notify`.
///
/// Safe no-op when `NOTIFY_SOCKET` is unset or on non-Unix platforms.
pub fn notify_systemd_ready() -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixDatagram;
        let Some(socket_path) = std::env::var_os("NOTIFY_SOCKET") else {
            return Ok(false);
        };
        if socket_path.is_empty() {
            return Ok(false);
        }
        let sock = UnixDatagram::unbound()?;
        sock.send_to(b"READY=1\n", socket_path)?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        Ok(false)
    }
}
