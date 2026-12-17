//! Sequenced `hogman-relay` ACL push client (`POST /internal/acl`, matching
//! `crates/hogman-relay/src/acl.rs` byte-for-byte) and `ns1` live revocation
//! hook (`POST /v1/revoke-host`), built 100% `ring`-free on `hyper` + `rustls`
//! (`aws-lc-rs`).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use url::Url;

use crate::store::{Ns1RevokeNotice, PeerRelayState, RegistryStore, RelayAclDelta};
use crate::{PlanTier, RegistryError, Result, ensure_crypto_provider, sha256_bytes};

/// Default synchronous push deadline (~500 ms) before falling back to async retry.
pub const DEFAULT_SYNC_PUSH_TIMEOUT: Duration = Duration::from_millis(500);

/// Default periodic full-snapshot reconciliation interval (60 s).
pub const DEFAULT_RECONCILE_INTERVAL: Duration = Duration::from_secs(60);

/// Maximum HTTP response body size accepted from relay or `ns1` internal endpoints (64 KiB).
const MAX_INTERNAL_CLIENT_RESP_BYTES: usize = 64 * 1024;

/// Billing tier wire enum matching `crates/hogman-relay/src/lib.rs` (`free` | `paid`).
/// Both registry `Paid` and `Work` pens map to relay `Paid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayPlanTier {
    Free,
    Paid,
}

impl From<PlanTier> for RelayPlanTier {
    #[inline]
    fn from(tier: PlanTier) -> Self {
        if tier.is_paid() {
            Self::Paid
        } else {
            Self::Free
        }
    }
}

/// Wire JSON peer ACL record matching `crates/hogman-relay/src/acl.rs::AclEntry` byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAclEntry {
    pub peer_id_hex: String,
    pub group_id_hex: String,
    pub tier: RelayPlanTier,
    pub active: bool,
}

impl RelayAclEntry {
    fn from_peer_state(p: &PeerRelayState) -> Self {
        Self {
            peer_id_hex: hex::encode(p.peer_id),
            group_id_hex: p.group_id.to_hex(),
            tier: RelayPlanTier::from(p.plan_tier),
            active: p.active,
        }
    }
}

/// Wire JSON ACL update payload matching `crates/hogman-relay/src/acl.rs::AclUpdate` byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RelayAclUpdate {
    Snapshot {
        seq: u64,
        entries: Vec<RelayAclEntry>,
    },
    Delta {
        seq: u64,
        #[serde(default)]
        upserts: Vec<RelayAclEntry>,
        #[serde(default)]
        revocations_hex: Vec<String>,
    },
}

/// Wire response returned by `hogman-relay` `POST /internal/acl`.
#[derive(Debug, Clone, Deserialize)]
struct RelayAclAckResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    resync_required: bool,
    #[serde(default)]
    applied_seq: u64,
}

/// Configuration for one `hogman-relay` internal ACL push target.
#[derive(Clone)]
pub struct RelayTargetConfig {
    /// Canonical public relay URL (matched against `pens.pinned_relay_url` for Free pens).
    pub relay_url: String,
    /// Internal admin endpoint base URL (`https://host:port` by default; `http://host:port`
    /// ONLY when `allow_insecure_http == true`).
    pub admin_base_url: String,
    /// Optional Bearer token sent in `Authorization: Bearer <token>`.
    pub bearer_token: Option<String>,
    /// Optional TLS 1.3 pinned mTLS client config (required for `https://` targets).
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
    /// Explicitly allow plaintext `http://` admin targets (defaults to `false`; `#4322 #12`).
    pub allow_insecure_http: bool,
}

impl RelayTargetConfig {
    /// Validates scheme policy (`https://` required unless `allow_insecure_http == true`)
    /// and pinned mTLS requirement for `https://` targets.
    pub fn validate(&self) -> Result<()> {
        let parsed = validate_target_url(
            &self.admin_base_url,
            self.allow_insecure_http,
            "relay admin_base_url",
        )?;
        if parsed.scheme() == "https" && self.tls_config.is_none() {
            return Err(RegistryError::Tls(format!(
                "https relay target {:?} requires pinned TLS 1.3 client config",
                self.admin_base_url
            )));
        }
        Ok(())
    }
}

impl fmt::Debug for RelayTargetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayTargetConfig")
            .field("relay_url", &self.relay_url)
            .field("admin_base_url", &self.admin_base_url)
            .field("has_bearer", &self.bearer_token.is_some())
            .field("has_tls", &self.tls_config.is_some())
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

/// Configuration for the `ns1` `POST /v1/revoke-host` internal endpoint.
#[derive(Clone)]
pub struct Ns1TargetConfig {
    /// Base URL of `ns1`'s internal revocation listener (`https://host:port` by default;
    /// `http://host:port` ONLY when `allow_insecure_http == true`).
    pub base_url: String,
    /// Optional TLS 1.3 pinned mTLS client config (required for `https://` targets).
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
    /// Per-request timeout.
    pub timeout: Duration,
    /// Explicitly allow plaintext `http://` revocation URLs (defaults to `false`; `#4322 #12`).
    pub allow_insecure_http: bool,
}

impl Ns1TargetConfig {
    /// Validates scheme policy (`https://` required unless `allow_insecure_http == true`)
    /// and pinned mTLS requirement for `https://` targets.
    pub fn validate(&self) -> Result<()> {
        let parsed =
            validate_target_url(&self.base_url, self.allow_insecure_http, "ns1 revoke URL")?;
        if parsed.scheme() == "https" && self.tls_config.is_none() {
            return Err(RegistryError::Tls(format!(
                "https ns1 target {:?} requires pinned TLS 1.3 client config",
                self.base_url
            )));
        }
        Ok(())
    }
}

impl fmt::Debug for Ns1TargetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ns1TargetConfig")
            .field("base_url", &self.base_url)
            .field("has_tls", &self.tls_config.is_some())
            .field("timeout", &self.timeout)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

/// Returns `true` iff `parsed` targets a strict loopback host (`127.0.0.1`, `::1`, or `localhost`).
fn is_loopback_url_host(parsed: &Url) -> bool {
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => v4 == std::net::Ipv4Addr::LOCALHOST,
        Some(url::Host::Ipv6(v6)) => v6 == std::net::Ipv6Addr::LOCALHOST,
        Some(url::Host::Domain(dom)) => dom.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Parses and validates an outbound internal target URL (`relay` admin or `ns1` revoke).
/// Refuses plaintext `http://` by default; even when `allow_insecure_http == true`,
/// plaintext `http://` is restricted strictly to loopback hosts (`127.0.0.1`, `::1`, `localhost`)
/// (`#4322 #12`, `#4324`).
pub fn validate_target_url(raw_url: &str, allow_insecure_http: bool, label: &str) -> Result<Url> {
    let parsed = Url::parse(raw_url)
        .map_err(|err| RegistryError::Sync(format!("invalid {label} {raw_url:?}: {err}")))?;
    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !allow_insecure_http {
                return Err(RegistryError::Tls(format!(
                    "refusing plaintext http:// {label} {raw_url:?}: configure https:// with pinned mTLS or pass --allow-insecure-http explicitly"
                )));
            }
            if !is_loopback_url_host(&parsed) {
                return Err(RegistryError::Tls(format!(
                    "refusing non-loopback plaintext http:// {label} {raw_url:?}: --allow-insecure-http is restricted strictly to loopback hosts (127.0.0.1, ::1, localhost)"
                )));
            }
        }
        other => {
            return Err(RegistryError::Sync(format!(
                "unsupported URL scheme {other:?} in {label} {raw_url:?}"
            )));
        }
    }
    if parsed.host_str().is_none() {
        return Err(RegistryError::Sync(format!(
            "missing host in {label} {raw_url:?}"
        )));
    }
    if parsed.port_or_known_default().is_none() {
        return Err(RegistryError::Sync(format!(
            "missing port in {label} {raw_url:?}"
        )));
    }
    Ok(parsed)
}

struct RelayTargetState {
    config: RelayTargetConfig,
    initialized: AtomicBool,
    last_acked_seq: AtomicU64,
}

impl fmt::Debug for RelayTargetState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayTargetState")
            .field("relay_url", &self.config.relay_url)
            .field("initialized", &self.initialized.load(Ordering::Relaxed))
            .field("last_acked_seq", &self.last_acked_seq.load(Ordering::Relaxed))
            .finish()
    }
}

/// Coordinates sequenced ACL pushes to `hogman-relay` instances and live
/// `POST /v1/revoke-host` calls to `ns1`.
pub struct RelaySyncService {
    store: Arc<RegistryStore>,
    relays: Vec<Arc<RelayTargetState>>,
    ns1: Option<Ns1TargetConfig>,
    sync_timeout: Duration,
}

impl fmt::Debug for RelaySyncService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySyncService")
            .field("relay_count", &self.relays.len())
            .field("ns1_configured", &self.ns1.is_some())
            .field("sync_timeout", &self.sync_timeout)
            .finish()
    }
}

impl RelaySyncService {
    /// Creates a new [`RelaySyncService`] with default 500 ms synchronous push timeout.
    pub fn new(
        store: Arc<RegistryStore>,
        relays: Vec<RelayTargetConfig>,
        ns1: Option<Ns1TargetConfig>,
    ) -> Self {
        Self::with_timeout(store, relays, ns1, DEFAULT_SYNC_PUSH_TIMEOUT)
    }

    /// Creates a [`RelaySyncService`] with a custom synchronous push timeout.
    pub fn with_timeout(
        store: Arc<RegistryStore>,
        relays: Vec<RelayTargetConfig>,
        ns1: Option<Ns1TargetConfig>,
        sync_timeout: Duration,
    ) -> Self {
        let targets = relays
            .into_iter()
            .map(|config| {
                Arc::new(RelayTargetState {
                    config,
                    initialized: AtomicBool::new(false),
                    last_acked_seq: AtomicU64::new(0),
                })
            })
            .collect();
        Self {
            store,
            relays: targets,
            ns1,
            sync_timeout,
        }
    }

    /// Returns the number of configured relay targets.
    pub fn relay_count(&self) -> usize {
        self.relays.len()
    }

    /// Pushes a sequenced [`RelayAclDelta`] synchronously to all configured relays
    /// within `sync_timeout` (~500 ms). Automatically recovers from `409 resync_required`
    /// with a full `Snapshot`, and spawns bounded background retries on transient failures.
    pub async fn push_delta(&self, delta: &RelayAclDelta) {
        if self.relays.is_empty() {
            return;
        }
        let mut futs = Vec::with_capacity(self.relays.len());
        for target in &self.relays {
            let t = target.clone();
            let store = self.store.clone();
            let timeout = self.sync_timeout;
            let d = delta.clone();
            futs.push(async move {
                if let Err(err) = push_delta_to_target(&store, &t, &d, timeout).await {
                    warn!(
                        relay = %t.config.relay_url,
                        seq = d.seq,
                        %err,
                        "synchronous relay ACL push failed/timed out; scheduling async retry"
                    );
                    spawn_retry_snapshot(store, t);
                }
            });
        }
        futures_util::future::join_all(futs).await;
    }

    /// Pushes a complete authoritative `Snapshot` to all configured relays (used on
    /// startup bootstrap and periodic 60 s reconciliation).
    pub async fn push_full_snapshot_all(&self) -> Result<()> {
        if self.relays.is_empty() {
            return Ok(());
        }
        let (seq, peers) = self.store.export_full_snapshot_or_seq()?;
        let mut first_err: Option<RegistryError> = None;
        for target in &self.relays {
            if let Err(err) = push_snapshot_to_target(target, seq, &peers, Duration::from_secs(5)).await {
                warn!(relay = %target.config.relay_url, seq, %err, "relay ACL snapshot push failed");
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    /// Fires live `POST /v1/revoke-host` notices to `ns1` with short synchronous deadline
    /// plus bounded background retry on transient failure.
    pub async fn fire_ns1_revokes(&self, notices: Vec<Ns1RevokeNotice>) {
        let Some(ns1) = self.ns1.clone() else {
            return;
        };
        for notice in notices {
            if let Err(err) = send_ns1_revoke(&ns1, &notice).await {
                warn!(
                    group_prefix = %short_prefix(&notice.group_id),
                    %err,
                    "synchronous ns1 revoke-host push failed; scheduling async retry"
                );
                let ns1_retry = ns1.clone();
                tokio::spawn(async move {
                    let mut delay = Duration::from_millis(250);
                    for attempt in 1..=5 {
                        tokio::time::sleep(delay).await;
                        match send_ns1_revoke(&ns1_retry, &notice).await {
                            Ok(()) => {
                                debug!(attempt, "ns1 revoke-host async retry succeeded");
                                return;
                            }
                            Err(retry_err) => {
                                warn!(attempt, %retry_err, "ns1 revoke-host retry failed");
                                delay = (delay * 2).min(Duration::from_secs(5));
                            }
                        }
                    }
                });
            }
        }
    }
}

trait StoreSnapshotHelper {
    fn export_full_snapshot_or_seq(&self) -> Result<(u64, Vec<PeerRelayState>)>;
}

impl StoreSnapshotHelper for RegistryStore {
    fn export_full_snapshot_or_seq(&self) -> Result<(u64, Vec<PeerRelayState>)> {
        self.export_full_relay_snapshot()
    }
}

fn filter_snapshot_for_target(
    relay_url: &str,
    seq: u64,
    all_peers: &[PeerRelayState],
) -> RelayAclUpdate {
    let entries = all_peers
        .iter()
        .filter(|p| p.plan_tier.is_paid() || p.pinned_relay_url == relay_url)
        .map(RelayAclEntry::from_peer_state)
        .collect();
    RelayAclUpdate::Snapshot { seq, entries }
}

fn filter_delta_for_target(relay_url: &str, delta: &RelayAclDelta) -> RelayAclUpdate {
    let is_pinned_or_paid = delta.plan_tier.is_paid() || delta.pinned_relay_url == relay_url;
    if is_pinned_or_paid {
        RelayAclUpdate::Delta {
            seq: delta.seq,
            upserts: delta
                .upserts
                .iter()
                .map(RelayAclEntry::from_peer_state)
                .collect(),
            revocations_hex: delta.revocations.iter().map(hex::encode).collect(),
        }
    } else if delta.revoke_on_non_pinned_relays {
        // Paid->Free downgrade: immediately revoke this pen's peers on non-pinned relays!
        let mut revocations_hex: Vec<String> = delta
            .upserts
            .iter()
            .map(|p| hex::encode(p.peer_id))
            .collect();
        revocations_hex.extend(delta.revocations.iter().map(hex::encode));
        RelayAclUpdate::Delta {
            seq: delta.seq,
            upserts: Vec::new(),
            revocations_hex,
        }
    } else {
        // Keep sequence counter contiguous on non-pinned relays without activating Free peers.
        RelayAclUpdate::Delta {
            seq: delta.seq,
            upserts: Vec::new(),
            revocations_hex: delta.revocations.iter().map(hex::encode).collect(),
        }
    }
}

async fn push_delta_to_target(
    store: &RegistryStore,
    target: &RelayTargetState,
    delta: &RelayAclDelta,
    timeout: Duration,
) -> Result<()> {
    // First push to an uninitialized relay sends a complete Snapshot to bootstrap cleanly.
    if !target.initialized.load(Ordering::Acquire) {
        let (seq, peers) = store.export_full_relay_snapshot()?;
        return push_snapshot_to_target(target, seq, &peers, timeout).await;
    }

    let update = filter_delta_for_target(&target.config.relay_url, delta);
    let (status, body) = post_acl_update(&target.config, &update, timeout).await?;

    if status == StatusCode::CONFLICT {
        let ack: Option<RelayAclAckResponse> = serde_json::from_slice(&body).ok();
        if ack.as_ref().is_some_and(|a| a.resync_required || a.status == "resync_required") {
            debug!(
                relay = %target.config.relay_url,
                seq = delta.seq,
                "relay requested ACL resync; pushing full Snapshot"
            );
            let (seq, peers) = store.export_full_relay_snapshot()?;
            return push_snapshot_to_target(target, seq, &peers, timeout).await;
        }
    }

    if !status.is_success() {
        return Err(RegistryError::Sync(format!(
            "relay {} POST /internal/acl returned HTTP {}: {}",
            target.config.relay_url,
            status.as_u16(),
            String::from_utf8_lossy(&body)
        )));
    }

    if let Ok(ack) = serde_json::from_slice::<RelayAclAckResponse>(&body) {
        target
            .last_acked_seq
            .fetch_max(ack.applied_seq.max(delta.seq), Ordering::AcqRel);
    } else {
        target.last_acked_seq.fetch_max(delta.seq, Ordering::AcqRel);
    }
    target.initialized.store(true, Ordering::Release);
    Ok(())
}

async fn push_snapshot_to_target(
    target: &RelayTargetState,
    seq: u64,
    peers: &[PeerRelayState],
    timeout: Duration,
) -> Result<()> {
    let update = filter_snapshot_for_target(&target.config.relay_url, seq, peers);
    let (status, body) = post_acl_update(&target.config, &update, timeout).await?;
    if !status.is_success() {
        return Err(RegistryError::Sync(format!(
            "relay {} snapshot push returned HTTP {}: {}",
            target.config.relay_url,
            status.as_u16(),
            String::from_utf8_lossy(&body)
        )));
    }
    target.last_acked_seq.fetch_max(seq, Ordering::AcqRel);
    target.initialized.store(true, Ordering::Release);
    Ok(())
}

fn spawn_retry_snapshot(store: Arc<RegistryStore>, target: Arc<RelayTargetState>) {
    tokio::spawn(async move {
        let mut delay = Duration::from_millis(250);
        for attempt in 1..=5 {
            tokio::time::sleep(delay).await;
            let snapshot = match store.export_full_relay_snapshot() {
                Ok(s) => s,
                Err(err) => {
                    warn!(%err, "failed exporting relay snapshot during async retry");
                    return;
                }
            };
            match push_snapshot_to_target(&target, snapshot.0, &snapshot.1, Duration::from_secs(2))
                .await
            {
                Ok(()) => {
                    debug!(
                        relay = %target.config.relay_url,
                        attempt,
                        seq = snapshot.0,
                        "relay ACL async snapshot retry succeeded"
                    );
                    return;
                }
                Err(err) => {
                    warn!(
                        relay = %target.config.relay_url,
                        attempt,
                        %err,
                        "relay ACL async retry failed"
                    );
                    delay = (delay * 2).min(Duration::from_secs(5));
                }
            }
        }
    });
}

async fn post_acl_update(
    target: &RelayTargetConfig,
    update: &RelayAclUpdate,
    timeout: Duration,
) -> Result<(StatusCode, Bytes)> {
    target.validate()?;
    let url = format!("{}/internal/acl", target.admin_base_url.trim_end_matches('/'));
    let payload = serde_json::to_vec(update)
        .map_err(|err| RegistryError::Sync(format!("serialize ACL update: {err}")))?;
    post_json_http1_with_policy(
        &url,
        Bytes::from(payload),
        target.bearer_token.as_deref(),
        target.tls_config.as_ref(),
        timeout,
        target.allow_insecure_http,
    )
    .await
}

async fn send_ns1_revoke(target: &Ns1TargetConfig, notice: &Ns1RevokeNotice) -> Result<()> {
    target.validate()?;
    let url = format!("{}/v1/revoke-host", target.base_url.trim_end_matches('/'));
    let payload = serde_json::to_vec(notice)
        .map_err(|err| RegistryError::Sync(format!("serialize ns1 revoke-host: {err}")))?;
    let (status, body) = post_json_http1_with_policy(
        &url,
        Bytes::from(payload),
        None,
        target.tls_config.as_ref(),
        target.timeout,
        target.allow_insecure_http,
    )
    .await?;
    if !status.is_success() {
        return Err(RegistryError::Sync(format!(
            "ns1 POST /v1/revoke-host returned HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&body)
        )));
    }
    Ok(())
}

/// Sends a single HTTP/1.1 JSON `POST` over TLS 1.3 mTLS (`https://`) using `hyper` +
/// `tokio-rustls` (`aws-lc-rs`, zero `ring`). Refuses plaintext `http://` by default (`#4322 #12`).
pub async fn post_json_http1(
    raw_url: &str,
    body: Bytes,
    bearer_token: Option<&str>,
    tls_config: Option<&Arc<rustls::ClientConfig>>,
    timeout: Duration,
) -> Result<(StatusCode, Bytes)> {
    post_json_http1_with_policy(raw_url, body, bearer_token, tls_config, timeout, false).await
}

/// Sends a single HTTP/1.1 JSON `POST` over TLS 1.3 mTLS (`https://`) or, ONLY when
/// `allow_insecure_http == true`, plain TCP (`http://`).
pub async fn post_json_http1_with_policy(
    raw_url: &str,
    body: Bytes,
    bearer_token: Option<&str>,
    tls_config: Option<&Arc<rustls::ClientConfig>>,
    timeout: Duration,
    allow_insecure_http: bool,
) -> Result<(StatusCode, Bytes)> {
    let parsed = validate_target_url(raw_url, allow_insecure_http, "internal target URL")?;
    let scheme = parsed.scheme();
    let host = parsed
        .host_str()
        .ok_or_else(|| RegistryError::Sync(format!("missing host in {raw_url:?}")))?
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| RegistryError::Sync(format!("missing port in {raw_url:?}")))?;
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_owned(),
    };
    let host_header = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };

    let mut req_builder = Request::builder()
        .method(Method::POST)
        .uri(&path_and_query)
        .header(header::HOST, &host_header)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONNECTION, "close");
    if let Some(tok) = bearer_token {
        req_builder = req_builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = req_builder
        .body(Full::new(body))
        .map_err(|err| RegistryError::Sync(format!("build HTTP request: {err}")))?;

    let fut = async move {
        let tcp = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|err| RegistryError::Sync(format!("connect {host}:{port}: {err}")))?;

        let resp = if scheme == "https" {
            let tls_cfg = tls_config.ok_or_else(|| {
                RegistryError::Tls(format!(
                    "https target {raw_url:?} requires pinned TLS 1.3 client config"
                ))
            })?;
            let server_name = ServerName::try_from(host.clone()).map_err(|err| {
                RegistryError::Tls(format!("invalid TLS server name {host:?}: {err}"))
            })?;
            let connector = TlsConnector::from(tls_cfg.clone());
            let tls_stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(|err| RegistryError::Tls(format!("TLS handshake failed: {err}")))?;
            let (mut sender, conn) = http1::handshake(TokioIo::new(tls_stream))
                .await
                .map_err(|err| RegistryError::Sync(format!("HTTP/1.1 handshake: {err}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|err| RegistryError::Sync(format!("HTTP send: {err}")))?
        } else {
            let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|err| RegistryError::Sync(format!("HTTP/1.1 handshake: {err}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|err| RegistryError::Sync(format!("HTTP send: {err}")))?
        };

        let status = resp.status();
        let bytes = Limited::new(resp.into_body(), MAX_INTERNAL_CLIENT_RESP_BYTES)
            .collect()
            .await
            .map_err(|err| RegistryError::Sync(format!("read HTTP response body: {err}")))?
            .to_bytes();
        Ok::<_, RegistryError>((status, bytes))
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| RegistryError::Sync(format!("request to {raw_url} timed out after {timeout:?}")))?
}

/// Custom `rustls` server certificate verifier enforcing BOTH internal CA WebPKI chain
/// verification AND exact constant-time SHA-256 leaf certificate pinning.
struct PinnedServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pinned_sha256: Vec<[u8; 32]>,
}

impl fmt::Debug for PinnedServerCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedServerCertVerifier")
            .field("pin_count", &self.pinned_sha256.len())
            .finish()
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let got = sha256_bytes(end_entity.as_ref());
        let mut matched = 0u8;
        for pin in &self.pinned_sha256 {
            matched |= got.ct_eq(pin).unwrap_u8();
        }
        if matched != 1 {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "server leaf certificate SHA-256 pin mismatch",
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
}

/// Builds a strict **TLS 1.3 only** pinned mTLS `rustls::ClientConfig` (`aws-lc-rs`,
/// zero `ring`) verifying both the internal CA chain and exact server leaf SHA-256 pin(s).
pub fn build_pinned_mtls_client_config(
    client_certs: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
    ca_certs: Vec<CertificateDer<'static>>,
    server_pins_sha256: Vec<[u8; 32]>,
) -> Result<Arc<rustls::ClientConfig>> {
    ensure_crypto_provider();
    if server_pins_sha256.is_empty() {
        return Err(RegistryError::Tls(
            "pinned mTLS client requires at least one server SHA-256 pin".to_owned(),
        ));
    }
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(ca_certs);
    if added == 0 {
        return Err(RegistryError::Tls(
            "no valid CA certificates provided for pinned mTLS client".to_owned(),
        ));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|err| RegistryError::Tls(format!("build WebPKI server verifier: {err}")))?;
    let verifier = Arc::new(PinnedServerCertVerifier {
        inner: webpki,
        pinned_sha256: server_pins_sha256,
    });

    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| RegistryError::Tls(format!("set TLS 1.3 client versions: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|err| RegistryError::Tls(format!("configure mTLS client cert/key: {err}")))?;
    Ok(Arc::new(cfg))
}

fn short_prefix(s: &str) -> &str {
    if s.len() >= 12 { &s[..12] } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refuses_plaintext_http_by_default_and_allows_loopback_only_opt_in() {
        assert!(validate_target_url("http://127.0.0.1:9090", false, "relay").is_err());
        assert!(validate_target_url("http://127.0.0.1:9090", true, "relay").is_ok());
        assert!(validate_target_url("http://[::1]:9090", true, "relay").is_ok());
        assert!(validate_target_url("http://localhost:9090", true, "relay").is_ok());
        assert!(validate_target_url("https://127.0.0.1:9443", false, "relay").is_ok());
        assert!(validate_target_url("https://relay.example:9443", false, "relay").is_ok());
        assert!(validate_target_url("ftp://127.0.0.1:21", true, "relay").is_err());

        // Non-loopback plaintext http:// MUST be rejected even when allow_insecure_http == true (#4324).
        for non_loopback in [
            "http://10.0.0.1:9090",
            "http://192.168.1.10:9090",
            "http://0.0.0.0:9090",
            "http://127.0.0.2:9090",
            "http://relay.example:9090",
            "http://localhost.evil.example:9090",
            "http://[::ffff:127.0.0.1]:9090",
        ] {
            assert!(
                validate_target_url(non_loopback, true, "relay").is_err(),
                "non-loopback plaintext URL {non_loopback} must be rejected even with allow_insecure_http"
            );
        }

        let relay_http_default = RelayTargetConfig {
            relay_url: "https://relay-1.example".to_owned(),
            admin_base_url: "http://127.0.0.1:9090".to_owned(),
            bearer_token: None,
            tls_config: None,
            allow_insecure_http: false,
        };
        assert!(relay_http_default.validate().is_err());

        let relay_http_opt_in = RelayTargetConfig {
            allow_insecure_http: true,
            ..relay_http_default
        };
        assert!(relay_http_opt_in.validate().is_ok());

        let ns1_http_default = Ns1TargetConfig {
            base_url: "http://127.0.0.1:9091".to_owned(),
            tls_config: None,
            timeout: Duration::from_secs(1),
            allow_insecure_http: false,
        };
        assert!(ns1_http_default.validate().is_err());

        let ns1_http_opt_in = Ns1TargetConfig {
            allow_insecure_http: true,
            ..ns1_http_default
        };
        assert!(ns1_http_opt_in.validate().is_ok());

        // post_json_http1 refuses plaintext http:// before attempting any network I/O.
        let err = post_json_http1(
            "http://127.0.0.1:1/internal/acl",
            Bytes::from_static(b"{}"),
            None,
            None,
            Duration::from_millis(50),
        )
        .await
        .expect_err("post_json_http1 must refuse plaintext http:// by default");
        assert!(
            err.to_string().contains("allow-insecure-http"),
            "unexpected error: {err}"
        );
    }
}
