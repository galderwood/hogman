//! Lazy per-active-pen `iroh::Endpoint` manager, authoritative relay-URL sync,
//! revocation watcher, and preflight `/ping` diagnostics.
//!
//! Contracts implemented (V2 Blueprint Section 4.2.1):
//! - Builds `iroh::Endpoint` with `presets::Minimal`, `.clear_address_lookup()`,
//!   `RelayMode::Custom(allowed_relays)` (zero public `n0` leakage),
//!   `.min_relay_protocol_version(RelayProtocolVersion::V3)`,
//!   `.ca_tls_config(CaTlsConfig::system().with_extra_roots(extra_roots))`
//!   (explicitly loading `SSL_CERT_FILE` on desktop/server; compiling cleanly on iOS/Android),
//!   and `.net_report_config(https_probes: true, captive_portal_check: false)`.
//! - Authoritative `allowed_relay_urls` reconciliation (`sync_allowed_relays` via
//!   `insert_relay` / `remove_relay`) so Free pens only ever probe their pinned relay.
//! - Revocation monitor watching `endpoint.home_relay_status()` for `auth_denied_reason()`
//!   and invoking a verification callback before shutting down revoked pen endpoints cleanly.
//! - Preflight `/ping` diagnostic helper surfacing `407`, `UnknownIssuer`, and proxy
//!   failures clearly while never exposing raw `proxy_url` credentials.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use futures_util::StreamExt;
use http::{Method, Request, StatusCode, header};
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::{
    Endpoint, NetReportConfig, RelayConfig, RelayMap, RelayMode, RelayProtocolVersion, RelayUrl,
    SecretKey, Watcher,
};
use iroh_relay::RelayQuicConfig;
use iroh_relay::tls::CaTlsConfig;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::AbortHandle;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use url::Url;

use crate::game::connect_game_direct_only;
use crate::proxy::basic_proxy_auth_header_from_url;
use crate::transport::{
    BoxFuture, HomeRelayInfo, IrohPeerConnection, PeerEndpointAddr, PeerId, PenId, PenTransport,
    endpoint_id_to_peer_id,
};
use crate::{ALPN_GAME, ALPN_WEB, NetError, PreflightError, Result, ensure_crypto_provider, redact_url};

/// How CA trust roots are sourced for external TLS connections (relay HTTPS/WSS & QAD).
#[derive(Debug, Clone)]
pub enum CaRootMode {
    /// OS certificate store (`rustls-platform-verifier`) plus extra PEM/DER roots.
    /// When `load_ssl_cert_file` is `true` on desktop/server, also loads `SSL_CERT_FILE`.
    System {
        extra_roots: Vec<CertificateDer<'static>>,
        load_ssl_cert_file: bool,
    },
    /// Compiled-in Mozilla roots (`webpki-roots`) plus extra roots.
    Embedded {
        extra_roots: Vec<CertificateDer<'static>>,
    },
    /// Trust ONLY the explicitly supplied root certificates (strict pinning / tests).
    CustomRootsOnly(Vec<CertificateDer<'static>>),
}

impl Default for CaRootMode {
    fn default() -> Self {
        Self::System {
            extra_roots: Vec::new(),
            load_ssl_cert_file: true,
        }
    }
}

/// Loads all PEM-encoded X.509 certificates from a file path.
pub fn load_pem_certs_from_file(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).map_err(|err| {
        NetError::Tls(format!(
            "failed to open CA bundle '{}': {err}",
            path.display()
        ))
    })?;
    let mut reader = BufReader::new(file);
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut reader) {
        let cert = item.map_err(|err| {
            NetError::Tls(format!(
                "failed to parse PEM certificate in '{}': {err}",
                path.display()
            ))
        })?;
        certs.push(cert);
    }
    Ok(certs)
}

/// Loads extra CA root certificates from `SSL_CERT_FILE` on desktop/server platforms.
///
/// On iOS and Android, returns an empty list so platform OS stores remain authoritative
/// and mobile cross-compiles stay clean.
pub fn load_ssl_cert_file_roots() -> Result<Vec<CertificateDer<'static>>> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let Some(path) = std::env::var_os("SSL_CERT_FILE") else {
            return Ok(Vec::new());
        };
        if path.is_empty() {
            return Ok(Vec::new());
        }
        load_pem_certs_from_file(Path::new(&path))
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        Ok(Vec::new())
    }
}

/// Builds an `iroh_relay::tls::CaTlsConfig` honoring [`CaRootMode`] and `SSL_CERT_FILE`.
pub fn build_ca_tls_config(mode: &CaRootMode) -> Result<CaTlsConfig> {
    match mode {
        CaRootMode::System {
            extra_roots,
            load_ssl_cert_file,
        } => {
            let mut roots = extra_roots.clone();
            if *load_ssl_cert_file {
                roots.extend(load_ssl_cert_file_roots()?);
            }
            Ok(CaTlsConfig::system().with_extra_roots(roots))
        }
        CaRootMode::Embedded { extra_roots } => {
            Ok(CaTlsConfig::embedded().with_extra_roots(extra_roots.clone()))
        }
        CaRootMode::CustomRootsOnly(roots) => Ok(CaTlsConfig::custom_roots(roots.clone())),
    }
}

/// Action returned by [`RevocationVerifier`] when a home relay denies authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationAction {
    /// Layer-0 DAG revocation confirmed: immediately shut down the pen endpoint.
    ShutdownEndpoint,
    /// Transient / unconfirmed / non-revocation denial: keep the endpoint running.
    KeepRunning,
}

/// Callback invoked by the revocation monitor when `home_relay_status().auth_denied_reason()`
/// reports a relay authentication denial.
pub trait RevocationVerifier: fmt::Debug + Send + Sync + 'static {
    fn verify_revocation(
        &self,
        pen_id: PenId,
        relay_url: Url,
        reason: String,
    ) -> BoxFuture<'_, RevocationAction>;
}

/// Configuration for lazily spinning up one per-pen `iroh::Endpoint`.
#[derive(Clone)]
pub struct PenEndpointConfig {
    pub pen_id: PenId,
    /// 32-byte per-pen HKDF transport secret key (never exposed in `Debug`).
    pub secret_key_bytes: [u8; 32],
    /// Authoritative list of allowed relay URLs (never falls back to public `n0` relays).
    pub allowed_relay_urls: Vec<Url>,
    /// Allow binding with zero relays (only for direct-only local LAN/unit tests).
    pub allow_relay_disabled: bool,
    /// Allow plaintext `http://` relay URLs (defaults to `false`; set `true` only in local tests).
    pub allow_insecure_http: bool,
    /// ALPN protocols accepted by this endpoint (defaults to `[ALPN_WEB, ALPN_GAME]`).
    pub alpns: Vec<Vec<u8>>,
    /// Explicit loopback proxy URL (`http://hogman:<hex64>@127.0.0.1:<ephemeral>`).
    /// Never populated from environment variables.
    pub proxy_url: Option<Url>,
    /// CA trust configuration for external TLS connections.
    pub ca_mode: CaRootMode,
    /// Enable HTTPS `/ping` net_report probes (`captive_portal_check` is always `false`).
    pub https_probes: bool,
    /// Optional QAD UDP port override (`Some(7842)` by default; `None` disables QAD).
    pub relay_quic_port: Option<u16>,
    /// Optional explicit IP socket bind addresses (empty uses default IPv4/IPv6).
    pub bind_addrs: Vec<SocketAddr>,
    /// Whether UPnP/PCP/NAT-PMP portmapping is enabled (defaults to `false`).
    pub enable_portmapper: bool,
    /// Optional callback invoked when the home relay reports `auth_denied_reason()`.
    pub revocation_verifier: Option<Arc<dyn RevocationVerifier>>,
}

impl fmt::Debug for PenEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_proxy = self.proxy_url.as_ref().map(redact_url);
        f.debug_struct("PenEndpointConfig")
            .field("pen_id", &self.pen_id)
            .field("secret_key_bytes", &"<redacted>")
            .field("allowed_relay_urls", &self.allowed_relay_urls)
            .field("allow_relay_disabled", &self.allow_relay_disabled)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("alpns_count", &self.alpns.len())
            .field("proxy_url", &redacted_proxy)
            .field("ca_mode", &self.ca_mode)
            .field("https_probes", &self.https_probes)
            .field("relay_quic_port", &self.relay_quic_port)
            .field("bind_addrs", &self.bind_addrs)
            .field("enable_portmapper", &self.enable_portmapper)
            .finish()
    }
}

impl PenEndpointConfig {
    /// Creates a hardened V2.0 pen endpoint config with `ALPN_WEB` + `ALPN_GAME`,
    /// `https_probes = true`, `captive_portal_check = false`, and V3 relay pinning.
    pub fn new(pen_id: PenId, secret_key_bytes: [u8; 32], allowed_relay_urls: Vec<Url>) -> Self {
        Self {
            pen_id,
            secret_key_bytes,
            allowed_relay_urls,
            allow_relay_disabled: false,
            allow_insecure_http: false,
            alpns: vec![ALPN_WEB.to_vec(), ALPN_GAME.to_vec()],
            proxy_url: None,
            ca_mode: CaRootMode::default(),
            https_probes: true,
            relay_quic_port: Some(7842),
            bind_addrs: Vec::new(),
            enable_portmapper: false,
            revocation_verifier: None,
        }
    }
}

fn validate_relay_url(url: &Url, allow_insecure_http: bool) -> Result<RelayUrl> {
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            return Err(NetError::RelayPolicy(
                "plaintext http:// relay URL refused (enable allow_insecure_http explicitly for local tests)"
                    .to_string(),
            ));
        }
        other => {
            return Err(NetError::RelayPolicy(format!(
                "relay URL scheme '{other}' not permitted (expected https)"
            )));
        }
    }
    if url.host_str().is_none() {
        return Err(NetError::RelayPolicy("relay URL missing host".to_string()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(NetError::RelayPolicy(
            "relay URL must not embed credentials".to_string(),
        ));
    }
    Ok(RelayUrl::from(url.clone()))
}

fn build_relay_config(url: RelayUrl, quic_port: Option<u16>) -> RelayConfig {
    RelayConfig::new(url, quic_port.map(RelayQuicConfig::new))
}

/// Active per-pen `iroh::Endpoint` with authoritative relay sync and revocation monitor.
pub struct ManagedPenEndpoint {
    pen_id: PenId,
    endpoint: Endpoint,
    allowed_relays: Arc<RwLock<BTreeSet<RelayUrl>>>,
    allow_insecure_http: bool,
    relay_quic_port: Option<u16>,
    revoked: Arc<AtomicBool>,
    revocation_reason: Arc<RwLock<Option<String>>>,
    monitor_cancel: CancellationToken,
    monitor_abort: Option<AbortHandle>,
}

impl fmt::Debug for ManagedPenEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedPenEndpoint")
            .field("pen_id", &self.pen_id)
            .field("peer_id", &self.endpoint.id().fmt_short().to_string())
            .field("allowed_relays_count", &self.allowed_relay_urls().len())
            .field("revoked", &self.is_revoked())
            .field("closed", &self.endpoint.is_closed())
            .finish()
    }
}

impl Drop for ManagedPenEndpoint {
    fn drop(&mut self) {
        self.monitor_cancel.cancel();
        if let Some(abort) = self.monitor_abort.take() {
            abort.abort();
        }
    }
}

impl ManagedPenEndpoint {
    /// Binds a standalone per-pen `iroh::Endpoint` enforcing all Section 4.2.1 contracts.
    pub async fn bind(config: PenEndpointConfig) -> Result<Arc<Self>> {
        Self::bind_internal(config, None).await
    }

    async fn bind_internal(
        config: PenEndpointConfig,
        on_revoked_remove: Option<Arc<dyn Fn(PenId) + Send + Sync>>,
    ) -> Result<Arc<Self>> {
        ensure_crypto_provider();

        let mut relay_set = BTreeSet::new();
        for url in &config.allowed_relay_urls {
            relay_set.insert(validate_relay_url(url, config.allow_insecure_http)?);
        }
        if relay_set.is_empty() && !config.allow_relay_disabled {
            return Err(NetError::RelayPolicy(
                "at least one allowed relay URL is required (zero public n0 fallback)".to_string(),
            ));
        }

        let relay_mode = if relay_set.is_empty() {
            RelayMode::Disabled
        } else {
            let map = RelayMap::from_iter(
                relay_set
                    .iter()
                    .cloned()
                    .map(|u| build_relay_config(u, config.relay_quic_port)),
            );
            RelayMode::Custom(map)
        };

        let ca_tls = build_ca_tls_config(&config.ca_mode)?;

        let mut net_report = NetReportConfig::default();
        net_report.https_probes = config.https_probes;
        net_report.captive_portal_check = false;

        let portmapper = if config.enable_portmapper {
            PortmapperConfig::default()
        } else {
            PortmapperConfig::Disabled
        };

        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&config.secret_key_bytes))
            .clear_address_lookup()
            .relay_mode(relay_mode)
            .min_relay_protocol_version(RelayProtocolVersion::V3)
            .ca_tls_config(ca_tls)
            .net_report_config(net_report)
            .portmapper_config(portmapper)
            .alpns(config.alpns);

        if let Some(proxy_url) = config.proxy_url {
            builder = builder.proxy_url(proxy_url);
        }

        if !config.bind_addrs.is_empty() {
            builder = builder.clear_ip_transports();
            for addr in config.bind_addrs {
                builder = builder
                    .bind_addr(addr)
                    .map_err(|err| NetError::Endpoint(format!("invalid bind addr {addr}: {err}")))?;
            }
        }

        let endpoint = builder
            .bind()
            .await
            .map_err(|err| NetError::Endpoint(format!("iroh endpoint bind failed: {err}")))?;

        let allowed_relays = Arc::new(RwLock::new(relay_set));
        let revoked = Arc::new(AtomicBool::new(false));
        let revocation_reason = Arc::new(RwLock::new(None));
        let monitor_cancel = CancellationToken::new();

        let monitor_abort = spawn_revocation_monitor(
            config.pen_id,
            endpoint.clone(),
            config.revocation_verifier,
            revoked.clone(),
            revocation_reason.clone(),
            on_revoked_remove,
            monitor_cancel.clone(),
        );

        Ok(Arc::new(Self {
            pen_id: config.pen_id,
            endpoint,
            allowed_relays,
            allow_insecure_http: config.allow_insecure_http,
            relay_quic_port: config.relay_quic_port,
            revoked,
            revocation_reason,
            monitor_cancel,
            monitor_abort: Some(monitor_abort),
        }))
    }

    /// Returns this pen's opaque 32-byte `GroupID`.
    pub fn pen_id(&self) -> PenId {
        self.pen_id
    }

    /// Borrows the underlying `iroh::Endpoint` for `hogman-net` callers that need direct
    /// access to advanced APIs (prefer [`PenTransport`] in higher crates).
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Returns `true` if the revocation monitor confirmed revocation and closed this endpoint.
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// Returns the relay denial reason if revoked.
    pub fn revocation_reason(&self) -> Option<String> {
        self.revocation_reason.read().expect("poisoned").clone()
    }

    /// Returns the current authoritative set of allowed relay URLs.
    pub fn allowed_relay_urls(&self) -> Vec<Url> {
        self.allowed_relays
            .read()
            .expect("poisoned")
            .iter()
            .cloned()
            .map(Url::from)
            .collect()
    }

    /// Authoritatively reconciles the endpoint's live `RelayMap` to match `allowed_urls`
    /// exactly, inserting new relays and removing any relay no longer permitted.
    pub async fn sync_allowed_relays(&self, allowed_urls: Vec<Url>) -> Result<()> {
        if self.endpoint.is_closed() {
            return Err(NetError::Closed);
        }
        let mut desired = BTreeSet::new();
        for url in allowed_urls {
            desired.insert(validate_relay_url(&url, self.allow_insecure_http)?);
        }
        if desired.is_empty() {
            return Err(NetError::RelayPolicy(
                "cannot reconcile allowed_relay_urls to an empty set".to_string(),
            ));
        }

        let current: BTreeSet<RelayUrl> = self.allowed_relays.read().expect("poisoned").clone();

        let to_insert: Vec<RelayUrl> = desired.difference(&current).cloned().collect();
        let to_remove: Vec<RelayUrl> = current.difference(&desired).cloned().collect();

        // Insert new relays before removing old ones so connectivity transitions smoothly.
        for url in to_insert {
            let cfg = Arc::new(build_relay_config(url.clone(), self.relay_quic_port));
            self.endpoint.insert_relay(url, cfg).await;
        }
        for stale in to_remove {
            self.endpoint.remove_relay(&stale).await;
        }

        *self.allowed_relays.write().expect("poisoned") = desired;
        Ok(())
    }

    /// Waits until at least one configured home relay completes handshake, bounded by `timeout`.
    pub async fn wait_online(&self, timeout: Duration) -> Result<()> {
        tokio::time::timeout(timeout, self.endpoint.online())
            .await
            .map_err(|_| NetError::Endpoint("timed out waiting for home relay".to_string()))
    }

    /// Shuts down the revocation monitor and closes the underlying `iroh::Endpoint`.
    pub async fn shutdown(&self) {
        self.monitor_cancel.cancel();
        self.endpoint.close().await;
    }
}

impl PenTransport for ManagedPenEndpoint {
    type Conn = IrohPeerConnection;

    fn local_peer_id(&self) -> PeerId {
        endpoint_id_to_peer_id(self.endpoint.id())
    }

    fn local_addr(&self) -> PeerEndpointAddr {
        PeerEndpointAddr::from(self.endpoint.addr())
    }

    fn home_relays(&self) -> Vec<HomeRelayInfo> {
        self.endpoint
            .home_relay_status()
            .get()
            .into_iter()
            .map(|status| HomeRelayInfo {
                url: Url::from(status.url().clone()),
                connected: status.is_connected(),
                auth_denied_reason: status.auth_denied_reason().map(ToOwned::to_owned),
                protocol_incompatible: status.is_protocol_incompatible(),
                last_error: status.last_error().map(|e| e.to_string()),
            })
            .collect()
    }

    fn connect(&self, addr: PeerEndpointAddr, alpn: &[u8]) -> BoxFuture<'_, Result<Self::Conn>> {
        let alpn = alpn.to_vec();
        Box::pin(async move {
            let target = addr.to_iroh_addr()?;
            let conn = self
                .endpoint
                .connect(target, &alpn)
                .await
                .map_err(|err| NetError::Connection(format!("connect failed: {err}")))?;
            Ok(IrohPeerConnection::new(conn))
        })
    }

    fn connect_game(&self, addr: PeerEndpointAddr) -> BoxFuture<'_, Result<Self::Conn>> {
        Box::pin(async move {
            let target = addr.to_iroh_addr()?;
            let conn = connect_game_direct_only(&self.endpoint, target).await?;
            Ok(IrohPeerConnection::new(conn))
        })
    }

    fn accept(&self) -> BoxFuture<'_, Option<Result<Self::Conn>>> {
        Box::pin(async move {
            let incoming = self.endpoint.accept().await?;
            let res = incoming
                .await
                .map(IrohPeerConnection::new)
                .map_err(|err| NetError::Connection(format!("accept failed: {err}")));
            Some(res)
        })
    }

    fn sync_allowed_relays(&self, allowed_relay_urls: Vec<Url>) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { ManagedPenEndpoint::sync_allowed_relays(self, allowed_relay_urls).await })
    }

    fn network_change(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.endpoint.network_change().await;
        })
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.shutdown().await;
        })
    }
}

/// Resolves what to do when a home relay reports `Access::Deny` (`#4322 #2`).
///
/// Only an explicit Layer-0 DAG [`RevocationVerifier`] returning
/// [`RevocationAction::ShutdownEndpoint`] may tear down the endpoint. When no verifier is
/// configured (`None`), this ALWAYS returns [`RevocationAction::KeepRunning`] so a relay
/// cannot act as a cloud kill-switch against live pens.
async fn resolve_revocation_action(
    verifier: Option<&dyn RevocationVerifier>,
    pen_id: PenId,
    relay_url: Url,
    reason: String,
) -> RevocationAction {
    match verifier {
        Some(cb) => cb.verify_revocation(pen_id, relay_url, reason).await,
        None => {
            warn!(
                relay = %relay_url,
                reason = %reason,
                "home relay denied authentication with no Layer-0 RevocationVerifier configured; keeping endpoint running"
            );
            RevocationAction::KeepRunning
        }
    }
}

fn spawn_revocation_monitor(
    pen_id: PenId,
    endpoint: Endpoint,
    verifier: Option<Arc<dyn RevocationVerifier>>,
    revoked: Arc<AtomicBool>,
    revocation_reason: Arc<RwLock<Option<String>>>,
    on_revoked_remove: Option<Arc<dyn Fn(PenId) + Send + Sync>>,
    cancel: CancellationToken,
) -> AbortHandle {
    let handle = tokio::spawn(async move {
        let mut status_stream = endpoint.home_relay_status().stream();
        let closed = endpoint.closed();
        tokio::pin!(closed);

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = &mut closed => break,
                maybe_statuses = status_stream.next() => {
                    let Some(statuses) = maybe_statuses else {
                        break;
                    };
                    for status in statuses {
                        if status.is_protocol_incompatible() {
                            warn!(
                                relay = %status.url(),
                                "home relay does not support mandatory V3 relay protocol"
                            );
                        }
                        if let Some(reason) = status.auth_denied_reason() {
                            let reason_owned = reason.to_owned();
                            let relay_url = Url::from(status.url().clone());
                            info!(
                                relay = %relay_url,
                                reason = %reason_owned,
                                "home relay denied authentication; verifying revocation"
                            );
                            let action = resolve_revocation_action(
                                verifier.as_deref(),
                                pen_id,
                                relay_url,
                                reason_owned.clone(),
                            )
                            .await;
                            if action == RevocationAction::ShutdownEndpoint {
                                *revocation_reason.write().expect("poisoned") = Some(reason_owned);
                                revoked.store(true, Ordering::Release);
                                if let Some(remove_cb) = &on_revoked_remove {
                                    remove_cb(pen_id);
                                }
                                endpoint.close().await;
                                return;
                            }
                        }
                    }
                }
            }
        }
    });
    handle.abort_handle()
}

/// Lazy per-active-pen `iroh::Endpoint` manager.
///
/// Only active pens allocate sockets and memory; inactive pens hold zero runtime state.
#[derive(Default)]
pub struct PenEndpointManager {
    active: Arc<DashMap<PenId, Arc<ManagedPenEndpoint>>>,
    init_locks: DashMap<PenId, Arc<Mutex<()>>>,
}

impl fmt::Debug for PenEndpointManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PenEndpointManager")
            .field("active_count", &self.active.len())
            .finish()
    }
}

impl PenEndpointManager {
    /// Creates an empty lazy endpoint manager.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns an already-active pen endpoint or lazily binds a new one.
    ///
    /// Concurrent activation calls for the same `pen_id` are serialized so only a single
    /// `iroh::Endpoint` is ever created per pen.
    pub async fn activate_pen(&self, config: PenEndpointConfig) -> Result<Arc<ManagedPenEndpoint>> {
        let pen_id = config.pen_id;
        if let Some(existing) = self.active.get(&pen_id)
            && !existing.endpoint().is_closed()
        {
            return Ok(existing.clone());
        }

        let lock = self
            .init_locks
            .entry(pen_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        let _guard = lock.lock().await;

        if let Some(existing) = self.active.get(&pen_id)
            && !existing.endpoint().is_closed()
        {
            return Ok(existing.clone());
        }

        let active_ref = self.active.clone();
        let on_revoked: Arc<dyn Fn(PenId) + Send + Sync> = Arc::new(move |id| {
            active_ref.remove(&id);
        });

        let managed = ManagedPenEndpoint::bind_internal(config, Some(on_revoked)).await?;
        self.active.insert(pen_id, managed.clone());
        Ok(managed)
    }

    /// Looks up a currently active pen endpoint without starting one.
    pub fn get_active(&self, pen_id: &PenId) -> Option<Arc<ManagedPenEndpoint>> {
        self.active.get(pen_id).map(|e| e.clone())
    }

    /// Returns all currently active pen IDs.
    pub fn active_pen_ids(&self) -> Vec<PenId> {
        self.active.iter().map(|e| *e.key()).collect()
    }

    /// Reconciles the allowed relay URLs on an active pen endpoint.
    pub async fn sync_pen_relays(&self, pen_id: &PenId, allowed_urls: Vec<Url>) -> Result<()> {
        let Some(ep) = self.get_active(pen_id) else {
            return Err(NetError::Closed);
        };
        ep.sync_allowed_relays(allowed_urls).await
    }

    /// Deactivates and closes a single pen endpoint, releasing its sockets and memory.
    pub async fn deactivate_pen(&self, pen_id: &PenId) -> bool {
        let removed = self.active.remove(pen_id).map(|(_, ep)| ep);
        self.init_locks.remove(pen_id);
        if let Some(ep) = removed {
            ep.shutdown().await;
            true
        } else {
            false
        }
    }

    /// Notifies every active pen endpoint of a network interface transition.
    pub async fn notify_network_change_all(&self) {
        let endpoints: Vec<Arc<ManagedPenEndpoint>> =
            self.active.iter().map(|e| e.value().clone()).collect();
        for ep in endpoints {
            ep.endpoint().network_change().await;
        }
    }

    /// Gracefully closes all active pen endpoints.
    pub async fn shutdown_all(&self) {
        let ids = self.active_pen_ids();
        for id in ids {
            let _ = self.deactivate_pen(&id).await;
        }
    }
}

/// Successful preflight `/ping` diagnostic result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightReport {
    pub relay_url: Url,
    pub status: u16,
    pub latency: Duration,
    pub via_proxy: bool,
}

/// Runs a preflight `GET /ping` diagnostic against `relay_url` (directly or through
/// `proxy_url`), surfacing `407 Proxy Authentication Required`, `UnknownIssuer` TLS
/// inspection failures, and proxy tunnel failures cleanly without ever logging credentials.
pub async fn preflight_relay_ping(
    relay_url: &Url,
    proxy_url: Option<&Url>,
    ca_mode: &CaRootMode,
    timeout: Duration,
) -> std::result::Result<PreflightReport, PreflightError> {
    ensure_crypto_provider();

    let scheme = relay_url.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(PreflightError::InvalidUrl(format!(
            "unsupported relay scheme '{scheme}'"
        )));
    }
    let relay_host = relay_url
        .host_str()
        .ok_or_else(|| PreflightError::InvalidUrl("relay URL missing host".into()))?
        .to_string();
    let relay_port = relay_url
        .port_or_known_default()
        .ok_or_else(|| PreflightError::InvalidUrl("relay URL missing port".into()))?;
    let ping_url = relay_url
        .join("ping")
        .map_err(|err| PreflightError::InvalidUrl(format!("invalid /ping join: {err}")))?;

    let start = Instant::now();
    let fut = preflight_inner(
        relay_url,
        &ping_url,
        scheme == "https",
        &relay_host,
        relay_port,
        proxy_url,
        ca_mode,
    );

    let status = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| PreflightError::Timeout)??;

    if status != StatusCode::OK {
        return Err(PreflightError::UnexpectedStatus {
            relay_host,
            status: status.as_u16(),
        });
    }

    Ok(PreflightReport {
        relay_url: relay_url.clone(),
        status: status.as_u16(),
        latency: start.elapsed(),
        via_proxy: proxy_url.is_some(),
    })
}

async fn preflight_inner(
    _relay_url: &Url,
    ping_url: &Url,
    use_tls: bool,
    relay_host: &str,
    relay_port: u16,
    proxy_url: Option<&Url>,
    ca_mode: &CaRootMode,
) -> std::result::Result<StatusCode, PreflightError> {
    let tls_connector = if use_tls {
        let ca_tls = build_ca_tls_config(ca_mode)
            .map_err(|err| PreflightError::TlsHandshakeFailed {
                relay_host: relay_host.to_string(),
                detail: err.to_string(),
            })?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_cfg = ca_tls.client_config(provider).map_err(|err| {
            PreflightError::TlsHandshakeFailed {
                relay_host: relay_host.to_string(),
                detail: err.to_string(),
            }
        })?;
        Some(TlsConnector::from(Arc::new(client_cfg)))
    } else {
        None
    };

    match (proxy_url, use_tls) {
        // HTTPS through HTTP CONNECT proxy
        (Some(proxy), true) => {
            let proxy_host = proxy
                .host_str()
                .ok_or_else(|| PreflightError::InvalidUrl("proxy URL missing host".into()))?
                .to_string();
            let proxy_port = proxy.port_or_known_default().unwrap_or(80);
            let tcp = TcpStream::connect((proxy_host.as_str(), proxy_port))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: proxy_host.clone(),
                    detail: err.to_string(),
                })?;

            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: proxy_host.clone(),
                    detail: err.to_string(),
                })?;
            tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            });

            let authority = format!("{relay_host}:{relay_port}");
            let mut req_builder = Request::builder()
                .method(Method::CONNECT)
                .uri(&authority)
                .header(header::HOST, &authority);
            if let Some(auth) = basic_proxy_auth_header_from_url(proxy) {
                req_builder = req_builder.header(header::PROXY_AUTHORIZATION, auth);
            }
            let req = req_builder
                .body(Empty::<Bytes>::new())
                .map_err(|err| PreflightError::InvalidUrl(err.to_string()))?;

            let res = sender.send_request(req).await.map_err(|err| {
                PreflightError::ConnectFailed {
                    host: proxy_host.clone(),
                    detail: err.to_string(),
                }
            })?;

            if res.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                let authenticate_headers = res
                    .headers()
                    .get_all(header::PROXY_AUTHENTICATE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
                    .collect();
                return Err(PreflightError::ProxyAuthRequired {
                    proxy_host,
                    authenticate_headers,
                });
            }
            if !res.status().is_success() {
                return Err(PreflightError::ProxyConnectFailed {
                    proxy_host,
                    status: res.status().as_u16(),
                });
            }

            let upgraded = hyper::upgrade::on(res).await.map_err(|err| {
                PreflightError::ConnectFailed {
                    host: proxy_host,
                    detail: err.to_string(),
                }
            })?;
            let server_name = ServerName::try_from(relay_host.to_string()).map_err(|_| {
                PreflightError::InvalidUrl(format!("invalid TLS server name '{relay_host}'"))
            })?;
            let tls_stream = tls_connector
                .expect("tls_connector present")
                .connect(server_name, TokioIo::new(upgraded))
                .await
                .map_err(|err| classify_tls_io_error(relay_host, err))?;

            send_http1_ping(tls_stream, relay_host, ping_url.path()).await
        }
        // Plain HTTP through proxy (absolute-form GET)
        (Some(proxy), false) => {
            let proxy_host = proxy
                .host_str()
                .ok_or_else(|| PreflightError::InvalidUrl("proxy URL missing host".into()))?
                .to_string();
            let proxy_port = proxy.port_or_known_default().unwrap_or(80);
            let tcp = TcpStream::connect((proxy_host.as_str(), proxy_port))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: proxy_host.clone(),
                    detail: err.to_string(),
                })?;

            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: proxy_host.clone(),
                    detail: err.to_string(),
                })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let mut req_builder = Request::builder()
                .method(Method::GET)
                .uri(ping_url.as_str())
                .header(header::HOST, relay_host);
            if let Some(auth) = basic_proxy_auth_header_from_url(proxy) {
                req_builder = req_builder.header(header::PROXY_AUTHORIZATION, auth);
            }
            let req = req_builder
                .body(Empty::<Bytes>::new())
                .map_err(|err| PreflightError::InvalidUrl(err.to_string()))?;

            let res = sender.send_request(req).await.map_err(|err| {
                PreflightError::ConnectFailed {
                    host: proxy_host.clone(),
                    detail: err.to_string(),
                }
            })?;
            if res.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                let authenticate_headers = res
                    .headers()
                    .get_all(header::PROXY_AUTHENTICATE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
                    .collect();
                return Err(PreflightError::ProxyAuthRequired {
                    proxy_host,
                    authenticate_headers,
                });
            }
            Ok(res.status())
        }
        // Direct HTTPS
        (None, true) => {
            let tcp = TcpStream::connect((relay_host, relay_port))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: relay_host.to_string(),
                    detail: err.to_string(),
                })?;
            let server_name = ServerName::try_from(relay_host.to_string()).map_err(|_| {
                PreflightError::InvalidUrl(format!("invalid TLS server name '{relay_host}'"))
            })?;
            let tls_stream = tls_connector
                .expect("tls_connector present")
                .connect(server_name, tcp)
                .await
                .map_err(|err| classify_tls_io_error(relay_host, err))?;
            send_http1_ping(tls_stream, relay_host, ping_url.path()).await
        }
        // Direct HTTP
        (None, false) => {
            let tcp = TcpStream::connect((relay_host, relay_port))
                .await
                .map_err(|err| PreflightError::ConnectFailed {
                    host: relay_host.to_string(),
                    detail: err.to_string(),
                })?;
            send_http1_ping(tcp, relay_host, ping_url.path()).await
        }
    }
}

async fn send_http1_ping<IO>(
    stream: IO,
    relay_host: &str,
    path: &str,
) -> std::result::Result<StatusCode, PreflightError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|err| PreflightError::ConnectFailed {
            host: relay_host.to_string(),
            detail: err.to_string(),
        })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::HOST, relay_host)
        .body(Empty::<Bytes>::new())
        .map_err(|err| PreflightError::InvalidUrl(err.to_string()))?;

    let res = sender
        .send_request(req)
        .await
        .map_err(|err| PreflightError::ConnectFailed {
            host: relay_host.to_string(),
            detail: err.to_string(),
        })?;
    Ok(res.status())
}

fn classify_tls_io_error(relay_host: &str, err: std::io::Error) -> PreflightError {
    if let Some(rustls_err) = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
        && matches!(
            rustls_err,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
        )
    {
        return PreflightError::TlsUnknownIssuer {
            relay_host: relay_host.to_string(),
            detail: rustls_err.to_string(),
        };
    }

    let detail = err.to_string();
    if detail.contains("UnknownIssuer") || detail.contains("unknown issuer") {
        PreflightError::TlsUnknownIssuer {
            relay_host: relay_host.to_string(),
            detail,
        }
    } else {
        PreflightError::TlsHandshakeFailed {
            relay_host: relay_host.to_string(),
            detail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Response;
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::server::conn::http1 as server_http1;
    use hyper::service::service_fn;
    use tokio::net::TcpListener;

    #[test]
    fn pen_endpoint_config_debug_masks_secrets_and_proxy_credentials() {
        let mut cfg = PenEndpointConfig::new(
            [1u8; 32],
            [0xAA; 32],
            vec![Url::parse("https://relay-1.example.com").unwrap()],
        );
        cfg.proxy_url =
            Some(Url::parse("http://hogman:deadbeefsecret@127.0.0.1:41234").unwrap());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("deadbeefsecret"));
        assert!(!dbg.contains("170, 170"));
        assert!(dbg.contains("<redacted>"));
    }

    #[tokio::test]
    async fn lazy_manager_activates_reconciles_relays_and_deactivates() {
        ensure_crypto_provider();
        let mgr = PenEndpointManager::new();
        let pen_id = [9u8; 32];
        assert!(mgr.get_active(&pen_id).is_none());

        let r1 = Url::parse("https://relay-1.example.com").unwrap();
        let r2 = Url::parse("https://relay-2.example.com").unwrap();
        let mut cfg = PenEndpointConfig::new(pen_id, [7u8; 32], vec![r1.clone()]);
        cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

        let ep = mgr.activate_pen(cfg).await.expect("activate pen");
        assert_eq!(ep.allowed_relay_urls(), vec![r1.clone()]);
        assert_eq!(mgr.active_pen_ids(), vec![pen_id]);

        // Reconcile strictly to r2 only (Free pen relay pin enforcement)
        mgr.sync_pen_relays(&pen_id, vec![r2.clone()])
            .await
            .expect("sync relays");
        assert_eq!(ep.allowed_relay_urls(), vec![r2]);

        // Empty relay set must be rejected
        assert!(mgr.sync_pen_relays(&pen_id, Vec::new()).await.is_err());

        assert!(mgr.deactivate_pen(&pen_id).await);
        assert!(mgr.get_active(&pen_id).is_none());
    }

    #[tokio::test]
    async fn preflight_ping_detects_ok_407_and_unknown_issuer() {
        ensure_crypto_provider();

        // 1. Self-signed HTTPS server serving /ping -> UnknownIssuer when not trusted, 200 OK when pinned!
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls_pki_types::PrivateKeyDer::try_from(
            cert.signing_key.serialize_der(),
        )
        .unwrap();
        let server_tls = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap(),
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(stream).await {
                        let svc = service_fn(|_req: Request<Incoming>| async move {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        });
                        let _ = server_http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    }
                });
            }
        });

        let relay_url = Url::parse(&format!("https://localhost:{}", https_addr.port())).unwrap();

        // Untrusted root -> TlsUnknownIssuer
        let err = preflight_relay_ping(
            &relay_url,
            None,
            &CaRootMode::Embedded {
                extra_roots: Vec::new(),
            },
            Duration::from_secs(5),
        )
        .await
        .expect_err("must detect unknown issuer");
        assert!(
            matches!(err, PreflightError::TlsUnknownIssuer { .. }),
            "expected TlsUnknownIssuer, got {err:?}"
        );

        // Trusted root -> 200 OK
        let report = preflight_relay_ping(
            &relay_url,
            None,
            &CaRootMode::CustomRootsOnly(vec![cert_der]),
            Duration::from_secs(5),
        )
        .await
        .expect("preflight with pinned root should pass");
        assert_eq!(report.status, 200);
        assert!(!report.via_proxy);

        // 2. Mock proxy returning 407 Proxy Authentication Required
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = proxy_listener.accept().await {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                            .header(header::PROXY_AUTHENTICATE, "Negotiate")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                });
                let _ = server_http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            }
        });

        let proxy_url = Url::parse(&format!("http://user:supersecret@{proxy_addr}")).unwrap();
        let err = preflight_relay_ping(
            &relay_url,
            Some(&proxy_url),
            &CaRootMode::Embedded {
                extra_roots: Vec::new(),
            },
            Duration::from_secs(5),
        )
        .await
        .expect_err("must detect 407");
        match &err {
            PreflightError::ProxyAuthRequired {
                authenticate_headers,
                ..
            } => {
                assert_eq!(authenticate_headers, &vec!["Negotiate".to_string()]);
            }
            other => panic!("expected ProxyAuthRequired, got {other:?}"),
        }
        assert!(
            !err.to_string().contains("supersecret"),
            "preflight error leaked proxy password!"
        );
    }

    #[derive(Debug)]
    struct FixedRevocationVerifier(RevocationAction);

    impl RevocationVerifier for FixedRevocationVerifier {
        fn verify_revocation(
            &self,
            _pen_id: PenId,
            _relay_url: Url,
            _reason: String,
        ) -> BoxFuture<'_, RevocationAction> {
            let action = self.0;
            Box::pin(async move { action })
        }
    }

    #[tokio::test]
    async fn swinherd_4322_2_none_revocation_verifier_keeps_endpoint_running() {
        let pen_id = [0x42u8; 32];
        let relay = Url::parse("https://relay-1.example.com").unwrap();

        // Without an explicit Layer-0 RevocationVerifier, relay Access::Deny MUST NOT kill-switch.
        let action =
            resolve_revocation_action(None, pen_id, relay.clone(), "capacity full".to_string())
                .await;
        assert_eq!(action, RevocationAction::KeepRunning);

        // With an explicit verifier confirming Layer-0 revocation, endpoint shuts down.
        let confirm = FixedRevocationVerifier(RevocationAction::ShutdownEndpoint);
        let action = resolve_revocation_action(
            Some(&confirm),
            pen_id,
            relay.clone(),
            "revoked in Layer-0".to_string(),
        )
        .await;
        assert_eq!(action, RevocationAction::ShutdownEndpoint);

        // With an explicit verifier reporting non-revocation, endpoint keeps running.
        let keep = FixedRevocationVerifier(RevocationAction::KeepRunning);
        let action =
            resolve_revocation_action(Some(&keep), pen_id, relay, "transient".to_string()).await;
        assert_eq!(action, RevocationAction::KeepRunning);
    }

    #[tokio::test]
    async fn swinherd_4322_12_plaintext_http_relay_urls_refused_by_default() {
        ensure_crypto_provider();
        let mgr = PenEndpointManager::new();
        let pen_id = [0x77u8; 32];
        let http_relay = Url::parse("http://127.0.0.1:8080").unwrap();
        let https_relay = Url::parse("https://relay-1.example.com").unwrap();

        // Default config (`allow_insecure_http = false`) rejects http:// on bind/activate.
        let mut cfg = PenEndpointConfig::new(pen_id, [3u8; 32], vec![http_relay.clone()]);
        assert!(!cfg.allow_insecure_http);
        cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let err = mgr
            .activate_pen(cfg)
            .await
            .expect_err("http:// relay URL must be rejected by default");
        assert!(matches!(err, NetError::RelayPolicy(_)), "got {err:?}");

        // Binding with https:// succeeds, and sync_allowed_relays STILL rejects http://.
        let mut https_cfg = PenEndpointConfig::new(pen_id, [3u8; 32], vec![https_relay.clone()]);
        https_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        https_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let ep = mgr.activate_pen(https_cfg).await.expect("bind https relay");
        let sync_err = ep
            .sync_allowed_relays(vec![http_relay.clone()])
            .await
            .expect_err("sync_allowed_relays must reject http:// by default");
        assert!(matches!(sync_err, NetError::RelayPolicy(_)));
        assert_eq!(ep.allowed_relay_urls(), vec![https_relay]);
        mgr.deactivate_pen(&pen_id).await;

        // Explicit opt-in (`allow_insecure_http = true`) permits http:// on bind and sync.
        let mut opt_in_cfg = PenEndpointConfig::new(pen_id, [4u8; 32], vec![http_relay.clone()]);
        opt_in_cfg.allow_insecure_http = true;
        opt_in_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        opt_in_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let ep2 = mgr
            .activate_pen(opt_in_cfg)
            .await
            .expect("allow_insecure_http opt-in should succeed");
        assert_eq!(ep2.allowed_relay_urls(), vec![http_relay]);
        let http_relay2 = Url::parse("http://127.0.0.1:8081").unwrap();
        ep2.sync_allowed_relays(vec![http_relay2.clone()])
            .await
            .expect("sync with allow_insecure_http opt-in should succeed");
        assert_eq!(ep2.allowed_relay_urls(), vec![http_relay2]);
        mgr.deactivate_pen(&pen_id).await;
    }
}
