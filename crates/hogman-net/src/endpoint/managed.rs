use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use futures_util::StreamExt;
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::{
    Endpoint, NetReportConfig, RelayConfig, RelayMap, RelayMode, RelayProtocolVersion, RelayUrl,
    SecretKey, Watcher,
};
use iroh_relay::RelayQuicConfig;
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::ca::{CaRootMode, build_ca_tls_config};
use super::proxy::{is_loopback_url, redact_proxy_url, validate_proxy_url};
use crate::transport::{
    BoxFuture, IrohPeerConnection, PeerEndpointAddr, PeerId, PenId, endpoint_id_to_peer_id,
};
use crate::{ALPN_STREAM, ALPN_WEB, NetError, Result, ensure_crypto_provider};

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
    /// ALPN protocols accepted by this endpoint (defaults to `[ALPN_WEB, ALPN_STREAM]`).
    pub alpns: Vec<Vec<u8>>,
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
    /// Optional explicit corporate proxy URL (`http://` or `https://`) wired into
    /// `iroh::Endpoint::builder().proxy_url(...)` for non-loopback relay connections
    /// (redacted in `Debug`, cleared in `Drop`).
    pub proxy_url: Option<Url>,
    /// Optional callback invoked when the home relay reports `auth_denied_reason()`.
    pub revocation_verifier: Option<Arc<dyn RevocationVerifier>>,
}

impl fmt::Debug for PenEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PenEndpointConfig")
            .field("pen_id", &self.pen_id)
            .field("secret_key_bytes", &"<redacted>")
            .field("allowed_relay_urls", &self.allowed_relay_urls)
            .field("allow_relay_disabled", &self.allow_relay_disabled)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("alpns_count", &self.alpns.len())
            .field("ca_mode", &self.ca_mode)
            .field("https_probes", &self.https_probes)
            .field("relay_quic_port", &self.relay_quic_port)
            .field("bind_addrs", &self.bind_addrs)
            .field("enable_portmapper", &self.enable_portmapper)
            .field("proxy_url", &self.proxy_url.as_ref().map(redact_proxy_url))
            .finish()
    }
}

impl Drop for PenEndpointConfig {
    fn drop(&mut self) {
        self.secret_key_bytes.zeroize();
        self.proxy_url = None;
    }
}

impl ZeroizeOnDrop for PenEndpointConfig {}

impl PenEndpointConfig {
    /// Creates a hardened V2.0 pen endpoint config with `ALPN_WEB` + `ALPN_STREAM`,
    /// `https_probes = true`, `captive_portal_check = false`, and V3 relay pinning.
    pub fn new(pen_id: PenId, secret_key_bytes: [u8; 32], allowed_relay_urls: Vec<Url>) -> Self {
        Self {
            pen_id,
            secret_key_bytes,
            allowed_relay_urls,
            allow_relay_disabled: false,
            allow_insecure_http: false,
            alpns: vec![ALPN_WEB.to_vec(), ALPN_STREAM.to_vec()],
            ca_mode: CaRootMode::default(),
            https_probes: true,
            relay_quic_port: Some(7842),
            bind_addrs: Vec::new(),
            enable_portmapper: false,
            proxy_url: None,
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
    current_alpns: Arc<RwLock<Vec<Vec<u8>>>>,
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

    pub(super) async fn bind_internal(
        mut config: PenEndpointConfig,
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

        let proxy_url = config.proxy_url.take();
        let validated_proxy = match proxy_url {
            Some(proxy) => {
                validate_proxy_url(&proxy).map_err(NetError::RelayPolicy)?;
                Some(proxy)
            }
            None => None,
        };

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

        let initial_alpns = std::mem::take(&mut config.alpns);
        // Hogman never sends 0-RTT application data (every connection awaits full 1-RTT
        // handshake completion, preamble exchange, and direct-path enforcement). Disabling
        // TLS 1.3 session ticket caching avoids RFC 9000 §7.4.1 / RFC 9221 §3
        // `0-RTT accepted with incompatible transport parameters` failures when a host
        // transitions `ALPN_STREAM` from UDP-enabled (`max_datagram_frame_size > 0`) to
        // TCP-only (`datagram_receive_buffer_size(None)`) or tightens transport limits.
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&config.secret_key_bytes))
            .max_tls_tickets(0)
            .clear_address_lookup()
            .relay_mode(relay_mode)
            .min_relay_protocol_version(RelayProtocolVersion::V3)
            .transport_config(crate::stream::endpoint_default_transport_config())
            .ca_tls_config(ca_tls)
            .net_report_config(net_report)
            .portmapper_config(portmapper)
            .alpns(initial_alpns.clone());

        if let Some(proxy) = validated_proxy {
            let has_non_loopback_relay =
                !relay_set.is_empty() && relay_set.iter().any(|r| !is_loopback_url(&Url::from(r.clone())));
            if has_non_loopback_relay {
                debug!(
                    proxy = %redact_proxy_url(&proxy),
                    "configuring corporate proxy on iroh endpoint for non-loopback relay connections"
                );
                builder = builder.proxy_url(proxy);
            } else {
                debug!(
                    proxy = %redact_proxy_url(&proxy),
                    "bypassing corporate proxy on iroh endpoint (relays disabled or loopback-only)"
                );
            }
        }

        let bind_addrs = std::mem::take(&mut config.bind_addrs);
        if !bind_addrs.is_empty() {
            builder = builder.clear_ip_transports();
            for addr in bind_addrs {
                builder = builder.bind_addr(addr).map_err(|err| {
                    NetError::Endpoint(format!("invalid bind addr {addr}: {err}"))
                })?;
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
            config.revocation_verifier.take(),
            revoked.clone(),
            revocation_reason.clone(),
            on_revoked_remove,
            monitor_cancel.clone(),
        );

        Ok(Arc::new(Self {
            pen_id: config.pen_id,
            endpoint,
            allowed_relays,
            current_alpns: Arc::new(RwLock::new(initial_alpns)),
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

    /// Borrows the underlying `iroh::Endpoint` for callers that need direct access to advanced APIs.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Returns the actual local IP sockets synchronously bound by the underlying `iroh::Endpoint`
    /// (including OS-assigned ephemeral IPv4/IPv6 wildcard ports before `net_report` completes).
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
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

    /// Returns the current set of ALPN protocols accepted by this endpoint.
    pub fn alpns(&self) -> Vec<Vec<u8>> {
        self.current_alpns.read().expect("poisoned").clone()
    }

    /// Hot-swaps the accepted ALPN protocols on the live `iroh::Endpoint` without rebinding
    /// sockets or changing `local_peer_id()`.
    ///
    /// Passing an empty `Vec` immediately stops accepting new inbound handshakes while keeping
    /// outbound `connect` fully operational.
    pub fn set_alpns(&self, alpns: Vec<Vec<u8>>) -> Result<()> {
        if self.endpoint.is_closed() {
            return Err(NetError::Closed);
        }
        let mut guard = self.current_alpns.write().expect("poisoned");
        if self.endpoint.is_closed() {
            return Err(NetError::Closed);
        }
        self.endpoint.set_alpns(alpns.clone());
        *guard = alpns;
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

    /// Local peer public key for this pen.
    pub fn local_peer_id(&self) -> PeerId {
        endpoint_id_to_peer_id(self.endpoint.id())
    }

    /// Current local addressing snapshot (direct sockets + home relays).
    pub fn local_addr(&self) -> PeerEndpointAddr {
        PeerEndpointAddr::from(self.endpoint.addr())
    }

    /// Opens a standard connection using the specified ALPN.
    pub async fn connect(&self, addr: PeerEndpointAddr, alpn: &[u8]) -> Result<IrohPeerConnection> {
        let target = addr.to_iroh_addr()?;
        let conn = self
            .endpoint
            .connect(target, alpn)
            .await
            .map_err(|err| NetError::Connection(format!("connect failed: {err}")))?;
        Ok(IrohPeerConnection::new(conn))
    }

    /// Accepts the next incoming peer connection (`None` once closed).
    pub async fn accept(&self) -> Option<Result<IrohPeerConnection>> {
        let incoming = self.endpoint.accept().await?;
        let res = incoming
            .await
            .map(IrohPeerConnection::new)
            .map_err(|err| NetError::Connection(format!("accept failed: {err}")));
        Some(res)
    }

    /// Notifies the transport of an OS network interface transition.
    pub async fn network_change(&self) {
        self.endpoint.network_change().await;
    }

    /// Gracefully shuts down the underlying endpoint.
    pub async fn close(&self) {
        self.shutdown().await;
    }
}

/// Resolves what to do when a home relay reports `Access::Deny` (`#4322 #2`).
///
/// Only an explicit Layer-0 DAG [`RevocationVerifier`] returning
/// [`RevocationAction::ShutdownEndpoint`] may tear down the endpoint. When no verifier is
/// configured (`None`), this ALWAYS returns [`RevocationAction::KeepRunning`] so a relay
/// cannot act as a cloud kill-switch against live pens.
pub(super) async fn resolve_revocation_action(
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
