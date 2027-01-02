use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use dashmap::DashMap;
use hogman_dag::Ed25519PublicKey;
use hogman_net::direct::{DIRECT_BARRIER_TIMEOUT, WEB_DIRECT_ONLY_STOP_CODE};
use hogman_net::preamble::WebStreamPreamble;
use hogman_net::transport::{NetRecvStream, NetSendStream};
use http::{Request, Response, StatusCode, Version};
use hyper::body::Incoming;
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::headers::{
    direct_only_503_response, enforce_set_cookie_guard, extract_url_host_port,
    harden_response_headers, hardened_text_response, verify_triple_lock,
};
use super::path_ctx::{WebConnectionPathContext, WebStreamPathContext};
use super::stream::{
    BridgeTaskCounterGuard, CancelOnDrop, CancellableIrohBiStream, CancellableStream,
    RecvStopHandle, SendAffinityHandle,
};
use super::tls::{ShareCertResolver, build_tls_acceptor, build_upstream_tls_connector};
use crate::acl::{
    AclController, HOSTD_CLOSE_CODE_DIRECT_LOST, HOSTD_CLOSE_CODE_REVOKED,
    SessionCancellationGuard,
};
use crate::config::{
    DEFAULT_HTTP_HEADER_TIMEOUT, DEFAULT_MAX_REQUESTS_PER_SHARE, DEFAULT_MAX_STREAMS_PER_PEER,
    DEFAULT_TLS_HANDSHAKE_TIMEOUT, FolderRootIdentity, ShareConfig, UpstreamTarget,
};
use crate::folder::{ConfinedFolderServer, HostdBody};
use crate::unix_sock::{UnixPeerCredPolicy, UnixSocketAccessMode};
use crate::ssrf::{
    DEFAULT_UPSTREAM_DIAL_TIMEOUT, DialGuard, UpstreamPolicy, is_configured_loopback_host,
};
use crate::{HostdError, Result};

/// Default maximum concurrent HTTP/2 streams permitted per `ALPN_WEB` connection.
pub const DEFAULT_MAX_H2_CONCURRENT_STREAMS: u32 = 128;

/// Default bounded response-header timeout for standard proxied HTTP requests (`30 s`).
/// Streaming response bodies remain untimed after response headers arrive.
pub(super) const DEFAULT_UPSTREAM_RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// Default bounded timeout for WebSocket upgrade response headers and HTTP upgrade completion (`10 s`).
pub(super) const DEFAULT_UPSTREAM_WS_UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);

/// RAII guard for a per-peer stream semaphore permit that automatically prunes idle
/// peer entries from [`HttpProxyServer::peer_semaphores`] once all permits return.
pub(super) struct PeerStreamPermit {
    peer: Ed25519PublicKey,
    sem: Option<Arc<Semaphore>>,
    permit: Option<OwnedSemaphorePermit>,
    map: Arc<DashMap<Ed25519PublicKey, Arc<Semaphore>>>,
    max_permits: usize,
}

impl Drop for PeerStreamPermit {
    fn drop(&mut self) {
        // Drop the Tokio OwnedSemaphorePermit AND our local Arc<Semaphore> BEFORE
        // acquiring the DashMap shard lock in `remove_if`, eliminating the symmetric
        // multi-holder TOCTOU leak where concurrent drops both observe strong_count > 2.
        drop(self.permit.take());
        if let Some(sem) = self.sem.take() {
            let ptr = Arc::as_ptr(&sem);
            drop(sem);
            self.map.remove_if(&self.peer, |_, entry| {
                Arc::as_ptr(entry) == ptr
                    && entry.available_permits() == self.max_permits
                    && Arc::strong_count(entry) == 1
            });
        }
    }
}

/// Prepared backend route stored inside [`HttpProxyServer`].
pub(super) enum PreparedBackend {
    Http {
        host: String,
        port: u16,
        upstream_host_header: String,
        allow_loopback_target: bool,
    },
    Https {
        host: String,
        port: u16,
        upstream_host_header: String,
        server_name: ServerName<'static>,
        tls_connector: TlsConnector,
        allow_loopback_target: bool,
    },
    UnixSocket {
        path: std::path::PathBuf,
        upstream_host_header: String,
        access_mode: UnixSocketAccessMode,
        peer_cred_policy: UnixPeerCredPolicy,
    },
    StaticFolder(Arc<ConfinedFolderServer>),
}

/// Complete structural key identifying one live HTTP/Folder route configuration.
///
/// Used by [`HttpProxyServer::commit_prepared_shares`] to carry over `Arc<ShareRoute>`
/// (preserving `route_cancel`, concurrency permits, and `ConfinedFolderServer`) on no-op
/// reloads while invalidating and cancelling `prev_route.route_cancel` whenever ANY field
/// changes — including `direct_only`, policy flags, TLS pin, or Unix folder `(dev, ino)`
/// identity after delete-and-recreate at the same path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ShareRouteKey {
    pub(crate) share: ShareConfig,
    pub(crate) upstream_policy: UpstreamPolicy,
    pub(crate) max_requests_per_share: usize,
    pub(crate) folder_root_identity: Option<FolderRootIdentity>,
}

pub(super) struct ShareRoute {
    pub(super) fqdn: String,
    pub(crate) route_key: ShareRouteKey,
    pub(super) backend: PreparedBackend,
    pub(super) upstream_policy: UpstreamPolicy,
    /// Opinionated `v0.2.15` web identity injection: `true` automatically for loopback
    /// HTTP/HTTPS (`is_configured_loopback_host`) and `UnixSocket` upstreams; `false` for
    /// LAN IP upstreams and static folders.
    pub(super) inject_identity_headers: bool,
    pub(super) direct_only: bool,
    pub(crate) route_cancel: CancellationToken,
    pub(super) concurrency: Arc<Semaphore>,
}

/// Active cancellation bindings pushed from `handle_http_request` into the per-stream
/// `bridge_task` once a request passes `direct_only` enforcement and is dispatched.
#[derive(Clone, Default)]
struct StreamGuardBindings {
    route_cancel: Option<CancellationToken>,
    direct_loss_cancel: Option<CancellationToken>,
}

/// Pre-validated, pre-opened HTTP/HTTPS/Unix/StaticFolder routing table ready to be
/// swapped atomically into [`HttpProxyServer`] via [`HttpProxyServer::commit_prepared_shares`].
pub struct PreparedHttpShareTable {
    routes: HashMap<String, Arc<ShareRoute>>,
}

impl fmt::Debug for PreparedHttpShareTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedHttpShareTable")
            .field("routes_count", &self.routes.len())
            .finish()
    }
}

/// Tuning parameters for [`HttpProxyServer`].
#[derive(Debug, Clone)]
pub struct HttpProxyConfig {
    pub upstream_policy: UpstreamPolicy,
    pub max_streams_per_peer: usize,
    pub max_requests_per_share: usize,
    pub max_h2_concurrent_streams: u32,
    pub tls_handshake_timeout: Duration,
    pub http_header_timeout: Duration,
    pub upstream_dial_timeout: Duration,
    pub dial_guard: DialGuard,
}

impl Default for HttpProxyConfig {
    fn default() -> Self {
        Self {
            upstream_policy: UpstreamPolicy::default(),
            max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
            max_requests_per_share: DEFAULT_MAX_REQUESTS_PER_SHARE,
            max_h2_concurrent_streams: DEFAULT_MAX_H2_CONCURRENT_STREAMS,
            tls_handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            http_header_timeout: DEFAULT_HTTP_HEADER_TIMEOUT,
            upstream_dial_timeout: DEFAULT_UPSTREAM_DIAL_TIMEOUT,
            dial_guard: DialGuard::default(),
        }
    }
}

/// Triple-Lock HTTPS + `wss://` reverse proxy & confined folder host.
pub struct HttpProxyServer {
    pub(super) acl: Arc<AclController>,
    pub(super) tls_acceptor: TlsAcceptor,
    pub(super) cert_resolver: Arc<ShareCertResolver>,
    pub(super) routes: ArcSwap<HashMap<String, Arc<ShareRoute>>>,
    route_write_lock: Mutex<()>,
    pub(super) peer_semaphores: Arc<DashMap<Ed25519PublicKey, Arc<Semaphore>>>,
    pub(super) config: HttpProxyConfig,
    pub(super) upstream_response_header_timeout: Duration,
    pub(super) upstream_ws_upgrade_timeout: Duration,
    pub(super) direct_only_barrier_timeout: Duration,
    pub(super) default_upstream_roots: Arc<RootCertStore>,
    pub(super) active_bridge_tasks: Arc<AtomicUsize>,
}

impl fmt::Debug for HttpProxyServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpProxyServer")
            .field("routes_count", &self.routes.load().len())
            .field("config", &self.config)
            .finish()
    }
}

impl HttpProxyServer {
    /// Creates a new [`HttpProxyServer`] bound to `acl`, `cert_resolver`, and local share routes.
    pub fn new(
        acl: Arc<AclController>,
        cert_resolver: Arc<ShareCertResolver>,
        config: HttpProxyConfig,
        default_upstream_roots: RootCertStore,
    ) -> Result<Arc<Self>> {
        if config.max_streams_per_peer == 0 || config.max_requests_per_share == 0 {
            return Err(HostdError::Config(
                "max_streams_per_peer and max_requests_per_share must be >= 1".to_owned(),
            ));
        }
        if config.max_h2_concurrent_streams == 0 {
            return Err(HostdError::Config(
                "max_h2_concurrent_streams must be >= 1".to_owned(),
            ));
        }
        let tls_acceptor = build_tls_acceptor(Arc::clone(&cert_resolver))?;
        Ok(Arc::new(Self {
            acl,
            tls_acceptor,
            cert_resolver,
            routes: ArcSwap::from_pointee(HashMap::new()),
            route_write_lock: Mutex::new(()),
            peer_semaphores: Arc::new(DashMap::new()),
            config,
            upstream_response_header_timeout: DEFAULT_UPSTREAM_RESPONSE_HEADER_TIMEOUT,
            upstream_ws_upgrade_timeout: DEFAULT_UPSTREAM_WS_UPGRADE_TIMEOUT,
            direct_only_barrier_timeout: DIRECT_BARRIER_TIMEOUT,
            default_upstream_roots: Arc::new(default_upstream_roots),
            active_bridge_tasks: Arc::new(AtomicUsize::new(0)),
        }))
    }

    /// Returns the number of currently active revocation-bridge tasks (zero once all
    /// HTTP and upgraded `wss://` sessions have closed).
    pub fn active_bridge_tasks(&self) -> usize {
        self.active_bridge_tasks.load(Ordering::Acquire)
    }

    /// Returns the number of peers currently tracked in `peer_semaphores` (shrinks back
    /// to `0` once all active streams finish).
    pub fn tracked_peer_semaphore_count(&self) -> usize {
        self.peer_semaphores.len()
    }

    /// Returns the configured HTTP/2 `max_concurrent_streams` cap per connection.
    pub const fn max_h2_concurrent_streams(&self) -> u32 {
        self.config.max_h2_concurrent_streams
    }

    /// Returns the live [`DialGuard`] enforced on upstream dials.
    pub fn dial_guard(&self) -> &DialGuard {
        &self.config.dial_guard
    }

    /// Returns the certificate resolver for adding/rotating single-SAN certs.
    pub fn cert_resolver(&self) -> &Arc<ShareCertResolver> {
        &self.cert_resolver
    }

    /// Returns the number of currently active HTTP/HTTPS/Unix/StaticFolder share routes.
    pub fn route_count(&self) -> usize {
        self.routes.load().len()
    }

    #[cfg(test)]
    pub(super) fn new_with_direct_timeout_for_test(
        acl: Arc<AclController>,
        cert_resolver: Arc<ShareCertResolver>,
        config: HttpProxyConfig,
        default_upstream_roots: RootCertStore,
        direct_only_barrier_timeout: Duration,
    ) -> Result<Arc<Self>> {
        let mut srv = Arc::try_unwrap(Self::new(
            acl,
            cert_resolver,
            config,
            default_upstream_roots,
        )?)
        .expect("fresh HttpProxyServer Arc has refcount 1");
        srv.direct_only_barrier_timeout = direct_only_barrier_timeout;
        Ok(Arc::new(srv))
    }

    #[cfg(test)]
    pub(super) fn route_concurrency_available_for_test(&self, fqdn: &str) -> Option<usize> {
        self.routes
            .load()
            .get(&fqdn.trim().to_ascii_lowercase())
            .map(|r| r.concurrency.available_permits())
    }

    #[cfg(test)]
    pub(super) fn route_cancel_token_for_test(&self, fqdn: &str) -> Option<CancellationToken> {
        self.routes
            .load()
            .get(&fqdn.trim().to_ascii_lowercase())
            .map(|r| r.route_cancel.clone())
    }

    /// Returns `true` if a share route is currently loaded for `fqdn`.
    pub fn has_route(&self, fqdn: &str) -> bool {
        self.routes
            .load()
            .contains_key(&fqdn.trim().to_ascii_lowercase())
    }

    fn build_route(
        &self,
        share: &ShareConfig,
        upstream_policy: UpstreamPolicy,
        folder_policy: &crate::config::TargetValidationPolicy,
    ) -> Result<Option<(String, Arc<ShareRoute>)>> {
        let fqdn = share.fqdn.trim().to_ascii_lowercase();

        let (backend, inject_identity_headers, folder_root_identity) = match &share.target {
            UpstreamTarget::Http { url } => {
                let (host, port, default_host_hdr) = extract_url_host_port(url, 80)?;
                let allow_loopback_target = is_configured_loopback_host(&host);
                (
                    PreparedBackend::Http {
                        host,
                        port,
                        upstream_host_header: default_host_hdr,
                        allow_loopback_target,
                    },
                    allow_loopback_target,
                    None,
                )
            }
            UpstreamTarget::Https { url, tls_pin } => {
                let (host, port, default_host_hdr) = extract_url_host_port(url, 443)?;
                let allow_loopback_target = is_configured_loopback_host(&host);
                let server_name = ServerName::try_from(host.clone()).map_err(|_| {
                    HostdError::Config(format!("invalid upstream TLS server name {host:?}"))
                })?;
                let tls_connector = build_upstream_tls_connector(
                    tls_pin.as_deref(),
                    &self.default_upstream_roots,
                )?;
                (
                    PreparedBackend::Https {
                        host,
                        port,
                        upstream_host_header: default_host_hdr,
                        server_name,
                        tls_connector,
                        allow_loopback_target,
                    },
                    allow_loopback_target,
                    None,
                )
            }
            UpstreamTarget::UnixSocket {
                path,
                access_mode,
                peer_cred_policy,
            } => {
                peer_cred_policy.validate()?;
                self.config.dial_guard.check_unix_socket_path(path)?;
                (
                    PreparedBackend::UnixSocket {
                        path: path.clone(),
                        upstream_host_header: fqdn.clone(),
                        access_mode: *access_mode,
                        peer_cred_policy: *peer_cred_policy,
                    },
                    true,
                    None,
                )
            }
            UpstreamTarget::StaticFolder { root_dir } => {
                let folder = ConfinedFolderServer::open_with_policy(root_dir, folder_policy)?;
                let root_identity = folder.root_identity();
                (
                    PreparedBackend::StaticFolder(Arc::new(folder)),
                    false,
                    Some(root_identity),
                )
            }
        };

        let mut normalized_share = share.clone();
        normalized_share.fqdn = fqdn.clone();
        let route_key = ShareRouteKey {
            share: normalized_share,
            upstream_policy,
            max_requests_per_share: self.config.max_requests_per_share,
            folder_root_identity,
        };

        let route = Arc::new(ShareRoute {
            fqdn: fqdn.clone(),
            route_key,
            backend,
            upstream_policy,
            inject_identity_headers,
            direct_only: share.direct_only,
            route_cancel: CancellationToken::new(),
            concurrency: Arc::new(Semaphore::new(self.config.max_requests_per_share)),
        });
        Ok(Some((fqdn, route)))
    }

    /// Prepares a complete replacement routing table without mutating live traffic.
    ///
    /// If any share fails to prepare (e.g. invalid folder root or TLS CA PEM), returns
    /// an error and leaves the live route table completely untouched.
    pub fn prepare_shares_with_policy(
        &self,
        shares: &[(ShareConfig, UpstreamPolicy)],
        folder_policy: &crate::config::TargetValidationPolicy,
    ) -> Result<PreparedHttpShareTable> {
        let mut routes = HashMap::new();
        for (share, policy) in shares {
            if let Some((fqdn, route)) = self.build_route(share, *policy, folder_policy)? {
                routes.insert(fqdn, route);
            }
        }
        Ok(PreparedHttpShareTable { routes })
    }

    /// Atomically swaps `prepared` into the live routing table:
    /// - Reuses `Arc::clone(prev_route)` whenever `prev_route.route_key == next_route.route_key`
    ///   (carrying over `route_cancel`, concurrency permits, and `ConfinedFolderServer` on no-op reloads).
    /// - Cancels `prev_route.route_cancel` for any route that was removed or whose [`ShareRouteKey`]
    ///   changed (e.g. `direct_only`, policy flags, CA PEM bytes, or folder `(dev, ino)`).
    /// - Removes TLS certificates for FQDNs that are no longer served.
    ///
    /// Returns the list of removed HTTP/Folder share FQDNs.
    pub fn commit_prepared_shares(&self, prepared: PreparedHttpShareTable) -> Vec<String> {
        let (removed, cancelled_routes) = {
            let _guard = self
                .route_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = self.routes.load_full();
            let mut merged = HashMap::with_capacity(prepared.routes.len());
            let mut cancelled_routes = Vec::new();

            for (fqdn, next_route) in prepared.routes {
                if let Some(prev_route) = prev.get(&fqdn)
                    && prev_route.route_key == next_route.route_key
                {
                    merged.insert(fqdn, Arc::clone(prev_route));
                } else {
                    if let Some(prev_route) = prev.get(&fqdn) {
                        cancelled_routes.push(Arc::clone(prev_route));
                    }
                    merged.insert(fqdn, next_route);
                }
            }

            let mut removed = Vec::new();
            for (fqdn, prev_route) in prev.iter() {
                if !merged.contains_key(fqdn) {
                    removed.push(fqdn.clone());
                    cancelled_routes.push(Arc::clone(prev_route));
                }
            }

            self.routes.store(Arc::new(merged));
            (removed, cancelled_routes)
        };

        for fqdn in &removed {
            self.cert_resolver.remove_cert(fqdn);
        }
        for prev_route in cancelled_routes {
            prev_route.route_cancel.cancel();
        }
        removed
    }

    /// Prepares and atomically replaces all live HTTP/Folder share routes using this
    /// server's configured `upstream_policy`.
    pub fn replace_shares(&self, shares: &[ShareConfig]) -> Result<Vec<String>> {
        let paired: Vec<(ShareConfig, UpstreamPolicy)> = shares
            .iter()
            .cloned()
            .map(|s| (s, self.config.upstream_policy))
            .collect();
        let default_folder_policy = crate::config::TargetValidationPolicy::default();
        let prepared = self.prepare_shares_with_policy(&paired, &default_folder_policy)?;
        Ok(self.commit_prepared_shares(prepared))
    }

    /// Registers a locally configured HTTP/HTTPS/Unix/StaticFolder share route.
    ///
    /// Stream listeners (TCP/UDP/TCP+UDP) are handled by `stream_host.rs` and ignored here.
    pub fn register_share(&self, share: &ShareConfig) -> Result<()> {
        let default_folder_policy = crate::config::TargetValidationPolicy::default();
        let Some((fqdn, route)) =
            self.build_route(share, self.config.upstream_policy, &default_folder_policy)?
        else {
            return Ok(());
        };
        let prev_to_cancel = {
            let _guard = self
                .route_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = self.routes.load_full();
            let mut next = (*prev).clone();
            if let Some(existing) = prev.get(&fqdn)
                && existing.route_key == route.route_key
            {
                return Ok(());
            }
            let replaced = next.insert(fqdn, route);
            self.routes.store(Arc::new(next));
            replaced
        };
        if let Some(prev_route) = prev_to_cancel {
            prev_route.route_cancel.cancel();
        }
        Ok(())
    }

    /// Removes a share route and its certificate, cancelling active sessions on that route.
    pub fn remove_share(&self, fqdn: &str) {
        let key = fqdn.trim().to_ascii_lowercase();
        let removed_route = {
            let _guard = self
                .route_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = self.routes.load_full();
            let mut next = (*prev).clone();
            let removed = next.remove(&key);
            self.routes.store(Arc::new(next));
            removed
        };
        self.cert_resolver.remove_cert(&key);
        if let Some(prev_route) = removed_route {
            prev_route.route_cancel.cancel();
        }
    }

    pub(super) fn acquire_peer_permit(&self, peer: Ed25519PublicKey) -> Result<PeerStreamPermit> {
        let max_permits = self.config.max_streams_per_peer;
        let sem = self
            .peer_semaphores
            .entry(peer)
            .or_insert_with(|| Arc::new(Semaphore::new(max_permits)))
            .clone();
        match Arc::clone(&sem).try_acquire_owned() {
            Ok(permit) => Ok(PeerStreamPermit {
                peer,
                sem: Some(sem),
                permit: Some(permit),
                map: Arc::clone(&self.peer_semaphores),
                max_permits,
            }),
            Err(_) => {
                // Clean up if the last active holder dropped right after we cloned `sem`.
                let ptr = Arc::as_ptr(&sem);
                drop(sem);
                self.peer_semaphores.remove_if(&peer, |_, entry| {
                    Arc::as_ptr(entry) == ptr
                        && entry.available_permits() == max_permits
                        && Arc::strong_count(entry) == 1
                });
                Err(HostdError::Forbidden(
                    "per-peer concurrent stream cap exceeded".to_owned(),
                ))
            }
        }
    }

    /// Handles one in-process `tokio::io::duplex` self-dial `ALPN_WEB` stream with
    /// `WebStreamPathContext::AlwaysDirect`. Strictly `pub(crate)` so
    /// [`crate::HostdServer::handle_self_dial_web_stream`] remains the sole public self-dial
    /// entry point (which pins `peer_pubkey` to `self.endpoint.local_peer_id()`).
    pub(crate) async fn handle_self_dial_duplex_web_stream(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        stream: tokio::io::DuplexStream,
        stream_cancel: CancellationToken,
    ) -> Result<()> {
        self.handle_duplex_web_stream_with_path_ctx(
            peer_pubkey,
            stream,
            stream_cancel,
            WebStreamPathContext::AlwaysDirect,
        )
        .await
    }

    /// Handles one in-process `tokio::io::duplex` `ALPN_WEB` stream carrying a
    /// [`WebStreamPreamble`] followed by full single-SAN TLS 1.3 + RFC 9113 Triple-Lock +
    /// `AclController` + `Set-Cookie` guard + ingress header sanitization (zero bypass).
    ///
    /// Security invariant: remains `#[doc(hidden)] pub` strictly for `hogman-hostd`
    /// integration tests (`tests/embedded_hostd_tests.rs`) that exercise [`HttpProxyServer`]
    /// with synthetic peer keys; uses `WebStreamPathContext::Unknown` (fail-closed `503` for
    /// `direct_only = true`) so [`crate::HostdServer::handle_self_dial_web_stream`] is the
    /// sole public self-dial entry point.
    #[doc(hidden)]
    pub async fn handle_duplex_web_stream(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        stream: tokio::io::DuplexStream,
        stream_cancel: CancellationToken,
    ) -> Result<()> {
        self.handle_duplex_web_stream_with_path_ctx(
            peer_pubkey,
            stream,
            stream_cancel,
            WebStreamPathContext::Unknown,
        )
        .await
    }

    async fn handle_duplex_web_stream_with_path_ctx(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        mut stream: tokio::io::DuplexStream,
        stream_cancel: CancellationToken,
        path_ctx: WebStreamPathContext,
    ) -> Result<()> {
        let peer_permit = self.acquire_peer_permit(peer_pubkey)?;

        let preamble = tokio::select! {
            biased;
            _ = stream_cancel.cancelled() => {
                return Err(HostdError::Forbidden(
                    "self-dial stream cancelled before preamble".to_owned(),
                ));
            }
            res = tokio::time::timeout(
                self.config.tls_handshake_timeout,
                WebStreamPreamble::read_from(&mut stream),
            ) => res
                .map_err(|_| HostdError::Protocol("timed out reading ALPN_WEB preamble".to_owned()))??,
        };

        // Local-first automatic peer gossip ingestion before ACL enforcement (exact parity
        // with `handle_iroh_web_stream`).
        if !preamble.gossip_entries_cbor.is_empty()
            && let Err(err) = self
                .acl
                .ingest_peer_gossip_cbor(&preamble.gossip_entries_cbor)
                .await
        {
            debug!(%err, "ignored invalid peer gossip entry on duplex ALPN_WEB preamble");
        }

        let cancellable =
            CancellableStream::new(stream, stream_cancel.clone(), HOSTD_CLOSE_CODE_REVOKED);
        let reset_code_slot = cancellable.reset_code_slot();
        self.serve_tls_stream_inner(
            peer_pubkey,
            preamble.target_fqdn,
            cancellable,
            stream_cancel,
            peer_permit,
            path_ctx,
            None,
            None,
            reset_code_slot,
        )
        .await
    }

    /// Handles one framed `ALPN_WEB` `iroh` bidirectional stream (`WebStreamPreamble`
    /// followed by single-SAN TLS + HTTP/1.1 / HTTP/2 / `wss://`) using the shared
    /// per-connection [`WebConnectionPathContext`] instantiated once in
    /// `HostdServer::dispatch_connection`.
    pub(crate) async fn handle_iroh_web_stream_with_path_context(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        web_path_ctx: Arc<WebConnectionPathContext>,
        send: NetSendStream,
        recv: NetRecvStream,
    ) -> Result<()> {
        self.handle_iroh_web_stream_inner(
            peer_pubkey,
            WebStreamPathContext::Iroh(web_path_ctx),
            send,
            recv,
        )
        .await
    }

    /// Handles one framed `ALPN_WEB` `iroh` bidirectional stream (`WebStreamPreamble`
    /// followed by single-SAN TLS + HTTP/1.1 / HTTP/2 / `wss://`).
    ///
    /// Automatically ingests any self-verifying Layer-0 gossip entries carried in the
    /// stream preamble BEFORE checking ACL, and wires revocation cancellation directly
    /// to `send.reset()` / `recv.stop()`.
    ///
    /// Note: callers without a per-connection `WebConnectionPathContext` enter with
    /// `WebStreamPathContext::Unknown` and fail closed with `503` for `direct_only = true` shares.
    pub async fn handle_iroh_web_stream(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        send: NetSendStream,
        recv: NetRecvStream,
    ) -> Result<()> {
        self.handle_iroh_web_stream_inner(peer_pubkey, WebStreamPathContext::Unknown, send, recv)
            .await
    }

    async fn handle_iroh_web_stream_inner(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        path_ctx: WebStreamPathContext,
        send: NetSendStream,
        mut recv: NetRecvStream,
    ) -> Result<()> {
        let peer_permit = self.acquire_peer_permit(peer_pubkey)?;

        let preamble = tokio::time::timeout(
            self.config.tls_handshake_timeout,
            WebStreamPreamble::read_from(&mut recv),
        )
        .await
        .map_err(|_| HostdError::Protocol("timed out reading ALPN_WEB preamble".to_owned()))??;

        // Local-first automatic peer gossip ingestion before ACL enforcement!
        if !preamble.gossip_entries_cbor.is_empty()
            && let Err(err) = self
                .acl
                .ingest_peer_gossip_cbor(&preamble.gossip_entries_cbor)
                .await
        {
            debug!(%err, "ignored invalid peer gossip entry on ALPN_WEB preamble");
        }

        let stream_cancel = CancellationToken::new();
        let bi_stream = CancellableIrohBiStream::new(
            send,
            recv,
            stream_cancel.clone(),
            HOSTD_CLOSE_CODE_REVOKED,
        );
        let reset_code_slot = bi_stream.reset_code_slot();
        let recv_stop = bi_stream.recv_stop_handle();
        let send_affinity = bi_stream.send_affinity_handle();

        self.serve_tls_stream_inner(
            peer_pubkey,
            preamble.target_fqdn,
            bi_stream,
            stream_cancel,
            peer_permit,
            path_ctx,
            Some(recv_stop),
            Some(send_affinity),
            reset_code_slot,
        )
        .await
    }

    /// Serves a raw TLS stream (e.g. loopback/Gate 3 test or pre-framed `ALPN_WEB` stream)
    /// with an explicit `stream_target_fqdn` and cancellation token bound to the stream.
    ///
    /// Security invariant: because raw TLS streams carry no QUIC path context, this entry
    /// point ALWAYS uses `WebStreamPathContext::Unknown` and fails closed with `503` for
    /// any share configured with `direct_only = true`.
    pub async fn handle_tls_stream<S>(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        stream_target_fqdn: String,
        stream: S,
        stream_cancel: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let peer_permit = self.acquire_peer_permit(peer_pubkey)?;
        self.serve_tls_stream_inner(
            peer_pubkey,
            stream_target_fqdn,
            stream,
            stream_cancel,
            peer_permit,
            WebStreamPathContext::Unknown,
            None,
            None,
            Arc::new(AtomicU32::new(HOSTD_CLOSE_CODE_REVOKED)),
        )
        .await
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_tls_stream_with_path_context_for_test<S>(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        stream_target_fqdn: String,
        stream: S,
        stream_cancel: CancellationToken,
        path_ctx: WebStreamPathContext,
        recv_stop: Option<RecvStopHandle>,
        reset_code_slot: Arc<AtomicU32>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.handle_tls_stream_with_path_and_affinity_for_test(
            peer_pubkey,
            stream_target_fqdn,
            stream,
            stream_cancel,
            path_ctx,
            recv_stop,
            None,
            reset_code_slot,
        )
        .await
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_tls_stream_with_path_and_affinity_for_test<S>(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        stream_target_fqdn: String,
        stream: S,
        stream_cancel: CancellationToken,
        path_ctx: WebStreamPathContext,
        recv_stop: Option<RecvStopHandle>,
        send_affinity: Option<SendAffinityHandle>,
        reset_code_slot: Arc<AtomicU32>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let peer_permit = self.acquire_peer_permit(peer_pubkey)?;
        self.serve_tls_stream_inner(
            peer_pubkey,
            stream_target_fqdn,
            stream,
            stream_cancel,
            peer_permit,
            path_ctx,
            recv_stop,
            send_affinity,
            reset_code_slot,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_tls_stream_inner<S>(
        self: &Arc<Self>,
        peer_pubkey: Ed25519PublicKey,
        stream_target_fqdn: String,
        stream: S,
        stream_cancel: CancellationToken,
        peer_permit: PeerStreamPermit,
        path_ctx: WebStreamPathContext,
        recv_stop: Option<RecvStopHandle>,
        send_affinity: Option<SendAffinityHandle>,
        reset_code_slot: Arc<AtomicU32>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if stream_cancel.is_cancelled() {
            return Err(HostdError::Forbidden("stream cancelled".to_owned()));
        }

        let norm_target = stream_target_fqdn.trim().to_ascii_lowercase();

        // CRITICAL: Register per-peer CancellationToken BEFORE checking ACL!
        let session_guard = match self.acl.register_and_authorize(peer_pubkey).await {
            Ok(g) => Arc::new(g),
            Err(err) => {
                stream_cancel.cancel();
                return Err(err);
            }
        };

        // Bridge session_guard's token, stream_cancel, route_cancel, and direct_only loss_cancel
        // inside ONE per-stream task so:
        // - any ACL revocation/kick cancels stream_cancel -> fires send.reset(REVOKED) + recv.stop(REVOKED),
        // - any Direct -> Relay transition cancels session + stream_cancel -> fires send.reset(DIRECT_LOST)
        //   + recv.stop(DIRECT_LOST) on ONLY this bi-stream and aborts upgraded wss:// tasks,
        // - any live route removal or ShareRouteKey change cancels session + stream_cancel immediately,
        // - any caller-side stream_cancel cancels session_token and aborts upstream tasks.
        // Tied to `shared_bridge_done` so normal HTTP/WS close cancels and exits `bridge_task`
        // immediately (zero leaked tasks).
        let session_token = session_guard.token();
        let session_cancel_handle = session_guard.cancel_handle();
        let bridge_done = CancellationToken::new();
        let shared_bridge_done = Arc::new(CancelOnDrop(bridge_done.clone()));
        let (bindings_tx, mut bindings_rx) = watch::channel(StreamGuardBindings::default());
        let shared_bindings_tx = Arc::new(bindings_tx);
        let bridge_cancel = stream_cancel.clone();
        let bridge_token = session_token.clone();
        let bridge_reset_code = Arc::clone(&reset_code_slot);
        let bridge_send_affinity = send_affinity.clone();
        let bridge_counter = BridgeTaskCounterGuard::new(Arc::clone(&self.active_bridge_tasks));
        let _bridge_task = tokio::spawn(async move {
            let _counter_guard = bridge_counter;
            let mut bindings_open = true;
            loop {
                let (route_cancel, direct_loss_cancel) = {
                    let b = bindings_rx.borrow_and_update();
                    (b.route_cancel.clone(), b.direct_loss_cancel.clone())
                };
                if let Some(ref tok) = direct_loss_cancel
                    && tok.is_cancelled()
                {
                    if let Some(ref aff) = bridge_send_affinity {
                        aff.block();
                    }
                    if !bridge_token.is_cancelled() {
                        let _ = bridge_reset_code.compare_exchange(
                            HOSTD_CLOSE_CODE_REVOKED,
                            HOSTD_CLOSE_CODE_DIRECT_LOST,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                    session_cancel_handle.cancel_and_abort();
                    bridge_cancel.cancel();
                    break;
                }
                if let Some(ref tok) = route_cancel
                    && tok.is_cancelled()
                {
                    session_cancel_handle.cancel_and_abort();
                    bridge_cancel.cancel();
                    break;
                }

                tokio::select! {
                    biased;
                    _ = bridge_token.cancelled() => {
                        bridge_cancel.cancel();
                        break;
                    }
                    _ = bridge_cancel.cancelled() => {
                        session_cancel_handle.cancel_and_abort();
                        break;
                    }
                    _ = async {
                        match direct_loss_cancel {
                            Some(tok) => tok.cancelled().await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        if let Some(ref aff) = bridge_send_affinity {
                            aff.block();
                        }
                        if !bridge_token.is_cancelled() {
                            let _ = bridge_reset_code.compare_exchange(
                                HOSTD_CLOSE_CODE_REVOKED,
                                HOSTD_CLOSE_CODE_DIRECT_LOST,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            );
                        }
                        session_cancel_handle.cancel_and_abort();
                        bridge_cancel.cancel();
                        break;
                    }
                    _ = async {
                        match route_cancel {
                            Some(tok) => tok.cancelled().await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        session_cancel_handle.cancel_and_abort();
                        bridge_cancel.cancel();
                        break;
                    }
                    res = async {
                        if bindings_open {
                            bindings_rx.changed().await
                        } else {
                            std::future::pending().await
                        }
                    } => {
                        if res.is_err() {
                            // Sender dropped (e.g. `serve_connection().with_upgrades()` returned
                            // after 101 Switching Protocols while `ws_task` keeps running).
                            // Keep monitoring existing `route_cancel` / `direct_loss_cancel` until
                            // `bridge_done` fires when `ws_task` finishes!
                            bindings_open = false;
                        }
                    }
                    _ = bridge_done.cancelled() => {
                        if bridge_token.is_cancelled() {
                            bridge_cancel.cancel();
                        }
                        break;
                    }
                }
            }
        });

        // 1. Single-SAN TLS handshake bounded by 5 s timeout and session cancellation.
        let tls_accept = tokio::select! {
            biased;
            _ = session_token.cancelled() => {
                stream_cancel.cancel();
                return Err(HostdError::Forbidden("session revoked during TLS handshake".to_owned()));
            }
            res = tokio::time::timeout(self.config.tls_handshake_timeout, self.tls_acceptor.accept(stream)) => res,
        };

        let tls_stream = match tls_accept {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                return Err(HostdError::Tls(format!("TLS handshake failed: {err}")));
            }
            Err(_) => {
                return Err(HostdError::Tls("TLS handshake timed out".to_owned()));
            }
        };

        let Some(tls_sni_raw) = tls_stream.get_ref().1.server_name().map(str::to_owned) else {
            return Err(HostdError::Tls("TLS ClientHello missing SNI".to_owned()));
        };
        let tls_sni = tls_sni_raw.to_ascii_lowercase();
        let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

        // Share peer_permit, session_guard, and bridge_done drop guard via Arc so upgraded
        // wss:// tasks keep ALL THREE alive until the WebSocket closes or is kicked!
        let shared_peer_permit = Arc::new(peer_permit);
        let server = Arc::clone(self);
        let target_for_svc = norm_target.clone();
        let sni_for_svc = tls_sni.clone();
        let guard_for_svc = Arc::clone(&session_guard);
        let permit_for_svc = Arc::clone(&shared_peer_permit);
        let bridge_for_svc = Arc::clone(&shared_bridge_done);
        let path_ctx_for_svc = path_ctx;
        let recv_stop_for_svc = recv_stop;
        let send_affinity_for_svc = send_affinity;
        let bindings_tx_for_svc = Arc::clone(&shared_bindings_tx);
        let reset_code_for_svc = Arc::clone(&reset_code_slot);

        let service = service_fn(move |req: Request<Incoming>| {
            let server = Arc::clone(&server);
            let target = target_for_svc.clone();
            let sni = sni_for_svc.clone();
            let guard = Arc::clone(&guard_for_svc);
            let peer_permit = Arc::clone(&permit_for_svc);
            let bridge_guard = Arc::clone(&bridge_for_svc);
            let path_ctx = path_ctx_for_svc.clone();
            let recv_stop = recv_stop_for_svc.clone();
            let send_affinity = send_affinity_for_svc.clone();
            let bindings_tx = Arc::clone(&bindings_tx_for_svc);
            let reset_code_slot = Arc::clone(&reset_code_for_svc);
            async move {
                Ok::<Response<HostdBody>, std::convert::Infallible>(
                    server
                        .handle_http_request(
                            req,
                            &target,
                            &sni,
                            guard,
                            peer_permit,
                            bridge_guard,
                            path_ctx,
                            recv_stop,
                            send_affinity,
                            bindings_tx,
                            reset_code_slot,
                        )
                        .await,
                )
            }
        });

        let io = TokioIo::new(tls_stream);

        if negotiated_h2 {
            let conn = server_http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .max_concurrent_streams(self.config.max_h2_concurrent_streams)
                .max_header_list_size(64 * 1024)
                .max_pending_accept_reset_streams(Some(64))
                .max_local_error_reset_streams(Some(64))
                .initial_stream_window_size(Some(1024 * 1024))
                .initial_connection_window_size(Some(4 * 1024 * 1024))
                .keep_alive_interval(Some(Duration::from_secs(30)))
                .keep_alive_timeout(Duration::from_secs(10))
                .serve_connection(io, service);
            tokio::select! {
                biased;
                _ = session_token.cancelled() => {
                    // Dropping `conn` drops `tls_stream` -> triggers send.reset()/recv.stop()!
                }
                res = conn => {
                    if let Err(err) = res {
                        debug!(%err, "HTTP/2 connection ended");
                    }
                }
            }
        } else {
            // CRITICAL hyper 1.x gotcha: ALWAYS configure TokioTimer alongside header_read_timeout!
            let conn = server_http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(self.config.http_header_timeout)
                .max_buf_size(64 * 1024)
                .max_headers(100)
                .serve_connection(io, service)
                .with_upgrades();
            tokio::select! {
                biased;
                _ = session_token.cancelled() => {
                    // Dropping `conn` drops `tls_stream` -> triggers send.reset()/recv.stop()!
                }
                res = conn => {
                    if let Err(err) = res {
                        debug!(%err, "HTTP/1.1 connection ended");
                    }
                }
            }
        }

        // Dropping `shared_bridge_done` (and `service` above) either:
        // - immediately fires `bridge_done.cancel()` if no upgraded WS task holds a clone, OR
        // - leaves `bridge_task` alive strictly until the upgraded `ws_task` exits and drops its
        //   clone of `shared_bridge_done`, ensuring zero leaked tasks!
        drop(shared_bridge_done);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_http_request(
        self: &Arc<Self>,
        req: Request<Incoming>,
        stream_target_fqdn: &str,
        tls_sni: &str,
        session_guard: Arc<SessionCancellationGuard>,
        peer_permit: Arc<PeerStreamPermit>,
        bridge_done_guard: Arc<CancelOnDrop>,
        path_ctx: WebStreamPathContext,
        recv_stop: Option<RecvStopHandle>,
        send_affinity: Option<SendAffinityHandle>,
        bindings_tx: Arc<watch::Sender<StreamGuardBindings>>,
        reset_code_slot: Arc<AtomicU32>,
    ) -> Response<HostdBody> {
        // 1. Check cancellation first.
        let cancel = session_guard.token();
        if cancel.is_cancelled() {
            return hardened_text_response(StatusCode::FORBIDDEN, "access revoked\n");
        }

        // 2. RFC 9113 strict Triple-Lock: stream_target == SNI == Host == :authority!
        let verified_fqdn = match verify_triple_lock(&req, stream_target_fqdn, tls_sni) {
            Ok(fqdn) => fqdn,
            Err(err) => {
                warn!(reason = err.message(), "Triple-Lock rejected HTTP request");
                debug!(
                    stream_target = %stream_target_fqdn,
                    tls_sni = %tls_sni,
                    reason = err.message(),
                    "Triple-Lock rejection target details"
                );
                return hardened_text_response(err.status_code(), &format!("{}\n", err.message()));
            }
        };

        // 3. Resolve locally configured share route.
        let Some(route) = self.routes.load().get(&verified_fqdn).cloned() else {
            return hardened_text_response(StatusCode::NOT_FOUND, "share not found\n");
        };

        let req_guard = session_guard;
        let req_cancel = req_guard.token();
        if req_cancel.is_cancelled() {
            return hardened_text_response(StatusCode::FORBIDDEN, "access revoked\n");
        }

        // 5. Host-local `direct_only` barrier — strictly BEFORE `route.concurrency` permit
        //    acquisition AND strictly BEFORE polling or reading `req`'s body!
        let direct_guard = if route.direct_only {
            let guard_res = tokio::select! {
                biased;
                _ = req_cancel.cancelled() => {
                    return hardened_text_response(StatusCode::FORBIDDEN, "access revoked\n");
                }
                _ = route.route_cancel.cancelled() => {
                    drop(req);
                    return hardened_text_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "share reloaded\n",
                    );
                }
                res = path_ctx.acquire_direct_only_guard(self.direct_only_barrier_timeout) => res,
            };
            match guard_res {
                Ok(guard) => {
                    // Strictly AFTER `acquire_direct_only_guard` succeeds (so a timed-out
                    // `direct_only` 503 still flushes over relay) and BEFORE upstream dial /
                    // static folder read / response streaming, pin this QUIC bi-stream's send
                    // half to `Sticky(direct_path_id)`.
                    if let Some(ref aff) = send_affinity {
                        let pin_res = match guard.direct_path_id() {
                            Some(path_id) => aff.pin_to_path(path_id),
                            None => Err(hogman_net::NetError::DirectPathRequired),
                        };
                        if pin_res.is_err() || guard.is_lost() {
                            aff.block();
                            if !req_cancel.is_cancelled() {
                                let _ = reset_code_slot.compare_exchange(
                                    HOSTD_CLOSE_CODE_REVOKED,
                                    HOSTD_CLOSE_CODE_DIRECT_LOST,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                );
                            }
                            req_guard.cancel_and_abort();
                            let is_h2 = req.version() == Version::HTTP_2;
                            drop(req);
                            if !is_h2
                                && let Some(ref stop_handle) = recv_stop
                            {
                                stop_handle.stop_recv(WEB_DIRECT_ONLY_STOP_CODE);
                            }
                            return direct_only_503_response(is_h2);
                        }
                    }
                    Some(guard)
                }
                Err(_) => {
                    let is_h2 = req.version() == Version::HTTP_2;
                    // CRITICAL: Drop `req` unread (request body is never read; bounded by
                    // QUIC/HTTP2 flow control). On HTTP/2, dropping `Request<Incoming>` unread
                    // triggers `RST_STREAM(NO_ERROR)`. On HTTP/1.1, set `Connection: close`
                    // and send QUIC `STOP_SENDING` on recv.
                    drop(req);
                    if !is_h2
                        && let Some(ref stop_handle) = recv_stop
                    {
                        stop_handle.stop_recv(WEB_DIRECT_ONLY_STOP_CODE);
                    }
                    return direct_only_503_response(is_h2);
                }
            }
        } else {
            None
        };

        // 6. Acquire per-share concurrency slot (only after direct_only barrier succeeds!).
        let Ok(share_permit) = Arc::clone(&route.concurrency).try_acquire_owned() else {
            return hardened_text_response(StatusCode::SERVICE_UNAVAILABLE, "share busy\n");
        };

        // 7. Wire `route.route_cancel` and `direct_guard.loss_cancel` into `bridge_task`
        //    BEFORE dialing upstream or opening the confined folder so mid-stream Direct -> Relay
        //    or live reload invalidation cuts HTTP downloads and upgraded wss:// immediately.
        let direct_loss_cancel = direct_guard.as_ref().map(|g| g.loss_cancel());
        let _ = bindings_tx.send(StreamGuardBindings {
            route_cancel: Some(route.route_cancel.clone()),
            direct_loss_cancel: direct_loss_cancel.clone(),
        });
        if let Some(ref loss_tok) = direct_loss_cancel
            && loss_tok.is_cancelled()
        {
            if let Some(ref aff) = send_affinity {
                aff.block();
            }
            if !req_cancel.is_cancelled() {
                let _ = reset_code_slot.compare_exchange(
                    HOSTD_CLOSE_CODE_REVOKED,
                    HOSTD_CLOSE_CODE_DIRECT_LOST,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
            req_guard.cancel_and_abort();
            let is_h2 = req.version() == Version::HTTP_2;
            drop(req);
            if !is_h2
                && let Some(ref stop_handle) = recv_stop
            {
                stop_handle.stop_recv(WEB_DIRECT_ONLY_STOP_CODE);
            }
            return direct_only_503_response(is_h2);
        }
        if route.route_cancel.is_cancelled() {
            req_guard.cancel_and_abort();
            return hardened_text_response(StatusCode::SERVICE_UNAVAILABLE, "share reloaded\n");
        }
        if req_cancel.is_cancelled() {
            return hardened_text_response(StatusCode::FORBIDDEN, "access revoked\n");
        }

        // 8. Dispatch static folder OR reverse proxy (including wss:// upgrade).
        match &route.backend {
            PreparedBackend::StaticFolder(folder) => {
                let mut resp = folder
                    .serve_request_with_permit(
                        req.method(),
                        req.uri().path(),
                        req.headers(),
                        req_cancel,
                        Some(share_permit),
                    )
                    .await;
                // Folder server never sets cookies; enforce hardening as defense-in-depth.
                let _ = enforce_set_cookie_guard(resp.headers_mut(), &route.fqdn);
                harden_response_headers(resp.headers_mut());
                resp
            }
            PreparedBackend::Http { .. }
            | PreparedBackend::Https { .. }
            | PreparedBackend::UnixSocket { .. } => {
                self.proxy_to_upstream(
                    req,
                    route,
                    req_guard,
                    peer_permit,
                    share_permit,
                    bridge_done_guard,
                )
                .await
            }
        }
    }
}
