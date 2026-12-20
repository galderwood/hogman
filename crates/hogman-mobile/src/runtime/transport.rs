//! Scope/proxy lifecycle (`start_scope`, `stop_scope`, `on_background`, `on_foreground`,
//! `switch_active_pen`, `shutdown_all`) and `iroh` `ALPN_WEB` upstream dialing.

use std::collections::HashMap;
use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, RwLock as StdRwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use hogman_dag::{ALPN_WEB, GroupId, ShareLabel};
use hogman_net::NetError;
use hogman_net::endpoint::{CaRootMode, PenEndpointConfig, PenEndpointManager, RevocationVerifier};
use hogman_net::preamble::WebStreamPreamble;
use hogman_net::transport::{
    BoxFuture, IrohPeerConnection, NetRecvStream, NetSendStream, PeerConnection, PeerEndpointAddr,
    PeerId, PenId, PenTransport,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{info, warn};
use zeroize::Zeroize;

use super::RuntimeInner;
use super::storage::{PenState, ScopeState};
use super::sync::MobileRevocationVerifier;
use super::types::{
    ForegroundResumeReport, MobileEvent, PenSwitchResult, PreservedPenIdentity,
    ScopeForegroundStatus, ScopeStartConfig,
};
use crate::proxy::{BlindConnectProxy, BoxedUpstreamStream, ScopeProxyPolicy, ScopeUpstreamDialer};
use crate::{MobileError, Result};

/// Timeout applied to individual `iroh::Endpoint::connect` handshakes in [`IrohScopeDialer`].
const IROH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

impl RuntimeInner {
    pub(super) async fn shutdown_all(&self) {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let proxies: Vec<BlindConnectProxy> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .scopes
                .values_mut()
                .filter_map(|s| s.proxy.take())
                .collect()
        };
        for proxy in proxies {
            proxy.shutdown().await;
        }
        self.endpoints.shutdown_all().await;
    }

    pub(super) async fn start_scope(
        self: &Arc<Self>,
        config: ScopeStartConfig,
        custom_dialer: Option<Arc<dyn ScopeUpstreamDialer>>,
    ) -> Result<((String, u16), Vec<MobileEvent>)> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.start_scope_locked(config, custom_dialer).await
    }

    async fn start_scope_locked(
        self: &Arc<Self>,
        config: ScopeStartConfig,
        custom_dialer: Option<Arc<dyn ScopeUpstreamDialer>>,
    ) -> Result<((String, u16), Vec<MobileEvent>)> {
        let decoded = config.validate_and_decode()?;
        let scope_id = decoded.scope_id.clone();
        let pen_id = decoded.pen_id;
        let subpen_id = decoded.subpen_id;

        // Fail closed if this pen or scope is currently quarantined or pending deletion, or if scope_id is already active.
        {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(pen) = guard.pens.get(&pen_id) {
                if pen.quarantined {
                    return Err(MobileError::Quarantined(format!(
                        "pen {pen_id} is quarantined"
                    )));
                }
                if pen.pending_delete {
                    return Err(MobileError::Quarantined(format!(
                        "pen {pen_id} is pending deletion"
                    )));
                }
            }
            if let Some(existing) = guard.scopes.get(&scope_id) {
                if existing.quarantined {
                    return Err(MobileError::Quarantined(format!(
                        "scope {scope_id:?} is quarantined"
                    )));
                }
                return Err(MobileError::ScopeAlreadyExists(scope_id));
            }
        }

        // Activate lazy per-active-pen `iroh::Endpoint` (shared across root pen & all Sub-Pens of the same pen).
        let verifier: Arc<dyn RevocationVerifier> = Arc::new(MobileRevocationVerifier {
            runtime: Arc::downgrade(self),
        });
        let mut ep_cfg = PenEndpointConfig::new(
            *pen_id.as_bytes(),
            *decoded.transport_secret_key.as_bytes(),
            decoded.allowed_relay_urls.clone(),
        );
        ep_cfg.allow_relay_disabled = decoded.allow_relay_disabled;
        ep_cfg.alpns = vec![ALPN_WEB.to_vec()];
        ep_cfg.ca_mode = CaRootMode::System {
            extra_roots: Vec::new(),
            load_ssl_cert_file: false,
        };
        ep_cfg.relay_quic_port = decoded.relay_quic_port;
        ep_cfg.enable_portmapper = false;
        ep_cfg.revocation_verifier = Some(verifier);

        let _managed_ep = self.endpoints.activate_pen(ep_cfg.clone()).await?;
        let mut pending_ep_cfg = Some(ep_cfg);

        let dialer: Arc<dyn ScopeUpstreamDialer> = match custom_dialer {
            Some(d) => d,
            None => Arc::new(IrohScopeDialer::new(
                *pen_id.as_bytes(),
                Arc::clone(&self.endpoints),
                decoded.routes,
            )),
        };

        let proxy = match BlindConnectProxy::bind(
            decoded.preferred_port,
            decoded.policy.clone(),
            Arc::clone(&dialer),
        ) {
            Ok(p) => p,
            Err(err) => {
                if let Some(mut cfg) = pending_ep_cfg.take() {
                    cfg.secret_key_bytes.zeroize();
                }
                // If no other scopes use this pen or it was quarantined, deactivate the endpoint.
                let should_deactivate = {
                    let guard = self
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard
                        .pens
                        .get(&pen_id)
                        .map(|p| p.active_scopes.is_empty() || p.quarantined || p.pending_delete)
                        .unwrap_or(true)
                };
                if should_deactivate {
                    let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;
                }
                return Err(err);
            }
        };
        let bound_port = proxy.port();
        let mut pending_proxy = Some(proxy);

        // Commit runtime state atomically under lock.
        let insert_res: Result<()> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(pen) = guard.pens.get(&pen_id)
                && pen.quarantined
            {
                Err(MobileError::Quarantined(format!(
                    "pen {pen_id} was quarantined concurrently"
                )))
            } else if let Some(pen) = guard.pens.get(&pen_id)
                && pen.pending_delete
            {
                Err(MobileError::Quarantined(format!(
                    "pen {pen_id} entered pending deletion concurrently"
                )))
            } else if guard.scopes.contains_key(&scope_id) {
                Err(MobileError::ScopeAlreadyExists(scope_id.clone()))
            } else {
                guard.identities.insert(
                    pen_id,
                    PreservedPenIdentity {
                        pen_id,
                        pen_slug: decoded.pen_slug.clone(),
                        pen_apex: decoded.pen_apex.clone(),
                        transport_secret_key: decoded.transport_secret_key,
                        pk_recovery: decoded.pk_recovery,
                    },
                );
                let pen_entry = guard.pens.entry(pen_id).or_insert_with(PenState::new);
                if let Some(ref gmk) = decoded.gmk {
                    pen_entry.gmk = Some(gmk.clone());
                }
                pen_entry.active_scopes.insert(scope_id.clone());
                if let Some(cfg) = pending_ep_cfg.take() {
                    pen_entry.clear_endpoint_config();
                    pen_entry.endpoint_config = Some(cfg);
                }

                guard.scopes.insert(
                    scope_id.clone(),
                    ScopeState {
                        scope_id: scope_id.clone(),
                        pen_id,
                        pen_slug: decoded.pen_slug,
                        subpen_id,
                        subpen_slug: decoded.subpen_slug,
                        pen_apex: decoded.pen_apex,
                        policy: decoded.policy,
                        dialer,
                        gmk: decoded.gmk,
                        bound_port,
                        proxy: pending_proxy.take(),
                        quarantined: false,
                        quarantine_reason: None,
                    },
                );
                Ok(())
            }
        };

        if let Err(err) = insert_res {
            if let Some(mut cfg) = pending_ep_cfg.take() {
                cfg.secret_key_bytes.zeroize();
            }
            if let Some(p) = pending_proxy.take() {
                p.shutdown().await;
            }
            let should_deactivate = {
                let guard = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard
                    .pens
                    .get(&pen_id)
                    .map(|p| p.active_scopes.is_empty() || p.quarantined || p.pending_delete)
                    .unwrap_or(true)
            };
            if should_deactivate {
                let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;
            }
            return Err(err);
        }

        info!(scope_id = %scope_id, port = bound_port, "mobile scope started");
        let events = vec![MobileEvent::ScopeStarted {
            scope_id: scope_id.clone(),
            pen_id,
            subpen_id,
            port: bound_port,
        }];

        Ok(((scope_id, bound_port), events))
    }

    pub(super) async fn stop_scope(&self, scope_id: &str) -> Result<(u16, Vec<MobileEvent>)> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_scope_locked(scope_id).await
    }

    async fn stop_scope_locked(&self, scope_id: &str) -> Result<(u16, Vec<MobileEvent>)> {
        let (pen_id, port, proxy, deactivate_pen) = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(mut scope) = guard.scopes.remove(scope_id) else {
                return Err(MobileError::ScopeNotFound(scope_id.to_owned()));
            };
            if let Some(ref mut gmk) = scope.gmk {
                gmk.zeroize();
            }
            let port = scope.bound_port;
            let pen_id = scope.pen_id;
            let proxy = scope.proxy.take();

            let mut deactivate_pen = false;
            if let Some(pen) = guard.pens.get_mut(&pen_id) {
                pen.active_scopes.remove(scope_id);
                if pen.active_scopes.is_empty() {
                    if let Some(mut gmk) = pen.gmk.take() {
                        gmk.zeroize();
                    }
                    pen.clear_endpoint_config();
                    deactivate_pen = true;
                }
            }
            (pen_id, port, proxy, deactivate_pen)
        };

        // Ensure the loopback socket is fully closed and all connections drained before returning.
        if let Some(p) = proxy {
            p.shutdown().await;
        }
        if deactivate_pen {
            let _ = self.endpoints.deactivate_pen(pen_id.as_bytes()).await;
        }

        info!(scope_id = %scope_id, port, "mobile scope stopped");
        let events = vec![MobileEvent::ScopeStopped {
            scope_id: scope_id.to_owned(),
            pen_id,
            port,
        }];
        Ok((port, events))
    }

    /// Gracefully suspends all active loopback proxy listeners (e.g. on
    /// `sceneDidEnterBackground`), preserving each scope's last bound port so
    /// [`Self::on_foreground`] can reclaim the exact same port upon resume.
    pub(super) async fn on_background(&self) -> usize {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let proxies: Vec<BlindConnectProxy> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.backgrounded = true;
            guard
                .scopes
                .values_mut()
                .filter(|s| !s.quarantined)
                .filter_map(|s| s.proxy.take())
                .collect()
        };
        let count = proxies.len();
        for proxy in proxies {
            proxy.shutdown().await;
        }
        count
    }

    /// Re-binds all active scopes' loopback proxies (trying their exact previous
    /// port first, falling back to an ephemeral port with `requires_webview_recreate = true`
    /// if another process claimed the port) and triggers `iroh` `network_change()`
    /// across all active pen endpoints.
    pub(super) async fn on_foreground(&self) -> Result<(ForegroundResumeReport, Vec<MobileEvent>)> {
        let _lifecycle = self.lifecycle_lock.lock().await;

        struct PendingRebind {
            scope_id: String,
            previous_port: u16,
            policy: ScopeProxyPolicy,
            dialer: Arc<dyn ScopeUpstreamDialer>,
            old_proxy: Option<BlindConnectProxy>,
        }

        let pending: Vec<PendingRebind> = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.backgrounded = false;
            let pending_delete_pens: std::collections::HashSet<GroupId> = guard
                .pens
                .iter()
                .filter(|(_, p)| p.pending_delete)
                .map(|(id, _)| *id)
                .collect();
            guard
                .scopes
                .values_mut()
                .filter(|s| !s.quarantined && !pending_delete_pens.contains(&s.pen_id))
                .map(|s| PendingRebind {
                    scope_id: s.scope_id.clone(),
                    previous_port: s.bound_port,
                    policy: s.policy.clone(),
                    dialer: Arc::clone(&s.dialer),
                    old_proxy: s.proxy.take(),
                })
                .collect()
        };

        let mut statuses = Vec::with_capacity(pending.len());
        let mut events = Vec::new();

        for item in pending {
            // Release old socket completely before attempting exact same-port re-bind.
            if let Some(old_proxy) = item.old_proxy {
                old_proxy.shutdown().await;
            }

            let (new_proxy, rebound_same_port) = match BlindConnectProxy::bind(
                item.previous_port,
                item.policy.clone(),
                Arc::clone(&item.dialer),
            ) {
                Ok(p) => (p, true),
                Err(err) => {
                    warn!(
                        scope_id = %item.scope_id,
                        previous_port = item.previous_port,
                        error = %err,
                        "same-port foreground re-bind unavailable; allocating new ephemeral port"
                    );
                    let fallback = BlindConnectProxy::bind(0, item.policy, item.dialer)?;
                    (fallback, false)
                }
            };

            let current_port = new_proxy.port();
            let requires_webview_recreate = !rebound_same_port;

            // Re-attach proxy only if runtime is foregrounded and scope is still active & non-quarantined.
            let mut discarded_proxy = None;
            {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let is_bg = guard.backgrounded;
                let pen_pending_delete = guard
                    .scopes
                    .get(&item.scope_id)
                    .and_then(|s| guard.pens.get(&s.pen_id))
                    .is_some_and(|p| p.pending_delete);
                match guard.scopes.get_mut(&item.scope_id) {
                    Some(scope) if !is_bg && !scope.quarantined && !pen_pending_delete => {
                        scope.bound_port = current_port;
                        scope.proxy = Some(new_proxy);
                    }
                    _ => {
                        discarded_proxy = Some(new_proxy);
                    }
                }
            }
            if let Some(p) = discarded_proxy {
                p.shutdown().await;
                continue;
            }

            let status = ScopeForegroundStatus {
                scope_id: item.scope_id.clone(),
                previous_port: item.previous_port,
                current_port,
                rebound_same_port,
                requires_webview_recreate,
            };
            if requires_webview_recreate {
                events.push(MobileEvent::ScopePortChanged {
                    scope_id: item.scope_id,
                    previous_port: item.previous_port,
                    current_port,
                    requires_webview_recreate: true,
                });
            }
            statuses.push(status);
        }

        // Reactivate any non-quarantined, non-pending-delete pens whose endpoint was
        // suspended (e.g. during a DeletePen grace window that was cancelled or rolled back).
        let endpoints_to_reactivate: Vec<PenEndpointConfig> = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .pens
                .iter()
                .filter(|(pen_id, pen)| {
                    !pen.pending_delete
                        && !pen.quarantined
                        && !pen.active_scopes.is_empty()
                        && self.endpoints.get_active(pen_id.as_bytes()).is_none()
                })
                .filter_map(|(_, pen)| pen.endpoint_config.clone())
                .collect()
        };
        for mut ep_cfg in endpoints_to_reactivate {
            let res = self.endpoints.activate_pen(ep_cfg.clone()).await;
            ep_cfg.secret_key_bytes.zeroize();
            res?;
        }

        // Trigger iroh `network_change()` across all active pen endpoints.
        let active_pens = self.endpoints.active_pen_ids().len();
        self.endpoints.notify_network_change_all().await;

        let any_webview_recreate_required = statuses.iter().any(|s| s.requires_webview_recreate);

        let report = ForegroundResumeReport {
            scopes: statuses.clone(),
            any_webview_recreate_required,
            network_change_notified_pens: active_pens,
        };
        events.push(MobileEvent::ForegroundResumed {
            any_webview_recreate_required,
            network_change_notified_pens: active_pens,
            scopes: statuses,
        });

        Ok((report, events))
    }

    /// Serialized Android pen switch helper: tears down Pen A's loopback port
    /// (and awaits full socket/endpoint closure) strictly BEFORE exposing Pen B's
    /// loopback port.
    pub(super) async fn switch_active_pen(
        self: &Arc<Self>,
        from_scope_id: Option<&str>,
        to_config: ScopeStartConfig,
        custom_dialer: Option<Arc<dyn ScopeUpstreamDialer>>,
    ) -> (Result<PenSwitchResult>, Vec<MobileEvent>) {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let mut events = Vec::new();

        // Pre-validate `to_config` before tearing down Pen A so invalid JSON/config
        // does not unnecessarily kill the active pen.
        let preview = match to_config.validate_and_decode() {
            Ok(p) => p,
            Err(err) => return (Err(err), events),
        };
        let target_scope_id = preview.scope_id.clone();

        let scopes_to_stop: Vec<String> = match from_scope_id {
            Some(from_id) => {
                let exists = {
                    let guard = self
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.scopes.contains_key(from_id)
                };
                if !exists {
                    return (Err(MobileError::ScopeNotFound(from_id.to_owned())), events);
                }
                vec![from_id.to_owned()]
            }
            None => {
                let guard = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard
                    .scopes
                    .iter()
                    .filter(|(id, s)| *id != &target_scope_id && !s.quarantined)
                    .map(|(id, _)| id.clone())
                    .collect()
            }
        };

        let mut stopped_scopes = Vec::with_capacity(scopes_to_stop.len());
        for id in scopes_to_stop {
            match self.stop_scope_locked(&id).await {
                Ok((port, stop_events)) => {
                    events.extend(stop_events);
                    stopped_scopes.push((id, port));
                }
                Err(err) => return (Err(err), events),
            }
        }

        // Only after Pen A's loopback port(s) and endpoint have fully closed do we
        // bind and expose Pen B's loopback port.
        let (active_scope_id, active_port) =
            match self.start_scope_locked(to_config, custom_dialer).await {
                Ok((res, start_events)) => {
                    events.extend(start_events);
                    res
                }
                Err(err) => return (Err(err), events),
            };

        events.push(MobileEvent::PenSwitched {
            stopped_scopes: stopped_scopes.clone(),
            active_scope_id: active_scope_id.clone(),
            active_port,
        });

        (
            Ok(PenSwitchResult {
                stopped_scopes,
                active_scope_id,
                active_port,
            }),
            events,
        )
    }
}

/// Bidirectional `iroh` `ALPN_WEB` stream wrapper implementing `AsyncRead + AsyncWrite`.
struct IrohBiStream {
    send: NetSendStream,
    recv: NetRecvStream,
}

impl AsyncRead for IrohBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for IrohBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Default production upstream dialer that opens `ALPN_WEB` bi-streams over the
/// pen's lazy `ManagedPenEndpoint`.
struct IrohScopeDialer {
    pen_id: PenId,
    endpoints: Arc<PenEndpointManager>,
    routes: StdRwLock<HashMap<String, PeerEndpointAddr>>,
    conns: AsyncMutex<HashMap<PeerId, IrohPeerConnection>>,
}

impl fmt::Debug for IrohScopeDialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohScopeDialer")
            .field("pen_id", &GroupId::from_bytes(self.pen_id))
            .finish_non_exhaustive()
    }
}

impl IrohScopeDialer {
    fn new(
        pen_id: PenId,
        endpoints: Arc<PenEndpointManager>,
        routes: HashMap<String, PeerEndpointAddr>,
    ) -> Self {
        Self {
            pen_id,
            endpoints,
            routes: StdRwLock::new(routes),
            conns: AsyncMutex::new(HashMap::new()),
        }
    }
}

impl ScopeUpstreamDialer for IrohScopeDialer {
    fn dial_share<'a>(
        &'a self,
        fqdn: &'a str,
        label: &'a ShareLabel,
    ) -> BoxFuture<'a, Result<BoxedUpstreamStream>> {
        Box::pin(async move {
            let target_addr = {
                let guard = self
                    .routes
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard
                    .get(label.share())
                    .cloned()
                    .ok_or_else(|| MobileError::NoRouteForShare(label.share().to_owned()))?
            };

            let Some(ep) = self.endpoints.get_active(&self.pen_id) else {
                return Err(MobileError::Net(NetError::Closed));
            };

            // Reuse an existing open QUIC connection when available, dropping the pool
            // mutex BEFORE awaiting `ep.connect(...)` so a slow/dead peer never stalls
            // dials to other hosts.
            let cached_conn = {
                let mut pool = self.conns.lock().await;
                match pool.get(&target_addr.peer_id) {
                    Some(existing) if !existing.is_closed() => Some(existing.clone()),
                    Some(_) => {
                        pool.remove(&target_addr.peer_id);
                        None
                    }
                    None => None,
                }
            };

            let conn = match cached_conn {
                Some(existing) => existing,
                None => {
                    let fresh = tokio::time::timeout(
                        IROH_CONNECT_TIMEOUT,
                        ep.connect(target_addr.clone(), ALPN_WEB),
                    )
                    .await
                    .map_err(|_| {
                        MobileError::Net(NetError::Connection(format!(
                            "timed out connecting to host peer for share {:?}",
                            label.share()
                        )))
                    })??;
                    let mut pool = self.conns.lock().await;
                    pool.insert(target_addr.peer_id, fresh.clone());
                    fresh
                }
            };

            let (mut send, recv) = match conn.open_bi().await {
                Ok(streams) => streams,
                Err(err) => {
                    // Evict stale/broken cached connection so the next dial reconnects cleanly.
                    self.conns.lock().await.remove(&target_addr.peer_id);
                    return Err(err.into());
                }
            };

            // Send the canonical V2 `ALPN_WEB` stream target preamble before handing the
            // bi-stream back to the blind CONNECT proxy to flush raw TLS ClientHello bytes.
            if let Err(err) = (WebStreamPreamble {
                target_fqdn: fqdn.to_owned(),
                gossip_entries_cbor: Vec::new(),
            })
            .write_to(&mut send)
            .await
            {
                self.conns.lock().await.remove(&target_addr.peer_id);
                return Err(err.into());
            }

            Ok(Box::new(IrohBiStream { send, recv }) as BoxedUpstreamStream)
        })
    }
}
