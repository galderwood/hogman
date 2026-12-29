//! Direct-Only `ALPN_GAME` game server host for `hogman-hostd`.
//!
//! Security & transport contracts (V2 Blueprint Section 4.2.2):
//! - Invoked strictly **post-`incoming.await`** on the per-pen `iroh::Endpoint` once
//!   `conn.alpn() == ALPN_GAME` is confirmed.
//! - Enforces `hogman_net::game::enforce_server_direct_only` (authoritative 5 s
//!   Direct-Path Barrier; fails closed with zero game bytes relayed if direct path
//!   cannot be established).
//! - Immediately spawns `hogman_net::game::watch_direct_only` so any direct-path
//!   loss or relay fallback immediately closes the `ALPN_GAME` connection.
//! - Registers pre-ACL per-`(peer, scope)` `CancellationToken` AND connection handle
//!   with [`AclController`], enforcing pen membership before forwarding
//!   any TCP stream or UDP datagram.
//! - Bridges TCP bi-streams and 6-byte framed UDP datagrams (`UdpFragmenter` /
//!   `UdpReassembler`) strictly to locally configured game ports validated by `ssrf`.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use hogman_dag::{ALPN_GAME, Ed25519PublicKey};
use hogman_net::UDP_FRAME_MAX_PAYLOAD;
use hogman_net::game::{
    DirectLossReason, GAME_CLOSE_CODE_RELAY_FALLBACK, REASSEMBLER_EXPIRY, UdpFragmenter,
    UdpReassembler, enforce_server_direct_only, watch_direct_only,
};
use hogman_net::transport::{IrohPeerConnection, PeerConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::acl::{
    AclController, AclScope, HOSTD_CLOSE_CODE_FROZEN, HOSTD_CLOSE_CODE_PENDING_DELETE,
    HOSTD_CLOSE_CODE_REVOKED,
};
use crate::config::{
    GAME_PORT_MIN, GameProtocol, ShareConfig, UpstreamTarget, is_denied_game_port,
};
use crate::http_proxy::CancellableIrohBiStream;
use crate::ssrf::{DialGuard, UpstreamPolicy, unmap_ip, validate_upstream_ip};
use crate::{HostdError, Result};

pub use hogman_net::preamble::{GAME_BIND_MAGIC, GameBindPreamble, GameBindStatus};

/// Maximum concurrent TCP game streams forwarded per `ALPN_GAME` connection.
pub const DEFAULT_MAX_GAME_TCP_STREAMS: usize = 64;

/// Timeout waiting for the initial `ALPN_GAME` share-binding preamble.
const GAME_BIND_TIMEOUT: Duration = Duration::from_secs(5);

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct AbortHandleOnDrop(tokio::task::AbortHandle);

impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Local configuration for one Direct-Only game share.
#[derive(Debug, Clone)]
pub struct GameShareRoute {
    pub fqdn: String,
    pub scope: AclScope,
    pub protocol: GameProtocol,
    pub target: SocketAddr,
    pub upstream_policy: UpstreamPolicy,
}

/// Pre-validated Direct-Only game share routing table ready to be swapped atomically
/// into [`GameHostServer`] via [`GameHostServer::commit_prepared_shares`].
#[derive(Debug)]
pub struct PreparedGameShareTable {
    shares: HashMap<String, Arc<GameShareRoute>>,
}

/// Direct-Only `ALPN_GAME` host managing locally configured game port shares.
pub struct GameHostServer {
    acl: Arc<AclController>,
    shares: ArcSwap<HashMap<String, Arc<GameShareRoute>>>,
    upstream_policy: UpstreamPolicy,
    dial_guard: DialGuard,
    max_tcp_streams_per_conn: usize,
}

impl fmt::Debug for GameHostServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GameHostServer")
            .field("shares_count", &self.shares.load().len())
            .field("upstream_policy", &self.upstream_policy)
            .field("dial_guard", &self.dial_guard)
            .finish()
    }
}

impl GameHostServer {
    /// Creates a new [`GameHostServer`] backed by `acl` and `upstream_policy`.
    pub fn new(acl: Arc<AclController>, upstream_policy: UpstreamPolicy) -> Arc<Self> {
        Self::new_with_dial_guard(acl, upstream_policy, DialGuard::default())
    }

    /// Creates a new [`GameHostServer`] wired with a live [`DialGuard`] enforced at
    /// share registration and immediately before every TCP/UDP game bridge dial.
    pub fn new_with_dial_guard(
        acl: Arc<AclController>,
        upstream_policy: UpstreamPolicy,
        dial_guard: DialGuard,
    ) -> Arc<Self> {
        Arc::new(Self {
            acl,
            shares: ArcSwap::from_pointee(HashMap::new()),
            upstream_policy,
            dial_guard,
            max_tcp_streams_per_conn: DEFAULT_MAX_GAME_TCP_STREAMS,
        })
    }

    /// Returns the live [`DialGuard`] enforced by this game host.
    pub fn dial_guard(&self) -> &DialGuard {
        &self.dial_guard
    }

    fn build_route(
        &self,
        share: &ShareConfig,
        upstream_policy: UpstreamPolicy,
    ) -> Result<Option<(String, Arc<GameShareRoute>)>> {
        let UpstreamTarget::Game { protocol, target } = share.target else {
            return Ok(None);
        };
        let port = target.port();
        if is_denied_game_port(port) {
            if port < GAME_PORT_MIN {
                return Err(HostdError::Config(format!(
                    "game share target port {port} is privileged/invalid; must be in {GAME_PORT_MIN}..=65535"
                )));
            }
            return Err(HostdError::Config(format!(
                "game share target port {port} is forbidden by the D-92 sensitive-service denylist"
            )));
        }
        let canonical_ip = validate_upstream_ip(target.ip(), &upstream_policy)?;
        if unmap_ip(canonical_ip).is_loopback() && self.dial_guard.is_forbidden_loopback_port(port)
        {
            return Err(HostdError::Ssrf(format!(
                "game share loopback port {port} is a forbidden local daemon/proxy port"
            )));
        }
        let fqdn = share.fqdn.trim().to_ascii_lowercase();
        let route = Arc::new(GameShareRoute {
            fqdn: fqdn.clone(),
            scope: AclScope::from(&share.scope),
            protocol,
            target: SocketAddr::new(canonical_ip, port),
            upstream_policy,
        });
        Ok(Some((fqdn, route)))
    }

    /// Prepares a complete replacement game routing table without mutating live routes.
    pub fn prepare_shares_with_policy(
        &self,
        shares: &[(ShareConfig, UpstreamPolicy)],
    ) -> Result<PreparedGameShareTable> {
        let mut next = HashMap::new();
        for (share, policy) in shares {
            if let Some((fqdn, route)) = self.build_route(share, *policy)? {
                next.insert(fqdn, route);
            }
        }
        Ok(PreparedGameShareTable { shares: next })
    }

    /// Atomically swaps `prepared` into the live game share routing table.
    pub fn commit_prepared_shares(&self, prepared: PreparedGameShareTable) {
        self.shares.store(Arc::new(prepared.shares));
    }

    /// Prepares and atomically replaces all live game shares using this server's
    /// default `upstream_policy`.
    pub fn replace_shares(&self, shares: &[ShareConfig]) -> Result<()> {
        let paired: Vec<(ShareConfig, UpstreamPolicy)> = shares
            .iter()
            .cloned()
            .map(|s| (s, self.upstream_policy))
            .collect();
        let prepared = self.prepare_shares_with_policy(&paired)?;
        self.commit_prepared_shares(prepared);
        Ok(())
    }

    /// Registers a locally configured game share (`UpstreamTarget::Game`), directly
    /// enforcing V1 D-92 unprivileged/denylisted game port checks and `UpstreamPolicy`
    /// loopback/LAN restrictions (`#4324`).
    ///
    /// Non-game shares are ignored cleanly.
    pub fn register_share(&self, share: &ShareConfig) -> Result<()> {
        let Some((fqdn, route)) = self.build_route(share, self.upstream_policy)? else {
            return Ok(());
        };
        self.shares.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(fqdn.clone(), Arc::clone(&route));
            next
        });
        Ok(())
    }

    /// Removes a game share route by FQDN.
    pub fn remove_share(&self, fqdn: &str) {
        let key = fqdn.trim().to_ascii_lowercase();
        self.shares.rcu(|current| {
            let mut next = (**current).clone();
            next.remove(&key);
            next
        });
    }

    /// Returns `true` if a game share route is currently loaded for `fqdn`.
    pub fn has_share(&self, fqdn: &str) -> bool {
        self.shares
            .load()
            .contains_key(&fqdn.trim().to_ascii_lowercase())
    }

    /// Returns the number of registered game shares.
    pub fn share_count(&self) -> usize {
        self.shares.load().len()
    }

    /// Handles an accepted `ALPN_GAME` connection post-`incoming.await`.
    ///
    /// Enforces:
    /// 1. `conn.alpn() == ALPN_GAME`
    /// 2. Pre-ACL Root-Pen connection registration
    /// 3. Authoritative 5 s Direct-Path Barrier (`enforce_server_direct_only`)
    /// 4. Continuous `watch_direct_only` path guard
    /// 5. Explicit `GameBindPreamble` control stream selecting the target share FQDN
    /// 6. Pre-ACL per-`(peer, share.scope)` cancellation registration
    /// 7. TCP + 6-byte framed UDP bridging strictly to `share.target`
    pub async fn handle_connection(self: &Arc<Self>, conn: IrohPeerConnection) -> Result<()> {
        if conn.alpn() != ALPN_GAME {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"expected ALPN_GAME");
            return Err(HostdError::Protocol(format!(
                "expected ALPN_GAME, got {:?}",
                String::from_utf8_lossy(conn.alpn())
            )));
        }

        let peer = Ed25519PublicKey(conn.remote_peer_id());

        // Step 1: Register connection BEFORE Root-Pen ACL check!
        let _conn_guard = self
            .acl
            .register_and_authorize_connection(peer, Arc::new(conn.clone()))
            .await?;

        // Step 2: Authoritative 5 s Direct-Path Barrier (zero game bytes relayed!).
        enforce_server_direct_only(conn.inner()).await?;

        // Step 3: Start continuous direct-path monitor (closes conn immediately if direct path drops).
        let direct_guard = watch_direct_only(conn.clone().into_inner());
        let (mut direct_loss_rx, direct_abort) = direct_guard.into_parts();
        let _direct_abort_guard = AbortHandleOnDrop(direct_abort);

        // Step 4: Read explicit target share FQDN from the initial control bi-stream.
        let bind_res = tokio::select! {
            biased;
            _ = &mut direct_loss_rx => {
                return Err(HostdError::Net(hogman_net::NetError::DirectPathRequired));
            }
            res = tokio::time::timeout(GAME_BIND_TIMEOUT, read_game_bind_control(&conn)) => res,
        };

        let (share_fqdn, mut ack_send) = match bind_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"invalid game bind");
                return Err(err);
            }
            Err(_) => {
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"game bind timeout");
                return Err(HostdError::Protocol("game share bind timed out".to_owned()));
            }
        };

        let Some(route) = self.shares.load().get(&share_fqdn).cloned() else {
            let _ = ack_send.write_all(&[0x01]).await;
            let _ = ack_send.finish();
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"unknown game share");
            return Err(HostdError::Config(format!(
                "unknown game share {share_fqdn:?}"
            )));
        };

        // Step 5: Pre-ACL per-(peer, route.scope) registration BEFORE acknowledging bind!
        let session_guard = match self.acl.register_and_authorize(peer, route.scope).await {
            Ok(g) => g,
            Err(err) => {
                let _ = ack_send.write_all(&[0x02]).await;
                let _ = ack_send.finish();
                conn.close(HOSTD_CLOSE_CODE_REVOKED, b"game scope forbidden");
                return Err(err);
            }
        };

        // Step 5b: Re-check live DialGuard BEFORE acknowledging bind!
        if unmap_ip(route.target.ip()).is_loopback()
            && self
                .dial_guard
                .is_forbidden_loopback_port(route.target.port())
        {
            let _ = ack_send.write_all(&[0x02]).await;
            let _ = ack_send.finish();
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"upstream blocked by SSRF policy");
            return Err(HostdError::Ssrf(format!(
                "game target loopback port {} is a forbidden local daemon/proxy port",
                route.target.port()
            )));
        }

        // Acknowledge bind OK (`0x00`).
        ack_send.write_all(&[0x00]).await?;
        let _ = ack_send.finish();

        debug!(
            peer = %hex::encode(peer.as_bytes()),
            share = %route.fqdn,
            protocol = ?route.protocol,
            target = %route.target,
            "ALPN_GAME direct-only session authorized"
        );

        self.run_game_bridge(conn, route, session_guard.token(), direct_loss_rx)
            .await
    }

    /// Direct single-share entrypoint enforcing the exact same post-`incoming.await`
    /// Direct-Path Barrier, `watch_direct_only`, and Pre-ACL scope guard without
    /// requiring a separate bind control stream (useful for single-share sidecars & tests).
    pub async fn serve_connection_for_share(
        self: &Arc<Self>,
        conn: IrohPeerConnection,
        share_fqdn: &str,
    ) -> Result<()> {
        if conn.alpn() != ALPN_GAME {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"expected ALPN_GAME");
            return Err(HostdError::Protocol(format!(
                "expected ALPN_GAME, got {:?}",
                String::from_utf8_lossy(conn.alpn())
            )));
        }

        let peer = Ed25519PublicKey(conn.remote_peer_id());
        let _conn_guard = self
            .acl
            .register_and_authorize_connection(peer, Arc::new(conn.clone()))
            .await?;

        let key = share_fqdn.trim().to_ascii_lowercase();
        let Some(route) = self.shares.load().get(&key).cloned() else {
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"unknown game share");
            return Err(HostdError::Config(format!("unknown game share {key:?}")));
        };

        // Pre-ACL registration for route.scope!
        let session_guard = self.acl.register_and_authorize(peer, route.scope).await?;

        // Authoritative 5 s Direct-Path Barrier post-incoming.await!
        enforce_server_direct_only(conn.inner()).await?;

        // Start continuous direct-path watcher!
        let direct_guard = watch_direct_only(conn.clone().into_inner());
        let (direct_loss_rx, direct_abort) = direct_guard.into_parts();
        let _direct_abort_guard = AbortHandleOnDrop(direct_abort);

        self.run_game_bridge(conn, route, session_guard.token(), direct_loss_rx)
            .await
    }

    async fn run_game_bridge(
        &self,
        conn: IrohPeerConnection,
        route: Arc<GameShareRoute>,
        session_cancel: CancellationToken,
        mut direct_loss_rx: tokio::sync::oneshot::Receiver<DirectLossReason>,
    ) -> Result<()> {
        // Re-verify target IP against route SSRF policy AND live DialGuard before
        // starting any bridge tasks.
        let validated_ip = validate_upstream_ip(route.target.ip(), &route.upstream_policy)?;
        let target_addr = SocketAddr::new(validated_ip, route.target.port());
        if unmap_ip(target_addr.ip()).is_loopback()
            && self
                .dial_guard
                .is_forbidden_loopback_port(target_addr.port())
        {
            warn!(
                target = %target_addr,
                "refusing ALPN_GAME bridge to forbidden local daemon/proxy loopback port"
            );
            conn.close(HOSTD_CLOSE_CODE_REVOKED, b"upstream blocked by SSRF policy");
            return Err(HostdError::Ssrf(format!(
                "game target loopback port {} is a forbidden local daemon/proxy port",
                target_addr.port()
            )));
        }

        let bridge_cancel = session_cancel.child_token();
        let _bridge_cancel_guard = CancelOnDrop(bridge_cancel.clone());

        let _tcp_handle = if route.protocol.allows_tcp() {
            let conn_tcp = conn.clone();
            let cancel_tcp = bridge_cancel.clone();
            let max_streams = self.max_tcp_streams_per_conn;
            let dial_guard_tcp = self.dial_guard.clone();
            Some(AbortOnDrop(tokio::spawn(async move {
                bridge_tcp_streams(
                    conn_tcp,
                    target_addr,
                    max_streams,
                    dial_guard_tcp,
                    cancel_tcp,
                )
                .await;
            })))
        } else {
            None
        };

        let _udp_handle = if route.protocol.allows_udp() {
            let conn_udp = conn.clone();
            let cancel_udp = bridge_cancel.clone();
            let dial_guard_udp = self.dial_guard.clone();
            Some(AbortOnDrop(tokio::spawn(async move {
                if let Err(err) =
                    bridge_udp_datagrams(conn_udp, target_addr, dial_guard_udp, cancel_udp).await
                {
                    debug!(%err, target = %target_addr, "ALPN_GAME UDP bridge stopped");
                }
            })))
        } else {
            None
        };

        tokio::select! {
            biased;
            _ = session_cancel.cancelled() => {
                bridge_cancel.cancel();
                let (close_code, reason): (u32, &[u8]) = if self.acl.is_stopped() {
                    (HOSTD_CLOSE_CODE_REVOKED, b"host stopped")
                } else if self.acl.is_unverified_fail_closed() {
                    (HOSTD_CLOSE_CODE_REVOKED, b"unverified authority state")
                } else if self.acl.is_self_revoked() {
                    (HOSTD_CLOSE_CODE_REVOKED, b"game session revoked")
                } else if self.acl.is_frozen().await {
                    (HOSTD_CLOSE_CODE_FROZEN, b"pen frozen due to equivocation")
                } else if self.acl.is_pending_delete().await {
                    (HOSTD_CLOSE_CODE_PENDING_DELETE, b"pen pending deletion")
                } else {
                    (HOSTD_CLOSE_CODE_REVOKED, b"game session revoked")
                };
                conn.close(close_code, reason);
                Ok(())
            }
            loss = &mut direct_loss_rx => {
                bridge_cancel.cancel();
                match loss {
                    Ok(DirectLossReason::ConnectionClosed) | Err(_) => Ok(()),
                    Ok(DirectLossReason::DirectPathClosed | DirectLossReason::SelectedRelay) => {
                        conn.close(GAME_CLOSE_CODE_RELAY_FALLBACK, b"direct path lost");
                        Err(HostdError::Net(hogman_net::NetError::DirectPathRequired))
                    }
                }
            }
        }
    }
}

async fn read_game_bind_control(
    conn: &IrohPeerConnection,
) -> Result<(String, hogman_net::transport::NetSendStream)> {
    let (send, mut recv) = conn.accept_bi().await?;
    let preamble = GameBindPreamble::read_from(&mut recv).await?;
    Ok((preamble.share_fqdn, send))
}

/// Client helper that opens the initial `ALPN_GAME` bind control bi-stream and awaits
/// the host's 1-byte authorization status (`0x00` = authorized), bounded by
/// [`hogman_net::preamble::DEFAULT_PREAMBLE_READ_TIMEOUT`].
pub async fn send_game_bind_control(conn: &IrohPeerConnection, share_fqdn: &str) -> Result<()> {
    let preamble = GameBindPreamble::new(share_fqdn);
    tokio::time::timeout(hogman_net::preamble::DEFAULT_PREAMBLE_READ_TIMEOUT, async {
        let (mut send, mut recv) = conn.open_bi().await?;
        preamble.write_to(&mut send).await?;
        send.finish()?;

        let mut status = [0u8; 1];
        recv.read_exact(&mut status).await?;
        match GameBindStatus::from_byte(status[0]) {
            Some(GameBindStatus::Authorized) => Ok(()),
            Some(GameBindStatus::UnknownShare) => Err(HostdError::Config(format!(
                "remote host does not serve game share {share_fqdn:?}"
            ))),
            Some(GameBindStatus::Forbidden) => Err(HostdError::Forbidden(format!(
                "access denied to game share {share_fqdn:?}"
            ))),
            None => Err(HostdError::Protocol(format!(
                "unexpected game bind response code {}",
                status[0]
            ))),
        }
    })
    .await
    .map_err(|_| HostdError::Protocol("game share bind control timed out".to_owned()))?
}

async fn bridge_tcp_streams(
    conn: IrohPeerConnection,
    target_addr: SocketAddr,
    max_streams: usize,
    dial_guard: DialGuard,
    cancel: CancellationToken,
) {
    let sem = Arc::new(Semaphore::new(max_streams.max(1)));
    loop {
        let accepted = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            res = conn.accept_bi() => res,
        };
        let (send, recv) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                debug!(%err, "ALPN_GAME TCP accept_bi loop ended");
                break;
            }
        };

        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            let mut s = send;
            let mut r = recv;
            let _ = s.reset(HOSTD_CLOSE_CODE_REVOKED);
            let _ = r.stop(HOSTD_CLOSE_CODE_REVOKED);
            continue;
        };

        let stream_cancel = cancel.child_token();
        let stream_dial_guard = dial_guard.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut quic_stream = CancellableIrohBiStream::new(
                send,
                recv,
                stream_cancel.clone(),
                HOSTD_CLOSE_CODE_REVOKED,
            );
            if unmap_ip(target_addr.ip()).is_loopback()
                && stream_dial_guard.is_forbidden_loopback_port(target_addr.port())
            {
                warn!(
                    target = %target_addr,
                    "refusing ALPN_GAME TCP stream to forbidden local daemon/proxy loopback port"
                );
                stream_cancel.cancel();
                return;
            }
            let dial = tokio::select! {
                biased;
                _ = stream_cancel.cancelled() => return,
                res = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(target_addr)) => res,
            };
            let mut tcp = match dial {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    s
                }
                _ => {
                    stream_cancel.cancel();
                    return;
                }
            };

            tokio::select! {
                biased;
                _ = stream_cancel.cancelled() => {}
                _ = tokio::io::copy_bidirectional_with_sizes(&mut quic_stream, &mut tcp, 64 * 1024, 64 * 1024) => {}
            }
        });
    }
}

async fn bridge_udp_datagrams(
    conn: IrohPeerConnection,
    target_addr: SocketAddr,
    dial_guard: DialGuard,
    cancel: CancellationToken,
) -> Result<()> {
    if unmap_ip(target_addr.ip()).is_loopback()
        && dial_guard.is_forbidden_loopback_port(target_addr.port())
    {
        warn!(
            target = %target_addr,
            "refusing ALPN_GAME UDP bridge to forbidden local daemon/proxy loopback port"
        );
        return Err(HostdError::Ssrf(format!(
            "game UDP target loopback port {} is a forbidden local daemon/proxy port",
            target_addr.port()
        )));
    }
    let bind_addr = match target_addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let udp = UdpSocket::bind(bind_addr).await?;
    udp.connect(target_addr).await?;

    let mut reassembler = UdpReassembler::new();
    let mut fragmenter = UdpFragmenter::new();
    let mut local_buf = vec![0u8; UDP_FRAME_MAX_PAYLOAD + 64];
    let mut reap_interval = tokio::time::interval(REASSEMBLER_EXPIRY);
    reap_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Ok(());
            }
            _ = reap_interval.tick() => {
                reassembler.reap_expired(Instant::now());
            }
            dgram_res = conn.read_datagram() => {
                let frame = match dgram_res {
                    Ok(b) => b,
                    Err(err) => {
                        debug!(%err, "ALPN_GAME read_datagram ended");
                        return Ok(());
                    }
                };
                match reassembler.push_now(frame) {
                    Ok(Some(payload)) => {
                        if unmap_ip(target_addr.ip()).is_loopback()
                            && dial_guard.is_forbidden_loopback_port(target_addr.port())
                        {
                            warn!(
                                target = %target_addr,
                                "stopping ALPN_GAME UDP bridge: target port entered forbidden local daemon/proxy set"
                            );
                            return Err(HostdError::Ssrf(format!(
                                "game UDP target loopback port {} is a forbidden local daemon/proxy port",
                                target_addr.port()
                            )));
                        }
                        if let Err(err) = udp.send(&payload).await {
                            debug!(%err, target = %target_addr, "local game UDP send failed");
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        warn!(%err, "dropped malformed 6-byte UDP fragment");
                    }
                }
            }
            recv_res = udp.recv(&mut local_buf) => {
                let n = match recv_res {
                    Ok(n) => n,
                    Err(err) => {
                        debug!(%err, "local game UDP recv error");
                        continue;
                    }
                };
                if n > UDP_FRAME_MAX_PAYLOAD {
                    warn!(bytes = n, max = UDP_FRAME_MAX_PAYLOAD, "dropping oversized local game UDP datagram");
                    continue;
                }
                let Some(mds) = conn.max_datagram_size() else {
                    warn!("ALPN_GAME connection reports no QUIC datagram support");
                    continue;
                };
                match fragmenter.fragment(&local_buf[..n], mds) {
                    Ok(frames) => {
                        for frame in frames {
                            if let Err(err) = conn.send_datagram(frame) {
                                debug!(%err, "ALPN_GAME send_datagram failed");
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        warn!(%err, mds, bytes = n, "failed to fragment local game UDP datagram");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{SetCookieGuardMode, ShareScope};
    use crate::ssrf::IdentityHeaderConfig;
    use hogman_dag::{
        AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, Gmk, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
        WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
    };

    fn test_acl() -> Arc<AclController> {
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let host_sk = Ed25519SecretKey::generate().unwrap();
        let host_pk = host_sk.public_key();
        let host_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let host_pop = sign_device_pop(&host_sk, &group_id, &host_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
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
                pk_recovery: rec.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec.ek_recovery.clone(),
                enc_dk_recovery: rec.enc_dk_recovery.clone(),
                initial_device_pubkey: host_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek.clone(),
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rec.ek_recovery, &group_id, 1, 1, &rec.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &group_id,
                    1,
                    1,
                    1,
                    &owner_sk.public_key(),
                    &DirectorySnapshot::default(),
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec.sk_recovery,
                    group_id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        let state = AuthorityState::from_genesis(genesis).unwrap();
        AclController::new(state, host_pk, Some(host_sk)).unwrap()
    }

    fn game_share(addr: SocketAddr) -> ShareConfig {
        ShareConfig {
            fqdn: "mc--mypen.pens.example".to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Game {
                protocol: GameProtocol::TcpUdp,
                target: addr,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
            direct_only: false,
            forwarded_headers: true,
        }
    }

    #[test]
    fn register_share_enforces_d92_game_ports_and_loopback_policy_directly() {
        let acl = test_acl();
        let server = GameHostServer::new(Arc::clone(&acl), UpstreamPolicy::default());

        // Privileged ports (< 1024) must fail closed directly in register_share.
        for port in [0u16, 22, 80, 443, 1023] {
            let share = game_share(SocketAddr::from(([127, 0, 0, 1], port)));
            assert!(
                server.register_share(&share).is_err(),
                "privileged port {port} must be rejected directly by GameHostServer::register_share"
            );
        }

        // D-92 denylisted administrative/database ports must fail closed directly in register_share.
        for port in [2375u16, 2376, 3306, 5432, 6379, 6443, 27017] {
            let share = game_share(SocketAddr::from(([127, 0, 0, 1], port)));
            assert!(
                server.register_share(&share).is_err(),
                "D-92 denylisted port {port} must be rejected directly by GameHostServer::register_share"
            );
        }

        // LAN target rejected when allow_lan_upstreams = false (default).
        let lan_share = game_share(SocketAddr::from(([192, 168, 1, 42], 25565)));
        assert!(
            server.register_share(&lan_share).is_err(),
            "LAN game target must be rejected when allow_lan_upstreams = false"
        );
        assert_eq!(server.share_count(), 0);

        // Legitimate loopback unprivileged game port succeeds.
        let ok_share = game_share(SocketAddr::from(([127, 0, 0, 1], 25565)));
        server
            .register_share(&ok_share)
            .expect("valid loopback game port must register cleanly");
        assert_eq!(server.share_count(), 1);

        // LAN target succeeds when allow_lan_upstreams = true (still rejecting D-92 ports!).
        let lan_server = GameHostServer::new(
            acl,
            UpstreamPolicy {
                allow_lan_upstreams: true,
                allow_public_upstreams: false,
            },
        );
        assert!(lan_server.register_share(&lan_share).is_ok());
        assert!(
            lan_server
                .register_share(&game_share(SocketAddr::from(([192, 168, 1, 42], 5432))))
                .is_err(),
            "D-92 port must still be rejected even with allow_lan_upstreams = true"
        );
    }
}
