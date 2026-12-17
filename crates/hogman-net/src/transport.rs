//! Internal transport traits isolating `iroh` and `noq` types from higher crates.
//!
//! Higher workspace crates (`hogman-cli`, `hogman-hostd`, `hogman-mobile`) talk
//! through [`PenTransport`], [`PeerConnection`], and [`PathStatusInfo`] so QUIC
//! and NAT-traversal library types remain encapsulated inside `hogman-net`.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use iroh::{EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use url::Url;

use crate::{NetError, Result};

/// Boxed `Send` future alias used by object-friendly transport traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 32-byte opaque pen identifier (`GroupID`).
pub type PenId = [u8; 32];

/// 32-byte Ed25519 peer public key (`EndpointId`).
pub type PeerId = [u8; 32];

/// Converts raw 32-byte [`PeerId`] into an `iroh::EndpointId`.
pub fn peer_id_to_endpoint_id(peer_id: &PeerId) -> Result<EndpointId> {
    EndpointId::from_bytes(peer_id)
        .map_err(|err| NetError::Endpoint(format!("invalid peer id: {err}")))
}

/// Extracts raw 32-byte [`PeerId`] from an `iroh::EndpointId`.
pub fn endpoint_id_to_peer_id(id: EndpointId) -> PeerId {
    *id.as_bytes()
}

/// Transport-agnostic addressing information for dialing a remote peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEndpointAddr {
    pub peer_id: PeerId,
    pub relay_urls: Vec<Url>,
    pub direct_addrs: Vec<SocketAddr>,
}

impl PeerEndpointAddr {
    /// Creates an address with only the peer's public identity.
    pub fn new(peer_id: PeerId) -> Self {
        Self {
            peer_id,
            relay_urls: Vec::new(),
            direct_addrs: Vec::new(),
        }
    }

    /// Appends a relay URL hint.
    pub fn with_relay_url(mut self, relay_url: Url) -> Self {
        self.relay_urls.push(relay_url);
        self
    }

    /// Appends a direct socket address hint.
    pub fn with_direct_addr(mut self, addr: SocketAddr) -> Self {
        self.direct_addrs.push(addr);
        self
    }

    /// Converts into an `iroh::EndpointAddr`.
    pub fn to_iroh_addr(&self) -> Result<EndpointAddr> {
        let id = peer_id_to_endpoint_id(&self.peer_id)?;
        let mut addrs = Vec::with_capacity(self.relay_urls.len() + self.direct_addrs.len());
        for relay in &self.relay_urls {
            let relay_url: RelayUrl = relay.clone().into();
            addrs.push(TransportAddr::Relay(relay_url));
        }
        for sock in &self.direct_addrs {
            addrs.push(TransportAddr::Ip(*sock));
        }
        Ok(EndpointAddr::from_parts(id, addrs))
    }
}

impl From<EndpointAddr> for PeerEndpointAddr {
    fn from(addr: EndpointAddr) -> Self {
        let peer_id = endpoint_id_to_peer_id(addr.id);
        let relay_urls = addr
            .relay_urls()
            .map(|r| Url::from(r.clone()))
            .collect::<Vec<_>>();
        let direct_addrs = addr.ip_addrs().copied().collect::<Vec<_>>();
        Self {
            peer_id,
            relay_urls,
            direct_addrs,
        }
    }
}

/// High-level classification of a network path on a peer connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    DirectIp,
    Relay,
    Custom,
}

impl PathKind {
    pub(crate) fn from_transport_addr(addr: &TransportAddr) -> Self {
        if addr.is_ip() {
            Self::DirectIp
        } else if addr.is_relay() {
            Self::Relay
        } else {
            Self::Custom
        }
    }
}

/// Snapshot metadata for a single active network path on a [`PeerConnection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathStatusInfo {
    pub kind: PathKind,
    pub is_selected: bool,
    pub remote_addr: String,
    pub rtt: Option<Duration>,
}

/// Snapshot of all currently open paths on a [`PeerConnection`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectionPathSnapshot {
    pub paths: Vec<PathStatusInfo>,
}

impl ConnectionPathSnapshot {
    /// Returns `true` when the currently selected transmission path is a direct IP path.
    pub fn has_selected_direct(&self) -> bool {
        self.paths
            .iter()
            .any(|p| p.is_selected && p.kind == PathKind::DirectIp)
    }

    /// Returns `true` when any open path is direct IP (even if not yet selected).
    pub fn has_any_direct(&self) -> bool {
        self.paths.iter().any(|p| p.kind == PathKind::DirectIp)
    }

    /// Returns `true` when the currently selected path is a relay path.
    pub fn is_relay_selected(&self) -> bool {
        self.paths
            .iter()
            .any(|p| p.is_selected && p.kind == PathKind::Relay)
    }
}

/// Transport-agnostic path lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionPathEvent {
    Opened { kind: PathKind, remote_addr: String },
    Closed { kind: PathKind, remote_addr: String },
    Selected { kind: PathKind, remote_addr: String },
    Lagged { missed: u64 },
}

/// Status of one configured home relay for a pen endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeRelayInfo {
    pub url: Url,
    pub connected: bool,
    pub auth_denied_reason: Option<String>,
    pub protocol_incompatible: bool,
    pub last_error: Option<String>,
}

/// Encapsulated bidirectional send half isolating `iroh`/`noq` stream types.
pub struct NetSendStream {
    inner: iroh::endpoint::SendStream,
}

impl fmt::Debug for NetSendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetSendStream").finish_non_exhaustive()
    }
}

impl NetSendStream {
    pub(crate) fn new(inner: iroh::endpoint::SendStream) -> Self {
        Self { inner }
    }

    /// Marks the send stream as cleanly finished.
    pub fn finish(&mut self) -> Result<()> {
        self.inner
            .finish()
            .map_err(|err| NetError::Connection(format!("stream finish failed: {err}")))
    }

    /// Immediately resets the send stream with an application error code.
    pub fn reset(&mut self, error_code: u32) -> Result<()> {
        self.inner
            .reset(iroh::endpoint::VarInt::from_u32(error_code))
            .map_err(|err| NetError::Connection(format!("stream reset failed: {err}")))
    }
}

impl AsyncWrite for NetSendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner)
            .poll_write(cx, buf)
            .map_err(std::io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Encapsulated bidirectional receive half isolating `iroh`/`noq` stream types.
pub struct NetRecvStream {
    inner: iroh::endpoint::RecvStream,
}

impl fmt::Debug for NetRecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetRecvStream").finish_non_exhaustive()
    }
}

impl NetRecvStream {
    pub(crate) fn new(inner: iroh::endpoint::RecvStream) -> Self {
        Self { inner }
    }

    /// Signals the peer to stop transmitting on this stream with an application error code.
    pub fn stop(&mut self, error_code: u32) -> Result<()> {
        self.inner
            .stop(iroh::endpoint::VarInt::from_u32(error_code))
            .map_err(|err| NetError::Connection(format!("stream stop failed: {err}")))
    }
}

impl AsyncRead for NetRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

/// Abstract peer-to-peer QUIC connection hiding `iroh`/`noq` internals.
pub trait PeerConnection: fmt::Debug + Send + Sync + 'static {
    /// Authenticated Ed25519 identity of the remote peer.
    fn remote_peer_id(&self) -> PeerId;

    /// Negotiated ALPN protocol bytes.
    fn alpn(&self) -> &[u8];

    /// Snapshot of currently active paths and selection state.
    fn path_snapshot(&self) -> ConnectionPathSnapshot;

    /// Current maximum QUIC application datagram size, if enabled.
    fn max_datagram_size(&self) -> Option<usize>;

    /// Sends one unreliable QUIC application datagram.
    fn send_datagram(&self, payload: Bytes) -> Result<()>;

    /// Reads the next unreliable QUIC application datagram.
    fn read_datagram(&self) -> BoxFuture<'_, Result<Bytes>>;

    /// Opens a new bidirectional stream to the peer.
    fn open_bi(&self) -> BoxFuture<'_, Result<(NetSendStream, NetRecvStream)>>;

    /// Accepts the next bidirectional stream initiated by the peer.
    fn accept_bi(&self) -> BoxFuture<'_, Result<(NetSendStream, NetRecvStream)>>;

    /// Immediately closes the connection with an application error code and reason.
    fn close(&self, error_code: u32, reason: &[u8]);

    /// Returns `true` if the connection is already closed.
    fn is_closed(&self) -> bool;
}

/// Abstract per-pen transport endpoint hiding `iroh::Endpoint`.
pub trait PenTransport: fmt::Debug + Send + Sync + 'static {
    type Conn: PeerConnection;

    /// Local peer public key for this pen.
    fn local_peer_id(&self) -> PeerId;

    /// Current local addressing snapshot (direct sockets + home relays).
    fn local_addr(&self) -> PeerEndpointAddr;

    /// Snapshot of current home relay connection statuses.
    fn home_relays(&self) -> Vec<HomeRelayInfo>;

    /// Opens a standard connection using the specified ALPN.
    fn connect(&self, addr: PeerEndpointAddr, alpn: &[u8]) -> BoxFuture<'_, Result<Self::Conn>>;

    /// Opens a dedicated `ALPN_GAME` direct-only connection on this same endpoint.
    fn connect_game(&self, addr: PeerEndpointAddr) -> BoxFuture<'_, Result<Self::Conn>>;

    /// Accepts the next incoming peer connection (`None` once closed).
    fn accept(&self) -> BoxFuture<'_, Option<Result<Self::Conn>>>;

    /// Reconciles the endpoint's relay map strictly to the authoritative `allowed_relay_urls`.
    fn sync_allowed_relays(&self, allowed_relay_urls: Vec<Url>) -> BoxFuture<'_, Result<()>>;

    /// Notifies the transport of an OS network interface transition.
    fn network_change(&self) -> BoxFuture<'_, ()>;

    /// Gracefully shuts down the underlying endpoint.
    fn close(&self) -> BoxFuture<'_, ()>;
}

/// Concrete [`PeerConnection`] backed by an `iroh::endpoint::Connection`.
#[derive(Clone)]
pub struct IrohPeerConnection {
    inner: iroh::endpoint::Connection,
}

impl fmt::Debug for IrohPeerConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohPeerConnection")
            .field("remote_peer", &self.inner.remote_id().fmt_short().to_string())
            .field("alpn", &String::from_utf8_lossy(self.inner.alpn()))
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl IrohPeerConnection {
    /// Wraps an established `iroh::endpoint::Connection`.
    pub fn new(inner: iroh::endpoint::Connection) -> Self {
        Self { inner }
    }

    /// Borrows the underlying `iroh::endpoint::Connection` for advanced transport helpers.
    pub fn inner(&self) -> &iroh::endpoint::Connection {
        &self.inner
    }

    /// Consumes the wrapper and returns the underlying `iroh::endpoint::Connection`.
    pub fn into_inner(self) -> iroh::endpoint::Connection {
        self.inner
    }
}

impl PeerConnection for IrohPeerConnection {
    fn remote_peer_id(&self) -> PeerId {
        endpoint_id_to_peer_id(self.inner.remote_id())
    }

    fn alpn(&self) -> &[u8] {
        self.inner.alpn()
    }

    fn path_snapshot(&self) -> ConnectionPathSnapshot {
        let paths = self
            .inner
            .paths()
            .iter()
            .map(|p| PathStatusInfo {
                kind: PathKind::from_transport_addr(p.remote_addr()),
                is_selected: p.is_selected(),
                remote_addr: p.remote_addr().to_string(),
                rtt: Some(p.rtt()),
            })
            .collect();
        ConnectionPathSnapshot { paths }
    }

    fn max_datagram_size(&self) -> Option<usize> {
        self.inner.max_datagram_size()
    }

    fn send_datagram(&self, payload: Bytes) -> Result<()> {
        self.inner
            .send_datagram(payload)
            .map_err(|err| NetError::Connection(format!("send_datagram failed: {err}")))
    }

    fn read_datagram(&self) -> BoxFuture<'_, Result<Bytes>> {
        Box::pin(async move {
            self.inner
                .read_datagram()
                .await
                .map_err(|err| NetError::Connection(format!("read_datagram failed: {err}")))
        })
    }

    fn open_bi(&self) -> BoxFuture<'_, Result<(NetSendStream, NetRecvStream)>> {
        Box::pin(async move {
            let (send, recv) = self
                .inner
                .open_bi()
                .await
                .map_err(|err| NetError::Connection(format!("open_bi failed: {err}")))?;
            Ok((NetSendStream::new(send), NetRecvStream::new(recv)))
        })
    }

    fn accept_bi(&self) -> BoxFuture<'_, Result<(NetSendStream, NetRecvStream)>> {
        Box::pin(async move {
            let (send, recv) = self
                .inner
                .accept_bi()
                .await
                .map_err(|err| NetError::Connection(format!("accept_bi failed: {err}")))?;
            Ok((NetSendStream::new(send), NetRecvStream::new(recv)))
        })
    }

    fn close(&self, error_code: u32, reason: &[u8]) {
        self.inner
            .close(iroh::endpoint::VarInt::from_u32(error_code), reason);
    }

    fn is_closed(&self) -> bool {
        self.inner.close_reason().is_some()
    }
}
