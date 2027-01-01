//! Transport value types and concrete `iroh` connection/stream wrappers.
//!
//! Higher workspace crates (`hogman-cli`, `hogman-daemon`, `hogman-hostd`, `hogman-mobile`)
//! use [`PeerEndpointAddr`], [`IrohPeerConnection`], [`NetSendStream`], and [`NetRecvStream`]
//! directly without duplicating `iroh`/`noq` plumbing.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use iroh::{EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use url::Url;

use crate::{NetError, Result};

/// Boxed `Send` future alias used by object-safe callbacks such as [`crate::endpoint::RevocationVerifier`].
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

    /// Consumes this wrapper and returns the underlying `iroh` [`iroh::endpoint::SendStream`].
    pub fn into_inner(self) -> iroh::endpoint::SendStream {
        self.inner
    }

    /// Numeric QUIC stream identifier of this send half.
    pub fn stream_id(&self) -> u64 {
        u64::from(self.inner.id())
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

    /// Pins this send stream to transmit `STREAM` frames strictly on `path_id`
    /// (`noq::StreamAffinity::Sticky(path_id)`).
    pub fn pin_to_path(&self, path_id: iroh::endpoint::PathId) -> Result<()> {
        crate::direct::pin_send_stream_to_path(&self.inner, path_id)
    }

    /// Pins this send stream strictly to `conn`'s currently selected direct IP path with a
    /// post-pin freshness check, failing closed (`StreamAffinity::Block` +
    /// [`NetError::DirectPathRequired`]) if no direct IP path is selected.
    pub fn pin_to_direct_path(&self, conn: &IrohPeerConnection) -> Result<iroh::endpoint::PathId> {
        crate::direct::pin_send_stream_to_direct_path(conn.inner(), &self.inner)
    }

    /// Blocks this send stream from scheduling any further `STREAM` frames on any path
    /// (`noq::StreamAffinity::Block`).
    pub fn block_sending(&self) -> Result<()> {
        crate::direct::block_send_stream(&self.inner)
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

    /// Consumes this wrapper and returns the underlying `iroh` [`iroh::endpoint::RecvStream`].
    pub fn into_inner(self) -> iroh::endpoint::RecvStream {
        self.inner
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

/// Peer-to-peer QUIC connection backed by an `iroh::endpoint::Connection`.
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

    /// Authenticated Ed25519 identity of the remote peer.
    pub fn remote_peer_id(&self) -> PeerId {
        endpoint_id_to_peer_id(self.inner.remote_id())
    }

    /// Negotiated ALPN protocol bytes.
    pub fn alpn(&self) -> &[u8] {
        self.inner.alpn()
    }

    /// Current maximum QUIC application datagram size, if enabled.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.inner.max_datagram_size()
    }

    /// Sends one unreliable QUIC application datagram.
    pub fn send_datagram(&self, payload: Bytes) -> Result<()> {
        self.inner
            .send_datagram(payload)
            .map_err(|err| NetError::Connection(format!("send_datagram failed: {err}")))
    }

    /// Reads the next unreliable QUIC application datagram.
    pub async fn read_datagram(&self) -> Result<Bytes> {
        self.inner
            .read_datagram()
            .await
            .map_err(|err| NetError::Connection(format!("read_datagram failed: {err}")))
    }

    /// Opens a new bidirectional stream to the peer.
    pub async fn open_bi(&self) -> Result<(NetSendStream, NetRecvStream)> {
        let (send, recv) = self
            .inner
            .open_bi()
            .await
            .map_err(|err| NetError::Connection(format!("open_bi failed: {err}")))?;
        Ok((NetSendStream::new(send), NetRecvStream::new(recv)))
    }

    /// Accepts the next bidirectional stream initiated by the peer.
    pub async fn accept_bi(&self) -> Result<(NetSendStream, NetRecvStream)> {
        let (send, recv) = self
            .inner
            .accept_bi()
            .await
            .map_err(|err| NetError::Connection(format!("accept_bi failed: {err}")))?;
        Ok((NetSendStream::new(send), NetRecvStream::new(recv)))
    }

    /// Immediately closes the connection with an application error code and reason.
    pub fn close(&self, error_code: u32, reason: &[u8]) {
        self.inner
            .close(iroh::endpoint::VarInt::from_u32(error_code), reason);
    }

    /// Returns `true` if the connection is already closed.
    pub fn is_closed(&self) -> bool {
        self.inner.close_reason().is_some()
    }

    /// Returns the [`iroh::endpoint::PathId`] of the currently selected direct IP path, if any.
    pub fn selected_direct_path_id(&self) -> Option<iroh::endpoint::PathId> {
        crate::direct::selected_direct_path_id(&self.inner)
    }
}
