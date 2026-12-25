//! Upstream pen tunnel dialer abstractions, `iroh` bi-stream adapter, and
//! raw-byte TLS `ClientHello` SNI pinning.

use std::fmt;
use std::future::Future;
use std::io::{self, Cursor};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::sync::CancellationToken;

use hogman_dag::ALPN_WEB;
use hogman_dag::names::ShareLabel;
use hogman_net::endpoint::ManagedPenEndpoint;
use hogman_net::preamble::WebStreamPreamble;
use hogman_net::transport::{
    NetRecvStream, NetSendStream, PeerConnection, PeerEndpointAddr, PenTransport,
};

use super::{BlindProxyError, MAX_CLIENT_HELLO_BYTES, MAX_CLIENT_HELLO_RECORDS};

/// TLS record content type for Handshake records (RFC 8446 §5.1).
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;

/// TLS legacy record major version byte (`0x03` for TLS 1.0/1.1/1.2/1.3).
const TLS_LEGACY_MAJOR_VERSION: u8 = 0x03;

/// Bidirectional stream to an upstream pen host (`iroh` bi-stream or loopback test stream).
pub trait PenTunnelStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> PenTunnelStream for T {}

/// Type-erased upstream tunnel stream.
pub type BoxedPenTunnelStream = Box<dyn PenTunnelStream>;

/// Boxed `Send` future alias for [`PenTunnelDialer`].
pub type DialFuture<'a> =
    Pin<Box<dyn Future<Output = Result<BoxedPenTunnelStream, BlindProxyError>> + Send + 'a>>;

/// Abstraction for dialing an upstream tunnel for a validated V2 share FQDN.
///
/// Both real `hogman-net` `iroh::Endpoint` (`ALPN_WEB`) bi-streams and deterministic
/// loopback Gate 3 tests implement this trait directly.
pub trait PenTunnelDialer: fmt::Debug + Send + Sync + 'static {
    /// Opens an upstream bidirectional byte stream to the host serving `target` (`fqdn`).
    fn dial_share(&self, target: ShareLabel, fqdn: String) -> DialFuture<'_>;
}

/// Joins separate `hogman-net` send and receive halves into a single [`PenTunnelStream`].
pub struct JoinedBiStream {
    send: NetSendStream,
    recv: NetRecvStream,
}

impl fmt::Debug for JoinedBiStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinedBiStream").finish_non_exhaustive()
    }
}

impl JoinedBiStream {
    /// Creates a bidirectional stream adapter from `(NetSendStream, NetRecvStream)`.
    pub fn new(send: NetSendStream, recv: NetRecvStream) -> Self {
        Self { send, recv }
    }
}

impl AsyncRead for JoinedBiStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for JoinedBiStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

/// Callback resolving a validated [`ShareLabel`] to the target host's [`PeerEndpointAddr`].
pub trait ShareHostResolver: fmt::Debug + Send + Sync + 'static {
    fn resolve_host(&self, label: &ShareLabel) -> Option<PeerEndpointAddr>;
}

/// Optional callback returning canonical CBOR Layer-0 gossip entries to attach to
/// outgoing `ALPN_WEB` [`WebStreamPreamble`] headers.
pub type GossipProvider = Arc<dyn Fn() -> Vec<Vec<u8>> + Send + Sync + 'static>;

/// Callback opening an in-process self-dial `ALPN_WEB` stream on the local embedded host.
/// Deliberately takes NO `peer_pubkey` argument: the embedded host always binds self-dial
/// identity strictly to `hostd.endpoint().local_peer_id()`.
///
/// Returns the child [`CancellationToken`] wired into `handle_self_dial_web_stream` so the
/// caller's [`SelfDialClientStream`] drop guard immediately cancels the spawned self-dial task
/// whenever the client stream drops or fails preamble transmission (`P1-2`).
pub type SelfDialOpener = Arc<
    dyn Fn(tokio::io::DuplexStream) -> Result<CancellationToken, BlindProxyError>
        + Send
        + Sync
        + 'static,
>;

/// Client half of an in-process self-dial `tokio::io::duplex` stream paired with the server
/// task's [`CancellationToken`]. Dropping this stream immediately cancels `self.cancel` so
/// abandoned or slow-backend self-dial tasks release both per-share and per-peer permits
/// promptly with zero leak (`P1-2`).
struct SelfDialClientStream {
    inner: tokio::io::DuplexStream,
    cancel: CancellationToken,
}

impl fmt::Debug for SelfDialClientStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelfDialClientStream")
            .field("cancelled", &self.cancel.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl Drop for SelfDialClientStream {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl AsyncRead for SelfDialClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SelfDialClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Production [`PenTunnelDialer`] backed by a per-pen `hogman-net` [`ManagedPenEndpoint`].
pub struct IrohPenTunnelDialer {
    endpoint: Arc<ManagedPenEndpoint>,
    resolver: Arc<dyn ShareHostResolver>,
    gossip_provider: Option<GossipProvider>,
    self_dial_opener: Option<SelfDialOpener>,
}

impl fmt::Debug for IrohPenTunnelDialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohPenTunnelDialer")
            .field("pen_id", &self.endpoint.pen_id())
            .field("has_gossip_provider", &self.gossip_provider.is_some())
            .field("has_self_dial_opener", &self.self_dial_opener.is_some())
            .finish_non_exhaustive()
    }
}

impl IrohPenTunnelDialer {
    /// Constructs a new `iroh`-backed tunnel dialer for one active pen.
    pub fn new(endpoint: Arc<ManagedPenEndpoint>, resolver: Arc<dyn ShareHostResolver>) -> Self {
        Self {
            endpoint,
            resolver,
            gossip_provider: None,
            self_dial_opener: None,
        }
    }

    /// Attaches an optional Layer-0 peer gossip provider for outgoing `ALPN_WEB` streams.
    pub fn with_gossip_provider(mut self, provider: GossipProvider) -> Self {
        self.gossip_provider = Some(provider);
        self
    }

    /// Attaches an optional in-process self-dial opener for shares hosted on this device (`G1`).
    pub fn with_self_dial_opener(mut self, opener: SelfDialOpener) -> Self {
        self.self_dial_opener = Some(opener);
        self
    }
}

impl PenTunnelDialer for IrohPenTunnelDialer {
    fn dial_share(&self, target: ShareLabel, fqdn: String) -> DialFuture<'_> {
        Box::pin(async move {
            let host_addr = self.resolver.resolve_host(&target).ok_or_else(|| {
                BlindProxyError::UpstreamDial(format!(
                    "no active host registered for share '{target}'"
                ))
            })?;
            if host_addr.peer_id == self.endpoint.local_peer_id() {
                let opener = self.self_dial_opener.as_ref().ok_or_else(|| {
                    BlindProxyError::UpstreamDial(
                        "self-dial share is not hosted on this device".to_owned(),
                    )
                })?;
                let (client_half, server_half) = tokio::io::duplex(64 * 1024);
                let stream_cancel = (opener)(server_half)?;
                // Wrap immediately so any error or cancellation during `preamble.write_to`
                // or `flush` drops `client_stream` and cancels the spawned server task.
                let mut client_stream = SelfDialClientStream {
                    inner: client_half,
                    cancel: stream_cancel,
                };
                let gossip_entries_cbor = self
                    .gossip_provider
                    .as_ref()
                    .map(|f| f())
                    .unwrap_or_default();
                let preamble = WebStreamPreamble {
                    target_fqdn: fqdn,
                    gossip_entries_cbor,
                };
                preamble
                    .write_to(&mut client_stream)
                    .await
                    .map_err(|err| BlindProxyError::UpstreamDial(err.to_string()))?;
                client_stream
                    .flush()
                    .await
                    .map_err(|err| BlindProxyError::UpstreamDial(err.to_string()))?;
                return Ok(Box::new(client_stream) as BoxedPenTunnelStream);
            }
            let conn = self
                .endpoint
                .connect(host_addr, ALPN_WEB)
                .await
                .map_err(|err| BlindProxyError::UpstreamDial(err.to_string()))?;
            let (mut send, recv) = conn
                .open_bi()
                .await
                .map_err(|err| BlindProxyError::UpstreamDial(err.to_string()))?;
            let gossip_entries_cbor = self
                .gossip_provider
                .as_ref()
                .map(|f| f())
                .unwrap_or_default();
            let preamble = WebStreamPreamble {
                target_fqdn: fqdn,
                gossip_entries_cbor,
            };
            preamble
                .write_to(&mut send)
                .await
                .map_err(|err| BlindProxyError::UpstreamDial(err.to_string()))?;
            Ok(Box::new(JoinedBiStream::new(send, recv)) as BoxedPenTunnelStream)
        })
    }
}

/// Output of raw-byte tee + `rustls::server::Acceptor` SNI inspection.
#[derive(Debug)]
pub struct InspectedClientHello {
    /// Extracted TLS SNI hostname from the client's `ClientHello`.
    pub sni: String,
    /// Complete raw bytes read from the client (including all `ClientHello` records
    /// and any trailing / TLS 1.3 0-RTT bytes), ready to flush verbatim upstream.
    pub raw_tee_bytes: Vec<u8>,
    /// Number of TLS Handshake records parsed to complete the `ClientHello`.
    pub record_count: usize,
}

/// Reads raw client TLS bytes into a bounded tee buffer (`<= max_bytes`, `<= max_records`,
/// bounded by `timeout`), feeds complete TLS Handshake records into `rustls::server::Acceptor`,
/// verifies exact case-insensitive `CONNECT host == SNI`, and returns the full untouched
/// raw tee buffer for verbatim upstream flushing.
pub async fn inspect_and_pin_client_hello<S: AsyncRead + Unpin>(
    stream: &mut S,
    expected_connect_host: &str,
    max_bytes: usize,
    max_records: usize,
    timeout: Duration,
) -> Result<InspectedClientHello, BlindProxyError> {
    let max_bytes = max_bytes.min(MAX_CLIENT_HELLO_BYTES);
    let max_records = max_records.min(MAX_CLIENT_HELLO_RECORDS);

    let fut = inspect_client_hello_inner(stream, expected_connect_host, max_bytes, max_records);
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| BlindProxyError::ClientHelloTimeout)?
}

async fn inspect_client_hello_inner<S: AsyncRead + Unpin>(
    stream: &mut S,
    expected_connect_host: &str,
    max_bytes: usize,
    max_records: usize,
) -> Result<InspectedClientHello, BlindProxyError> {
    let mut tee_buf: Vec<u8> = Vec::with_capacity(4096.min(max_bytes));
    let mut acceptor = rustls::server::Acceptor::default();
    let mut record_cursor: usize = 0;
    let mut record_count: usize = 0;
    let mut scratch = [0u8; 4096];

    loop {
        // Process as many complete TLS Handshake records as are currently available in tee_buf.
        while tee_buf.len().saturating_sub(record_cursor) >= 5 {
            let content_type = tee_buf[record_cursor];
            let legacy_major = tee_buf[record_cursor + 1];
            let payload_len =
                u16::from_be_bytes([tee_buf[record_cursor + 3], tee_buf[record_cursor + 4]])
                    as usize;

            if content_type != TLS_CONTENT_TYPE_HANDSHAKE {
                return Err(BlindProxyError::InvalidTlsRecord(format!(
                    "expected TLS Handshake record (0x16), got 0x{content_type:02x}"
                )));
            }
            if legacy_major != TLS_LEGACY_MAJOR_VERSION {
                return Err(BlindProxyError::InvalidTlsRecord(format!(
                    "unexpected TLS record major version 0x{legacy_major:02x}"
                )));
            }
            if payload_len == 0 {
                return Err(BlindProxyError::InvalidTlsRecord(
                    "empty TLS Handshake record rejected".to_string(),
                ));
            }

            let record_end = record_cursor.saturating_add(5).saturating_add(payload_len);
            if record_end > max_bytes {
                return Err(BlindProxyError::ClientHelloTooLarge { max: max_bytes });
            }
            if record_count >= max_records {
                return Err(BlindProxyError::TooManyTlsRecords { max: max_records });
            }

            // Wait until the entire record body has arrived before feeding it to rustls.
            if tee_buf.len() < record_end {
                break;
            }

            let record_slice = &tee_buf[record_cursor..record_end];
            let mut cursor = Cursor::new(record_slice);
            while (cursor.position() as usize) < record_slice.len() {
                let n = acceptor.read_tls(&mut cursor).map_err(|err| {
                    BlindProxyError::InvalidTlsRecord(format!("rustls read_tls failed: {err}"))
                })?;
                if n == 0 {
                    return Err(BlindProxyError::InvalidTlsRecord(
                        "rustls Acceptor stalled reading Handshake record".to_string(),
                    ));
                }
            }

            record_cursor = record_end;
            record_count += 1;

            match acceptor.accept() {
                Ok(Some(accepted)) => {
                    let sni = accepted
                        .client_hello()
                        .server_name()
                        .ok_or(BlindProxyError::MissingSni)?
                        .to_string();

                    if !sni.eq_ignore_ascii_case(expected_connect_host) {
                        return Err(BlindProxyError::SniMismatch {
                            connect_host: expected_connect_host.to_string(),
                            sni,
                        });
                    }

                    return Ok(InspectedClientHello {
                        sni,
                        raw_tee_bytes: tee_buf,
                        record_count,
                    });
                }
                Ok(None) => {
                    // Fragmented ClientHello spans multiple TLS records; continue loop.
                }
                Err((err, _alert)) => {
                    return Err(BlindProxyError::InvalidTlsRecord(format!(
                        "rustls Acceptor rejected ClientHello: {err}"
                    )));
                }
            }
        }

        // Need more bytes from the client; enforce hard <= max_bytes tee buffer cap.
        let remaining = max_bytes.saturating_sub(tee_buf.len());
        if remaining == 0 {
            return Err(BlindProxyError::ClientHelloTooLarge { max: max_bytes });
        }
        let to_read = remaining.min(scratch.len());
        let n = stream.read(&mut scratch[..to_read]).await?;
        if n == 0 {
            return Err(BlindProxyError::InvalidTlsRecord(
                "client closed connection before completing TLS ClientHello".to_string(),
            ));
        }
        tee_buf.extend_from_slice(&scratch[..n]);
    }
}
