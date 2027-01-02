//! Cross-platform client primitives for Core Primitive #3 — Ephemeral Peer-Authenticated
//! `ALPN_STREAM` listeners & dialers over `<state_dir>/ipc.sock` (Unix) and
//! `\\.\pipe\hogman-ipc-<32-hex>` (Windows).
//!
//! Consumed by `hogman-cli` (`hogman stream listen/dial`) and isolated leaf crates
//! (such as `hogman-send`), giving every caller a single unified `AsyncRead + AsyncWrite`
//! byte stream ([`EphemeralStreamIo`]) that transparently runs raw kernel half-close on Unix
//! and 5-byte `win_stdio_v1` framing ([`FramedWinPipeIo`]) on Windows.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};
use zeroize::Zeroizing;

use hogman_dag::{Ed25519PublicKey, GroupId};
pub use hogman_net::stream::EphemeralStreamToken;

use crate::ipc_transport::{
    LOCAL_IPC_CONNECT_TIMEOUT, LOCAL_IPC_RESPONSE_TIMEOUT, LocalIpcClientError, LocalIpcStream,
    MAX_LOCAL_IPC_RESPONSE_BYTES, connect_local_ipc, local_ipc_stream_framing,
    read_bounded_ipc_line, write_ipc_json_line,
};
use crate::win_pipe_frame::FramedWinPipeIo;
#[cfg(unix)]
use crate::win_pipe_frame::IPC_FRAMING_RAW;
#[cfg(windows)]
use crate::win_pipe_frame::IPC_FRAMING_WIN_STDIO_V1;

/// Minimum ephemeral listener TTL in seconds (`5 s`).
pub const EPHEMERAL_STREAM_MIN_TTL_SECS: u64 = 5;

/// Maximum ephemeral listener TTL in seconds (`600 s`).
pub const EPHEMERAL_STREAM_MAX_TTL_SECS: u64 = 600;

/// Default ephemeral listener TTL in seconds (`300 s`).
pub const EPHEMERAL_STREAM_DEFAULT_TTL_SECS: u64 = 300;

/// Hard upper bound on `max_connections` for a single ephemeral listener (`16`).
pub const EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP: u8 = 16;

/// Maximum time an accepted `max_connections > 1` stream waits to be claimed via
/// `ephemeral_stream_accept` (`10 s`).
pub const EPHEMERAL_STREAM_ACCEPT_CLAIM_TIMEOUT_SECS: u64 = 10;

/// Verified Layer-0 + Layer-1 remote peer identity reported by `hogman daemon` when an
/// ephemeral stream is accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRemotePeer {
    pub peer_id: Ed25519PublicKey,
    pub handle: Option<String>,
    pub device_name: Option<String>,
    pub member_id: Option<[u8; 16]>,
    pub relayed: bool,
}

/// Parameters for registering an ephemeral peer-authenticated `ALPN_STREAM` listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralListenParams {
    pub group_id: GroupId,
    pub allowed_peers: Vec<Ed25519PublicKey>,
    pub direct_only: bool,
    pub ttl_secs: u64,
    pub max_connections: u8,
}

impl EphemeralListenParams {
    /// Builds single-use, direct-only default listen parameters (`ttl_secs = 300`, `max_connections = 1`).
    pub fn single_peer(group_id: GroupId, allowed_peer: Ed25519PublicKey) -> Self {
        Self {
            group_id,
            allowed_peers: vec![allowed_peer],
            direct_only: true,
            ttl_secs: EPHEMERAL_STREAM_DEFAULT_TTL_SECS,
            max_connections: 1,
        }
    }
}

/// Metadata returned on Line 1 (`event: "listening"`) after registering an ephemeral listener.
///
/// Redacts `token` and `accept_secret_hex` in [`fmt::Debug`].
#[derive(Clone)]
pub struct EphemeralListeningInfo {
    pub listener_id: String,
    pub token: EphemeralStreamToken,
    pub expires_at_unix: i64,
    pub framing: String,
    pub accept_secret_hex: Option<Zeroizing<String>>,
}

impl fmt::Debug for EphemeralListeningInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralListeningInfo")
            .field("listener_id", &self.listener_id)
            .field("token", &self.token)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("framing", &self.framing)
            .field("has_accept_secret", &self.accept_secret_hex.is_some())
            .finish()
    }
}

/// Incoming connection notification emitted on a `max_connections > 1` control tether.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralIncomingConn {
    pub conn_id: String,
    pub peer: VerifiedRemotePeer,
}

/// Parameters for dialing a remote peer's ephemeral `ALPN_STREAM` listener.
#[derive(Clone)]
pub struct EphemeralDialParams {
    pub group_id: GroupId,
    pub target_peer: Ed25519PublicKey,
    pub token: EphemeralStreamToken,
    pub allow_relay: bool,
    pub timeout_secs: Option<u64>,
}

impl fmt::Debug for EphemeralDialParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralDialParams")
            .field("group_id", &self.group_id.to_hex())
            .field("target_peer", &self.target_peer.to_hex())
            .field("token", &self.token)
            .field("allow_relay", &self.allow_relay)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// Metadata returned when an ephemeral stream dial succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralDialInfo {
    pub group_id: GroupId,
    pub peer_id: Ed25519PublicKey,
    pub relayed: bool,
}

/// Typed error returned by ephemeral stream client operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EphemeralStreamClientError {
    #[error("{0}")]
    DirectRequired(String),
    #[error("{0}")]
    Timeout(String),
    #[error("{0}")]
    Denied(String),
    #[error("{0}")]
    Revoked(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    LocalIpc(String),
}

impl From<LocalIpcClientError> for EphemeralStreamClientError {
    fn from(err: LocalIpcClientError) -> Self {
        match err {
            LocalIpcClientError::LocalIpc(msg) => Self::LocalIpc(msg),
            LocalIpcClientError::DaemonRejected { code, message } => {
                Self::from_code(code.as_deref(), message)
            }
        }
    }
}

impl EphemeralStreamClientError {
    /// Maps a wire error `code` from `hogman daemon` into its distinct typed variant.
    pub fn from_code(code: Option<&str>, message: String) -> Self {
        match code {
            Some("direct_required") => Self::DirectRequired(message),
            Some("timeout") => Self::Timeout(message),
            Some("denied") => Self::Denied(message),
            Some("revoked") => Self::Revoked(message),
            Some("unavailable") => Self::Unavailable(message),
            Some("bad_request") => Self::BadRequest(message),
            _ => Self::Unavailable(message),
        }
    }
}

/// Internal helper prepending already-buffered post-ack bytes before reading from `S`.
pub struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    prefix_pos: usize,
}

impl<S> fmt::Debug for PrefixedStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrefixedStream")
            .field("prefix_remaining", &(self.prefix.len().saturating_sub(self.prefix_pos)))
            .finish_non_exhaustive()
    }
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            prefix_pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.prefix_pos < this.prefix.len() {
            let avail = &this.prefix[this.prefix_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.prefix_pos += n;
            if this.prefix_pos == this.prefix.len() {
                this.prefix.clear();
                this.prefix_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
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

/// Cross-platform full-duplex byte stream upgraded from an authenticated local daemon IPC
/// connection (`raw` kernel half-close on Unix; `FramedWinPipeIo` `win_stdio_v1` on Windows;
/// plus in-memory duplex constructors for unit tests).
pub enum EphemeralStreamIo {
    #[cfg(unix)]
    Unix(PrefixedStream<tokio::net::UnixStream>),
    #[cfg(windows)]
    Windows(FramedWinPipeIo<hogman_win_proc::AuthenticatedNamedPipeClient>),
    /// Unframed in-memory duplex stream (for cross-platform unit tests).
    Duplex(PrefixedStream<tokio::io::DuplexStream>),
    /// `win_stdio_v1`-framed in-memory duplex stream (for cross-platform unit tests).
    FramedDuplex(FramedWinPipeIo<tokio::io::DuplexStream>),
}

impl fmt::Debug for EphemeralStreamIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => f.debug_tuple("EphemeralStreamIo::Unix").field(s).finish(),
            #[cfg(windows)]
            Self::Windows(s) => f.debug_tuple("EphemeralStreamIo::Windows").field(s).finish(),
            Self::Duplex(s) => f.debug_tuple("EphemeralStreamIo::Duplex").field(s).finish(),
            Self::FramedDuplex(s) => f
                .debug_tuple("EphemeralStreamIo::FramedDuplex")
                .field(s)
                .finish(),
        }
    }
}

impl EphemeralStreamIo {
    /// Wraps an in-memory `tokio::io::DuplexStream` directly (useful for protocol tests).
    pub fn from_duplex(stream: tokio::io::DuplexStream) -> Self {
        Self::Duplex(PrefixedStream::new(stream, Vec::new()))
    }

    /// Wraps an in-memory `tokio::io::DuplexStream` using `FramedWinPipeIo` framing.
    pub fn from_framed_duplex(stream: tokio::io::DuplexStream) -> Self {
        Self::FramedDuplex(FramedWinPipeIo::new(stream))
    }

    fn from_upgraded_ipc(
        stream: LocalIpcStream,
        buffered_prefix: Vec<u8>,
        framing: &str,
    ) -> Result<Self, EphemeralStreamClientError> {
        #[cfg(unix)]
        {
            if framing != IPC_FRAMING_RAW {
                return Err(EphemeralStreamClientError::LocalIpc(format!(
                    "unexpected Unix IPC stream framing {framing:?} (expected {IPC_FRAMING_RAW:?})"
                )));
            }
            match stream {
                LocalIpcStream::Unix(s) => Ok(Self::Unix(PrefixedStream::new(s, buffered_prefix))),
            }
        }
        #[cfg(windows)]
        {
            if framing != IPC_FRAMING_WIN_STDIO_V1 {
                return Err(EphemeralStreamClientError::LocalIpc(format!(
                    "unexpected Windows IPC stream framing {framing:?} (expected {IPC_FRAMING_WIN_STDIO_V1:?})"
                )));
            }
            match stream {
                LocalIpcStream::Windows(c) => {
                    Ok(Self::Windows(FramedWinPipeIo::with_buffered_prefix(
                        c,
                        buffered_prefix,
                    )))
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (stream, buffered_prefix, framing);
            Err(EphemeralStreamClientError::LocalIpc(
                "ephemeral IPC stream upgrade unsupported on this platform".to_owned(),
            ))
        }
    }
}

impl AsyncRead for EphemeralStreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            Self::Windows(s) => Pin::new(s).poll_read(cx, buf),
            Self::Duplex(s) => Pin::new(s).poll_read(cx, buf),
            Self::FramedDuplex(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for EphemeralStreamIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            Self::Windows(s) => Pin::new(s).poll_write(cx, buf),
            Self::Duplex(s) => Pin::new(s).poll_write(cx, buf),
            Self::FramedDuplex(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            Self::Windows(s) => Pin::new(s).poll_flush(cx),
            Self::Duplex(s) => Pin::new(s).poll_flush(cx),
            Self::FramedDuplex(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            Self::Windows(s) => Pin::new(s).poll_shutdown(cx),
            Self::Duplex(s) => Pin::new(s).poll_shutdown(cx),
            Self::FramedDuplex(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[derive(Serialize)]
struct EphemeralListenReq {
    op: &'static str,
    group_id_hex: String,
    allowed_peer_ids_hex: Vec<String>,
    direct_only: bool,
    ttl_secs: u64,
    max_connections: u8,
}

#[derive(Serialize)]
struct EphemeralAcceptReq<'a> {
    op: &'static str,
    group_id_hex: String,
    listener_id: &'a str,
    conn_id: &'a str,
    accept_secret_hex: &'a str,
}

#[derive(Serialize)]
struct EphemeralDialReq {
    op: &'static str,
    group_id_hex: String,
    target_peer_hex: String,
    token_hex: String,
    allow_relay: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_secs: Option<u64>,
}

#[derive(Deserialize)]
struct ListeningLine {
    ok: bool,
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    listener_id: Option<String>,
    #[serde(default)]
    token_hex: Option<String>,
    #[serde(default)]
    expires_at_unix: Option<i64>,
    #[serde(default)]
    framing: Option<String>,
    #[serde(default)]
    accept_secret_hex: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct AcceptedOrEventLine {
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    conn_id: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    handle: Option<String>,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    member_id: Option<String>,
    #[serde(default)]
    relayed: Option<bool>,
    #[serde(default)]
    framing: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct DialRespLine {
    ok: bool,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    relayed: Option<bool>,
    #[serde(default)]
    framing: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

fn parse_verified_remote_peer(
    line: &AcceptedOrEventLine,
) -> Result<VerifiedRemotePeer, EphemeralStreamClientError> {
    let raw_peer = line.peer_id.as_deref().ok_or_else(|| {
        EphemeralStreamClientError::LocalIpc("daemon accepted event missing peer_id".to_owned())
    })?;
    let peer_id = Ed25519PublicKey::from_hex(raw_peer).map_err(|err| {
        EphemeralStreamClientError::LocalIpc(format!("invalid peer_id from daemon: {err}"))
    })?;
    let member_id = match line.member_id.as_deref() {
        Some(hex_str) => {
            let bytes = hex::decode(hex_str).map_err(|err| {
                EphemeralStreamClientError::LocalIpc(format!("invalid member_id from daemon: {err}"))
            })?;
            let exact: [u8; 16] = bytes.try_into().map_err(|_| {
                EphemeralStreamClientError::LocalIpc("invalid member_id byte length".to_owned())
            })?;
            Some(exact)
        }
        None => None,
    };
    Ok(VerifiedRemotePeer {
        peer_id,
        handle: line.handle.clone(),
        device_name: line.device_name.clone(),
        member_id,
        relayed: line.relayed.unwrap_or(false),
    })
}

async fn open_listen_ipc(
    ipc_path: &Path,
    params: EphemeralListenParams,
) -> Result<(EphemeralListeningInfo, BufReader<LocalIpcStream>), EphemeralStreamClientError> {
    if params.allowed_peers.is_empty() {
        return Err(EphemeralStreamClientError::BadRequest(
            "ephemeral listener requires at least one allowed peer".to_owned(),
        ));
    }
    if params.max_connections == 0 || params.max_connections > EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP
    {
        return Err(EphemeralStreamClientError::BadRequest(format!(
            "max_connections must be in 1..={EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP}"
        )));
    }

    let mut stream = connect_local_ipc(ipc_path, LOCAL_IPC_CONNECT_TIMEOUT).await?;
    let req = EphemeralListenReq {
        op: "ephemeral_stream_listen",
        group_id_hex: params.group_id.to_hex(),
        allowed_peer_ids_hex: params.allowed_peers.iter().map(|p| p.to_hex()).collect(),
        direct_only: params.direct_only,
        ttl_secs: params
            .ttl_secs
            .clamp(EPHEMERAL_STREAM_MIN_TTL_SECS, EPHEMERAL_STREAM_MAX_TTL_SECS),
        max_connections: params.max_connections,
    };
    write_ipc_json_line(&mut stream, &req, LOCAL_IPC_CONNECT_TIMEOUT).await?;

    let mut reader = BufReader::with_capacity(MAX_LOCAL_IPC_RESPONSE_BYTES + 64, stream);
    let raw = read_bounded_ipc_line(
        &mut reader,
        MAX_LOCAL_IPC_RESPONSE_BYTES,
        Some(LOCAL_IPC_RESPONSE_TIMEOUT),
    )
    .await?
    .ok_or_else(|| {
        EphemeralStreamClientError::LocalIpc(
            "daemon closed IPC connection before listening response".to_owned(),
        )
    })?;

    let line: ListeningLine = serde_json::from_slice(&raw).map_err(|err| {
        EphemeralStreamClientError::LocalIpc(format!("invalid listening JSON from daemon: {err}"))
    })?;
    if !line.ok {
        return Err(EphemeralStreamClientError::from_code(
            line.code.as_deref(),
            line.error
                .unwrap_or_else(|| "daemon rejected ephemeral_stream_listen".to_owned()),
        ));
    }
    if line.event.as_deref() != Some("listening") {
        return Err(EphemeralStreamClientError::LocalIpc(format!(
            "unexpected daemon event {:?} (expected \"listening\")",
            line.event
        )));
    }
    let listener_id = line.listener_id.ok_or_else(|| {
        EphemeralStreamClientError::LocalIpc("daemon listening line missing listener_id".to_owned())
    })?;
    let token_hex = Zeroizing::new(line.token_hex.ok_or_else(|| {
        EphemeralStreamClientError::LocalIpc("daemon listening line missing token_hex".to_owned())
    })?);
    let token = EphemeralStreamToken::from_hex(&token_hex).map_err(|err| {
        EphemeralStreamClientError::LocalIpc(format!("invalid token_hex from daemon: {err}"))
    })?;
    let expires_at_unix = line.expires_at_unix.ok_or_else(|| {
        EphemeralStreamClientError::LocalIpc(
            "daemon listening line missing expires_at_unix".to_owned(),
        )
    })?;
    let framing = line
        .framing
        .unwrap_or_else(|| local_ipc_stream_framing().to_owned());
    let accept_secret_hex = line.accept_secret_hex.map(Zeroizing::new);

    Ok((
        EphemeralListeningInfo {
            listener_id,
            token,
            expires_at_unix,
            framing,
            accept_secret_hex,
        },
        reader,
    ))
}

/// Process-tethered single-connection (`max_connections == 1`) ephemeral listener.
///
/// Dropping this handle closes the local IPC connection, immediately unregistering the
/// listener in `hogman daemon` and removing `ALPN_STREAM` if idle.
pub struct EphemeralSingleListener {
    info: EphemeralListeningInfo,
    reader: BufReader<LocalIpcStream>,
}

impl fmt::Debug for EphemeralSingleListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralSingleListener")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

impl EphemeralSingleListener {
    /// Returns the registered listener metadata (token, listener ID, expiry, framing).
    pub fn info(&self) -> &EphemeralListeningInfo {
        &self.info
    }

    /// Waits for the single remote peer to connect and immediately upgrades the same IPC
    /// connection into an [`EphemeralStreamIo`] preserving any buffered post-ack bytes.
    pub async fn accept(
        mut self,
    ) -> Result<(VerifiedRemotePeer, EphemeralStreamIo), EphemeralStreamClientError> {
        let raw = read_bounded_ipc_line(&mut self.reader, MAX_LOCAL_IPC_RESPONSE_BYTES, None)
            .await?
            .ok_or_else(|| {
                EphemeralStreamClientError::Unavailable(
                    "ephemeral listener closed before a peer connected".to_owned(),
                )
            })?;

        let line: AcceptedOrEventLine = serde_json::from_slice(&raw).map_err(|err| {
            EphemeralStreamClientError::LocalIpc(format!(
                "invalid accepted event JSON from daemon: {err}"
            ))
        })?;

        if line.ok == Some(false) {
            return Err(EphemeralStreamClientError::from_code(
                line.code.as_deref(),
                line.error
                    .unwrap_or_else(|| "ephemeral listener failed".to_owned()),
            ));
        }

        match line.event.as_deref() {
            Some("accepted") => {
                let peer = parse_verified_remote_peer(&line)?;
                let buffered_prefix = self.reader.buffer().to_vec();
                let stream = self.reader.into_inner();
                let framing = line.framing.as_deref().unwrap_or(&self.info.framing);
                let io = EphemeralStreamIo::from_upgraded_ipc(stream, buffered_prefix, framing)?;
                Ok((peer, io))
            }
            Some("closed") => {
                let reason = line
                    .reason
                    .unwrap_or_else(|| "ephemeral listener closed".to_owned());
                if reason.contains("expired") || reason.contains("timeout") {
                    Err(EphemeralStreamClientError::Timeout(reason))
                } else if reason.contains("revoked") || reason.contains("rotated") {
                    Err(EphemeralStreamClientError::Revoked(reason))
                } else {
                    Err(EphemeralStreamClientError::Unavailable(reason))
                }
            }
            other => Err(EphemeralStreamClientError::LocalIpc(format!(
                "unexpected event {other:?} on single-use ephemeral listener"
            ))),
        }
    }
}

/// Registers a single-connection (`max_connections == 1`) ephemeral `ALPN_STREAM` listener
/// over `ipc_path` and returns the process-tethered [`EphemeralSingleListener`].
///
/// Note (`#6656`): because the single-use slot is claimed before the direct-path barrier
/// (preventing replay), a relayed first dial attempt consumes the single-use token when
/// `direct_only = true`.
pub async fn ephemeral_stream_listen_once(
    ipc_path: &Path,
    mut params: EphemeralListenParams,
) -> Result<EphemeralSingleListener, EphemeralStreamClientError> {
    params.max_connections = 1;
    let (info, reader) = open_listen_ipc(ipc_path, params).await?;
    Ok(EphemeralSingleListener { info, reader })
}

/// Process-tethered multi-connection (`max_connections: 2..=16`) ephemeral listener control tether.
pub struct EphemeralMultiListener {
    ipc_path: PathBuf,
    group_id: GroupId,
    info: EphemeralListeningInfo,
    reader: BufReader<LocalIpcStream>,
}

impl fmt::Debug for EphemeralMultiListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralMultiListener")
            .field("group_id", &self.group_id.to_hex())
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

impl EphemeralMultiListener {
    /// Returns the registered listener metadata (including `accept_secret_hex`).
    pub fn info(&self) -> &EphemeralListeningInfo {
        &self.info
    }

    /// Awaits the next `incoming` peer notification on the control tether, or `Ok(None)` when
    /// the listener expires or closes cleanly.
    pub async fn next_incoming(
        &mut self,
    ) -> Result<Option<EphemeralIncomingConn>, EphemeralStreamClientError> {
        let Some(raw) =
            read_bounded_ipc_line(&mut self.reader, MAX_LOCAL_IPC_RESPONSE_BYTES, None).await?
        else {
            return Ok(None);
        };
        let line: AcceptedOrEventLine = serde_json::from_slice(&raw).map_err(|err| {
            EphemeralStreamClientError::LocalIpc(format!(
                "invalid incoming event JSON from daemon: {err}"
            ))
        })?;
        if line.ok == Some(false) {
            return Err(EphemeralStreamClientError::from_code(
                line.code.as_deref(),
                line.error
                    .unwrap_or_else(|| "ephemeral listener error".to_owned()),
            ));
        }
        match line.event.as_deref() {
            Some("incoming") => {
                let conn_id = line.conn_id.clone().ok_or_else(|| {
                    EphemeralStreamClientError::LocalIpc(
                        "incoming event missing conn_id".to_owned(),
                    )
                })?;
                let peer = parse_verified_remote_peer(&line)?;
                Ok(Some(EphemeralIncomingConn { conn_id, peer }))
            }
            Some("closed") => Ok(None),
            other => Err(EphemeralStreamClientError::LocalIpc(format!(
                "unexpected event {other:?} on multi-connection ephemeral listener"
            ))),
        }
    }

    /// Claims an incoming connection `conn_id` over a fresh authenticated IPC connection using
    /// `accept_secret_hex` and upgrades that connection into an [`EphemeralStreamIo`].
    pub async fn accept_incoming(
        &self,
        conn_id: &str,
    ) -> Result<(VerifiedRemotePeer, EphemeralStreamIo), EphemeralStreamClientError> {
        let secret = self.info.accept_secret_hex.as_deref().ok_or_else(|| {
            EphemeralStreamClientError::LocalIpc(
                "multi-connection listener missing accept_secret_hex".to_owned(),
            )
        })?;
        ephemeral_stream_accept(
            &self.ipc_path,
            self.group_id,
            &self.info.listener_id,
            conn_id,
            secret,
        )
        .await
    }
}

/// Registers a multi-connection (`max_connections: 2..=16`) ephemeral `ALPN_STREAM` listener
/// over `ipc_path` and returns its control tether.
pub async fn ephemeral_stream_listen_multi(
    ipc_path: &Path,
    params: EphemeralListenParams,
) -> Result<EphemeralMultiListener, EphemeralStreamClientError> {
    if params.max_connections < 2 || params.max_connections > EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP {
        return Err(EphemeralStreamClientError::BadRequest(format!(
            "multi-connection ephemeral listener requires max_connections in 2..={EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP}"
        )));
    }
    let group_id = params.group_id;
    let (info, reader) = open_listen_ipc(ipc_path, params).await?;
    if info.accept_secret_hex.is_none() {
        return Err(EphemeralStreamClientError::LocalIpc(
            "daemon omitted accept_secret_hex for multi-connection ephemeral listener".to_owned(),
        ));
    }
    Ok(EphemeralMultiListener {
        ipc_path: ipc_path.to_path_buf(),
        group_id,
        info,
        reader,
    })
}

/// Claims a pending incoming connection on a `max_connections > 1` ephemeral listener via a
/// fresh authenticated IPC connection and upgrades it into [`EphemeralStreamIo`].
pub async fn ephemeral_stream_accept(
    ipc_path: &Path,
    group_id: GroupId,
    listener_id: &str,
    conn_id: &str,
    accept_secret_hex: &str,
) -> Result<(VerifiedRemotePeer, EphemeralStreamIo), EphemeralStreamClientError> {
    let mut stream = connect_local_ipc(ipc_path, LOCAL_IPC_CONNECT_TIMEOUT).await?;
    let req = EphemeralAcceptReq {
        op: "ephemeral_stream_accept",
        group_id_hex: group_id.to_hex(),
        listener_id,
        conn_id,
        accept_secret_hex,
    };
    write_ipc_json_line(&mut stream, &req, LOCAL_IPC_CONNECT_TIMEOUT).await?;

    let mut reader = BufReader::with_capacity(MAX_LOCAL_IPC_RESPONSE_BYTES + 64, stream);
    let raw = read_bounded_ipc_line(
        &mut reader,
        MAX_LOCAL_IPC_RESPONSE_BYTES,
        Some(LOCAL_IPC_RESPONSE_TIMEOUT),
    )
    .await?
    .ok_or_else(|| {
        EphemeralStreamClientError::LocalIpc(
            "daemon closed IPC connection before ephemeral_stream_accept response".to_owned(),
        )
    })?;
    let line: AcceptedOrEventLine = serde_json::from_slice(&raw).map_err(|err| {
        EphemeralStreamClientError::LocalIpc(format!(
            "invalid accept JSON response from daemon: {err}"
        ))
    })?;
    if line.ok != Some(true) {
        return Err(EphemeralStreamClientError::from_code(
            line.code.as_deref(),
            line.error
                .unwrap_or_else(|| "daemon rejected ephemeral_stream_accept".to_owned()),
        ));
    }
    let peer = parse_verified_remote_peer(&line)?;
    let buffered_prefix = reader.buffer().to_vec();
    let inner = reader.into_inner();
    let framing = line
        .framing
        .as_deref()
        .unwrap_or_else(|| local_ipc_stream_framing());
    let io = EphemeralStreamIo::from_upgraded_ipc(inner, buffered_prefix, framing)?;
    Ok((peer, io))
}

/// Dials a remote peer's ephemeral `ALPN_STREAM` listener over `ipc_path` and immediately
/// upgrades the IPC connection into a full-duplex [`EphemeralStreamIo`].
pub async fn ephemeral_stream_dial(
    ipc_path: &Path,
    params: EphemeralDialParams,
) -> Result<(EphemeralDialInfo, EphemeralStreamIo), EphemeralStreamClientError> {
    let mut stream = connect_local_ipc(ipc_path, LOCAL_IPC_CONNECT_TIMEOUT).await?;
    let token_hex = params.token.to_hex();
    let req = EphemeralDialReq {
        op: "ephemeral_stream_dial",
        group_id_hex: params.group_id.to_hex(),
        target_peer_hex: params.target_peer.to_hex(),
        token_hex: token_hex.to_string(),
        allow_relay: params.allow_relay,
        timeout_secs: params.timeout_secs,
    };
    write_ipc_json_line(&mut stream, &req, LOCAL_IPC_CONNECT_TIMEOUT).await?;
    drop(token_hex);

    let read_timeout = Duration::from_secs(
        params
            .timeout_secs
            .unwrap_or(15)
            .clamp(5, 120)
            .saturating_add(5),
    );
    let mut reader = BufReader::with_capacity(MAX_LOCAL_IPC_RESPONSE_BYTES + 64, stream);
    let raw = read_bounded_ipc_line(
        &mut reader,
        MAX_LOCAL_IPC_RESPONSE_BYTES,
        Some(read_timeout),
    )
    .await?
    .ok_or_else(|| {
        EphemeralStreamClientError::LocalIpc(
            "daemon closed IPC connection before ephemeral_stream_dial response".to_owned(),
        )
    })?;
    let line: DialRespLine = serde_json::from_slice(&raw).map_err(|err| {
        EphemeralStreamClientError::LocalIpc(format!(
            "invalid dial JSON response from daemon: {err}"
        ))
    })?;
    if !line.ok {
        return Err(EphemeralStreamClientError::from_code(
            line.code.as_deref(),
            line.error
                .unwrap_or_else(|| "daemon rejected ephemeral_stream_dial".to_owned()),
        ));
    }

    let group_id = match line.group_id.as_deref() {
        Some(g) => GroupId::from_hex(g).map_err(|err| {
            EphemeralStreamClientError::LocalIpc(format!("invalid group_id from daemon: {err}"))
        })?,
        None => params.group_id,
    };
    let peer_id = match line.peer_id.as_deref() {
        Some(p) => Ed25519PublicKey::from_hex(p).map_err(|err| {
            EphemeralStreamClientError::LocalIpc(format!("invalid peer_id from daemon: {err}"))
        })?,
        None => params.target_peer,
    };
    let relayed = line.relayed.unwrap_or(false);
    let framing = line
        .framing
        .as_deref()
        .unwrap_or_else(|| local_ipc_stream_framing());
    let buffered_prefix = reader.buffer().to_vec();
    let inner = reader.into_inner();
    let io = EphemeralStreamIo::from_upgraded_ipc(inner, buffered_prefix, framing)?;

    Ok((
        EphemeralDialInfo {
            group_id,
            peer_id,
            relayed,
        },
        io,
    ))
}
