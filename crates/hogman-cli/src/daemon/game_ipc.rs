//! Dedicated owner-only (`0600`, same-UID) local Unix IPC server and client for
//! `hogman game connect` daemon endpoint coordination (`D-112` / `I-151` PR 3).
//!
//! Security & transport contracts:
//! - Keeps `daemon.sock` (`UnixDaemonSnapshotServer`) 100% read-only (`G8`); all game tunnel
//!   coordination happens exclusively on `<state_dir>/game.sock`.
//! - Binds `game.sock` using the exact same hardened `0700` staging-dir → `bind` → `chmod 0o600`
//!   → atomic `rename` primitive as `daemon.sock`.
//! - Strictly verifies `peer_cred().uid() == expected_uid` on EVERY `accept()` (server) and
//!   after `connect()` + `verify_unix_socket_ownership()` (client).
//! - Reuses the pen's existing [`hogman_net::endpoint::ManagedPenEndpoint`] (ZERO duplicate
//!   `NodeId`s or relay evictions).
//! - Re-verifies Layer-0 authority state inside the daemon (`ClientStore` +
//!   `verify_game_host_active`), refuses self-dial, rejects non-loopback `client_addr`, and
//!   enforces bounded framing (`4 KiB`, `5 s` read timeout) and concurrency (`16` tunnels).
//! - Registers EVERY bound loopback TCP/UDP game port in `DaemonInner`'s refcounted
//!   `forbidden_self_ports` (`DialGuard`) BEFORE sending `ok: true`, guarded by an RAII
//!   [`ForbiddenPortsGuard`] that unconditionally unregisters on shutdown, panic, or drop.
//! - Tethers tunnel lifetime directly to the `game.sock` stream so Ctrl-C, normal exit, or
//!   `SIGKILL` of `hogman game connect` triggers immediate tunnel teardown and port cleanup.

#![forbid(unsafe_code)]

#[cfg(unix)]
use std::fmt;
#[cfg(unix)]
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

#[cfg(any(unix, test))]
use anyhow::bail;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
#[cfg(unix)]
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
#[cfg(unix)]
use tokio::task::{JoinHandle, JoinSet};
#[cfg(unix)]
use tokio_util::sync::CancellationToken;
#[cfg(unix)]
use tracing::{debug, info, warn};

#[cfg(any(unix, test))]
use hogman_dag::{AuthorityState, Ed25519PublicKey, GroupId};
#[cfg(unix)]
use hogman_net::transport::{PeerEndpointAddr, PenTransport};

use crate::game_client::GameProtocol;
#[cfg(any(unix, test))]
use crate::game_client::verify_game_host_active;
#[cfg(unix)]
use crate::game_client::{
    DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL, DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, GameClientTunnel,
    GameTunnelConfig, LiveHostActivityMonitor,
};
#[cfg(unix)]
use crate::native_host::{
    NativeHostError, bind_hardened_unix_listener, verify_unix_socket_ownership,
};
#[cfg(unix)]
use crate::state::validate_control_plane_url;
#[cfg(any(unix, test))]
use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus};

#[cfg(unix)]
use super::resolver::LivePenRouteTable;
#[cfg(unix)]
use super::runtime::DaemonInner;

/// Default filename for the dedicated owner-only local game tunnel coordination socket.
pub const GAME_SOCKET_FILE_NAME: &str = "game.sock";

/// Hard upper bound on simultaneous daemon-coordinated `GameClientTunnel` instances.
pub const MAX_CONCURRENT_DAEMON_GAME_TUNNELS: usize = 16;

/// Maximum serialized byte size (including trailing newline) of a single `GameConnectIpcRequest`.
pub const MAX_GAME_IPC_REQUEST_BYTES: usize = 4096;

/// Maximum serialized byte size (including trailing newline) of a single `GameConnectIpcResponse`
/// or close notice frame.
pub const MAX_GAME_IPC_RESPONSE_BYTES: usize = 4096;

/// Maximum number of explicit `direct_addrs` accepted in a single [`GameConnectIpcRequest`].
pub const MAX_GAME_IPC_DIRECT_ADDRS: usize = 16;

/// Server-side timeout for reading a single newline-delimited [`GameConnectIpcRequest`].
pub const GAME_IPC_REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Client-side timeout for connecting to `game.sock` and writing the request frame.
#[cfg(unix)]
pub const GAME_IPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Client-side timeout waiting for the daemon's initial [`GameConnectIpcResponse`]
/// (covers the 5 s Direct-Only `ALPN_GAME` barrier, `HGMG` bind control, and local socket bind).
#[cfg(unix)]
pub const GAME_IPC_RESPONSE_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum concurrent rejection writers when `MAX_CONCURRENT_DAEMON_GAME_TUNNELS` is saturated.
#[cfg(unix)]
const MAX_CONCURRENT_SATURATION_REJECTIONS: usize = 32;

/// Returns the default `game.sock` path inside `state_dir` (`<state_dir>/game.sock`).
pub fn default_game_socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join(GAME_SOCKET_FILE_NAME)
}

/// Wire protocol enum for [`GameConnectIpcRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameProtocolIpc {
    Tcp,
    Udp,
    TcpAndUdp,
}

impl From<GameProtocol> for GameProtocolIpc {
    fn from(proto: GameProtocol) -> Self {
        match proto {
            GameProtocol::Tcp => Self::Tcp,
            GameProtocol::Udp => Self::Udp,
            GameProtocol::TcpAndUdp => Self::TcpAndUdp,
        }
    }
}

impl From<GameProtocolIpc> for GameProtocol {
    fn from(proto: GameProtocolIpc) -> Self {
        match proto {
            GameProtocolIpc::Tcp => Self::Tcp,
            GameProtocolIpc::Udp => Self::Udp,
            GameProtocolIpc::TcpAndUdp => Self::TcpAndUdp,
        }
    }
}

/// Single newline-delimited JSON request sent by `hogman game connect` over `game.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameConnectIpcRequest {
    pub group_id_hex: String,
    pub share_fqdn: String,
    pub host_pubkey_hex: String,
    #[serde(default)]
    pub direct_addrs: Vec<SocketAddr>,
    pub protocol: GameProtocolIpc,
    #[serde(default)]
    pub local_tcp_port: u16,
    #[serde(default)]
    pub local_udp_port: u16,
    #[serde(default)]
    pub advisory_default_port: Option<u16>,
    #[serde(default)]
    pub client_addr: Option<SocketAddr>,
}

/// Single newline-delimited JSON response sent by `hogman daemon` over `game.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameConnectIpcResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_tcp_addr: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_udp_addr: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl GameConnectIpcResponse {
    /// Constructs a successful response carrying the daemon-bound loopback listener addresses.
    pub fn ok(local_tcp_addr: Option<SocketAddr>, local_udp_addr: Option<SocketAddr>) -> Self {
        Self {
            ok: true,
            local_tcp_addr,
            local_udp_addr,
            error: None,
        }
    }

    /// Constructs a fail-closed error response.
    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            local_tcp_addr: None,
            local_udp_addr: None,
            error: Some(message.into()),
        }
    }
}

/// Best-effort close event written by the daemon before tearing down a tethered game tunnel
/// due to daemon shutdown, pen teardown/revocation, or tunnel loss.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameConnectIpcNotice {
    pub event: String,
    pub reason: String,
}

/// Parsed and strictly validated [`GameConnectIpcRequest`].
#[cfg(any(unix, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedGameConnectRequest {
    pub group_id: GroupId,
    pub share_fqdn: String,
    pub host_pubkey: Ed25519PublicKey,
    pub direct_addrs: Vec<SocketAddr>,
    pub protocol: GameProtocol,
    pub local_tcp_port: u16,
    pub local_udp_port: u16,
    pub advisory_default_port: Option<u16>,
    pub client_addr: Option<SocketAddr>,
}

/// Validates a game share FQDN as a strict ASCII hostname (`1..=253` bytes, RFC 1035 labels)
/// and returns its canonical lowercase form.
#[cfg(any(unix, test))]
pub(crate) fn validate_share_fqdn(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("share_fqdn must not be empty".to_owned());
    }
    if raw.len() > 253 {
        return Err(format!(
            "share_fqdn length {} exceeds maximum 253 bytes",
            raw.len()
        ));
    }
    if raw.starts_with('.') || raw.ends_with('.') {
        return Err("share_fqdn must not start or end with '.'".to_owned());
    }
    for label in raw.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("share_fqdn contains an empty or >63-byte label".to_owned());
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err("share_fqdn label must not start or end with '-'".to_owned());
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err("share_fqdn contains invalid hostname characters".to_owned());
        }
    }
    Ok(raw.to_ascii_lowercase())
}

/// Strictly parses and validates a [`GameConnectIpcRequest`] on the daemon side without
/// trusting any client assertion.
#[cfg(any(unix, test))]
pub(crate) fn validate_game_connect_request(
    req: GameConnectIpcRequest,
) -> Result<ValidatedGameConnectRequest, String> {
    let group_id = GroupId::from_hex(&req.group_id_hex)
        .map_err(|err| format!("invalid group_id_hex: {err}"))?;
    let host_pubkey = Ed25519PublicKey::from_hex(&req.host_pubkey_hex)
        .map_err(|err| format!("invalid host_pubkey_hex: {err}"))?;
    host_pubkey
        .validate()
        .map_err(|err| format!("invalid host_pubkey: {err}"))?;
    let share_fqdn = validate_share_fqdn(&req.share_fqdn)?;
    if req.direct_addrs.len() > MAX_GAME_IPC_DIRECT_ADDRS {
        return Err(format!(
            "direct_addrs count {} exceeds maximum ({MAX_GAME_IPC_DIRECT_ADDRS})",
            req.direct_addrs.len()
        ));
    }
    for addr in &req.direct_addrs {
        if addr.port() == 0 || addr.ip().is_unspecified() {
            return Err(format!(
                "invalid direct_addrs entry {addr}: port must be non-zero and IP must be specified"
            ));
        }
    }
    if let Some(ca) = req.client_addr
        && !ca.ip().is_loopback()
    {
        return Err(format!(
            "refusing non-loopback client_addr {ca}; game tunnel binds loopback (127.0.0.1 / ::1) ONLY"
        ));
    }
    Ok(ValidatedGameConnectRequest {
        group_id,
        share_fqdn,
        host_pubkey,
        direct_addrs: req.direct_addrs,
        protocol: req.protocol.into(),
        local_tcp_port: req.local_tcp_port,
        local_udp_port: req.local_udp_port,
        advisory_default_port: req.advisory_default_port,
        client_addr: req.client_addr,
    })
}

/// Loads and cryptographically verifies the pen's Genesis-pinned Layer-0 [`AuthorityState`]
/// by `group_id`, rejecting Quarantined, PendingDelete, Frozen, or unknown pens and enforcing
/// `state.is_host_active(host_pubkey)` fail-closed before dialing `ALPN_GAME`.
#[cfg(any(unix, test))]
pub(crate) fn verify_pen_game_host_by_group_id(
    store: &mut ClientStore,
    group_id: &GroupId,
    host_pubkey: &Ed25519PublicKey,
) -> anyhow::Result<(PenClientRecord, AuthorityState)> {
    let Some(rec) = store.get_pen(group_id).cloned() else {
        bail!("pen {} not found", group_id.to_hex());
    };
    match rec.status {
        PenLifecycleStatus::Active => {}
        PenLifecycleStatus::Quarantined { .. } => {
            bail!(
                "pen '{}' is Quarantined; run `hogman recover` before connecting",
                rec.pen_slug
            );
        }
        PenLifecycleStatus::PendingDelete { .. } => {
            bail!(
                "pen '{}' is pending deletion; run `hogman pen cancel-delete {}` before connecting",
                rec.pen_slug,
                rec.pen_slug
            );
        }
        PenLifecycleStatus::Frozen { .. } => {
            bail!(
                "pen '{}' is frozen due to active-epoch equivocation",
                rec.pen_slug
            );
        }
    }
    let state = store
        .load_pen_authority_log(&rec.group_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no verified local Layer-0 authority log found for pen '{}'; run `hogman sync --pen {}` first",
                rec.pen_slug,
                rec.pen_slug
            )
        })?;
    verify_game_host_active(&state, host_pubkey)?;
    Ok((rec, state))
}

/// RAII guard that registers bound loopback game ports in [`DaemonInner`]'s refcounted
/// `forbidden_self_ports` (`DialGuard`) and unconditionally decrements/unregisters every
/// registered port on [`Drop`] (handles TCP+UDP sharing the same port number + panic safety).
#[cfg(unix)]
struct ForbiddenPortsGuard {
    inner: Arc<DaemonInner>,
    ports: Vec<u16>,
}

#[cfg(unix)]
impl ForbiddenPortsGuard {
    fn new(inner: Arc<DaemonInner>) -> Self {
        Self {
            inner,
            ports: Vec::with_capacity(2),
        }
    }

    fn register(&mut self, port: u16) {
        if port != 0 {
            self.inner.register_forbidden_port(port);
            self.ports.push(port);
        }
    }
}

#[cfg(unix)]
impl Drop for ForbiddenPortsGuard {
    fn drop(&mut self) {
        for port in self.ports.drain(..) {
            self.inner.unregister_forbidden_port(port);
        }
    }
}

#[cfg(unix)]
#[derive(Debug)]
enum ReadLineError {
    Eof,
    UnexpectedEof,
    TooLarge,
    Timeout,
    Io(io::Error),
}

#[cfg(unix)]
impl fmt::Display for ReadLineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => write!(f, "connection closed before message"),
            Self::UnexpectedEof => write!(f, "unexpected EOF before newline delimiter"),
            Self::TooLarge => write!(f, "message exceeds maximum frame size"),
            Self::Timeout => write!(f, "timed out reading message"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

#[cfg(unix)]
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, ReadLineError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut line = Vec::new();
    let mut total_bytes: usize = 0;

    loop {
        let avail = match tokio::time::timeout_at(deadline, reader.fill_buf()).await {
            Ok(Ok(buf)) => buf,
            Ok(Err(err)) => return Err(ReadLineError::Io(err)),
            Err(_) => return Err(ReadLineError::Timeout),
        };
        if avail.is_empty() {
            return if total_bytes == 0 {
                Err(ReadLineError::Eof)
            } else {
                Err(ReadLineError::UnexpectedEof)
            };
        }

        if let Some(newline_pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk_with_nl = newline_pos + 1;
            if total_bytes.saturating_add(chunk_with_nl) > max_bytes {
                reader.consume(chunk_with_nl);
                return Err(ReadLineError::TooLarge);
            }
            line.extend_from_slice(&avail[..newline_pos]);
            reader.consume(chunk_with_nl);
            if line.ends_with(b"\r") {
                line.pop();
            }
            return Ok(line);
        }

        let avail_len = avail.len();
        if total_bytes.saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            return Err(ReadLineError::TooLarge);
        }
        line.extend_from_slice(avail);
        total_bytes += avail_len;
        reader.consume(avail_len);
    }
}

#[cfg(unix)]
async fn write_json_line<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
    timeout: Duration,
) -> io::Result<()> {
    let mut bytes =
        serde_json::to_vec(value).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    bytes.push(b'\n');
    tokio::time::timeout(timeout, async {
        writer.write_all(&bytes).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out writing game IPC frame"))?
}

#[cfg(unix)]
async fn send_error_and_drain<R: AsyncReadExt + Unpin, W: AsyncWrite + Unpin>(
    writer: &mut W,
    reader: &mut R,
    message: &str,
) {
    const MAX_ERROR_DRAIN_BYTES: usize = 8 * 1024;
    let _ = write_json_line(
        writer,
        &GameConnectIpcResponse::err(message),
        Duration::from_secs(1),
    )
    .await;
    let _ = writer.shutdown().await;
    // Brief bounded read-side drain after half-closing the write side so macOS peers do not
    // race `peer_cred()` and Linux peers do not hit `ECONNRESET` from close-with-unread-bytes
    // before reading the JSON error line.
    let _ = tokio::time::timeout(Duration::from_millis(250), async {
        let mut drained: usize = 0;
        let mut buf = [0u8; 512];
        while drained < MAX_ERROR_DRAIN_BYTES {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => drained = drained.saturating_add(n),
            }
        }
    })
    .await;
}

/// Pre-bound owner-only `0600` Unix listener for `game.sock`, automatically unlinking the
/// socket file if dropped before being promoted to [`UnixDaemonGameIpcServer`].
#[cfg(unix)]
pub(super) struct BoundGameIpcSocket {
    socket_path: PathBuf,
    listener: Option<tokio::net::UnixListener>,
    expected_uid: u32,
}

#[cfg(unix)]
impl BoundGameIpcSocket {
    pub(super) fn bind(socket_path: PathBuf) -> Result<Self, NativeHostError> {
        let (listener, expected_uid) = bind_hardened_unix_listener(&socket_path)?;
        Ok(Self {
            socket_path,
            listener: Some(listener),
            expected_uid,
        })
    }
}

#[cfg(unix)]
impl Drop for BoundGameIpcSocket {
    fn drop(&mut self) {
        if self.listener.is_some() {
            unlink_if_socket(&self.socket_path);
        }
    }
}

#[cfg(unix)]
fn unlink_if_socket(path: &Path) {
    use std::os::unix::fs::FileTypeExt;

    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_socket()) {
        let _ = std::fs::remove_file(path);
    }
}

/// Daemon-side dedicated `0600` same-UID Unix IPC server for `hogman game connect`
/// endpoint coordination (`game.sock`).
#[cfg(unix)]
pub(super) struct UnixDaemonGameIpcServer {
    socket_path: PathBuf,
    cancel: CancellationToken,
    accept_task: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl fmt::Debug for UnixDaemonGameIpcServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixDaemonGameIpcServer")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

#[cfg(unix)]
impl UnixDaemonGameIpcServer {
    /// Starts serving [`GameConnectIpcRequest`]s on a pre-bound [`BoundGameIpcSocket`].
    pub(super) fn start(bound: BoundGameIpcSocket, inner: Weak<DaemonInner>) -> Self {
        Self::start_with_limit(bound, inner, MAX_CONCURRENT_DAEMON_GAME_TUNNELS)
    }

    fn start_with_limit(
        mut bound: BoundGameIpcSocket,
        inner: Weak<DaemonInner>,
        max_concurrent: usize,
    ) -> Self {
        let socket_path = bound.socket_path.clone();
        let listener = bound
            .listener
            .take()
            .expect("BoundGameIpcSocket listener taken once");
        let expected_uid = bound.expected_uid;
        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();
        let semaphore = Arc::new(Semaphore::new(max_concurrent));
        let reject_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_SATURATION_REJECTIONS));

        let accept_task = tokio::spawn(async move {
            let mut active_tasks: JoinSet<()> = JoinSet::new();

            loop {
                tokio::select! {
                    biased;
                    _ = server_cancel.cancelled() => break,
                    Some(_) = active_tasks.join_next(), if !active_tasks.is_empty() => {}
                    accepted = listener.accept() => {
                        let (stream, _addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(%err, "daemon game IPC socket accept error");
                                continue;
                            }
                        };

                        // Strict same-UID peer verification on EVERY accept().
                        let peer_ok = stream
                            .peer_cred()
                            .is_ok_and(|cred| cred.uid() == expected_uid);
                        if !peer_ok {
                            debug!("rejected daemon game IPC peer with mismatched UID");
                            drop(stream);
                            continue;
                        }

                        let permit = match semaphore.clone().try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => {
                                if let Ok(rej_permit) = reject_semaphore.clone().try_acquire_owned() {
                                    tokio::spawn(async move {
                                        let _rej_permit = rej_permit;
                                        let (mut read_half, mut write_half) = stream.into_split();
                                        let msg = format!(
                                            "maximum concurrent daemon game tunnels reached ({max_concurrent})"
                                        );
                                        send_error_and_drain(&mut write_half, &mut read_half, &msg).await;
                                    });
                                } else {
                                    drop(stream);
                                }
                                continue;
                            }
                        };

                        let Some(inner_arc) = inner.upgrade() else {
                            drop(permit);
                            let (mut read_half, mut write_half) = stream.into_split();
                            send_error_and_drain(
                                &mut write_half,
                                &mut read_half,
                                "hogman daemon is shutting down",
                            )
                            .await;
                            continue;
                        };

                        let task_cancel = server_cancel.clone();
                        active_tasks.spawn(async move {
                            handle_game_ipc_connection(stream, inner_arc, task_cancel, permit).await;
                        });
                    }
                }
            }

            // Wait cleanly for all active game tunnel tasks to shut down their tunnels,
            // unregister forbidden loopback ports, and release semaphore permits.
            let drain = async { while active_tasks.join_next().await.is_some() {} };
            if tokio::time::timeout(Duration::from_secs(5), drain)
                .await
                .is_err()
            {
                warn!("timed out waiting for active daemon game tunnel tasks; aborting remaining");
                active_tasks.shutdown().await;
            }
        });

        Self {
            socket_path,
            cancel,
            accept_task: Some(accept_task),
        }
    }

    /// Gracefully stops the game IPC server, cancels and awaits all active game tunnel tasks
    /// (ensuring tunnels close and forbidden ports are unregistered), and unlinks `game.sock`.
    pub(super) async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
        unlink_if_socket(&self.socket_path);
    }
}

#[cfg(unix)]
impl Drop for UnixDaemonGameIpcServer {
    fn drop(&mut self) {
        self.cancel.cancel();
        unlink_if_socket(&self.socket_path);
    }
}

#[cfg(unix)]
async fn wait_for_client_disconnect<R: AsyncReadExt + Unpin>(reader: &mut R) {
    let mut buf = [0u8; 64];
    let _ = reader.read(&mut buf).await;
}

#[cfg(unix)]
async fn wait_for_host_inactive_in_routes(
    routes_rx: &mut watch::Receiver<u64>,
    routes: &Arc<RwLock<LivePenRouteTable>>,
    host_pubkey: Ed25519PublicKey,
) {
    loop {
        if routes_rx.changed().await.is_err() {
            return;
        }
        let still_active = routes
            .read()
            .map(|r| r.active_hosts.contains(&host_pubkey))
            .unwrap_or(false);
        if !still_active {
            return;
        }
    }
}

#[cfg(unix)]
async fn handle_game_ipc_connection(
    stream: tokio::net::UnixStream,
    inner: Arc<DaemonInner>,
    server_cancel: CancellationToken,
    _permit: OwnedSemaphorePermit,
) {
    let daemon_cancel = inner.cancel.clone();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::with_capacity(MAX_GAME_IPC_REQUEST_BYTES + 64, read_half);

    // 1. Read single bounded newline-delimited JSON request with 5s timeout.
    let raw_line = tokio::select! {
        biased;
        _ = daemon_cancel.cancelled() => {
            send_error_and_drain(&mut write_half, &mut reader, "hogman daemon is shutting down").await;
            return;
        }
        _ = server_cancel.cancelled() => {
            send_error_and_drain(&mut write_half, &mut reader, "hogman daemon is shutting down").await;
            return;
        }
        res = read_bounded_line(&mut reader, MAX_GAME_IPC_REQUEST_BYTES, GAME_IPC_REQUEST_READ_TIMEOUT) => {
            match res {
                Ok(line) => line,
                Err(ReadLineError::TooLarge) => {
                    let msg = format!(
                        "game IPC request exceeds maximum size ({MAX_GAME_IPC_REQUEST_BYTES} bytes)"
                    );
                    send_error_and_drain(&mut write_half, &mut reader, &msg).await;
                    return;
                }
                Err(ReadLineError::Timeout) => {
                    send_error_and_drain(
                        &mut write_half,
                        &mut reader,
                        "timed out waiting for game IPC request",
                    )
                    .await;
                    return;
                }
                Err(ReadLineError::Eof | ReadLineError::UnexpectedEof | ReadLineError::Io(_)) => {
                    return;
                }
            }
        }
    };

    if !reader.buffer().is_empty() {
        send_error_and_drain(
            &mut write_half,
            &mut reader,
            "unexpected trailing bytes after game IPC request",
        )
        .await;
        return;
    }

    let request: GameConnectIpcRequest = match serde_json::from_slice(&raw_line) {
        Ok(req) => req,
        Err(err) => {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("invalid game IPC request JSON: {err}"),
            )
            .await;
            return;
        }
    };

    let validated = match validate_game_connect_request(request) {
        Ok(v) => v,
        Err(err) => {
            send_error_and_drain(&mut write_half, &mut reader, &err).await;
            return;
        }
    };

    // 2. Look up the live RunningPen in `active_pens`, refuse self-dial, and clone its
    //    existing `ManagedPenEndpoint` + `CancellationToken` + live route hints.
    let (
        endpoint,
        pen_cancel,
        routes,
        mut routes_rx,
        running_relays,
        route_direct_addrs,
        route_relays,
    ) = {
        let pens = inner.active_pens.lock().await;
        let Some(running) = pens.get(&validated.group_id) else {
            drop(pens);
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!(
                    "pen {} is not active in hogman daemon",
                    validated.group_id.to_hex()
                ),
            )
            .await;
            return;
        };

        let endpoint_peer_pk = Ed25519PublicKey(running.endpoint.local_peer_id());
        if validated.host_pubkey == running.local_device_pubkey
            || validated.host_pubkey == endpoint_peer_pk
        {
            drop(pens);
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                "game share is hosted locally on this device — connect directly to its local port instead",
            )
            .await;
            return;
        }

        let (route_direct_addrs, route_relays) = {
            let tbl = running.routes.read().expect("route table lock poisoned");
            (
                tbl.direct_addrs
                    .get(&validated.host_pubkey)
                    .cloned()
                    .unwrap_or_default(),
                tbl.allowed_relay_urls.clone(),
            )
        };
        (
            Arc::clone(&running.endpoint),
            running.cancel.clone(),
            Arc::clone(&running.routes),
            running.routes_version.subscribe(),
            running.allowed_relays.clone(),
            route_direct_addrs,
            route_relays,
        )
    };

    let hint_direct_addrs = inner
        .direct_hints
        .read()
        .expect("direct_hints lock poisoned")
        .get(&validated.group_id)
        .and_then(|m| m.get(&validated.host_pubkey))
        .cloned()
        .unwrap_or_default();

    // 3. Re-verify Genesis-pinned Layer-0 authority state inside daemon (never trusting client).
    let (rec, state) = {
        let _store_guard = inner.store_lock.lock().await;
        let state_dir = inner.config.state_dir.clone();
        let gid = validated.group_id;
        let host_pk = validated.host_pubkey;
        let verify_res = tokio::task::spawn_blocking(move || {
            let mut store = ClientStore::open(state_dir)?;
            verify_pen_game_host_by_group_id(&mut store, &gid, &host_pk)
        })
        .await;
        match verify_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
                return;
            }
            Err(err) => {
                send_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    &format!("host verification task failed: {err}"),
                )
                .await;
                return;
            }
        }
    };

    if validated.host_pubkey == rec.device_pubkey {
        send_error_and_drain(
            &mut write_half,
            &mut reader,
            "game share is hosted locally on this device — connect directly to its local port instead",
        )
        .await;
        return;
    }

    // Merge validated direct_addrs + live route direct_addrs + allowed relays.
    let mut host_addr = PeerEndpointAddr::new(*validated.host_pubkey.as_bytes());
    let mut seen_addrs: Vec<SocketAddr> = Vec::new();
    for addr in validated
        .direct_addrs
        .into_iter()
        .chain(route_direct_addrs)
        .chain(hint_direct_addrs)
    {
        if !seen_addrs.contains(&addr) {
            seen_addrs.push(addr);
            host_addr = host_addr.with_direct_addr(addr);
        }
    }

    let mut seen_relays = Vec::new();
    for relay in route_relays
        .into_iter()
        .chain(running_relays)
        .chain(rec.allowed_relay_urls)
    {
        if let Err(err) =
            validate_control_plane_url("relay", &relay, inner.config.allow_insecure_http)
        {
            send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
            return;
        }
        if !seen_relays.contains(&relay) {
            seen_relays.push(relay.clone());
            host_addr = host_addr.with_relay_url(relay);
        }
    }

    let monitor_state_dir = inner.config.state_dir.clone();
    let monitor_group_id = validated.group_id;
    let monitor_host_pk = validated.host_pubkey;
    let host_monitor = LiveHostActivityMonitor {
        check_host_active: Arc::new(move || {
            let mut live_store =
                ClientStore::open(monitor_state_dir.clone()).map_err(|err| err.to_string())?;
            Ok(verify_pen_game_host_by_group_id(
                &mut live_store,
                &monitor_group_id,
                &monitor_host_pk,
            )
            .is_ok())
        }),
        check_interval: DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL,
    };

    let tunnel_cfg = GameTunnelConfig {
        share_fqdn: validated.share_fqdn.clone(),
        host_addr,
        protocol: validated.protocol,
        local_tcp_port: validated.local_tcp_port,
        local_udp_port: validated.local_udp_port,
        advisory_default_port: validated.advisory_default_port,
        auto_reconnect: true,
        client_addr: validated.client_addr,
        udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
    };

    // Declare RAII `ForbiddenPortsGuard` BEFORE `tunnel` so on panic/abort `tunnel` drops
    // (closing local listeners) BEFORE `ports_guard` unregisters the ports from `DialGuard`.
    let mut ports_guard = ForbiddenPortsGuard::new(Arc::clone(&inner));

    // 4. Start Direct-Only `GameClientTunnel` on the daemon's EXISTING `ManagedPenEndpoint`,
    //    registering ALL bound loopback TCP/UDP game ports in `DialGuard` synchronously via
    //    `on_bound` BEFORE any accept/recv loop starts (`CC-06` / `@swinherd` #5448).
    let tunnel = tokio::select! {
        biased;
        _ = daemon_cancel.cancelled() => {
            send_error_and_drain(&mut write_half, &mut reader, "hogman daemon is shutting down").await;
            return;
        }
        _ = server_cancel.cancelled() => {
            send_error_and_drain(&mut write_half, &mut reader, "hogman daemon is shutting down").await;
            return;
        }
        _ = pen_cancel.cancelled() => {
            send_error_and_drain(&mut write_half, &mut reader, "pen stopped or revoked").await;
            return;
        }
        _ = wait_for_client_disconnect(&mut reader) => {
            return;
        }
        res = GameClientTunnel::start_verified_with_on_bound(
            endpoint,
            tunnel_cfg,
            &state,
            Some(host_monitor),
            |tcp, udp| {
                if let Some(addr) = tcp {
                    ports_guard.register(addr.port());
                }
                if let Some(addr) = udp {
                    ports_guard.register(addr.port());
                }
            },
        ) => {
            match res {
                Ok(t) => t,
                Err(err) => {
                    send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
                    return;
                }
            }
        }
    };

    let local_tcp_addr = tunnel.local_tcp_addr();
    let local_udp_addr = tunnel.local_udp_addr();

    if let Err(err) = write_json_line(
        &mut write_half,
        &GameConnectIpcResponse::ok(local_tcp_addr, local_udp_addr),
        GAME_IPC_CONNECT_TIMEOUT,
    )
    .await
    {
        debug!(%err, "failed writing game IPC ok response; tearing down tunnel");
        tunnel.shutdown().await;
        drop(ports_guard);
        return;
    }

    info!(
        group_id = %validated.group_id.to_hex(),
        tcp = ?local_tcp_addr,
        udp = ?local_udp_addr,
        "started daemon-coordinated Direct-Only game tunnel on shared pen endpoint"
    );

    // 6. Instant crash-proof liveness tether.
    let close_reason: Option<&'static str> = tokio::select! {
        biased;
        _ = daemon_cancel.cancelled() => Some("daemon shutting down"),
        _ = server_cancel.cancelled() => Some("daemon shutting down"),
        _ = pen_cancel.cancelled() => Some("pen stopped or revoked"),
        _ = wait_for_host_inactive_in_routes(&mut routes_rx, &routes, validated.host_pubkey) => {
            Some("remote game host is no longer an active server")
        }
        _ = tunnel.closed() => Some("direct-only game tunnel closed"),
        _ = wait_for_client_disconnect(&mut reader) => None,
    };

    if let Some(reason) = close_reason {
        let notice = GameConnectIpcNotice {
            event: "closed".to_owned(),
            reason: reason.to_owned(),
        };
        let _ = write_json_line(&mut write_half, &notice, Duration::from_secs(1)).await;
        let _ = write_half.shutdown().await;
    }

    tunnel.shutdown().await;
    drop(ports_guard);
}

/// Live client-side tether returned by [`connect_game_via_daemon_ipc`].
///
/// Dropping this handle closes the `game.sock` Unix stream immediately, signaling `hogman daemon`
/// to tear down the `GameClientTunnel` and unregister its bound loopback ports from `DialGuard`.
#[cfg(unix)]
pub struct DaemonGameIpcSession {
    local_tcp_addr: Option<SocketAddr>,
    local_udp_addr: Option<SocketAddr>,
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    _write_half: tokio::net::unix::OwnedWriteHalf,
}

#[cfg(unix)]
impl fmt::Debug for DaemonGameIpcSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonGameIpcSession")
            .field("local_tcp_addr", &self.local_tcp_addr)
            .field("local_udp_addr", &self.local_udp_addr)
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
impl DaemonGameIpcSession {
    /// Returns the daemon-bound local loopback TCP address, if enabled.
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.local_tcp_addr
    }

    /// Returns the daemon-bound local loopback UDP address, if enabled.
    pub fn local_udp_addr(&self) -> Option<SocketAddr> {
        self.local_udp_addr
    }

    /// Resolves once the daemon closes the tethered game tunnel (returning the optional
    /// structured close reason from `{"event":"closed","reason":"..."}`, or `None` on EOF).
    pub async fn wait_closed(&mut self) -> Option<String> {
        let mut line = Vec::new();
        let mut total_bytes: usize = 0;

        loop {
            let avail = match self.reader.fill_buf().await {
                Ok(buf) if !buf.is_empty() => buf,
                _ => return None,
            };
            if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                let chunk_with_nl = pos + 1;
                if total_bytes.saturating_add(chunk_with_nl) > MAX_GAME_IPC_RESPONSE_BYTES {
                    return None;
                }
                line.extend_from_slice(&avail[..pos]);
                self.reader.consume(chunk_with_nl);
                if line.ends_with(b"\r") {
                    line.pop();
                }
                return serde_json::from_slice::<GameConnectIpcNotice>(&line)
                    .ok()
                    .filter(|n| n.event == "closed")
                    .map(|n| n.reason);
            }
            let avail_len = avail.len();
            if total_bytes.saturating_add(avail_len) > MAX_GAME_IPC_RESPONSE_BYTES {
                return None;
            }
            line.extend_from_slice(avail);
            total_bytes += avail_len;
            self.reader.consume(avail_len);
        }
    }
}

/// Connects to `hogman daemon`'s owner-only `game.sock`, verifies socket ownership (`0600`,
/// non-symlink, same UID) and `peer_cred()`, requests a Direct-Only game tunnel on the daemon's
/// existing per-pen endpoint, and returns a live [`DaemonGameIpcSession`] tether.
#[cfg(unix)]
pub async fn connect_game_via_daemon_ipc(
    socket_path: &Path,
    request: &GameConnectIpcRequest,
) -> anyhow::Result<DaemonGameIpcSession> {
    let expected_uid = verify_unix_socket_ownership(socket_path)?;
    let stream = tokio::time::timeout(
        GAME_IPC_CONNECT_TIMEOUT,
        tokio::net::UnixStream::connect(socket_path),
    )
    .await
    .map_err(|_| anyhow::anyhow!("timed out connecting to daemon game socket"))??;

    let peer = stream.peer_cred()?;
    if peer.uid() != expected_uid {
        bail!(
            "daemon game socket peer uid {} does not match current uid {expected_uid}",
            peer.uid()
        );
    }

    let mut payload = serde_json::to_vec(request)?;
    payload.push(b'\n');
    if payload.len() > MAX_GAME_IPC_REQUEST_BYTES {
        bail!(
            "game IPC request size {} exceeds maximum ({MAX_GAME_IPC_REQUEST_BYTES} bytes)",
            payload.len()
        );
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::with_capacity(MAX_GAME_IPC_RESPONSE_BYTES + 64, read_half);

    tokio::time::timeout(GAME_IPC_CONNECT_TIMEOUT, async {
        write_half.write_all(&payload).await?;
        write_half.flush().await
    })
    .await
    .map_err(|_| anyhow::anyhow!("timed out writing game IPC request"))??;

    let resp_bytes = read_bounded_line(
        &mut reader,
        MAX_GAME_IPC_RESPONSE_BYTES,
        GAME_IPC_RESPONSE_READ_TIMEOUT,
    )
    .await
    .map_err(|err| anyhow::anyhow!("failed reading daemon game IPC response: {err}"))?;

    let resp: GameConnectIpcResponse = serde_json::from_slice(&resp_bytes)
        .map_err(|err| anyhow::anyhow!("invalid daemon game IPC response JSON: {err}"))?;

    if !resp.ok {
        bail!(
            "{}",
            resp.error
                .unwrap_or_else(|| "daemon rejected game tunnel request".to_owned())
        );
    }

    if let Some(tcp) = resp.local_tcp_addr
        && !tcp.ip().is_loopback()
    {
        bail!("daemon returned non-loopback TCP game address {tcp}");
    }
    if let Some(udp) = resp.local_udp_addr
        && !udp.ip().is_loopback()
    {
        bail!("daemon returned non-loopback UDP game address {udp}");
    }

    match request.protocol {
        GameProtocolIpc::Tcp if resp.local_tcp_addr.is_none() => {
            bail!("daemon game IPC response missing local_tcp_addr for TCP tunnel");
        }
        GameProtocolIpc::Udp if resp.local_udp_addr.is_none() => {
            bail!("daemon game IPC response missing local_udp_addr for UDP tunnel");
        }
        GameProtocolIpc::TcpAndUdp
            if resp.local_tcp_addr.is_none() || resp.local_udp_addr.is_none() =>
        {
            bail!(
                "daemon game IPC response missing local TCP/UDP addresses for tcp_and_udp tunnel"
            );
        }
        _ => {}
    }

    Ok(DaemonGameIpcSession {
        local_tcp_addr: resp.local_tcp_addr,
        local_udp_addr: resp.local_udp_addr,
        reader,
        _write_half: write_half,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::Ed25519SecretKey;

    fn sample_request() -> GameConnectIpcRequest {
        let host_pk = Ed25519SecretKey::generate().unwrap().public_key();
        GameConnectIpcRequest {
            group_id_hex: GroupId([0x42u8; 32]).to_hex(),
            share_fqdn: "Valheim--MyFarm.p.example.net".to_owned(),
            host_pubkey_hex: host_pk.to_hex(),
            direct_addrs: vec!["127.0.0.1:45555".parse().unwrap()],
            protocol: GameProtocolIpc::TcpAndUdp,
            local_tcp_port: 0,
            local_udp_port: 0,
            advisory_default_port: Some(25565),
            client_addr: Some("127.0.0.1:50000".parse().unwrap()),
        }
    }

    #[test]
    fn validate_request_accepts_valid_and_normalizes_fqdn() {
        let req = sample_request();
        let validated = validate_game_connect_request(req).expect("valid request");
        assert_eq!(validated.share_fqdn, "valheim--myfarm.p.example.net");
        assert_eq!(validated.protocol, GameProtocol::TcpAndUdp);
        assert_eq!(validated.direct_addrs.len(), 1);
    }

    #[test]
    fn validate_request_rejects_unknown_fields_and_invalid_inputs() {
        // deny_unknown_fields
        let bad_json = r#"{"group_id_hex":"00","share_fqdn":"a.b","host_pubkey_hex":"00","protocol":"tcp","extra_field":1}"#;
        assert!(serde_json::from_str::<GameConnectIpcRequest>(bad_json).is_err());

        // bad group_id_hex
        let mut r = sample_request();
        r.group_id_hex = "not-hex".to_owned();
        assert!(validate_game_connect_request(r).is_err());

        // bad host_pubkey_hex
        let mut r = sample_request();
        r.host_pubkey_hex = "ab".repeat(31);
        assert!(validate_game_connect_request(r).is_err());

        // invalid FQDNs
        for bad_fqdn in [
            "",
            ".leading.dot",
            "trailing.dot.",
            "double..dot",
            "-leading-hyphen.example",
            "trailing-hyphen-.example",
            "bad space.example",
            "bad/slash.example",
            &"a".repeat(254),
        ] {
            let mut r = sample_request();
            r.share_fqdn = bad_fqdn.to_owned();
            assert!(
                validate_game_connect_request(r).is_err(),
                "expected invalid share_fqdn {bad_fqdn:?} to be rejected"
            );
        }

        // > 16 direct_addrs
        let mut r = sample_request();
        r.direct_addrs = (0..=MAX_GAME_IPC_DIRECT_ADDRS)
            .map(|i| SocketAddr::from(([127, 0, 0, 1], 30_000 + i as u16)))
            .collect();
        assert!(validate_game_connect_request(r).is_err());

        // port 0 or unspecified direct_addr
        let mut r = sample_request();
        r.direct_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        assert!(validate_game_connect_request(r).is_err());

        let mut r = sample_request();
        r.direct_addrs = vec!["0.0.0.0:12345".parse().unwrap()];
        assert!(validate_game_connect_request(r).is_err());

        // non-loopback client_addr
        let mut r = sample_request();
        r.client_addr = Some("192.168.1.5:50000".parse().unwrap());
        let err = validate_game_connect_request(r).unwrap_err();
        assert!(err.contains("non-loopback"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_bounded_line_enforces_size_limit_and_preserves_trailing_bytes() {
        let data = b"{\"ok\":true}\nextra";
        let mut reader = BufReader::new(&data[..]);
        let line = read_bounded_line(&mut reader, 64, Duration::from_secs(1))
            .await
            .expect("read line");
        assert_eq!(line, b"{\"ok\":true}");
        assert_eq!(
            reader.buffer(),
            b"extra",
            "trailing bytes must remain visible in BufReader"
        );

        let oversized = vec![b'a'; MAX_GAME_IPC_REQUEST_BYTES + 1];
        let mut over_reader = BufReader::new(&oversized[..]);
        let err = read_bounded_line(
            &mut over_reader,
            MAX_GAME_IPC_REQUEST_BYTES,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ReadLineError::TooLarge));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bound_game_ipc_socket_refuses_symlink_target() {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let root = std::env::temp_dir().join(format!("hm-game-sock-sym-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&root).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let target = root.join("victim.txt");
        std::fs::write(&target, b"keep").unwrap();
        let sock_link = root.join("game.sock");
        std::os::unix::fs::symlink(&target, &sock_link).unwrap();

        let err = BoundGameIpcSocket::bind(sock_link.clone())
            .err()
            .expect("symlink game.sock bind must fail closed");
        assert!(err.to_string().contains("symlink"));
        assert!(target.exists(), "symlink target must remain untouched");

        let client_err = connect_game_via_daemon_ipc(&sock_link, &sample_request())
            .await
            .unwrap_err();
        assert!(client_err.to_string().contains("symlink"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn forbidden_ports_guard_refcounts_shared_tcp_udp_port_and_unregisters_on_panic() {
        use super::super::{DaemonConfig, DaemonRuntime};

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-fpg-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let daemon = DaemonRuntime::start(DaemonConfig::new(state_dir.clone()))
            .await
            .expect("start empty daemon");
        let inner = Arc::clone(&daemon.inner);
        let port: u16 = 45_678;
        assert!(!daemon.dial_guard().is_forbidden_loopback_port(port));

        // Two guards registering the same port (and one registering twice for TCP+UDP sharing).
        let mut g1 = ForbiddenPortsGuard::new(Arc::clone(&inner));
        g1.register(port);
        g1.register(port);
        let mut g2 = ForbiddenPortsGuard::new(Arc::clone(&inner));
        g2.register(port);
        assert!(daemon.dial_guard().is_forbidden_loopback_port(port));

        drop(g1);
        assert!(
            daemon.dial_guard().is_forbidden_loopback_port(port),
            "port must remain forbidden while second guard still holds a refcount"
        );

        // Simulate panic unwinding while holding g2 -> Drop must still unregister unconditionally!
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = g2;
            panic!("simulated task panic");
        }));
        assert!(panic_res.is_err());
        assert!(
            !daemon.dial_guard().is_forbidden_loopback_port(port),
            "RAII ForbiddenPortsGuard::drop must clear forbidden port even across panic unwind"
        );

        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
