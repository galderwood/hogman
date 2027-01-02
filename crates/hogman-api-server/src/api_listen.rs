//! Opt-in local `<state_dir>/api/listen.sock` ephemeral peer-authenticated `ALPN_STREAM`
//! listener server (Wave 4B-1, `RT-15` strictly intact).
//!
//! Security & isolation invariants:
//! - Strictly gated on `DeveloperApiConfig::is_ephemeral_streams_enabled()` (`enabled == true`,
//!   `!allowed_pens.is_empty()`, and `allow_ephemeral_streams == true`; default `false`).
//! - Zero `DaemonInner`, `ClientStore`, `store_lock`, or keychain handles; listener registration
//!   is injected strictly through [`ApiEphemeralStreamHost`].
//! - Lives at `<state_dir>/api/listen.sock` (`0600` staged atomic rename inside verified `0700`
//!   `<state_dir>/api/`), enforcing `SO_PEERCRED` UID equality on every `accept()`.
//! - Single-connection inline upgrade (`1`-line JSON request -> Line 1 `listening` -> Line 2
//!   `accepted` -> raw full-duplex `64 KiB` `splice_quic_and_stream`). Disconnecting the socket
//!   immediately drops the RAII listener guard and removes `ALPN_STREAM` if idle.

#![forbid(unsafe_code)]
#![cfg_attr(not(unix), allow(dead_code))]

use std::collections::HashSet;
#[cfg(unix)]
use std::fmt;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use iroh::endpoint::VarInt;
use serde::Deserialize;
#[cfg(unix)]
use serde::Serialize;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
#[cfg(unix)]
use tokio::task::{JoinHandle, JoinSet};
#[cfg(unix)]
use tokio_util::sync::CancellationToken;
#[cfg(unix)]
use tracing::debug;

#[cfg(unix)]
use hogman_desktop_platform::unix_sock::{UnixSocketError, bind_hardened_unix_listener};
use hogman_dag::Ed25519PublicKey;
use hogman_dag::names::validate_pen_slug;
#[cfg(unix)]
use hogman_net::stream::{graceful_ephemeral_drain_and_close, splice_quic_and_stream};

use crate::api_dial::{API_DIAL_HANDSHAKE_TIMEOUT, ApiDialError, is_lower_hex_64};
#[cfg(unix)]
use crate::api_dial::{
    API_DIAL_PRE_ACK_PIPELINING_MESSAGE, ReadLineError, read_bounded_dial_line,
    send_dial_error_and_drain, unlink_owned_socket,
};
use crate::api_server::default_api_socket_dir;
#[cfg(unix)]
use crate::api_server::verify_api_peer_uid;
pub use crate::api_traits::{
    AcceptedApiEphemeralStream, ApiEphemeralStreamHost, ApiListenParams,
    ApiRegisteredEphemeralListener,
};
use crate::developer_api_config::DeveloperApiConfig;

/// Filename of the opt-in ephemeral stream listener socket inside `<state_dir>/api/`.
pub const API_LISTEN_SOCKET_FILE_NAME: &str = "listen.sock";

/// Hard upper bound on the 1-line JSON listen request frame (including trailing `\n`, `4 KiB`).
pub const MAX_API_LISTEN_REQUEST_BYTES: usize = 4096;

/// Maximum simultaneous in-flight handshakes on `listen.sock`.
pub const MAX_API_LISTEN_HANDSHAKES: usize = 16;

/// Maximum simultaneous active ephemeral listeners over `listen.sock`.
pub const MAX_API_LISTEN_CONCURRENT: usize = 16;

/// Maximum explicit allowed peer keys per `listen.sock` request.
pub const MAX_API_LISTEN_ALLOWED_PEERS: usize = 128;

/// Minimum clamped TTL on `listen.sock` (`5 s`).
pub const API_LISTEN_MIN_TTL_SECS: u64 = 5;

/// Maximum clamped TTL on `listen.sock` (`600 s`).
pub const API_LISTEN_MAX_TTL_SECS: u64 = 600;

/// Default TTL on `listen.sock` (`300 s`).
pub const API_LISTEN_DEFAULT_TTL_SECS: u64 = 300;

#[cfg(unix)]
const API_LISTEN_STREAM_ABORT_CODE: u32 = 1;

const fn default_true() -> bool {
    true
}

/// Returns `<state_dir>/api/listen.sock`.
pub fn default_api_listen_socket_path(state_dir: &Path) -> PathBuf {
    default_api_socket_dir(state_dir).join(API_LISTEN_SOCKET_FILE_NAME)
}

/// Resolves the `listen.sock` path as a sibling of a custom `api_socket_path` when set,
/// or `<state_dir>/api/listen.sock` by default.
pub fn resolve_api_listen_socket_path(state_dir: &Path, api_socket_path: Option<&Path>) -> PathBuf {
    match api_socket_path {
        Some(custom_api) => match custom_api.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                parent.join(API_LISTEN_SOCKET_FILE_NAME)
            }
            _ => default_api_listen_socket_path(state_dir),
        },
        None => default_api_listen_socket_path(state_dir),
    }
}

/// Configurable concurrency and handshake limits for `<state_dir>/api/listen.sock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiListenServerLimits {
    pub max_handshakes: usize,
    pub handshake_timeout: Duration,
    pub max_concurrent_listeners: usize,
}

impl Default for ApiListenServerLimits {
    fn default() -> Self {
        Self {
            max_handshakes: MAX_API_LISTEN_HANDSHAKES,
            handshake_timeout: API_DIAL_HANDSHAKE_TIMEOUT,
            max_concurrent_listeners: MAX_API_LISTEN_CONCURRENT,
        }
    }
}

/// Wire JSON request sent as a single `\n`-terminated UTF-8 line over `listen.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiListenRequest {
    pub pen: String,
    pub allowed_peers: Vec<String>,
    #[serde(default = "default_true")]
    pub direct_only: bool,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct ApiListeningResponse {
    ok: bool,
    event: &'static str,
    pen: String,
    group_id: String,
    listener_id: String,
    token_hex: String,
    expires_at_unix: i64,
}

#[cfg(unix)]
#[derive(Debug, Serialize)]
struct ApiAcceptedResponse {
    ok: bool,
    event: &'static str,
    peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    member_id: Option<String>,
    relayed: bool,
}

/// Validates and normalizes an [`ApiListenRequest`] against `config`.
pub fn validate_api_listen_request(
    req: ApiListenRequest,
    config: &DeveloperApiConfig,
) -> Result<ApiListenParams, ApiDialError> {
    if !config.is_ephemeral_streams_enabled() {
        return Err(ApiDialError::forbidden(
            "listen.sock is disabled in developer_api.json (set allow_ephemeral_streams: true)",
        ));
    }

    if !is_lower_hex_64(&req.pen) && validate_pen_slug(&req.pen).is_err() {
        return Err(ApiDialError::bad_request(
            "invalid `pen`: expected a valid pen slug or 64-char lowercase hex group_id",
        ));
    }

    if req.allowed_peers.is_empty() {
        return Err(ApiDialError::bad_request(
            "listen request requires at least one explicit peer_id in `allowed_peers`",
        ));
    }
    if req.allowed_peers.len() > MAX_API_LISTEN_ALLOWED_PEERS {
        return Err(ApiDialError::bad_request(format!(
            "`allowed_peers` exceeds maximum ({MAX_API_LISTEN_ALLOWED_PEERS})"
        )));
    }

    let mut seen = HashSet::with_capacity(req.allowed_peers.len());
    let mut allowed_peers = Vec::with_capacity(req.allowed_peers.len());
    for raw in &req.allowed_peers {
        if !is_lower_hex_64(raw) {
            return Err(ApiDialError::bad_request(
                "invalid peer_id in `allowed_peers`: expected 64 lowercase hex chars",
            ));
        }
        let pk = Ed25519PublicKey::from_hex(raw).map_err(|_| {
            ApiDialError::bad_request("invalid Ed25519 public key in `allowed_peers`")
        })?;
        pk.validate().map_err(|_| {
            ApiDialError::bad_request("invalid Ed25519 public key in `allowed_peers`")
        })?;
        if seen.insert(pk) {
            allowed_peers.push(pk);
        }
    }

    if !req.direct_only && !config.allow_dial_relay {
        return Err(ApiDialError::forbidden(
            "direct_only=false is not permitted by developer_api.json allow_dial_relay",
        ));
    }

    let ttl_secs = req
        .ttl_secs
        .unwrap_or(API_LISTEN_DEFAULT_TTL_SECS)
        .clamp(API_LISTEN_MIN_TTL_SECS, API_LISTEN_MAX_TTL_SECS);

    Ok(ApiListenParams {
        pen: req.pen,
        allowed_peers,
        direct_only: req.direct_only,
        ttl: Duration::from_secs(ttl_secs),
    })
}

/// Shared state for `<state_dir>/api/listen.sock` handlers (`RT-15`: zero keychain or `DaemonInner`
/// handles).
#[cfg(unix)]
pub struct ApiListenServerState {
    pub(crate) config: DeveloperApiConfig,
    pub(crate) host: Arc<dyn ApiEphemeralStreamHost>,
    pub(crate) handshake_sem: Arc<Semaphore>,
    pub(crate) handshake_timeout: Duration,
    pub(crate) listener_sem: Arc<Semaphore>,
    pub(crate) cancel: CancellationToken,
}

#[cfg(unix)]
impl ApiListenServerState {
    pub fn new(
        config: DeveloperApiConfig,
        host: Arc<dyn ApiEphemeralStreamHost>,
        limits: ApiListenServerLimits,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            config,
            host,
            handshake_sem: Arc::new(Semaphore::new(limits.max_handshakes.max(1))),
            handshake_timeout: limits.handshake_timeout,
            listener_sem: Arc::new(Semaphore::new(limits.max_concurrent_listeners.max(1))),
            cancel,
        }
    }
}

#[cfg(unix)]
impl fmt::Debug for ApiListenServerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiListenServerState")
            .field("ephemeral_enabled", &self.config.is_ephemeral_streams_enabled())
            .finish_non_exhaustive()
    }
}

/// Pre-bound `0600` Unix listener for `<state_dir>/api/listen.sock`.
#[cfg(unix)]
#[derive(Debug)]
pub struct BoundApiListenSocket {
    socket_path: PathBuf,
    listener: Option<tokio::net::UnixListener>,
    expected_uid: u32,
}

#[cfg(unix)]
impl BoundApiListenSocket {
    pub fn bind(socket_path: PathBuf) -> Result<Self, UnixSocketError> {
        let (listener, expected_uid) = bind_hardened_unix_listener(&socket_path)?;
        Ok(Self {
            socket_path,
            listener: Some(listener),
            expected_uid,
        })
    }
}

#[cfg(unix)]
impl Drop for BoundApiListenSocket {
    fn drop(&mut self) {
        if self.listener.is_some() {
            unlink_owned_socket(&self.socket_path);
        }
    }
}

/// Opt-in local `<state_dir>/api/listen.sock` ephemeral stream listener server.
#[cfg(unix)]
pub struct UnixApiListenServer {
    socket_path: PathBuf,
    cancel: CancellationToken,
    accept_task: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl fmt::Debug for UnixApiListenServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixApiListenServer")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

#[cfg(unix)]
async fn handle_api_listen_connection(
    stream: tokio::net::UnixStream,
    state: Arc<ApiListenServerState>,
    handshake_permit: OwnedSemaphorePermit,
    conn_cancel: CancellationToken,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::with_capacity(MAX_API_LISTEN_REQUEST_BYTES + 64, read_half);

    let raw_line = match read_bounded_dial_line(
        &mut reader,
        MAX_API_LISTEN_REQUEST_BYTES,
        state.handshake_timeout,
        &conn_cancel,
    )
    .await
    {
        Ok(line) => line,
        Err(ReadLineError::Eof | ReadLineError::Cancelled) => return,
        Err(ReadLineError::UnexpectedEof) => {
            send_dial_error_and_drain(
                &mut write_half,
                &mut reader,
                ApiDialError::bad_request("incomplete listen request line (missing trailing newline)"),
            )
            .await;
            return;
        }
        Err(ReadLineError::TooLarge) => {
            send_dial_error_and_drain(
                &mut write_half,
                &mut reader,
                ApiDialError::bad_request(format!(
                    "listen request exceeds maximum {MAX_API_LISTEN_REQUEST_BYTES} bytes"
                )),
            )
            .await;
            return;
        }
        Err(ReadLineError::Timeout) => {
            send_dial_error_and_drain(
                &mut write_half,
                &mut reader,
                ApiDialError::timeout("timed out reading listen request"),
            )
            .await;
            return;
        }
        Err(ReadLineError::Io(err)) => {
            debug!(%err, "listen.sock I/O error reading request");
            return;
        }
    };

    let mut probe = [0u8; 1];
    let has_pipelined_bytes = !reader.buffer().is_empty()
        || matches!(reader.get_ref().try_read(&mut probe), Ok(n) if n > 0);
    if has_pipelined_bytes {
        send_dial_error_and_drain(
            &mut write_half,
            &mut reader,
            ApiDialError::bad_request(API_DIAL_PRE_ACK_PIPELINING_MESSAGE),
        )
        .await;
        return;
    }

    let line_str = match std::str::from_utf8(&raw_line) {
        Ok(s) => s,
        Err(_) => {
            send_dial_error_and_drain(
                &mut write_half,
                &mut reader,
                ApiDialError::bad_request("listen request must be valid UTF-8 JSON"),
            )
            .await;
            return;
        }
    };
    let parsed_req: ApiListenRequest = match serde_json::from_str(line_str) {
        Ok(req) => req,
        Err(err) => {
            send_dial_error_and_drain(
                &mut write_half,
                &mut reader,
                ApiDialError::bad_request(format!("invalid listen request JSON: {err}")),
            )
            .await;
            return;
        }
    };

    let params = match validate_api_listen_request(parsed_req, &state.config) {
        Ok(p) => p,
        Err(err) => {
            send_dial_error_and_drain(&mut write_half, &mut reader, err).await;
            return;
        }
    };

    let Ok(listener_permit) = Arc::clone(&state.listener_sem).try_acquire_owned() else {
        send_dial_error_and_drain(
            &mut write_half,
            &mut reader,
            ApiDialError::rate_limited("maximum concurrent listen.sock listeners reached", 100),
        )
        .await;
        return;
    };
    drop(handshake_permit);
    let _listener_permit = listener_permit;

    let registered = match state
        .host
        .register_ephemeral_listener(params, conn_cancel.clone())
        .await
    {
        Ok(reg) => reg,
        Err(err) => {
            send_dial_error_and_drain(&mut write_half, &mut reader, err).await;
            return;
        }
    };

    let token_hex = registered.token.to_hex();
    let listening_resp = ApiListeningResponse {
        ok: true,
        event: "listening",
        pen: registered.pen_slug,
        group_id: registered.group_id.to_hex(),
        listener_id: registered.listener_id,
        token_hex: token_hex.to_string(),
        expires_at_unix: registered.expires_at_unix,
    };
    drop(token_hex);

    let mut listening_wire = match serde_json::to_vec(&listening_resp) {
        Ok(b) => b,
        Err(_) => return,
    };
    listening_wire.push(b'\n');

    let write_ok = tokio::select! {
        biased;
        _ = conn_cancel.cancelled() => false,
        res = tokio::time::timeout(Duration::from_secs(2), async {
            write_half.write_all(&listening_wire).await?;
            write_half.flush().await
        }) => matches!(res, Ok(Ok(()))),
    };
    if !write_ok {
        return;
    }

    let mut accept_rx = registered.accept_rx;
    let _listener_guard = registered._guard;

    // Wait for remote peer acceptance while monitoring client disconnect (process tether).
    let mut pre_accept_buf = [0u8; 16];
    let accepted = tokio::select! {
        biased;
        _ = conn_cancel.cancelled() => {
            send_dial_error_and_drain(
                &mut write_half,
                &mut reader,
                ApiDialError::unavailable("daemon is shutting down"),
            )
            .await;
            return;
        }
        read_res = reader.read(&mut pre_accept_buf) => {
            // Client either disconnected (Ok(0)) or pipelined raw bytes before `accepted`.
            if matches!(read_res, Ok(n) if n > 0) {
                send_dial_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    ApiDialError::bad_request(API_DIAL_PRE_ACK_PIPELINING_MESSAGE),
                )
                .await;
            }
            return;
        }
        res = &mut accept_rx => {
            match res {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    send_dial_error_and_drain(&mut write_half, &mut reader, err).await;
                    return;
                }
                Err(_) => {
                    send_dial_error_and_drain(
                        &mut write_half,
                        &mut reader,
                        ApiDialError::timeout("ephemeral listener expired or closed"),
                    )
                    .await;
                    return;
                }
            }
        }
    };

    // Single-use listener slot is already consumed; drop listener guard before splicing.
    drop(_listener_guard);

    if conn_cancel.is_cancelled() || accepted.cancel.is_cancelled() {
        let mut send = accepted.send;
        let mut recv = accepted.recv;
        let _ = send.reset(VarInt::from_u32(API_LISTEN_STREAM_ABORT_CODE));
        let _ = recv.stop(VarInt::from_u32(API_LISTEN_STREAM_ABORT_CODE));
        send_dial_error_and_drain(
            &mut write_half,
            &mut reader,
            ApiDialError::denied("ephemeral stream cancelled before handoff"),
        )
        .await;
        return;
    }

    let accepted_resp = ApiAcceptedResponse {
        ok: true,
        event: "accepted",
        peer_id: accepted.peer_id.to_hex(),
        handle: accepted.handle,
        device_name: accepted.device_name,
        member_id: accepted.member_id.map(hex::encode),
        relayed: accepted.relayed,
    };
    let mut accepted_wire = match serde_json::to_vec(&accepted_resp) {
        Ok(b) => b,
        Err(_) => {
            let mut send = accepted.send;
            let mut recv = accepted.recv;
            let _ = send.reset(VarInt::from_u32(API_LISTEN_STREAM_ABORT_CODE));
            let _ = recv.stop(VarInt::from_u32(API_LISTEN_STREAM_ABORT_CODE));
            return;
        }
    };
    accepted_wire.push(b'\n');

    let write_acc_ok = tokio::select! {
        biased;
        _ = conn_cancel.cancelled() => false,
        _ = accepted.cancel.cancelled() => false,
        res = tokio::time::timeout(Duration::from_secs(2), async {
            write_half.write_all(&accepted_wire).await?;
            write_half.flush().await
        }) => matches!(res, Ok(Ok(()))),
    };
    if !write_acc_ok {
        let mut send = accepted.send;
        let mut recv = accepted.recv;
        let _ = send.reset(VarInt::from_u32(API_LISTEN_STREAM_ABORT_CODE));
        let _ = recv.stop(VarInt::from_u32(API_LISTEN_STREAM_ABORT_CODE));
        return;
    }

    let splice_cancel = CancellationToken::new();
    let splice_done = CancellationToken::new();
    let peer_cancel = accepted.cancel;
    let _stream_guard = accepted._guard;

    let cancel_bridge = async {
        tokio::select! {
            biased;
            _ = splice_done.cancelled() => {}
            _ = conn_cancel.cancelled() => splice_cancel.cancel(),
            _ = peer_cancel.cancelled() => splice_cancel.cancel(),
        }
    };
    let run_splice = async {
        let completed_cleanly = splice_quic_and_stream(
            accepted.send,
            accepted.recv,
            reader.into_inner(),
            write_half,
            Vec::new(),
            splice_cancel.clone(),
        )
        .await;
        graceful_ephemeral_drain_and_close(&accepted.conn, completed_cleanly, &splice_cancel).await;
        splice_done.cancel();
    };
    tokio::join!(run_splice, cancel_bridge);
}

#[cfg(unix)]
impl UnixApiListenServer {
    pub fn start(mut bound: BoundApiListenSocket, state: Arc<ApiListenServerState>) -> Self {
        let socket_path = bound.socket_path.clone();
        let listener = bound
            .listener
            .take()
            .expect("BoundApiListenSocket listener taken once");
        let expected_uid = bound.expected_uid;
        let cancel = state.cancel.child_token();
        let server_cancel = cancel.clone();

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
                                debug!(%err, "listen.sock accept error");
                                continue;
                            }
                        };

                        let peer_check = stream
                            .peer_cred()
                            .map_err(|err| format!("peer_cred error: {err}"))
                            .and_then(|cred| {
                                verify_api_peer_uid(cred.uid(), expected_uid, cred.pid())
                            });
                        if let Err(reason) = peer_check {
                            debug!(%reason, "rejected listen.sock peer");
                            drop(stream);
                            continue;
                        }

                        let Ok(handshake_permit) = Arc::clone(&state.handshake_sem).try_acquire_owned() else {
                            debug!("rejecting listen.sock connection: max concurrent handshakes reached");
                            drop(stream);
                            continue;
                        };

                        let conn_state = Arc::clone(&state);
                        let conn_cancel = server_cancel.clone();
                        active_tasks.spawn(async move {
                            handle_api_listen_connection(
                                stream,
                                conn_state,
                                handshake_permit,
                                conn_cancel,
                            )
                            .await;
                        });
                    }
                }
            }

            let drain = async { while active_tasks.join_next().await.is_some() {} };
            if tokio::time::timeout(Duration::from_secs(3), drain)
                .await
                .is_err()
            {
                active_tasks.shutdown().await;
            }
        });

        Self {
            socket_path,
            cancel,
            accept_task: Some(accept_task),
        }
    }

    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
        unlink_owned_socket(&self.socket_path);
    }
}

#[cfg(unix)]
impl Drop for UnixApiListenServer {
    fn drop(&mut self) {
        self.cancel.cancel();
        unlink_owned_socket(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_dial::ApiDialErrorCode;
    use hogman_dag::Ed25519SecretKey;

    #[test]
    fn validate_listen_request_enforces_opt_in_allowlist_and_ttl_clamping() {
        let peer = Ed25519SecretKey::generate().unwrap().public_key();
        let disabled = DeveloperApiConfig {
            enabled: true,
            allowed_pens: vec!["lab".to_owned()],
            allowed_dial_services: vec!["ollama".to_owned()],
            allow_dial_relay: false,
            allow_ephemeral_streams: false,
        };
        let err_off = validate_api_listen_request(
            ApiListenRequest {
                pen: "lab".to_owned(),
                allowed_peers: vec![peer.to_hex()],
                direct_only: true,
                ttl_secs: None,
            },
            &disabled,
        )
        .unwrap_err();
        assert_eq!(err_off.code, ApiDialErrorCode::Forbidden);

        let enabled = DeveloperApiConfig {
            allow_ephemeral_streams: true,
            ..disabled
        };

        // Empty allowed_peers rejected fail-closed.
        let err_empty = validate_api_listen_request(
            ApiListenRequest {
                pen: "lab".to_owned(),
                allowed_peers: Vec::new(),
                direct_only: true,
                ttl_secs: None,
            },
            &enabled,
        )
        .unwrap_err();
        assert_eq!(err_empty.code, ApiDialErrorCode::BadRequest);

        // direct_only=false rejected when allow_dial_relay=false.
        let err_relay = validate_api_listen_request(
            ApiListenRequest {
                pen: "lab".to_owned(),
                allowed_peers: vec![peer.to_hex()],
                direct_only: false,
                ttl_secs: None,
            },
            &enabled,
        )
        .unwrap_err();
        assert_eq!(err_relay.code, ApiDialErrorCode::Forbidden);

        // TTL clamped to 5..=600.
        let ok_low = validate_api_listen_request(
            ApiListenRequest {
                pen: "lab".to_owned(),
                allowed_peers: vec![peer.to_hex(), peer.to_hex()],
                direct_only: true,
                ttl_secs: Some(1),
            },
            &enabled,
        )
        .unwrap();
        assert_eq!(ok_low.ttl, Duration::from_secs(API_LISTEN_MIN_TTL_SECS));
        assert_eq!(ok_low.allowed_peers.len(), 1, "duplicates deduplicated");

        let ok_high = validate_api_listen_request(
            ApiListenRequest {
                pen: "lab".to_owned(),
                allowed_peers: vec![peer.to_hex()],
                direct_only: true,
                ttl_secs: Some(99_999),
            },
            &enabled,
        )
        .unwrap();
        assert_eq!(ok_high.ttl, Duration::from_secs(API_LISTEN_MAX_TTL_SECS));
    }
}
