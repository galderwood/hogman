//! Dedicated host-only local IPC server and client (`<state_dir>/ipc.sock` on Unix;
//! deterministic owner-only `\\.\pipe\hogman-ipc-<32-hex>` on Windows) coordinating
//! process-tethered `ALPN_STREAM` (TCP, UDP, TCP+UDP), events, and `ALPN_SEND` sessions with
//! `hogman daemon`.
//!
//! Security & transport contracts:
//! - Keeps `daemon.sock` / `hogman-daemon-*` (`DaemonSnapshotServer`) 100% read-only (`G8`);
//!   all tunnel, listener, reload, and transfer coordination happens exclusively on the control
//!   IPC endpoint.
//! - Unix: binds `ipc.sock` using the hardened `0700` staging-dir -> `bind` -> `chmod 0o600` ->
//!   atomic `rename` primitive (`bind_hardened_unix_listener`) and verifies `peer_cred().uid()`.
//! - Windows: binds `WindowsNamedPipeListener` with `FILE_FLAG_FIRST_PIPE_INSTANCE`,
//!   `PIPE_REJECT_REMOTE_CLIENTS`, protected owner-only DACL, and verifies peer SID + non-AppContainer
//!   + Medium+ IL on EVERY accept (server) and `GetSecurityInfo` + `GetNamedPipeServerProcessId`
//!     before I/O (client).
//! - Tagged JSON schema (`#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]`)
//!   with partitioned concurrency semaphores (`stream_listen: 16`,
//!   `stream_dial: 64`, `events_inbox_watch: 16`, `events_cli: 16`, `events_tui: 4`,
//!   `send_outbound: 8`, `send_receive: 4`) so active listeners, `ProxyCommand` sessions,
//!   `hogman inbox --watch`, `hogman events`, `hogman vt100`, and transfers never starve each other.
//! - Reuses each pen's existing [`hogman_net::endpoint::ManagedPenEndpoint`] (ZERO duplicate
//!   `NodeId`s or relay evictions), re-verifies Genesis-pinned Layer-0 authority state inside
//!   the daemon, refuses self-dial, registers every bound loopback TCP/UDP port in
//!   `DaemonInner`'s refcounted `forbidden_self_ports` (`DialGuard`) BEFORE replying `ok: true`,
//!   and tethers tunnel/listener lifetimes directly to the local IPC connection.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::pin::Pin;
use std::sync::{Arc, RwLock, Weak};
#[cfg(windows)]
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::bail;
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use tokio::io::ReadBuf;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use hogman_api_server::api_traits::ApiPoboxSender;
use hogman_client_core::app_msg::DEFAULT_APP_MSG_CONTENT_TYPE;
use hogman_client_core::ephemeral_stream::{
    EPHEMERAL_STREAM_DEFAULT_TTL_SECS, EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP,
    EPHEMERAL_STREAM_MAX_TTL_SECS, EPHEMERAL_STREAM_MIN_TTL_SECS,
};
use hogman_client_core::ipc_transport::local_ipc_stream_framing;
use hogman_client_core::state::{
    AgentResultEnvelope, validate_agent_result_app, validate_agent_result_content_type,
};
use hogman_dag::names::validate_pen_slug;
use hogman_dag::pobox::MAX_AGENT_RESULT_BYTES;
use hogman_dag::{AuthorityState, Ed25519PublicKey, GroupId, StreamProto};
use hogman_hostd::acl::AllowedPeers;
use hogman_hostd::config::{LocalShareSpec, LocalStreamSpec};
use hogman_hostd::ssrf::unmap_ip;
use hogman_hostd::stream_host::{StreamServiceSpec, StreamTarget};
use hogman_net::stream::{EphemeralStreamToken, validate_stream_service_slug};
use hogman_net::target_validation::is_denied_game_port;
use hogman_net::transport::PeerEndpointAddr;

use crate::native_host::NativeHostError;
#[cfg(unix)]
use crate::native_host::{bind_hardened_unix_listener, verify_unix_socket_ownership};
#[cfg(windows)]
use crate::native_host::map_win_proc_pipe_bind_error;
use crate::send::sender::{OutboundSendParams, run_outbound_send};
use crate::send::{
    DEFAULT_OFFER_TIMEOUT_SECS, MAX_CONCURRENT_SEND_OUTBOUND, MAX_CONCURRENT_SEND_RECEIVE,
    PendingOfferSummary, ResumablePartialSummary, TransferIpcStreamEvent,
};
use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus, validate_control_plane_url};
#[cfg(unix)]
use crate::stream_forward::{splice_quic_and_stream, splice_unix_and_stdio};
use crate::stream_forward::{
    DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL, DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
    LiveHostActivityMonitor, StreamClientConnection, StreamLocalForwarder, StreamUdpTunnel,
    StreamUdpTunnelConfig, build_stream_bind_preamble, verify_stream_host_active,
};

use super::api_pobox::DaemonApiPoboxSender;
use super::connects::{
    ConnectListEntry, EphemeralConnectEntry, EphemeralConnectGuard, LocalConnectSpec,
};
use super::ephemeral_stream::{
    EphemeralListenerReceiver, EphemeralRegisterError, MAX_EPHEMERAL_LISTENERS_GLOBAL,
};
use super::events::DaemonEvent;
use super::inbound_router::{EphemeralReceiveGuard, is_send_peer_authorized_in_state};
#[cfg(windows)]
use super::ipc_win_frame::{splice_framed_pipe_and_stdio, splice_quic_and_framed_pipe};
use super::resolver::{LivePenRouteTable, MAX_DAEMON_GOSSIP_ENTRIES, extract_recent_gossip_cbor};
use super::runtime::DaemonInner;

/// Default filename for the dedicated host-only CLI ↔ daemon IPC socket (`<state_dir>/ipc.sock`).
pub const IPC_SOCKET_FILE_NAME: &str = "ipc.sock";

/// Hard upper bound on simultaneous daemon-coordinated `ALPN_STREAM` listener registrations.
pub const MAX_CONCURRENT_DAEMON_STREAM_LISTENERS: usize = 16;

/// Hard upper bound on simultaneous daemon-coordinated `ALPN_STREAM` dial sessions.
pub const MAX_CONCURRENT_DAEMON_STREAM_DIALS: usize = 64;

/// Hard upper bound on simultaneous `hogman inbox --watch` `ipc.sock` event subscribers (`RT-1`).
pub const MAX_CONCURRENT_INBOX_WATCH_STREAMS: usize = 16;

/// Hard upper bound on simultaneous `hogman events` `ipc.sock` event subscribers (`RT-1`).
pub const MAX_CONCURRENT_EVENTS_CLI_STREAMS: usize = 16;

/// Hard upper bound on simultaneous `hogman vt100` `ipc.sock` event subscribers (`#6178`).
pub const MAX_CONCURRENT_TUI_EVENT_STREAMS: usize = 4;

/// Hard upper bound on simultaneous daemon-coordinated outbound `hogman send` transfers (`8`).
pub const MAX_CONCURRENT_DAEMON_SEND_OUTBOUND: usize = MAX_CONCURRENT_SEND_OUTBOUND;

/// Hard upper bound on simultaneous daemon-coordinated accepted incoming `hogman receive` transfers (`4`).
pub const MAX_CONCURRENT_DAEMON_SEND_RECEIVE: usize = MAX_CONCURRENT_SEND_RECEIVE;

/// Maximum serialized byte size (including trailing newline) of a single streamed `DaemonEvent`
/// frame over the local daemon IPC channel.
pub const MAX_IPC_EVENT_BYTES: usize = 16 * 1024;

/// Bounded pre-dispatch handshake concurrency cap (released immediately after parsing `op`
/// and acquiring the op-specific permit).
const MAX_IPC_HANDSHAKE_CONNS: usize = 64;

/// Maximum serialized byte size (including trailing newline) of a single [`DaemonIpcRequest`]
/// on the owner-only local daemon IPC channel (`512 KiB`, sized to carry `ValidatePenConfig`
/// payloads up to `256 KiB` shares + `streams` + `dials` without accepting arbitrary filesystem paths).
pub const MAX_IPC_REQUEST_BYTES: usize = 512 * 1024;

/// Maximum serialized byte size (including trailing newline) of a single [`DaemonIpcResponse`]
/// or close notice frame (sized to carry up to 64 persistent + 64 ephemeral dials in `list_dials`
/// and all registered listeners in `stream_list`).
pub const MAX_IPC_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum number of explicit `allowed_peer_ids_hex` accepted in a `stream_listen` request.
pub const MAX_STREAM_LISTEN_ALLOWED_PEERS: usize = 128;

/// Maximum number of `direct_addrs` hints accepted in a `send_start` IPC request.
const MAX_SEND_IPC_DIRECT_ADDRS: usize = 16;

/// Server-side timeout for reading a single newline-delimited [`DaemonIpcRequest`].
pub const IPC_REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Client-side timeout for connecting to the local IPC endpoint and writing the request frame.
pub const IPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Client-side timeout waiting for the daemon's initial [`DaemonIpcResponse`]
/// (covers the 5 s Direct-Only barrier, bind preamble/ack, and local socket bind).
pub const IPC_RESPONSE_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum concurrent rejection writers when a concurrency pool is saturated.
const MAX_CONCURRENT_SATURATION_REJECTIONS: usize = 32;

/// Returns the default local daemon control IPC path for `state_dir` without creating `state_dir`:
/// - Unix: `<state_dir>/ipc.sock`
/// - Windows: deterministic per-`(current_user_sid, normalized_state_dir)` local named pipe
///   `\\.\pipe\hogman-ipc-<32-hex>`.
pub fn default_ipc_socket_path(state_dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        state_dir.join(IPC_SOCKET_FILE_NAME)
    }
    #[cfg(windows)]
    {
        hogman_win_proc::default_windows_pipe_name(
            hogman_win_proc::WindowsPipeRole::LocalIpc,
            state_dir,
        )
        .map(PathBuf::from)
        .unwrap_or_else(|err| {
            // Never fall back to a static shared pipe name; return an invalid sentinel that
            // validate_windows_pipe_name rejects fail-closed if current user SID lookup failed.
            PathBuf::from(format!("invalid-windows-ipc-pipe:{err}"))
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        state_dir.join(IPC_SOCKET_FILE_NAME)
    }
}

/// Returns `true` when the local daemon control IPC endpoint exists (or fails closed as present
/// on Windows if a pipe exists with an error/busy status so callers surface the error instead of
/// silently treating the daemon as stopped).
pub fn is_ipc_endpoint_present(ipc_path: &Path) -> bool {
    #[cfg(unix)]
    {
        !matches!(
            std::fs::symlink_metadata(ipc_path),
            Err(err) if err.kind() == io::ErrorKind::NotFound
        )
    }
    #[cfg(windows)]
    {
        match ipc_path.to_str() {
            Some(pipe_name) => match hogman_win_proc::probe_windows_pipe_security(pipe_name) {
                Ok(false) => false,
                Ok(true) | Err(_) => true,
            },
            None => true,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        ipc_path.exists()
    }
}

/// Consumer pool selector for host-only `ipc.sock` `events` subscriptions so `hogman events`
/// scripts cannot starve `hogman inbox --watch` sessions (and vice versa, `RT-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventsConsumer {
    InboxWatch,
    EventsCli,
    Tui,
}

const fn default_true() -> bool {
    true
}

/// Typed error returned by local daemon `ipc.sock` client helpers so callers can clearly
/// distinguish local IPC/socket failures from operational errors returned by the running daemon.
#[derive(Debug, thiserror::Error)]
pub enum DaemonIpcError {
    /// Failed verifying, connecting to, or framing over the local daemon `ipc.sock`.
    #[error("{0}")]
    LocalIpc(String),
    /// Connected to `hogman daemon` over `ipc.sock`, and the daemon returned an error (`ok: false`).
    #[error("{0}")]
    DaemonRejected(String),
}

/// Read-only metadata entry for one active `ALPN_STREAM` listener (TCP, UDP, or TCP+UDP)
/// returned by `stream_list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamServiceListEntry {
    pub pen_slug: String,
    pub group_id: String,
    pub service: String,
    pub target: String,
    /// Protocol (`"tcp"` | `"udp"` | `"tcp_udp"`).
    pub proto: String,
    #[serde(default)]
    pub persistent: bool,
    pub http_identity: bool,
    pub direct_only: bool,
    #[serde(default)]
    pub allow_all: bool,
    pub allowed_peers_count: usize,
    pub active_streams: usize,
}

/// Single newline-delimited tagged JSON request sent by host CLI commands over `ipc.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum DaemonIpcRequest {
    StreamListen {
        group_id_hex: String,
        service: String,
        #[serde(default)]
        target_addr: Option<SocketAddr>,
        #[serde(default)]
        target_unix: Option<PathBuf>,
        #[serde(default)]
        proto: StreamProto,
        #[serde(default)]
        allow_all: bool,
        #[serde(default)]
        allowed_peer_ids_hex: Vec<String>,
        #[serde(default = "default_true")]
        direct_only: bool,
        #[serde(default)]
        http_identity: bool,
    },
    StreamDial {
        group_id_hex: String,
        service: String,
        target_peer_hex: String,
        #[serde(default)]
        proto: StreamProto,
        #[serde(default)]
        bind_tcp: Option<SocketAddr>,
        #[serde(default)]
        bind_unix: Option<PathBuf>,
        #[serde(default)]
        advisory_default_port: Option<u16>,
        #[serde(default)]
        http_mode: bool,
        #[serde(default)]
        allow_relay: bool,
        #[serde(default)]
        auto_reconnect: bool,
    },
    /// Read-only listing of currently registered TCP & UDP/TCP+UDP listeners in `hogman daemon`.
    StreamList {
        #[serde(default)]
        group_id_hex: Option<String>,
    },
    /// Read-only listing of persistent and live daemon-proxied ephemeral connects.
    ListConnects {
        #[serde(default)]
        group_id_hex: Option<String>,
    },
    /// Immediate reconciliation nudge after writing `<state_dir>/pens/<gid>/streams.json`.
    ReloadStreams { group_id_hex: String },
    /// Immediate reconciliation nudge after writing `<state_dir>/pens/<gid>/connects.json`.
    ReloadConnects { group_id_hex: String },
    /// Read-only pre-publish validation of candidate `shares`, `streams`, and `connects` for one
    /// active pen against live daemon `DialGuard`, ephemeral listeners/connects, and
    /// `TargetValidationPolicy`. Never mutates disk or runtime state (`@swinherd` `#6204` #2).
    ValidatePenConfig {
        group_id_hex: String,
        #[serde(default)]
        shares: Vec<LocalShareSpec>,
        #[serde(default)]
        streams: Vec<LocalStreamSpec>,
        #[serde(default)]
        connects: Vec<LocalConnectSpec>,
    },
    /// Atomic single-reload nudge after writing `<state_dir>/pens/<gid>/{shares,streams,connects}.json`:
    /// re-validates via `validate_pen_config_candidate`, reconciles in `RT-5` order
    /// (`connects -> shares -> streams`), and refreshes `LivePenRouteTable` + `NativeHostSnapshot`.
    ReloadPenConfig { group_id_hex: String },
    /// Host-only read-only subscription to the daemon's in-memory metadata event bus
    /// (used by `hogman inbox --watch` and `hogman events` with partitioned permit pools,
    /// without requiring `api.sock` or `daemon.lock`).
    Events {
        #[serde(default)]
        group_id_hex: Option<String>,
        #[serde(default)]
        pen_slug: Option<String>,
        consumer: EventsConsumer,
    },
    /// Starts an outbound direct-only P2P file/folder transfer (`hogman send`).
    SendStart {
        group_id_hex: String,
        peer_pubkey_hex: String,
        #[serde(default)]
        direct_addrs: Vec<SocketAddr>,
        path: PathBuf,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Holds an ephemeral `ALPN_SEND` registration on `PenInboundRouter` strictly for the
    /// lifetime of a foreground `hogman receive` connection, streaming incoming offers.
    ReceiveListen {
        #[serde(default)]
        group_id_hex: Option<String>,
    },
    /// Lists live pending incoming transfer offers and resumable `.hogman-part-*` partials.
    ReceiveList {
        #[serde(default)]
        group_id_hex: Option<String>,
        #[serde(default)]
        dest_dir: Option<PathBuf>,
    },
    /// Explicitly accepts a pending transfer offer into `dest_dir` and streams progress/result.
    ReceiveAccept {
        group_id_hex: String,
        transfer_id_hex: String,
        dest_dir: PathBuf,
    },
    /// Explicitly declines a pending transfer offer, deletes any staging dir, and starts 30s cooldown.
    ReceiveDecline {
        group_id_hex: String,
        transfer_id_hex: String,
    },
    /// Persists `accept_incoming_sends` for a pen and updates `PenInboundRouter` live.
    ReceiveSetEnabled {
        group_id_hex: String,
        enabled: bool,
    },
    /// Safely removes `.hogman-part-*` partial directories via `cap-std` confinement.
    ReceiveClean {
        #[serde(default)]
        group_id_hex: Option<String>,
        #[serde(default)]
        dest_dir: Option<PathBuf>,
    },
    /// Registers an ephemeral peer-authenticated `ALPN_STREAM` listener (Core Primitive #3).
    ///
    /// When `max_connections == 1` (default), Line 1 emits `listening` and Line 2 emits `accepted`
    /// followed immediately by upgrading this IPC connection into `EphemeralStreamIo`.
    /// When `max_connections` is `2..=16`, Line 1 includes `accept_secret_hex` and subsequent
    /// lines emit `incoming` events claimed via [`Self::EphemeralStreamAccept`].
    EphemeralStreamListen {
        group_id_hex: String,
        allowed_peer_ids_hex: Vec<String>,
        #[serde(default = "default_true")]
        direct_only: bool,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        max_connections: Option<u8>,
    },
    /// Claims a pending incoming stream on a `max_connections > 1` ephemeral listener within 10 s
    /// using `(listener_id, conn_id, accept_secret_hex)` and upgrades this IPC connection.
    EphemeralStreamAccept {
        group_id_hex: String,
        listener_id: String,
        conn_id: String,
        accept_secret_hex: String,
    },
    /// Dials a remote peer's ephemeral `ALPN_STREAM` listener via a dedicated unpooled QUIC
    /// connection and immediately upgrades this IPC connection into `EphemeralStreamIo`.
    EphemeralStreamDial {
        group_id_hex: String,
        target_peer_hex: String,
        token_hex: String,
        #[serde(default)]
        allow_relay: bool,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Host-local thin IPC wrapper over the daemon's hot-key-only PO Box app-message sender
    /// so leaf crates hold zero key material, zero `HotKeychain`, and zero `RegistryClient`.
    AppMsgSend {
        group_id_hex: String,
        recipient_peer_id_hex: String,
        app: String,
        #[serde(default)]
        content_type: Option<String>,
        payload_b64: String,
    },
}

/// Single newline-delimited JSON response sent by `hogman daemon` over `ipc.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonIpcResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_tcp_addr: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_udp_addr: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_unix_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relayed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<StreamServiceListEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connects: Option<Vec<ConnectListEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offers: Option<Vec<PendingOfferSummary>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partials: Option<Vec<ResumablePartialSummary>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleaned_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DaemonIpcResponse {
    fn ok_empty() -> Self {
        Self {
            ok: true,
            code: None,
            local_tcp_addr: None,
            local_udp_addr: None,
            local_unix_path: None,
            relayed: None,
            services: None,
            connects: None,
            offers: None,
            partials: None,
            cleaned_count: None,
            enabled: None,
            transfer_id: None,
            error: None,
        }
    }

    /// Constructs a successful `stream_listen` response.
    pub fn ok_listen() -> Self {
        Self::ok_empty()
    }

    /// Constructs a successful `stream_list` response.
    pub fn ok_stream_list(services: Vec<StreamServiceListEntry>) -> Self {
        Self {
            services: Some(services),
            ..Self::ok_empty()
        }
    }

    /// Constructs a successful `list_connects` response.
    pub fn ok_connects_list(connects: Vec<ConnectListEntry>) -> Self {
        Self {
            connects: Some(connects),
            ..Self::ok_empty()
        }
    }

    /// Constructs a successful `reload_streams` / `reload_connects` response.
    pub fn ok_reload() -> Self {
        Self::ok_empty()
    }

    /// Constructs a successful `events` subscription ack (`{"ok":true}`).
    pub fn ok_events() -> Self {
        Self::ok_empty()
    }

    /// Constructs a successful `stream_dial` response (stdio, TCP, UDP, TCP+UDP, or UDS bind).
    pub fn ok_stream_dial(
        local_tcp_addr: Option<SocketAddr>,
        local_udp_addr: Option<SocketAddr>,
        local_unix_path: Option<PathBuf>,
        relayed: bool,
    ) -> Self {
        Self {
            local_tcp_addr,
            local_udp_addr,
            local_unix_path,
            relayed: Some(relayed),
            ..Self::ok_empty()
        }
    }

    /// Constructs a successful streaming transfer ack (`send_start`, `receive_listen`, `receive_accept`).
    pub fn ok_transfer_stream() -> Self {
        Self::ok_empty()
    }

    /// Constructs a successful `receive_list` response.
    pub fn ok_receive_list(
        offers: Vec<PendingOfferSummary>,
        partials: Vec<ResumablePartialSummary>,
    ) -> Self {
        Self {
            offers: Some(offers),
            partials: Some(partials),
            ..Self::ok_empty()
        }
    }

    /// Constructs a successful `receive_decline` response.
    pub fn ok_receive_declined(transfer_id: String) -> Self {
        Self {
            transfer_id: Some(transfer_id),
            ..Self::ok_empty()
        }
    }

    /// Constructs a successful `receive_set_enabled` response.
    pub fn ok_receive_set_enabled(enabled: bool) -> Self {
        Self {
            enabled: Some(enabled),
            ..Self::ok_empty()
        }
    }

    /// Constructs a successful `receive_clean` response.
    pub fn ok_receive_clean(cleaned_count: usize) -> Self {
        Self {
            cleaned_count: Some(cleaned_count),
            ..Self::ok_empty()
        }
    }

    /// Constructs a fail-closed error response.
    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            code: None,
            error: Some(message.into()),
            ..Self::ok_empty()
        }
    }

    /// Constructs a fail-closed error response carrying a canonical machine-readable `code`.
    pub fn err_with_code(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            code: Some(code.into()),
            error: Some(message.into()),
            ..Self::ok_empty()
        }
    }
}

/// Best-effort notice frame written by the daemon on a non-stdio tethered tunnel/listener
/// (`game_connect`, `stream_listen`, or `stream_dial --bind`) on teardown (`event: "closed"`).
///
/// Never written on raw stdio `stream_dial` connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonIpcNotice {
    pub event: String,
    #[serde(default)]
    pub reason: String,
}

impl DaemonIpcNotice {
    pub fn closed(reason: impl Into<String>) -> Self {
        Self {
            event: "closed".to_owned(),
            reason: reason.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedStreamListenRequest {
    pub group_id: GroupId,
    pub service: String,
    pub target_addr: Option<SocketAddr>,
    pub target_unix: Option<PathBuf>,
    pub proto: StreamProto,
    pub allowed_peers: AllowedPeers,
    pub direct_only: bool,
    pub http_identity: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedStreamDialRequest {
    pub group_id: GroupId,
    pub service: String,
    pub target_peer: Ed25519PublicKey,
    pub proto: StreamProto,
    pub bind_tcp: Option<SocketAddr>,
    pub bind_unix: Option<PathBuf>,
    pub advisory_default_port: Option<u16>,
    pub http_mode: bool,
    pub allow_relay: bool,
    pub auto_reconnect: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ValidatedEventsFilter {
    All,
    GroupId(GroupId),
    PenSlug(String),
}

pub(crate) fn validate_events_fields(
    group_id_hex: Option<String>,
    pen_slug: Option<String>,
) -> Result<ValidatedEventsFilter, String> {
    match (group_id_hex, pen_slug) {
        (Some(_), Some(_)) => {
            Err("events request must specify at most one of group_id_hex or pen_slug".to_owned())
        }
        (Some(raw_gid), None) => {
            let gid = GroupId::from_hex(&raw_gid)
                .map_err(|err| format!("invalid group_id_hex: {err}"))?;
            Ok(ValidatedEventsFilter::GroupId(gid))
        }
        (None, Some(raw_slug)) => {
            validate_pen_slug(&raw_slug).map_err(|err| format!("invalid pen_slug: {err}"))?;
            Ok(ValidatedEventsFilter::PenSlug(raw_slug))
        }
        (None, None) => Ok(ValidatedEventsFilter::All),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_stream_listen_fields(
    group_id_hex: String,
    service: String,
    target_addr: Option<SocketAddr>,
    target_unix: Option<PathBuf>,
    proto: StreamProto,
    allow_all: bool,
    allowed_peer_ids_hex: Vec<String>,
    direct_only: bool,
    http_identity: bool,
) -> Result<ValidatedStreamListenRequest, String> {
    let group_id =
        GroupId::from_hex(&group_id_hex).map_err(|err| format!("invalid group_id_hex: {err}"))?;
    let service = validate_stream_service_slug(&service)
        .map_err(|err| format!("invalid stream service slug: {err}"))?;

    if proto.allows_udp() {
        if target_unix.is_some() {
            return Err(
                "UDP / TCP+UDP listeners do not support target_unix; use loopback target_addr"
                    .to_owned(),
            );
        }
        if !direct_only {
            return Err(
                "UDP / TCP+UDP listeners are strictly Direct-Only (direct_only must be true)"
                    .to_owned(),
            );
        }
        if http_identity {
            return Err("UDP / TCP+UDP listeners do not support http_identity".to_owned());
        }
    }

    match (&target_addr, &target_unix) {
        (Some(addr), None) => {
            if !unmap_ip(addr.ip()).is_loopback() {
                return Err(format!(
                    "refusing non-loopback target_addr {addr}; listeners target loopback (127.0.0.1 / ::1) ONLY"
                ));
            }
            if addr.port() == 0 {
                return Err("target_addr port must be non-zero".to_owned());
            }
            if allow_all && is_denied_game_port(addr.port()) {
                return Err(format!(
                    "refusing allow_all on sensitive port {}; sensitive ports require explicit per-device peer allowlists",
                    addr.port()
                ));
            }
        }
        (None, Some(path)) => {
            if path.as_os_str().is_empty() || !path.is_absolute() {
                return Err(format!(
                    "target_unix '{}' must be an absolute path",
                    path.display()
                ));
            }
        }
        (Some(_), Some(_)) => {
            return Err(
                "stream_listen must specify exactly one of target_addr or target_unix, not both"
                    .to_owned(),
            );
        }
        (None, None) => {
            return Err("stream_listen must specify either target_addr or target_unix".to_owned());
        }
    }

    let allowed_peers = if allow_all {
        if !allowed_peer_ids_hex.is_empty() {
            return Err(
                "stream_listen cannot set both allow_all=true and explicit allowed_peer_ids_hex"
                    .to_owned(),
            );
        }
        if http_identity {
            return Err(
                "refusing allow_all with http_identity = true; HTTP identity injection requires explicit per-device peer allowlists"
                    .to_owned(),
            );
        }
        AllowedPeers::AllPenMembers
    } else {
        if allowed_peer_ids_hex.is_empty() {
            return Err(
                "stream_listen requires allow_all=true or at least one peer in allowed_peer_ids_hex (default-deny)"
                    .to_owned(),
            );
        }
        if allowed_peer_ids_hex.len() > MAX_STREAM_LISTEN_ALLOWED_PEERS {
            return Err(format!(
                "allowed_peer_ids_hex count {} exceeds maximum ({MAX_STREAM_LISTEN_ALLOWED_PEERS})",
                allowed_peer_ids_hex.len()
            ));
        }

        let mut set = HashSet::with_capacity(allowed_peer_ids_hex.len());
        for raw_hex in allowed_peer_ids_hex {
            let pk = Ed25519PublicKey::from_hex(&raw_hex)
                .map_err(|err| format!("invalid allowed peer_id '{raw_hex}': {err}"))?;
            pk.validate()
                .map_err(|err| format!("invalid allowed peer_id '{raw_hex}': {err}"))?;
            set.insert(pk);
        }
        AllowedPeers::Explicit(set)
    };

    Ok(ValidatedStreamListenRequest {
        group_id,
        service,
        target_addr,
        target_unix,
        proto,
        allowed_peers,
        direct_only,
        http_identity,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_stream_dial_fields(
    group_id_hex: String,
    service: String,
    target_peer_hex: String,
    proto: StreamProto,
    bind_tcp: Option<SocketAddr>,
    bind_unix: Option<PathBuf>,
    advisory_default_port: Option<u16>,
    http_mode: bool,
    allow_relay: bool,
    auto_reconnect: bool,
) -> Result<ValidatedStreamDialRequest, String> {
    let group_id =
        GroupId::from_hex(&group_id_hex).map_err(|err| format!("invalid group_id_hex: {err}"))?;
    let service = validate_stream_service_slug(&service)
        .map_err(|err| format!("invalid stream service slug: {err}"))?;
    let target_peer = Ed25519PublicKey::from_hex(&target_peer_hex)
        .map_err(|err| format!("invalid target_peer_hex: {err}"))?;
    target_peer
        .validate()
        .map_err(|err| format!("invalid target_peer: {err}"))?;

    if bind_tcp.is_some() && bind_unix.is_some() {
        return Err("stream_dial cannot set both bind_tcp and bind_unix".to_owned());
    }
    if proto.allows_udp() {
        if bind_unix.is_some() {
            return Err(
                "UDP / TCP+UDP connect does not support bind_unix (use loopback bind_tcp)"
                    .to_owned(),
            );
        }
        if bind_tcp.is_none() {
            return Err(
                "UDP / TCP+UDP connect does not support stdio mode (bind_tcp is required)"
                    .to_owned(),
            );
        }
        if http_mode {
            return Err("UDP / TCP+UDP connect does not support http_mode".to_owned());
        }
        if allow_relay {
            return Err(
                "UDP / TCP+UDP connect is strictly Direct-Only (allow_relay must be false)"
                    .to_owned(),
            );
        }
    }
    if http_mode && bind_tcp.is_none() && bind_unix.is_none() {
        return Err("http_mode requires bind_tcp or bind_unix".to_owned());
    }
    if let Some(addr) = bind_tcp
        && !unmap_ip(addr.ip()).is_loopback()
    {
        return Err(format!(
            "refusing non-loopback bind_tcp {addr}; stream forwarder binds loopback (127.0.0.1 / ::1) ONLY"
        ));
    }
    if let Some(ref path) = bind_unix
        && (path.as_os_str().is_empty() || !path.is_absolute())
    {
        return Err(format!(
            "bind_unix '{}' must be an absolute path",
            path.display()
        ));
    }
    let advisory_default_port =
        advisory_default_port.filter(|&p| p >= 1024 && !is_denied_game_port(p));

    Ok(ValidatedStreamDialRequest {
        group_id,
        service,
        target_peer,
        proto,
        bind_tcp,
        bind_unix,
        advisory_default_port,
        http_mode,
        allow_relay,
        auto_reconnect,
    })
}

/// Loads and cryptographically verifies the pen's Genesis-pinned Layer-0 [`AuthorityState`]
/// by `group_id`, rejecting Quarantined, PendingDelete, Frozen, or unknown pens.
pub(crate) fn verify_active_pen_authority_by_group_id(
    store: &mut ClientStore,
    group_id: &GroupId,
) -> anyhow::Result<(PenClientRecord, AuthorityState)> {
    let Some(rec) = store.get_pen(group_id).cloned() else {
        bail!("pen {} not found", group_id.to_hex());
    };
    match rec.status {
        PenLifecycleStatus::Active => {}
        PenLifecycleStatus::Quarantined { .. } => {
            bail!(
                "pen '{}' is quarantined; run `hogman recover --pen {}` before connecting",
                rec.pen_slug,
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
                "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
                rec.pen_slug,
                rec.pen_slug
            );
        }
    }
    let state = store
        .load_pen_authority_log(&rec.group_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no local pen state found for '{}'; run `hogman sync --pen {}` first",
                rec.pen_slug,
                rec.pen_slug
            )
        })?;
    if state.is_frozen() {
        bail!(
            "pen '{}' is frozen due to a security conflict; run `hogman recover --pen {}` with your 24-word recovery phrase",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    if state.is_pending_delete() {
        bail!(
            "pen '{}' is pending deletion; run `hogman pen cancel-delete {}` first",
            rec.pen_slug,
            rec.pen_slug
        );
    }
    Ok((rec, state))
}

/// Loads and cryptographically verifies the pen's Genesis-pinned Layer-0 [`AuthorityState`]
/// by `group_id`, enforcing `state.is_host_active(host_pubkey)` fail-closed.
pub(crate) fn verify_pen_active_host_by_group_id(
    store: &mut ClientStore,
    group_id: &GroupId,
    host_pubkey: &Ed25519PublicKey,
) -> anyhow::Result<(PenClientRecord, AuthorityState)> {
    let (rec, state) = verify_active_pen_authority_by_group_id(store, group_id)?;
    verify_stream_host_active(&state, host_pubkey)?;
    Ok((rec, state))
}

/// RAII guard that registers bound loopback ports in [`DaemonInner`]'s refcounted
/// `forbidden_self_ports` (`DialGuard`) and unconditionally decrements/unregisters every
/// registered port on [`Drop`] (handles shared TCP+UDP port refcounts + panic safety).
struct ForbiddenPortsGuard {
    inner: Arc<DaemonInner>,
    ports: Vec<u16>,
}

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

impl Drop for ForbiddenPortsGuard {
    fn drop(&mut self) {
        for port in self.ports.drain(..) {
            self.inner.unregister_forbidden_port(port);
        }
    }
}

#[derive(Debug)]
enum ReadLineError {
    Eof,
    UnexpectedEof,
    TooLarge,
    Timeout,
    Io(io::Error),
}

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
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out writing daemon IPC frame",
        )
    })?
}

async fn send_error_and_drain<R: AsyncReadExt + Unpin, W: AsyncWrite + Unpin>(
    writer: &mut W,
    reader: &mut R,
    message: &str,
) {
    send_response_error_and_drain(writer, reader, &DaemonIpcResponse::err(message)).await;
}

async fn send_coded_error_and_drain<R: AsyncReadExt + Unpin, W: AsyncWrite + Unpin>(
    writer: &mut W,
    reader: &mut R,
    code: &str,
    message: &str,
) {
    send_response_error_and_drain(
        writer,
        reader,
        &DaemonIpcResponse::err_with_code(code, message),
    )
    .await;
}

async fn send_response_error_and_drain<R: AsyncReadExt + Unpin, W: AsyncWrite + Unpin>(
    writer: &mut W,
    reader: &mut R,
    resp: &DaemonIpcResponse,
) {
    const MAX_ERROR_DRAIN_BYTES: usize = 8 * 1024;
    let _ = write_json_line(writer, resp, Duration::from_secs(1)).await;
    let _ = writer.shutdown().await;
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

/// Cross-platform local daemon control IPC stream (`UnixStream` on Unix; authenticated
/// `WindowsNamedPipe` server or client stream on Windows).
pub(crate) enum IpcStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    WindowsServer(hogman_win_proc::AuthenticatedNamedPipeServer),
    #[cfg(windows)]
    WindowsClient(hogman_win_proc::AuthenticatedNamedPipeClient),
}

#[cfg(windows)]
impl AsyncRead for IpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::WindowsServer(s) => Pin::new(s).poll_read(cx, buf),
            Self::WindowsClient(c) => Pin::new(c).poll_read(cx, buf),
        }
    }
}

#[cfg(windows)]
impl AsyncWrite for IpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::WindowsServer(s) => Pin::new(s).poll_write(cx, buf),
            Self::WindowsClient(c) => Pin::new(c).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::WindowsServer(s) => Pin::new(s).poll_flush(cx),
            Self::WindowsClient(c) => Pin::new(c).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::WindowsServer(s) => Pin::new(s).poll_shutdown(cx),
            Self::WindowsClient(c) => Pin::new(c).poll_shutdown(cx),
        }
    }
}

#[cfg(unix)]
type IpcReadHalf = tokio::net::unix::OwnedReadHalf;
#[cfg(unix)]
type IpcWriteHalf = tokio::net::unix::OwnedWriteHalf;

#[cfg(windows)]
type IpcReadHalf = tokio::io::ReadHalf<IpcStream>;
#[cfg(windows)]
type IpcWriteHalf = tokio::io::WriteHalf<IpcStream>;

impl IpcStream {
    fn into_split(self) -> (IpcReadHalf, IpcWriteHalf) {
        #[cfg(unix)]
        {
            match self {
                Self::Unix(s) => s.into_split(),
            }
        }
        #[cfg(windows)]
        {
            tokio::io::split(self)
        }
    }
}

/// Pre-bound owner-only local IPC listener (`0600` Unix domain socket on Unix; owner-only
/// `FILE_FLAG_FIRST_PIPE_INSTANCE` local Windows named pipe on Windows), cleaning up on drop
/// if not promoted to [`DaemonIpcServer`].
pub(super) struct BoundIpcListener {
    socket_path: PathBuf,
    #[cfg(unix)]
    listener: Option<tokio::net::UnixListener>,
    #[cfg(unix)]
    expected_uid: u32,
    #[cfg(windows)]
    listener: Option<hogman_win_proc::WindowsNamedPipeListener>,
}

impl BoundIpcListener {
    pub(super) fn bind(socket_path: PathBuf) -> Result<Self, NativeHostError> {
        #[cfg(unix)]
        {
            let (listener, expected_uid) = bind_hardened_unix_listener(&socket_path)?;
            Ok(Self {
                socket_path,
                listener: Some(listener),
                expected_uid,
            })
        }
        #[cfg(windows)]
        {
            let pipe_name = socket_path.to_str().ok_or_else(|| {
                NativeHostError::InsecureDaemonSocket(
                    "Windows daemon IPC pipe path must be valid UTF-8".to_owned(),
                )
            })?;
            crate::native_host::validate_windows_pipe_name(pipe_name)?;
            let listener = hogman_win_proc::WindowsNamedPipeListener::bind(pipe_name)
                .map_err(map_win_proc_pipe_bind_error)?;
            Ok(Self {
                socket_path,
                listener: Some(listener),
            })
        }
    }
}

impl Drop for BoundIpcListener {
    fn drop(&mut self) {
        #[cfg(unix)]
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

/// Partitioned per-operation concurrency semaphores for local daemon IPC.
struct IpcConcurrencyPools {
    handshake: Arc<Semaphore>,
    stream_listen: Arc<Semaphore>,
    stream_dial: Arc<Semaphore>,
    events_inbox_watch: Arc<Semaphore>,
    events_cli: Arc<Semaphore>,
    events_tui: Arc<Semaphore>,
    send_outbound: Arc<Semaphore>,
    send_receive: Arc<Semaphore>,
    ephemeral_stream_listen: Arc<Semaphore>,
    ephemeral_stream_accept: Arc<Semaphore>,
    ephemeral_stream_dial: Arc<Semaphore>,
    app_msg_send: Arc<Semaphore>,
}

impl IpcConcurrencyPools {
    fn new() -> Self {
        Self {
            handshake: Arc::new(Semaphore::new(MAX_IPC_HANDSHAKE_CONNS)),
            stream_listen: Arc::new(Semaphore::new(MAX_CONCURRENT_DAEMON_STREAM_LISTENERS)),
            stream_dial: Arc::new(Semaphore::new(MAX_CONCURRENT_DAEMON_STREAM_DIALS)),
            events_inbox_watch: Arc::new(Semaphore::new(MAX_CONCURRENT_INBOX_WATCH_STREAMS)),
            events_cli: Arc::new(Semaphore::new(MAX_CONCURRENT_EVENTS_CLI_STREAMS)),
            events_tui: Arc::new(Semaphore::new(MAX_CONCURRENT_TUI_EVENT_STREAMS)),
            send_outbound: Arc::new(Semaphore::new(MAX_CONCURRENT_DAEMON_SEND_OUTBOUND)),
            send_receive: Arc::new(Semaphore::new(MAX_CONCURRENT_DAEMON_SEND_RECEIVE)),
            ephemeral_stream_listen: Arc::new(Semaphore::new(MAX_EPHEMERAL_LISTENERS_GLOBAL * 2)),
            ephemeral_stream_accept: Arc::new(Semaphore::new(MAX_CONCURRENT_DAEMON_STREAM_DIALS)),
            ephemeral_stream_dial: Arc::new(Semaphore::new(MAX_CONCURRENT_DAEMON_STREAM_DIALS)),
            app_msg_send: Arc::new(Semaphore::new(32)),
        }
    }
}

/// Daemon-side owner-verified local IPC server (`ipc.sock` on Unix; `\\.\pipe\hogman-ipc-*` on
/// Windows) handling all 18 local daemon control operations.
pub(super) struct DaemonIpcServer {
    socket_path: PathBuf,
    cancel: CancellationToken,
    accept_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for DaemonIpcServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonIpcServer")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

impl DaemonIpcServer {
    /// Starts serving [`DaemonIpcRequest`]s on a pre-bound [`BoundIpcListener`].
    pub(super) fn start(mut bound: BoundIpcListener, inner: Weak<DaemonInner>) -> Self {
        let socket_path = bound.socket_path.clone();
        #[cfg(unix)]
        let listener = bound
            .listener
            .take()
            .expect("BoundIpcListener listener taken once");
        #[cfg(unix)]
        let expected_uid = bound.expected_uid;
        #[cfg(windows)]
        let mut listener = bound
            .listener
            .take()
            .expect("BoundIpcListener listener taken once");

        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();
        let pools = Arc::new(IpcConcurrencyPools::new());
        let reject_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_SATURATION_REJECTIONS));

        let accept_task = tokio::spawn(async move {
            let mut active_tasks: JoinSet<()> = JoinSet::new();

            loop {
                tokio::select! {
                    biased;
                    _ = server_cancel.cancelled() => break,
                    Some(_) = active_tasks.join_next(), if !active_tasks.is_empty() => {}
                    accepted = async {
                        #[cfg(unix)]
                        {
                            listener.accept().await.map(|(s, _)| s)
                        }
                        #[cfg(windows)]
                        {
                            listener.accept().await
                        }
                    } => {
                        #[cfg(unix)]
                        let stream = {
                            let raw = match accepted {
                                Ok(s) => s,
                                Err(err) => {
                                    debug!(%err, "daemon IPC socket accept error");
                                    continue;
                                }
                            };
                            // Strict same-UID peer verification on EVERY accept().
                            let peer_ok = raw
                                .peer_cred()
                                .is_ok_and(|cred| cred.uid() == expected_uid);
                            if !peer_ok {
                                debug!("rejected daemon IPC peer with mismatched UID");
                                drop(raw);
                                continue;
                            }
                            IpcStream::Unix(raw)
                        };
                        #[cfg(windows)]
                        let stream = match accepted {
                            Ok(s) => IpcStream::WindowsServer(s),
                            Err(err) => {
                                debug!(%err, "daemon IPC named-pipe accept error");
                                continue;
                            }
                        };

                        let handshake_permit = match Arc::clone(&pools.handshake).try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => {
                                if let Ok(rej_permit) = Arc::clone(&reject_semaphore).try_acquire_owned() {
                                    tokio::spawn(async move {
                                        let _rej_permit = rej_permit;
                                        let (mut read_half, mut write_half) = stream.into_split();
                                        let msg = format!(
                                            "maximum concurrent pending daemon IPC handshakes reached ({MAX_IPC_HANDSHAKE_CONNS})"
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
                            drop(handshake_permit);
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
                        let task_pools = Arc::clone(&pools);
                        active_tasks.spawn(async move {
                            handle_ipc_connection(
                                stream,
                                inner_arc,
                                task_cancel,
                                task_pools,
                                handshake_permit,
                            )
                            .await;
                        });
                    }
                }
            }

            // Wait cleanly for all active IPC tasks to tear down tunnels, unregister stream
            // listeners, release forbidden loopback ports, and unlink bound Unix sockets.
            let drain = async { while active_tasks.join_next().await.is_some() {} };
            if tokio::time::timeout(Duration::from_secs(5), drain)
                .await
                .is_err()
            {
                warn!("timed out waiting for active daemon IPC tasks; aborting remaining");
                active_tasks.shutdown().await;
            }
        });

        Self {
            socket_path,
            cancel,
            accept_task: Some(accept_task),
        }
    }

    /// Gracefully stops the IPC server, cancels and awaits all active tunnel/listener tasks,
    /// and unlinks `ipc.sock` (on Unix) or closes the named-pipe listener (on Windows).
    pub(super) async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
        #[cfg(unix)]
        unlink_if_socket(&self.socket_path);
    }
}

impl Drop for DaemonIpcServer {
    fn drop(&mut self) {
        self.cancel.cancel();
        #[cfg(unix)]
        unlink_if_socket(&self.socket_path);
    }
}

async fn wait_for_client_disconnect<R: AsyncReadExt + Unpin>(reader: &mut R) {
    let mut buf = [0u8; 64];
    let _ = reader.read(&mut buf).await;
}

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

async fn handle_ipc_connection(
    stream: IpcStream,
    inner: Arc<DaemonInner>,
    server_cancel: CancellationToken,
    pools: Arc<IpcConcurrencyPools>,
    handshake_permit: OwnedSemaphorePermit,
) {
    let daemon_cancel = inner.cancel.clone();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::with_capacity(MAX_IPC_REQUEST_BYTES + 64, read_half);

    // 1. Read single bounded newline-delimited tagged JSON request with 5s timeout.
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
        res = read_bounded_line(&mut reader, MAX_IPC_REQUEST_BYTES, IPC_REQUEST_READ_TIMEOUT) => {
            match res {
                Ok(line) => line,
                Err(ReadLineError::TooLarge) => {
                    let msg = format!(
                        "daemon IPC request exceeds maximum size ({MAX_IPC_REQUEST_BYTES} bytes)"
                    );
                    send_error_and_drain(&mut write_half, &mut reader, &msg).await;
                    return;
                }
                Err(ReadLineError::Timeout) => {
                    send_error_and_drain(
                        &mut write_half,
                        &mut reader,
                        "timed out waiting for daemon IPC request",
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
            "unexpected trailing bytes after daemon IPC request (wait for ok response before sending raw bytes)",
        )
        .await;
        return;
    }

    let request: DaemonIpcRequest = match serde_json::from_slice(&raw_line) {
        Ok(req) => req,
        Err(err) => {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("invalid daemon IPC request JSON: {err}"),
            )
            .await;
            return;
        }
    };

    // 2. Acquire the partitioned op-specific semaphore permit, then release `handshake_permit`
    //    immediately so long-lived listeners or tunnels never starve other IPC operations.
    match request {
        DaemonIpcRequest::StreamListen {
            group_id_hex,
            service,
            target_addr,
            target_unix,
            proto,
            allow_all,
            allowed_peer_ids_hex,
            direct_only,
            http_identity,
        } => {
            let Ok(op_permit) = Arc::clone(&pools.stream_listen).try_acquire_owned() else {
                drop(handshake_permit);
                let msg = format!(
                    "maximum concurrent daemon stream listeners reached ({MAX_CONCURRENT_DAEMON_STREAM_LISTENERS})"
                );
                send_error_and_drain(&mut write_half, &mut reader, &msg).await;
                return;
            };
            drop(handshake_permit);

            let validated = match validate_stream_listen_fields(
                group_id_hex,
                service,
                target_addr,
                target_unix,
                proto,
                allow_all,
                allowed_peer_ids_hex,
                direct_only,
                http_identity,
            ) {
                Ok(v) => v,
                Err(err) => {
                    send_error_and_drain(&mut write_half, &mut reader, &err).await;
                    return;
                }
            };
            handle_stream_listen(
                validated,
                reader,
                write_half,
                inner,
                server_cancel,
                op_permit,
            )
            .await;
        }
        DaemonIpcRequest::StreamList { group_id_hex } => {
            handle_stream_list(group_id_hex, reader, write_half, inner).await;
            drop(handshake_permit);
        }
        DaemonIpcRequest::ListConnects { group_id_hex } => {
            handle_list_connects(group_id_hex, reader, write_half, inner).await;
            drop(handshake_permit);
        }
        DaemonIpcRequest::ReloadStreams { group_id_hex } => {
            handle_reload_streams(group_id_hex, reader, write_half, inner).await;
            drop(handshake_permit);
        }
        DaemonIpcRequest::ReloadConnects { group_id_hex } => {
            handle_reload_connects(group_id_hex, reader, write_half, inner).await;
            drop(handshake_permit);
        }
        DaemonIpcRequest::ValidatePenConfig {
            group_id_hex,
            shares,
            streams,
            connects,
        } => {
            handle_validate_pen_config(
                group_id_hex,
                shares,
                streams,
                connects,
                reader,
                write_half,
                inner,
            )
            .await;
            drop(handshake_permit);
        }
        DaemonIpcRequest::ReloadPenConfig { group_id_hex } => {
            handle_reload_pen_config(group_id_hex, reader, write_half, inner).await;
            drop(handshake_permit);
        }
        DaemonIpcRequest::StreamDial {
            group_id_hex,
            service,
            target_peer_hex,
            proto,
            bind_tcp,
            bind_unix,
            advisory_default_port,
            http_mode,
            allow_relay,
            auto_reconnect,
        } => {
            let Ok(op_permit) = Arc::clone(&pools.stream_dial).try_acquire_owned() else {
                drop(handshake_permit);
                let msg = format!(
                    "maximum concurrent daemon stream dial sessions reached ({MAX_CONCURRENT_DAEMON_STREAM_DIALS})"
                );
                send_error_and_drain(&mut write_half, &mut reader, &msg).await;
                return;
            };
            drop(handshake_permit);

            let validated = match validate_stream_dial_fields(
                group_id_hex,
                service,
                target_peer_hex,
                proto,
                bind_tcp,
                bind_unix,
                advisory_default_port,
                http_mode,
                allow_relay,
                auto_reconnect,
            ) {
                Ok(v) => v,
                Err(err) => {
                    send_error_and_drain(&mut write_half, &mut reader, &err).await;
                    return;
                }
            };
            handle_stream_dial(
                validated,
                reader,
                write_half,
                inner,
                server_cancel,
                op_permit,
            )
            .await;
        }
        DaemonIpcRequest::Events {
            group_id_hex,
            pen_slug,
            consumer,
        } => {
            let (pool, label, cap) = match consumer {
                EventsConsumer::InboxWatch => (
                    &pools.events_inbox_watch,
                    "inbox --watch",
                    MAX_CONCURRENT_INBOX_WATCH_STREAMS,
                ),
                EventsConsumer::EventsCli => (
                    &pools.events_cli,
                    "events CLI",
                    MAX_CONCURRENT_EVENTS_CLI_STREAMS,
                ),
                EventsConsumer::Tui => (
                    &pools.events_tui,
                    "vt100 TUI",
                    MAX_CONCURRENT_TUI_EVENT_STREAMS,
                ),
            };
            let Ok(op_permit) = Arc::clone(pool).try_acquire_owned() else {
                drop(handshake_permit);
                let msg = format!(
                    "maximum concurrent daemon {label} event subscribers reached ({cap})"
                );
                send_error_and_drain(&mut write_half, &mut reader, &msg).await;
                return;
            };
            drop(handshake_permit);

            let filter = match validate_events_fields(group_id_hex, pen_slug) {
                Ok(f) => f,
                Err(err) => {
                    send_error_and_drain(&mut write_half, &mut reader, &err).await;
                    return;
                }
            };
            handle_events(filter, reader, write_half, inner, server_cancel, op_permit).await;
        }
        DaemonIpcRequest::SendStart {
            group_id_hex,
            peer_pubkey_hex,
            direct_addrs,
            path,
            timeout_secs,
        } => {
            let Ok(op_permit) = Arc::clone(&pools.send_outbound).try_acquire_owned() else {
                drop(handshake_permit);
                let msg = format!(
                    "maximum concurrent outbound transfers reached ({MAX_CONCURRENT_DAEMON_SEND_OUTBOUND})"
                );
                send_error_and_drain(&mut write_half, &mut reader, &msg).await;
                return;
            };
            drop(handshake_permit);
            handle_send_start(
                group_id_hex,
                peer_pubkey_hex,
                direct_addrs,
                path,
                timeout_secs.unwrap_or(DEFAULT_OFFER_TIMEOUT_SECS),
                reader,
                write_half,
                inner,
                server_cancel,
                op_permit,
            )
            .await;
        }
        DaemonIpcRequest::ReceiveListen { group_id_hex } => {
            drop(handshake_permit);
            handle_receive_listen(group_id_hex, reader, write_half, inner, server_cancel).await;
        }
        DaemonIpcRequest::ReceiveList {
            group_id_hex,
            dest_dir,
        } => {
            handle_receive_list(group_id_hex, dest_dir, reader, write_half, inner).await;
            drop(handshake_permit);
        }
        DaemonIpcRequest::ReceiveAccept {
            group_id_hex,
            transfer_id_hex,
            dest_dir,
        } => {
            let Ok(op_permit) = Arc::clone(&pools.send_receive).try_acquire_owned() else {
                drop(handshake_permit);
                let msg = format!(
                    "maximum concurrent incoming transfers reached ({MAX_CONCURRENT_DAEMON_SEND_RECEIVE})"
                );
                send_error_and_drain(&mut write_half, &mut reader, &msg).await;
                return;
            };
            drop(handshake_permit);
            handle_receive_accept(
                group_id_hex,
                transfer_id_hex,
                dest_dir,
                reader,
                write_half,
                inner,
                server_cancel,
                op_permit,
            )
            .await;
        }
        DaemonIpcRequest::ReceiveDecline {
            group_id_hex,
            transfer_id_hex,
        } => {
            handle_receive_decline(group_id_hex, transfer_id_hex, reader, write_half, inner).await;
            drop(handshake_permit);
        }
        DaemonIpcRequest::ReceiveSetEnabled {
            group_id_hex,
            enabled,
        } => {
            handle_receive_set_enabled(group_id_hex, enabled, reader, write_half, inner).await;
            drop(handshake_permit);
        }
        DaemonIpcRequest::ReceiveClean {
            group_id_hex,
            dest_dir,
        } => {
            handle_receive_clean(group_id_hex, dest_dir, reader, write_half, inner).await;
            drop(handshake_permit);
        }
        DaemonIpcRequest::EphemeralStreamListen {
            group_id_hex,
            allowed_peer_ids_hex,
            direct_only,
            ttl_secs,
            max_connections,
        } => {
            let Ok(op_permit) = Arc::clone(&pools.ephemeral_stream_listen).try_acquire_owned()
            else {
                drop(handshake_permit);
                send_coded_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    "unavailable",
                    "maximum concurrent ephemeral stream listener sessions reached",
                )
                .await;
                return;
            };
            drop(handshake_permit);
            handle_ephemeral_stream_listen(
                group_id_hex,
                allowed_peer_ids_hex,
                direct_only,
                ttl_secs,
                max_connections,
                reader,
                write_half,
                inner,
                server_cancel,
                op_permit,
            )
            .await;
        }
        DaemonIpcRequest::EphemeralStreamAccept {
            group_id_hex,
            listener_id,
            conn_id,
            accept_secret_hex,
        } => {
            let Ok(op_permit) = Arc::clone(&pools.ephemeral_stream_accept).try_acquire_owned()
            else {
                drop(handshake_permit);
                send_coded_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    "unavailable",
                    "maximum concurrent ephemeral stream accept sessions reached",
                )
                .await;
                return;
            };
            drop(handshake_permit);
            handle_ephemeral_stream_accept(
                group_id_hex,
                listener_id,
                conn_id,
                accept_secret_hex,
                reader,
                write_half,
                inner,
                server_cancel,
                op_permit,
            )
            .await;
        }
        DaemonIpcRequest::EphemeralStreamDial {
            group_id_hex,
            target_peer_hex,
            token_hex,
            allow_relay,
            timeout_secs,
        } => {
            let Ok(op_permit) = Arc::clone(&pools.ephemeral_stream_dial).try_acquire_owned() else {
                drop(handshake_permit);
                send_coded_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    "unavailable",
                    "maximum concurrent ephemeral stream dial sessions reached",
                )
                .await;
                return;
            };
            drop(handshake_permit);
            handle_ephemeral_stream_dial(
                group_id_hex,
                target_peer_hex,
                token_hex,
                allow_relay,
                timeout_secs,
                reader,
                write_half,
                inner,
                server_cancel,
                op_permit,
            )
            .await;
        }
        DaemonIpcRequest::AppMsgSend {
            group_id_hex,
            recipient_peer_id_hex,
            app,
            content_type,
            payload_b64,
        } => {
            let Ok(op_permit) = Arc::clone(&pools.app_msg_send).try_acquire_owned() else {
                drop(handshake_permit);
                send_coded_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    "unavailable",
                    "maximum concurrent app_msg_send requests reached",
                )
                .await;
                return;
            };
            drop(handshake_permit);
            handle_app_msg_send(
                group_id_hex,
                recipient_peer_id_hex,
                app,
                content_type,
                payload_b64,
                reader,
                write_half,
                inner,
                op_permit,
            )
            .await;
        }
    }
}

async fn handle_stream_list(
    group_id_hex: Option<String>,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
) {
    let filter_gid = match group_id_hex {
        Some(raw) => match GroupId::from_hex(&raw) {
            Ok(gid) => Some(gid),
            Err(err) => {
                send_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    &format!("invalid group_id_hex: {err}"),
                )
                .await;
                return;
            }
        },
        None => None,
    };

    let mut entries: Vec<StreamServiceListEntry> = Vec::new();
    {
        let pens = inner.active_pens.lock().await;
        for (gid, running) in pens.iter() {
            if let Some(want) = filter_gid
                && *gid != want
            {
                continue;
            }
            for info in running.stream_registry.list_services() {
                let target = match info.target {
                    StreamTarget::LoopbackAddr(addr) => addr.to_string(),
                    StreamTarget::UnixSocket(path) => path.display().to_string(),
                };
                entries.push(StreamServiceListEntry {
                    pen_slug: running.pen_slug.clone(),
                    group_id: gid.to_hex(),
                    service: info.service,
                    target,
                    proto: info.proto.as_str().to_owned(),
                    persistent: info.persistent,
                    http_identity: info.http_identity,
                    direct_only: info.direct_only,
                    allow_all: info.allowed_peers.is_all(),
                    allowed_peers_count: info
                        .allowed_peers
                        .explicit_peers()
                        .map_or(0, |s| s.len()),
                    active_streams: info.active_streams,
                });
            }
        }
    }
    entries.sort_by(|a, b| {
        a.pen_slug
            .cmp(&b.pen_slug)
            .then_with(|| a.service.cmp(&b.service))
    });

    let _ = write_json_line(
        &mut write_half,
        &DaemonIpcResponse::ok_stream_list(entries),
        IPC_CONNECT_TIMEOUT,
    )
    .await;
    let _ = write_half.shutdown().await;
}

async fn handle_list_connects(
    group_id_hex: Option<String>,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
) {
    let filter_gid = match group_id_hex {
        Some(raw) => match GroupId::from_hex(&raw) {
            Ok(gid) => Some(gid),
            Err(err) => {
                send_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    &format!("invalid group_id_hex: {err}"),
                )
                .await;
                return;
            }
        },
        None => None,
    };

    let mut entries: Vec<ConnectListEntry> = Vec::new();
    {
        let pens = inner.active_pens.lock().await;
        for (gid, running) in pens.iter() {
            if let Some(want) = filter_gid
                && *gid != want
            {
                continue;
            }
            entries.extend(running.connect_supervisor.list_connects());
            for item in running.ephemeral_connects.iter() {
                let e = item.value();
                entries.push(ConnectListEntry {
                    pen_slug: running.pen_slug.clone(),
                    group_id: gid.to_hex(),
                    name: e.service.clone(),
                    service: e.service.clone(),
                    peer_id: e.peer_id.clone(),
                    proto: e.proto.clone(),
                    bind: e.bind.clone(),
                    state: e.state.clone(),
                    last_error_reason: None,
                    persistent: false,
                    http_mode: e.http_mode,
                    direct_only: e.direct_only,
                });
            }
        }
    }
    entries.sort_by(|a, b| {
        a.pen_slug
            .cmp(&b.pen_slug)
            .then_with(|| b.persistent.cmp(&a.persistent))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.bind.cmp(&b.bind))
    });

    let _ = write_json_line(
        &mut write_half,
        &DaemonIpcResponse::ok_connects_list(entries),
        IPC_CONNECT_TIMEOUT,
    )
    .await;
    let _ = write_half.shutdown().await;
}

async fn handle_reload_streams(
    group_id_hex: String,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
) {
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    match inner.reload_persistent_streams_for_pen(&gid).await {
        Ok(()) => {
            let _ = write_json_line(
                &mut write_half,
                &DaemonIpcResponse::ok_reload(),
                IPC_CONNECT_TIMEOUT,
            )
            .await;
            let _ = write_half.shutdown().await;
        }
        Err(err) => {
            send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
        }
    }
}

async fn handle_reload_connects(
    group_id_hex: String,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
) {
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    let is_active = inner.active_pens.lock().await.contains_key(&gid);
    if !is_active {
        send_error_and_drain(
            &mut write_half,
            &mut reader,
            &format!("pen {} is not active in hogman daemon", gid.to_hex()),
        )
        .await;
        return;
    }
    match inner.reconcile_connects_for_pen(&gid).await {
        Ok(()) => {
            let _ = write_json_line(
                &mut write_half,
                &DaemonIpcResponse::ok_reload(),
                IPC_CONNECT_TIMEOUT,
            )
            .await;
            let _ = write_half.shutdown().await;
        }
        Err(err) => {
            send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
        }
    }
}

async fn handle_validate_pen_config(
    group_id_hex: String,
    shares: Vec<LocalShareSpec>,
    streams: Vec<LocalStreamSpec>,
    connects: Vec<LocalConnectSpec>,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
) {
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    match inner
        .validate_pen_config_candidate(&gid, &shares, &streams, &connects)
        .await
    {
        Ok(()) => {
            let _ = write_json_line(
                &mut write_half,
                &DaemonIpcResponse::ok_reload(),
                IPC_CONNECT_TIMEOUT,
            )
            .await;
            let _ = write_half.shutdown().await;
        }
        Err(err) => {
            send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
        }
    }
}

async fn handle_reload_pen_config(
    group_id_hex: String,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
) {
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    match inner.reload_pen_config(&gid).await {
        Ok(()) => {
            let _ = write_json_line(
                &mut write_half,
                &DaemonIpcResponse::ok_reload(),
                IPC_CONNECT_TIMEOUT,
            )
            .await;
            let _ = write_half.shutdown().await;
        }
        Err(err) => {
            send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
        }
    }
}

async fn handle_stream_listen(
    validated: ValidatedStreamListenRequest,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
    server_cancel: CancellationToken,
    _permit: OwnedSemaphorePermit,
) {
    let daemon_cancel = inner.cancel.clone();

    // 1. Verify active pen + local device is_host_active in Layer-0 authority state.
    let (rec, state) = {
        let _store_guard = inner.store_lock.lock().await;
        let state_dir = inner.config.state_dir.clone();
        let gid = validated.group_id;
        let verify_res = tokio::task::spawn_blocking(move || {
            let mut store = ClientStore::open(state_dir)?;
            let (rec, state) = verify_active_pen_authority_by_group_id(&mut store, &gid)?;
            if !state.is_host_active(&rec.device_pubkey) {
                bail!(
                    "this device is not an active server (is_host=true) in pen '{}'; `hogman listen` requires `is_host=true` on this device, and only the pen owner can enable hosting with `hogman server enable`",
                    rec.pen_slug
                );
            }
            Ok((rec, state))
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

    // 2. Look up the live RunningPen and obtain its unified StreamHostRegistry.
    let (stream_registry, pen_cancel, routes, mut routes_rx, local_device_pubkey) = {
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
        (
            Arc::clone(&running.stream_registry),
            running.cancel.clone(),
            Arc::clone(&running.routes),
            running.routes_version.subscribe(),
            running.local_device_pubkey,
        )
    };

    // 3. Register atomically in unified StreamHostRegistry (TCP, UDP, or TCP+UDP).
    let target = match (validated.target_addr, validated.target_unix) {
        (Some(addr), None) => StreamTarget::LoopbackAddr(addr),
        #[cfg(unix)]
        (None, Some(path)) => StreamTarget::UnixSocket(path),
        #[cfg(not(unix))]
        (None, Some(_)) => {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                "Unix domain socket stream targets are not supported on this platform (use loopback target_addr instead)",
            )
            .await;
            return;
        }
        _ => {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                "invalid stream target specification",
            )
            .await;
            return;
        }
    };
    let mut spec = StreamServiceSpec::new(validated.service.clone(), target, validated.allowed_peers);
    spec.proto = validated.proto;
    spec.direct_only = validated.direct_only;
    spec.http_identity = validated.http_identity;

    let registration = match stream_registry.register(spec, &inner.dial_guard) {
        Ok(reg) => reg,
        Err(err) => {
            send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
            return;
        }
    };

    // 4. Trigger immediate embedded HostdServer reconcile so zero-share hosts start HostdServer
    //    and advertise ONLY the needed listener ALPN(s) synchronously before `ok: true`.
    inner
        .reconcile_embedded_host_for_pen(&rec, Some(state), false, None)
        .await;

    let hosting_live = {
        let pens = inner.active_pens.lock().await;
        pens.get(&validated.group_id)
            .is_some_and(|r| r.embedded_host.as_ref().is_some_and(|h| h.is_running()))
    };
    if !hosting_live || registration.cancel_token().is_cancelled() {
        drop(registration);
        inner
            .reconcile_stream_host_for_pen(&validated.group_id)
            .await;
        send_error_and_drain(
            &mut write_half,
            &mut reader,
            "failed starting embedded listener host for pen",
        )
        .await;
        return;
    }

    if let Err(err) = write_json_line(
        &mut write_half,
        &DaemonIpcResponse::ok_listen(),
        IPC_CONNECT_TIMEOUT,
    )
    .await
    {
        debug!(%err, service = %validated.service, "failed writing stream_listen ok response; unregistering");
        drop(registration);
        inner
            .reconcile_stream_host_for_pen(&validated.group_id)
            .await;
        return;
    }

    info!(
        group_id = %validated.group_id.to_hex(),
        service = %validated.service,
        proto = ?validated.proto,
        direct_only = validated.direct_only,
        "registered daemon-coordinated ephemeral listener"
    );

    // 5. Tether registration directly to the `ipc.sock` stream lifetime.
    let reg_cancel = registration.cancel_token();
    let close_reason: Option<&'static str> = tokio::select! {
        biased;
        _ = daemon_cancel.cancelled() => Some("daemon shutting down"),
        _ = server_cancel.cancelled() => Some("daemon shutting down"),
        _ = pen_cancel.cancelled() => Some("pen stopped or revoked"),
        _ = reg_cancel.cancelled() => Some("listener stopped or host demoted"),
        _ = wait_for_host_inactive_in_routes(&mut routes_rx, &routes, local_device_pubkey) => {
            Some("local device is no longer an active server")
        }
        _ = wait_for_client_disconnect(&mut reader) => None,
    };

    // Unregister FIRST so active streams/sessions cancel immediately and registries are empty
    // before reconciling embedded hosting.
    drop(registration);

    if let Some(reason) = close_reason {
        let notice = DaemonIpcNotice::closed(reason);
        let _ = write_json_line(&mut write_half, &notice, Duration::from_secs(1)).await;
        let _ = write_half.shutdown().await;
    }

    if !inner.cancel.is_cancelled() {
        inner
            .reconcile_stream_host_for_pen(&validated.group_id)
            .await;
    }
}

async fn handle_stream_dial(
    validated: ValidatedStreamDialRequest,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
    server_cancel: CancellationToken,
    _permit: OwnedSemaphorePermit,
) {
    let daemon_cancel = inner.cancel.clone();

    // 1. Look up live RunningPen, refuse self-dial, and read verified route hints strictly
    //    from daemon state (ZERO client-supplied `direct_addrs`).
    let (
        endpoint,
        pen_cancel,
        routes,
        mut routes_rx,
        running_relays,
        route_direct_addrs,
        route_relays,
        route_gossip,
        ephemeral_connects,
        ephemeral_connect_id,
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
        if validated.target_peer == running.local_device_pubkey
            || validated.target_peer == endpoint_peer_pk
        {
            drop(pens);
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                "refusing self-dial to local device; connect directly to the local service instead",
            )
            .await;
            return;
        }

        let (route_direct_addrs, route_relays, route_gossip) = {
            let tbl = running.routes.read().expect("route table lock poisoned");
            (
                tbl.direct_addrs
                    .get(&validated.target_peer)
                    .cloned()
                    .unwrap_or_default(),
                tbl.allowed_relay_urls.clone(),
                tbl.recent_gossip_cbor.clone(),
            )
        };
        let eph_id = running
            .next_ephemeral_connect_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (
            Arc::clone(&running.endpoint),
            running.cancel.clone(),
            Arc::clone(&running.routes),
            running.routes_version.subscribe(),
            running.allowed_relays.clone(),
            route_direct_addrs,
            route_relays,
            route_gossip,
            Arc::clone(&running.ephemeral_connects),
            eph_id,
        )
    };

    let hint_direct_addrs = inner
        .direct_hints
        .read()
        .expect("direct_hints lock poisoned")
        .get(&validated.group_id)
        .and_then(|m| m.get(&validated.target_peer))
        .cloned()
        .unwrap_or_default();

    // 2. Re-verify active pen + target peer is_host_active strictly against local Layer-0 state.
    let (rec, state) = {
        let _store_guard = inner.store_lock.lock().await;
        let state_dir = inner.config.state_dir.clone();
        let gid = validated.group_id;
        let target_pk = validated.target_peer;
        let verify_res = tokio::task::spawn_blocking(move || {
            let mut store = ClientStore::open(state_dir)?;
            verify_pen_active_host_by_group_id(&mut store, &gid, &target_pk)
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

    if validated.target_peer == rec.device_pubkey {
        send_error_and_drain(
            &mut write_half,
            &mut reader,
            "refusing self-dial to local device; connect directly to the local service instead",
        )
        .await;
        return;
    }

    // Build peer PeerEndpointAddr strictly from daemon-verified route tables & relays.
    let mut peer_addr = PeerEndpointAddr::new(*validated.target_peer.as_bytes());
    let mut seen_addrs: Vec<SocketAddr> = Vec::new();
    for addr in route_direct_addrs.into_iter().chain(hint_direct_addrs) {
        if !seen_addrs.contains(&addr) {
            seen_addrs.push(addr);
            peer_addr = peer_addr.with_direct_addr(addr);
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
            peer_addr = peer_addr.with_relay_url(relay);
        }
    }

    let gossip = if route_gossip.is_empty() {
        extract_recent_gossip_cbor(&state, MAX_DAEMON_GOSSIP_ENTRIES)
    } else {
        route_gossip
    };

    // 2b. Unified Direct-Only UDP / TCP+UDP path over `ALPN_STREAM` (`StreamUdpTunnel`).
    if validated.proto.allows_udp() {
        let Some(bind_addr) = validated.bind_tcp else {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                "UDP / TCP+UDP connect requires loopback bind_tcp",
            )
            .await;
            return;
        };
        if bind_addr.port() != 0 {
            let canonical = SocketAddr::new(unmap_ip(bind_addr.ip()), bind_addr.port());
            let collides = inner
                .claimed_connect_tcp_binds
                .lock()
                .expect("claimed_connect_tcp_binds lock poisoned")
                .contains(&canonical);
            if collides {
                send_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    &format!(
                        "loopback bind address {canonical} is already claimed by a persistent connect"
                    ),
                )
                .await;
                return;
            }
        }
        let advisory_port = validated.advisory_default_port.filter(|&p| {
            let candidate = SocketAddr::new(unmap_ip(bind_addr.ip()), p);
            !inner
                .claimed_connect_tcp_binds
                .lock()
                .expect("claimed_connect_tcp_binds lock poisoned")
                .contains(&candidate)
        });

        let monitor_state_dir = inner.config.state_dir.clone();
        let monitor_group_id = validated.group_id;
        let monitor_host_pk = validated.target_peer;
        let host_monitor = LiveHostActivityMonitor {
            check_host_active: Arc::new(move || {
                let mut live_store =
                    ClientStore::open(monitor_state_dir.clone()).map_err(|err| err.to_string())?;
                Ok(verify_pen_active_host_by_group_id(
                    &mut live_store,
                    &monitor_group_id,
                    &monitor_host_pk,
                )
                .is_ok())
            }),
            check_interval: DEFAULT_HOST_ACTIVITY_CHECK_INTERVAL,
        };

        let tunnel_cfg = StreamUdpTunnelConfig {
            service: validated.service.clone(),
            gossip_entries_cbor: gossip,
            host_addr: peer_addr,
            proto: validated.proto,
            local_tcp_port: if validated.proto.allows_tcp() {
                bind_addr.port()
            } else {
                0
            },
            local_udp_port: bind_addr.port(),
            advisory_default_port: advisory_port,
            auto_reconnect: validated.auto_reconnect,
            client_addr: None,
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        };

        let mut ports_guard = ForbiddenPortsGuard::new(Arc::clone(&inner));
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
            res = StreamUdpTunnel::start_verified_with_on_bound(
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
        let bind_display = match (local_tcp_addr, local_udp_addr) {
            (Some(t), Some(u)) if t == u => t.to_string(),
            (Some(t), Some(u)) => format!("{t} (udp {u})"),
            (Some(t), None) => t.to_string(),
            (None, Some(u)) => u.to_string(),
            (None, None) => "loopback".to_owned(),
        };
        let _ephemeral_guard = EphemeralConnectGuard::register(
            ephemeral_connects,
            ephemeral_connect_id,
            EphemeralConnectEntry {
                service: validated.service.clone(),
                peer_id: validated.target_peer.to_hex(),
                proto: validated.proto.as_str().to_owned(),
                bind: bind_display,
                http_mode: false,
                direct_only: true,
                state: "connected".to_owned(),
            },
        );

        if let Err(err) = write_json_line(
            &mut write_half,
            &DaemonIpcResponse::ok_stream_dial(local_tcp_addr, local_udp_addr, None, false),
            IPC_CONNECT_TIMEOUT,
        )
        .await
        {
            debug!(%err, "failed writing stream_dial UDP ok response; tearing down tunnel");
            tunnel.shutdown().await;
            drop(ports_guard);
            return;
        }

        info!(
            group_id = %validated.group_id.to_hex(),
            service = %validated.service,
            proto = validated.proto.as_str(),
            tcp = ?local_tcp_addr,
            udp = ?local_udp_addr,
            "started daemon-coordinated Direct-Only ALPN_STREAM UDP tunnel on shared pen endpoint"
        );

        let close_reason: Option<&'static str> = tokio::select! {
            biased;
            _ = daemon_cancel.cancelled() => Some("daemon shutting down"),
            _ = server_cancel.cancelled() => Some("daemon shutting down"),
            _ = pen_cancel.cancelled() => Some("pen stopped or revoked"),
            _ = wait_for_host_inactive_in_routes(&mut routes_rx, &routes, validated.target_peer) => {
                Some("remote stream host is no longer an active server")
            }
            _ = tunnel.closed() => Some("direct-only stream UDP tunnel closed"),
            _ = wait_for_client_disconnect(&mut reader) => None,
        };

        if let Some(reason) = close_reason {
            let notice = DaemonIpcNotice::closed(reason);
            let _ = write_json_line(&mut write_half, &notice, Duration::from_secs(1)).await;
            let _ = write_half.shutdown().await;
        }

        tunnel.shutdown().await;
        drop(ports_guard);
        return;
    }

    let preamble = match build_stream_bind_preamble(&validated.service, &gossip) {
        Ok(p) => p,
        Err(err) => {
            send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
            return;
        }
    };

    // 3. Open 1 dedicated ALPN_STREAM QUIC connection for this dial session.
    let stream_conn = tokio::select! {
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
        res = StreamClientConnection::connect(&endpoint, &peer_addr, validated.allow_relay) => {
            match res {
                Ok(c) => Arc::new(c),
                Err(err) => {
                    send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
                    return;
                }
            }
        }
    };

    let relayed = stream_conn.is_relayed();
    let direct_loss = stream_conn.direct_loss_token();

    match (validated.bind_tcp, validated.bind_unix) {
        // Mode A: Stdio raw-byte splice directly over `ipc.sock` (ZERO post-ack JSON frames!).
        (None, None) => {
            let (send, recv) = tokio::select! {
                biased;
                _ = daemon_cancel.cancelled() => {
                    stream_conn.close(b"daemon shutting down");
                    send_error_and_drain(&mut write_half, &mut reader, "hogman daemon is shutting down").await;
                    return;
                }
                _ = server_cancel.cancelled() => {
                    stream_conn.close(b"daemon shutting down");
                    send_error_and_drain(&mut write_half, &mut reader, "hogman daemon is shutting down").await;
                    return;
                }
                _ = pen_cancel.cancelled() => {
                    stream_conn.close(b"pen stopped");
                    send_error_and_drain(&mut write_half, &mut reader, "pen stopped or revoked").await;
                    return;
                }
                _ = direct_loss.cancelled() => {
                    stream_conn.close(b"direct path lost");
                    send_error_and_drain(&mut write_half, &mut reader, "direct P2P path lost").await;
                    return;
                }
                _ = wait_for_client_disconnect(&mut reader) => {
                    stream_conn.close(b"client disconnected");
                    return;
                }
                res = stream_conn.open_bound_stream(&preamble) => {
                    match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            stream_conn.close(b"stream bind failed");
                            send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
                            return;
                        }
                    }
                }
            };

            if let Err(err) = write_json_line(
                &mut write_half,
                &DaemonIpcResponse::ok_stream_dial(None, None, None, relayed),
                IPC_CONNECT_TIMEOUT,
            )
            .await
            {
                debug!(%err, "failed writing stream_dial stdio ok response");
                stream_conn.close(b"ipc write failed");
                return;
            }

            let _ephemeral_guard = EphemeralConnectGuard::register(
                ephemeral_connects,
                ephemeral_connect_id,
                EphemeralConnectEntry {
                    service: validated.service.clone(),
                    peer_id: validated.target_peer.to_hex(),
                    proto: "tcp".to_owned(),
                    bind: "stdio".to_owned(),
                    http_mode: false,
                    direct_only: !validated.allow_relay,
                    state: "connected".to_owned(),
                },
            );

            info!(
                group_id = %validated.group_id.to_hex(),
                service = %validated.service,
                relayed,
                "upgraded ipc.sock connection to raw ALPN_STREAM stdio splice"
            );

            let splice_cancel = CancellationToken::new();
            let monitor_cancel = splice_cancel.clone();
            let monitor_daemon = daemon_cancel.clone();
            let monitor_server = server_cancel.clone();
            let monitor_pen = pen_cancel.clone();
            let monitor_direct = direct_loss.clone();
            let monitor_routes = Arc::clone(&routes);
            let monitor_target = validated.target_peer;
            let monitor_task = tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = monitor_cancel.cancelled() => {}
                    _ = monitor_daemon.cancelled() => monitor_cancel.cancel(),
                    _ = monitor_server.cancelled() => monitor_cancel.cancel(),
                    _ = monitor_pen.cancelled() => monitor_cancel.cancel(),
                    _ = monitor_direct.cancelled() => monitor_cancel.cancel(),
                    _ = wait_for_host_inactive_in_routes(&mut routes_rx, &monitor_routes, monitor_target) => {
                        monitor_cancel.cancel();
                    }
                }
            });

            // Switch directly to bidirectional splicing (ZERO post-ack JSON notice frames):
            // - Unix: raw byte splice over UnixStream (kernel half-close).
            // - Windows: strict 5-byte DATA/WRITE_EOF framing over Named Pipe (emulates half-close).
            let raw_read = reader.into_inner();
            #[cfg(unix)]
            splice_quic_and_stream(send, recv, raw_read, write_half, Vec::new(), splice_cancel)
                .await;
            #[cfg(windows)]
            splice_quic_and_framed_pipe(send, recv, raw_read, write_half, splice_cancel).await;
            monitor_task.abort();
            stream_conn.close(b"stdio stream ended");
        }

        // Mode B/C: Hardened loopback TCP forwarder (raw HTTP-prefix guard OR explicit HTTP mode).
        (Some(bind_addr), None) => {
            if bind_addr.port() != 0 {
                let canonical = SocketAddr::new(unmap_ip(bind_addr.ip()), bind_addr.port());
                let collides = inner
                    .claimed_connect_tcp_binds
                    .lock()
                    .expect("claimed_connect_tcp_binds lock poisoned")
                    .contains(&canonical);
                if collides {
                    stream_conn.close(b"tcp bind target already claimed");
                    send_error_and_drain(
                        &mut write_half,
                        &mut reader,
                        &format!(
                            "loopback TCP bind address {canonical} is already claimed by a persistent connect"
                        ),
                    )
                    .await;
                    return;
                }
            }
            let advisory_port = validated.advisory_default_port.filter(|&p| {
                let candidate = SocketAddr::new(unmap_ip(bind_addr.ip()), p);
                !inner
                    .claimed_connect_tcp_binds
                    .lock()
                    .expect("claimed_connect_tcp_binds lock poisoned")
                    .contains(&candidate)
            });
            let mut ports_guard = ForbiddenPortsGuard::new(Arc::clone(&inner));
            let forwarder = match StreamLocalForwarder::start_tcp_with_advisory(
                bind_addr,
                advisory_port,
                validated.http_mode,
                Arc::clone(&stream_conn),
                preamble,
                |bound| {
                    ports_guard.register(bound.port());
                },
            )
            .await
            {
                Ok(f) => f,
                Err(err) => {
                    stream_conn.close(b"local TCP bind failed");
                    send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
                    return;
                }
            };
            let local_tcp_addr = forwarder.local_tcp_addr().expect("TCP forwarder addr");
            let _ephemeral_guard = EphemeralConnectGuard::register(
                ephemeral_connects,
                ephemeral_connect_id,
                EphemeralConnectEntry {
                    service: validated.service.clone(),
                    peer_id: validated.target_peer.to_hex(),
                    proto: "tcp".to_owned(),
                    bind: local_tcp_addr.to_string(),
                    http_mode: validated.http_mode,
                    direct_only: !validated.allow_relay,
                    state: "connected".to_owned(),
                },
            );

            if let Err(err) = write_json_line(
                &mut write_half,
                &DaemonIpcResponse::ok_stream_dial(Some(local_tcp_addr), None, None, relayed),
                IPC_CONNECT_TIMEOUT,
            )
            .await
            {
                debug!(%err, "failed writing stream_dial TCP ok response");
                forwarder.shutdown().await;
                stream_conn.close(b"ipc write failed");
                drop(ports_guard);
                return;
            }

            info!(
                group_id = %validated.group_id.to_hex(),
                service = %validated.service,
                tcp = %local_tcp_addr,
                http_mode = validated.http_mode,
                relayed,
                "started daemon-coordinated ALPN_STREAM loopback TCP forwarder"
            );

            let close_reason: Option<&'static str> = tokio::select! {
                biased;
                _ = daemon_cancel.cancelled() => Some("daemon shutting down"),
                _ = server_cancel.cancelled() => Some("daemon shutting down"),
                _ = pen_cancel.cancelled() => Some("pen stopped or revoked"),
                _ = direct_loss.cancelled() => Some("direct P2P path lost"),
                _ = stream_conn.connection().closed() => Some("stream connection closed"),
                _ = wait_for_host_inactive_in_routes(&mut routes_rx, &routes, validated.target_peer) => {
                    Some("remote stream host is no longer an active server")
                }
                _ = wait_for_client_disconnect(&mut reader) => None,
            };

            if let Some(reason) = close_reason {
                let notice = DaemonIpcNotice::closed(reason);
                let _ = write_json_line(&mut write_half, &notice, Duration::from_secs(1)).await;
                let _ = write_half.shutdown().await;
            }

            forwarder.shutdown().await;
            stream_conn.close(b"tcp forwarder ended");
            drop(ports_guard);
        }

        // Mode D: Hardened owner-only 0600 Unix domain socket forwarder (Unix-only).
        #[cfg(unix)]
        (None, Some(bind_path)) => {
            if let Err(err) = inner.dial_guard.check_unix_socket_path_static(&bind_path) {
                stream_conn.close(b"local Unix bind rejected by DialGuard");
                send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
                return;
            }
            let _uds_guard = match inner
                .dial_guard
                .try_register_forbidden_unix_path(bind_path.clone())
            {
                Ok(g) => g,
                Err(err) => {
                    stream_conn.close(b"local Unix bind target already claimed");
                    send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
                    return;
                }
            };
            let forwarder = match StreamLocalForwarder::start_unix_pre_registered(
                &bind_path,
                &inner.dial_guard,
                validated.http_mode,
                Arc::clone(&stream_conn),
                preamble,
            ) {
                Ok(f) => f,
                Err(err) => {
                    stream_conn.close(b"local Unix bind failed");
                    send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
                    return;
                }
            };
            let local_unix_path = forwarder
                .local_unix_path()
                .expect("Unix forwarder path")
                .to_path_buf();
            let _ephemeral_guard = EphemeralConnectGuard::register(
                ephemeral_connects,
                ephemeral_connect_id,
                EphemeralConnectEntry {
                    service: validated.service.clone(),
                    peer_id: validated.target_peer.to_hex(),
                    proto: "tcp".to_owned(),
                    bind: local_unix_path.display().to_string(),
                    http_mode: validated.http_mode,
                    direct_only: !validated.allow_relay,
                    state: "connected".to_owned(),
                },
            );

            if let Err(err) = write_json_line(
                &mut write_half,
                &DaemonIpcResponse::ok_stream_dial(
                    None,
                    None,
                    Some(local_unix_path.clone()),
                    relayed,
                ),
                IPC_CONNECT_TIMEOUT,
            )
            .await
            {
                debug!(%err, "failed writing stream_dial Unix ok response");
                forwarder.shutdown().await;
                stream_conn.close(b"ipc write failed");
                return;
            }

            info!(
                group_id = %validated.group_id.to_hex(),
                service = %validated.service,
                unix = %local_unix_path.display(),
                http_mode = validated.http_mode,
                relayed,
                "started daemon-coordinated ALPN_STREAM Unix socket forwarder"
            );

            let close_reason: Option<&'static str> = tokio::select! {
                biased;
                _ = daemon_cancel.cancelled() => Some("daemon shutting down"),
                _ = server_cancel.cancelled() => Some("daemon shutting down"),
                _ = pen_cancel.cancelled() => Some("pen stopped or revoked"),
                _ = direct_loss.cancelled() => Some("direct P2P path lost"),
                _ = stream_conn.connection().closed() => Some("stream connection closed"),
                _ = wait_for_host_inactive_in_routes(&mut routes_rx, &routes, validated.target_peer) => {
                    Some("remote stream host is no longer an active server")
                }
                _ = wait_for_client_disconnect(&mut reader) => None,
            };

            if let Some(reason) = close_reason {
                let notice = DaemonIpcNotice::closed(reason);
                let _ = write_json_line(&mut write_half, &notice, Duration::from_secs(1)).await;
                let _ = write_half.shutdown().await;
            }

            forwarder.shutdown().await;
            stream_conn.close(b"unix forwarder ended");
        }
        #[cfg(not(unix))]
        (None, Some(_)) => {
            stream_conn.close(b"local Unix bind unsupported");
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                "Unix domain socket stream binds are not supported on this platform (use loopback TCP bind_tcp instead)",
            )
            .await;
        }

        (Some(_), Some(_)) => {
            stream_conn.close(b"invalid bind");
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                "stream_dial cannot set both bind_tcp and bind_unix",
            )
            .await;
        }
    }
}

async fn handle_events(
    filter: ValidatedEventsFilter,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
    server_cancel: CancellationToken,
    _permit: OwnedSemaphorePermit,
) {
    let daemon_cancel = inner.cancel.clone();

    // Resolve optional filter strictly against local active pen state before subscribing.
    let filter_gid: Option<GroupId> = match filter {
        ValidatedEventsFilter::All => None,
        ValidatedEventsFilter::GroupId(gid) => {
            let state_dir = inner.config.state_dir.clone();
            let check = {
                let _guard = inner.store_lock.lock().await;
                tokio::task::spawn_blocking(move || -> Result<GroupId, String> {
                    let store = ClientStore::open_readonly(state_dir)
                        .map_err(|err| format!("failed opening local client store: {err}"))?;
                    let Some(rec) = store.get_pen(&gid) else {
                        return Err(format!("pen {} not found", gid.to_hex()));
                    };
                    if !matches!(rec.status, PenLifecycleStatus::Active) {
                        return Err(format!(
                            "pen '{}' ({}) is not active",
                            rec.pen_slug,
                            gid.to_hex()
                        ));
                    }
                    Ok(gid)
                })
                .await
            };
            match check {
                Ok(Ok(gid)) => Some(gid),
                Ok(Err(msg)) => {
                    send_error_and_drain(&mut write_half, &mut reader, &msg).await;
                    return;
                }
                Err(err) => {
                    send_error_and_drain(
                        &mut write_half,
                        &mut reader,
                        &format!("pen lookup task failed: {err}"),
                    )
                    .await;
                    return;
                }
            }
        }
        ValidatedEventsFilter::PenSlug(slug) => {
            let state_dir = inner.config.state_dir.clone();
            let check = {
                let _guard = inner.store_lock.lock().await;
                tokio::task::spawn_blocking(move || -> Result<GroupId, String> {
                    let store = ClientStore::open_readonly(state_dir)
                        .map_err(|err| format!("failed opening local client store: {err}"))?;
                    let matching: Vec<&PenClientRecord> = store
                        .list_pens()
                        .into_iter()
                        .filter(|r| {
                            r.pen_slug == slug && matches!(r.status, PenLifecycleStatus::Active)
                        })
                        .collect();
                    match matching.as_slice() {
                        [] => Err(format!("active pen '{slug}' not found")),
                        [single] => Ok(single.group_id),
                        _ => Err(format!(
                            "multiple active pens share slug '{slug}'; specify group_id_hex instead"
                        )),
                    }
                })
                .await
            };
            match check {
                Ok(Ok(gid)) => Some(gid),
                Ok(Err(msg)) => {
                    send_error_and_drain(&mut write_half, &mut reader, &msg).await;
                    return;
                }
                Err(err) => {
                    send_error_and_drain(
                        &mut write_half,
                        &mut reader,
                        &format!("pen lookup task failed: {err}"),
                    )
                    .await;
                    return;
                }
            }
        }
    };

    // Subscribe BEFORE sending `{"ok":true}\n` so no events immediately following the ack are lost.
    let mut rx = inner.event_bus.subscribe();
    let filter_gid_hex = filter_gid.map(|g| g.to_hex());

    if let Err(err) = write_json_line(
        &mut write_half,
        &DaemonIpcResponse::ok_events(),
        IPC_CONNECT_TIMEOUT,
    )
    .await
    {
        debug!(%err, "failed writing ipc.sock events ok response");
        return;
    }

    loop {
        tokio::select! {
            biased;
            _ = daemon_cancel.cancelled() => break,
            _ = server_cancel.cancelled() => break,
            _ = wait_for_client_disconnect(&mut reader) => break,
            recv = rx.recv() => {
                match recv {
                    Ok(ev) => {
                        if let Some(ref want_gid) = filter_gid_hex
                            && ev.group_id() != want_gid.as_str()
                        {
                            continue;
                        }
                        let should_close_after = filter_gid_hex.is_some() && ev.is_pen_revoked();
                        if let Err(err) = write_json_line(
                            &mut write_half,
                            &ev,
                            Duration::from_secs(5),
                        ).await {
                            debug!(%err, "disconnecting ipc.sock events subscriber after write error");
                            break;
                        }
                        if should_close_after {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        debug!(skipped, "disconnecting slow ipc.sock events subscriber after lag");
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    let _ = write_half.shutdown().await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_send_start(
    group_id_hex: String,
    peer_pubkey_hex: String,
    direct_addrs: Vec<SocketAddr>,
    path: PathBuf,
    timeout_secs: u64,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
    server_cancel: CancellationToken,
    permit: OwnedSemaphorePermit,
) {
    let daemon_cancel = inner.cancel.clone();
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            drop(permit);
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    let peer_pk = match Ed25519PublicKey::from_hex(&peer_pubkey_hex) {
        Ok(pk) => pk,
        Err(err) => {
            drop(permit);
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("invalid peer_pubkey_hex: {err}"),
            )
            .await;
            return;
        }
    };
    if direct_addrs.len() > MAX_SEND_IPC_DIRECT_ADDRS {
        drop(permit);
        send_error_and_drain(
            &mut write_half,
            &mut reader,
            &format!("too many direct_addrs (max {MAX_SEND_IPC_DIRECT_ADDRS})"),
        )
        .await;
        return;
    }

    // Verify Layer-0 authority state (ZERO `is_host` check; rejects self-send and revoked peers).
    let (pen_slug, target_label) = {
        let _store_guard = inner.store_lock.lock().await;
        let state_dir = inner.config.state_dir.clone();
        let verify_res = tokio::task::spawn_blocking(move || -> anyhow::Result<(String, String)> {
            let mut store = ClientStore::open(state_dir)?;
            let (rec, state) = verify_active_pen_authority_by_group_id(&mut store, &gid)?;
            if !is_send_peer_authorized_in_state(&state, &rec.device_pubkey, &peer_pk) {
                if peer_pk == rec.device_pubkey {
                    bail!("cannot send a file to this device itself");
                }
                bail!(
                    "peer {} is not an active non-revoked member of pen '{}'",
                    peer_pk.to_hex(),
                    rec.pen_slug
                );
            }
            let label = rec
                .directory
                .as_ref()
                .and_then(|d| d.members.get(&peer_pk))
                .map(|p| {
                    format!(
                        "@{}/{}",
                        crate::sanitize_cli_display(&p.handle),
                        crate::sanitize_cli_display(&p.device_name)
                    )
                })
                .unwrap_or_else(|| peer_pk.to_hex()[..12].to_owned());
            Ok((rec.pen_slug, label))
        })
        .await;
        match verify_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                drop(permit);
                send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
                return;
            }
            Err(err) => {
                drop(permit);
                send_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    &format!("send verification task failed: {err}"),
                )
                .await;
                return;
            }
        }
    };

    let (endpoint, pen_cancel, target_addr) = {
        let pens = inner.active_pens.lock().await;
        let Some(running) = pens.get(&gid) else {
            drop(pens);
            drop(permit);
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("pen {} is not active in hogman daemon", gid.to_hex()),
            )
            .await;
            return;
        };
        let mut combined_direct = direct_addrs;
        if let Ok(rguard) = running.routes.read()
            && let Some(hint_addrs) = rguard.direct_addrs.get(&peer_pk)
        {
            for &a in hint_addrs {
                if !combined_direct.contains(&a) {
                    combined_direct.push(a);
                }
            }
        }
        let peer_addr = PeerEndpointAddr {
            peer_id: *peer_pk.as_bytes(),
            relay_urls: running.allowed_relays.clone(),
            direct_addrs: combined_direct,
        };
        let iroh_addr = match peer_addr.to_iroh_addr() {
            Ok(a) => a,
            Err(err) => {
                drop(pens);
                drop(permit);
                send_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    &format!("invalid target peer address: {err}"),
                )
                .await;
                return;
            }
        };
        (
            Arc::clone(&running.endpoint),
            running.cancel.clone(),
            iroh_addr,
        )
    };

    if let Err(err) = write_json_line(
        &mut write_half,
        &DaemonIpcResponse::ok_transfer_stream(),
        IPC_CONNECT_TIMEOUT,
    )
    .await
    {
        debug!(%err, "failed writing send_start ack");
        return;
    }

    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel::<TransferIpcStreamEvent>();
    let send_cancel = CancellationToken::new();
    let task_cancel = send_cancel.clone();
    let event_bus = inner.event_bus.clone();
    let params = OutboundSendParams::new(
        pen_slug,
        gid,
        target_label,
        target_addr,
        path,
        timeout_secs,
    );
    let mut send_task = tokio::spawn(async move {
        run_outbound_send(
            &endpoint,
            params,
            Some(&event_bus),
            Some(progress_tx),
            task_cancel,
        )
        .await
    });

    let mut terminal_emitted = false;
    let mut progress_open = true;
    let mut send_task_finished = false;
    loop {
        tokio::select! {
            biased;
            _ = daemon_cancel.cancelled() => {
                send_cancel.cancel();
                break;
            }
            _ = server_cancel.cancelled() => {
                send_cancel.cancel();
                break;
            }
            _ = pen_cancel.cancelled() => {
                send_cancel.cancel();
                break;
            }
            _ = wait_for_client_disconnect(&mut reader) => {
                send_cancel.cancel();
                break;
            }
            maybe_ev = progress_rx.recv(), if progress_open => {
                let Some(ev) = maybe_ev else {
                    progress_open = false;
                    continue;
                };
                if matches!(
                    ev,
                    TransferIpcStreamEvent::Completed { .. }
                        | TransferIpcStreamEvent::Declined { .. }
                        | TransferIpcStreamEvent::Failed { .. }
                ) {
                    terminal_emitted = true;
                }
                if write_json_line(&mut write_half, &ev, Duration::from_secs(5))
                    .await
                    .is_err()
                {
                    send_cancel.cancel();
                    break;
                }
            }
            res = &mut send_task => {
                send_task_finished = true;
                // Drain any queued progress/terminal events first.
                let mut write_failed = false;
                while let Ok(ev) = progress_rx.try_recv() {
                    if matches!(
                        ev,
                        TransferIpcStreamEvent::Completed { .. }
                            | TransferIpcStreamEvent::Declined { .. }
                            | TransferIpcStreamEvent::Failed { .. }
                    ) {
                        terminal_emitted = true;
                    }
                    if write_json_line(&mut write_half, &ev, Duration::from_secs(2))
                        .await
                        .is_err()
                    {
                        write_failed = true;
                        break;
                    }
                }
                if !write_failed && !terminal_emitted {
                    match res {
                        Ok(Ok(outcome)) => {
                            let _ = write_json_line(
                                &mut write_half,
                                &TransferIpcStreamEvent::Completed {
                                    transfer_id: outcome.transfer_id_hex,
                                    files_verified: outcome.files_verified,
                                    bytes_verified: outcome.bytes_verified,
                                    saved_path: None,
                                    collided: false,
                                },
                                Duration::from_secs(2),
                            )
                            .await;
                        }
                        Ok(Err(err)) => {
                            let _ = write_json_line(
                                &mut write_half,
                                &TransferIpcStreamEvent::Failed {
                                    transfer_id: String::new(),
                                    reason: "send_failed".to_owned(),
                                    message: err.to_string(),
                                },
                                Duration::from_secs(2),
                            )
                            .await;
                        }
                        Err(err) => {
                            let _ = write_json_line(
                                &mut write_half,
                                &TransferIpcStreamEvent::Failed {
                                    transfer_id: String::new(),
                                    reason: "io_error".to_owned(),
                                    message: format!("outbound transfer task panicked: {err}"),
                                },
                                Duration::from_secs(2),
                            )
                            .await;
                        }
                    }
                }
                break;
            }
        }
    }
    send_cancel.cancel();
    if !send_task_finished {
        let _ = tokio::time::timeout(Duration::from_secs(2), send_task).await;
    }
    drop(permit);
    let _ = write_half.shutdown().await;
}

async fn handle_receive_listen(
    group_id_hex: Option<String>,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
    server_cancel: CancellationToken,
) {
    let daemon_cancel = inner.cancel.clone();
    let filter_gid = match group_id_hex {
        Some(raw) => match GroupId::from_hex(&raw) {
            Ok(g) => Some(g),
            Err(err) => {
                send_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    &format!("invalid group_id_hex: {err}"),
                )
                .await;
                return;
            }
        },
        None => None,
    };

    // Subscribe to DaemonEventBus BEFORE acquiring ephemeral ALPN_SEND guards so zero
    // incoming offers arriving immediately after ALPN_SEND is advertised can be missed.
    let mut rx = inner.event_bus.subscribe();

    let guards: Vec<EphemeralReceiveGuard> = {
        let pens = inner.active_pens.lock().await;
        if let Some(ref gid) = filter_gid {
            let Some(running) = pens.get(gid) else {
                drop(pens);
                send_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    &format!("pen {} is not active in hogman daemon", gid.to_hex()),
                )
                .await;
                return;
            };
            vec![running.inbound_router.acquire_ephemeral_receive()]
        } else {
            if pens.is_empty() {
                drop(pens);
                send_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    "no active pens running in hogman daemon",
                )
                .await;
                return;
            }
            pens.values()
                .map(|r| r.inbound_router.acquire_ephemeral_receive())
                .collect()
        }
    };

    if let Err(err) = write_json_line(
        &mut write_half,
        &DaemonIpcResponse::ok_transfer_stream(),
        IPC_CONNECT_TIMEOUT,
    )
    .await
    {
        drop(guards);
        debug!(%err, "failed writing receive_listen ack");
        return;
    }

    // Flush any already-pending offers first.
    let (existing_offers, _) = inner
        .transfer_manager
        .list_offers_and_partials(filter_gid.as_ref(), None);
    for offer in existing_offers {
        if write_json_line(
            &mut write_half,
            &TransferIpcStreamEvent::OfferReceived { offer },
            Duration::from_secs(5),
        )
        .await
        .is_err()
        {
            drop(guards);
            return;
        }
    }

    let filter_gid_hex = filter_gid.map(|g| g.to_hex());
    loop {
        tokio::select! {
            biased;
            _ = daemon_cancel.cancelled() => break,
            _ = server_cancel.cancelled() => break,
            _ = wait_for_client_disconnect(&mut reader) => break,
            recv = rx.recv() => {
                match recv {
                    Ok(DaemonEvent::TransferOfferReceived { group_id, transfer_id, .. }) => {
                        if let Some(ref want) = filter_gid_hex
                            && group_id != *want
                        {
                            continue;
                        }
                        let (offers, _) = inner
                            .transfer_manager
                            .list_offers_and_partials(filter_gid.as_ref(), None);
                        if let Some(offer) = offers.into_iter().find(|o| o.transfer_id == transfer_id)
                            && write_json_line(
                                &mut write_half,
                                &TransferIpcStreamEvent::OfferReceived { offer },
                                Duration::from_secs(5),
                            )
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_))
                    | Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    // Dropping `guards` immediately removes ephemeral ALPN_SEND from PenInboundRouter!
    drop(guards);
    let _ = write_half.shutdown().await;
}

async fn handle_receive_list(
    group_id_hex: Option<String>,
    dest_dir: Option<PathBuf>,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
) {
    let filter_gid = match group_id_hex {
        Some(raw) => match GroupId::from_hex(&raw) {
            Ok(g) => Some(g),
            Err(err) => {
                send_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    &format!("invalid group_id_hex: {err}"),
                )
                .await;
                return;
            }
        },
        None => None,
    };
    let (offers, partials) = inner
        .transfer_manager
        .list_offers_and_partials(filter_gid.as_ref(), dest_dir.as_deref());
    let _ = write_json_line(
        &mut write_half,
        &DaemonIpcResponse::ok_receive_list(offers, partials),
        IPC_CONNECT_TIMEOUT,
    )
    .await;
    let _ = write_half.shutdown().await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_receive_accept(
    group_id_hex: String,
    transfer_id_hex: String,
    dest_dir: PathBuf,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
    server_cancel: CancellationToken,
    permit: OwnedSemaphorePermit,
) {
    let daemon_cancel = inner.cancel.clone();
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            drop(permit);
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    if let Err(err) = inner
        .transfer_manager
        .resolve_pending_transfer_id(Some(&gid), &transfer_id_hex)
    {
        drop(permit);
        send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
        return;
    }

    if let Err(err) = write_json_line(
        &mut write_half,
        &DaemonIpcResponse::ok_transfer_stream(),
        IPC_CONNECT_TIMEOUT,
    )
    .await
    {
        debug!(%err, "failed writing receive_accept ack");
        return;
    }

    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel::<TransferIpcStreamEvent>();
    let mgr = Arc::clone(&inner.transfer_manager);
    let tid_clone = transfer_id_hex.clone();
    let mut accept_task = tokio::spawn(async move {
        mgr.accept_offer(gid, &tid_clone, dest_dir, progress_tx)
            .await
    });

    let mut terminal_emitted = false;
    let mut progress_open = true;
    loop {
        tokio::select! {
            biased;
            _ = daemon_cancel.cancelled() => break,
            _ = server_cancel.cancelled() => break,
            _ = wait_for_client_disconnect(&mut reader) => break,
            maybe_ev = progress_rx.recv(), if progress_open => {
                let Some(ev) = maybe_ev else {
                    progress_open = false;
                    continue;
                };
                if matches!(
                    ev,
                    TransferIpcStreamEvent::Completed { .. }
                        | TransferIpcStreamEvent::Failed { .. }
                ) {
                    terminal_emitted = true;
                }
                if write_json_line(&mut write_half, &ev, Duration::from_secs(5))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            res = &mut accept_task => {
                let mut write_failed = false;
                while let Ok(ev) = progress_rx.try_recv() {
                    if matches!(
                        ev,
                        TransferIpcStreamEvent::Completed { .. }
                            | TransferIpcStreamEvent::Failed { .. }
                    ) {
                        terminal_emitted = true;
                    }
                    if write_json_line(&mut write_half, &ev, Duration::from_secs(2))
                        .await
                        .is_err()
                    {
                        write_failed = true;
                        break;
                    }
                }
                if !write_failed && !terminal_emitted {
                    match res {
                        Ok(Ok(outcome)) => {
                            let _ = write_json_line(
                                &mut write_half,
                                &TransferIpcStreamEvent::Completed {
                                    transfer_id: outcome.transfer_id_hex,
                                    files_verified: outcome.files_verified,
                                    bytes_verified: outcome.bytes_verified,
                                    saved_path: Some(outcome.saved_path),
                                    collided: outcome.collided,
                                },
                                Duration::from_secs(2),
                            )
                            .await;
                        }
                        Ok(Err(err)) => {
                            let _ = write_json_line(
                                &mut write_half,
                                &TransferIpcStreamEvent::Failed {
                                    transfer_id: transfer_id_hex.clone(),
                                    reason: "receive_failed".to_owned(),
                                    message: err.to_string(),
                                },
                                Duration::from_secs(2),
                            )
                            .await;
                        }
                        Err(err) => {
                            let _ = write_json_line(
                                &mut write_half,
                                &TransferIpcStreamEvent::Failed {
                                    transfer_id: transfer_id_hex.clone(),
                                    reason: "io_error".to_owned(),
                                    message: format!("receive accept task panicked: {err}"),
                                },
                                Duration::from_secs(2),
                            )
                            .await;
                        }
                    }
                }
                break;
            }
        }
    }
    drop(permit);
    let _ = write_half.shutdown().await;
}

async fn handle_receive_decline(
    group_id_hex: String,
    transfer_id_hex: String,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
) {
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    match inner
        .transfer_manager
        .decline_offer(gid, &transfer_id_hex)
    {
        Ok(full_tid) => {
            let _ = write_json_line(
                &mut write_half,
                &DaemonIpcResponse::ok_receive_declined(full_tid),
                IPC_CONNECT_TIMEOUT,
            )
            .await;
            let _ = write_half.shutdown().await;
        }
        Err(err) => {
            send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
        }
    }
}

async fn handle_receive_set_enabled(
    group_id_hex: String,
    enabled: bool,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
) {
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };

    // Persist `accept_incoming_sends` in ClientStore under `store_lock`.
    let persist_res = {
        let _store_guard = inner.store_lock.lock().await;
        let state_dir = inner.config.state_dir.clone();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            let mut store = ClientStore::open(state_dir)?;
            let mut rec = store
                .get_pen(&gid)
                .ok_or_else(|| anyhow::anyhow!("pen {} not found", gid.to_hex()))?
                .clone();
            if !matches!(rec.status, PenLifecycleStatus::Active) {
                bail!("pen '{}' is not active", rec.pen_slug);
            }
            rec.accept_incoming_sends = enabled;
            store.upsert_pen(rec)?;
            Ok(())
        })
        .await
    };
    match persist_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
            return;
        }
        Err(err) => {
            send_error_and_drain(
                &mut write_half,
                &mut reader,
                &format!("persist receive enabled task failed: {err}"),
            )
            .await;
            return;
        }
    }

    // Update live PenInboundRouter and purge pending offers when disabling.
    let router_opt = {
        let pens = inner.active_pens.lock().await;
        pens.get(&gid).map(|p| Arc::clone(&p.inbound_router))
    };
    if let Some(router) = router_opt
        && let Err(err) = router.set_send_persistent_enabled(enabled)
    {
        send_error_and_drain(
            &mut write_half,
            &mut reader,
            &format!("failed updating endpoint ALPNs: {err}"),
        )
        .await;
        return;
    }
    if !enabled {
        inner.transfer_manager.clear_pending_offers_for_pen(&gid);
    }

    let _ = write_json_line(
        &mut write_half,
        &DaemonIpcResponse::ok_receive_set_enabled(enabled),
        IPC_CONNECT_TIMEOUT,
    )
    .await;
    let _ = write_half.shutdown().await;
}

async fn handle_receive_clean(
    group_id_hex: Option<String>,
    dest_dir: Option<PathBuf>,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
) {
    let filter_gid = match group_id_hex {
        Some(raw) => match GroupId::from_hex(&raw) {
            Ok(g) => Some(g),
            Err(err) => {
                send_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    &format!("invalid group_id_hex: {err}"),
                )
                .await;
                return;
            }
        },
        None => None,
    };
    match inner
        .transfer_manager
        .clean_partials(filter_gid.as_ref(), dest_dir.as_deref())
    {
        Ok(count) => {
            let _ = write_json_line(
                &mut write_half,
                &DaemonIpcResponse::ok_receive_clean(count),
                IPC_CONNECT_TIMEOUT,
            )
            .await;
            let _ = write_half.shutdown().await;
        }
        Err(err) => {
            send_error_and_drain(&mut write_half, &mut reader, &err.to_string()).await;
        }
    }
}

#[derive(Serialize)]
struct EphemeralListeningIpcLine {
    ok: bool,
    event: &'static str,
    listener_id: String,
    token_hex: String,
    expires_at_unix: i64,
    framing: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    accept_secret_hex: Option<String>,
}

#[derive(Serialize)]
struct EphemeralAcceptedIpcLine {
    ok: bool,
    event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    conn_id: Option<String>,
    peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    member_id: Option<String>,
    relayed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    framing: Option<&'static str>,
}

#[derive(Serialize)]
struct EphemeralDialOkIpcLine {
    ok: bool,
    group_id: String,
    peer_id: String,
    relayed: bool,
    framing: &'static str,
}

#[derive(Serialize)]
struct AppMsgSendOkIpcLine {
    ok: bool,
    msg_id: String,
    sent_count: usize,
}

#[allow(clippy::too_many_arguments)]
async fn handle_ephemeral_stream_listen(
    group_id_hex: String,
    allowed_peer_ids_hex: Vec<String>,
    direct_only: bool,
    ttl_secs: Option<u64>,
    max_connections: Option<u8>,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
    server_cancel: CancellationToken,
    _permit: OwnedSemaphorePermit,
) {
    let daemon_cancel = inner.cancel.clone();
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    if allowed_peer_ids_hex.is_empty() {
        send_coded_error_and_drain(
            &mut write_half,
            &mut reader,
            "bad_request",
            "ephemeral_stream_listen requires at least one peer in allowed_peer_ids_hex",
        )
        .await;
        return;
    }
    if allowed_peer_ids_hex.len() > MAX_STREAM_LISTEN_ALLOWED_PEERS {
        send_coded_error_and_drain(
            &mut write_half,
            &mut reader,
            "bad_request",
            &format!(
                "allowed_peer_ids_hex exceeds maximum ({MAX_STREAM_LISTEN_ALLOWED_PEERS})"
            ),
        )
        .await;
        return;
    }
    let mut allowed_peers = HashSet::with_capacity(allowed_peer_ids_hex.len());
    for raw_hex in allowed_peer_ids_hex {
        let pk = match Ed25519PublicKey::from_hex(&raw_hex).and_then(|k| {
            k.validate()?;
            Ok(k)
        }) {
            Ok(k) => k,
            Err(err) => {
                send_coded_error_and_drain(
                    &mut write_half,
                    &mut reader,
                    "bad_request",
                    &format!("invalid allowed peer_id: {err}"),
                )
                .await;
                return;
            }
        };
        allowed_peers.insert(pk);
    }

    let max_conns = max_connections.unwrap_or(1);
    if max_conns == 0 || max_conns > EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP {
        send_coded_error_and_drain(
            &mut write_half,
            &mut reader,
            "bad_request",
            &format!(
                "max_connections must be in 1..={EPHEMERAL_STREAM_MAX_CONNECTIONS_CAP}"
            ),
        )
        .await;
        return;
    }
    let effective_ttl = ttl_secs
        .unwrap_or(EPHEMERAL_STREAM_DEFAULT_TTL_SECS)
        .clamp(EPHEMERAL_STREAM_MIN_TTL_SECS, EPHEMERAL_STREAM_MAX_TTL_SECS);

    let (inbound_router, pen_cancel) = {
        let pens = inner.active_pens.lock().await;
        let Some(running) = pens.get(&gid).filter(|r| !r.cancel.is_cancelled()) else {
            drop(pens);
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "unavailable",
                &format!("pen {} is not active in hogman daemon", gid.to_hex()),
            )
            .await;
            return;
        };
        (Arc::clone(&running.inbound_router), running.cancel.clone())
    };

    let reg = match inbound_router.register_ephemeral_listener(
        allowed_peers,
        direct_only,
        Duration::from_secs(effective_ttl),
        max_conns,
    ) {
        Ok(r) => r,
        Err(err) => {
            let code = match err {
                EphemeralRegisterError::InvalidParams(_) => "bad_request",
                EphemeralRegisterError::PenUnavailable(_) => "revoked",
                EphemeralRegisterError::PenCapReached
                | EphemeralRegisterError::GlobalCapReached
                | EphemeralRegisterError::Internal(_) => "unavailable",
            };
            send_coded_error_and_drain(&mut write_half, &mut reader, code, &err.to_string()).await;
            return;
        }
    };

    let framing = local_ipc_stream_framing();
    let token_hex = reg.token.to_hex();
    let accept_secret_hex = reg.accept_secret.as_ref().map(|s| hex::encode(s.as_slice()));
    let line1 = EphemeralListeningIpcLine {
        ok: true,
        event: "listening",
        listener_id: hex::encode(reg.listener_id),
        token_hex: token_hex.to_string(),
        expires_at_unix: reg.expires_at_unix,
        framing,
        accept_secret_hex,
    };
    drop(token_hex);

    if let Err(err) = write_json_line(&mut write_half, &line1, IPC_CONNECT_TIMEOUT).await {
        debug!(%err, "failed writing ephemeral_stream_listen line 1; unregistering");
        drop(reg.guard);
        return;
    }

    let listener_cancel = reg.cancel.clone();
    match reg.receiver {
        EphemeralListenerReceiver::Single(mut accept_rx) => {
            let listener_guard = reg.guard;
            let accepted = tokio::select! {
                biased;
                _ = daemon_cancel.cancelled() => {
                    drop(listener_guard);
                    let _ = write_json_line(&mut write_half, &DaemonIpcNotice::closed("daemon shutting down"), Duration::from_secs(1)).await;
                    let _ = write_half.shutdown().await;
                    return;
                }
                _ = server_cancel.cancelled() => {
                    drop(listener_guard);
                    let _ = write_json_line(&mut write_half, &DaemonIpcNotice::closed("daemon shutting down"), Duration::from_secs(1)).await;
                    let _ = write_half.shutdown().await;
                    return;
                }
                _ = pen_cancel.cancelled() => {
                    drop(listener_guard);
                    let _ = write_json_line(&mut write_half, &DaemonIpcNotice::closed("pen stopped or revoked"), Duration::from_secs(1)).await;
                    let _ = write_half.shutdown().await;
                    return;
                }
                _ = listener_cancel.cancelled() => {
                    drop(listener_guard);
                    let _ = write_json_line(&mut write_half, &DaemonIpcNotice::closed("ephemeral listener expired or revoked"), Duration::from_secs(1)).await;
                    let _ = write_half.shutdown().await;
                    return;
                }
                _ = wait_for_client_disconnect(&mut reader) => {
                    // Process-tethered RAII drop immediately unregisters listener & updates ALPNs!
                    drop(listener_guard);
                    return;
                }
                res = &mut accept_rx => {
                    match res {
                        Ok(acc) => acc,
                        Err(_) => {
                            drop(listener_guard);
                            let _ = write_json_line(&mut write_half, &DaemonIpcNotice::closed("ephemeral listener expired or closed"), Duration::from_secs(1)).await;
                            let _ = write_half.shutdown().await;
                            return;
                        }
                    }
                }
            };

            // Single-use slot already consumed; drop listener guard before upgrading stream.
            drop(listener_guard);

            let line2 = EphemeralAcceptedIpcLine {
                ok: true,
                event: "accepted",
                conn_id: None,
                peer_id: accepted.remote_peer.peer_id.to_hex(),
                handle: accepted.remote_peer.handle.clone(),
                device_name: accepted.remote_peer.device_name.clone(),
                member_id: accepted.remote_peer.member_id.map(hex::encode),
                relayed: accepted.remote_peer.relayed,
                framing: Some(framing),
            };
            if let Err(err) = write_json_line(&mut write_half, &line2, IPC_CONNECT_TIMEOUT).await {
                debug!(%err, "failed writing ephemeral_stream_listen accepted line 2");
                accepted.abort_stream();
                return;
            }

            let splice_cancel = CancellationToken::new();
            let monitor_cancel = splice_cancel.clone();
            let mon_daemon = daemon_cancel.clone();
            let mon_server = server_cancel.clone();
            let mon_pen = pen_cancel.clone();
            let mon_eph = accepted.cancel.clone();
            let monitor_task = tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = monitor_cancel.cancelled() => {}
                    _ = mon_daemon.cancelled() => monitor_cancel.cancel(),
                    _ = mon_server.cancelled() => monitor_cancel.cancel(),
                    _ = mon_pen.cancelled() => monitor_cancel.cancel(),
                    _ = mon_eph.cancelled() => monitor_cancel.cancel(),
                }
            });

            let raw_read = reader.into_inner();
            let _window_adjuster = accepted.window_adjuster;
            let _active_guard = accepted._active_guard;
            let conn = accepted.conn;

            #[cfg(unix)]
            splice_quic_and_stream(
                accepted.send,
                accepted.recv,
                raw_read,
                write_half,
                Vec::new(),
                splice_cancel,
            )
            .await;
            #[cfg(windows)]
            splice_quic_and_framed_pipe(
                accepted.send,
                accepted.recv,
                raw_read,
                write_half,
                splice_cancel,
            )
            .await;
            monitor_task.abort();
            conn.close(0, b"ephemeral stream ended");
        }
        EphemeralListenerReceiver::Multi(mut incoming_rx) => {
            let listener_id = reg.listener_id;
            let listener_guard = reg.guard;
            let close_reason: Option<&'static str> = loop {
                tokio::select! {
                    biased;
                    _ = daemon_cancel.cancelled() => break Some("daemon shutting down"),
                    _ = server_cancel.cancelled() => break Some("daemon shutting down"),
                    _ = pen_cancel.cancelled() => break Some("pen stopped or revoked"),
                    _ = listener_cancel.cancelled() => break Some("ephemeral listener expired or revoked"),
                    _ = wait_for_client_disconnect(&mut reader) => break None,
                    maybe_notif = incoming_rx.recv() => {
                        let Some(notif) = maybe_notif else {
                            // All `max_connections` slots were delivered; allow the client to
                            // claim any pending `conn_id` (within 10 s) before tearing down.
                            tokio::select! {
                                biased;
                                _ = daemon_cancel.cancelled() => break Some("daemon shutting down"),
                                _ = server_cancel.cancelled() => break Some("daemon shutting down"),
                                _ = pen_cancel.cancelled() => break Some("pen stopped or revoked"),
                                _ = listener_cancel.cancelled() => break Some("ephemeral listener expired or revoked"),
                                _ = wait_for_client_disconnect(&mut reader) => break None,
                                _ = inbound_router.wait_ephemeral_pending_claims_drained(listener_id) => {
                                    break Some("ephemeral listener reached max_connections");
                                }
                            }
                        };
                        let event_line = EphemeralAcceptedIpcLine {
                            ok: true,
                            event: "incoming",
                            conn_id: Some(hex::encode(notif.conn_id)),
                            peer_id: notif.remote_peer.peer_id.to_hex(),
                            handle: notif.remote_peer.handle,
                            device_name: notif.remote_peer.device_name,
                            member_id: notif.remote_peer.member_id.map(hex::encode),
                            relayed: notif.remote_peer.relayed,
                            framing: None,
                        };
                        if write_json_line(&mut write_half, &event_line, IPC_CONNECT_TIMEOUT)
                            .await
                            .is_err()
                        {
                            break None;
                        }
                    }
                }
            };
            drop(listener_guard);
            if let Some(reason) = close_reason {
                let _ = write_json_line(
                    &mut write_half,
                    &DaemonIpcNotice::closed(reason),
                    Duration::from_secs(1),
                )
                .await;
                let _ = write_half.shutdown().await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_ephemeral_stream_accept(
    group_id_hex: String,
    listener_id_hex: String,
    conn_id_hex: String,
    accept_secret_hex: String,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
    server_cancel: CancellationToken,
    _permit: OwnedSemaphorePermit,
) {
    let daemon_cancel = inner.cancel.clone();
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    let parse_id16 = |raw: &str, label: &str| -> Result<[u8; 16], String> {
        let bytes = hex::decode(raw).map_err(|_| format!("invalid {label} hex"))?;
        bytes
            .try_into()
            .map_err(|_| format!("{label} must be 32 hex chars"))
    };
    let listener_id = match parse_id16(&listener_id_hex, "listener_id") {
        Ok(id) => id,
        Err(msg) => {
            send_coded_error_and_drain(&mut write_half, &mut reader, "bad_request", &msg).await;
            return;
        }
    };
    let conn_id = match parse_id16(&conn_id_hex, "conn_id") {
        Ok(id) => id,
        Err(msg) => {
            send_coded_error_and_drain(&mut write_half, &mut reader, "bad_request", &msg).await;
            return;
        }
    };
    let secret_bytes = match hex::decode(&accept_secret_hex)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
    {
        Some(arr) => zeroize::Zeroizing::new(arr),
        None => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                "accept_secret_hex must be 64 hex chars",
            )
            .await;
            return;
        }
    };

    let (inbound_router, pen_cancel) = {
        let pens = inner.active_pens.lock().await;
        let Some(running) = pens.get(&gid).filter(|r| !r.cancel.is_cancelled()) else {
            drop(pens);
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "unavailable",
                &format!("pen {} is not active in hogman daemon", gid.to_hex()),
            )
            .await;
            return;
        };
        (Arc::clone(&running.inbound_router), running.cancel.clone())
    };

    let accepted = match inbound_router.claim_ephemeral_accept(listener_id, conn_id, &secret_bytes)
    {
        Ok(acc) => acc,
        Err(msg) => {
            send_coded_error_and_drain(&mut write_half, &mut reader, "denied", msg).await;
            return;
        }
    };

    let framing = local_ipc_stream_framing();
    let ack_line = EphemeralAcceptedIpcLine {
        ok: true,
        event: "accepted",
        conn_id: Some(conn_id_hex),
        peer_id: accepted.remote_peer.peer_id.to_hex(),
        handle: accepted.remote_peer.handle.clone(),
        device_name: accepted.remote_peer.device_name.clone(),
        member_id: accepted.remote_peer.member_id.map(hex::encode),
        relayed: accepted.remote_peer.relayed,
        framing: Some(framing),
    };
    if let Err(err) = write_json_line(&mut write_half, &ack_line, IPC_CONNECT_TIMEOUT).await {
        debug!(%err, "failed writing ephemeral_stream_accept ok ack");
        accepted.abort_stream();
        return;
    }

    let splice_cancel = CancellationToken::new();
    let monitor_cancel = splice_cancel.clone();
    let mon_daemon = daemon_cancel.clone();
    let mon_server = server_cancel.clone();
    let mon_pen = pen_cancel.clone();
    let mon_eph = accepted.cancel.clone();
    let monitor_task = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = monitor_cancel.cancelled() => {}
            _ = mon_daemon.cancelled() => monitor_cancel.cancel(),
            _ = mon_server.cancelled() => monitor_cancel.cancel(),
            _ = mon_pen.cancelled() => monitor_cancel.cancel(),
            _ = mon_eph.cancelled() => monitor_cancel.cancel(),
        }
    });

    let raw_read = reader.into_inner();
    let _window_adjuster = accepted.window_adjuster;
    let _active_guard = accepted._active_guard;
    let conn = accepted.conn;

    #[cfg(unix)]
    splice_quic_and_stream(
        accepted.send,
        accepted.recv,
        raw_read,
        write_half,
        Vec::new(),
        splice_cancel,
    )
    .await;
    #[cfg(windows)]
    splice_quic_and_framed_pipe(
        accepted.send,
        accepted.recv,
        raw_read,
        write_half,
        splice_cancel,
    )
    .await;
    monitor_task.abort();
    conn.close(0, b"ephemeral stream ended");
}

#[allow(clippy::too_many_arguments)]
async fn handle_ephemeral_stream_dial(
    group_id_hex: String,
    target_peer_hex: String,
    token_hex: String,
    allow_relay: bool,
    timeout_secs: Option<u64>,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
    server_cancel: CancellationToken,
    _permit: OwnedSemaphorePermit,
) {
    let daemon_cancel = inner.cancel.clone();
    let token_hex = zeroize::Zeroizing::new(token_hex);
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    let target_peer = match Ed25519PublicKey::from_hex(&target_peer_hex).and_then(|k| {
        k.validate()?;
        Ok(k)
    }) {
        Ok(k) => k,
        Err(err) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                &format!("invalid target_peer_hex: {err}"),
            )
            .await;
            return;
        }
    };
    let token = match EphemeralStreamToken::from_hex(&token_hex) {
        Ok(t) => t,
        Err(err) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                &format!("invalid token_hex: {err}"),
            )
            .await;
            return;
        }
    };
    drop(token_hex);

    let default_timeout = if allow_relay { 10 } else { 5 };
    let timeout = Duration::from_secs(timeout_secs.unwrap_or(default_timeout).clamp(1, 60));

    let dial_cancel = server_cancel.child_token();
    let opened = match inner
        .dial_ephemeral_stream(gid, target_peer, token, allow_relay, timeout, dial_cancel)
        .await
    {
        Ok(o) => o,
        Err(err) => {
            send_coded_error_and_drain(&mut write_half, &mut reader, err.code(), &err.to_string())
                .await;
            return;
        }
    };

    let framing = local_ipc_stream_framing();
    let ack = EphemeralDialOkIpcLine {
        ok: true,
        group_id: opened.group_id.to_hex(),
        peer_id: opened.peer_id.to_hex(),
        relayed: opened.relayed,
        framing,
    };
    if let Err(err) = write_json_line(&mut write_half, &ack, IPC_CONNECT_TIMEOUT).await {
        debug!(%err, "failed writing ephemeral_stream_dial ok response");
        return;
    }

    let splice_cancel = CancellationToken::new();
    let monitor_cancel = splice_cancel.clone();
    let mon_daemon = daemon_cancel.clone();
    let mon_server = server_cancel.clone();
    let mon_rev = opened.cancel.clone();
    let mon_direct = opened.direct_loss_cancel.clone();
    let monitor_task = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = monitor_cancel.cancelled() => {}
            _ = mon_daemon.cancelled() => monitor_cancel.cancel(),
            _ = mon_server.cancelled() => monitor_cancel.cancel(),
            _ = mon_rev.cancelled() => monitor_cancel.cancel(),
            _ = mon_direct.cancelled() => monitor_cancel.cancel(),
        }
    });

    let raw_read = reader.into_inner();
    let _conn_guard = opened._conn_guard;

    #[cfg(unix)]
    splice_quic_and_stream(
        opened.send,
        opened.recv,
        raw_read,
        write_half,
        Vec::new(),
        splice_cancel,
    )
    .await;
    #[cfg(windows)]
    splice_quic_and_framed_pipe(
        opened.send,
        opened.recv,
        raw_read,
        write_half,
        splice_cancel,
    )
    .await;
    monitor_task.abort();
}

#[allow(clippy::too_many_arguments)]
async fn handle_app_msg_send(
    group_id_hex: String,
    recipient_peer_id_hex: String,
    app: String,
    content_type: Option<String>,
    payload_b64: String,
    mut reader: BufReader<IpcReadHalf>,
    mut write_half: IpcWriteHalf,
    inner: Arc<DaemonInner>,
    _permit: OwnedSemaphorePermit,
) {
    let gid = match GroupId::from_hex(&group_id_hex) {
        Ok(g) => g,
        Err(err) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                &format!("invalid group_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    let recipient_pk = match Ed25519PublicKey::from_hex(&recipient_peer_id_hex).and_then(|k| {
        k.validate()?;
        Ok(k)
    }) {
        Ok(k) => k,
        Err(err) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                &format!("invalid recipient_peer_id_hex: {err}"),
            )
            .await;
            return;
        }
    };
    if let Err(err) = validate_agent_result_app(&app) {
        send_coded_error_and_drain(
            &mut write_half,
            &mut reader,
            "bad_request",
            &format!("invalid app namespace: {err}"),
        )
        .await;
        return;
    }
    let content_type = content_type.unwrap_or_else(|| DEFAULT_APP_MSG_CONTENT_TYPE.to_owned());
    if let Err(err) = validate_agent_result_content_type(&content_type) {
        send_coded_error_and_drain(
            &mut write_half,
            &mut reader,
            "bad_request",
            &format!("invalid content_type: {err}"),
        )
        .await;
        return;
    }
    let payload = match data_encoding::BASE64.decode(payload_b64.as_bytes()) {
        Ok(bytes) => bytes,
        Err(err) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                &format!("invalid payload_b64: {err}"),
            )
            .await;
            return;
        }
    };
    let env = match AgentResultEnvelope::new(&app, &content_type, payload.clone()) {
        Ok(e) => e,
        Err(err) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                &err.to_string(),
            )
            .await;
            return;
        }
    };
    match env.to_canonical_cbor() {
        Ok(encoded) if encoded.len() <= MAX_AGENT_RESULT_BYTES => {}
        Ok(_) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                &format!("app message CBOR exceeds maximum {MAX_AGENT_RESULT_BYTES} bytes"),
            )
            .await;
            return;
        }
        Err(err) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "bad_request",
                &err.to_string(),
            )
            .await;
            return;
        }
    }

    let sender = DaemonApiPoboxSender::new(
        inner.config.state_dir.clone(),
        Arc::clone(&inner.store_lock),
        Arc::clone(&inner.authority_cache),
        inner.config.allow_insecure_http,
    );
    match sender
        .send_agent_result(gid, recipient_pk, app, content_type, payload)
        .await
    {
        Ok(outcome) => {
            if outcome.accepted_msg_ids.is_empty() || outcome.accepted_devices.is_empty() {
                let reason = outcome
                    .rejected
                    .first()
                    .map(|r| format!("recipient rejected message: {}", r.reason))
                    .unwrap_or_else(|| "registry did not accept app message delivery".to_owned());
                send_coded_error_and_drain(&mut write_half, &mut reader, "unavailable", &reason)
                    .await;
                return;
            }
            let resp = AppMsgSendOkIpcLine {
                ok: true,
                msg_id: hex::encode(outcome.accepted_msg_ids[0]),
                sent_count: outcome.accepted_devices.len(),
            };
            let _ = write_json_line(&mut write_half, &resp, IPC_CONNECT_TIMEOUT).await;
            let _ = write_half.shutdown().await;
        }
        Err(err) => {
            send_coded_error_and_drain(
                &mut write_half,
                &mut reader,
                "unavailable",
                &err.to_string(),
            )
            .await;
        }
    }
}

async fn read_ipc_notice(
    reader: &mut BufReader<IpcReadHalf>,
) -> Option<DaemonIpcNotice> {
    let mut line = Vec::new();
    let mut total_bytes: usize = 0;

    loop {
        let avail = match reader.fill_buf().await {
            Ok(buf) if !buf.is_empty() => buf,
            _ => return None,
        };
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk_with_nl = pos + 1;
            if total_bytes.saturating_add(chunk_with_nl) > MAX_IPC_RESPONSE_BYTES {
                return None;
            }
            line.extend_from_slice(&avail[..pos]);
            reader.consume(chunk_with_nl);
            if line.ends_with(b"\r") {
                line.pop();
            }
            return serde_json::from_slice::<DaemonIpcNotice>(&line).ok();
        }
        let avail_len = avail.len();
        if total_bytes.saturating_add(avail_len) > MAX_IPC_RESPONSE_BYTES {
            return None;
        }
        line.extend_from_slice(avail);
        total_bytes += avail_len;
        reader.consume(avail_len);
    }
}

async fn read_ipc_close_notice(
    reader: &mut BufReader<IpcReadHalf>,
) -> Option<String> {
    loop {
        let notice = read_ipc_notice(reader).await?;
        if notice.event == "closed" {
            return Some(notice.reason);
        }
    }
}

async fn send_ipc_request_and_read_response(
    socket_path: &Path,
    request: &DaemonIpcRequest,
) -> Result<(DaemonIpcResponse, BufReader<IpcReadHalf>, IpcWriteHalf), DaemonIpcError> {
    #[cfg(unix)]
    let stream = {
        let expected_uid = verify_unix_socket_ownership(socket_path)
            .map_err(|err| DaemonIpcError::LocalIpc(err.to_string()))?;
        let raw = tokio::time::timeout(
            IPC_CONNECT_TIMEOUT,
            tokio::net::UnixStream::connect(socket_path),
        )
        .await
        .map_err(|_| DaemonIpcError::LocalIpc("timed out connecting to daemon IPC socket".to_owned()))?
        .map_err(|err| DaemonIpcError::LocalIpc(err.to_string()))?;

        let peer = raw
            .peer_cred()
            .map_err(|err| DaemonIpcError::LocalIpc(err.to_string()))?;
        if peer.uid() != expected_uid {
            return Err(DaemonIpcError::LocalIpc(format!(
                "daemon IPC socket peer uid {} does not match current uid {expected_uid}",
                peer.uid()
            )));
        }
        IpcStream::Unix(raw)
    };
    #[cfg(windows)]
    let stream = {
        let pipe_name = socket_path.to_str().ok_or_else(|| {
            DaemonIpcError::LocalIpc("Windows daemon IPC pipe path is not valid UTF-8".to_owned())
        })?;
        let client =
            hogman_win_proc::AuthenticatedNamedPipeClient::connect(pipe_name, IPC_CONNECT_TIMEOUT)
                .await
                .map_err(|err| DaemonIpcError::LocalIpc(err.to_string()))?;
        IpcStream::WindowsClient(client)
    };

    let mut payload =
        serde_json::to_vec(request).map_err(|err| DaemonIpcError::LocalIpc(err.to_string()))?;
    payload.push(b'\n');
    if payload.len() > MAX_IPC_REQUEST_BYTES {
        return Err(DaemonIpcError::LocalIpc(format!(
            "daemon IPC request size {} exceeds maximum ({MAX_IPC_REQUEST_BYTES} bytes)",
            payload.len()
        )));
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::with_capacity(MAX_IPC_RESPONSE_BYTES + 64, read_half);

    tokio::time::timeout(IPC_CONNECT_TIMEOUT, async {
        write_half.write_all(&payload).await?;
        write_half.flush().await
    })
    .await
    .map_err(|_| DaemonIpcError::LocalIpc("timed out writing daemon IPC request".to_owned()))?
    .map_err(|err| DaemonIpcError::LocalIpc(err.to_string()))?;

    let resp_bytes = read_bounded_line(
        &mut reader,
        MAX_IPC_RESPONSE_BYTES,
        IPC_RESPONSE_READ_TIMEOUT,
    )
    .await
    .map_err(|err| {
        DaemonIpcError::LocalIpc(format!("failed reading daemon IPC response: {err}"))
    })?;

    let resp: DaemonIpcResponse = serde_json::from_slice(&resp_bytes)
        .map_err(|err| DaemonIpcError::LocalIpc(format!("invalid daemon IPC response JSON: {err}")))?;

    if !resp.ok {
        return Err(DaemonIpcError::DaemonRejected(
            resp.error
                .unwrap_or_else(|| "daemon rejected IPC request".to_owned()),
        ));
    }

    Ok((resp, reader, write_half))
}

/// Live client-side tether returned by [`connect_stream_listen_via_daemon_ipc`].
///
/// Dropping this handle closes `ipc.sock`, causing `hogman daemon` to immediately unregister
/// the `ALPN_STREAM` service, cancel active streams, and reconcile embedded hosting.
pub struct DaemonStreamListenSession {
    reader: BufReader<IpcReadHalf>,
    _write_half: IpcWriteHalf,
}

impl fmt::Debug for DaemonStreamListenSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonStreamListenSession")
            .finish_non_exhaustive()
    }
}

impl DaemonStreamListenSession {
    /// Reads the next daemon notice (`"request_log"` or `"closed"`) on the listener tether.
    pub async fn next_notice(&mut self) -> Option<DaemonIpcNotice> {
        read_ipc_notice(&mut self.reader).await
    }

    pub async fn wait_closed(&mut self) -> Option<String> {
        read_ipc_close_notice(&mut self.reader).await
    }
}

/// Connects to `hogman daemon`'s owner-only `ipc.sock` with a `stream_listen` request.
pub async fn connect_stream_listen_via_daemon_ipc(
    socket_path: &Path,
    request: &DaemonIpcRequest,
) -> Result<DaemonStreamListenSession, DaemonIpcError> {
    if !matches!(request, DaemonIpcRequest::StreamListen { .. }) {
        return Err(DaemonIpcError::LocalIpc(
            "expected DaemonIpcRequest::StreamListen".to_owned(),
        ));
    }
    let (_resp, reader, write_half) =
        send_ipc_request_and_read_response(socket_path, request).await?;
    Ok(DaemonStreamListenSession {
        reader,
        _write_half: write_half,
    })
}

/// Queries active registered `ALPN_STREAM` services from `hogman daemon` over `ipc.sock`.
pub async fn list_stream_services_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: Option<String>,
) -> Result<Vec<StreamServiceListEntry>, DaemonIpcError> {
    let req = DaemonIpcRequest::StreamList { group_id_hex };
    let (resp, _reader, _write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(resp.services.unwrap_or_default())
}

/// Queries persistent and live daemon-proxied ephemeral connects over `ipc.sock`.
pub async fn list_connects_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: Option<String>,
) -> Result<Vec<ConnectListEntry>, DaemonIpcError> {
    let req = DaemonIpcRequest::ListConnects { group_id_hex };
    let (resp, _reader, _write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(resp.connects.unwrap_or_default())
}

/// Requests `hogman daemon` to immediately reconcile `<state_dir>/pens/<gid>/streams.json`.
pub async fn reload_streams_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: String,
) -> Result<(), DaemonIpcError> {
    let req = DaemonIpcRequest::ReloadStreams { group_id_hex };
    let (_resp, _reader, _write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(())
}

/// Requests `hogman daemon` to immediately reconcile `<state_dir>/pens/<gid>/connects.json`.
pub async fn reload_connects_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: String,
) -> Result<(), DaemonIpcError> {
    let req = DaemonIpcRequest::ReloadConnects { group_id_hex };
    let (_resp, _reader, _write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(())
}

/// Validates a candidate pen configuration (`shares`, `streams`, `connects`) read-only against the
/// running `hogman daemon`'s live `DialGuard`, ephemeral listeners/connects, and
/// `TargetValidationPolicy` BEFORE publishing `SignedHostShares` (`@swinherd` `#6204` #2).
pub async fn validate_pen_config_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: String,
    shares: Vec<LocalShareSpec>,
    streams: Vec<LocalStreamSpec>,
    connects: Vec<LocalConnectSpec>,
) -> Result<(), DaemonIpcError> {
    let req = DaemonIpcRequest::ValidatePenConfig {
        group_id_hex,
        shares,
        streams,
        connects,
    };
    let (_resp, _reader, _write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(())
}

/// Requests `hogman daemon` to validate and atomically reconcile `<state_dir>/pens/<gid>/`
/// (`dials -> shares -> streams`) and refresh `LivePenRouteTable` + `NativeHostSnapshot`.
pub async fn reload_pen_config_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: String,
) -> Result<(), DaemonIpcError> {
    let req = DaemonIpcRequest::ReloadPenConfig { group_id_hex };
    let (_resp, _reader, _write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(())
}

/// Live raw stdio `ALPN_STREAM` session over `ipc.sock` returned by
/// [`connect_stream_dial_stdio_via_daemon_ipc`].
///
/// Captures any remote bytes already buffered inside `BufReader` behind `{"ok":true,...}\n`
/// so immediate remote banners (such as `SSH-2.0-...`) are NEVER lost!
pub struct DaemonStreamStdioSession {
    relayed: bool,
    buffered_prefix: Vec<u8>,
    read_half: IpcReadHalf,
    write_half: IpcWriteHalf,
}

impl fmt::Debug for DaemonStreamStdioSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonStreamStdioSession")
            .field("relayed", &self.relayed)
            .field("buffered_prefix_len", &self.buffered_prefix.len())
            .finish_non_exhaustive()
    }
}

impl DaemonStreamStdioSession {
    pub const fn relayed(&self) -> bool {
        self.relayed
    }

    pub fn buffered_prefix(&self) -> &[u8] {
        &self.buffered_prefix
    }

    /// Drains any buffered remote banner prefix to `stdout` first, then splices `stdin`/`stdout`
    /// with the upgraded local IPC stream until EOF or `cancel`.
    pub async fn splice<R, W>(
        self,
        stdin: R,
        stdout: W,
        cancel: CancellationToken,
    ) -> anyhow::Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        #[cfg(unix)]
        {
            splice_unix_and_stdio(
                self.read_half,
                self.write_half,
                self.buffered_prefix,
                stdin,
                stdout,
                cancel,
            )
            .await
        }
        #[cfg(windows)]
        {
            splice_framed_pipe_and_stdio(
                self.read_half,
                self.write_half,
                self.buffered_prefix,
                stdin,
                stdout,
                cancel,
            )
            .await
        }
    }
}

/// Connects to `hogman daemon`'s owner-only `ipc.sock` with a stdio `stream_dial` request
/// (`bind_tcp == None && bind_unix == None`), returning a [`DaemonStreamStdioSession`] with
/// any immediate post-ack remote bytes preserved in `buffered_prefix`.
pub async fn connect_stream_dial_stdio_via_daemon_ipc(
    socket_path: &Path,
    request: &DaemonIpcRequest,
) -> Result<DaemonStreamStdioSession, DaemonIpcError> {
    let DaemonIpcRequest::StreamDial {
        bind_tcp,
        bind_unix,
        ..
    } = request
    else {
        return Err(DaemonIpcError::LocalIpc(
            "expected DaemonIpcRequest::StreamDial".to_owned(),
        ));
    };
    if bind_tcp.is_some() || bind_unix.is_some() {
        return Err(DaemonIpcError::LocalIpc(
            "connect_stream_dial_stdio_via_daemon_ipc requires bind_tcp=None and bind_unix=None"
                .to_owned(),
        ));
    }
    let (resp, reader, write_half) =
        send_ipc_request_and_read_response(socket_path, request).await?;
    // CRITICAL: Capture any bytes already read into BufReader behind `{"ok":true,...}\n`
    // BEFORE calling `reader.into_inner()` so immediate server banners are NEVER lost!
    let buffered_prefix = reader.buffer().to_vec();
    let read_half = reader.into_inner();
    Ok(DaemonStreamStdioSession {
        relayed: resp.relayed.unwrap_or(false),
        buffered_prefix,
        read_half,
        write_half,
    })
}

/// Live `--bind` (loopback TCP, UDP, TCP+UDP, or Unix socket) `ALPN_STREAM` session tether over `ipc.sock`.
pub struct DaemonStreamBindSession {
    local_tcp_addr: Option<SocketAddr>,
    local_udp_addr: Option<SocketAddr>,
    local_unix_path: Option<PathBuf>,
    relayed: bool,
    reader: BufReader<IpcReadHalf>,
    _write_half: IpcWriteHalf,
}

impl fmt::Debug for DaemonStreamBindSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonStreamBindSession")
            .field("local_tcp_addr", &self.local_tcp_addr)
            .field("local_udp_addr", &self.local_udp_addr)
            .field("local_unix_path", &self.local_unix_path)
            .field("relayed", &self.relayed)
            .finish_non_exhaustive()
    }
}

impl DaemonStreamBindSession {
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.local_tcp_addr
    }

    pub fn local_udp_addr(&self) -> Option<SocketAddr> {
        self.local_udp_addr
    }

    pub fn local_unix_path(&self) -> Option<&Path> {
        self.local_unix_path.as_deref()
    }

    pub const fn relayed(&self) -> bool {
        self.relayed
    }

    pub async fn wait_closed(&mut self) -> Option<String> {
        read_ipc_close_notice(&mut self.reader).await
    }
}

/// Connects to `hogman daemon`'s owner-only `ipc.sock` with a `--bind` `stream_dial` request.
pub async fn connect_stream_dial_bind_via_daemon_ipc(
    socket_path: &Path,
    request: &DaemonIpcRequest,
) -> Result<DaemonStreamBindSession, DaemonIpcError> {
    let DaemonIpcRequest::StreamDial {
        proto,
        bind_tcp,
        bind_unix,
        ..
    } = request
    else {
        return Err(DaemonIpcError::LocalIpc(
            "expected DaemonIpcRequest::StreamDial".to_owned(),
        ));
    };
    if bind_tcp.is_none() && bind_unix.is_none() {
        return Err(DaemonIpcError::LocalIpc(
            "connect_stream_dial_bind_via_daemon_ipc requires bind_tcp or bind_unix".to_owned(),
        ));
    }
    let (resp, reader, write_half) =
        send_ipc_request_and_read_response(socket_path, request).await?;

    if let Some(tcp) = resp.local_tcp_addr
        && !tcp.ip().is_loopback()
    {
        return Err(DaemonIpcError::LocalIpc(format!(
            "daemon returned non-loopback TCP stream bind address {tcp}"
        )));
    }
    if let Some(udp) = resp.local_udp_addr
        && !udp.ip().is_loopback()
    {
        return Err(DaemonIpcError::LocalIpc(format!(
            "daemon returned non-loopback UDP stream bind address {udp}"
        )));
    }
    if bind_tcp.is_some() {
        if proto.allows_tcp() && resp.local_tcp_addr.is_none() {
            return Err(DaemonIpcError::LocalIpc(
                "daemon IPC response missing local_tcp_addr for TCP stream forwarder".to_owned(),
            ));
        }
        if proto.allows_udp() && resp.local_udp_addr.is_none() {
            return Err(DaemonIpcError::LocalIpc(
                "daemon IPC response missing local_udp_addr for UDP stream forwarder".to_owned(),
            ));
        }
    }
    if bind_unix.is_some() && resp.local_unix_path.is_none() {
        return Err(DaemonIpcError::LocalIpc(
            "daemon IPC response missing local_unix_path for Unix stream forwarder".to_owned(),
        ));
    }

    Ok(DaemonStreamBindSession {
        local_tcp_addr: resp.local_tcp_addr,
        local_udp_addr: resp.local_udp_addr,
        local_unix_path: resp.local_unix_path,
        relayed: resp.relayed.unwrap_or(false),
        reader,
        _write_half: write_half,
    })
}

/// Live client-side NDJSON stream subscribed to `hogman daemon`'s in-memory event bus over
/// `<state_dir>/ipc.sock` (`op = "events"`).
pub struct DaemonEventsIpcStream {
    reader: BufReader<IpcReadHalf>,
    _write_half: IpcWriteHalf,
}

impl fmt::Debug for DaemonEventsIpcStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonEventsIpcStream")
            .finish_non_exhaustive()
    }
}

impl DaemonEventsIpcStream {
    /// Reads the next compact NDJSON [`DaemonEvent`] frame from `ipc.sock`.
    ///
    /// Returns `Ok(None)` on clean EOF (daemon shutdown, slow-reader lag disconnect, or
    /// single-pen stream completion after `PenRevoked`), and fails closed if any frame exceeds
    /// [`MAX_IPC_EVENT_BYTES`] or contains invalid JSON.
    pub async fn next_event(&mut self) -> anyhow::Result<Option<DaemonEvent>> {
        let mut line = Vec::new();
        let mut total_bytes: usize = 0;

        loop {
            let avail = self.reader.fill_buf().await?;
            if avail.is_empty() {
                if total_bytes == 0 {
                    return Ok(None);
                }
                bail!("unexpected EOF mid-frame on daemon events IPC stream");
            }

            if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                let chunk_with_nl = pos + 1;
                if total_bytes.saturating_add(chunk_with_nl) > MAX_IPC_EVENT_BYTES {
                    self.reader.consume(chunk_with_nl);
                    bail!("daemon event IPC frame exceeded maximum {MAX_IPC_EVENT_BYTES} bytes");
                }
                line.extend_from_slice(&avail[..pos]);
                self.reader.consume(chunk_with_nl);
                if line.ends_with(b"\r") {
                    line.pop();
                }
                let ev: DaemonEvent = serde_json::from_slice(&line).map_err(|err| {
                    anyhow::anyhow!("invalid daemon event JSON from ipc.sock: {err}")
                })?;
                return Ok(Some(ev));
            }

            let avail_len = avail.len();
            if total_bytes.saturating_add(avail_len) > MAX_IPC_EVENT_BYTES {
                self.reader.consume(avail_len);
                bail!("daemon event IPC frame exceeded maximum {MAX_IPC_EVENT_BYTES} bytes");
            }
            line.extend_from_slice(avail);
            total_bytes += avail_len;
            self.reader.consume(avail_len);
        }
    }
}

/// Connects to `hogman daemon`'s owner-only `ipc.sock` with an `events` subscription request
/// partitioned by [`EventsConsumer`] (used by host-only `hogman inbox --watch` and
/// `hogman events` without touching `daemon.lock` or requiring `api.sock`).
pub async fn subscribe_events_via_daemon_ipc(
    ipc_socket_path: &Path,
    group_id_hex: Option<String>,
    consumer: EventsConsumer,
) -> Result<DaemonEventsIpcStream, DaemonIpcError> {
    let req = DaemonIpcRequest::Events {
        group_id_hex,
        pen_slug: None,
        consumer,
    };
    let (_resp, reader, write_half) =
        send_ipc_request_and_read_response(ipc_socket_path, &req).await?;
    Ok(DaemonEventsIpcStream {
        reader,
        _write_half: write_half,
    })
}

/// Live streaming handle for `send_start`, `receive_listen`, and `receive_accept` over `ipc.sock`.
pub struct DaemonTransferIpcStream {
    reader: BufReader<IpcReadHalf>,
    _write_half: IpcWriteHalf,
}

impl fmt::Debug for DaemonTransferIpcStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonTransferIpcStream")
            .finish_non_exhaustive()
    }
}

impl DaemonTransferIpcStream {
    /// Reads the next streamed [`TransferIpcStreamEvent`], returning `Ok(None)` on clean EOF.
    pub async fn next_event(&mut self) -> anyhow::Result<Option<TransferIpcStreamEvent>> {
        let mut line = Vec::new();
        let mut total_bytes: usize = 0;

        loop {
            let avail = self.reader.fill_buf().await?;
            if avail.is_empty() {
                if !line.is_empty() {
                    bail!("daemon transfer IPC stream closed mid-frame");
                }
                return Ok(None);
            }
            if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                let chunk_with_nl = pos + 1;
                if total_bytes.saturating_add(chunk_with_nl) > MAX_IPC_RESPONSE_BYTES {
                    self.reader.consume(chunk_with_nl);
                    bail!("daemon transfer IPC frame exceeded {MAX_IPC_RESPONSE_BYTES} bytes");
                }
                line.extend_from_slice(&avail[..pos]);
                self.reader.consume(chunk_with_nl);
                if line.ends_with(b"\r") {
                    line.pop();
                }
                let ev: TransferIpcStreamEvent = serde_json::from_slice(&line).map_err(|err| {
                    anyhow::anyhow!("invalid transfer IPC event JSON from ipc.sock: {err}")
                })?;
                return Ok(Some(ev));
            }
            let avail_len = avail.len();
            if total_bytes.saturating_add(avail_len) > MAX_IPC_RESPONSE_BYTES {
                self.reader.consume(avail_len);
                bail!("daemon transfer IPC frame exceeded {MAX_IPC_RESPONSE_BYTES} bytes");
            }
            line.extend_from_slice(avail);
            total_bytes += avail_len;
            self.reader.consume(avail_len);
        }
    }
}

/// Starts an outbound direct-only P2P file/folder transfer over host-only `ipc.sock`.
pub async fn start_send_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: String,
    peer_pubkey_hex: String,
    direct_addrs: Vec<SocketAddr>,
    path: PathBuf,
    timeout_secs: Option<u64>,
) -> Result<DaemonTransferIpcStream, DaemonIpcError> {
    let req = DaemonIpcRequest::SendStart {
        group_id_hex,
        peer_pubkey_hex,
        direct_addrs,
        path,
        timeout_secs,
    };
    let (_resp, reader, write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(DaemonTransferIpcStream {
        reader,
        _write_half: write_half,
    })
}

/// Opens a foreground ephemeral `ALPN_SEND` listener over host-only `ipc.sock`
/// (dropping the returned stream immediately drops the ephemeral `ALPN_SEND` registration).
pub async fn receive_listen_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: Option<String>,
) -> Result<DaemonTransferIpcStream, DaemonIpcError> {
    let req = DaemonIpcRequest::ReceiveListen { group_id_hex };
    let (_resp, reader, write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(DaemonTransferIpcStream {
        reader,
        _write_half: write_half,
    })
}

/// Lists pending incoming transfer offers and resumable `.hogman-part-*` partials.
pub async fn receive_list_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: Option<String>,
    dest_dir: Option<PathBuf>,
) -> Result<(Vec<PendingOfferSummary>, Vec<ResumablePartialSummary>), DaemonIpcError> {
    let req = DaemonIpcRequest::ReceiveList {
        group_id_hex,
        dest_dir,
    };
    let (resp, _reader, _write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok((
        resp.offers.unwrap_or_default(),
        resp.partials.unwrap_or_default(),
    ))
}

/// Accepts a pending incoming transfer offer and streams progress & final saved path back.
pub async fn receive_accept_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: String,
    transfer_id_hex: String,
    dest_dir: PathBuf,
) -> Result<DaemonTransferIpcStream, DaemonIpcError> {
    let req = DaemonIpcRequest::ReceiveAccept {
        group_id_hex,
        transfer_id_hex,
        dest_dir,
    };
    let (_resp, reader, write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(DaemonTransferIpcStream {
        reader,
        _write_half: write_half,
    })
}

/// Declines a pending incoming transfer offer.
pub async fn receive_decline_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: String,
    transfer_id_hex: String,
) -> Result<String, DaemonIpcError> {
    let req = DaemonIpcRequest::ReceiveDecline {
        group_id_hex,
        transfer_id_hex,
    };
    let (resp, _reader, _write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(resp.transfer_id.unwrap_or_default())
}

/// Enables or disables persistent background `ALPN_SEND` receiving for a pen.
pub async fn receive_set_enabled_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: String,
    enabled: bool,
) -> Result<bool, DaemonIpcError> {
    let req = DaemonIpcRequest::ReceiveSetEnabled {
        group_id_hex,
        enabled,
    };
    let (resp, _reader, _write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(resp.enabled.unwrap_or(enabled))
}

/// Cleans `.hogman-part-*` partial directories via `hogman daemon`.
pub async fn receive_clean_via_daemon_ipc(
    socket_path: &Path,
    group_id_hex: Option<String>,
    dest_dir: Option<PathBuf>,
) -> Result<usize, DaemonIpcError> {
    let req = DaemonIpcRequest::ReceiveClean {
        group_id_hex,
        dest_dir,
    };
    let (resp, _reader, _write_half) =
        send_ipc_request_and_read_response(socket_path, &req).await?;
    Ok(resp.cleaned_count.unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::Ed25519SecretKey;

    fn sample_stream_dial_request() -> DaemonIpcRequest {
        let host_pk = Ed25519SecretKey::generate().unwrap().public_key();
        DaemonIpcRequest::StreamDial {
            group_id_hex: GroupId([0x42u8; 32]).to_hex(),
            service: "valheim".to_owned(),
            target_peer_hex: host_pk.to_hex(),
            proto: StreamProto::TcpUdp,
            bind_tcp: Some("127.0.0.1:0".parse().unwrap()),
            bind_unix: None,
            advisory_default_port: Some(25565),
            http_mode: false,
            allow_relay: false,
            auto_reconnect: true,
        }
    }

    #[test]
    fn tagged_ipc_schema_serializes_and_rejects_untagged_or_unknown_fields() {
        let req = sample_stream_dial_request();
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"op\":\"stream_dial\""));
        assert!(json.contains("\"proto\":\"tcp_udp\""));
        assert_eq!(
            serde_json::from_str::<DaemonIpcRequest>(&json).unwrap(),
            req
        );

        // Retired `game_connect` op and untagged JSON MUST fail closed (zero legacy shims).
        let retired = r#"{"op":"game_connect","group_id_hex":"00","share_fqdn":"a.b","host_pubkey_hex":"00","protocol":"tcp"}"#;
        assert!(serde_json::from_str::<DaemonIpcRequest>(retired).is_err());
        let untagged =
            r#"{"group_id_hex":"00","service":"ssh","target_peer_hex":"00"}"#;
        assert!(serde_json::from_str::<DaemonIpcRequest>(untagged).is_err());

        // Unknown fields rejected fail-closed.
        let extra = r#"{"op":"stream_dial","group_id_hex":"00","service":"ssh","target_peer_hex":"00","extra_field":1}"#;
        assert!(serde_json::from_str::<DaemonIpcRequest>(extra).is_err());

        // StreamDial must reject client-supplied `direct_addrs` (deny_unknown_fields).
        let with_direct = r#"{"op":"stream_dial","group_id_hex":"00","service":"ssh","target_peer_hex":"00","direct_addrs":["127.0.0.1:1234"]}"#;
        assert!(serde_json::from_str::<DaemonIpcRequest>(with_direct).is_err());

        // Events requires explicit `consumer` (`inbox_watch` | `events_cli`) and rejects unknown values.
        let ev_req = DaemonIpcRequest::Events {
            group_id_hex: None,
            pen_slug: None,
            consumer: EventsConsumer::EventsCli,
        };
        let ev_json = serde_json::to_string(&ev_req).unwrap();
        assert!(ev_json.contains("\"op\":\"events\""));
        assert!(ev_json.contains("\"consumer\":\"events_cli\""));
        assert_eq!(
            serde_json::from_str::<DaemonIpcRequest>(&ev_json).unwrap(),
            ev_req
        );
        assert!(
            serde_json::from_str::<DaemonIpcRequest>(r#"{"op":"events"}"#).is_err(),
            "missing consumer must fail closed"
        );
        assert!(
            serde_json::from_str::<DaemonIpcRequest>(
                r#"{"op":"events","consumer":"unknown_pool"}"#
            )
            .is_err(),
            "unknown consumer must fail closed"
        );
    }

    #[test]
    fn validate_stream_listen_and_dial_requests_fail_closed() {
        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        let gid = GroupId([0x42u8; 32]).to_hex();
        #[cfg(unix)]
        let abs_sock = PathBuf::from("/run/app.sock");
        #[cfg(not(unix))]
        let abs_sock = PathBuf::from(r"C:\run\app.sock");

        // StreamListen: explicit peers XOR allow_all, loopback XOR Unix, loopback-only,
        // sensitive-port + http_identity ban on allow_all, and UDP/TCP+UDP bans on UDS/relay/http_identity.
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "box-ssh".to_owned(),
                Some("127.0.0.1:22".parse().unwrap()),
                None,
                StreamProto::Tcp,
                false,
                vec![pk.to_hex()],
                true,
                false,
            )
            .is_ok()
        );
        // Empty allowed_peers with allow_all=false fails closed.
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "box-ssh".to_owned(),
                Some("127.0.0.1:22".parse().unwrap()),
                None,
                StreamProto::Tcp,
                false,
                Vec::new(),
                true,
                false,
            )
            .is_err()
        );
        // allow_all=true on sensitive port 22 fails closed unconditionally!
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "box-ssh".to_owned(),
                Some("127.0.0.1:22".parse().unwrap()),
                None,
                StreamProto::Tcp,
                true,
                Vec::new(),
                true,
                false,
            )
            .is_err()
        );
        // allow_all=true on non-sensitive port 18080 without http_identity succeeds.
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "app-tcp".to_owned(),
                Some("127.0.0.1:18080".parse().unwrap()),
                None,
                StreamProto::Tcp,
                true,
                Vec::new(),
                true,
                false,
            )
            .is_ok()
        );
        // allow_all=true with http_identity=true fails closed unconditionally!
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "id-api".to_owned(),
                Some("127.0.0.1:18080".parse().unwrap()),
                None,
                StreamProto::Tcp,
                true,
                Vec::new(),
                true,
                true,
            )
            .is_err()
        );
        // Non-loopback target rejected.
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "box-ssh".to_owned(),
                Some("192.168.1.2:22".parse().unwrap()),
                None,
                StreamProto::Tcp,
                false,
                vec![pk.to_hex()],
                true,
                false,
            )
            .is_err()
        );
        // Both loopback and Unix rejected.
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "box-ssh".to_owned(),
                Some("127.0.0.1:22".parse().unwrap()),
                Some(abs_sock.clone()),
                StreamProto::Tcp,
                false,
                vec![pk.to_hex()],
                true,
                false,
            )
            .is_err()
        );
        // Relative Unix path rejected.
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "box-ssh".to_owned(),
                None,
                Some(PathBuf::from("relative.sock")),
                StreamProto::Tcp,
                false,
                vec![pk.to_hex()],
                true,
                false,
            )
            .is_err()
        );
        // Explicit peer list with http_identity=true on loopback TCP succeeds.
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "id-api".to_owned(),
                Some("127.0.0.1:18080".parse().unwrap()),
                None,
                StreamProto::Tcp,
                false,
                vec![pk.to_hex()],
                false,
                true,
            )
            .is_ok()
        );
        // UDP/TCP+UDP: valid loopback + direct_only=true; rejects target_unix, direct_only=false, http_identity=true.
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "valheim".to_owned(),
                Some("127.0.0.1:2456".parse().unwrap()),
                None,
                StreamProto::Udp,
                true,
                Vec::new(),
                true,
                false,
            )
            .is_ok()
        );
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "valheim".to_owned(),
                None,
                Some(abs_sock.clone()),
                StreamProto::Udp,
                false,
                vec![pk.to_hex()],
                true,
                false,
            )
            .is_err()
        );
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "valheim".to_owned(),
                Some("127.0.0.1:2456".parse().unwrap()),
                None,
                StreamProto::TcpUdp,
                false,
                vec![pk.to_hex()],
                false,
                false,
            )
            .is_err()
        );
        assert!(
            validate_stream_listen_fields(
                gid.clone(),
                "valheim".to_owned(),
                Some("127.0.0.1:2456".parse().unwrap()),
                None,
                StreamProto::Udp,
                false,
                vec![pk.to_hex()],
                true,
                true,
            )
            .is_err()
        );

        // StreamDial: TCP stdio/TCP/UDS, plus UDP/TCP+UDP Direct-Only bans on stdio/UDS/http_mode/allow_relay.
        assert!(
            validate_stream_dial_fields(
                gid.clone(),
                "box-ssh".to_owned(),
                pk.to_hex(),
                StreamProto::Tcp,
                None,
                None,
                None,
                false,
                false,
                false,
            )
            .is_ok()
        );
        assert!(
            validate_stream_dial_fields(
                gid.clone(),
                "box-ssh".to_owned(),
                pk.to_hex(),
                StreamProto::Tcp,
                None,
                None,
                None,
                true,
                false,
                false,
            )
            .is_err()
        );
        assert!(
            validate_stream_dial_fields(
                gid.clone(),
                "box-ssh".to_owned(),
                pk.to_hex(),
                StreamProto::Tcp,
                None,
                Some(abs_sock.clone()),
                None,
                true,
                false,
                false,
            )
            .is_ok()
        );
        assert!(
            validate_stream_dial_fields(
                gid.clone(),
                "box-ssh".to_owned(),
                pk.to_hex(),
                StreamProto::Tcp,
                Some("192.168.1.9:0".parse().unwrap()),
                None,
                None,
                false,
                false,
                false,
            )
            .is_err()
        );
        assert!(
            validate_stream_dial_fields(
                gid.clone(),
                "box-ssh".to_owned(),
                pk.to_hex(),
                StreamProto::Tcp,
                Some("127.0.0.1:0".parse().unwrap()),
                Some(abs_sock.clone()),
                None,
                false,
                false,
                false,
            )
            .is_err()
        );
        assert!(
            validate_stream_dial_fields(
                gid.clone(),
                "valheim".to_owned(),
                pk.to_hex(),
                StreamProto::TcpUdp,
                Some("127.0.0.1:0".parse().unwrap()),
                None,
                Some(2456),
                false,
                false,
                true,
            )
            .is_ok()
        );
        for (bad_bind_tcp, bad_bind_unix, bad_http, bad_relay) in [
            (None, None, false, false),
            (None, Some(abs_sock), false, false),
            (Some("127.0.0.1:0".parse().unwrap()), None, true, false),
            (Some("127.0.0.1:0".parse().unwrap()), None, false, true),
        ] {
            assert!(
                validate_stream_dial_fields(
                    gid.clone(),
                    "valheim".to_owned(),
                    pk.to_hex(),
                    StreamProto::Udp,
                    bad_bind_tcp,
                    bad_bind_unix,
                    None,
                    bad_http,
                    bad_relay,
                    true,
                )
                .is_err(),
                "UDP StreamDial with unsupported option must fail closed"
            );
        }
    }

    #[tokio::test]
    async fn read_bounded_line_enforces_size_limit_and_preserves_immediate_banner_bytes() {
        let data = b"{\"ok\":true,\"relayed\":false}\nSSH-2.0-TestBanner\r\n";
        let mut reader = BufReader::new(&data[..]);
        let line = read_bounded_line(&mut reader, 256, Duration::from_secs(1))
            .await
            .expect("read line");
        assert_eq!(line, b"{\"ok\":true,\"relayed\":false}");
        assert_eq!(
            reader.buffer(),
            b"SSH-2.0-TestBanner\r\n",
            "immediate remote banner bytes MUST remain preserved in BufReader"
        );

        let oversized = vec![b'a'; MAX_IPC_REQUEST_BYTES + 1];
        let mut over_reader = BufReader::new(&oversized[..]);
        let err = read_bounded_line(
            &mut over_reader,
            MAX_IPC_REQUEST_BYTES,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ReadLineError::TooLarge));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bound_ipc_socket_refuses_symlink_target() {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let root = std::env::temp_dir().join(format!("hm-ipc-sock-sym-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&root).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let target = root.join("victim.txt");
        std::fs::write(&target, b"keep").unwrap();
        let sock_link = root.join("ipc.sock");
        std::os::unix::fs::symlink(&target, &sock_link).unwrap();

        let err = BoundIpcListener::bind(sock_link.clone())
            .err()
            .expect("symlink ipc.sock bind must fail closed");
        assert!(err.to_string().contains("symlink"));
        assert!(target.exists(), "symlink target must remain untouched");

        let client_err =
            connect_stream_dial_bind_via_daemon_ipc(&sock_link, &sample_stream_dial_request())
                .await
                .unwrap_err();
        assert!(client_err.to_string().contains("symlink"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn forbidden_ports_guard_refcounts_shared_tcp_udp_port_and_unregisters_on_panic() {
        use super::super::{DaemonConfig, DaemonRuntime};

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-fpg-{}", hex::encode(rnd)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir_all(&state_dir).unwrap();
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let daemon = DaemonRuntime::start(DaemonConfig::new(state_dir.clone()))
            .await
            .expect("start empty daemon");
        let inner = Arc::clone(&daemon.inner);
        let port: u16 = 45_678;
        assert!(!daemon.dial_guard().is_forbidden_loopback_port(port));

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

    #[tokio::test]
    async fn events_ipc_permit_pools_are_partitioned_between_events_cli_and_inbox_watch() {
        use super::super::{DaemonConfig, DaemonRuntime};

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-ipc-ev-part-{}", hex::encode(rnd)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir_all(&state_dir).unwrap();
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let ipc_sock = default_ipc_socket_path(&state_dir);
        let mut cfg = DaemonConfig::new(state_dir.clone());
        cfg.ipc_socket_path = Some(ipc_sock.clone());
        let daemon = DaemonRuntime::start(cfg).await.expect("start daemon");

        // 1. Fill all 16 `EventsCli` permits -> 17th `EventsCli` is rejected.
        let mut cli_subs = Vec::with_capacity(MAX_CONCURRENT_EVENTS_CLI_STREAMS);
        for _ in 0..MAX_CONCURRENT_EVENTS_CLI_STREAMS {
            cli_subs.push(
                subscribe_events_via_daemon_ipc(&ipc_sock, None, EventsConsumer::EventsCli)
                    .await
                    .expect("acquire events_cli permit"),
            );
        }
        let err_17th_cli =
            subscribe_events_via_daemon_ipc(&ipc_sock, None, EventsConsumer::EventsCli)
                .await
                .expect_err("17th EventsCli subscriber must be rejected");
        assert!(
            matches!(err_17th_cli, DaemonIpcError::DaemonRejected(ref m) if m.contains("events CLI")),
            "expected DaemonRejected for events CLI saturation, got: {err_17th_cli:?}"
        );

        // While all 16 `EventsCli` slots are saturated, `InboxWatch` STILL connects and receives
        // live events immediately!
        let mut watch_sub =
            subscribe_events_via_daemon_ipc(&ipc_sock, None, EventsConsumer::InboxWatch)
                .await
                .expect("InboxWatch must not be starved by saturated EventsCli pool");
        let ev1 = DaemonEvent::ShoutReceived {
            pen: "demo".to_owned(),
            group_id: "11".repeat(32),
            msg_id: "aa".repeat(16),
            sender_peer_id: "bb".repeat(32),
            received_at_unix: 1_750_000_000,
        };
        daemon.event_bus().publish(ev1.clone());
        let got1 = tokio::time::timeout(Duration::from_secs(2), watch_sub.next_event())
            .await
            .unwrap()
            .unwrap()
            .expect("InboxWatch must receive live event");
        assert_eq!(got1, ev1);

        // 2. Release `EventsCli` permits, fill all 16 `InboxWatch` permits -> 17th `InboxWatch`
        //    is rejected while `EventsCli` STILL connects and receives events immediately!
        drop(cli_subs);
        let mut watch_subs = Vec::with_capacity(MAX_CONCURRENT_INBOX_WATCH_STREAMS);
        watch_subs.push(watch_sub);
        for _ in 1..MAX_CONCURRENT_INBOX_WATCH_STREAMS {
            watch_subs.push(
                subscribe_events_via_daemon_ipc(&ipc_sock, None, EventsConsumer::InboxWatch)
                    .await
                    .expect("acquire inbox_watch permit"),
            );
        }
        let err_17th_watch =
            subscribe_events_via_daemon_ipc(&ipc_sock, None, EventsConsumer::InboxWatch)
                .await
                .expect_err("17th InboxWatch subscriber must be rejected");
        assert!(
            matches!(err_17th_watch, DaemonIpcError::DaemonRejected(ref m) if m.contains("inbox --watch")),
            "expected DaemonRejected for inbox --watch saturation, got: {err_17th_watch:?}"
        );

        let mut cli_sub =
            subscribe_events_via_daemon_ipc(&ipc_sock, None, EventsConsumer::EventsCli)
                .await
                .expect("EventsCli must not be starved by saturated InboxWatch pool");
        let ev2 = DaemonEvent::ShareUpdated {
            pen: "demo".to_owned(),
            group_id: "11".repeat(32),
            share_slug: "app".to_owned(),
            fqdn: "app--demo.p.hogpen.network".to_owned(),
        };
        daemon.event_bus().publish(ev2.clone());
        let got2 = tokio::time::timeout(Duration::from_secs(2), cli_sub.next_event())
            .await
            .unwrap()
            .unwrap()
            .expect("EventsCli must receive live event");
        assert_eq!(got2, ev2);

        drop(watch_subs);
        drop(cli_sub);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    struct SendIpcPairHarness {
        root: PathBuf,
        bob_state_dir: PathBuf,
        bob_dest_dir: PathBuf,
        alice_ipc: PathBuf,
        bob_ipc: PathBuf,
        group_id: GroupId,
        bob_pk: Ed25519PublicKey,
        bob_direct_addrs: Vec<SocketAddr>,
        alice_daemon: super::super::DaemonRuntime,
        bob_daemon: super::super::DaemonRuntime,
    }

    impl SendIpcPairHarness {
        async fn start(label: &str) -> Self {
            use std::net::Ipv4Addr;

            use hogman_dag::{
                AddDeviceOp, AuthorityState, DirectorySnapshot, EntryHash, GeneratedRecoveryBundle,
                GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg,
                UnsignedLogEntry, WrapAlg, compute_key_commit, derive_pen_transport_key,
                encrypt_directory, sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
            };
            use url::Url;

            use super::super::{DaemonConfig, DaemonRuntime};
            use crate::ops::{load_or_init_master_seed, store_pen_gmk};
            use crate::state::{PenClientRecord, open_hot_keychain};

            hogman_net::ensure_crypto_provider();
            let mut rnd = [0u8; 6];
            aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
                .unwrap();
            let root = std::env::temp_dir().join(format!("hm-isnd-{label}-{}", hex::encode(rnd)));
            let alice_state_dir = root.join("a");
            let bob_state_dir = root.join("b");
            let bob_dest_dir = root.join("dl");
            std::fs::create_dir_all(&bob_dest_dir).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::create_dir_all(&alice_state_dir).unwrap();
                std::fs::create_dir_all(&bob_state_dir).unwrap();
                std::fs::set_permissions(
                    &alice_state_dir,
                    std::fs::Permissions::from_mode(0o700),
                )
                .unwrap();
                std::fs::set_permissions(&bob_state_dir, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }

            let mut alice_store = ClientStore::open(alice_state_dir.clone()).unwrap();
            let alice_kc = open_hot_keychain(&alice_state_dir).unwrap();
            let alice_master = load_or_init_master_seed(&alice_kc).unwrap();

            let mut bob_store = ClientStore::open(bob_state_dir.clone()).unwrap();
            let bob_kc = open_hot_keychain(&bob_state_dir).unwrap();
            let bob_master = load_or_init_master_seed(&bob_kc).unwrap();

            let sk_owner = Ed25519SecretKey::generate().unwrap();
            let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
                &sk_owner.public_key(),
                WrapAlg::X25519MlKem768,
            )
            .unwrap();
            let alice_sk = derive_pen_transport_key(&alice_master, &group_id);
            let bob_sk = derive_pen_transport_key(&bob_master, &group_id);
            let alice_pk = alice_sk.public_key();
            let bob_pk = bob_sk.public_key();

            let alice_kem = HybridKemKeyPair::generate().unwrap();
            let alice_ek = alice_kem.public_key().unwrap();
            let bob_kem = HybridKemKeyPair::generate().unwrap();
            let bob_ek = bob_kem.public_key().unwrap();
            let gmk = Gmk::generate().unwrap();

            let mut dir = DirectorySnapshot {
                pen_name: "Send IPC Test".to_owned(),
                pen_slug: "sendipc".to_owned(),
                ..Default::default()
            };
            dir.members.insert(
                alice_pk,
                MemberProfile {
                    handle: "alice".to_owned(),
                    device_name: "laptop".to_owned(),
                    member_id: None,
                },
            );
            dir.members.insert(
                bob_pk,
                MemberProfile {
                    handle: "bob".to_owned(),
                    device_name: "desktop".to_owned(),
                    member_id: None,
                },
            );

            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let genesis = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: 1,
                prev_hash: EntryHash::ZERO,
                owner_epoch: 1,
                recovery_epoch: 1,
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::Genesis(Box::new(GenesisOp {
                    pk_owner: sk_owner.public_key(),
                    owner_key_alg: SigAlg::Ed25519,
                    pk_recovery: rec_bundle.pk_recovery,
                    recovery_key_alg: SigAlg::Ed25519,
                    ek_recovery: rec_bundle.ek_recovery.clone(),
                    enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                    initial_device_pubkey: alice_pk,
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: alice_ek.clone(),
                    initial_device_pop: sign_device_pop(&alice_sk, &group_id, &alice_ek).unwrap(),
                    initial_device_is_host: false,
                    initial_device_wrap: wrap_gmk(&gmk, &alice_ek, &group_id, 1, 1, &alice_pk)
                        .unwrap(),
                    recovery_wrap: wrap_gmk(
                        &gmk,
                        &rec_bundle.ek_recovery,
                        &group_id,
                        1,
                        1,
                        &rec_bundle.pk_recovery,
                    )
                    .unwrap(),
                    key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                    directory: encrypt_directory(
                        &gmk,
                        &group_id,
                        1,
                        1,
                        1,
                        &sk_owner.public_key(),
                        &dir,
                    )
                    .unwrap(),
                    min_sig_alg: SigAlg::Ed25519,
                    min_wrap_alg: WrapAlg::X25519MlKem768,
                    freshness_attestation: sign_genesis_freshness_attestation(
                        &rec_bundle.sk_recovery,
                        group_id,
                        now_unix - 60,
                    )
                    .unwrap(),
                    owner_ek_hash: None,
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            let mut state = AuthorityState::from_genesis(genesis).unwrap();

            let add_bob = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: bob_pk,
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: bob_ek.clone(),
                    device_pop: sign_device_pop(&bob_sk, &group_id, &bob_ek).unwrap(),
                    is_host: false,
                    device_wrap: wrap_gmk(
                        &gmk,
                        &bob_ek,
                        &group_id,
                        state.owner_epoch(),
                        state.gmk_epoch(),
                        &bob_pk,
                    )
                    .unwrap(),
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(add_bob, None).unwrap();

            let reg_url = Url::parse("http://127.0.0.1:1").unwrap();
            store_pen_gmk(&alice_kc, group_id, &gmk).unwrap();
            store_pen_gmk(&bob_kc, group_id, &gmk).unwrap();

            let make_rec = |dev_pk: Ed25519PublicKey| {
                PenClientRecord::new_active(
                    group_id,
                    state.genesis_hash(),
                    "sendipc".to_owned(),
                    "p.example".to_owned(),
                    dev_pk,
                    sk_owner.public_key(),
                    rec_bundle.pk_recovery,
                    state.owner_epoch(),
                    state.recovery_epoch(),
                    state.gmk_epoch(),
                    state.head_seq(),
                    state.head_hash(),
                    reg_url.clone(),
                    Vec::new(),
                    Some(dir.clone()),
                )
            };

            alice_store.upsert_pen(make_rec(alice_pk)).unwrap();
            alice_store.save_pen_authority_log(&state).unwrap();
            bob_store.upsert_pen(make_rec(bob_pk)).unwrap();
            bob_store.save_pen_authority_log(&state).unwrap();

            let alice_ipc = default_ipc_socket_path(&alice_state_dir);
            let bob_ipc = default_ipc_socket_path(&bob_state_dir);

            let make_cfg = |state_dir: PathBuf, ipc_sock: PathBuf| {
                let mut cfg = DaemonConfig::new(state_dir);
                cfg.ipc_socket_path = Some(ipc_sock);
                cfg.allow_insecure_http = true;
                cfg.allow_relay_disabled = true;
                cfg.sync_interval = Duration::from_secs(300);
                cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
                cfg
            };

            let alice_daemon = DaemonRuntime::start(make_cfg(
                alice_state_dir.clone(),
                alice_ipc.clone(),
            ))
            .await
            .expect("start alice daemon");
            let bob_daemon =
                DaemonRuntime::start(make_cfg(bob_state_dir.clone(), bob_ipc.clone()))
                    .await
                    .expect("start bob daemon");

            let bob_direct_addrs = {
                let pens = bob_daemon.inner.active_pens.lock().await;
                let running = pens.get(&group_id).expect("bob pen running");
                running.endpoint.local_addr().direct_addrs
            };
            assert!(
                !bob_direct_addrs.is_empty(),
                "bob daemon endpoint must bind a local direct address"
            );

            Self {
                root,
                bob_state_dir,
                bob_dest_dir,
                alice_ipc,
                bob_ipc,
                group_id,
                bob_pk,
                bob_direct_addrs,
                alice_daemon,
                bob_daemon,
            }
        }

        async fn shutdown(self) {
            self.alice_daemon.shutdown().await;
            self.bob_daemon.shutdown().await;
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    async fn drain_transfer_ipc_stream(
        stream: &mut DaemonTransferIpcStream,
    ) -> Vec<TransferIpcStreamEvent> {
        let mut events = Vec::new();
        while let Some(ev) = stream.next_event().await.expect("read transfer IPC event") {
            events.push(ev);
        }
        events
    }

    #[tokio::test]
    async fn ipc_send_start_fast_error_emits_terminal_failure_and_releases_permit() {
        let h = SendIpcPairHarness::start("sfast").await;
        let payload_path = h.root.join("note.txt");
        std::fs::write(&payload_path, b"hello default-off peer").unwrap();

        // 1. Bob has ALPN_SEND default-OFF: `run_outbound_send` drops `progress_tx` and returns
        //    `Err` immediately without emitting progress. `handle_send_start` MUST emit terminal
        //    `Failed` and close cleanly with EOF in < 1 s (no biased select! livelock or panic!).
        let events = tokio::time::timeout(Duration::from_secs(1), async {
            let mut stream = start_send_via_daemon_ipc(
                &h.alice_ipc,
                h.group_id.to_hex(),
                h.bob_pk.to_hex(),
                h.bob_direct_addrs.clone(),
                payload_path.clone(),
                Some(10),
            )
            .await
            .expect("send_start ack");
            drain_transfer_ipc_stream(&mut stream).await
        })
        .await
        .expect("SendStart dialing default-OFF peer must complete cleanly within 1 s");

        assert!(
            events.iter().any(|ev| matches!(
                ev,
                TransferIpcStreamEvent::Failed { reason, message, .. }
                    if reason == "send_failed" && message.contains("isn't accepting files right now")
            )),
            "expected terminal send_failed event for default-OFF peer, got: {events:?}"
        );

        // 2. Exceed `MAX_CONCURRENT_DAEMON_SEND_OUTBOUND` sequentially via immediate fast errors
        //    (missing source path -> `send_task` exits immediately dropping `progress_tx`): every
        //    call MUST return terminal `Failed` + clean EOF in < 1 s and release its semaphore
        //    permit so none ever hits the concurrency cap.
        let missing_path = h.root.join("does-not-exist.bin");
        for attempt in 0..(MAX_CONCURRENT_DAEMON_SEND_OUTBOUND + 2) {
            let evs = tokio::time::timeout(Duration::from_secs(1), async {
                let mut stream = start_send_via_daemon_ipc(
                    &h.alice_ipc,
                    h.group_id.to_hex(),
                    h.bob_pk.to_hex(),
                    h.bob_direct_addrs.clone(),
                    missing_path.clone(),
                    Some(10),
                )
                .await
                .unwrap_or_else(|err| {
                    panic!(
                        "send_outbound permit leaked before attempt {attempt} (cap {}): {err:?}",
                        MAX_CONCURRENT_DAEMON_SEND_OUTBOUND
                    )
                });
                drain_transfer_ipc_stream(&mut stream).await
            })
            .await
            .unwrap_or_else(|_| panic!("SendStart fast-error attempt {attempt} hung past 1 s"));

            assert!(
                evs.iter().any(|ev| matches!(
                    ev,
                    TransferIpcStreamEvent::Failed { reason, .. } if reason == "send_failed"
                )),
                "attempt {attempt}: expected terminal Failed event, got: {evs:?}"
            );
        }

        h.shutdown().await;
    }

    #[tokio::test]
    async fn ipc_send_start_normal_completion_streams_progress_completed_and_eof() {
        let h = SendIpcPairHarness::start("snorm").await;
        let payload: Vec<u8> = (0..(160 * 1024)).map(|i| (i % 251) as u8).collect();
        let src_path = h.root.join("report.bin");
        std::fs::write(&src_path, &payload).unwrap();

        let mut listen_stream =
            receive_listen_via_daemon_ipc(&h.bob_ipc, Some(h.group_id.to_hex()))
                .await
                .expect("bob receive_listen");

        let mut send_stream = start_send_via_daemon_ipc(
            &h.alice_ipc,
            h.group_id.to_hex(),
            h.bob_pk.to_hex(),
            h.bob_direct_addrs.clone(),
            src_path,
            Some(15),
        )
        .await
        .expect("alice send_start ack");

        let offer = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                match listen_stream.next_event().await.expect("listen event") {
                    Some(TransferIpcStreamEvent::OfferReceived { offer }) => break offer,
                    Some(_) => continue,
                    None => panic!("receive_listen closed before OfferReceived"),
                }
            }
        })
        .await
        .expect("bob receives OfferReceived within 1 s");

        let bob_ipc = h.bob_ipc.clone();
        let gid_hex = h.group_id.to_hex();
        let tid = offer.transfer_id.clone();
        let dest_dir = h.bob_dest_dir.clone();
        let accept_handle = tokio::spawn(async move {
            let mut accept_stream = receive_accept_via_daemon_ipc(&bob_ipc, gid_hex, tid, dest_dir)
                .await
                .expect("bob receive_accept ack");
            drain_transfer_ipc_stream(&mut accept_stream).await
        });

        let send_events =
            tokio::time::timeout(Duration::from_secs(1), drain_transfer_ipc_stream(&mut send_stream))
                .await
                .expect("SendStart normal completion must emit progress, Completed, and EOF within 1 s");
        let _accept_events = tokio::time::timeout(Duration::from_secs(1), accept_handle)
            .await
            .expect("receiver completes within 1 s")
            .expect("receiver task join");

        assert!(
            send_events
                .iter()
                .any(|ev| matches!(ev, TransferIpcStreamEvent::OfferSent { .. })),
            "expected OfferSent on SendStart stream, got: {send_events:?}"
        );
        assert!(
            send_events
                .iter()
                .any(|ev| matches!(ev, TransferIpcStreamEvent::Progress { .. })),
            "expected Progress on SendStart stream, got: {send_events:?}"
        );
        assert!(
            send_events.iter().any(|ev| matches!(
                ev,
                TransferIpcStreamEvent::Completed {
                    files_verified: 1,
                    bytes_verified,
                    ..
                } if *bytes_verified == payload.len() as u64
            )),
            "expected terminal Completed event on SendStart stream, got: {send_events:?}"
        );

        drop(listen_stream);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn ipc_receive_accept_fast_error_emits_terminal_failure_and_releases_permit() {
        let h = SendIpcPairHarness::start("rfast").await;

        // 1. Nonexistent transfer_id: rejected cleanly before stream ack and releases permit.
        for attempt in 0..(MAX_CONCURRENT_DAEMON_SEND_RECEIVE + 2) {
            let res = tokio::time::timeout(
                Duration::from_secs(1),
                receive_accept_via_daemon_ipc(
                    &h.bob_ipc,
                    h.group_id.to_hex(),
                    "deadbeef".to_owned(),
                    h.bob_dest_dir.clone(),
                ),
            )
            .await
            .expect("ReceiveAccept unknown transfer_id must finish within 1 s");
            assert!(
                matches!(res, Err(DaemonIpcError::DaemonRejected(_))),
                "attempt {attempt}: expected DaemonRejected for unknown transfer_id, got: {res:?}"
            );
        }

        // 2. Real pending offer + failed confinement (`dest_dir == state_dir`): passes
        //    `resolve_pending_transfer_id`, writes `ok_transfer_stream()`, spawns `accept_task`
        //    into the `tokio::select! { biased; ... }` loop, and immediately errors dropping
        //    `progress_tx`. Repeating > `MAX_CONCURRENT_DAEMON_SEND_RECEIVE` times proves ZERO
        //    livelock AND deterministic `send_receive` permit release!
        let src_path = h.root.join("payload.bin");
        std::fs::write(&src_path, b"confinement check payload").unwrap();

        let mut listen_stream =
            receive_listen_via_daemon_ipc(&h.bob_ipc, Some(h.group_id.to_hex()))
                .await
                .expect("bob receive_listen");
        let _send_stream = start_send_via_daemon_ipc(
            &h.alice_ipc,
            h.group_id.to_hex(),
            h.bob_pk.to_hex(),
            h.bob_direct_addrs.clone(),
            src_path,
            Some(15),
        )
        .await
        .expect("alice send_start ack");

        let offer = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                match listen_stream.next_event().await.expect("listen event") {
                    Some(TransferIpcStreamEvent::OfferReceived { offer }) => break offer,
                    Some(_) => continue,
                    None => panic!("receive_listen closed before OfferReceived"),
                }
            }
        })
        .await
        .expect("bob receives OfferReceived within 1 s");

        for attempt in 0..(MAX_CONCURRENT_DAEMON_SEND_RECEIVE + 2) {
            let evs = tokio::time::timeout(Duration::from_secs(1), async {
                let mut accept_stream = receive_accept_via_daemon_ipc(
                    &h.bob_ipc,
                    h.group_id.to_hex(),
                    offer.transfer_id.clone(),
                    h.bob_state_dir.clone(),
                )
                .await
                .unwrap_or_else(|err| {
                    panic!(
                        "send_receive permit leaked before attempt {attempt} (cap {}): {err:?}",
                        MAX_CONCURRENT_DAEMON_SEND_RECEIVE
                    )
                });
                drain_transfer_ipc_stream(&mut accept_stream).await
            })
            .await
            .unwrap_or_else(|_| panic!("ReceiveAccept fast-error attempt {attempt} hung past 1 s"));

            assert!(
                evs.iter().any(|ev| matches!(
                    ev,
                    TransferIpcStreamEvent::Failed { reason, .. } if reason == "receive_failed"
                )),
                "attempt {attempt}: expected terminal receive_failed event, got: {evs:?}"
            );
        }

        drop(_send_stream);
        drop(listen_stream);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn ipc_receive_accept_normal_completion_streams_progress_completed_and_eof() {
        let h = SendIpcPairHarness::start("rnorm").await;
        let payload: Vec<u8> = (0..(160 * 1024)).map(|i| ((i * 7) % 251) as u8).collect();
        let src_path = h.root.join("archive.bin");
        std::fs::write(&src_path, &payload).unwrap();

        let mut listen_stream =
            receive_listen_via_daemon_ipc(&h.bob_ipc, Some(h.group_id.to_hex()))
                .await
                .expect("bob receive_listen");

        let mut send_stream = start_send_via_daemon_ipc(
            &h.alice_ipc,
            h.group_id.to_hex(),
            h.bob_pk.to_hex(),
            h.bob_direct_addrs.clone(),
            src_path,
            Some(15),
        )
        .await
        .expect("alice send_start ack");

        let offer = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                match listen_stream.next_event().await.expect("listen event") {
                    Some(TransferIpcStreamEvent::OfferReceived { offer }) => break offer,
                    Some(_) => continue,
                    None => panic!("receive_listen closed before OfferReceived"),
                }
            }
        })
        .await
        .expect("bob receives OfferReceived within 1 s");

        let send_drain = tokio::spawn(async move { drain_transfer_ipc_stream(&mut send_stream).await });

        let accept_events = tokio::time::timeout(Duration::from_secs(1), async {
            let mut accept_stream = receive_accept_via_daemon_ipc(
                &h.bob_ipc,
                h.group_id.to_hex(),
                offer.transfer_id.clone(),
                h.bob_dest_dir.clone(),
            )
            .await
            .expect("bob receive_accept ack");
            drain_transfer_ipc_stream(&mut accept_stream).await
        })
        .await
        .expect("ReceiveAccept normal completion must emit progress, Completed, and EOF within 1 s");

        let _send_events = tokio::time::timeout(Duration::from_secs(1), send_drain)
            .await
            .expect("sender completes within 1 s")
            .expect("sender task join");

        assert!(
            accept_events
                .iter()
                .any(|ev| matches!(ev, TransferIpcStreamEvent::Progress { .. })),
            "expected Progress on ReceiveAccept stream, got: {accept_events:?}"
        );
        let saved_path = accept_events
            .iter()
            .find_map(|ev| match ev {
                TransferIpcStreamEvent::Completed {
                    files_verified: 1,
                    bytes_verified,
                    saved_path: Some(p),
                    collided: false,
                    ..
                } if *bytes_verified == payload.len() as u64 => Some(p.clone()),
                _ => None,
            })
            .unwrap_or_else(|| {
                panic!("expected terminal Completed with saved_path on ReceiveAccept stream, got: {accept_events:?}")
            });
        assert_eq!(std::fs::read(&saved_path).unwrap(), payload);
        #[cfg(windows)]
        {
            let ads_path = format!("{}:Zone.Identifier", saved_path.display());
            assert_eq!(
                std::fs::read(&ads_path).expect("Zone.Identifier MOTW must exist on received file"),
                hogman_win_proc::MOTW_ZONE_IDENTIFIER_PAYLOAD
            );
            let leftover_partials: Vec<_> = std::fs::read_dir(&h.bob_dest_dir)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with(crate::send::STAGING_DIR_PREFIX)
                })
                .collect();
            assert!(
                leftover_partials.is_empty(),
                "zero .hogman-part-* dirs may remain on NTFS after commit: {leftover_partials:?}"
            );
        }

        drop(listen_stream);
        h.shutdown().await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_bound_ipc_listener_reports_clear_pipe_already_held_diagnostic_and_live_frame_half_close()
    {
        use super::super::ipc_win_frame::{
            WinStdioFrame, WinStdioFrameDecoder, splice_framed_pipe_and_stdio, write_data_frame,
            write_eof_frame,
        };

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-win-ipc-sq-{}", hex::encode(rnd)));
        let pipe_path = default_ipc_socket_path(&state_dir);

        // 1. First bind succeeds; second bind fails closed with explicit squatting message.
        let _first = BoundIpcListener::bind(pipe_path.clone()).expect("first IPC pipe bind");
        let squat_err = BoundIpcListener::bind(pipe_path.clone())
            .err()
            .expect("second bind on held pipe must fail closed");
        assert!(
            squat_err
                .to_string()
                .contains("pipe name already held by another user or process"),
            "unexpected squatting diagnostic: {squat_err}"
        );
        drop(_first);

        // 2. Live Windows named-pipe bidirectional half-close via `ipc_win_frame`:
        //    client sends stdin + WRITE_EOF -> server waits for WRITE_EOF -> echoes remaining
        //    stdout + WRITE_EOF -> drops pipe -> client drains cleanly without hanging!
        let live_pipe = default_ipc_socket_path(&state_dir.join("frame"));
        let live_pipe_str = live_pipe.to_string_lossy().into_owned();
        let mut listener = hogman_win_proc::WindowsNamedPipeListener::bind(&live_pipe_str)
            .expect("bind live Windows named pipe");

        let srv_task = tokio::spawn(async move {
            let srv = listener.accept().await.expect("accept Windows pipe client");
            let (mut srv_r, mut srv_w) = IpcStream::WindowsServer(srv).into_split();
            let mut dec = WinStdioFrameDecoder::new();
            let mut got = Vec::new();
            loop {
                match dec.read_next(&mut srv_r).await.expect("decode client frame") {
                    Some(WinStdioFrame::Data(chunk)) => got.extend_from_slice(&chunk),
                    Some(WinStdioFrame::WriteEof) => break,
                    None => panic!("expected WRITE_EOF before pipe close"),
                }
            }
            assert_eq!(got, b"win-pipe-half-close\n");
            write_data_frame(&mut srv_w, b"REPLY:").await.unwrap();
            write_data_frame(&mut srv_w, &got).await.unwrap();
            write_eof_frame(&mut srv_w).await.unwrap();
            drop(srv_w);
            drop(srv_r);
        });

        let client = hogman_win_proc::AuthenticatedNamedPipeClient::connect(
            &live_pipe_str,
            Duration::from_secs(2),
        )
        .await
        .expect("connect authenticated Windows pipe client");
        let (cli_r, cli_w) = IpcStream::WindowsClient(client).into_split();
        let stdin = io::Cursor::new(b"win-pipe-half-close\n".to_vec());
        let mut stdout = Vec::new();

        tokio::time::timeout(
            Duration::from_secs(5),
            splice_framed_pipe_and_stdio(
                cli_r,
                cli_w,
                Vec::new(),
                stdin,
                &mut stdout,
                CancellationToken::new(),
            ),
        )
        .await
        .expect("live Windows named-pipe half-close must not hang")
        .expect("live Windows named-pipe half-close succeeds");
        srv_task.await.unwrap();
        assert_eq!(stdout, b"REPLY:win-pipe-half-close\n");
    }

    #[tokio::test]
    async fn ipc_ephemeral_stream_non_host_listen_dial_multi_and_raii_drop() {
        use hogman_client_core::ephemeral_stream::{
            EphemeralDialParams, EphemeralListenParams, EphemeralStreamClientError,
            ephemeral_stream_accept, ephemeral_stream_dial, ephemeral_stream_listen_multi,
            ephemeral_stream_listen_once,
        };
        use hogman_dag::ALPN_STREAM;

        let h = SendIpcPairHarness::start("eph").await;
        let alice_pk = {
            let pens = h.alice_daemon.inner.active_pens.lock().await;
            pens.get(&h.group_id).unwrap().local_device_pubkey
        };
        let alice_direct_addrs = {
            let pens = h.alice_daemon.inner.active_pens.lock().await;
            pens.get(&h.group_id)
                .unwrap()
                .endpoint
                .local_addr()
                .direct_addrs
        };
        h.bob_daemon
            .set_host_direct_addrs(h.group_id, alice_pk, alice_direct_addrs)
            .await;

        // 1. Non-host idle ALPNs MUST be strictly empty before listening.
        assert_eq!(
            h.alice_daemon.pen_endpoint_alpns(&h.group_id).await.unwrap(),
            Vec::<Vec<u8>>::new(),
            "idle non-host must advertise zero ALPNs"
        );

        // 2. Process-tethered RAII drop immediately unregisters listener & restores `active_alpns == []`.
        {
            let temp_listener = ephemeral_stream_listen_once(
                &h.alice_ipc,
                EphemeralListenParams::single_peer(h.group_id, h.bob_pk),
            )
            .await
            .expect("register temp ephemeral listener");
            assert_eq!(
                h.alice_daemon.pen_endpoint_alpns(&h.group_id).await.unwrap(),
                vec![ALPN_STREAM.to_vec()]
            );
            drop(temp_listener);
        }
        let mut cleared = false;
        for _ in 0..40 {
            if h.alice_daemon
                .pen_endpoint_alpns(&h.group_id)
                .await
                .unwrap()
                .is_empty()
            {
                cleared = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            cleared,
            "dropping ephemeral listener tether must immediately clear ALPN_STREAM"
        );

        // 3. Single-use inline upgrade (`max_connections == 1`) with bidirectional half-close
        //    (raw UnixStream on Unix; FramedWinPipeIo win_stdio_v1 on Windows!).
        let listener = ephemeral_stream_listen_once(
            &h.alice_ipc,
            EphemeralListenParams::single_peer(h.group_id, h.bob_pk),
        )
        .await
        .expect("register single-use ephemeral listener");
        let token = listener.info().token.clone();

        let accept_task = tokio::spawn(async move {
            let (peer, mut io) = listener.accept().await.expect("alice accept ephemeral");
            let mut req = Vec::new();
            io.read_to_end(&mut req).await.expect("alice read_to_end");
            assert_eq!(req, b"ping-over-ephemeral-stream");
            io.write_all(b"pong-after-half-close")
                .await
                .expect("alice write pong");
            io.shutdown().await.expect("alice shutdown");
            peer
        });

        let (dial_info, mut bob_io) = ephemeral_stream_dial(
            &h.bob_ipc,
            EphemeralDialParams {
                group_id: h.group_id,
                target_peer: alice_pk,
                token: token.clone(),
                allow_relay: false,
                timeout_secs: Some(5),
            },
        )
        .await
        .expect("bob ephemeral_stream_dial");
        assert_eq!(dial_info.group_id, h.group_id);
        assert_eq!(dial_info.peer_id, alice_pk);
        assert!(!dial_info.relayed);

        bob_io
            .write_all(b"ping-over-ephemeral-stream")
            .await
            .expect("bob write ping");
        bob_io.shutdown().await.expect("bob half-close write");

        let mut reply = Vec::new();
        bob_io
            .read_to_end(&mut reply)
            .await
            .expect("bob read reply after half-close");
        assert_eq!(reply, b"pong-after-half-close");

        let remote_peer = accept_task.await.expect("accept task join");
        assert_eq!(remote_peer.peer_id, h.bob_pk);
        assert_eq!(remote_peer.handle.as_deref(), Some("bob"));
        assert!(!remote_peer.relayed);

        // Single-use token removed immediately -> ALPNs back to [] and replay fails closed!
        assert_eq!(
            h.alice_daemon.pen_endpoint_alpns(&h.group_id).await.unwrap(),
            Vec::<Vec<u8>>::new()
        );
        let replay_err = ephemeral_stream_dial(
            &h.bob_ipc,
            EphemeralDialParams {
                group_id: h.group_id,
                target_peer: alice_pk,
                token,
                allow_relay: false,
                timeout_secs: Some(5),
            },
        )
        .await
        .expect_err("single-use token replay must fail closed");
        assert!(
            matches!(replay_err, EphemeralStreamClientError::Denied(_)),
            "expected Denied on replay, got {replay_err:?}"
        );

        // 4. Multi-connection (`max_connections == 2`) control tether + `ephemeral_stream_accept`
        //    with constant-time `accept_secret` verification.
        let mut multi = ephemeral_stream_listen_multi(
            &h.alice_ipc,
            EphemeralListenParams {
                group_id: h.group_id,
                allowed_peers: vec![h.bob_pk],
                direct_only: true,
                ttl_secs: 60,
                max_connections: 2,
            },
        )
        .await
        .expect("register multi-connection listener");
        let multi_token = multi.info().token.clone();
        let multi_lid = multi.info().listener_id.clone();

        for idx in 0..2u8 {
            let bob_ipc = h.bob_ipc.clone();
            let gid = h.group_id;
            let tok = multi_token.clone();
            let dialer_task = tokio::spawn(async move {
                let (_info, mut io) = ephemeral_stream_dial(
                    &bob_ipc,
                    EphemeralDialParams {
                        group_id: gid,
                        target_peer: alice_pk,
                        token: tok,
                        allow_relay: false,
                        timeout_secs: Some(5),
                    },
                )
                .await
                .expect("bob multi dial");
                let msg = format!("multi-{idx}");
                io.write_all(msg.as_bytes()).await.unwrap();
                io.shutdown().await.unwrap();
                let mut got = Vec::new();
                io.read_to_end(&mut got).await.unwrap();
                got
            });

            let incoming = multi
                .next_incoming()
                .await
                .expect("next_incoming ok")
                .expect("incoming event");
            assert_eq!(incoming.peer.peer_id, h.bob_pk);

            // Wrong accept_secret MUST be rejected without consuming the pending conn!
            let bad_secret = "ff".repeat(32);
            let bad_res = ephemeral_stream_accept(
                &h.alice_ipc,
                h.group_id,
                &multi_lid,
                &incoming.conn_id,
                &bad_secret,
            )
            .await;
            assert!(
                matches!(bad_res, Err(EphemeralStreamClientError::Denied(_))),
                "wrong accept_secret must fail closed: {bad_res:?}"
            );

            // Valid accept_secret claims and upgrades the connection.
            let (claimed_peer, mut srv_io) = multi
                .accept_incoming(&incoming.conn_id)
                .await
                .expect("valid accept_incoming");
            assert_eq!(claimed_peer.peer_id, h.bob_pk);
            let mut got = Vec::new();
            srv_io.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, format!("multi-{idx}").as_bytes());
            srv_io.write_all(b"OK:").await.unwrap();
            srv_io.write_all(&got).await.unwrap();
            srv_io.shutdown().await.unwrap();

            let bob_got = dialer_task.await.unwrap();
            assert_eq!(bob_got, format!("OK:multi-{idx}").as_bytes());
        }

        drop(multi);
        h.shutdown().await;
    }
}
