//! Live Hogman V2 desktop client daemon runtime:
//! - Per-pen [`hogman_net::endpoint::ManagedPenEndpoint`] managed via
//!   [`hogman_net::endpoint::PenEndpointManager`]
//! - Per-pen [`crate::blind_proxy::BlindConnectProxy`] dialing `hogman-hostd` over
//!   `iroh` (`ALPN_WEB`) with live [`DynamicShareHostResolver`] and peer Layer-0 gossip
//! - Zero-cloud-kill-switch [`Layer0RevocationVerifier`] and signed SSE `/watch` +
//!   periodic reconciliation loop
//! - Live `NativeHostSnapshot` (`0600` Unix socket) and `AdminDashboardSnapshot` publishing.

use hogman_api_server::{api_dial, api_listen, api_server, developer_api_config, events};

mod api_dial_adapter;
mod api_pobox;
mod autorenew;
mod connects;
mod ephemeral_stream;
mod hosting;
mod inbound_router;
mod ipc;
pub(crate) mod ipc_win_frame;
mod pending;
mod reconcile;
mod resolver;
mod revocation;
mod runtime;
mod snapshots;
mod sync_loop;

#[cfg(test)]
mod ops_daemon_tests;
#[cfg(test)]
mod phase_b1_tests;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use hogman_dag::{Ed25519PublicKey, GroupId};

pub use api_dial::{
    API_DIAL_DEFAULT_DIRECT_TIMEOUT_MS, API_DIAL_DEFAULT_RELAY_TIMEOUT_MS,
    API_DIAL_HANDSHAKE_TIMEOUT, API_DIAL_MAX_TIMEOUT_MS, API_DIAL_MIN_TIMEOUT_MS,
    API_DIAL_PRE_ACK_PIPELINING_MESSAGE, API_DIAL_SOCKET_FILE_NAME, API_DIAL_TOKEN_BUCKET_BURST,
    API_DIAL_TOKEN_BUCKET_REFILL_PER_SEC, API_DIAL_UNIFORM_DENIED_MESSAGE, ApiDialError,
    ApiDialErrorCode, ApiDialRequest, ApiDialServerLimits, MAX_API_DIAL_GLOBAL_STREAMS,
    MAX_API_DIAL_HANDSHAKES, MAX_API_DIAL_PER_PEER_STREAMS, MAX_API_DIAL_REQUEST_BYTES,
    default_api_dial_socket_path, resolve_api_dial_socket_path,
};
pub use api_listen::{
    API_LISTEN_DEFAULT_TTL_SECS, API_LISTEN_MAX_TTL_SECS, API_LISTEN_MIN_TTL_SECS,
    API_LISTEN_SOCKET_FILE_NAME, ApiListenRequest, ApiListenServerLimits,
    MAX_API_LISTEN_ALLOWED_PEERS, MAX_API_LISTEN_CONCURRENT, MAX_API_LISTEN_HANDSHAKES,
    MAX_API_LISTEN_REQUEST_BYTES, default_api_listen_socket_path, resolve_api_listen_socket_path,
};
pub use ephemeral_stream::{
    AcceptedEphemeralStream, EPHEMERAL_ACCEPT_BI_TIMEOUT, EPHEMERAL_ACCEPT_CLAIM_TIMEOUT,
    EPHEMERAL_CLOSE_CODE_DISABLED, EPHEMERAL_DIRECT_BARRIER_TIMEOUT,
    EPHEMERAL_PREAMBLE_READ_TIMEOUT, EphemeralDialError, EphemeralIncomingNotification,
    EphemeralListenerReceiver, EphemeralRegisterError, EphemeralStreamTable,
    MAX_CONCURRENT_EPHEMERAL_CONNS_PER_PEER, MAX_EPHEMERAL_LISTENERS_GLOBAL,
    MAX_EPHEMERAL_LISTENERS_PER_PEN,
};
pub use api_dial_adapter::{
    API_DIAL_IDLE_CONN_CLOSE_AFTER, API_DIAL_NEGATIVE_BACKOFF_INITIAL_MS,
    API_DIAL_NEGATIVE_BACKOFF_MAX_MS, API_DIAL_PEER_CONNECT_BURST,
    API_DIAL_PEER_CONNECT_REFILL_PER_SEC, MAX_API_DIAL_CACHED_CONNS_PER_PEN,
    MAX_API_DIAL_CONNECT_WAITERS_PER_PEER,
};
pub use api_server::{
    API_HEADER_READ_TIMEOUT, API_POST_RATE_LIMIT_PER_MIN, API_READ_RATE_LIMIT_PER_MIN,
    API_SOCKET_DIR_NAME, API_SOCKET_FILE_NAME, ApiServerLimits, MAX_API_CONCURRENT_CONNS,
    MAX_API_EVENT_STREAMS, MAX_API_POST_MESSAGE_BODY_BYTES, MAX_API_POST_SHOUT_BODY_BYTES,
    default_api_socket_dir, default_api_socket_path, verify_api_peer_uid,
};
pub use autorenew::{
    AUTO_RENEW_THRESHOLD_SECS, AUTO_RENEW_TTL_DAYS, AutoRenewPassReport,
    EXPIRING_GRANT_SEALED_FAIL_THRESHOLD_SECS, EXPIRING_GRANT_WARN_THRESHOLD_SECS,
    ExpiringCertGrantInfo, collect_expiring_cert_grants, run_autorenew_pass_for_pen,
};
pub use developer_api_config::{
    DEVELOPER_API_CONFIG_FILENAME, DeveloperApiConfig, MAX_ALLOWED_DIAL_SERVICES, MAX_ALLOWED_PENS,
    MAX_DEVELOPER_API_CONFIG_BYTES, PenAllowMatch, developer_api_config_path,
    load_developer_api_config,
};
pub use connects::{
    CONNECT_BACKOFF_INITIAL, CONNECT_BACKOFF_MAX, CONNECT_BIND_ERROR_RETRY_INTERVAL,
    CONNECT_IDLE_CONN_CLOSE_AFTER, CONNECT_SLEEP_WAKE_JUMP_THRESHOLD,
    CONNECT_STATE_MIN_EMIT_INTERVAL, ConnectBindTarget, ConnectEventDamper, ConnectListEntry,
    EphemeralConnectEntry, LOCAL_CONNECTS_FILE_VERSION, LocalConnectSpec, LocalConnectsFile,
    MAX_LOCAL_CONNECTS_FILE_BYTES, MAX_PERSISTENT_CONNECTS_PER_PEN, MAX_PERSISTENT_CONNECTS_TOTAL,
    SleepWakeDetector, ValidatedConnectSpec, default_connects_file_path,
};
pub use events::{DAEMON_EVENT_BUS_CAPACITY, DaemonEvent, DaemonEventBus, format_directory_etag};
pub use ipc::{
    DaemonEventsIpcStream, DaemonIpcError, DaemonIpcNotice, DaemonIpcRequest, DaemonIpcResponse,
    DaemonStreamBindSession, DaemonStreamListenSession, DaemonStreamStdioSession,
    DaemonTransferIpcStream, EventsConsumer, IPC_SOCKET_FILE_NAME,
    MAX_CONCURRENT_DAEMON_SEND_OUTBOUND, MAX_CONCURRENT_DAEMON_SEND_RECEIVE,
    MAX_CONCURRENT_DAEMON_STREAM_DIALS, MAX_CONCURRENT_DAEMON_STREAM_LISTENERS,
    MAX_CONCURRENT_EVENTS_CLI_STREAMS, MAX_CONCURRENT_INBOX_WATCH_STREAMS,
    MAX_CONCURRENT_TUI_EVENT_STREAMS, MAX_IPC_REQUEST_BYTES, MAX_STREAM_LISTEN_ALLOWED_PEERS,
    StreamServiceListEntry, connect_stream_dial_bind_via_daemon_ipc,
    connect_stream_dial_stdio_via_daemon_ipc, connect_stream_listen_via_daemon_ipc,
    default_ipc_socket_path, is_ipc_endpoint_present, list_connects_via_daemon_ipc,
    list_stream_services_via_daemon_ipc, receive_accept_via_daemon_ipc,
    receive_clean_via_daemon_ipc, receive_decline_via_daemon_ipc, receive_list_via_daemon_ipc,
    receive_listen_via_daemon_ipc, receive_set_enabled_via_daemon_ipc,
    reload_connects_via_daemon_ipc, reload_pen_config_via_daemon_ipc,
    reload_streams_via_daemon_ipc, start_send_via_daemon_ipc, subscribe_events_via_daemon_ipc,
    validate_pen_config_via_daemon_ipc,
};
pub use hosting::DEFAULT_SHARES_WATCH_INTERVAL;
pub use inbound_router::{
    DEFAULT_PEN_MAX_INBOUND_CONNECTIONS, DecliningSendHandler, EphemeralListenerGuard,
    EphemeralReceiveGuard, InboundSendContext, MAX_CONCURRENT_SEND_CONNS_PER_PEER,
    PenInboundRouter, RegisteredEphemeralListener, SendConnectionHandler,
    is_send_peer_authorized_in_state,
};
pub use hogman_client_core::lock_log::{
    DAEMON_LOCK_FILE_NAME, DAEMON_LOG_FILE_NAME, DEFAULT_DAEMON_LOG_MAX_BYTES, DaemonLockGuard,
    RotatingDaemonLog, is_daemon_lock_held, is_daemon_running,
};
pub use resolver::{
    DynamicShareHostResolver, LivePenRouteTable, MAX_DAEMON_GOSSIP_ENTRIES,
    VerifiedAuthorityRoutes, extract_recent_gossip_cbor,
};
pub use revocation::{DEFAULT_DENY_RECHECK_COOLDOWN, Layer0RevocationVerifier};
pub use runtime::DaemonRuntime;
pub use snapshots::{
    AdminAgentResultView, AdminAutoRenewAuditView, AdminDashboardSnapshot, AdminExpiringGrantView,
    AdminInboxMessageView, AdminMemberView, AdminPenView, AdminPendingNoticeView,
    AdminSealedSecretView, AdminShareView, build_admin_dashboard_snapshot,
    build_native_host_snapshot,
};
pub use sync_loop::{
    AUTO_REPUBLISH_BACKOFF_INITIAL, AUTO_REPUBLISH_BACKOFF_MAX, AUTO_REPUBLISH_JITTER_MAX,
    AUTO_REPUBLISH_JITTER_MIN, AutoRepublishTiming, MAX_SSE_FRAME_BYTES, PenSseWatchParams,
    PoboxWake, SseEvent, SseLineParser, handle_pobox_wake_with_bus, spawn_pen_sse_watcher,
};
pub use sync_loop::{StandalonePoboxSyncHandle, start_standalone_pobox_sync};

/// Default background reconciliation interval for each active pen (30 seconds).
pub const DEFAULT_DAEMON_SYNC_INTERVAL: Duration = Duration::from_secs(30);

/// Default initial reconnect backoff for the registry SSE `/watch` stream (1 second).
pub const DEFAULT_SSE_INITIAL_BACKOFF: Duration = Duration::from_secs(1);

/// Default maximum reconnect backoff for the registry SSE `/watch` stream (30 seconds).
pub const DEFAULT_SSE_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Configuration for starting [`DaemonRuntime`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Local client state directory (`client_state.json`, `keys/`, `logs/`, etc.).
    pub state_dir: PathBuf,
    /// Optional local `0600` Unix socket or Windows named-pipe path for `DaemonSnapshotServer`.
    pub socket_path: Option<PathBuf>,
    /// Optional local `0600` Unix socket or Windows named-pipe path for host-only CLI ↔ daemon IPC.
    pub ipc_socket_path: Option<PathBuf>,
    /// Optional override path for the opt-in `<state_dir>/api/api.sock` developer API socket
    /// (defaults to `<state_dir>/api/api.sock` when `<state_dir>/developer_api.json` has `enabled: true`).
    pub api_socket_path: Option<PathBuf>,
    /// Periodic reconciliation interval per active pen (default `30 s`).
    pub sync_interval: Duration,
    /// Initial SSE reconnect backoff (default `1 s`).
    pub sse_initial_backoff: Duration,
    /// Maximum SSE reconnect backoff (default `30 s`).
    pub sse_max_backoff: Duration,
    /// Explicitly permit loopback plaintext `http://` control-plane URLs (tests only).
    pub allow_insecure_http: bool,
    /// Allow binding `iroh` endpoints with zero relays (direct-only local tests).
    pub allow_relay_disabled: bool,
    /// Optional explicit IP socket bind addresses for `iroh` endpoints (empty = default).
    pub bind_addrs: Vec<SocketAddr>,
    /// Optional direct host socket hints keyed by `(GroupId, host_pubkey)` (tests / LAN hints).
    pub direct_addrs: HashMap<GroupId, HashMap<Ed25519PublicKey, Vec<SocketAddr>>>,
    /// Optional explicit ACME DNS-01 configuration override for embedded hosting (tests / custom CA).
    pub acme_override: Option<hogman_hostd::config::AcmeHostdConfig>,
    /// Debounced polling interval for `pens/*/shares.json` live share watching (default `200 ms`).
    pub shares_watch_interval: Duration,
    /// Anti-thundering-herd jitter and bounded backoff policy for automatic post-GMK-rotation
    /// `SignedHostShares` republish (default `2..=45 s` jitter, `5 s..=300 s` backoff).
    pub auto_republish_timing: AutoRepublishTiming,
}

impl DaemonConfig {
    /// Creates a production-default [`DaemonConfig`] rooted at `state_dir`.
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            socket_path: None,
            ipc_socket_path: None,
            api_socket_path: None,
            sync_interval: DEFAULT_DAEMON_SYNC_INTERVAL,
            sse_initial_backoff: DEFAULT_SSE_INITIAL_BACKOFF,
            sse_max_backoff: DEFAULT_SSE_MAX_BACKOFF,
            allow_insecure_http: false,
            allow_relay_disabled: false,
            bind_addrs: Vec::new(),
            direct_addrs: HashMap::new(),
            acme_override: None,
            shares_watch_interval: DEFAULT_SHARES_WATCH_INTERVAL,
            auto_republish_timing: AutoRepublishTiming::default(),
        }
    }
}
