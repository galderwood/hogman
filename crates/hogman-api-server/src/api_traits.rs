//! Narrow trait boundaries injected into `<state_dir>/api/api.sock` and `<state_dir>/api/dial.sock`
//! (`#5608` compile-time `sk_owner` and `DaemonInner` isolation).
//!
//! `hogman-api-server` never imports any keychain, vault, owner-custody crate, or `DaemonInner`
//! handle; concrete daemon adapters live in `hogman-daemon` (`daemon/api_pobox.rs` and
//! `daemon/api_dial_adapter.rs`).

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio_util::sync::CancellationToken;

use hogman_client_core::pobox_query::{RecipientTarget, SendDirectOutcome, SendShoutOutcome};
use hogman_dag::{Ed25519PublicKey, GroupId};
use hogman_net::stream::EphemeralStreamToken;

use crate::api_dial::ApiDialError;

/// Boxed `Send` future returned by narrow developer-API adapter traits.
pub type ApiBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Narrow, non-owner PO Box send interface given to [`crate::api_server::ApiServerState`].
pub trait ApiPoboxSender: Send + Sync {
    fn send_direct_envelope<'a>(
        &'a self,
        group_id: GroupId,
        target: RecipientTarget,
        app: String,
        payload: Vec<u8>,
    ) -> ApiBoxFuture<'a, anyhow::Result<SendDirectOutcome>>;

    fn send_shout_envelope<'a>(
        &'a self,
        group_id: GroupId,
        app: String,
        payload: Vec<u8>,
    ) -> ApiBoxFuture<'a, anyhow::Result<SendShoutOutcome>>;
}

/// Narrow read-only proxy-port and active-slug lookup interface given to
/// [`crate::api_server::ApiServerState`].
pub trait ApiProxyPortLookup: Send + Sync {
    fn active_proxy_ports(&self) -> ApiBoxFuture<'_, HashMap<GroupId, u16>>;

    /// Returns the set of `pen_slug`s currently shared by more than one active pen so
    /// unfiltered `/v1/events` can fail closed on slug-only allowlist collisions (`Sec P1-2`).
    fn colliding_pen_slugs(&self) -> ApiBoxFuture<'_, HashSet<String>> {
        Box::pin(async { HashSet::new() })
    }
}

/// Target of a `<state_dir>/api/dial.sock` request (strictly `service` XOR `ephemeral_token`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiDialTarget {
    /// Persistent or hostd-registered named `ALPN_STREAM` service slug.
    Service(String),
    /// Programmatic ephemeral peer-authenticated `ALPN_STREAM` token (`allow_ephemeral_streams`).
    Ephemeral(EphemeralStreamToken),
}

/// Validated parameters passed to [`ApiStreamDialer::dial_stream`].
#[derive(Debug, Clone)]
pub struct ApiDialParams {
    pub pen: String,
    pub peer_id: Ed25519PublicKey,
    pub target: ApiDialTarget,
    pub allow_relay: bool,
    pub timeout: Duration,
}

/// Live opened `ALPN_STREAM` bi-stream returned by [`ApiStreamDialer::dial_stream`].
pub struct OpenedApiStream {
    pub pen_slug: String,
    pub group_id: GroupId,
    pub peer_id: Ed25519PublicKey,
    /// Named service slug (`None` for ephemeral peer-authenticated streams).
    pub service: Option<String>,
    pub relayed: bool,
    pub send: SendStream,
    pub recv: RecvStream,
    /// Dedicated QUIC connection for unpooled ephemeral streams (`service.is_none()`), enabling
    /// symmetric graceful drain-ack before close (`#6712`). Always `None` for pooled services.
    pub ephemeral_conn: Option<Connection>,
    /// Fired immediately on peer revocation, host demotion, or pen teardown.
    pub cancel: CancellationToken,
    /// Fired immediately if a direct-only QUIC connection loses its direct path.
    pub direct_loss_cancel: CancellationToken,
    /// RAII guard releasing pool `active_streams` and revocation registry refcounts on drop.
    pub _guard: Box<dyn Send + Sync>,
}

impl fmt::Debug for OpenedApiStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedApiStream")
            .field("pen_slug", &self.pen_slug)
            .field("group_id", &self.group_id)
            .field("peer_id", &self.peer_id)
            .field("service", &self.service)
            .field("relayed", &self.relayed)
            .finish_non_exhaustive()
    }
}

/// Narrow stream-dial interface injected into `UnixApiDialServer` (`#5608`).
pub trait ApiStreamDialer: Send + Sync {
    fn dial_stream<'a>(
        &'a self,
        params: ApiDialParams,
        server_cancel: CancellationToken,
    ) -> ApiBoxFuture<'a, Result<OpenedApiStream, ApiDialError>>;
}

/// Validated parameters passed to [`ApiEphemeralStreamHost::register_ephemeral_listener`].
#[derive(Debug, Clone)]
pub struct ApiListenParams {
    pub pen: String,
    pub allowed_peers: Vec<Ed25519PublicKey>,
    pub direct_only: bool,
    pub ttl: Duration,
}

/// Live accepted inbound ephemeral `ALPN_STREAM` bi-stream delivered to `UnixApiListenServer`.
pub struct AcceptedApiEphemeralStream {
    pub peer_id: Ed25519PublicKey,
    pub handle: Option<String>,
    pub device_name: Option<String>,
    pub member_id: Option<[u8; 16]>,
    pub relayed: bool,
    pub conn: Connection,
    pub send: SendStream,
    pub recv: RecvStream,
    /// Fired immediately on peer revocation, `RotateOwner`, direct-path loss, or pen teardown.
    pub cancel: CancellationToken,
    /// RAII guard releasing inbound ephemeral connection tracking on drop.
    pub _guard: Box<dyn Send + Sync>,
}

impl fmt::Debug for AcceptedApiEphemeralStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedApiEphemeralStream")
            .field("peer_id", &self.peer_id)
            .field("handle", &self.handle)
            .field("device_name", &self.device_name)
            .field("relayed", &self.relayed)
            .finish_non_exhaustive()
    }
}

/// Active process-tethered ephemeral listener handle returned to `UnixApiListenServer`.
///
/// Dropping `_guard` immediately unregisters the listener and updates endpoint ALPNs.
pub struct ApiRegisteredEphemeralListener {
    pub pen_slug: String,
    pub group_id: GroupId,
    pub listener_id: String,
    pub token: EphemeralStreamToken,
    pub expires_at_unix: i64,
    pub accept_rx: tokio::sync::oneshot::Receiver<Result<AcceptedApiEphemeralStream, ApiDialError>>,
    pub _guard: Box<dyn Send + Sync>,
}

impl fmt::Debug for ApiRegisteredEphemeralListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiRegisteredEphemeralListener")
            .field("pen_slug", &self.pen_slug)
            .field("group_id", &self.group_id)
            .field("listener_id", &self.listener_id)
            .field("token", &self.token)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish_non_exhaustive()
    }
}

/// Narrow ephemeral-listener host interface injected into `UnixApiListenServer` (`RT-15`).
pub trait ApiEphemeralStreamHost: Send + Sync {
    fn register_ephemeral_listener<'a>(
        &'a self,
        params: ApiListenParams,
        server_cancel: CancellationToken,
    ) -> ApiBoxFuture<'a, Result<ApiRegisteredEphemeralListener, ApiDialError>>;
}
