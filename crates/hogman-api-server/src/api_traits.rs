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

use iroh::endpoint::{RecvStream, SendStream};
use tokio_util::sync::CancellationToken;

use hogman_client_core::pobox_query::{RecipientTarget, SendDirectOutcome, SendShoutOutcome};
use hogman_dag::{Ed25519PublicKey, GroupId};

use crate::api_dial::ApiDialError;

/// Boxed `Send` future returned by narrow developer-API adapter traits.
pub type ApiBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Narrow, non-owner PO Box send interface given to [`crate::api_server::ApiServerState`].
pub trait ApiPoboxSender: Send + Sync {
    fn send_text_dm<'a>(
        &'a self,
        group_id: GroupId,
        target: RecipientTarget,
        text: String,
    ) -> ApiBoxFuture<'a, anyhow::Result<SendDirectOutcome>>;

    fn send_agent_result<'a>(
        &'a self,
        group_id: GroupId,
        recipient_device: Ed25519PublicKey,
        app: String,
        content_type: String,
        body: Vec<u8>,
    ) -> ApiBoxFuture<'a, anyhow::Result<SendDirectOutcome>>;

    fn send_shout<'a>(
        &'a self,
        group_id: GroupId,
        text: String,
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

/// Validated parameters passed to [`ApiStreamDialer::dial_stream`].
#[derive(Debug, Clone)]
pub struct ApiDialParams {
    pub pen: String,
    pub peer_id: Ed25519PublicKey,
    pub service: String,
    pub allow_relay: bool,
    pub timeout: Duration,
}

/// Live opened `ALPN_STREAM` bi-stream returned by [`ApiStreamDialer::dial_stream`].
pub struct OpenedApiStream {
    pub pen_slug: String,
    pub group_id: GroupId,
    pub peer_id: Ed25519PublicKey,
    pub service: String,
    pub relayed: bool,
    pub send: SendStream,
    pub recv: RecvStream,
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
