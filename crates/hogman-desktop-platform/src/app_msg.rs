//! Cross-platform IPC client helper for sending generic E2EE app envelopes
//! (`op: "app_msg_send"`) via the running `hogman daemon`'s hot-key-only PO Box sender.
//!
//! Keeps leaf crates (such as `hogman-send`) completely free of key material, `HotKeychain`,
//! and `RegistryClient`.

#![forbid(unsafe_code)]

use std::path::Path;
use std::time::Duration;

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use tokio::io::BufReader;

use hogman_dag::{Ed25519PublicKey, GroupId};

use crate::ipc_transport::{
    LOCAL_IPC_CONNECT_TIMEOUT, LocalIpcClientError, MAX_LOCAL_IPC_RESPONSE_BYTES,
    connect_local_ipc, read_bounded_ipc_line, write_ipc_json_line,
};

/// Timeout waiting for the daemon to sync authority state and deliver the E2EE app envelope.
const APP_MSG_SEND_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Parameters for sending one generic E2EE PO Box app envelope through `hogman daemon`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppMsgSendParams {
    pub group_id: GroupId,
    pub recipient_peer_id: Ed25519PublicKey,
    pub app: String,
    pub payload: Vec<u8>,
}

impl AppMsgSendParams {
    /// Constructs opaque-bytes app-envelope parameters for a single recipient device.
    pub fn new(
        group_id: GroupId,
        recipient_peer_id: Ed25519PublicKey,
        app: impl Into<String>,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            group_id,
            recipient_peer_id,
            app: app.into(),
            payload,
        }
    }
}

/// Summary returned by `hogman daemon` when `app_msg_send` succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppMsgSendResult {
    pub msg_id: String,
    pub sent_count: usize,
}

#[derive(Serialize)]
struct AppMsgSendReq<'a> {
    op: &'static str,
    group_id_hex: String,
    recipient_peer_id_hex: String,
    app: &'a str,
    payload_b64: String,
}

#[derive(Deserialize)]
struct AppMsgSendResp {
    ok: bool,
    #[serde(default)]
    msg_id: Option<String>,
    #[serde(default)]
    sent_count: Option<usize>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// Sends a generic E2EE PO Box app envelope to a single active pen device via `hogman daemon`'s
/// local IPC.
pub async fn send_app_msg_via_ipc(
    ipc_path: &Path,
    params: &AppMsgSendParams,
) -> Result<AppMsgSendResult, LocalIpcClientError> {
    let mut stream = connect_local_ipc(ipc_path, LOCAL_IPC_CONNECT_TIMEOUT).await?;
    let req = AppMsgSendReq {
        op: "app_msg_send",
        group_id_hex: params.group_id.to_hex(),
        recipient_peer_id_hex: params.recipient_peer_id.to_hex(),
        app: &params.app,
        payload_b64: BASE64.encode(&params.payload),
    };
    write_ipc_json_line(&mut stream, &req, LOCAL_IPC_CONNECT_TIMEOUT).await?;

    let mut reader = BufReader::with_capacity(MAX_LOCAL_IPC_RESPONSE_BYTES + 64, stream);
    let raw = read_bounded_ipc_line(
        &mut reader,
        MAX_LOCAL_IPC_RESPONSE_BYTES,
        Some(APP_MSG_SEND_RESPONSE_TIMEOUT),
    )
    .await?
    .ok_or_else(|| {
        LocalIpcClientError::LocalIpc(
            "daemon closed IPC connection before app_msg_send response".to_owned(),
        )
    })?;
    let resp: AppMsgSendResp = serde_json::from_slice(&raw).map_err(|err| {
        LocalIpcClientError::LocalIpc(format!("invalid app_msg_send JSON from daemon: {err}"))
    })?;
    if !resp.ok {
        return Err(LocalIpcClientError::DaemonRejected {
            code: resp.code,
            message: resp
                .error
                .unwrap_or_else(|| "daemon rejected app_msg_send".to_owned()),
        });
    }
    Ok(AppMsgSendResult {
        msg_id: resp.msg_id.unwrap_or_default(),
        sent_count: resp.sent_count.unwrap_or(1),
    })
}

/// Metadata-only notification emitted when a new E2EE direct envelope arrives in
/// `hogman daemon`'s local PO Box store (`type: "pobox_direct_received"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppMsgNotification {
    pub pen: String,
    pub group_id: String,
    pub app: String,
    pub msg_id: String,
    pub sender_peer_id: String,
    pub received_at_unix: i64,
}

/// Filtered stream item emitted by [`AppMsgEventStream`] over local daemon IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppMsgStreamItem {
    AppMessage(AppMsgNotification),
    MemberRevoked { group_id: String, peer_id: String },
    PenRevoked { group_id: String, reason: String },
}

#[derive(Serialize)]
struct EventsSubscribeReq {
    op: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_id_hex: Option<String>,
    consumer: &'static str,
}

#[derive(Deserialize)]
struct EventsAckResp {
    ok: bool,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct RawDaemonEventLine {
    #[serde(rename = "type")]
    event_type: String,
    #[serde(default)]
    pen: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    msg_id: Option<String>,
    #[serde(default)]
    sender_peer_id: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    received_at_unix: Option<i64>,
    #[serde(default)]
    reason: Option<String>,
}

/// Live NDJSON subscription over local daemon IPC filtered strictly to matching E2EE
/// direct envelopes plus pen/member revocation events.
pub struct AppMsgEventStream {
    reader: BufReader<crate::ipc_transport::LocalIpcStream>,
    app_filter: Option<String>,
}

impl std::fmt::Debug for AppMsgEventStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppMsgEventStream")
            .field("app_filter", &self.app_filter)
            .finish_non_exhaustive()
    }
}

impl AppMsgEventStream {
    /// Awaits the next matching app envelope or revocation event, returning `Ok(None)` on EOF.
    pub async fn next_item(&mut self) -> Result<Option<AppMsgStreamItem>, LocalIpcClientError> {
        loop {
            let Some(raw) =
                read_bounded_ipc_line(&mut self.reader, MAX_LOCAL_IPC_RESPONSE_BYTES, None).await?
            else {
                return Ok(None);
            };
            let ev: RawDaemonEventLine = serde_json::from_slice(&raw).map_err(|err| {
                LocalIpcClientError::LocalIpc(format!("invalid daemon event JSON: {err}"))
            })?;
            match ev.event_type.as_str() {
                "pobox_direct_received" => {
                    let (Some(pen), Some(group_id), Some(app), Some(msg_id), Some(sender_peer_id)) =
                        (ev.pen, ev.group_id, ev.app, ev.msg_id, ev.sender_peer_id)
                    else {
                        continue;
                    };
                    if let Some(ref want_app) = self.app_filter
                        && app != *want_app
                    {
                        continue;
                    }
                    return Ok(Some(AppMsgStreamItem::AppMessage(AppMsgNotification {
                        pen,
                        group_id,
                        app,
                        msg_id,
                        sender_peer_id,
                        received_at_unix: ev.received_at_unix.unwrap_or(0),
                    })));
                }
                "member_revoked" => {
                    if let (Some(group_id), Some(peer_id)) = (ev.group_id, ev.peer_id) {
                        return Ok(Some(AppMsgStreamItem::MemberRevoked { group_id, peer_id }));
                    }
                }
                "pen_revoked" => {
                    if let Some(group_id) = ev.group_id {
                        return Ok(Some(AppMsgStreamItem::PenRevoked {
                            group_id,
                            reason: ev.reason.unwrap_or_else(|| "revoked".to_owned()),
                        }));
                    }
                }
                _ => continue,
            }
        }
    }
}

/// Subscribes to live direct PO Box app envelopes (and member/pen revocation events) over
/// `hogman daemon`'s authenticated local IPC channel using the `inbox_watch` consumer pool.
pub async fn subscribe_app_messages_via_ipc(
    ipc_path: &Path,
    group_id_hex: Option<String>,
    app_filter: Option<String>,
) -> Result<AppMsgEventStream, LocalIpcClientError> {
    let mut stream = connect_local_ipc(ipc_path, LOCAL_IPC_CONNECT_TIMEOUT).await?;
    let req = EventsSubscribeReq {
        op: "events",
        group_id_hex,
        consumer: "inbox_watch",
    };
    write_ipc_json_line(&mut stream, &req, LOCAL_IPC_CONNECT_TIMEOUT).await?;

    let mut reader = BufReader::with_capacity(MAX_LOCAL_IPC_RESPONSE_BYTES + 64, stream);
    let raw = read_bounded_ipc_line(
        &mut reader,
        MAX_LOCAL_IPC_RESPONSE_BYTES,
        Some(crate::ipc_transport::LOCAL_IPC_RESPONSE_TIMEOUT),
    )
    .await?
    .ok_or_else(|| {
        LocalIpcClientError::LocalIpc(
            "daemon closed IPC connection before events ack".to_owned(),
        )
    })?;
    let resp: EventsAckResp = serde_json::from_slice(&raw).map_err(|err| {
        LocalIpcClientError::LocalIpc(format!("invalid events ack JSON from daemon: {err}"))
    })?;
    if !resp.ok {
        return Err(LocalIpcClientError::DaemonRejected {
            code: resp.code,
            message: resp
                .error
                .unwrap_or_else(|| "daemon rejected events subscription".to_owned()),
        });
    }
    Ok(AppMsgEventStream { reader, app_filter })
}
