//! Cross-platform IPC client helper for sending typed E2EE app messages (`op: "app_msg_send"`)
//! via the running `hogman daemon`'s hot-key-only PO Box sender.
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

/// Default MIME content type for `app_msg_send` payloads (`application/json`).
pub const DEFAULT_APP_MSG_CONTENT_TYPE: &str = "application/json";

/// Timeout waiting for the daemon to sync authority state and deliver the E2EE app message.
const APP_MSG_SEND_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Parameters for sending one typed E2EE app message through `hogman daemon`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppMsgSendParams {
    pub group_id: GroupId,
    pub recipient_peer_id: Ed25519PublicKey,
    pub app: String,
    pub content_type: String,
    pub payload: Vec<u8>,
}

impl AppMsgSendParams {
    /// Constructs JSON app-message parameters with `content_type = "application/json"`.
    pub fn json(
        group_id: GroupId,
        recipient_peer_id: Ed25519PublicKey,
        app: impl Into<String>,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            group_id,
            recipient_peer_id,
            app: app.into(),
            content_type: DEFAULT_APP_MSG_CONTENT_TYPE.to_owned(),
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
    content_type: &'a str,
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

/// Sends a typed E2EE app message to a single active pen device via `hogman daemon`'s local IPC.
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
        content_type: &params.content_type,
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
