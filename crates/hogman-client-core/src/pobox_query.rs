//! Pure read-only PO Box local message/shout projection and shared send outcome types
//! (`api.sock`, CLI `inbox`, and `hogman-client-ops`).
//!
//! Strictly hot-only: zero cold owner-key custody, zero network I/O, and zero secret decryption.

use std::path::Path;

use anyhow::{Context, bail};

use hogman_dag::pobox::{POBOX_ID_LEN, POBOX_TTL_SECS};
use hogman_dag::{DirectorySnapshot, Ed25519PublicKey};

use crate::registry_client::PoboxDirectRejection;
use crate::state::{
    AgentResultMeta, InboxEntry, InboxKind, SealedSecretIndexEntry, list_agent_results_filtered,
    list_inbox_entries_in_dir, list_sealed_secrets_in_dir, load_agent_result_bytes_in_dir,
    project_agent_result, sealed_secret_size_bytes_metadata_only,
};

/// Recipient selector for direct PO Box messaging: either member-handle fan-out to all
/// active non-revoked devices of `@handle` (text / secret drops only), or mandatory single-device
/// targeting by verified [`Ed25519PublicKey`] (required for `MailBody::AgentResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientTarget {
    Handle(String),
    Device(Ed25519PublicKey),
}

impl From<&str> for RecipientTarget {
    fn from(handle: &str) -> Self {
        Self::Handle(handle.to_owned())
    }
}

impl From<&String> for RecipientTarget {
    fn from(handle: &String) -> Self {
        Self::Handle(handle.clone())
    }
}

impl From<String> for RecipientTarget {
    fn from(handle: String) -> Self {
        Self::Handle(handle)
    }
}

impl From<Ed25519PublicKey> for RecipientTarget {
    fn from(device: Ed25519PublicKey) -> Self {
        Self::Device(device)
    }
}

/// Outcome of sending a direct PO Box message to a member handle's active devices or one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendDirectOutcome {
    pub target_devices: Vec<Ed25519PublicKey>,
    pub accepted_msg_ids: Vec<[u8; POBOX_ID_LEN]>,
    /// Deduplicated verified recipient devices whose sent `msg_id` was accepted by the registry
    /// and NOT present in `rejected` (fail-closed; unknown/forged `msg_id`s are ignored).
    pub accepted_devices: Vec<Ed25519PublicKey>,
    pub rejected: Vec<PoboxDirectRejection>,
}

/// Outcome of posting a `GMK`-encrypted `#pen` shout (regular or owner-pinned).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendShoutOutcome {
    pub msg_id: [u8; POBOX_ID_LEN],
    pub gmk_epoch: u64,
    pub pinned: bool,
    pub seq: u64,
}

/// Parses a 32-char lowercase/uppercase hex string into a 16-byte PO Box `msg_id`.
pub fn parse_msg_id_hex(raw: &str) -> anyhow::Result<[u8; POBOX_ID_LEN]> {
    let trimmed = raw.trim();
    if trimmed.len() != POBOX_ID_LEN * 2 {
        bail!(
            "invalid msg_id '{trimmed}': expected {} hex characters",
            POBOX_ID_LEN * 2
        );
    }
    let decoded = hex::decode(trimmed).context("invalid hex msg_id")?;
    decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("msg_id must decode to {POBOX_ID_LEN} bytes"))
}

// ---------------------------------------------------------------------------
// Unified fault-isolated JSON message & shout projection (`api.sock` & CLI)
// ---------------------------------------------------------------------------

/// Unified JSON view shared across `api.sock` (`GET /v1/pens/{pen}/messages`,
/// `GET /v1/pens/{pen}/shouts`) and `hogman inbox --watch --json` / `--shouts --json`.
///
/// Security invariants:
/// - `SecretDrop` entries NEVER populate `body` or `body_b64` (metadata only: `byte_len` via
///   `lstat`, `expires_at_unix`, `msg_id`, `sender_peer_id`).
/// - `AgentResult` projection is strictly fault-isolated per item (`envelope_valid: false` +
///   `body_b64` on malformed CBOR, invalid JSON, or JSON nesting depth `> 32`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UnifiedMessageView {
    /// `"dm" | "shout" | "secret_drop" | "agent_result"`
    pub kind: &'static str,
    pub pen: String,
    pub msg_id: String,
    pub sender_peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_at_unix: Option<i64>,
    pub received_at_unix: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shout_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_len: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    pub cursor: String,
}

fn resolve_sender_profile(
    dir: Option<&DirectorySnapshot>,
    sender_peer_id: &str,
) -> (Option<String>, Option<String>) {
    if let Some(d) = dir
        && let Ok(pk) = Ed25519PublicKey::from_hex(sender_peer_id)
        && let Some(profile) = d.members.get(&pk)
    {
        return (Some(profile.handle.clone()), Some(profile.device_name.clone()));
    }
    (None, None)
}

fn composite_cursor(received_at_unix: i64, sender_peer_id: &str, msg_id: &str) -> String {
    format!("{received_at_unix}:{sender_peer_id}:{msg_id}")
}

/// Projects one local `InboxEntry` (`DirectText` -> `"dm"`, `Shout`/`PinnedShout` -> `"shout"`).
pub fn project_inbox_entry(
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    entry: &InboxEntry,
) -> UnifiedMessageView {
    let (sender_handle, sender_device_name) = resolve_sender_profile(dir, &entry.sender_pubkey_hex);
    let (kind, pinned, cursor) = match entry.kind {
        InboxKind::DirectText => (
            "dm",
            None,
            composite_cursor(
                entry.received_at_unix,
                &entry.sender_pubkey_hex,
                &entry.msg_id_hex,
            ),
        ),
        InboxKind::Shout => (
            "shout",
            Some(false),
            entry
                .shout_seq
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    composite_cursor(
                        entry.received_at_unix,
                        &entry.sender_pubkey_hex,
                        &entry.msg_id_hex,
                    )
                }),
        ),
        InboxKind::PinnedShout => (
            "shout",
            Some(true),
            entry
                .shout_seq
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    composite_cursor(
                        entry.received_at_unix,
                        &entry.sender_pubkey_hex,
                        &entry.msg_id_hex,
                    )
                }),
        ),
    };
    UnifiedMessageView {
        kind,
        pen: pen_slug.to_owned(),
        msg_id: entry.msg_id_hex.clone(),
        sender_peer_id: entry.sender_pubkey_hex.clone(),
        sender_handle,
        sender_device_name,
        sent_at_unix: Some(entry.sent_at_unix),
        received_at_unix: entry.received_at_unix,
        shout_seq: entry.shout_seq,
        pinned,
        app: None,
        content_type: None,
        body: Some(serde_json::Value::String(entry.body_text.clone())),
        body_b64: None,
        envelope_valid: None,
        byte_len: Some(entry.body_text.len() as u64),
        expires_at_unix: None,
        cursor,
    }
}

/// Projects one local sealed `SecretDrop` entry strictly as metadata (ZERO plaintext or ciphertext).
pub fn project_sealed_secret_metadata(
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    entry: &SealedSecretIndexEntry,
) -> UnifiedMessageView {
    let (sender_handle, sender_device_name) = resolve_sender_profile(dir, &entry.sender_pubkey_hex);
    let received_at_unix = entry.expires_at_unix.saturating_sub(POBOX_TTL_SECS);
    let byte_len = sealed_secret_size_bytes_metadata_only(
        state_dir,
        group_id,
        &entry.sender_pubkey_hex,
        &entry.msg_id_hex,
    );
    UnifiedMessageView {
        kind: "secret_drop",
        pen: pen_slug.to_owned(),
        msg_id: entry.msg_id_hex.clone(),
        sender_peer_id: entry.sender_pubkey_hex.clone(),
        sender_handle,
        sender_device_name,
        sent_at_unix: None,
        received_at_unix,
        shout_seq: None,
        pinned: None,
        app: None,
        content_type: None,
        body: None,
        body_b64: None,
        envelope_valid: None,
        byte_len,
        expires_at_unix: Some(entry.expires_at_unix),
        cursor: composite_cursor(
            received_at_unix,
            &entry.sender_pubkey_hex,
            &entry.msg_id_hex,
        ),
    }
}

/// Fault-isolated projection of one stored `AgentResult` blob into a [`UnifiedMessageView`].
/// Never returns an error on malformed CBOR, invalid JSON, deep nesting, or unreadable `.bin`
/// files — isolates that single item with `envelope_valid: Some(false)`.
pub fn project_agent_result_meta(
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    meta: &AgentResultMeta,
) -> UnifiedMessageView {
    let (sender_handle, sender_device_name) = resolve_sender_profile(dir, &meta.sender_pubkey_hex);
    let projected = parse_msg_id_hex(&meta.msg_id_hex)
        .ok()
        .and_then(|msg_id| {
            load_agent_result_bytes_in_dir(state_dir, group_id, &meta.sender_pubkey_hex, &msg_id)
                .ok()
                .flatten()
        })
        .map(|raw| project_agent_result(&raw));

    let (app, content_type, body, body_b64, envelope_valid) = match projected {
        Some(p) => (
            p.app.or_else(|| meta.app.clone()),
            p.content_type.or_else(|| meta.content_type.clone()),
            p.body,
            p.body_b64,
            p.envelope_valid,
        ),
        None => (meta.app.clone(), meta.content_type.clone(), None, None, false),
    };

    UnifiedMessageView {
        kind: "agent_result",
        pen: pen_slug.to_owned(),
        msg_id: meta.msg_id_hex.clone(),
        sender_peer_id: meta.sender_pubkey_hex.clone(),
        sender_handle,
        sender_device_name,
        sent_at_unix: Some(meta.sent_at_unix),
        received_at_unix: meta.received_at_unix,
        shout_seq: None,
        pinned: None,
        app,
        content_type,
        body,
        body_b64,
        envelope_valid: Some(envelope_valid),
        byte_len: Some(meta.byte_len as u64),
        expires_at_unix: None,
        cursor: meta.cursor(),
    }
}

enum ParsedMessageCursor {
    Composite {
        received_at_unix: i64,
        sender_peer_id: String,
        msg_id: String,
    },
    SenderMsg {
        sender_peer_id: String,
        msg_id: String,
    },
    MsgId(String),
}

fn is_lower_hex_len(raw: &str, len: usize) -> bool {
    raw.len() == len && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_message_cursor(raw: &str) -> anyhow::Result<ParsedMessageCursor> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("since cursor must not be empty");
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    match parts.as_slice() {
        [ts, sender, msg] => {
            let received_at_unix = ts
                .parse::<i64>()
                .map_err(|_| anyhow::anyhow!("invalid since cursor timestamp"))?;
            if !is_lower_hex_len(sender, 64) {
                bail!("invalid since cursor sender_peer_id: expected 64 lowercase hex chars");
            }
            if !is_lower_hex_len(msg, POBOX_ID_LEN * 2) {
                bail!("invalid since cursor msg_id: expected 32 lowercase hex chars");
            }
            Ok(ParsedMessageCursor::Composite {
                received_at_unix,
                sender_peer_id: (*sender).to_owned(),
                msg_id: (*msg).to_owned(),
            })
        }
        [sender, msg] => {
            if !is_lower_hex_len(sender, 64) {
                bail!("invalid since cursor sender_peer_id: expected 64 lowercase hex chars");
            }
            if !is_lower_hex_len(msg, POBOX_ID_LEN * 2) {
                bail!("invalid since cursor msg_id: expected 32 lowercase hex chars");
            }
            Ok(ParsedMessageCursor::SenderMsg {
                sender_peer_id: (*sender).to_owned(),
                msg_id: (*msg).to_owned(),
            })
        }
        [msg] => {
            if !is_lower_hex_len(msg, POBOX_ID_LEN * 2) {
                bail!(
                    "invalid since cursor: expected 32-hex msg_id, <sender>:<msg_id>, or <ts>:<sender>:<msg_id>"
                );
            }
            Ok(ParsedMessageCursor::MsgId((*msg).to_owned()))
        }
        _ => bail!(
            "invalid since cursor syntax: expected <msg_id>, <sender>:<msg_id>, or <ts>:<sender>:<msg_id>"
        ),
    }
}

/// Queries local decrypted DMs, fault-isolated `AgentResult`s, and metadata-only `SecretDrop`s
/// (and optionally `#pen` shouts when `include_shouts == true` and `app_filter.is_none()`).
///
/// When `app_filter` is `Some(app)`, strictly queries the indexed `agent_results/index.json`
/// via [`list_agent_results_filtered`] and NEVER reads non-matching `.bin` files from disk!
#[allow(clippy::too_many_arguments)]
pub fn query_local_messages(
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    app_filter: Option<&str>,
    since: Option<&str>,
    limit: Option<usize>,
    include_shouts: bool,
) -> anyhow::Result<Vec<UnifiedMessageView>> {
    if let Some(app) = app_filter {
        let metas = list_agent_results_filtered(state_dir, group_id, Some(app), since, limit)?;
        return Ok(metas
            .iter()
            .map(|m| project_agent_result_meta(state_dir, group_id, pen_slug, dir, m))
            .collect());
    }

    let parsed_cursor = since.map(parse_message_cursor).transpose()?;
    let mut items: Vec<UnifiedMessageView> = Vec::new();

    for entry in list_inbox_entries_in_dir(state_dir, group_id)? {
        if include_shouts || entry.kind == InboxKind::DirectText {
            items.push(project_inbox_entry(pen_slug, dir, &entry));
        }
    }
    for sec in list_sealed_secrets_in_dir(state_dir, group_id)? {
        items.push(project_sealed_secret_metadata(
            state_dir, group_id, pen_slug, dir, &sec,
        ));
    }
    let ar_metas = list_agent_results_filtered(state_dir, group_id, None, None, None)?;
    for meta in &ar_metas {
        items.push(project_agent_result_meta(
            state_dir, group_id, pen_slug, dir, meta,
        ));
    }

    items.sort_by(|a, b| {
        a.received_at_unix
            .cmp(&b.received_at_unix)
            .then_with(|| a.sender_peer_id.cmp(&b.sender_peer_id))
            .then_with(|| a.msg_id.cmp(&b.msg_id))
    });

    let mut filtered = match parsed_cursor {
        None => items,
        Some(ParsedMessageCursor::Composite {
            received_at_unix,
            sender_peer_id,
            msg_id,
        }) => items
            .into_iter()
            .filter(|item| {
                (
                    item.received_at_unix,
                    item.sender_peer_id.as_str(),
                    item.msg_id.as_str(),
                ) > (received_at_unix, sender_peer_id.as_str(), msg_id.as_str())
            })
            .collect(),
        Some(ParsedMessageCursor::SenderMsg {
            sender_peer_id,
            msg_id,
        }) => {
            if let Some(pos) = items
                .iter()
                .position(|i| i.sender_peer_id == sender_peer_id && i.msg_id == msg_id)
            {
                items.into_iter().skip(pos + 1).collect()
            } else {
                bail!("since cursor '{sender_peer_id}:{msg_id}' not found in local messages");
            }
        }
        Some(ParsedMessageCursor::MsgId(msg_id)) => {
            if let Some(pos) = items.iter().rposition(|i| i.msg_id == msg_id) {
                items.into_iter().skip(pos + 1).collect()
            } else {
                bail!("since cursor '{msg_id}' not found in local messages");
            }
        }
    };

    if let Some(max_items) = limit {
        filtered.truncate(max_items);
    }
    Ok(filtered)
}

/// Queries local `#pen` shouts sorted ascending by `(shout_seq, received_at_unix, sender, msg_id)`.
///
/// Accepts `since` as either a numeric `shout_seq` (`"5"`), a 32-hex `msg_id`,
/// `<sender>:<msg_id>`, or `<ts>:<sender>:<msg_id>`.
pub fn query_local_shouts(
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    since: Option<&str>,
    limit: Option<usize>,
) -> anyhow::Result<Vec<UnifiedMessageView>> {
    let mut items: Vec<UnifiedMessageView> = list_inbox_entries_in_dir(state_dir, group_id)?
        .into_iter()
        .filter(|e| matches!(e.kind, InboxKind::Shout | InboxKind::PinnedShout))
        .map(|e| project_inbox_entry(pen_slug, dir, &e))
        .collect();

    items.sort_by(|a, b| {
        a.shout_seq
            .cmp(&b.shout_seq)
            .then_with(|| a.received_at_unix.cmp(&b.received_at_unix))
            .then_with(|| a.sender_peer_id.cmp(&b.sender_peer_id))
            .then_with(|| a.msg_id.cmp(&b.msg_id))
    });

    let mut filtered = if let Some(raw_since) = since {
        let trimmed = raw_since.trim();
        if trimmed.is_empty() {
            bail!("since cursor must not be empty");
        }
        if let Ok(seq) = trimmed.parse::<u64>() {
            items
                .into_iter()
                .filter(|i| i.shout_seq.unwrap_or(0) > seq)
                .collect()
        } else {
            match parse_message_cursor(trimmed)? {
                ParsedMessageCursor::Composite {
                    received_at_unix,
                    sender_peer_id,
                    msg_id,
                } => items
                    .into_iter()
                    .filter(|item| {
                        (
                            item.received_at_unix,
                            item.sender_peer_id.as_str(),
                            item.msg_id.as_str(),
                        ) > (received_at_unix, sender_peer_id.as_str(), msg_id.as_str())
                    })
                    .collect(),
                ParsedMessageCursor::SenderMsg {
                    sender_peer_id,
                    msg_id,
                } => {
                    if let Some(pos) = items
                        .iter()
                        .position(|i| i.sender_peer_id == sender_peer_id && i.msg_id == msg_id)
                    {
                        items.into_iter().skip(pos + 1).collect()
                    } else {
                        bail!("since cursor '{sender_peer_id}:{msg_id}' not found in local shouts");
                    }
                }
                ParsedMessageCursor::MsgId(msg_id) => {
                    if let Some(pos) = items.iter().rposition(|i| i.msg_id == msg_id) {
                        items.into_iter().skip(pos + 1).collect()
                    } else {
                        bail!("since cursor '{msg_id}' not found in local shouts");
                    }
                }
            }
        }
    } else {
        items
    };

    if let Some(max_items) = limit {
        filtered.truncate(max_items);
    }
    Ok(filtered)
}

/// Looks up and projects a single committed local message by `(kind, sender_peer_id, msg_id)`.
pub fn lookup_local_message(
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    kind: &str,
    sender_peer_id: &str,
    msg_id_hex: &str,
) -> anyhow::Result<Option<UnifiedMessageView>> {
    match kind {
        "dm" => {
            let found = list_inbox_entries_in_dir(state_dir, group_id)?
                .into_iter()
                .find(|e| {
                    e.kind == InboxKind::DirectText
                        && e.sender_pubkey_hex == sender_peer_id
                        && e.msg_id_hex == msg_id_hex
                });
            Ok(found.map(|e| project_inbox_entry(pen_slug, dir, &e)))
        }
        "shout" => {
            let found = list_inbox_entries_in_dir(state_dir, group_id)?
                .into_iter()
                .find(|e| {
                    matches!(e.kind, InboxKind::Shout | InboxKind::PinnedShout)
                        && e.sender_pubkey_hex == sender_peer_id
                        && e.msg_id_hex == msg_id_hex
                });
            Ok(found.map(|e| project_inbox_entry(pen_slug, dir, &e)))
        }
        "secret_drop" => {
            let found = list_sealed_secrets_in_dir(state_dir, group_id)?
                .into_iter()
                .find(|e| e.sender_pubkey_hex == sender_peer_id && e.msg_id_hex == msg_id_hex);
            Ok(found.map(|e| project_sealed_secret_metadata(state_dir, group_id, pen_slug, dir, &e)))
        }
        "agent_result" => {
            let metas = list_agent_results_filtered(state_dir, group_id, None, None, None)?;
            let found = metas
                .into_iter()
                .find(|m| m.sender_pubkey_hex == sender_peer_id && m.msg_id_hex == msg_id_hex);
            Ok(found.map(|m| project_agent_result_meta(state_dir, group_id, pen_slug, dir, &m)))
        }
        _ => Ok(None),
    }
}
