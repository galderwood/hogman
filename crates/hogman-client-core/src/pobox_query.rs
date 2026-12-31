//! Pure read-only PO Box local envelope projection and shared send outcome types
//! (`api.sock`, CLI `inbox`, and `hogman-client-ops`).
//!
//! Strictly hot-only: zero cold owner-key custody, zero network I/O, and zero JSON/MIME parsing
//! of untrusted peer payloads.

use std::path::Path;

use anyhow::{Context, bail};

use hogman_dag::pobox::POBOX_ID_LEN;
use hogman_dag::{DirectorySnapshot, Ed25519PublicKey, GroupId};

use crate::registry_client::PoboxDirectRejection;
use crate::state::{EnvelopeLane, EnvelopeMeta, PoboxEnvelopeStore};

/// Recipient selector for direct PO Box messaging: either member-handle fan-out to all
/// active non-revoked devices of `@handle` (`app == "dm"` only), or mandatory single-device
/// targeting by verified [`Ed25519PublicKey`] (required for all non-`"dm"` app namespaces).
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

/// Outcome of sending a direct PO Box envelope to a member handle's active devices or one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendDirectOutcome {
    pub target_devices: Vec<Ed25519PublicKey>,
    pub accepted_msg_ids: Vec<[u8; POBOX_ID_LEN]>,
    /// Deduplicated verified recipient devices whose sent `msg_id` was accepted by the registry
    /// and NOT present in `rejected` (fail-closed; unknown/forged `msg_id`s are ignored).
    pub accepted_devices: Vec<Ed25519PublicKey>,
    pub rejected: Vec<PoboxDirectRejection>,
}

/// Outcome of posting a `GMK`-encrypted `#pen` shout envelope (regular or owner-pinned).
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
// Unified local PO Box envelope projection (`api.sock` & CLI)
// ---------------------------------------------------------------------------

/// Unified JSON view shared across `api.sock` (`GET /v1/pens/{pen}/messages`,
/// `GET /v1/pens/{pen}/shouts`) and `hogman inbox` (`--watch`, `--shouts`, `read`).
///
/// Payloads are opaque bytes (`payload_b64`, plus `text` convenience projection when valid UTF-8).
/// Never runs untrusted JSON/MIME parsers over peer payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EnvelopeView {
    pub lane: EnvelopeLane,
    pub pen: String,
    pub app: String,
    pub msg_id: String,
    pub sender_peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_device_name: Option<String>,
    pub sent_at_unix: i64,
    pub received_at_unix: i64,
    pub expires_at_unix: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shout_seq: Option<u64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub pinned: bool,
    pub byte_len: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_b64: Option<String>,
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

/// Fault-isolated projection of one stored [`EnvelopeMeta`] + its `.bin` payload into an
/// [`EnvelopeView`]. Missing/unreadable `.bin` files isolate cleanly with `text: None, payload_b64: None`.
pub fn project_envelope_meta(
    env_store: &PoboxEnvelopeStore,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    meta: &EnvelopeMeta,
) -> EnvelopeView {
    let (sender_handle, sender_device_name) = resolve_sender_profile(dir, &meta.sender_pubkey_hex);
    let raw_payload = parse_msg_id_hex(&meta.msg_id_hex)
        .ok()
        .and_then(|msg_id| {
            env_store
                .load_payload(&meta.sender_pubkey_hex, &msg_id)
                .ok()
                .flatten()
        });

    let (text, payload_b64) = match raw_payload {
        Some(bytes) => {
            let text = std::str::from_utf8(bytes.as_slice())
                .ok()
                .map(str::to_owned);
            let b64 = data_encoding::BASE64.encode(bytes.as_slice());
            (text, Some(b64))
        }
        None => (None, None),
    };

    EnvelopeView {
        lane: meta.lane,
        pen: pen_slug.to_owned(),
        app: meta.app.clone(),
        msg_id: meta.msg_id_hex.clone(),
        sender_peer_id: meta.sender_pubkey_hex.clone(),
        sender_handle,
        sender_device_name,
        sent_at_unix: meta.sent_at_unix,
        received_at_unix: meta.received_at_unix,
        expires_at_unix: meta.expires_at_unix,
        shout_seq: meta.shout_seq,
        pinned: meta.pinned,
        byte_len: meta.byte_len,
        text,
        payload_b64,
        cursor: meta.cursor(),
    }
}

/// Queries locally persisted PO Box envelopes with optional `lane`, `app`, `since`, and `limit`
/// filters. Filters strictly against `envelopes/index.json` FIRST and only loads `.bin` files
/// for the matching result slice.
#[allow(clippy::too_many_arguments)]
pub fn query_local_envelopes(
    state_dir: &Path,
    group_id: &GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    lane_filter: Option<EnvelopeLane>,
    app_filter: Option<&str>,
    since: Option<&str>,
    limit: Option<usize>,
) -> anyhow::Result<Vec<EnvelopeView>> {
    let env_store = PoboxEnvelopeStore::new(state_dir, *group_id);
    let metas = env_store.list_filtered(lane_filter, app_filter, since, limit)?;
    Ok(metas
        .iter()
        .map(|m| project_envelope_meta(&env_store, pen_slug, dir, m))
        .collect())
}

/// Looks up and projects a single locally persisted PO Box envelope by
/// `(sender_peer_id, msg_id_hex)`.
pub fn lookup_local_envelope(
    state_dir: &Path,
    group_id: &GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    sender_peer_id: &str,
    msg_id_hex: &str,
) -> anyhow::Result<Option<EnvelopeView>> {
    let env_store = PoboxEnvelopeStore::new(state_dir, *group_id);
    let found = env_store
        .list()?
        .into_iter()
        .find(|m| m.sender_pubkey_hex == sender_peer_id && m.msg_id_hex == msg_id_hex);
    Ok(found.map(|m| project_envelope_meta(&env_store, pen_slug, dir, &m)))
}
