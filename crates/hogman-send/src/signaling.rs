//! Signed E2EE offer / decline / cancel signaling over Core Primitive #4 (`msg --app hogman.send`).
//!
//! Security invariants:
//! - Uses ONLY `hogman_client_core::app_msg::send_app_msg_via_ipc` and local `PoboxEnvelopeStore`
//!   (zero key material, zero `HotKeychain`, zero `RegistryClient`, zero `hogman-net`).
//! - Redacts `stream_token` in `Debug` and zeroizes sensitive fields on drop.
//! - Immediately wipes & tombstones consumed, declined, cancelled, expired, revoked-sender, or
//!   malformed `hogman.send` blobs via `PoboxEnvelopeStore::delete` (which zero-wipes `.bin`, removes
//!   index entries, and tombstones `(sender_peer_id, msg_id)` in `replay.json`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use hogman_desktop_platform::app_msg::{AppMsgSendParams, send_app_msg_via_ipc};
use hogman_desktop_platform::ephemeral_stream::EphemeralStreamToken;
use hogman_client_core::pobox_query::parse_msg_id_hex;
use hogman_client_core::state::{
    ClientStore, EnvelopeLane, PenLifecycleStatus, PoboxEnvelopeStore,
};
use hogman_dag::pobox::POBOX_ID_LEN;
use hogman_dag::{
    AuthorityState, Ed25519PublicKey, GroupId, format_device_name_for_render,
    sanitize_device_name_for_render,
};

use crate::wire::{SEND_CHUNK_BYTES, SEND_WIRE_VERSION, TransferKind, TransferOffer};
use crate::{PendingOfferSummary, peer_short_fingerprint};

/// Registered E2EE app-message identifier for `hogman-send` signaling (Core Primitive #4).
pub const SEND_SIGNALING_APP: &str = "hogman.send";

/// Signaling JSON schema version (`v: 1`).
pub const SEND_SIGNAL_VERSION: u16 = 1;

/// Bounded timeout for best-effort `cancel` / `decline` notifications so Ctrl-C exits promptly.
const BEST_EFFORT_SIGNAL_TIMEOUT: Duration = Duration::from_secs(3);

/// Stale `decline` message cleanup threshold (`600 s`, matching max ephemeral listener TTL).
const STALE_DECLINE_MAX_AGE_SECS: i64 = 600;

/// Typed JSON signaling payload carried inside `AppEnvelope` (`app = "hogman.send"`).
///
/// Redacts `stream_token` in [`fmt::Debug`] and zeroizes `stream_token` on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SendSignalMessage {
    Offer {
        v: u16,
        transfer_id: String,
        kind: String,
        root_name: String,
        file_count: u32,
        #[serde(default)]
        empty_dir_count: u32,
        total_bytes: u64,
        chunk_size: u32,
        manifest_bytes: u32,
        manifest_blake3: String,
        stream_token: String,
        expires_at_unix: i64,
    },
    Decline {
        v: u16,
        transfer_id: String,
        reason: String,
    },
    Cancel {
        v: u16,
        transfer_id: String,
    },
}

impl Drop for SendSignalMessage {
    fn drop(&mut self) {
        if let Self::Offer { stream_token, .. } = self {
            stream_token.zeroize();
        }
    }
}

impl fmt::Debug for SendSignalMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offer {
                v,
                transfer_id,
                kind,
                root_name,
                file_count,
                empty_dir_count,
                total_bytes,
                chunk_size,
                manifest_bytes,
                manifest_blake3,
                stream_token: _,
                expires_at_unix,
            } => f
                .debug_struct("SendSignalMessage::Offer")
                .field("v", v)
                .field("transfer_id", transfer_id)
                .field("kind", kind)
                .field("root_name", root_name)
                .field("file_count", file_count)
                .field("empty_dir_count", empty_dir_count)
                .field("total_bytes", total_bytes)
                .field("chunk_size", chunk_size)
                .field("manifest_bytes", manifest_bytes)
                .field("manifest_blake3", manifest_blake3)
                .field("stream_token", &"<redacted>")
                .field("expires_at_unix", expires_at_unix)
                .finish(),
            Self::Decline {
                v,
                transfer_id,
                reason,
            } => f
                .debug_struct("SendSignalMessage::Decline")
                .field("v", v)
                .field("transfer_id", transfer_id)
                .field("reason", reason)
                .finish(),
            Self::Cancel { v, transfer_id } => f
                .debug_struct("SendSignalMessage::Cancel")
                .field("v", v)
                .field("transfer_id", transfer_id)
                .finish(),
        }
    }
}

impl SendSignalMessage {
    /// Builds a validated `offer` JSON message from a prepared [`TransferOffer`] and ephemeral
    /// stream capability token.
    pub fn from_offer(
        offer: &TransferOffer,
        stream_token: &EphemeralStreamToken,
        expires_at_unix: i64,
    ) -> anyhow::Result<Self> {
        offer.validate()?;
        let token_hex = stream_token.to_hex();
        Ok(Self::Offer {
            v: SEND_SIGNAL_VERSION,
            transfer_id: hex::encode(offer.transfer_id),
            kind: offer.kind.as_str().to_owned(),
            root_name: offer.root_name.clone(),
            file_count: offer.file_count,
            empty_dir_count: offer.empty_dir_count,
            total_bytes: offer.total_bytes,
            chunk_size: offer.chunk_size,
            manifest_bytes: offer.manifest_bytes,
            manifest_blake3: hex::encode(offer.manifest_blake3),
            stream_token: token_hex.to_string(),
            expires_at_unix,
        })
    }

    /// Builds a `decline` JSON message.
    pub fn decline(transfer_id_hex: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Decline {
            v: SEND_SIGNAL_VERSION,
            transfer_id: transfer_id_hex.into(),
            reason: reason.into(),
        }
    }

    /// Builds a `cancel` JSON message.
    pub fn cancel(transfer_id_hex: impl Into<String>) -> Self {
        Self::Cancel {
            v: SEND_SIGNAL_VERSION,
            transfer_id: transfer_id_hex.into(),
        }
    }

    /// Validates an `Offer` variant and extracts its typed [`TransferOffer`],
    /// [`EphemeralStreamToken`], and `expires_at_unix`.
    pub fn parse_offer(&self) -> anyhow::Result<(TransferOffer, EphemeralStreamToken, i64)> {
        let Self::Offer {
            v,
            transfer_id,
            kind,
            root_name,
            file_count,
            empty_dir_count,
            total_bytes,
            chunk_size,
            manifest_bytes,
            manifest_blake3,
            stream_token,
            expires_at_unix,
        } = self
        else {
            bail!("expected SendSignalMessage::Offer");
        };

        if *v != SEND_SIGNAL_VERSION {
            bail!("unsupported hogman.send signal version {v}");
        }
        let tid_bytes = decode_fixed_lower_hex::<16>(transfer_id)
            .context("invalid transfer_id in hogman.send offer")?;
        let kind_enum = TransferKind::parse_str(kind)
            .ok_or_else(|| anyhow::anyhow!("invalid transfer kind {kind:?}"))?;
        let mhash_bytes = decode_fixed_lower_hex::<32>(manifest_blake3)
            .context("invalid manifest_blake3 in hogman.send offer")?;
        let token = EphemeralStreamToken::from_hex(stream_token)
            .map_err(|err| anyhow::anyhow!("invalid stream_token in hogman.send offer: {err}"))?;
        if *chunk_size != SEND_CHUNK_BYTES as u32 {
            bail!("invalid chunk_size {chunk_size} (expected {SEND_CHUNK_BYTES})");
        }
        let offer = TransferOffer {
            version: SEND_WIRE_VERSION,
            transfer_id: tid_bytes,
            kind: kind_enum,
            root_name: root_name.clone(),
            file_count: *file_count,
            empty_dir_count: *empty_dir_count,
            total_bytes: *total_bytes,
            chunk_size: *chunk_size,
            manifest_bytes: *manifest_bytes,
            manifest_blake3: mhash_bytes,
        };
        offer.validate()?;
        Ok((offer, token, *expires_at_unix))
    }
}

fn decode_fixed_lower_hex<const N: usize>(raw: &str) -> anyhow::Result<[u8; N]> {
    if raw.len() != N * 2 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        bail!("expected {} lowercase hex characters", N * 2);
    }
    let decoded = hex::decode(raw)?;
    decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected {N} decoded bytes"))
}

/// Verified Layer-0 authorization check for a remote sender/recipient device (ZERO `is_host`).
pub fn is_authorized_transfer_peer(
    state: &AuthorityState,
    local_pk: &Ed25519PublicKey,
    remote_pk: &Ed25519PublicKey,
) -> bool {
    !state.is_frozen()
        && !state.is_pending_delete()
        && remote_pk != local_pk
        && !state.revoked_pubkeys().contains(local_pk)
        && !state.revoked_pubkeys().contains(remote_pk)
        && state
            .active_devices()
            .get(local_pk)
            .is_some_and(|d| d.key_alg >= state.min_sig_alg())
        && state
            .active_devices()
            .get(remote_pk)
            .is_some_and(|d| d.key_alg >= state.min_sig_alg())
}

/// Validated, live pending incoming transfer offer loaded from `PoboxEnvelopeStore` (`hogman.send`).
///
/// Redacts `stream_token` in [`fmt::Debug`].
#[derive(Clone)]
pub struct PendingOfferRecord {
    pub pen_slug: String,
    pub group_id: GroupId,
    pub msg_id: [u8; POBOX_ID_LEN],
    pub sender_peer_id: Ed25519PublicKey,
    pub sender_handle: Option<String>,
    pub sender_device_name: Option<String>,
    pub sender_fingerprint: String,
    pub offer: TransferOffer,
    pub stream_token: EphemeralStreamToken,
    pub expires_at_unix: i64,
}

impl fmt::Debug for PendingOfferRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingOfferRecord")
            .field("pen_slug", &self.pen_slug)
            .field("group_id", &self.group_id.to_hex())
            .field("msg_id", &hex::encode(self.msg_id))
            .field("sender_peer_id", &self.sender_peer_id.to_hex())
            .field("offer", &self.offer)
            .field("stream_token", &self.stream_token)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

impl PendingOfferRecord {
    /// Returns the 32-char lowercase hex `transfer_id`.
    pub fn transfer_id_hex(&self) -> String {
        hex::encode(self.offer.transfer_id)
    }

    /// Converts this record into a token-free display [`PendingOfferSummary`].
    pub fn to_summary(&self, now_unix: i64) -> PendingOfferSummary {
        PendingOfferSummary {
            pen_slug: self.pen_slug.clone(),
            group_id: self.group_id.to_hex(),
            transfer_id: self.transfer_id_hex(),
            sender_peer_id: self.sender_peer_id.to_hex(),
            sender_handle: self.sender_handle.clone(),
            sender_device_name: self.sender_device_name.clone(),
            sender_fingerprint: self.sender_fingerprint.clone(),
            kind: self.offer.kind.as_str().to_owned(),
            root_name: self.offer.root_name.clone(),
            file_count: self.offer.file_count,
            empty_dir_count: self.offer.empty_dir_count,
            total_bytes: self.offer.total_bytes,
            expires_at_unix: self.expires_at_unix,
            remaining_ttl_secs: self.expires_at_unix.saturating_sub(now_unix).max(0) as u64,
        }
    }
}

/// Immediately zero-wipes and replay-tombstones one envelope blob via `PoboxEnvelopeStore::delete`.
pub fn wipe_signal_blob(
    state_dir: &Path,
    group_id: &GroupId,
    sender_peer_id: &Ed25519PublicKey,
    msg_id: &[u8; POBOX_ID_LEN],
) -> anyhow::Result<bool> {
    Ok(PoboxEnvelopeStore::new(state_dir, *group_id).delete(sender_peer_id, msg_id)?)
}

/// Loads all valid, unexpired, uncancelled `hogman.send` offers from `PoboxEnvelopeStore` across
/// active pens (optionally filtered to `group_filter`), immediately wiping + tombstoning
/// expired, cancelled, revoked-sender, and malformed blobs!
pub fn load_and_prune_pending_offers(
    state_dir: &Path,
    group_filter: Option<&GroupId>,
    now_unix: i64,
) -> anyhow::Result<Vec<PendingOfferRecord>> {
    load_pending_offers_inner(state_dir, group_filter, now_unix, true)
}

/// Strictly read-only variant of [`load_and_prune_pending_offers`] for inspection (`hogman inbox`,
/// `hogman inbox --file`): loads all valid, unexpired, uncancelled `hogman.send` offers without
/// deleting any envelope blobs or writing any replay tombstones to disk.
pub fn load_pending_offers_readonly(
    state_dir: &Path,
    group_filter: Option<&GroupId>,
    now_unix: i64,
) -> anyhow::Result<Vec<PendingOfferRecord>> {
    load_pending_offers_inner(state_dir, group_filter, now_unix, false)
}

fn load_pending_offers_inner(
    state_dir: &Path,
    group_filter: Option<&GroupId>,
    now_unix: i64,
    prune: bool,
) -> anyhow::Result<Vec<PendingOfferRecord>> {
    let store = ClientStore::open_readonly(state_dir.to_path_buf())?;
    let pens: Vec<_> = store
        .list_pens()
        .into_iter()
        .filter(|p| matches!(p.status, PenLifecycleStatus::Active))
        .filter(|p| group_filter.is_none_or(|g| g == &p.group_id))
        .cloned()
        .collect();

    let mut out = Vec::new();
    for rec in pens {
        let authority = store.load_pen_authority_log_readonly(&rec.group_id)?;
        let env_store = PoboxEnvelopeStore::new(state_dir, rec.group_id);
        let metas = env_store.list_filtered(
            Some(EnvelopeLane::Direct),
            Some(SEND_SIGNALING_APP),
            None,
            None,
        )?;
        if metas.is_empty() {
            continue;
        }

        let mut cancelled: HashSet<(Ed25519PublicKey, [u8; 16])> = HashSet::new();
        let mut raw_offers: Vec<PendingOfferRecord> = Vec::new();
        let mut to_wipe: Vec<(Ed25519PublicKey, [u8; POBOX_ID_LEN])> = Vec::new();

        for meta in &metas {
            let Ok(sender_pk) = Ed25519PublicKey::from_hex(&meta.sender_pubkey_hex) else {
                continue;
            };
            let Ok(msg_id) = parse_msg_id_hex(&meta.msg_id_hex) else {
                continue;
            };

            let authorized = authority
                .as_ref()
                .is_some_and(|st| is_authorized_transfer_peer(st, &rec.device_pubkey, &sender_pk));
            if !authorized {
                if prune {
                    to_wipe.push((sender_pk, msg_id));
                }
                continue;
            }

            let raw_opt = env_store.load_payload(&meta.sender_pubkey_hex, &msg_id)?;
            let Some(raw) = raw_opt else {
                if prune {
                    to_wipe.push((sender_pk, msg_id));
                }
                continue;
            };

            let parsed_msg = serde_json::from_slice::<SendSignalMessage>(&raw).ok();

            let Some(msg) = parsed_msg else {
                if prune {
                    to_wipe.push((sender_pk, msg_id));
                }
                continue;
            };

            match msg {
                SendSignalMessage::Offer { .. } => {
                    let Ok((offer, stream_token, expires_at_unix)) = msg.parse_offer() else {
                        if prune {
                            to_wipe.push((sender_pk, msg_id));
                        }
                        continue;
                    };
                    if expires_at_unix <= now_unix {
                        if prune {
                            to_wipe.push((sender_pk, msg_id));
                        }
                        continue;
                    }
                    let profile = rec.directory.as_ref().and_then(|d| d.members.get(&sender_pk));
                    raw_offers.push(PendingOfferRecord {
                        pen_slug: rec.pen_slug.clone(),
                        group_id: rec.group_id,
                        msg_id,
                        sender_peer_id: sender_pk,
                        sender_handle: profile
                            .map(|p| sanitize_device_name_for_render(&p.handle)),
                        sender_device_name: profile
                            .map(|p| format_device_name_for_render(&p.device_name, &sender_pk)),
                        sender_fingerprint: peer_short_fingerprint(&sender_pk),
                        offer,
                        stream_token,
                        expires_at_unix,
                    });
                }
                SendSignalMessage::Cancel { v, ref transfer_id } => {
                    if v == SEND_SIGNAL_VERSION
                        && let Ok(tid) = decode_fixed_lower_hex::<16>(transfer_id)
                    {
                        cancelled.insert((sender_pk, tid));
                    }
                    if prune {
                        to_wipe.push((sender_pk, msg_id));
                    }
                }
                SendSignalMessage::Decline { .. } => {
                    // Leave recent declines for active senders to consume, but sweep stale ones.
                    if prune
                        && now_unix.saturating_sub(meta.received_at_unix)
                            > STALE_DECLINE_MAX_AGE_SECS
                    {
                        to_wipe.push((sender_pk, msg_id));
                    }
                }
            }
        }

        // Deduplicate by `(sender_peer_id, transfer_id)`, keeping the newest msg_id and wiping
        // cancelled or duplicate offers immediately when `prune == true`.
        let mut deduped: HashMap<(Ed25519PublicKey, [u8; 16]), PendingOfferRecord> = HashMap::new();
        for offer_rec in raw_offers {
            let key = (offer_rec.sender_peer_id, offer_rec.offer.transfer_id);
            if cancelled.contains(&key) {
                if prune {
                    to_wipe.push((offer_rec.sender_peer_id, offer_rec.msg_id));
                }
                continue;
            }
            if let Some(prev) = deduped.insert(key, offer_rec)
                && prune
            {
                to_wipe.push((prev.sender_peer_id, prev.msg_id));
            }
        }

        if prune {
            for (sender_pk, msg_id) in to_wipe {
                let _ = wipe_signal_blob(state_dir, &rec.group_id, &sender_pk, &msg_id);
            }
        }

        out.extend(deduped.into_values());
    }

    out.sort_by(|a, b| {
        a.expires_at_unix
            .cmp(&b.expires_at_unix)
            .then_with(|| a.offer.transfer_id.cmp(&b.offer.transfer_id))
    });
    Ok(out)
}

/// Checks `PoboxEnvelopeStore` on the sender side for a `Decline` message from
/// `expected_recipient` matching `transfer_id_hex`. If found, immediately wipes + tombstones
/// the blob and returns `Ok(Some(reason))`.
pub fn consume_matching_decline(
    state_dir: &Path,
    group_id: &GroupId,
    expected_recipient: &Ed25519PublicKey,
    transfer_id_hex: &str,
) -> anyhow::Result<Option<String>> {
    let env_store = PoboxEnvelopeStore::new(state_dir, *group_id);
    let metas = env_store.list_filtered(
        Some(EnvelopeLane::Direct),
        Some(SEND_SIGNALING_APP),
        None,
        None,
    )?;
    let expected_hex = expected_recipient.to_hex();
    for meta in metas {
        if meta.sender_pubkey_hex != expected_hex {
            continue;
        }
        let Ok(msg_id) = parse_msg_id_hex(&meta.msg_id_hex) else {
            continue;
        };
        let Some(raw) = env_store.load_payload(&meta.sender_pubkey_hex, &msg_id)? else {
            continue;
        };
        let Some(msg) = serde_json::from_slice::<SendSignalMessage>(&raw).ok() else {
            continue;
        };
        if let SendSignalMessage::Decline {
            v,
            ref transfer_id,
            ref reason,
        } = msg
            && v == SEND_SIGNAL_VERSION
            && transfer_id.eq_ignore_ascii_case(transfer_id_hex)
        {
            let reason_owned = reason.clone();
            let _ = wipe_signal_blob(state_dir, group_id, expected_recipient, &msg_id);
            return Ok(Some(reason_owned));
        }
    }
    Ok(None)
}

/// Sends a signed E2EE `hogman.send` signaling JSON message via `hogman daemon`'s `app_msg_send`
/// IPC helper (zero key material in `hogman-send`).
pub async fn send_signal_message(
    ipc_path: &Path,
    group_id: GroupId,
    recipient_peer_id: Ed25519PublicKey,
    msg: &SendSignalMessage,
) -> anyhow::Result<()> {
    let payload = serde_json::to_vec(msg)?;
    let params = AppMsgSendParams::new(group_id, recipient_peer_id, SEND_SIGNALING_APP, payload);
    send_app_msg_via_ipc(ipc_path, &params)
        .await
        .map_err(|err| anyhow::anyhow!("failed delivering hogman.send signaling message: {err}"))?;
    Ok(())
}

/// Best-effort bounded send of a `cancel` message on sender Ctrl-C or offer expiry.
pub async fn send_cancel_best_effort(
    ipc_path: &Path,
    group_id: GroupId,
    recipient_peer_id: Ed25519PublicKey,
    transfer_id_hex: &str,
) {
    let msg = SendSignalMessage::cancel(transfer_id_hex);
    let _ = tokio::time::timeout(
        BEST_EFFORT_SIGNAL_TIMEOUT,
        send_signal_message(ipc_path, group_id, recipient_peer_id, &msg),
    )
    .await;
}

/// Immediately wipes + tombstones the local offer blob and sends a best-effort E2EE `decline`
/// message back to the sender via `app_msg_send`.
pub async fn decline_and_wipe_offer(
    state_dir: &Path,
    ipc_path: &Path,
    record: &PendingOfferRecord,
    reason: &str,
) -> anyhow::Result<()> {
    let _ = wipe_signal_blob(
        state_dir,
        &record.group_id,
        &record.sender_peer_id,
        &record.msg_id,
    )?;
    let msg = SendSignalMessage::decline(record.transfer_id_hex(), reason);
    let _ = tokio::time::timeout(
        BEST_EFFORT_SIGNAL_TIMEOUT,
        send_signal_message(ipc_path, record.group_id, record.sender_peer_id, &msg),
    )
    .await;
    Ok(())
}
