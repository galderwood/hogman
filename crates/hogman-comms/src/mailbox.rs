//! Atomic compare-and-swap (CAS) blind mailbox contract and in-memory
//! reference implementation storing only opaque padded [`SealedEnvelope`]s.

#[cfg(any(test, feature = "test-util"))]
use std::collections::{BTreeMap, HashMap};
#[cfg(any(test, feature = "test-util"))]
use std::sync::Mutex;

#[cfg(any(test, feature = "test-util"))]
use hogman_dag::CanonicalCbor;
use serde::{Deserialize, Serialize};

use crate::Result;
#[cfg(any(test, feature = "test-util"))]
use crate::envelope::AEAD_TAG_LEN;
use crate::envelope::{MailboxId, SealedEnvelope, WelcomeTag};
#[cfg(any(test, feature = "test-util"))]
use crate::{COMMS_PROTOCOL_VERSION, CommsError, ENVELOPE_PAD_BLOCK_BYTES, MAX_WIRE_FRAME_BYTES};

/// Maximum number of distinct rooms retained by a blind mailbox.
pub const MAX_MAILBOX_ROOMS: usize = 512;

/// Maximum number of sequenced envelopes retained per mailbox room.
pub const MAX_ENVELOPES_PER_ROOM: usize = 1_024;

/// Maximum number of welcome envelopes accepted in a single commit batch.
pub const MAX_WELCOMES_PER_BATCH: usize = 500;

/// Maximum number of pending welcome envelopes retained per mailbox room.
pub const MAX_WELCOMES_PER_ROOM: usize = 1_024;

/// Maximum number of per-recipient ack cursors tracked per mailbox room.
pub const MAX_ACK_CURSORS_PER_ROOM: usize = 512;

/// Maximum number of sequenced envelopes returned by a single [`MailboxTransport::fetch`] call.
pub const MAX_FETCH_LIMIT: usize = 256;

/// Maximum number of winning envelopes returned inside [`CommitOutcome::Conflict`].
pub const MAX_CONFLICT_ENVELOPES: usize = 256;

/// Maximum number of empty-room `(current_epoch, next_seq)` tombstones retained across pruning.
pub const MAX_MAILBOX_TOMBSTONES: usize = 4_096;

/// Welcome envelope addressed to a blinded per-recipient [`WelcomeTag`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientWelcome {
    pub recipient_tag: WelcomeTag,
    pub envelope: SealedEnvelope,
}

/// Sequenced opaque envelope stored inside a blind mailbox room log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencedEnvelope {
    pub seq: u64,
    pub epoch: u64,
    pub received_at_unix: i64,
    pub envelope: SealedEnvelope,
}

/// Atomic CAS commit request advancing a blind mailbox room's epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRequest {
    pub mailbox_id: MailboxId,
    pub expected_epoch: u64,
    pub envelope: SealedEnvelope,
    pub welcomes: Vec<RecipientWelcome>,
    pub received_at_unix: i64,
}

/// Result of an atomic CAS [`MailboxTransport::commit`] attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitOutcome {
    Committed {
        epoch: u64,
        seq: u64,
    },
    Conflict {
        current_epoch: u64,
        /// Earliest contiguous winning envelopes with `epoch >= expected_epoch`,
        /// capped at [`MAX_CONFLICT_ENVELOPES`] entries.
        winning_envelopes: Vec<SequencedEnvelope>,
    },
}

/// Request appending an opaque application message envelope to a mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendMessageRequest {
    pub mailbox_id: MailboxId,
    pub epoch: u64,
    pub envelope: SealedEnvelope,
    pub received_at_unix: i64,
}

/// Cursor-based fetch request for envelopes strictly after `after_seq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRequest {
    pub mailbox_id: MailboxId,
    pub after_seq: u64,
    pub limit: usize,
}

/// Per-recipient acknowledgement advancing the blinded welcome delivery cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckRequest {
    pub mailbox_id: MailboxId,
    pub recipient_tag: WelcomeTag,
    pub up_to_seq: u64,
}

/// Transport-agnostic blind mailbox storage and atomic CAS commit contract.
///
/// Implementations MUST guarantee that each room's `current_epoch` and `seq`
/// are strictly monotonic and never go backwards, even across TTL expiry or
/// room pruning. If tombstone capacity is exhausted, implementations MUST fail
/// closed rather than evicting older tombstones and resetting a pruned room's
/// cursor to `(0, 0)`.
///
/// Production network servers implementing this trait MUST authenticate callers
/// and assign server-side timestamps (never trusting caller-supplied
/// `received_at_unix` or unvalidated `epoch` values).
pub trait MailboxTransport {
    /// Atomically commits an epoch-advancing envelope and optional recipient welcomes.
    fn commit(&self, req: CommitRequest) -> Result<CommitOutcome>;

    /// Appends an opaque application message envelope whose `req.epoch` matches
    /// the room's current epoch (`0` before the first commit), and returns its
    /// sequenced record.
    fn append_message(&self, req: AppendMessageRequest) -> Result<SequencedEnvelope>;

    /// Returns up to `req.limit` (capped at [`MAX_FETCH_LIMIT`]) sequenced envelopes
    /// with `seq > req.after_seq`.
    fn fetch(&self, req: FetchRequest) -> Result<Vec<SequencedEnvelope>>;

    /// Returns up to [`MAX_FETCH_LIMIT`] unacknowledged welcome envelopes stored
    /// for `(mailbox_id, recipient_tag)`.
    fn fetch_welcomes(
        &self,
        mailbox_id: MailboxId,
        recipient_tag: WelcomeTag,
    ) -> Result<Vec<SealedEnvelope>>;

    /// Advances the acknowledgement cursor for `(mailbox_id, recipient_tag)`.
    fn ack(&self, req: AckRequest) -> Result<()>;

    /// Removes envelopes whose age (`now_unix - received_at_unix`) is at least `ttl_secs`
    /// and returns the number of envelopes removed.
    fn prune_expired(&self, now_unix: i64, ttl_secs: i64) -> Result<usize>;
}

#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone, Copy)]
struct RoomCursor {
    current_epoch: u64,
    next_seq: u64,
}

#[cfg(any(test, feature = "test-util"))]
#[derive(Debug)]
struct StoredWelcome {
    seq: u64,
    received_at_unix: i64,
    envelope: SealedEnvelope,
}

#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Default)]
struct MailboxRoom {
    current_epoch: u64,
    next_seq: u64,
    envelopes: Vec<SequencedEnvelope>,
    welcomes: BTreeMap<WelcomeTag, Vec<StoredWelcome>>,
    acked_up_to: BTreeMap<WelcomeTag, u64>,
}

#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Default)]
struct MailboxState {
    rooms: HashMap<MailboxId, MailboxRoom>,
    tombstones: BTreeMap<MailboxId, RoomCursor>,
}

#[cfg(any(test, feature = "test-util"))]
impl MailboxState {
    fn cursor_for(&self, mailbox_id: &MailboxId) -> RoomCursor {
        if let Some(room) = self.rooms.get(mailbox_id) {
            return RoomCursor {
                current_epoch: room.current_epoch,
                next_seq: room.next_seq,
            };
        }
        self.tombstones
            .get(mailbox_id)
            .copied()
            .unwrap_or(RoomCursor {
                current_epoch: 0,
                next_seq: 0,
            })
    }

    fn record_tombstone(&mut self, mailbox_id: MailboxId, cursor: RoomCursor) {
        if cursor.current_epoch == 0 && cursor.next_seq == 0 {
            return;
        }
        self.tombstones.insert(mailbox_id, cursor);
    }

    fn ensure_room(&mut self, mailbox_id: MailboxId) -> Result<&mut MailboxRoom> {
        if !self.rooms.contains_key(&mailbox_id) {
            let cursor = match self.tombstones.remove(&mailbox_id) {
                Some(cursor) => cursor,
                None => {
                    if self.tombstones.len() >= MAX_MAILBOX_TOMBSTONES {
                        return Err(CommsError::Mailbox(
                            "mailbox tombstone capacity reached".to_owned(),
                        ));
                    }
                    RoomCursor {
                        current_epoch: 0,
                        next_seq: 0,
                    }
                }
            };
            self.rooms.insert(
                mailbox_id,
                MailboxRoom {
                    current_epoch: cursor.current_epoch,
                    next_seq: cursor.next_seq,
                    ..MailboxRoom::default()
                },
            );
        }
        Ok(self.rooms.get_mut(&mailbox_id).expect("room just inserted"))
    }
}

/// Thread-safe in-memory [`MailboxTransport`] implementation for tests and local harnesses.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Default)]
pub struct InMemoryBlindMailbox {
    state: Mutex<MailboxState>,
}

#[cfg(any(test, feature = "test-util"))]
impl InMemoryBlindMailbox {
    /// Creates an empty in-memory blind mailbox.
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(any(test, feature = "test-util"))]
fn validate_envelope_for_mailbox(mailbox_id: MailboxId, envelope: &SealedEnvelope) -> Result<()> {
    if envelope.mailbox_id != mailbox_id {
        return Err(CommsError::Mailbox(
            "envelope mailbox_id does not match target mailbox".to_owned(),
        ));
    }
    if envelope.version != COMMS_PROTOCOL_VERSION {
        return Err(CommsError::Mailbox(format!(
            "unsupported envelope version {} (expected {COMMS_PROTOCOL_VERSION})",
            envelope.version
        )));
    }
    if envelope.ciphertext.len() > MAX_WIRE_FRAME_BYTES {
        return Err(CommsError::Mailbox(format!(
            "envelope ciphertext size {} exceeds maximum {MAX_WIRE_FRAME_BYTES}",
            envelope.ciphertext.len()
        )));
    }
    let min_ct_len = ENVELOPE_PAD_BLOCK_BYTES + AEAD_TAG_LEN;
    if envelope.ciphertext.len() < min_ct_len {
        return Err(CommsError::Mailbox(format!(
            "envelope ciphertext too short: {} bytes (min {min_ct_len})",
            envelope.ciphertext.len()
        )));
    }
    let padded_len = envelope.ciphertext.len() - AEAD_TAG_LEN;
    if !padded_len.is_multiple_of(ENVELOPE_PAD_BLOCK_BYTES) {
        return Err(CommsError::Mailbox(format!(
            "envelope padded length {padded_len} is not a multiple of {ENVELOPE_PAD_BLOCK_BYTES}"
        )));
    }
    let encoded_len = envelope
        .to_canonical_cbor()
        .map_err(CommsError::from)?
        .len();
    if encoded_len > MAX_WIRE_FRAME_BYTES {
        return Err(CommsError::Mailbox(format!(
            "serialized envelope size {encoded_len} exceeds maximum {MAX_WIRE_FRAME_BYTES}"
        )));
    }
    Ok(())
}

#[cfg(any(test, feature = "test-util"))]
impl MailboxTransport for InMemoryBlindMailbox {
    fn commit(&self, req: CommitRequest) -> Result<CommitOutcome> {
        if req.welcomes.len() > MAX_WELCOMES_PER_BATCH {
            return Err(CommsError::Mailbox(format!(
                "welcome batch size {} exceeds maximum {MAX_WELCOMES_PER_BATCH}",
                req.welcomes.len()
            )));
        }
        validate_envelope_for_mailbox(req.mailbox_id, &req.envelope)?;
        for welcome in &req.welcomes {
            validate_envelope_for_mailbox(req.mailbox_id, &welcome.envelope)?;
        }

        let mut state = self
            .state
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;
        if !state.rooms.contains_key(&req.mailbox_id) && state.rooms.len() >= MAX_MAILBOX_ROOMS {
            return Err(CommsError::Mailbox(format!(
                "mailbox room capacity exceeded (max {MAX_MAILBOX_ROOMS})"
            )));
        }

        let cursor = state.cursor_for(&req.mailbox_id);
        if req.expected_epoch != cursor.current_epoch {
            let winning_envelopes = state
                .rooms
                .get(&req.mailbox_id)
                .map(|r| {
                    r.envelopes
                        .iter()
                        .filter(|entry| entry.epoch >= req.expected_epoch)
                        .take(MAX_CONFLICT_ENVELOPES)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            return Ok(CommitOutcome::Conflict {
                current_epoch: cursor.current_epoch,
                winning_envelopes,
            });
        }

        if let Some(room) = state.rooms.get(&req.mailbox_id) {
            if room.envelopes.len() >= MAX_ENVELOPES_PER_ROOM {
                return Err(CommsError::Mailbox(format!(
                    "room envelope capacity exceeded (max {MAX_ENVELOPES_PER_ROOM})"
                )));
            }
            let existing_welcomes: usize = room.welcomes.values().map(Vec::len).sum();
            if existing_welcomes
                .checked_add(req.welcomes.len())
                .is_none_or(|n| n > MAX_WELCOMES_PER_ROOM)
            {
                return Err(CommsError::Mailbox(format!(
                    "room welcome capacity exceeded (max {MAX_WELCOMES_PER_ROOM})"
                )));
            }
        } else if req.welcomes.len() > MAX_WELCOMES_PER_ROOM {
            return Err(CommsError::Mailbox(format!(
                "room welcome capacity exceeded (max {MAX_WELCOMES_PER_ROOM})"
            )));
        }

        let new_epoch = cursor
            .current_epoch
            .checked_add(1)
            .ok_or_else(|| CommsError::Mailbox("mailbox epoch overflow".to_owned()))?;
        let seq = cursor
            .next_seq
            .checked_add(1)
            .ok_or_else(|| CommsError::Mailbox("mailbox sequence overflow".to_owned()))?;

        let room = state.ensure_room(req.mailbox_id)?;
        room.current_epoch = new_epoch;
        room.next_seq = seq;
        room.envelopes.push(SequencedEnvelope {
            seq,
            epoch: new_epoch,
            received_at_unix: req.received_at_unix,
            envelope: req.envelope,
        });

        for welcome in req.welcomes {
            room.welcomes
                .entry(welcome.recipient_tag)
                .or_default()
                .push(StoredWelcome {
                    seq,
                    received_at_unix: req.received_at_unix,
                    envelope: welcome.envelope,
                });
        }

        Ok(CommitOutcome::Committed {
            epoch: new_epoch,
            seq,
        })
    }

    fn append_message(&self, req: AppendMessageRequest) -> Result<SequencedEnvelope> {
        validate_envelope_for_mailbox(req.mailbox_id, &req.envelope)?;

        let mut state = self
            .state
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;
        if !state.rooms.contains_key(&req.mailbox_id) && state.rooms.len() >= MAX_MAILBOX_ROOMS {
            return Err(CommsError::Mailbox(format!(
                "mailbox room capacity exceeded (max {MAX_MAILBOX_ROOMS})"
            )));
        }
        if state
            .rooms
            .get(&req.mailbox_id)
            .is_some_and(|r| r.envelopes.len() >= MAX_ENVELOPES_PER_ROOM)
        {
            return Err(CommsError::Mailbox(format!(
                "room envelope capacity exceeded (max {MAX_ENVELOPES_PER_ROOM})"
            )));
        }

        let cursor = state.cursor_for(&req.mailbox_id);
        if req.epoch != cursor.current_epoch {
            return Err(CommsError::Mailbox(
                "append epoch does not match current mailbox epoch".to_owned(),
            ));
        }
        let seq = cursor
            .next_seq
            .checked_add(1)
            .ok_or_else(|| CommsError::Mailbox("mailbox sequence overflow".to_owned()))?;

        let room = state.ensure_room(req.mailbox_id)?;
        room.next_seq = seq;

        let entry = SequencedEnvelope {
            seq,
            epoch: req.epoch,
            received_at_unix: req.received_at_unix,
            envelope: req.envelope,
        };
        room.envelopes.push(entry.clone());
        Ok(entry)
    }

    fn fetch(&self, req: FetchRequest) -> Result<Vec<SequencedEnvelope>> {
        let limit = req.limit.min(MAX_FETCH_LIMIT);
        if limit == 0 {
            return Ok(Vec::new());
        }

        let state = self
            .state
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;
        let Some(room) = state.rooms.get(&req.mailbox_id) else {
            return Ok(Vec::new());
        };

        Ok(room
            .envelopes
            .iter()
            .filter(|entry| entry.seq > req.after_seq)
            .take(limit)
            .cloned()
            .collect())
    }

    fn fetch_welcomes(
        &self,
        mailbox_id: MailboxId,
        recipient_tag: WelcomeTag,
    ) -> Result<Vec<SealedEnvelope>> {
        let state = self
            .state
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;
        let Some(room) = state.rooms.get(&mailbox_id) else {
            return Ok(Vec::new());
        };

        let acked = room.acked_up_to.get(&recipient_tag).copied().unwrap_or(0);
        let Some(items) = room.welcomes.get(&recipient_tag) else {
            return Ok(Vec::new());
        };

        Ok(items
            .iter()
            .filter(|item| item.seq > acked)
            .take(MAX_FETCH_LIMIT)
            .map(|item| item.envelope.clone())
            .collect())
    }

    fn ack(&self, req: AckRequest) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;
        let Some(room) = state.rooms.get_mut(&req.mailbox_id) else {
            return Ok(());
        };

        if !room.acked_up_to.contains_key(&req.recipient_tag)
            && room.acked_up_to.len() >= MAX_ACK_CURSORS_PER_ROOM
        {
            return Err(CommsError::Mailbox(format!(
                "room ack cursor capacity exceeded (max {MAX_ACK_CURSORS_PER_ROOM})"
            )));
        }

        let cursor = room.acked_up_to.entry(req.recipient_tag).or_insert(0);
        if req.up_to_seq > *cursor {
            *cursor = req.up_to_seq;
        }
        let up_to = *cursor;

        if let Some(items) = room.welcomes.get_mut(&req.recipient_tag) {
            items.retain(|item| item.seq > up_to);
            if items.is_empty() {
                room.welcomes.remove(&req.recipient_tag);
            }
        }
        Ok(())
    }

    fn prune_expired(&self, now_unix: i64, ttl_secs: i64) -> Result<usize> {
        if ttl_secs < 0 {
            return Err(CommsError::Mailbox(format!(
                "mailbox ttl_secs must be non-negative, got {ttl_secs}"
            )));
        }

        let mut state = self
            .state
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;

        let mut removed = 0usize;
        let mut empty_ids = Vec::new();
        for (&mailbox_id, room) in &mut state.rooms {
            let before = room.envelopes.len();
            room.envelopes
                .retain(|entry| now_unix.saturating_sub(entry.received_at_unix) < ttl_secs);
            removed += before - room.envelopes.len();

            for items in room.welcomes.values_mut() {
                items.retain(|item| now_unix.saturating_sub(item.received_at_unix) < ttl_secs);
            }
            room.welcomes.retain(|_, items| !items.is_empty());

            if room.envelopes.is_empty() && room.welcomes.is_empty() {
                empty_ids.push(mailbox_id);
            }
        }
        for mailbox_id in empty_ids {
            if let Some(room) = state.rooms.remove(&mailbox_id) {
                state.record_tombstone(
                    mailbox_id,
                    RoomCursor {
                        current_epoch: room.current_epoch,
                        next_seq: room.next_seq,
                    },
                );
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use hogman_dag::Ed25519PublicKey;

    use super::*;
    use crate::DEFAULT_MAILBOX_TTL_SECS;
    use crate::envelope::{EnvelopeContext, derive_mailbox_id, derive_welcome_tag};

    fn sealed(ctx: &EnvelopeContext, salt: &[u8; 32], payload: &[u8]) -> SealedEnvelope {
        SealedEnvelope::seal(ctx, salt, payload).unwrap()
    }

    fn tag(ctx: &EnvelopeContext, mailbox_id: MailboxId, fill: u8) -> WelcomeTag {
        derive_welcome_tag(ctx, mailbox_id, &Ed25519PublicKey::from_bytes([fill; 32]))
    }

    #[test]
    fn commit_cas_conflict_and_fetch_ordering() {
        let mailbox = InMemoryBlindMailbox::new();
        let ctx = EnvelopeContext::new([0x10; 32], [0x20; 32], 1);
        let salt = [0x30; 32];
        let mailbox_id = derive_mailbox_id(&ctx.context_id, &salt);
        let peer_tag = tag(&ctx, mailbox_id, 0x40);

        let first = mailbox
            .commit(CommitRequest {
                mailbox_id,
                expected_epoch: 0,
                envelope: sealed(&ctx, &salt, b"commit-1"),
                welcomes: vec![RecipientWelcome {
                    recipient_tag: peer_tag,
                    envelope: sealed(&ctx, &salt, b"welcome-1"),
                }],
                received_at_unix: 1_000,
            })
            .unwrap();
        assert_eq!(first, CommitOutcome::Committed { epoch: 1, seq: 1 });

        let app = mailbox
            .append_message(AppendMessageRequest {
                mailbox_id,
                epoch: 1,
                envelope: sealed(&ctx, &salt, b"msg-1"),
                received_at_unix: 1_010,
            })
            .unwrap();
        assert_eq!(app.seq, 2);

        // Stale writer attempting expected_epoch=0 receives Conflict with winning envelopes.
        let conflict = mailbox
            .commit(CommitRequest {
                mailbox_id,
                expected_epoch: 0,
                envelope: sealed(&ctx, &salt, b"stale-commit"),
                welcomes: Vec::new(),
                received_at_unix: 1_020,
            })
            .unwrap();
        match conflict {
            CommitOutcome::Conflict {
                current_epoch,
                winning_envelopes,
            } => {
                assert_eq!(current_epoch, 1);
                assert_eq!(winning_envelopes.len(), 2);
                assert_eq!(winning_envelopes[0].seq, 1);
                assert_eq!(winning_envelopes[1].seq, 2);
            }
            other => panic!("expected conflict, got {other:?}"),
        }

        // Fetching with after_seq and limit respects cursor boundaries.
        let fetched = mailbox
            .fetch(FetchRequest {
                mailbox_id,
                after_seq: 1,
                limit: 10,
            })
            .unwrap();
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].seq, 2);
    }

    #[test]
    fn mailbox_rejects_mismatched_mailbox_id() {
        let mailbox = InMemoryBlindMailbox::new();
        let ctx = EnvelopeContext::new([0x10; 32], [0x20; 32], 1);
        let salt_a = [0x31; 32];
        let salt_b = [0x32; 32];
        let target_id = derive_mailbox_id(&ctx.context_id, &salt_b);

        let err = mailbox.commit(CommitRequest {
            mailbox_id: target_id,
            expected_epoch: 0,
            envelope: sealed(&ctx, &salt_a, b"wrong-mailbox"),
            welcomes: Vec::new(),
            received_at_unix: 1_000,
        });
        assert!(err.is_err());

        let err_welcome = mailbox.commit(CommitRequest {
            mailbox_id: target_id,
            expected_epoch: 0,
            envelope: sealed(&ctx, &salt_b, b"ok-commit"),
            welcomes: vec![RecipientWelcome {
                recipient_tag: tag(&ctx, target_id, 0x55),
                envelope: sealed(&ctx, &salt_a, b"wrong-welcome-mailbox"),
            }],
            received_at_unix: 1_000,
        });
        assert!(err_welcome.is_err());
    }

    #[test]
    fn welcome_ack_and_ttl_pruning() {
        let mailbox = InMemoryBlindMailbox::new();
        let ctx = EnvelopeContext::new([0x12; 32], [0x23; 32], 1);
        let salt = [0x34; 32];
        let mailbox_id = derive_mailbox_id(&ctx.context_id, &salt);
        let peer_tag = tag(&ctx, mailbox_id, 0x77);

        let t0 = 1_700_000_000;
        let outcome = mailbox
            .commit(CommitRequest {
                mailbox_id,
                expected_epoch: 0,
                envelope: sealed(&ctx, &salt, b"commit-1"),
                welcomes: vec![RecipientWelcome {
                    recipient_tag: peer_tag,
                    envelope: sealed(&ctx, &salt, b"welcome-1"),
                }],
                received_at_unix: t0,
            })
            .unwrap();
        assert_eq!(outcome, CommitOutcome::Committed { epoch: 1, seq: 1 });

        assert_eq!(
            mailbox.fetch_welcomes(mailbox_id, peer_tag).unwrap().len(),
            1
        );
        mailbox
            .ack(AckRequest {
                mailbox_id,
                recipient_tag: peer_tag,
                up_to_seq: 1,
            })
            .unwrap();
        assert!(
            mailbox
                .fetch_welcomes(mailbox_id, peer_tag)
                .unwrap()
                .is_empty()
        );

        let t_fresh = t0 + DEFAULT_MAILBOX_TTL_SECS - 10;
        mailbox
            .append_message(AppendMessageRequest {
                mailbox_id,
                epoch: 1,
                envelope: sealed(&ctx, &salt, b"fresh"),
                received_at_unix: t_fresh,
            })
            .unwrap();

        // At t0 + DEFAULT_MAILBOX_TTL_SECS, only the t0 entry is expired.
        let pruned = mailbox
            .prune_expired(t0 + DEFAULT_MAILBOX_TTL_SECS, DEFAULT_MAILBOX_TTL_SECS)
            .unwrap();
        assert_eq!(pruned, 1);

        let remaining = mailbox
            .fetch(FetchRequest {
                mailbox_id,
                after_seq: 0,
                limit: 10,
            })
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].seq, 2);

        // Negative TTL fails closed.
        assert!(mailbox.prune_expired(t0, -1).is_err());
    }

    #[test]
    fn mailbox_rejects_bad_version_unaligned_and_oversized_ciphertext() {
        let mailbox = InMemoryBlindMailbox::new();
        let ctx = EnvelopeContext::new([0x21; 32], [0x31; 32], 1);
        let salt = [0x41; 32];
        let mailbox_id = derive_mailbox_id(&ctx.context_id, &salt);

        let mut bad_version = sealed(&ctx, &salt, b"version");
        bad_version.version = COMMS_PROTOCOL_VERSION + 1;
        assert!(
            mailbox
                .append_message(AppendMessageRequest {
                    mailbox_id,
                    epoch: 1,
                    envelope: bad_version,
                    received_at_unix: 1_000,
                })
                .is_err()
        );

        let mut too_short = sealed(&ctx, &salt, b"short");
        too_short.ciphertext.truncate(ENVELOPE_PAD_BLOCK_BYTES);
        assert!(
            mailbox
                .append_message(AppendMessageRequest {
                    mailbox_id,
                    epoch: 1,
                    envelope: too_short,
                    received_at_unix: 1_000,
                })
                .is_err()
        );

        let mut unaligned = sealed(&ctx, &salt, b"unaligned");
        unaligned.ciphertext.push(0xAA);
        assert!(
            mailbox
                .append_message(AppendMessageRequest {
                    mailbox_id,
                    epoch: 1,
                    envelope: unaligned,
                    received_at_unix: 1_000,
                })
                .is_err()
        );

        let oversized = SealedEnvelope {
            version: COMMS_PROTOCOL_VERSION,
            mailbox_id,
            key_epoch: ctx.key_epoch,
            nonce: [0x01; 24],
            ciphertext: vec![0u8; MAX_WIRE_FRAME_BYTES + 1],
        };
        assert!(
            mailbox
                .commit(CommitRequest {
                    mailbox_id,
                    expected_epoch: 0,
                    envelope: oversized,
                    welcomes: Vec::new(),
                    received_at_unix: 1_000,
                })
                .is_err()
        );
    }

    #[test]
    fn prune_expired_preserves_epoch_and_seq_tombstone() {
        let mailbox = InMemoryBlindMailbox::new();
        let ctx = EnvelopeContext::new([0x22; 32], [0x32; 32], 1);
        let salt = [0x42; 32];
        let mailbox_id = derive_mailbox_id(&ctx.context_id, &salt);
        let peer_tag = tag(&ctx, mailbox_id, 0x88);
        let t0 = 1_700_000_000;

        let first = mailbox
            .commit(CommitRequest {
                mailbox_id,
                expected_epoch: 0,
                envelope: sealed(&ctx, &salt, b"commit-1"),
                welcomes: vec![RecipientWelcome {
                    recipient_tag: peer_tag,
                    envelope: sealed(&ctx, &salt, b"welcome-1"),
                }],
                received_at_unix: t0,
            })
            .unwrap();
        assert_eq!(first, CommitOutcome::Committed { epoch: 1, seq: 1 });

        let msg = mailbox
            .append_message(AppendMessageRequest {
                mailbox_id,
                epoch: 1,
                envelope: sealed(&ctx, &salt, b"msg-2"),
                received_at_unix: t0,
            })
            .unwrap();
        assert_eq!(msg.seq, 2);

        let pruned = mailbox
            .prune_expired(t0 + DEFAULT_MAILBOX_TTL_SECS, DEFAULT_MAILBOX_TTL_SECS)
            .unwrap();
        assert_eq!(pruned, 2);
        {
            let state = mailbox.state.lock().unwrap();
            assert!(state.rooms.is_empty());
            assert_eq!(state.tombstones.len(), 1);
        }

        // Fetching a pruned/tombstoned room returns empty without panicking.
        assert!(
            mailbox
                .fetch(FetchRequest {
                    mailbox_id,
                    after_seq: 0,
                    limit: 10,
                })
                .unwrap()
                .is_empty()
        );

        // Stale commit with expected_epoch=0 conflicts against preserved current_epoch=1.
        let conflict = mailbox
            .commit(CommitRequest {
                mailbox_id,
                expected_epoch: 0,
                envelope: sealed(&ctx, &salt, b"stale"),
                welcomes: Vec::new(),
                received_at_unix: t0 + DEFAULT_MAILBOX_TTL_SECS + 1,
            })
            .unwrap();
        assert_eq!(
            conflict,
            CommitOutcome::Conflict {
                current_epoch: 1,
                winning_envelopes: Vec::new(),
            }
        );

        // Commit matching expected_epoch=1 advances to epoch 2 and preserves seq cursor (seq=3).
        let second = mailbox
            .commit(CommitRequest {
                mailbox_id,
                expected_epoch: 1,
                envelope: sealed(&ctx, &salt, b"commit-2"),
                welcomes: Vec::new(),
                received_at_unix: t0 + DEFAULT_MAILBOX_TTL_SECS + 2,
            })
            .unwrap();
        assert_eq!(second, CommitOutcome::Committed { epoch: 2, seq: 3 });

        let fetched = mailbox
            .fetch(FetchRequest {
                mailbox_id,
                after_seq: 2,
                limit: 10,
            })
            .unwrap();
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].seq, 3);
        assert_eq!(fetched[0].epoch, 2);
    }

    #[test]
    fn mailbox_refuses_new_room_when_tombstones_full() {
        let mailbox = InMemoryBlindMailbox::new();
        let ctx = EnvelopeContext::new([0x25; 32], [0x35; 32], 1);
        let salt = [0x45; 32];
        let existing_id = MailboxId([0u8; 32]);
        let new_id = derive_mailbox_id(&ctx.context_id, &salt);
        let env_new = sealed(&ctx, &salt, b"new-room");
        let env_existing = SealedEnvelope {
            version: COMMS_PROTOCOL_VERSION,
            mailbox_id: existing_id,
            key_epoch: ctx.key_epoch,
            nonce: env_new.nonce,
            ciphertext: env_new.ciphertext.clone(),
        };

        {
            let mut state = mailbox.state.lock().unwrap();
            for i in 0..MAX_MAILBOX_TOMBSTONES {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                state.record_tombstone(
                    MailboxId(id),
                    RoomCursor {
                        current_epoch: (i + 1) as u64,
                        next_seq: (i + 1) as u64,
                    },
                );
            }
            assert_eq!(state.tombstones.len(), MAX_MAILBOX_TOMBSTONES);
            assert!(state.tombstones.contains_key(&existing_id));
        }

        // New rooms fail closed without evicting any existing tombstone.
        assert!(
            mailbox
                .commit(CommitRequest {
                    mailbox_id: new_id,
                    expected_epoch: 0,
                    envelope: env_new.clone(),
                    welcomes: Vec::new(),
                    received_at_unix: 1_000,
                })
                .is_err()
        );
        assert!(
            mailbox
                .append_message(AppendMessageRequest {
                    mailbox_id: new_id,
                    epoch: 0,
                    envelope: env_new,
                    received_at_unix: 1_000,
                })
                .is_err()
        );
        assert_eq!(
            mailbox.state.lock().unwrap().tombstones.len(),
            MAX_MAILBOX_TOMBSTONES
        );
        assert!(
            mailbox
                .state
                .lock()
                .unwrap()
                .tombstones
                .contains_key(&existing_id)
        );

        // Existing tombstoned room keeps its monotonic cursor and can still commit.
        let outcome = mailbox
            .commit(CommitRequest {
                mailbox_id: existing_id,
                expected_epoch: 1,
                envelope: env_existing,
                welcomes: Vec::new(),
                received_at_unix: 1_001,
            })
            .unwrap();
        assert_eq!(outcome, CommitOutcome::Committed { epoch: 2, seq: 2 });
    }

    #[test]
    fn mailbox_caps_fetch_welcomes_and_rejects_mismatched_append_epoch() {
        let mailbox = InMemoryBlindMailbox::new();
        let ctx = EnvelopeContext::new([0x26; 32], [0x36; 32], 1);
        let salt = [0x46; 32];
        let mailbox_id = derive_mailbox_id(&ctx.context_id, &salt);
        let peer_tag = tag(&ctx, mailbox_id, 0x99);
        let valid_env = sealed(&ctx, &salt, b"ok");

        // Fresh room (current_epoch == 0) rejects non-zero append epoch.
        assert!(
            mailbox
                .append_message(AppendMessageRequest {
                    mailbox_id,
                    epoch: 1,
                    envelope: valid_env.clone(),
                    received_at_unix: 1_000,
                })
                .is_err()
        );
        // Fresh room accepts epoch 0.
        let first = mailbox
            .append_message(AppendMessageRequest {
                mailbox_id,
                epoch: 0,
                envelope: valid_env.clone(),
                received_at_unix: 1_000,
            })
            .unwrap();
        assert_eq!(first.epoch, 0);
        assert_eq!(first.seq, 1);

        // Advance room to epoch 1, then verify mismatched epochs (0 and 2) are rejected.
        let committed = mailbox
            .commit(CommitRequest {
                mailbox_id,
                expected_epoch: 0,
                envelope: valid_env.clone(),
                welcomes: Vec::new(),
                received_at_unix: 1_001,
            })
            .unwrap();
        assert_eq!(committed, CommitOutcome::Committed { epoch: 1, seq: 2 });
        for bad_epoch in [0, 2] {
            assert!(
                mailbox
                    .append_message(AppendMessageRequest {
                        mailbox_id,
                        epoch: bad_epoch,
                        envelope: valid_env.clone(),
                        received_at_unix: 1_002,
                    })
                    .is_err()
            );
        }

        // Insert more than MAX_FETCH_LIMIT unacked welcomes and confirm capping.
        let count = MAX_FETCH_LIMIT + 20;
        {
            let mut state = mailbox.state.lock().unwrap();
            let room = state.rooms.get_mut(&mailbox_id).unwrap();
            let entries = room.welcomes.entry(peer_tag).or_default();
            for i in 0..count {
                entries.push(StoredWelcome {
                    seq: (i + 10) as u64,
                    received_at_unix: 1_003,
                    envelope: valid_env.clone(),
                });
            }
        }
        let welcomes = mailbox.fetch_welcomes(mailbox_id, peer_tag).unwrap();
        assert_eq!(welcomes.len(), MAX_FETCH_LIMIT);
    }

    #[test]
    fn mailbox_caps_fetch_and_conflict_responses() {
        let mailbox = InMemoryBlindMailbox::new();
        let ctx = EnvelopeContext::new([0x24; 32], [0x34; 32], 1);
        let salt = [0x44; 32];
        let mailbox_id = derive_mailbox_id(&ctx.context_id, &salt);
        let valid_env = sealed(&ctx, &salt, b"ok");

        let count = MAX_FETCH_LIMIT.max(MAX_CONFLICT_ENVELOPES) + 25;
        {
            let mut state = mailbox.state.lock().unwrap();
            let mut room = MailboxRoom {
                current_epoch: 5,
                next_seq: count as u64,
                ..MailboxRoom::default()
            };
            for i in 0..count {
                room.envelopes.push(SequencedEnvelope {
                    seq: (i + 1) as u64,
                    epoch: 5,
                    received_at_unix: 1_000,
                    envelope: valid_env.clone(),
                });
            }
            state.rooms.insert(mailbox_id, room);
        }

        let fetched = mailbox
            .fetch(FetchRequest {
                mailbox_id,
                after_seq: 0,
                limit: usize::MAX,
            })
            .unwrap();
        assert_eq!(fetched.len(), MAX_FETCH_LIMIT);
        assert_eq!(fetched[0].seq, 1);

        let conflict = mailbox
            .commit(CommitRequest {
                mailbox_id,
                expected_epoch: 0,
                envelope: valid_env,
                welcomes: Vec::new(),
                received_at_unix: 1_001,
            })
            .unwrap();
        match conflict {
            CommitOutcome::Conflict {
                current_epoch,
                winning_envelopes,
            } => {
                assert_eq!(current_epoch, 5);
                assert_eq!(winning_envelopes.len(), MAX_CONFLICT_ENVELOPES);
                assert_eq!(winning_envelopes[0].seq, 1);
            }
            other => panic!("expected conflict, got {other:?}"),
        }
    }

    #[test]
    fn mailbox_enforces_capacity_limits() {
        let ctx = EnvelopeContext::new([0x23; 32], [0x33; 32], 1);
        let salt = [0x43; 32];
        let mailbox_id = derive_mailbox_id(&ctx.context_id, &salt);
        let valid_env = sealed(&ctx, &salt, b"ok");

        // Welcome batch limit.
        let mailbox = InMemoryBlindMailbox::new();
        let too_many_welcomes: Vec<RecipientWelcome> = (0..=MAX_WELCOMES_PER_BATCH)
            .map(|i| {
                let mut raw = [0u8; 32];
                raw[..8].copy_from_slice(&(i as u64).to_be_bytes());
                RecipientWelcome {
                    recipient_tag: WelcomeTag(raw),
                    envelope: valid_env.clone(),
                }
            })
            .collect();
        assert!(
            mailbox
                .commit(CommitRequest {
                    mailbox_id,
                    expected_epoch: 0,
                    envelope: valid_env.clone(),
                    welcomes: too_many_welcomes,
                    received_at_unix: 1_000,
                })
                .is_err()
        );

        // Room count limit.
        {
            let mut state = mailbox.state.lock().unwrap();
            for i in 0..MAX_MAILBOX_ROOMS {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                state.rooms.insert(MailboxId(id), MailboxRoom::default());
            }
        }
        assert!(
            mailbox
                .commit(CommitRequest {
                    mailbox_id,
                    expected_epoch: 0,
                    envelope: valid_env.clone(),
                    welcomes: Vec::new(),
                    received_at_unix: 1_000,
                })
                .is_err()
        );
        assert!(
            mailbox
                .append_message(AppendMessageRequest {
                    mailbox_id,
                    epoch: 0,
                    envelope: valid_env.clone(),
                    received_at_unix: 1_000,
                })
                .is_err()
        );

        // Per-room envelope, welcome, and ack cursor limits.
        let capped = InMemoryBlindMailbox::new();
        {
            let mut state = capped.state.lock().unwrap();
            let mut room = MailboxRoom::default();
            for i in 0..MAX_ENVELOPES_PER_ROOM {
                room.envelopes.push(SequencedEnvelope {
                    seq: (i + 1) as u64,
                    epoch: 0,
                    received_at_unix: 1_000,
                    envelope: valid_env.clone(),
                });
            }
            room.welcomes.insert(
                WelcomeTag([0x01; 32]),
                (0..MAX_WELCOMES_PER_ROOM)
                    .map(|i| StoredWelcome {
                        seq: (i + 1) as u64,
                        received_at_unix: 1_000,
                        envelope: valid_env.clone(),
                    })
                    .collect(),
            );
            for i in 0..MAX_ACK_CURSORS_PER_ROOM {
                let mut raw = [0u8; 32];
                raw[..8].copy_from_slice(&(i as u64).to_be_bytes());
                room.acked_up_to.insert(WelcomeTag(raw), 1);
            }
            state.rooms.insert(mailbox_id, room);
        }
        assert!(
            capped
                .append_message(AppendMessageRequest {
                    mailbox_id,
                    epoch: 0,
                    envelope: valid_env.clone(),
                    received_at_unix: 1_000,
                })
                .is_err()
        );
        assert!(
            capped
                .commit(CommitRequest {
                    mailbox_id,
                    expected_epoch: 0,
                    envelope: valid_env.clone(),
                    welcomes: Vec::new(),
                    received_at_unix: 1_000,
                })
                .is_err()
        );
        // Drop envelopes to isolate welcome capacity check.
        capped
            .state
            .lock()
            .unwrap()
            .rooms
            .get_mut(&mailbox_id)
            .unwrap()
            .envelopes
            .clear();
        assert!(
            capped
                .commit(CommitRequest {
                    mailbox_id,
                    expected_epoch: 0,
                    envelope: valid_env.clone(),
                    welcomes: vec![RecipientWelcome {
                        recipient_tag: WelcomeTag([0x99; 32]),
                        envelope: valid_env,
                    }],
                    received_at_unix: 1_000,
                })
                .is_err()
        );
        assert!(
            capped
                .ack(AckRequest {
                    mailbox_id,
                    recipient_tag: WelcomeTag([0xFF; 32]),
                    up_to_seq: 1,
                })
                .is_err()
        );
    }
}
