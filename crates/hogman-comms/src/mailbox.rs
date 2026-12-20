//! Atomic compare-and-swap (CAS) blind mailbox contract and in-memory
//! reference implementation storing only opaque padded [`SealedEnvelope`]s.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use hogman_dag::{CanonicalCbor, Ed25519PublicKey};
use serde::{Deserialize, Serialize};

use crate::envelope::{AEAD_TAG_LEN, MailboxId, SealedEnvelope};
use crate::{
    COMMS_PROTOCOL_VERSION, CommsError, ENVELOPE_PAD_BLOCK_BYTES, MAX_WIRE_FRAME_BYTES, Result,
};

/// Welcome envelope addressed to a specific recipient device Ed25519 public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientWelcome {
    pub recipient_pubkey: Ed25519PublicKey,
    pub envelope: SealedEnvelope,
}

/// Sequenced opaque envelope stored inside a blind mailbox room log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencedEnvelope {
    pub seq: u64,
    pub epoch: u64,
    pub received_at_unix: i64,
    pub envelope: SealedEnvelope,
}

/// Atomic CAS commit request advancing a blind mailbox room's epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRequest {
    pub mailbox_id: MailboxId,
    pub expected_epoch: u64,
    pub envelope: SealedEnvelope,
    pub welcomes: Vec<RecipientWelcome>,
    pub received_at_unix: i64,
}

/// Result of an atomic CAS [`MailboxTransport::commit`] attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommitOutcome {
    Committed {
        epoch: u64,
        seq: u64,
    },
    Conflict {
        current_epoch: u64,
        winning_envelopes: Vec<SequencedEnvelope>,
    },
}

/// Request appending an opaque application message envelope to a mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Per-recipient acknowledgement advancing the welcome delivery cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckRequest {
    pub mailbox_id: MailboxId,
    pub recipient_pubkey: Ed25519PublicKey,
    pub up_to_seq: u64,
}

/// Transport-agnostic blind mailbox storage and atomic CAS commit contract.
///
/// Production network servers implementing this trait MUST authenticate callers
/// and assign server-side timestamps (never trusting caller-supplied
/// `received_at_unix` or unvalidated `epoch` values).
pub trait MailboxTransport {
    /// Atomically commits an epoch-advancing envelope and optional recipient welcomes.
    fn commit(&self, req: CommitRequest) -> Result<CommitOutcome>;

    /// Appends an opaque application message envelope and returns its sequenced record.
    fn append_message(&self, req: AppendMessageRequest) -> Result<SequencedEnvelope>;

    /// Returns up to `req.limit` sequenced envelopes with `seq > req.after_seq`.
    fn fetch(&self, req: FetchRequest) -> Result<Vec<SequencedEnvelope>>;

    /// Returns unacknowledged welcome envelopes stored for `(mailbox_id, recipient_pubkey)`.
    fn fetch_welcomes(
        &self,
        mailbox_id: MailboxId,
        recipient_pubkey: Ed25519PublicKey,
    ) -> Result<Vec<SealedEnvelope>>;

    /// Advances the acknowledgement cursor for `(mailbox_id, recipient_pubkey)`.
    fn ack(&self, req: AckRequest) -> Result<()>;

    /// Removes envelopes whose age (`now_unix - received_at_unix`) is at least `ttl_secs`
    /// and returns the number of envelopes removed.
    fn prune_expired(&self, now_unix: i64, ttl_secs: i64) -> Result<usize>;
}

#[derive(Debug)]
struct StoredWelcome {
    seq: u64,
    received_at_unix: i64,
    envelope: SealedEnvelope,
}

#[derive(Debug, Default)]
struct MailboxRoom {
    current_epoch: u64,
    next_seq: u64,
    envelopes: Vec<SequencedEnvelope>,
    welcomes: BTreeMap<Ed25519PublicKey, Vec<StoredWelcome>>,
    acked_up_to: BTreeMap<Ed25519PublicKey, u64>,
}

/// Maximum number of distinct rooms retained by [`InMemoryBlindMailbox`].
pub const MAX_MAILBOX_ROOMS: usize = 4_096;

/// Maximum number of sequenced envelopes retained per mailbox room.
pub const MAX_ENVELOPES_PER_ROOM: usize = 10_000;

/// Maximum number of welcome envelopes accepted in a single commit batch.
pub const MAX_WELCOMES_PER_BATCH: usize = 500;

/// Maximum number of pending welcome envelopes retained per mailbox room.
pub const MAX_WELCOMES_PER_ROOM: usize = 10_000;

/// Maximum number of per-recipient ack cursors tracked per mailbox room.
pub const MAX_ACK_CURSORS_PER_ROOM: usize = 4_096;

/// Thread-safe in-memory [`MailboxTransport`] implementation for tests and local harnesses.
#[derive(Debug, Default)]
pub struct InMemoryBlindMailbox {
    rooms: Mutex<HashMap<MailboxId, MailboxRoom>>,
}

impl InMemoryBlindMailbox {
    /// Creates an empty in-memory blind mailbox.
    pub fn new() -> Self {
        Self::default()
    }
}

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

        let mut rooms = self
            .rooms
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;
        if !rooms.contains_key(&req.mailbox_id) && rooms.len() >= MAX_MAILBOX_ROOMS {
            return Err(CommsError::Mailbox(format!(
                "mailbox room capacity exceeded (max {MAX_MAILBOX_ROOMS})"
            )));
        }

        let current_epoch = rooms.get(&req.mailbox_id).map_or(0, |r| r.current_epoch);
        if req.expected_epoch != current_epoch {
            let winning_envelopes = rooms
                .get(&req.mailbox_id)
                .map(|r| {
                    r.envelopes
                        .iter()
                        .filter(|entry| entry.epoch >= req.expected_epoch)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            return Ok(CommitOutcome::Conflict {
                current_epoch,
                winning_envelopes,
            });
        }

        let room = rooms.entry(req.mailbox_id).or_default();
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

        let new_epoch = room
            .current_epoch
            .checked_add(1)
            .ok_or_else(|| CommsError::Mailbox("mailbox epoch overflow".to_owned()))?;
        let seq = room
            .next_seq
            .checked_add(1)
            .ok_or_else(|| CommsError::Mailbox("mailbox sequence overflow".to_owned()))?;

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
                .entry(welcome.recipient_pubkey)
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

        let mut rooms = self
            .rooms
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;
        if !rooms.contains_key(&req.mailbox_id) && rooms.len() >= MAX_MAILBOX_ROOMS {
            return Err(CommsError::Mailbox(format!(
                "mailbox room capacity exceeded (max {MAX_MAILBOX_ROOMS})"
            )));
        }
        if rooms
            .get(&req.mailbox_id)
            .is_some_and(|r| r.envelopes.len() >= MAX_ENVELOPES_PER_ROOM)
        {
            return Err(CommsError::Mailbox(format!(
                "room envelope capacity exceeded (max {MAX_ENVELOPES_PER_ROOM})"
            )));
        }

        let room = rooms.entry(req.mailbox_id).or_default();
        let seq = room
            .next_seq
            .checked_add(1)
            .ok_or_else(|| CommsError::Mailbox("mailbox sequence overflow".to_owned()))?;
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
        if req.limit == 0 {
            return Ok(Vec::new());
        }

        let rooms = self
            .rooms
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;
        let Some(room) = rooms.get(&req.mailbox_id) else {
            return Ok(Vec::new());
        };

        Ok(room
            .envelopes
            .iter()
            .filter(|entry| entry.seq > req.after_seq)
            .take(req.limit)
            .cloned()
            .collect())
    }

    fn fetch_welcomes(
        &self,
        mailbox_id: MailboxId,
        recipient_pubkey: Ed25519PublicKey,
    ) -> Result<Vec<SealedEnvelope>> {
        let rooms = self
            .rooms
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;
        let Some(room) = rooms.get(&mailbox_id) else {
            return Ok(Vec::new());
        };

        let acked = room
            .acked_up_to
            .get(&recipient_pubkey)
            .copied()
            .unwrap_or(0);
        let Some(items) = room.welcomes.get(&recipient_pubkey) else {
            return Ok(Vec::new());
        };

        Ok(items
            .iter()
            .filter(|item| item.seq > acked)
            .map(|item| item.envelope.clone())
            .collect())
    }

    fn ack(&self, req: AckRequest) -> Result<()> {
        let mut rooms = self
            .rooms
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;
        let Some(room) = rooms.get_mut(&req.mailbox_id) else {
            return Ok(());
        };

        if !room.acked_up_to.contains_key(&req.recipient_pubkey)
            && room.acked_up_to.len() >= MAX_ACK_CURSORS_PER_ROOM
        {
            return Err(CommsError::Mailbox(format!(
                "room ack cursor capacity exceeded (max {MAX_ACK_CURSORS_PER_ROOM})"
            )));
        }

        let cursor = room.acked_up_to.entry(req.recipient_pubkey).or_insert(0);
        if req.up_to_seq > *cursor {
            *cursor = req.up_to_seq;
        }
        let up_to = *cursor;

        if let Some(items) = room.welcomes.get_mut(&req.recipient_pubkey) {
            items.retain(|item| item.seq > up_to);
            if items.is_empty() {
                room.welcomes.remove(&req.recipient_pubkey);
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

        let mut rooms = self
            .rooms
            .lock()
            .map_err(|_| CommsError::Mailbox("mailbox lock poisoned".to_owned()))?;

        let mut removed = 0usize;
        for room in rooms.values_mut() {
            let before = room.envelopes.len();
            room.envelopes
                .retain(|entry| now_unix.saturating_sub(entry.received_at_unix) < ttl_secs);
            removed += before - room.envelopes.len();

            for items in room.welcomes.values_mut() {
                items.retain(|item| now_unix.saturating_sub(item.received_at_unix) < ttl_secs);
            }
            room.welcomes.retain(|_, items| !items.is_empty());
        }
        rooms.retain(|_, room| !room.envelopes.is_empty() || !room.welcomes.is_empty());
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_MAILBOX_TTL_SECS;
    use crate::envelope::{EnvelopeContext, derive_mailbox_id};

    fn sealed(ctx: &EnvelopeContext, salt: &[u8; 32], payload: &[u8]) -> SealedEnvelope {
        SealedEnvelope::seal(ctx, salt, payload).unwrap()
    }

    #[test]
    fn commit_cas_conflict_and_fetch_ordering() {
        let mailbox = InMemoryBlindMailbox::new();
        let ctx = EnvelopeContext::new([0x10; 32], [0x20; 32], 1);
        let salt = [0x30; 32];
        let mailbox_id = derive_mailbox_id(&ctx.context_id, &salt);
        let peer = Ed25519PublicKey::from_bytes([0x40; 32]);

        let first = mailbox
            .commit(CommitRequest {
                mailbox_id,
                expected_epoch: 0,
                envelope: sealed(&ctx, &salt, b"commit-1"),
                welcomes: vec![RecipientWelcome {
                    recipient_pubkey: peer,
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
                recipient_pubkey: Ed25519PublicKey::from_bytes([0x55; 32]),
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
        let peer = Ed25519PublicKey::from_bytes([0x77; 32]);

        let t0 = 1_700_000_000;
        let outcome = mailbox
            .commit(CommitRequest {
                mailbox_id,
                expected_epoch: 0,
                envelope: sealed(&ctx, &salt, b"commit-1"),
                welcomes: vec![RecipientWelcome {
                    recipient_pubkey: peer,
                    envelope: sealed(&ctx, &salt, b"welcome-1"),
                }],
                received_at_unix: t0,
            })
            .unwrap();
        assert_eq!(outcome, CommitOutcome::Committed { epoch: 1, seq: 1 });

        assert_eq!(mailbox.fetch_welcomes(mailbox_id, peer).unwrap().len(), 1);
        mailbox
            .ack(AckRequest {
                mailbox_id,
                recipient_pubkey: peer,
                up_to_seq: 1,
            })
            .unwrap();
        assert!(mailbox.fetch_welcomes(mailbox_id, peer).unwrap().is_empty());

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
    fn prune_expired_deletes_empty_rooms() {
        let mailbox = InMemoryBlindMailbox::new();
        let ctx = EnvelopeContext::new([0x22; 32], [0x32; 32], 1);
        let salt = [0x42; 32];
        let mailbox_id = derive_mailbox_id(&ctx.context_id, &salt);
        let peer = Ed25519PublicKey::from_bytes([0x88; 32]);
        let t0 = 1_700_000_000;

        mailbox
            .commit(CommitRequest {
                mailbox_id,
                expected_epoch: 0,
                envelope: sealed(&ctx, &salt, b"commit"),
                welcomes: vec![RecipientWelcome {
                    recipient_pubkey: peer,
                    envelope: sealed(&ctx, &salt, b"welcome"),
                }],
                received_at_unix: t0,
            })
            .unwrap();
        assert_eq!(mailbox.rooms.lock().unwrap().len(), 1);

        let pruned = mailbox
            .prune_expired(t0 + DEFAULT_MAILBOX_TTL_SECS, DEFAULT_MAILBOX_TTL_SECS)
            .unwrap();
        assert_eq!(pruned, 1);
        assert!(mailbox.rooms.lock().unwrap().is_empty());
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
                let mut pk = [0u8; 32];
                pk[..8].copy_from_slice(&(i as u64).to_be_bytes());
                RecipientWelcome {
                    recipient_pubkey: Ed25519PublicKey::from_bytes(pk),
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
            let mut rooms = mailbox.rooms.lock().unwrap();
            for i in 0..MAX_MAILBOX_ROOMS {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                rooms.insert(MailboxId(id), MailboxRoom::default());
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
            let mut rooms = capped.rooms.lock().unwrap();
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
                Ed25519PublicKey::from_bytes([0x01; 32]),
                (0..MAX_WELCOMES_PER_ROOM)
                    .map(|i| StoredWelcome {
                        seq: (i + 1) as u64,
                        received_at_unix: 1_000,
                        envelope: valid_env.clone(),
                    })
                    .collect(),
            );
            for i in 0..MAX_ACK_CURSORS_PER_ROOM {
                let mut pk = [0u8; 32];
                pk[..8].copy_from_slice(&(i as u64).to_be_bytes());
                room.acked_up_to.insert(Ed25519PublicKey::from_bytes(pk), 1);
            }
            rooms.insert(mailbox_id, room);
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
            .rooms
            .lock()
            .unwrap()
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
                        recipient_pubkey: Ed25519PublicKey::from_bytes([0x99; 32]),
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
                    recipient_pubkey: Ed25519PublicKey::from_bytes([0xFF; 32]),
                    up_to_seq: 1,
                })
                .is_err()
        );
    }
}
